"""Acquire original signed files into a disjoint, case-specific candidate store."""

from __future__ import annotations

import stat
import tempfile
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path

from .efi import MAX_BYTES, Database
from .errors import InputError
from .inputs import File, children, exists, load_case, read_bytes, regular_file
from .packages import extract, helpers
from .service import Report, analyze, resolve_kek
from .storage import directory, filesystem, separate, space, write_new
from .vendor import Catalog, Release, Source, discover, select
from .verify import openssl_binary, verify_update


def _matching(folder: Path, size: int) -> list[Path]:
    return [
        p
        for p in children(folder)
        if (info := p.lstat()).st_size == size
        and stat.S_ISREG(info.st_mode)
        and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ]


def _loose(folder: Path, release: Release) -> bytes | None:
    for path in _matching(folder, release.size):
        data = read_bytes(path)
        if sha256(data).hexdigest() == release.digest:
            return data
    return None


def _copy_local(folder: Path, source: Source, dest: Path) -> None:
    candidates = _matching(folder, source.size)
    if len(candidates) > 8:
        raise InputError("source_count", "Narrow the offline directory to the candidate sources.")
    for path in candidates:
        digest = sha256()
        left = source.size
        with regular_file(path) as inp, dest.open("xb") as out:
            while left:
                data = inp.read(min(left, 1024 * 1024))
                if not data:
                    break
                digest.update(data)
                out.write(data)
                left -= len(data)
            if not left and not inp.read(1) and digest.hexdigest() == source.digest:
                return
        dest.unlink()
    raise InputError(
        "offline_missing", "No matching file in the offline folder. Check the source SHA-256."
    )


def _preflight(
    items: list[Release], root: Path, cache: Path | None
) -> dict[str, tuple[str, str | None]]:
    """Budget one scratch archive at a time but retain cached ranges across releases."""
    if any(item.source.size >= 1 << 32 for item in items) and filesystem(root) in ("FAT", "FAT32"):
        raise InputError(
            "large_file",
            "The package exceeds the FAT file size limit. Keep the candidate store on a volume supporting files larger than 4 GiB.",
        )
    programs = {item.key: helpers(item.source) for item in items if item.source.members}
    shared = cache is not None and root.stat().st_dev == cache.stat().st_dev
    missing = peak = 0
    for item in items:
        source = item.source
        scratch = (
            source.total
            + sum(size for _, size in source.members)
            + (32 << 20 if source.chain else 0)
        )
        if cache is not None:
            from .download import uncached_bytes

            missing += uncached_bytes(source, cache)
            if source.basis:
                missing += uncached_bytes(source.basis, cache)
        peak = max(peak, scratch + (missing if shared else 0))
    if cache is not None and not shared:
        space(cache, missing)
    space(root, max(peak, sum(item.size for item in items) + (missing if shared else 0)))
    return programs


def _obtain(
    item: Release,
    root: Path,
    *,
    programs: tuple[str, str | None] | None,
    offline: Path | None,
    cache: Path | None,
    progress: Callable[[str], None],
) -> bytes:
    source = item.source

    def transfer(src: Source, output: Path) -> None:
        if offline is not None:
            _copy_local(offline, src, output)
        else:
            from .download import download

            download(src, output, cache=cache, progress=progress)

    with tempfile.TemporaryDirectory(dir=root, prefix=".source-") as temp:
        scratch = Path(temp)
        if source.basis:
            try:
                transfer(source.basis, scratch / "basis.bin")
            except InputError as exc:
                raise InputError(exc.code, f"Missing or invalid delta basis. {exc}") from exc
        archive = scratch / f"source.{source.kind}"
        transfer(source, archive)
        if programs:
            progress(f"{item.key}  Checking extracted members")
            return extract(archive, source, programs)
        return read_bytes(archive, MAX_BYTES)


def _validate(
    item: Release, raw: bytes, trust: Database | None, *, binary: str, historical: bool
) -> File:
    if len(raw) != item.size or sha256(raw).hexdigest() != item.digest:
        raise InputError("update_hash", "The final signed update differs from its pinned SHA-256.")
    file = File.parse(item.variable, 1, raw, item.key + ".bin")
    anchors = (
        tuple(c for c in trust.certificates() if sha256(c).hexdigest() == item.anchor)
        if trust
        else ()
    )
    verify_update(binary, file.envelope, item.variable, anchors, historical=historical)
    return file


def _install(store: Path, updates: list[File]) -> None:
    """Only publish newly verified buffers, never replacing an existing file."""
    space(store, sum(len(file.raw) for file in updates))
    for file in updates:
        folder = directory(store / file.variable, create=True)
        if exists(folder / file.filename):
            raise InputError("exists", "A different file already uses the requested store name.")
    for file in updates:
        path = store / file.variable / file.filename
        write_new(path, file.raw)
        if read_bytes(path) != file.raw:
            raise InputError(
                "store_readback", "Candidate store read-back failed. Use a fresh store."
            )


def _requests(
    catalog: Catalog,
    entries: dict[str, Report],
    only: list[str],
    offline: Path | None,
    packages: bool,
    historical: bool,
) -> list[tuple[Release, bytes | None]]:
    """Resolve selection, local files and known expiry before the first transfer."""
    selected = []
    for item in catalog.candidates:
        entry = entries[item.key]
        state = entry["state"]
        if state in ("present", "unchanged", "preview_supplied"):
            continue
        if only and item.key not in only:
            entry["state"] = "not_selected"
            continue
        if state == "no_anchor":
            if only:
                raise InputError(
                    "no_anchors", "The requested release lacks a matching trust anchor."
                )
            continue
        if item.expired and not historical:
            if only:
                raise InputError(
                    "expired_chain",
                    f"{item.key} requires an expired KEK. Review --historical or select a current release with --only.",
                )
            entry["state"] = "expired"
            continue
        loose = _loose(offline, item) if offline else None
        if loose is None and item.source.members and not packages:
            if only:
                raise InputError(
                    "packages_required",
                    "This release requires --packages or an offline signed file.",
                )
            entry["state"] = "deferred"
            continue
        if offline is not None and loose is None:
            source = item.source
            missing: str | None = None
            if not source.members or not _matching(offline, source.size):
                missing = "signed file or source package"
            elif source.basis and not _matching(offline, source.basis.size):
                missing = "delta basis"
            if missing:
                if only:
                    raise InputError(
                        "offline_missing",
                        f"{item.key}. Missing {missing}. Check discover --json for the SHA-256.",
                    )
                entry["state"] = "unavailable"
                continue
        selected.append((item, loose))
    return selected


def fetch(
    root: Path,
    store: Path,
    *,
    architecture: str | None,
    historical: bool,
    packages: bool,
    only: list[str],
    offline: Path | None,
    cache: Path | None,
    progress: Callable[[str], None],
) -> Report:
    if offline is not None and cache is not None:
        raise InputError(
            "arguments", "Use --offline for local files or --cache for HTTPS range caching."
        )
    separate(store, root, offline, cache)
    if cache is not None:
        separate(cache, root)
    case = load_case(root, store if exists(store) else None)
    if architecture is None and "dbx" in case.targets:
        raise InputError(
            "architecture",
            "Specify the target firmware --arch for dbx acquisition (x64, x86, arm64 or arm).",
        )
    catalog = select(case, architecture or "x64")
    report = discover(case, catalog)
    entries = {entry["id"]: entry for entry in report["candidates"]}
    if set(only) - entries.keys():
        raise InputError("unknown_release", "Use release IDs shown by discover for this case.")
    if offline is not None:
        offline = directory(offline)
    if (
        "KEK" in case.targets
        and case.targets["KEK"].preview
        and not any(f.variable == "KEK" for f in case.files)
        and (
            not any(
                item.variable == "KEK" and (not only or item.key in only)
                for item in catalog.candidates
            )
        )
    ):
        raise InputError(
            "missing_kek",
            "No selected KEK file for this preview. Check the PK match in discover or supply the signed KEK file.",
        )
    requests = _requests(catalog, entries, only, offline, packages, historical)
    binary = openssl_binary() if requests else ""
    transfers = [item for item, loose in requests if loose is None]
    programs = {}
    if transfers:
        store = directory(store, create=True)
        if cache is not None:
            cache = directory(cache, create=True)
        programs = _preflight(transfers, store, cache)
    pending: list[File] = []
    trust = case.current.get("PK")
    resolved = False
    for item, loose in requests:
        entry = entries[item.key]
        if item.variable != "KEK":
            if not resolved:
                trust = resolve_kek(
                    case.with_files(pending), historical=historical
                ) or case.current.get("KEK")
                resolved = True
            if trust is None or not any(
                sha256(c).hexdigest() == item.anchor for c in trust.certificates()
            ):
                entry["state"] = "blocked"
                continue
        progress(f"{item.key}  Checking signed input")
        try:
            if loose is None:
                loose = _obtain(
                    item,
                    store,
                    programs=programs.get(item.key),
                    offline=offline,
                    cache=cache,
                    progress=progress,
                )
            file = _validate(item, loose, trust, binary=binary, historical=historical)
        except InputError as exc:
            if not only and exc.code in ("offline_missing", "source_unavailable"):
                entry["state"] = "unavailable"
                continue
            raise InputError(exc.code, f"{item.key}. {exc}") from exc
        pending.append(file)
        entry["state"] = "verified"
    combined = case.with_files(pending)
    # Reuse the full evidence checks, including manually supplied updates and trust dependencies.
    checked = analyze(combined, historical=historical)
    if any(v["status"] == "blocked" for v in checked["variables"].values()):
        raise InputError(
            "blocked_kek", "Resolve the KEK evidence before fetching dependent updates."
        )
    if pending:
        _install(directory(store, create=True), pending)
    report["signature_check"] = "checked" if combined.files else "not_performed"
    report["certificate_time"] = checked["certificate_time"]
    report["added_files"] = len(pending)
    report["analysis_status"] = report["status"] = checked["status"]
    states = {entry["state"] for entry in entries.values()}
    # Skipped releases can leave a search incomplete even after successful transfers.
    if states & {"blocked", "unavailable"} or (
        checked["status"] != "exact" and (not combined.files or states & {"deferred", "expired"})
    ):
        report["status"] = "incomplete"
    return report
