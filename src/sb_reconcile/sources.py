"""Local lookup of historical dbxupdate.bin metadata. Index records are untrusted leads."""

from __future__ import annotations

import gzip
import io
import json
import re
import zlib
from pathlib import Path
from typing import Any

from .efi import LIST, SHA256
from .errors import InputError
from .inputs import File, _unique, check_directory, load_case, load_files, read_bytes

INDEX_LIMIT = 8 * 1024 * 1024


def _index(path: Path) -> dict[str, Any]:
    body = read_bytes(path, INDEX_LIMIT)
    try:
        if body.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
                body = stream.read(INDEX_LIMIT + 1)
        if len(body) > INDEX_LIMIT:
            raise InputError("index_size", "Decompressed index exceeds 8 MiB.")
        records = json.loads(body.decode("utf-8-sig"), object_pairs_hook=_unique)
    except InputError:
        raise
    except (ValueError, RecursionError, EOFError, zlib.error, gzip.BadGzipFile) as exc:
        raise InputError(
            "index_json", "Supply a valid local JSON or gzip dbxupdate.bin index."
        ) from exc
    if not isinstance(records, dict) or not 1 <= len(records) <= 512:
        raise InputError("index_shape", "Expected between 1 and 512 indexed versions.")
    return records


def _suggest(size: int, sources: list[File]) -> dict[str, Any] | None:
    """Estimate record count using the header length of the nearest larger local file."""
    for item in sources:
        database = item.envelope.database
        if len(database.groups) != 1 or database.groups[0].kind != SHA256 or item.size <= size:
            continue
        envelope_bytes = item.size - len(database.raw)
        count = round((size - envelope_bytes - LIST.size) / 48)
        if 0 < count < database.counts[0]:
            return {"source_sha256": item.digest, "entries": count}
    return None


def lookup(root: Path, index: Path, store: Path | None = None) -> dict[str, Any]:
    check_directory(root)
    items = load_case(root, store).files if store else load_files(root / "updates")
    local = sorted(
        (item for item in items if item.variable == "dbx"),
        key=lambda f: (f.size, f.digest),
    )
    available = {f.digest: f.size for f in local}
    results = []
    known = set()
    incomplete = 0
    for digest, version in _index(index).items():
        if not re.fullmatch("[a-fA-F0-9]{64}", digest) or not isinstance(version, dict):
            raise InputError("index_record", "Invalid SHA-256 index record.")
        digest = digest.lower()
        info = version.get("fileInfo", {})
        releases = version.get("windowsVersions", {})
        if (
            digest in known
            or not isinstance(info, dict)
            or not isinstance(releases, dict)
            or not isinstance(info.get("sha256", digest), str)
            or info.get("sha256", digest).lower() != digest
            or (
                "size" in info
                and (type(info["size"]) is not int or not 0 < info["size"] <= 2 * 1024 * 1024)
            )
        ):
            raise InputError("index_metadata", "Invalid or inconsistent Windows file metadata.")
        known.add(digest)
        kb: set[str] = set()
        base = False
        for packages in releases.values():
            if not isinstance(packages, dict):
                raise InputError("index_metadata", "Invalid Windows package metadata.")
            base = base or "BASE" in packages
            kb.update(k for k in packages if re.fullmatch("KB[0-9]{6,9}", k))
        if "size" in info and digest in available and available[digest] != info["size"]:
            raise InputError(
                "index_size", "Index size disagrees with a local file of the same SHA-256."
            )
        if "size" not in info or "windowsVersions" not in version:
            incomplete += 1
            continue
        size = info["size"]
        results.append(
            {
                "file_sha256": digest,
                "bytes": size,
                "present": digest in available,
                "base_image": base,
                "packages": sorted(kb)[:50],
                "package_count": len(kb),
                "estimated_prefix": None if digest in available else _suggest(size, local),
            }
        )
    if not results:
        raise InputError(
            "index_incomplete", "No index entries have both size and release metadata."
        )
    return {
        "status": "ok",
        "signature_check": "not_performed",
        "unindexed_files": len(set(available) - known),
        "incomplete_versions": incomplete,
        "versions": sorted(results, key=lambda r: (r["bytes"], r["file_sha256"])),
    }
