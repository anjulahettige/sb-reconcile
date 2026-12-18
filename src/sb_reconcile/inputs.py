"""Bounded file input. Configuration never supplies paths, commands or network locations."""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from hashlib import sha256
from pathlib import Path
from typing import Any, BinaryIO
from uuid import UUID

from .efi import (
    MAX_BYTES,
    MAX_ENTRIES,
    MAX_LISTS,
    MUTABLE,
    NAMESPACES,
    Database,
    Envelope,
    decode,
    split_update,
)
from .errors import InputError
from .model import MAX_UPDATES, Target, normalize


def exists(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def check_directory(root: Path) -> None:
    if (
        not exists(root)
        or not stat.S_ISDIR(root.lstat().st_mode)
        or getattr(root.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise InputError(
            "directory",
            "Use the resolved path to a local directory without symlinks, junctions or cloud redirection.",
        )


def children(root: Path) -> Iterator[Path]:
    check_directory(root)
    # Some Python versions buffer the entire directory in Path.iterdir().
    with os.scandir(root) as entries:
        for i, entry in enumerate(entries):
            if i >= 256:
                raise InputError(
                    "directory_limit",
                    "Too many items in one directory. Choose a dedicated folder with at most 256 entries.",
                )
            if entry.name.startswith(".") or entry.name.lower() in {"desktop.ini", "thumbs.db"}:
                continue
            yield Path(entry.path)


@contextmanager
def regular_file(path: Path) -> Iterator[BinaryIO]:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise InputError("file_type", "Use regular offline files, without links or devices.")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    with os.fdopen(os.open(path, flags), "rb") as handle:
        opened = os.fstat(handle.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise InputError("file_type", "Only regular files are supported.")
        yield handle


def read_bytes(path: Path, limit: int = MAX_BYTES) -> bytes:
    with regular_file(path) as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise InputError("file_size", "Input file exceeds its size limit.")
    return data


def load_export(root: Path, *, reference: bool = False) -> dict[str, Database]:
    """Recognize offline raw files and named copies of Linux efivarfs variables."""
    lookup = {}
    for name, guid in NAMESPACES.items():
        for suffix in ("", ".bin", ".esl"):
            lookup[(name + suffix).lower()] = (name, False)
        lookup[f"{name}-{UUID(bytes_le=guid)}".lower()] = (name, True)
    result = {}
    for path in children(root):
        info = lookup.get(path.name.lower())
        if info is None:
            continue
        name, prefixed = info
        if name in result:
            raise InputError("duplicate_export", f"Multiple files describe {name}. Keep one copy.")
        data = read_bytes(path, MAX_BYTES + 4)
        if prefixed:
            if data[:4] != b"\x27\x00\x00\x00":
                raise InputError(
                    "attributes", f"Unexpected efivarfs attributes for {name}. Use a raw export."
                )
            data = data[4:]
        try:
            result[name] = decode(data)
        except InputError as exc:
            raise InputError(exc.code, f"{name} export. {exc}") from exc
    if not result:
        if reference:
            raise InputError(
                "no_export",
                "No recognized variables in case/reference. Supply reference files or omit this folder when using only targets.json.",
            )
        raise InputError("no_export", "No recognized PK, KEK, db, dbx or dbt files in the export.")
    return {k: result[k] for k in NAMESPACES if k in result}


def load_checkpoint(root: Path | None) -> dict[str, Database] | None:
    if root is None:
        return None
    if not exists(root):
        raise InputError(
            "checkpoint_missing", "Point --checkpoint at the folder containing the later export."
        )
    return load_export(root)


@dataclass(frozen=True, slots=True)
class File:
    variable: str
    ordinal: int
    digest: str
    size: int
    envelope: Envelope
    filename: str
    raw: bytes = field(repr=False)

    @classmethod
    def parse(cls, name: str, ordinal: int, raw: bytes, filename: str) -> File:
        return cls(
            name, ordinal, sha256(raw).hexdigest(), len(raw), split_update(raw), filename, raw
        )


def load_files(root: Path) -> list[File]:
    """Use the directory name as a claimed variable, checked later by CMS verification."""
    if not exists(root):
        return []
    files = []
    total = 0
    for folder in sorted(children(root), key=lambda p: p.name):
        if folder.name not in MUTABLE:
            raise InputError("update_folder", "Only KEK, db and dbx folders belong under updates.")
        for i, path in enumerate(sorted(children(folder), key=lambda p: p.name), 1):
            if i > MAX_UPDATES:
                raise InputError("update_limit", f"Limit {folder.name} to {MAX_UPDATES} updates.")
            data = read_bytes(path)
            total += len(data)
            if total > 16 * 1024 * 1024:
                raise InputError("catalog_size", "The combined update limit is 16 MiB.")
            try:
                files.append(File.parse(folder.name, i, data, path.name))
            except InputError as exc:
                raise InputError(exc.code, f"{folder.name} file #{i}. {exc}") from exc
    return files


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise InputError("duplicate_key", "Duplicate JSON property.")
    return obj


def _object(value: object, keys: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - keys:
        raise InputError("schema", "Unexpected JSON object or property. See the targets schema.")
    return value


def _positive(value: object) -> int:
    if type(value) is not int or not 1 <= value <= MAX_ENTRIES:
        raise InputError("count", "Signature counts must be positive integers up to 32768.")
    return value


def _event(obj: dict[str, Any], key: str) -> str | None:
    if key not in obj:
        return None
    if not isinstance(obj[key], str):
        raise InputError("digest", "Event digests must be strings.")
    return normalize(obj[key])


@dataclass(frozen=True, slots=True)
class Case:
    current: dict[str, Database]
    files: list[File]
    targets: dict[str, Target]
    prefixes: tuple[tuple[str, int], ...]

    def with_files(self, extra: list[File]) -> Case:
        """Add candidates without renumbering existing files or changing the case on disk."""
        combined = list(self.files)
        seen = {(f.variable, f.digest) for f in combined}
        for item in extra:
            key = (item.variable, item.digest)
            if key in seen:
                continue
            if item.variable not in self.targets:
                raise InputError(
                    "store_target", "Use a separate store for each case and target set."
                )
            number = 1 + sum(f.variable == item.variable for f in combined)
            if number + (len(self.prefixes) if item.variable == "dbx" else 0) > MAX_UPDATES:
                raise InputError(
                    "update_limit", f"Limit each variable to {MAX_UPDATES} candidates."
                )
            combined.append(replace(item, ordinal=number))
            seen.add(key)
        if sum(f.size for f in combined) > 16 * 1024 * 1024:
            raise InputError("catalog_size", "The combined update limit is 16 MiB.")
        return replace(self, files=combined)


def load_case(root: Path, store: Path | None = None) -> Case:
    check_directory(root)
    current = load_export(root / "export")
    files = load_files(root / "updates")
    references = (
        load_export(root / "reference", reference=True) if exists(root / "reference") else {}
    )
    for name in ("PK", "dbt"):
        if name in references and references[name] != current.get(name):
            raise InputError(
                "fixed_variable",
                f"{name} differs from the reference. This variable cannot be modeled.",
            )
    data: dict[str, Any] = {}
    if exists(root / "targets.json"):
        try:
            obj = json.loads(
                read_bytes(root / "targets.json", 65536).decode("utf-8-sig"),
                object_pairs_hook=_unique,
            )
        except (ValueError, RecursionError) as exc:
            if isinstance(exc, InputError):
                raise
            raise InputError("json", "Invalid UTF-8 JSON in targets.json.") from exc
        doc = _object(obj, {"version", "targets"})
        if type(doc.get("version")) is not int or doc["version"] != 1:
            raise InputError("version", "Use integer version 1 in targets.json.")
        data = _object(doc.get("targets"), set(MUTABLE))
        if not data:
            raise InputError("no_target", "Include at least one target in targets.json.")
    targets = {}
    prefixes = []
    for name in MUTABLE:
        if name not in references and name not in data:
            if any(f.variable == name for f in files):
                raise InputError(
                    "no_target", f"Supply a reference or targets.json entry for {name}."
                )
            continue
        if name not in current:
            raise InputError("missing_export", f"Missing {name} in export.")
        settings = _object(
            data.get(name, {}), {"expected", "observed", "lists", "preview", "prefixes"}
        )
        if "preview" in settings and (
            name != "KEK"
            or settings != {"preview": True}
            or settings["preview"] is not True
            or name in references
        ):
            raise InputError(
                "preview", "Preview is exclusive to a single KEK update without a KEK target."
            )
        layout = None
        if "lists" in settings:
            counts = settings["lists"]
            if not isinstance(counts, list) or not 1 <= len(counts) <= MAX_LISTS:
                raise InputError("layout", "Expected a nonempty array of list counts.")
            layout = tuple(_positive(i) for i in counts)
            if sum(layout) > MAX_ENTRIES:
                raise InputError("layout", "Too many total entries.")
        if "prefixes" in settings:
            hints = settings["prefixes"]
            if name != "dbx" or not isinstance(hints, list) or not 1 <= len(hints) <= 8:
                raise InputError(
                    "prefix", "Use one to eight explicit prefix hypotheses for dbx only."
                )
            for hint in hints:
                item = _object(hint, {"source_sha256", "entries"})
                digest = item.get("source_sha256")
                if not isinstance(digest, str) or not re.fullmatch("[0-9a-fA-F]{64}", digest):
                    raise InputError(
                        "prefix", "Each prefix needs the full SHA-256 of a source file."
                    )
                prefixes.append((digest.lower(), _positive(item.get("entries"))))
        target = Target(
            _event(settings, "expected"),
            _event(settings, "observed"),
            references[name].raw if name in references else None,
            layout,
            settings.get("preview", False),
        )
        if not target.preview and target.reference is None and target.expected is None:
            raise InputError("no_target", f"Missing expected event or reference for {name}.")
        target.check(name, current[name])
        targets[name] = target
    if not targets:
        raise InputError(
            "no_target", "Supply targets.json or a reference folder with KEK, db or dbx."
        )
    if len(prefixes) + sum(f.variable == "dbx" for f in files) > MAX_UPDATES:
        raise InputError(
            "update_limit", f"Keep dbx files plus proposed prefixes at or below {MAX_UPDATES}."
        )
    case = Case(current, files, targets, tuple(prefixes))
    if store is None:
        return case
    if not exists(store):
        raise InputError(
            "store_missing",
            "The --store directory is missing. Check the path or omit --store if you have no fetched files.",
        )
    check_directory(store)
    return case.with_files(load_files(store))
