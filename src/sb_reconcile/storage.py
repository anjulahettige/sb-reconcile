"""Operator-selected directories and exclusive writes for new public files."""

from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
import sys
from contextlib import suppress
from pathlib import Path

from .errors import InputError
from .inputs import check_directory, exists


def separate(folder: Path, *others: Path | None) -> None:
    """Prevent source, cache and output trees from containing each other."""
    try:
        resolved = folder.resolve()
        paths = [other.resolve() for other in others if other is not None]
    except RuntimeError as exc:
        raise InputError("directory", "Choose a directory without links.") from exc
    for path in paths:
        if path.is_relative_to(resolved) or resolved.is_relative_to(path):
            raise InputError(
                "overlap", "Choose separate case, store, cache and output directories."
            )


def directory(path: Path, *, create: bool = False) -> Path:
    """Reject redirected destinations, including junctions on older Windows versions."""
    if ".." in path.parts:
        raise InputError("directory", "Give a destination path without parent traversal.")
    if not exists(path) and not create:
        raise InputError("directory", "Supply an existing mounted directory.")
    for parent in reversed(path.absolute().parents):
        # macOS exposes standard temporary paths through system-managed aliases.
        if sys.platform == "darwin" and str(parent) in ("/tmp", "/var", "/etc"):
            continue
        check_directory(parent)
    if create and not exists(path):
        path.mkdir(mode=0o700)
    check_directory(path)
    return path.resolve(strict=True)


def space(path: Path, size: int) -> None:
    if shutil.disk_usage(path).free < size:
        raise InputError(
            "space", f"At least {size:,} free bytes are needed on the selected volume."
        )


def _windows_filesystem(path: Path) -> str:
    if sys.platform != "win32":
        return ""
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32.dll", winmode=0x800)
    root = ctypes.create_unicode_buffer(32768)
    name = ctypes.create_unicode_buffer(256)
    kernel.GetVolumePathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    kernel.GetVolumePathNameW.restype = wintypes.BOOL
    kernel.GetVolumeInformationW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    kernel.GetVolumeInformationW.restype = wintypes.BOOL
    if kernel.GetVolumePathNameW(str(path), root, len(root)) and kernel.GetVolumeInformationW(
        root.value, None, 0, None, None, None, name, len(name)
    ):
        return name.value
    return ""


def _linux_filesystem(path: Path) -> str:
    if sys.platform != "linux":
        return ""
    device = path.stat().st_dev
    identifier = f"{os.major(device)}:{os.minor(device)}".encode("ascii")
    with Path("/proc/self/mountinfo").open("rb") as mounts:
        for row in mounts.read(2 << 20).splitlines():
            left, _, right = row.partition(b" - ")
            if left.split()[2:3] == [identifier] and right:
                return right.partition(b" ")[0].decode("ascii", "ignore")
    return ""


def _mac_filesystem(path: Path) -> str:
    if sys.platform != "darwin":
        return ""
    root = next(p for p in (path, *path.parents) if p.is_mount() or p.parent == p)
    result = subprocess.run(
        ["/usr/sbin/diskutil", "info", "-plist", str(root)],
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=5,
        env={"PATH": "/usr/bin:/usr/sbin:/bin:/sbin"},
    )
    return str(plistlib.loads(result.stdout).get("FilesystemName", ""))


def filesystem(path: Path) -> str:
    """Classify the filesystem without inferring removability or firmware compatibility."""
    probes = {"darwin": _mac_filesystem, "linux": _linux_filesystem, "win32": _windows_filesystem}
    probe = probes.get(sys.platform)
    if probe is None:
        return "unknown"
    try:
        name = probe(path).lower()
    except (OSError, ValueError, subprocess.SubprocessError, plistlib.InvalidFileException):
        return "unknown"
    if name in {"fat32", "ms-dos fat32"}:
        return "FAT32"
    if name in {"fat", "vfat", "msdos", "ms-dos", "ms-dos fat16", "ms-dos fat12"}:
        return "FAT"
    if name == "exfat":
        return "exFAT"
    return "other" if name else "unknown"


def write_new(path: Path, data: bytes) -> None:
    """Create a regular file exclusively and flush it before reporting success."""
    check_directory(path.parent)
    parent: int | None = None
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    if sys.platform != "win32" and os.open in os.supports_dir_fd:
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    name = path if parent is None else Path(path.name)
    try:
        try:
            fd = os.open(name, flags, 0o600, dir_fd=parent)
        except FileExistsError as exc:
            raise InputError(
                "exists", "An output already exists. Choose a fresh destination."
            ) from exc
        opened = os.fstat(fd)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        except (OSError, KeyboardInterrupt):
            # A failed flush must not poison a resumable cache or candidate store.
            with suppress(OSError):
                if os.path.samestat(opened, os.stat(name, dir_fd=parent, follow_symlinks=False)):
                    os.unlink(name, dir_fd=parent)
            raise
    finally:
        if parent is not None:
            os.close(parent)
