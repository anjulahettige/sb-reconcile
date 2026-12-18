import ctypes
import os
import plistlib
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from sb_reconcile import storage
from sb_reconcile.errors import InputError


@pytest.mark.parametrize(
    "name,expected",
    [
        ("MS-DOS FAT32", "FAT32"),
        ("FAT32", "FAT32"),
        ("MS-DOS FAT16", "FAT"),
        ("exfat", "exFAT"),
        ("APFS", "other"),
        ("", "unknown"),
    ],
)
def test_mac_filesystem_with_minimal_metadata(tmp_path, monkeypatch, name, expected):
    monkeypatch.setattr(storage, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(type(tmp_path), "is_mount", lambda path: path == tmp_path, raising=False)
    output = SimpleNamespace(stdout=plistlib.dumps({"FilesystemName": name, "Other": "private"}))
    command = Mock(return_value=output)
    monkeypatch.setattr(storage.subprocess, "run", command)
    assert storage.filesystem(tmp_path) == expected
    assert command.call_args.args[0][:3] == ["/usr/sbin/diskutil", "info", "-plist"]
    command.side_effect = OSError()
    assert storage.filesystem(tmp_path) == "unknown"


def test_linux_mounts_are_selected_by_device(tmp_path, monkeypatch):
    import io
    from pathlib import Path

    monkeypatch.setattr(storage, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(os, "major", lambda d: 8, raising=False)
    monkeypatch.setattr(os, "minor", lambda d: 1, raising=False)
    raw = (
        b"31 32 8:12 / /tmp rw - ext4 /dev/example rw\n32 34 8:1 / /mnt rw - vfat /dev/example rw\n"
    )

    def open_file(p, mode):
        assert p == Path("/proc/self/mountinfo") and mode == "rb"
        return io.BytesIO(raw)

    monkeypatch.setattr(Path, "open", open_file)
    assert storage.filesystem(tmp_path) == "FAT"


def test_windows_volume_probe(tmp_path, monkeypatch):
    from ctypes import wintypes

    kernel = Mock()

    def mountpoint(path, root, size):
        assert path == str(tmp_path) and size == len(root)
        root.value = "E:\\"
        return True

    def info(path, volume, size, serial, maximum, flags, name, length):
        assert path == "E:\\" and length == len(name)
        assert volume is serial is maximum is flags is None and size == 0
        name.value = "exFAT"
        return True

    kernel.GetVolumePathNameW.side_effect = mountpoint
    kernel.GetVolumeInformationW.side_effect = info
    monkeypatch.setattr(storage, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(ctypes, "WinDLL", Mock(return_value=kernel), raising=False)
    assert storage.filesystem(tmp_path) == "exFAT"
    assert kernel.GetVolumeInformationW.restype is wintypes.BOOL
    kernel.GetVolumePathNameW.side_effect = lambda *a: False
    assert storage.filesystem(tmp_path) == "unknown"


def test_unavailable_space_and_traversal(tmp_path, monkeypatch):
    monkeypatch.setattr(storage.shutil, "disk_usage", lambda _: SimpleNamespace(free=5))
    with pytest.raises(InputError) as e:
        storage.space(tmp_path, 10)
    assert e.value.code == "space"
    with pytest.raises(InputError) as e:
        storage.directory(tmp_path / "x" / "..")
    assert e.value.code == "directory"
