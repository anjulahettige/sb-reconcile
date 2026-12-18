import io
import shutil
import sys
import zipfile
from dataclasses import replace
from hashlib import sha256

import pytest

from sb_reconcile import packages
from sb_reconcile.errors import InputError
from sb_reconcile.vendor import Source

TEXT = b"fictional payload"
# A local PA30 test vector encoding TEXT against an empty basis.
DELTA = bytes.fromhex(
    "5041333000000000000000001823188104805200160694a8754482930cf401d655b15a4058ad8c1c015200529f41dd660c1a37a6d3080f133a2d1a31ae530f"
)
SEVEN = shutil.which("7zz") or shutil.which("7z")


def package(name, data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("unrequested.bin", b"ignored")
        archive.writestr(name, data)
    return buf.getvalue()


def test_missing_and_relative_executables(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "./bin/" + name)
    with pytest.raises(InputError) as exc:
        packages.helpers(Source("", 10, ""))
    assert exc.value.code == "extractor_missing"


@pytest.mark.skipif(not SEVEN, reason="Optional 7-Zip executable is absent")
def test_bounded_nested_members(tmp_path):
    inner = package("Payload/file.bin", TEXT)
    archive = tmp_path / "source.zip"
    archive.write_bytes(package("Inner.zip", inner))
    src = Source("", 0, "", (("Inner.zip", len(inner)), ("Payload/file.bin", len(TEXT))))
    assert packages.extract(archive, src, packages.helpers(src)) == TEXT
    with pytest.raises(InputError) as exc:
        packages._member(SEVEN, archive, "Inner.zip", tmp_path / "too-large", 1)
    assert exc.value.code == "member_size"
    with pytest.raises(InputError) as exc:
        packages._member(SEVEN, archive, "*.zip", tmp_path / "no-glob", len(inner))
    assert exc.value.code == "member"
    assert not (tmp_path / "unrequested.bin").exists()


@pytest.mark.skipif(
    sys.platform != "win32" and not shutil.which("ms-delta"),
    reason="Optional ms-delta executable is absent",
)
def test_native_delta(tmp_path):
    patch = tmp_path / "patch"
    patch.write_bytes(DELTA)
    output = tmp_path / "data"
    binary = None if sys.platform == "win32" else shutil.which("ms-delta")
    packages._apply(binary, None, patch, output, len(TEXT))
    assert output.read_bytes() == TEXT


@pytest.mark.parametrize("size", [4, 5])
def test_windows_delta_preserves_binary_buffers_and_releases_memory(monkeypatch, size):
    import ctypes
    from types import SimpleNamespace
    from unittest.mock import Mock

    kernel = Mock()
    expected = b"a\x00bc"
    target = ctypes.create_string_buffer(expected)

    def data(part):
        addr = ctypes.c_void_p.from_address(ctypes.addressof(part)).value
        return ctypes.string_at(addr, part.size)

    def apply(flags, basis, patch, output):
        assert flags == 0 and not basis.editable and not patch.editable
        assert data(basis) == b"b\0c" and data(patch) == b"PA30\0x"
        result = ctypes.cast(output, kernel.ApplyDeltaB.argtypes[-1]).contents
        result.size = len(expected)
        result.data = ctypes.addressof(target)
        return True

    kernel.ApplyDeltaB.side_effect = apply
    dll = Mock(return_value=kernel)
    monkeypatch.setattr(packages, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(ctypes, "WinDLL", dll, raising=False)
    args = (b"b\0c", b"PA30\0x", size)
    if size == 4:
        assert packages._windows_delta(*args) == expected
    else:
        with pytest.raises(InputError, match="length"):
            packages._windows_delta(*args)
    dll.assert_called_once_with("msdelta.dll", winmode=0x800)
    kernel.DeltaFree.assert_called_once_with(ctypes.addressof(target))


def test_unsupported_delta_format(tmp_path):
    patch = tmp_path / "patch"
    patch.write_bytes(b"other")
    with pytest.raises(InputError) as exc:
        packages._apply(None, None, patch, tmp_path / "output", 10)
    assert exc.value.code == "delta_format"


@pytest.mark.parametrize("corruption", ["seed", "layer", "member", "unsupported", None])
def test_pinned_delta_chain(tmp_path, monkeypatch, corruption):
    def member(binary, archive, name, output, size):
        assert binary == "test"
        output.write_bytes(
            {"nested": b"!" if corruption == "layer" else b"zip", "delta": DELTA}[name]
        )

    def apply(binary, basis, patch, path, size):
        assert basis.read_bytes() == b"base" and patch.read_bytes() == DELTA
        assert size == len(TEXT)
        path.write_bytes(b"wrong" if corruption == "member" else TEXT)

    monkeypatch.setattr(packages, "_member", member)
    monkeypatch.setattr(packages, "_apply", apply)
    step = (
        "bad" if corruption == "unsupported" else "PA30",
        "delta",
        len(TEXT),
        sha256(TEXT).hexdigest(),
    )
    src = Source(
        "", 1, "", (("nested", 3),), (step,), basis=Source("", 4, sha256(b"base").hexdigest())
    )
    (tmp_path / "basis.bin").write_bytes(b"fake" if corruption == "seed" else b"base")
    if corruption:
        with pytest.raises(InputError) as exc:
            packages.extract(tmp_path / "file", src, ("test", "fake"))
        assert (
            exc.value.code
            == {
                "layer": "member_size",
                "seed": "basis_hash",
                "member": "delta_hash",
                "unsupported": "delta_format",
            }[corruption]
        )
        return
    assert packages.extract(tmp_path / "file", src, ("test", "fake")) == TEXT
    single = replace(
        src,
        members=(),
        chain=(("RAW", "delta", len(DELTA), sha256(DELTA).hexdigest()),),
        basis=None,
    )
    assert packages.extract(tmp_path / "file", single, ("test", None)) == DELTA
