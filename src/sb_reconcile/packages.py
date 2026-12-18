"""Extract only fixed, pinned cabinet and WIM members in private scratch space."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from threading import Timer

from .errors import InputError
from .inputs import read_bytes
from .vendor import Source

MAX_DELTA = 8 * 1024 * 1024


def _program(*choices: str) -> str:
    for name in choices:
        program = shutil.which(name + ".exe" if os.name == "nt" else name)
        if program is not None and Path(program).is_absolute():
            return program
    raise InputError(
        "extractor_missing", f"Install {' or '.join(choices)} on a trusted absolute PATH."
    )


def helpers(source: Source) -> tuple[str, str | None]:
    archive = _program("7zz", "7z")
    delta = _program("ms-delta") if source.chain and sys.platform != "win32" else None
    return archive, delta


def _environment() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k.upper() in ("SYSTEMROOT", "PATH", "WINDIR")}


def _member(binary: str, archive: Path, member: str, output: Path, limit: int) -> None:
    """Pipe one literal member to a fixed path without unpacking archive filenames."""
    args = [binary, "x", "-bd", "-so", "-spd", "-y", "--", str(archive), str(Path(member))]
    size = 0
    with (
        output.open("xb") as out,
        subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_environment(),
            cwd=output.parent,
        ) as process,
    ):
        assert process.stdout is not None
        timer = Timer(600, process.kill)
        timer.start()
        try:
            while block := process.stdout.read(1024 * 1024):
                size += len(block)
                if size > limit:
                    raise InputError("member_size", "Archive member exceeds its extraction limit.")
                out.write(block)
            if process.wait() or not size:
                raise InputError("member", "7-Zip could not extract the pinned package member.")
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()


def _windows_delta(basis: bytes, patch: bytes, size: int) -> bytes:
    """Use the Windows system copy of MSDelta for pinned PA30 inputs."""
    import ctypes

    class Input(ctypes.Structure):
        _fields_ = [
            ("data", ctypes.c_char_p),
            ("size", ctypes.c_size_t),
            ("editable", ctypes.c_int),
        ]

    class Output(ctypes.Structure):
        _fields_ = [("data", ctypes.c_void_p), ("size", ctypes.c_size_t)]

    if sys.platform != "win32":
        raise InputError("delta", "MSDelta requires Windows.")
    library = ctypes.WinDLL("msdelta.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    library.ApplyDeltaB.argtypes = [ctypes.c_int64, Input, Input, ctypes.POINTER(Output)]
    library.ApplyDeltaB.restype = ctypes.c_int
    library.DeltaFree.argtypes = [ctypes.c_void_p]
    library.DeltaFree.restype = ctypes.c_int
    output = Output()
    if not library.ApplyDeltaB(
        0, Input(basis, len(basis), 0), Input(patch, len(patch), 0), ctypes.byref(output)
    ):
        raise InputError("delta", "Windows MSDelta could not reconstruct a PA30 member.")
    try:
        if not output.data or output.size != size:
            raise InputError("delta_size", "Unexpected MSDelta result length.")
        return ctypes.string_at(output.data, size)
    finally:
        library.DeltaFree(output.data)


def _apply(binary: str | None, basis: Path | None, patch: Path, output: Path, size: int) -> None:
    data = read_bytes(patch, MAX_DELTA)
    if data[:4] != b"PA30":
        raise InputError("delta_format", "Expected a PA30 member from the pinned archive.")
    if binary is None:
        output.write_bytes(
            _windows_delta(read_bytes(basis, MAX_DELTA) if basis else b"", data, size)
        )
        return
    args = [
        binary,
        "apply",
        "--format",
        "pa30",
        "--delta",
        str(patch),
        "--output",
        str(output),
        "--max-input-bytes",
        str(MAX_DELTA),
        "--max-output-bytes",
        str(MAX_DELTA),
    ]
    if basis:
        args.extend(["--source", str(basis)])
    try:
        subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=90,
            cwd=output.parent,
            env=_environment(),
        )
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError, OSError) as exc:
        raise InputError("delta", "ms-delta could not reconstruct a PA30 member.") from exc


def extract(archive: Path, source: Source, programs: tuple[str, str | None]) -> bytes:
    """The caller has already authenticated the complete transport against its SHA-256."""
    seven, delta = programs
    current = archive
    root = archive.parent
    for index, (name, size) in enumerate(source.members):
        target = root / f"layer-{index}{Path(name).suffix}"
        _member(seven, current, name, target, size)
        if target.stat().st_size != size:
            raise InputError("member_size", "Archive member differs from the pinned size.")
        current = target
    if not source.chain:
        return read_bytes(current)
    basis = root / "basis.bin" if source.basis else None
    if source.basis and basis:
        seed = read_bytes(basis, source.basis.size)
        if len(seed) != source.basis.size or sha256(seed).hexdigest() != source.basis.digest:
            raise InputError(
                "basis_hash", "The pinned delta basis differs from the package manifest."
            )
    for i, (kind, member, size, expected) in enumerate(source.chain):
        part = root / f"member-{i}"
        _member(seven, current, member, part, MAX_DELTA)
        if kind == "PA30":
            result = root / f"result-{i}"
            _apply(delta, basis, part, result, size)
        elif kind == "RAW" and not i:
            result = part
        else:
            raise InputError("delta_format", "Unsupported catalog reconstruction step.")
        data = read_bytes(result, size)
        if len(data) != size or sha256(data).hexdigest() != expected:
            raise InputError(
                "delta_hash", "A reconstructed member failed its pinned SHA-256 check."
            )
        basis = result
    if basis is None:
        raise InputError("delta", "Incomplete reconstruction chain.")
    return read_bytes(basis)
