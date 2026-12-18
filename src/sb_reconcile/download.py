"""Explicit downloads of pinned public files, with optional verified chunk caching."""

from __future__ import annotations

import http.client
import os
import ssl
import stat
import tempfile
import time
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .errors import InputError
from .inputs import read_bytes
from .storage import space, write_new
from .vendor import Source

CHUNK = 32 * 1024 * 1024
BLOCK = 256 * 1024
HOSTS = {
    "raw.githubusercontent.com": "/microsoft/secureboot_objects/",
    "catalog.s.download.windowsupdate.com": "/d/msdownload/update/software/secu/",
    "software-download.microsoft.com": "/download/db/",
}


def _address(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    decoded = unquote(parts.path)
    if (
        parts.scheme != "https"
        or parts.netloc not in HOSTS
        or not parts.path.startswith(HOSTS[parts.netloc])
        or parts.query
        or parts.fragment
        or any(segment in (".", "..") for segment in decoded.split("/"))
        or any(ch in decoded for ch in ("%", "\\", "?", "#"))
        or any(ord(ch) < 32 for ch in url + decoded)
    ):
        raise InputError("source_url", "Invalid catalog source address.")
    return parts.netloc, parts.path


def _request(source: Source, offset: int, size: int) -> bytes:
    host, path = _address(source.url)
    headers = {"Accept-Encoding": "identity", "User-Agent": "SB-Reconcile"}
    end = offset + size - 1
    ranged = source.size != size
    if ranged:
        headers["Range"] = f"bytes={offset}-{end}"
    connection = http.client.HTTPSConnection(host, timeout=30)
    deadline = time.monotonic() + 900
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        if response.status in (408, 429, 500, 502, 503, 504):
            raise OSError("Temporary download failure")
        if response.status in (404, 410):
            raise InputError(
                "source_unavailable",
                f"The publisher returned HTTP {response.status}. Supply the original file with --offline.",
            )
        if response.status != (206 if ranged else 200):
            raise InputError(
                "source_http",
                f"Unexpected HTTP {response.status}. Use a matching local file with --offline.",
            )
        expected = f"bytes {offset}-{end}/{source.size}" if ranged else None
        if (
            response.getheader("Content-Range") != expected
            or response.getheader("Content-Length") not in (None, str(size))
            or response.getheader("Content-Encoding") not in (None, "identity")
        ):
            raise InputError("source_headers", "Unexpected download length, range or encoding.")
        data = bytearray()
        while len(data) <= size:
            if time.monotonic() > deadline:
                raise TimeoutError
            block = response.read1(min(BLOCK, size + 1 - len(data)))
            if not block:
                break
            data.extend(block)
        if len(data) < size:
            raise OSError("Short response")
        if len(data) != size:
            raise InputError("source_length", "The download exceeded its pinned size.")
        return bytes(data)
    finally:
        connection.close()


def _retrieve(source: Source, offset: int, size: int) -> bytes:
    for attempt in range(3):
        try:
            return _request(source, offset, size)
        except ssl.SSLCertVerificationError as exc:
            raise InputError(
                "tls", "Cannot authenticate the publisher's HTTPS certificate."
            ) from exc
        except (OSError, http.client.HTTPException) as exc:
            if attempt == 2:
                raise InputError(
                    "download", "Download interrupted. Retry with --cache or use --offline."
                ) from exc
            time.sleep(2**attempt)
    raise AssertionError("Unreachable download state")


def _cache_size(path: Path) -> int:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return 0
    if (
        not stat.S_ISREG(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise InputError(
            "cache_entry",
            "A cache entry is a link or a non-regular file. Choose a clean, private cache.",
        )
    return info.st_size


def uncached_bytes(source: Source, cache: Path) -> int:
    pins = source.chunks or (source.digest,)
    missing = 0
    for i, pin in enumerate(pins):
        size = min(CHUNK, source.size - i * CHUNK)
        if _cache_size(cache / f"{pin}.part") != size:
            missing += size
    return missing


def _cached(path: Path, size: int, pin: str) -> bytes | None:
    if _cache_size(path) != size:
        return None
    try:
        data = read_bytes(path, size)
    except InputError as exc:
        if exc.code == "file_size":
            return None
        raise
    if len(data) == size and sha256(data).hexdigest() == pin:
        return data
    return None


def _cache_verified(path: Path, data: bytes) -> None:
    """Publish a complete verified range, replacing a damaged cache entry atomically."""
    space(path.parent, len(data))
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".range-") as scratch:
        pending = Path(scratch) / "pending"
        write_new(pending, data)
        os.replace(pending, path)


def download(
    source: Source, output: Path, *, cache: Path | None, progress: Callable[[str], None]
) -> None:
    """Copy verified ranges into private scratch space before any archive parser runs."""
    pins = source.chunks or (source.digest,)
    if len(pins) != (source.size + CHUNK - 1) // CHUNK:
        raise InputError("source_metadata", "The catalog has incomplete range information.")
    digest = sha256()
    with output.open("xb") as stream:
        for index, pin in enumerate(pins):
            offset = index * CHUNK
            size = min(CHUNK, source.size - offset)
            location = cache / f"{pin}.part" if cache else None
            data = _cached(location, size, pin) if location is not None else None
            cached = data is not None
            if data is None:
                data = _retrieve(source, offset, size)
                if len(data) != size or sha256(data).hexdigest() != pin:
                    raise InputError(
                        "source_hash", "Downloaded bytes failed a pinned SHA-256 check."
                    )
                if location is not None:
                    _cache_verified(location, data)
            stream.write(data)
            digest.update(data)
            if len(pins) > 1:
                progress(f"{'Reused' if cached else 'Verified'} range {index + 1}/{len(pins)}")
    if digest.hexdigest() != source.digest:
        raise InputError("source_hash", "The complete file failed its pinned SHA-256 check.")
