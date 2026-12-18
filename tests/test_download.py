import io
import ssl
from dataclasses import replace
from hashlib import sha256
from typing import ClassVar

import pytest

from sb_reconcile import download
from sb_reconcile.errors import InputError
from sb_reconcile.vendor import Source


def digest(data):
    return sha256(data).hexdigest()


def source(b):
    return Source(
        "https://raw.githubusercontent.com/microsoft/secureboot_objects/demo", len(b), digest(b)
    )


@pytest.fixture
def server(monkeypatch):
    class Server:
        log: ClassVar[list] = []
        queue: ClassVar[list] = []

        def __init__(self, host, timeout):
            assert host == "raw.githubusercontent.com" and timeout > 0

        def request(self, method, path, headers):
            assert method == "GET" and path == "/microsoft/secureboot_objects/demo"
            assert headers.keys() <= {"Range", "Accept-Encoding", "User-Agent"}
            Server.log.append(headers.get("Range"))

        def getresponse(self):
            response = Server.queue.pop(0)
            if isinstance(response, Exception):
                raise response
            return response

        def close(self):
            Server.log.append("closed")

    monkeypatch.setattr(download.http.client, "HTTPSConnection", Server)
    monkeypatch.setattr(download.time, "sleep", lambda _: None)
    return Server


class Response(io.BytesIO):
    def __init__(self, body=b"", status=200, **headers):
        super().__init__(body)
        self.status = status
        self.getheader = headers.get


@pytest.mark.parametrize(
    "url",
    [
        "http://raw.githubusercontent.com/microsoft/secureboot_objects/a",
        "https://raw.githubusercontent.com.attacker.invalid/microsoft/secureboot_objects/a",
        "https://raw.githubusercontent.com:444/microsoft/secureboot_objects/a",
        "https://someone@software-download.microsoft.com/download/db/file",
        "https://software-download.microsoft.com/download/db/../file",
        "https://software-download.microsoft.com/download/db/%2e%2e/file",
        "https://software-download.microsoft.com/download/db/%252e%252e/file",
        "https://raw.githubusercontent.com/other/name",
        "file:///escape",
        "https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/a?redirect=x",
    ],
)
def test_unapproved_destinations_never_contacted(url, server):
    with pytest.raises(InputError) as exc:
        download._request(replace(source(b"yes"), url=url), 0, 3)
    assert exc.value.code == "source_url" and not server.log


@pytest.mark.parametrize(
    "response,code",
    [
        (Response(status=301, Location="file:///tmp/escape"), "source_http"),
        (Response(status=403), "source_http"),
        (Response(status=404), "source_unavailable"),
        (Response(status=410), "source_unavailable"),
        (Response(status=206), "source_http"),
        (Response(**{"Content-Length": "1000"}), "source_headers"),
        (Response(**{"Content-Encoding": "gzip"}), "source_headers"),
        (Response(b"toolong"), "source_length"),
        (Response(b"BAD"), "source_hash"),
        (ssl.SSLCertVerificationError(), "tls"),
    ],
)
def test_download_protections(response, code, server, tmp_path):
    server.queue.append(response)
    with pytest.raises(InputError) as exc:
        download.download(source(b"foo"), tmp_path / "out", cache=None, progress=print)
    assert exc.value.code == code and server.log == [None, "closed"]


def test_verify_resume_and_hit(server, tmp_path, monkeypatch):
    data = b"abcdefg"
    item = replace(source(data), chunks=(digest(b"abcd"), digest(b"efg")))
    monkeypatch.setattr(download, "CHUNK", 4)
    cache = tmp_path / "cache"
    cache.mkdir()

    def partial(buf, start, end):
        return Response(buf, 206, **{"Content-Range": f"bytes {start}-{end}/7"})

    server.queue.extend(
        [partial(b"abcd", 0, 3), TimeoutError(), partial(b"ef", 4, 6), Response(status=503)]
    )
    with pytest.raises(InputError) as exc:
        download.download(item, tmp_path / "x", cache=cache, progress=print)
    assert exc.value.code == "download"
    assert len(list(cache.iterdir())) == 1
    server.queue.append(partial(b"efg", 4, 6))
    download.download(item, tmp_path / "resumed", cache=cache, progress=print)
    assert server.log[::2] == ["bytes=0-3", *(["bytes=4-6"] * 4)]
    assert (tmp_path / "resumed").read_bytes() == data
    download.download(item, tmp_path / "no-contact", cache=cache, progress=print)
    with pytest.raises(InputError, match="complete file"):
        download.download(
            replace(item, digest="a" * 64), tmp_path / "badfinal", cache=cache, progress=print
        )
    stale = cache / (digest(b"abcd") + ".part")
    stale.write_bytes(b"x")
    server.queue.append(partial(b"abcd", 0, 3))
    download.download(item, tmp_path / "corrupt", cache=cache, progress=print)
    assert (tmp_path / "corrupt").read_bytes() == data
    assert server.log[-2] == "bytes=0-3"
    assert stale.read_bytes() == b"abcd"
    download.download(item, tmp_path / "repaired", cache=cache, progress=print)


def test_cache_size_preflight_and_directory_rejection(server, tmp_path):
    item = source(b"hello")
    target = tmp_path / (item.digest + ".part")
    assert download.uncached_bytes(item, tmp_path) == 5
    target.write_bytes(b"he")
    assert download.uncached_bytes(item, tmp_path) == 5
    target.write_bytes(b"hello")
    assert download.uncached_bytes(item, tmp_path) == 0
    target.unlink()
    target.mkdir()
    with pytest.raises(InputError) as exc:
        download.uncached_bytes(item, tmp_path)
    assert exc.value.code == "cache_entry"
    with pytest.raises(InputError) as exc:
        download.download(item, tmp_path / "out", cache=tmp_path, progress=print)
    assert exc.value.code == "cache_entry" and not server.log and target.is_dir()


def test_range_confusion(server):
    server.queue.extend([Response(b"ab", 206, **{"Content-Range": "bytes 0-1/4"}), Response(b"ab")])
    for code in ("source_headers", "source_http"):
        with pytest.raises(InputError) as e:
            download._retrieve(source(b"abcd"), 2, 2)
        assert e.value.code == code


def test_abort_deadline_and_invalid_metadata(server, tmp_path, monkeypatch):
    server.queue.extend(Response(b"abc") for _ in range(3))
    clock = iter([0, 1000, 1001, 2000, 2001, 3000])
    monkeypatch.setattr(download.time, "monotonic", lambda: next(clock))
    with pytest.raises(InputError) as exc:
        download._retrieve(source(b"abc"), 0, 3)
    assert exc.value.code == "download"
    broken = replace(source(b"x"), chunks=("a" * 64, "c" * 64))
    with pytest.raises(InputError) as exc:
        download.download(broken, tmp_path / "x", cache=None, progress=print)
    assert exc.value.code == "source_metadata"
