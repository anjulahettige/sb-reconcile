"""Fictional records and ephemeral OpenSSL fixtures. No machine exports."""

import json
import struct
import subprocess
from hashlib import sha256
from importlib.resources import files
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sb_reconcile.cli import main
from sb_reconcile.efi import GLOBAL, PKCS7, SECURITY, SHA256, X509, decode
from sb_reconcile.model import Update
from sb_reconcile.verify import openssl_binary


def hashes(*values: int, owner: int = 0) -> bytes:
    return struct.pack("<16sIII", SHA256, 28 + 48 * len(values), 0, 48) + b"".join(
        bytes([owner]) * 16 + n.to_bytes(32, "big") for n in values
    )


def x509(der: bytes) -> bytes:
    return struct.pack("<16sIII", X509, 44 + len(der), 0, 16 + len(der)) + bytes(16) + der


def update(data: bytes) -> Update:
    return Update(sha256(data).hexdigest(), decode(data))


def targets(path: Path, **settings) -> None:
    (path / "targets.json").write_text(
        json.dumps({"version": 1, "targets": settings}), encoding="utf-8"
    )


def schema(kind):
    return json.loads(
        files("sb_reconcile").joinpath(kind + ".schema.json").read_text(encoding="utf-8")
    )


@pytest.fixture
def call(capsys):
    validator = Draft202012Validator(schema("report"))

    def invoke(*argv, exit_code=0):
        assert main([*(str(v) for v in argv), "--json"]) == exit_code
        output = capsys.readouterr()
        assert not output.err
        data = json.loads(output.out)
        validator.validate(data)
        return data

    return invoke


@pytest.fixture
def case(tmp_path):
    (tmp_path / "export").mkdir()
    (tmp_path / "export" / "dbx").write_bytes(hashes(1, 2))
    (tmp_path / "updates" / "dbx").mkdir(parents=True)
    return tmp_path


def command(*args, content=b""):
    return subprocess.run(
        [openssl_binary(), *args], input=content, capture_output=True, check=True, timeout=20
    ).stdout


@pytest.fixture(scope="session")
def certificates(tmp_path_factory):
    root = tmp_path_factory.mktemp("synthetic-certs")
    certs = []
    for i in range(2):
        key, cert = root / f"{i}.key", root / f"{i}.crt"
        command(
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            f"/CN=Test {i}",
            "-keyout",
            key,
            "-out",
            cert,
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        )
        der = command("x509", "-in", cert, "-outform", "DER")
        certs.append((key, cert, der))
    return certs


def signed(payload, identity, name="dbx", *, embedded=False):
    """Sign in a throwaway test trust domain using a separately encoded Auth2 structure."""
    key, cert, _ = identity
    stamp = bytes.fromhex("e8070101000000000000000000000000")
    body = (
        name.encode("utf-16-le")
        + (GLOBAL if name == "KEK" else SECURITY)
        + b"\x67\x00\x00\x00"
        + stamp
        + payload
    )
    cms = command(
        "cms",
        "-sign",
        "-binary",
        "-nosmimecap",
        "-md",
        "sha256",
        "-outform",
        "DER",
        "-signer",
        cert,
        "-inkey",
        key,
        *(["-nodetach"] if embedded else []),
        content=body,
    )
    return stamp + struct.pack("<IHH16s", 24 + len(cms), 512, 3825, PKCS7) + cms + payload


@pytest.fixture
def signed_case(case, certificates):
    (case / "export" / "KEK").write_bytes(x509(certificates[0][2]))
    (case / "updates" / "dbx" / "example.bin").write_bytes(signed(hashes(2, 3, 4), certificates[0]))
    (case / "reference").mkdir()
    (case / "reference" / "dbx").write_bytes(hashes(1, 2) + hashes(3, 4))
    return case
