"""Build a public certificate fingerprint index from a pinned Microsoft publisher archive."""

from __future__ import annotations

import argparse
import json
import re
import ssl
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

from sb_reconcile.efi import split_update
from sb_reconcile.errors import InputError
from sb_reconcile.verify import normalized_cms, openssl_binary, run_openssl, verify_update


def signers(binary: str, signature: bytes) -> list[bytes]:
    result = run_openssl(
        [binary, "pkcs7", "-inform", "DER", "-print_certs"], normalized_cms(signature)
    )
    result.check_returncode()
    return [
        ssl.PEM_cert_to_DER_cert(cert.decode("ascii"))
        for cert in re.findall(
            b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            result.stdout,
            flags=re.DOTALL,
        )
    ]


def index(archive: ZipFile, revision: str, anchor: str) -> dict[str, list[str | int]]:
    """Retain direct signers of single-certificate KEK 2023 appends in the OEM map."""
    prefix = f"secureboot_objects-{revision}/"
    folder = prefix + "PostSignedObjects/KEK/"
    allow = archive.read(
        prefix + "PreSignedObjects/KEK/Certificates/microsoft corporation kek 2k ca 2023.der"
    )
    if sha256(allow).hexdigest() != anchor:
        raise ValueError("The publisher snapshot contains an unexpected KEK 2023 certificate.")
    publisher = json.loads(archive.read(folder + "kek_update_map.json"))
    binary = openssl_binary()
    entries: dict[str, list[str | int]] = {}
    for row in publisher.values():
        path = row["KEKUpdate"]
        raw = archive.read(folder + path)
        try:
            envelope = split_update(raw)
            if envelope.database.counts != (1,) or envelope.database.certificates() != (allow,):
                continue
            certs = signers(binary, envelope.signature)
        except InputError as exc:
            if exc.code != "cms_format":
                raise
            continue
        for cert in certs:
            try:
                verify_update(binary, envelope, "KEK", (cert,), historical=True)
            except InputError as exc:
                if exc.code not in {"signature_failed", "certificate_dates", "historical_window"}:
                    raise
                continue
            fingerprint = sha256(cert).hexdigest()
            if fingerprint in entries:
                raise ValueError("Multiple mapped releases for the same platform certificate.")
            entries[fingerprint] = [path, len(raw), sha256(raw).hexdigest()]
    return entries


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1] / "src" / "sb_reconcile"
    metadata = json.loads((root / "releases.json").read_bytes())
    revision = metadata["revision"]
    with ZipFile(args.archive) as archive:
        entries = index(archive, revision, metadata["anchors"]["2023"])
    if not entries:
        raise ValueError("No compatible KEK updates in archive.")
    rows = [f"    {json.dumps(k)}: {json.dumps(entries[k])}" for k in sorted(entries)]
    (root / "kek-index.json").write_text(
        '{\n  "revision": '
        + json.dumps(revision)
        + ',\n  "signers": {\n'
        + ",\n".join(rows)
        + "\n  }\n}\n",
        encoding="ascii",
        newline="\n",
    )
    print(f"Indexed {len(entries)} verified platform certificates.")


if __name__ == "__main__":
    main()
