"""Offline detached CMS verification against certificates in the supplied export."""

from __future__ import annotations

import os
import shutil
import ssl
import subprocess
import tempfile
import time
from datetime import datetime
from pathlib import Path

from .efi import Envelope
from .errors import InputError

SIGNED_DATA = bytes.fromhex("06092a864886f70d010702")
DETACHED_DATA = bytes.fromhex("300b06092a864886f70d010701")
SHA256_OID = bytes.fromhex("0609608648016503040201")
CMS_ERROR = "Expected detached, single-signer SHA-256 PKCS#7 SignedData."
MAX_DATE_CHECKS = 8


def _take(data: bytes, tag: int) -> tuple[bytes, bytes]:
    """Read one definite-length DER field. OpenSSL decodes the CMS and verifies the signature."""
    if len(data) < 2 or data[0] != tag:
        raise InputError("cms_format", CMS_ERROR)
    start, size = 2, data[1]
    if size >= 128:
        length = size - 128
        if length not in (1, 2, 3) or len(data) < 2 + length or data[2] == 0:
            raise InputError("cms_format", CMS_ERROR)
        start += length
        size = int.from_bytes(data[2:start], "big")
        if size < 128:
            raise InputError("cms_format", CMS_ERROR)
    if start + size > len(data):
        raise InputError("cms_format", CMS_ERROR)
    return data[start : start + size], data[start + size :]


def _wrap(tag: int, value: bytes) -> bytes:
    size = len(value)
    width = (size.bit_length() + 7) // 8
    encoded = bytes([size]) if size < 128 else bytes([128 + width]) + size.to_bytes(width, "big")
    return bytes([tag]) + encoded + value


def _single(data: bytes, tag: int) -> bytes:
    body, remainder = _take(data, tag)
    if remainder:
        raise InputError("cms_format", CMS_ERROR)
    return body


def _sha256(identifier: bytes) -> bool:
    return identifier in (SHA256_OID, SHA256_OID + b"\x05\x00")


def normalized_cms(signature: bytes) -> bytes:
    """Accept raw SignedData and ContentInfo, rejecting embedded content and trailing bytes."""
    body = _single(signature, 0x30)
    if body.startswith(SIGNED_DATA):
        body = _single(_single(body[len(SIGNED_DATA) :], 0xA0), 0x30)
        result = signature
    else:
        result = _wrap(0x30, SIGNED_DATA + _wrap(0xA0, signature))
    version, fields = _take(body, 2)
    digests, fields = _take(fields, 0x31)
    if (
        version != b"\x01"
        or not _sha256(_single(digests, 0x30))
        or not fields.startswith(DETACHED_DATA)
    ):
        raise InputError("cms_format", CMS_ERROR)
    fields = fields[len(DETACHED_DATA) :]
    if fields.startswith(b"\xa0"):
        _, fields = _take(fields, 0xA0)
    signer = _single(_single(fields, 0x31), 0x30)
    _, signer = _take(signer, 2)
    _, signer = _take(signer, 0x30)
    algorithm, _ = _take(signer, 0x30)
    if not _sha256(algorithm):
        raise InputError("cms_format", CMS_ERROR)
    return result


def run_openssl(args: list[str], content: bytes = b"") -> subprocess.CompletedProcess[bytes]:
    environment = {
        k: v for k, v in os.environ.items() if k.upper() in ("SYSTEMROOT", "PATH", "WINDIR")
    }
    environment["OPENSSL_CONF"] = os.devnull
    try:
        return subprocess.run(
            args, input=content, capture_output=True, timeout=10, env=environment, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise InputError(
            "openssl_failure", "OpenSSL could not complete the offline check."
        ) from error


def openssl_binary() -> str:
    executable = shutil.which("openssl.exe" if os.name == "nt" else "openssl")
    if executable and Path(executable).is_absolute():
        version = run_openssl([executable, "version"])
        if version.returncode == 0 and version.stdout.startswith(b"OpenSSL 3."):
            return executable
    raise InputError(
        "openssl_missing", "Install OpenSSL 3 on a trusted absolute PATH to analyze updates."
    )


def _historical_window(
    args: list[str], cms: bytes, payload: bytes, signer: Path
) -> tuple[int, int]:
    """Authenticate the signer before consulting its certificate dates."""
    probe = run_openssl([*args, "-no_check_time", "-signer", str(signer)], cms)
    if probe.returncode or probe.stdout != payload:
        raise InputError("signature_failed", "Cannot authenticate the historical update.")
    dates = run_openssl(
        [args[0], "x509", "-noout", "-dates", "-dateopt", "iso_8601", "-in", str(signer)]
    )
    try:
        before, after = dates.stdout.decode("ascii").splitlines()
        if (
            dates.returncode
            or not before.startswith("notBefore=")
            or not after.startswith("notAfter=")
        ):
            raise ValueError
        start, end = (datetime.fromisoformat(line.partition("=")[2]) for line in (before, after))
        if start.tzinfo is None or end.tzinfo is None:
            raise ValueError
        lower, upper = int(start.timestamp()), min(int(end.timestamp()) - 1, int(time.time()))
        if lower > upper:
            raise ValueError
        return lower, upper
    except (ValueError, OverflowError, OSError) as exc:
        raise InputError(
            "certificate_dates", "Cannot establish a past signer validity window."
        ) from exc


def _verify_historical(args: list[str], cms: bytes, payload: bytes, signer: Path) -> None:
    """Require normal chain validation at a past point shared by the signer and issuers."""
    lower, upper = _historical_window(args, cms, payload, signer)
    for _ in range(MAX_DATE_CHECKS):
        if lower > upper:
            break
        moment = (lower + upper) // 2
        result = run_openssl([*args, "-attime", str(moment)], cms)
        if result.returncode == 0 and result.stdout == payload:
            return
        message = result.stderr.lower()
        if b"certificate has expired" in message:
            upper = moment - 1
        elif b"not yet valid" in message:
            lower = moment + 1
        else:
            break
    raise InputError(
        "historical_window",
        "The signature passed the initial check. The chain did not validate at the sampled past dates.",
    )


def verify_update(
    openssl: str, envelope: Envelope, variable: str, anchors: tuple[bytes, ...], *, historical: bool
) -> None:
    """Check the variable name, GUID, append attributes, timestamp, and exact update bytes."""
    if not anchors:
        raise InputError("no_anchors", f"Missing X.509 trust anchors for {variable}.")
    cms = normalized_cms(envelope.signature)
    payload = envelope.signed_data(variable)
    with tempfile.TemporaryDirectory(prefix="sb-reconcile-") as scratch:
        ca = Path(scratch, "anchors.pem")
        data = Path(scratch, "content.bin")
        for anchor in anchors:
            _single(anchor, 0x30)
        ca.write_bytes(b"".join(ssl.DER_cert_to_PEM_cert(c).encode("ascii") for c in anchors))
        data.write_bytes(payload)
        args = [
            openssl,
            "cms",
            "-verify",
            "-verify_retcode",
            "-binary",
            "-inform",
            "DER",
            "-content",
            str(data),
            "-no-CApath",
            "-no-CAstore",
            "-CAfile",
            str(ca),
            "-partial_chain",
            "-purpose",
            "any",
        ]
        if variable == "KEK":
            # The platform key must itself sign KEK updates.
            args.extend(["-nointern", "-certfile", str(ca)])
        if historical:
            _verify_historical(args, cms, payload, Path(scratch, "signer.pem"))
            return
        result = run_openssl(args, cms)
        if result.returncode or result.stdout != payload:
            if b"certificate has expired" in result.stderr.lower():
                raise InputError(
                    "expired_chain",
                    "Expired certificate chain. Historical analysis requires explicit --historical.",
                )
            if b"not yet valid" in result.stderr.lower():
                raise InputError(
                    "future_chain",
                    "Certificate chain is not yet valid at the verification time. Check the clock and evidence.",
                )
            raise InputError(
                "signature_failed",
                f"Cannot verify the signed {variable} append against the supplied anchors.",
            )
