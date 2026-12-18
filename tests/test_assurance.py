from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from conftest import hashes, signed, x509
from cryptography import x509 as certificates_x509
from cryptography.hazmat.primitives import hashes as algorithms
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from sb_reconcile import verify
from sb_reconcile.errors import InputError


def test_two_histories_one_database(signed_case, certificates, call):
    other = signed_case / "updates/dbx/other.bin"
    other.write_bytes(signed(hashes(1, 3, 4), certificates[0]))
    out = call("analyze", signed_case)["variables"]["dbx"]
    assert out["verified_files"] == 2 and out["matches_seen"] == 1
    assert out["sequence_claim"] == "one_possible_sequence"
    assert len(out["steps"]) == 1


def test_checkpoint_finds_signed_alternative(signed_case, certificates, call):
    root = signed_case
    updates = root / "updates/dbx"
    step = root / "intermediate"
    step.mkdir()
    first = hashes(1, 2) + hashes(3)
    (step / "dbx").write_bytes(first)
    (root / "reference/dbx").write_bytes(first + hashes(4))
    (updates / "combined").write_bytes(signed(hashes(3) + hashes(4), certificates[0]))
    assert (
        call("analyze", root, "--checkpoint", step, exit_code=3)["status"] == "checkpoint_mismatch"
    )
    (updates / "another").write_bytes(signed(hashes(3), certificates[0]))
    report = call("analyze", root, "--checkpoint", step)["variables"]["dbx"]
    assert report["checkpoint"] == {"step": 1, "state": "intermediate"}
    assert len(report["steps"]) == 2


def _issue(directory, name, start, end, issuer=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = certificates_x509.Name(
        [certificates_x509.NameAttribute(certificates_x509.NameOID.COMMON_NAME, name)]
    )
    certificate = (
        certificates_x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer[1].subject if issuer else subject)
        .serial_number(certificates_x509.random_serial_number())
        .public_key(key.public_key())
        .not_valid_before(datetime(start, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(end, 1, 1, tzinfo=UTC))
        .add_extension(
            certificates_x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True
        )
        .sign(issuer[0] if issuer else key, algorithms.SHA256())
    )
    key_path, cert_path = directory / f"{name}.key", directory / f"{name}.crt"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return (key, certificate), (
        key_path,
        cert_path,
        certificate.public_bytes(serialization.Encoding.DER),
    )


def test_archive_chain_with_and_without_a_shared_date(signed_case, call):
    issuer, root = _issue(signed_case, "root", 2019, 2022)
    (signed_case / "export/KEK").write_bytes(x509(root[2]))
    file = signed_case / "updates/dbx/example.bin"
    _, expired = _issue(signed_case, "early", 2021, 2026, issuer)
    file.write_bytes(signed(hashes(2, 3, 4), expired))
    assert call("analyze", signed_case, exit_code=2)["error"]["code"] == "expired_chain"
    assert call("analyze", signed_case, "--historical")["status"] == "exact"
    _, disjoint = _issue(signed_case, "late", 2023, 2025, issuer)
    file.write_bytes(signed(hashes(2, 3, 4), disjoint))
    assert (
        call("analyze", signed_case, "--historical", exit_code=2)["error"]["code"]
        == "historical_window"
    )


def test_historical_final_verification_is_mandatory(signed_case, call, monkeypatch):
    original = verify.run_openssl
    calls = []

    def intercept(args, content=b""):
        calls.append(args)
        if "-attime" in args:
            return SimpleNamespace(returncode=1, stdout=b"", stderr=b"certificate is not yet valid")
        return original(args, content)

    monkeypatch.setattr(verify, "run_openssl", intercept)
    result = call("analyze", signed_case, "--historical", exit_code=2)
    assert result["error"]["code"] == "historical_window"
    assert "-attime" in calls[-1] and "-no_check_time" not in calls[-1]
    assert any("-no_check_time" in args for args in calls[:-1])


def test_past_time_respects_the_issuer_and_search_budget(monkeypatch, tmp_path):
    monkeypatch.setattr(verify, "_historical_window", lambda *args: (1, 10000))
    visits = []

    def bounded(args, content):
        moment = int(args[-1])
        visits.append(moment)
        if moment > 3000:
            return SimpleNamespace(returncode=1, stderr=b"certificate has expired")
        if moment < 2400:
            return SimpleNamespace(returncode=1, stderr=b"certificate is not yet valid")
        return SimpleNamespace(returncode=0, stdout=b"payload")

    monkeypatch.setattr(verify, "run_openssl", bounded)
    verify._verify_historical([], b"cms", b"payload", tmp_path / "signer.pem")
    assert visits == [5000, 2500]
    visits.clear()
    monkeypatch.setattr(verify, "_historical_window", lambda *args: (3001, 10000))
    with pytest.raises(InputError) as failure:
        verify._verify_historical([], b"cms", b"payload", tmp_path / "signer.pem")
    assert failure.value.code == "historical_window" and len(visits) == verify.MAX_DATE_CHECKS


def test_historical_rejects_future_window(signed_case, call, monkeypatch):
    monkeypatch.setattr(verify, "time", SimpleNamespace(time=lambda: 1))
    result = call("analyze", signed_case, "--historical", exit_code=2)
    assert result["error"]["code"] == "certificate_dates"


def test_no_implicit_expiry_fallback(signed_case, call, monkeypatch):
    original = verify.run_openssl

    def intercept(args, content=b""):
        if "cms" in args:
            assert "-no_check_time" not in args
            return SimpleNamespace(returncode=1, stdout=b"", stderr=b"certificate has expired")
        return original(args, content)

    monkeypatch.setattr(verify, "run_openssl", intercept)
    assert call("analyze", signed_case, exit_code=2)["error"]["code"] == "expired_chain"


def test_checkpoints_compare_bytes_and_boundaries(signed_case, certificates, call):
    case = signed_case
    later = case / "second"
    later.mkdir()
    variable = later / "dbx"
    (case / "updates/dbx/extra.bin").write_bytes(signed(hashes(3, 4, 5), certificates[0]))
    start = hashes(1, 2)
    middle = start + hashes(3, 4)
    end = middle + hashes(5)
    (case / "reference/dbx").write_bytes(end)
    for step, (raw, state) in enumerate(
        ((start, "unchanged"), (middle, "intermediate"), (end, "final"))
    ):
        variable.write_bytes(raw)
        result = call("analyze", case, "--checkpoint", later)
        assert result["variables"]["dbx"]["checkpoint"] == {"state": state, "step": step}
    for raw in (start + hashes(4, 3), start + hashes(3, 4, 5), start + hashes(3, 4) + hashes(9)):
        variable.write_bytes(raw)
        result = call("analyze", case, "--checkpoint", later, exit_code=3)
        assert result["status"] == "checkpoint_mismatch"
        assert result["variables"]["dbx"]["checkpoint"]["state"] == "outside_sequence"
    variable.rename(later / "db")
    result = call("analyze", case, "--checkpoint", later, exit_code=3)
    assert result["variables"]["dbx"]["checkpoint"]["state"] == "missing_variable"
