import json
from hashlib import sha256

import pytest
from conftest import hashes, signed, targets, x509

from sb_reconcile.cli import main
from sb_reconcile.efi import event_hash, split_update
from sb_reconcile.errors import InputError
from sb_reconcile.verify import normalized_cms


def snapshot(root):
    return {f.relative_to(root): f.read_bytes() for f in root.rglob("*") if f.is_file()}


def test_signed_end_to_end(signed_case, call, capsys):
    case = signed_case
    before = snapshot(case)
    doc = call("catalog", case)
    assert doc["signature_check"] == "not_performed"
    assert "example.bin" not in json.dumps(doc)
    assert main(["catalog", str(case), "--names"]) == 0
    assert "example.bin" in capsys.readouterr().out
    assert call("catalog", case, "--names", exit_code=2)["status"] == "error"
    out = call("analyze", case)
    assert out["status"] == "exact" and out["certificate_time"] == "current"
    result = out["variables"]["dbx"]
    assert result["verified_files"] == 1 and result["anchors"] == "exported_kek"
    assert result["steps"][0]["added_lists"] == [2]
    assert result["steps"][0]["file_sha256"] == doc["files"][0]["file_sha256"]
    assert call("analyze", case, "--historical")["certificate_time"] == "historical"
    assert call("analyze", case, "--max-states", 1, exit_code=3)["status"] == "incomplete"
    assert main(["analyze", str(case)]) == 0
    assert "Offline model" in capsys.readouterr().out
    assert snapshot(case) == before


def test_guesses_stay_separate(signed_case, call):
    case = signed_case
    ref = case / "reference" / "dbx"
    ref.write_bytes(hashes(1, 2) + hashes(3) + hashes(4))
    original = case / "updates" / "dbx" / "example.bin"
    assert call("analyze", case, exit_code=4)["status"] == "no_match"
    hints = [{"source_sha256": sha256(original.read_bytes()).hexdigest(), "entries": 2}]
    targets(case, dbx={"prefixes": hints})
    result = call("analyze", case, exit_code=3)["variables"]["dbx"]
    assert result["status"] == "hypothesis"
    assert result["steps"][0]["hypothetical_prefix_entries"] == 2
    targets(case, dbx={"prefixes": hints * 2})
    assert call("analyze", case, exit_code=2)["error"]["code"] == "prefix_duplicate"


def test_identical_copies_keep_their_names(signed_case, call, capsys):
    folder = signed_case / "updates/dbx"
    (folder / "second.bin").write_bytes((folder / "example.bin").read_bytes())
    assert main(["catalog", str(signed_case), "--names"]) == 0
    text = capsys.readouterr().out
    assert text.count("example.bin") == 1 and text.count("second.bin") == 1
    assert call("analyze", signed_case)["variables"]["dbx"]["steps"][0]["file_number"] == 1


def test_signer_and_content_binding(signed_case, certificates, call, monkeypatch):
    case = signed_case
    path = case / "updates" / "dbx" / "example.bin"
    original = path.read_bytes()
    for offset in (2, -1):
        changed = bytearray(original)
        changed[offset] ^= 1
        path.write_bytes(changed)
        for args in [[], ["--historical"]]:
            assert call("analyze", case, *args, exit_code=2)["error"]["code"] == "signature_failed"
    path.write_bytes(signed(hashes(2, 3, 4), certificates[0], "db"))
    assert call("analyze", case, exit_code=2)["error"]["code"] == "signature_failed"
    path.write_bytes(signed(hashes(2, 3, 4), certificates[0], embedded=True))
    assert call("analyze", case, exit_code=2)["error"]["code"] == "cms_format"
    path.write_bytes(original)
    (case / "export/KEK").write_bytes(x509(certificates[1][2]))
    assert call("analyze", case, exit_code=2)["error"]["code"] == "signature_failed"
    (case / "export/KEK").unlink()
    assert call("analyze", case, exit_code=2)["error"]["code"] == "anchor_export"
    monkeypatch.setenv("PATH", "")
    assert call("analyze", case, exit_code=2)["error"]["code"] == "openssl_missing"


def test_modeled_trust_and_blocked_dependents(signed_case, certificates, call):
    case = signed_case
    pk, kek = certificates[1], certificates[0]
    (case / "export" / "PK").write_bytes(x509(pk[2]))
    (case / "export" / "KEK").write_bytes(x509(pk[2]))
    (case / "updates" / "KEK").mkdir()
    file = case / "updates" / "KEK" / "trust.bin"
    file.write_bytes(signed(x509(kek[2]), pk, "KEK"))
    targets(case, KEK={"preview": True})
    data = call("analyze", case, exit_code=3)
    assert data["status"] == "modeled"
    assert data["variables"]["dbx"]["anchors"] == "modeled_kek"
    assert data["variables"]["dbx"]["status"] == "conditional"
    assert data["variables"]["dbx"]["kek_evidence"] == "modeled"
    targets(case, KEK={"expected": event_hash("KEK", x509(pk[2]) + x509(kek[2]))})
    assert call("analyze", case)["status"] == "exact"
    targets(case, KEK={"expected": "0" * 64})
    assert call("analyze", case, exit_code=4)["variables"]["dbx"]["status"] == "blocked"
    file.write_bytes(signed(x509(kek[2]), kek, "KEK"))
    assert call("analyze", case, exit_code=2)["error"]["code"] == "signature_failed"


def test_trust_only_follows_selected_steps(signed_case, certificates, call, capsys):
    case = signed_case
    extra = certificates[1]
    (case / "export/PK").write_bytes(x509(extra[2]))
    (case / "updates/KEK").mkdir()
    (case / "updates/KEK/k.bin").write_bytes(signed(x509(extra[2]), extra, "KEK"))
    targets(case, KEK={"preview": True})
    result = call("analyze", case, exit_code=3)["variables"]["dbx"]
    assert result["anchors"] == "exported_kek" and result["status"] == "exact"
    alt = case / "updates/dbx/aaa.bin"
    alt.write_bytes(signed(hashes(3, 4), extra))
    result = call("analyze", case, exit_code=3)["variables"]["dbx"]
    assert result["modeled_kek_files"] == [1] and result["steps"][0]["file_number"] == 2
    assert result["status"] == "exact" and "kek_evidence" not in result
    assert main(["analyze", str(case)]) == 3
    text = capsys.readouterr().out
    assert "Signed files checked  2  against the exported or modeled KEK" in text
    assert "Inputs requiring the modeled KEK   #1" in text
    alt.unlink()
    targets(case, KEK={"expected": "0" * 64})
    doc = call("prepare", case, exit_code=4)
    assert doc["variables"]["dbx"]["status"] == "exact"
    assert doc["media"]["state"] == "blocked"


def test_detached_cms_formats(signed_case, call):
    f = signed_case / "updates" / "dbx" / "example.bin"
    data = f.read_bytes()
    cms = split_update(data).signature
    # With this synthetic cert the two DER wrappers are each four bytes long.
    raw = cms[19:]
    assert normalized_cms(raw) == cms
    f.write_bytes(
        data[:16]
        + (len(raw) + 24).to_bytes(4, "little")
        + data[20:40]
        + raw
        + data[40 + len(cms) :]
    )
    assert call("analyze", signed_case)["status"] == "exact"
    for bad in (
        b"",
        b"\x30\x80",
        b"\x30\x81\x00",
        b"\x30\x81\x01\x01",
        cms + b"\x00",
        cms[:-1],
        raw[:4],
    ):
        with pytest.raises(InputError):
            normalized_cms(bad)
