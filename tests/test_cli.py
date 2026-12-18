import gzip
import json
import os
from hashlib import sha256
from uuid import UUID

import pytest
from conftest import hashes, schema, targets
from jsonschema import Draft202012Validator

from sb_reconcile import cli
from sb_reconcile.cli import main
from sb_reconcile.efi import SECURITY, event_hash


def test_demo(call, capsys):
    data = call("demo")
    assert data["synthetic"]
    assert [s["file_number"] for s in data["variables"]["dbx"]["steps"]] == [3, 2, 1]
    assert main(["demo"]) == 0
    assert "unsigned" in capsys.readouterr().out
    assert main(["--json", "demo"]) == 0
    assert json.loads(capsys.readouterr().out) == data
    for name in ("targets", "report"):
        assert main(["schema", name]) == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc == schema(name)
        Draft202012Validator.check_schema(doc)


def test_cancel_never_returns_a_candidate(monkeypatch, call):
    def stop(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "demo", stop)
    doc = call("demo", exit_code=130)
    assert doc["error"]["code"] == "interrupted" and "variables" not in doc


def test_text_reports_explain_uncertainty(signed_case, capsys):
    root = str(signed_case)
    snapshot = str(signed_case / "export")
    reference = str(signed_case / "reference")
    assert main(["inspect", snapshot, "--details"]) == 0
    assert "Event SHA-256" in capsys.readouterr().out
    assert main(["compare", snapshot, reference]) == 0
    assert "appended" in capsys.readouterr().out
    other = signed_case / "other"
    other.mkdir()
    (other / "dbx").write_bytes(hashes(8, 9))
    assert main(["analyze", root, "--historical", "--checkpoint", str(other)]) == 3
    output = capsys.readouterr().out
    assert all(
        phrase in output
        for phrase in ("Historical analysis", "checkpoint_mismatch", "outside_sequence")
    )
    assert "Event SHA-256" not in output and root not in output


def test_compare_inspect_redaction(case, call):
    root = case / "export"
    detail = call("inspect", root, "--details")["variables"]["dbx"]
    assert detail["event_sha256"] == event_hash("dbx", hashes(1, 2))
    assert detail["variable_sha256"] == sha256(hashes(1, 2)).hexdigest()
    plain = call("inspect", root)
    assert "event_sha256" not in plain["variables"]["dbx"]
    ref = case / "reference"
    ref.mkdir()
    (ref / "dbx").write_bytes(hashes(1) + hashes(2))
    assert call("compare", root, ref)["variables"]["dbx"]["change"] == "order_or_layout"
    (ref / "dbx").write_bytes(hashes(1, 2) + hashes(3))
    (ref / "db").write_bytes(hashes(4))
    changes = call("compare", root, ref)["variables"]
    assert changes["db"]["change"] == "only_after"
    assert changes["dbx"]["change"] == "appended" and changes["dbx"]["added"] == 1
    assert call("compare", ref, root)["variables"]["db"]["change"] == "only_before"
    assert call("compare", root, root)["variables"]["dbx"]["change"] == "identical"


def test_linux_snapshot(case, call):
    root = case / "export"
    path = root / f"dbx-{UUID(bytes_le=SECURITY)}"
    path.write_bytes(b"\x27\0\0\0" + hashes(5, 6, 7))
    assert call("inspect", root, exit_code=2)["error"]["code"] == "duplicate_export"
    (root / "dbx").unlink()
    assert call("inspect", root)["variables"]["dbx"]["entries"] == 3
    path.write_bytes(hashes(5))
    assert call("inspect", root, exit_code=2)["error"]["code"] == "attributes"


def test_directory_limit_applies_even_to_hidden_files(case, call):
    root = case / "export"
    for i in range(255):
        (root / f".item-{i}").touch()
    assert call("inspect", root)["status"] == "ok"
    (root / ".one-more").touch()
    assert call("inspect", root, exit_code=2)["error"]["code"] == "directory_limit"


def test_reference_no_crypto_required(case, call, monkeypatch):
    monkeypatch.setenv("PATH", "")
    ref = case / "reference"
    ref.mkdir()
    f = ref / "dbx"
    f.write_bytes(hashes(1, 2))
    out = call("analyze", case)
    assert out["certificate_time"] == "not_applicable"
    assert out["variables"]["dbx"]["steps"] == []
    f.write_bytes(hashes(1))
    assert (
        call("analyze", case, exit_code=4)["variables"]["dbx"]["reason"] == "outside_append_model"
    )
    f.write_bytes(hashes(1, 2) + hashes(99))
    assert call("analyze", case, exit_code=4)["status"] == "no_match"
    (ref / "PK").write_bytes(hashes(3))
    assert call("analyze", case, exit_code=2)["error"]["code"] == "fixed_variable"


def test_partial_noop(case, call):
    event = event_hash("dbx", hashes(1, 2))
    fragment = event[:4] + "…" + event[-4:]
    targets(case, dbx={"expected": fragment, "observed": fragment, "lists": [2]})
    cfg = json.loads((case / "targets.json").read_text())
    Draft202012Validator(schema("targets")).validate(cfg)
    out = call("analyze", case, exit_code=3)
    assert out["status"] == "partial"
    assert event not in json.dumps(out)
    assert out["variables"]["dbx"]["observed_checked"] is True


@pytest.mark.parametrize(
    "doc",
    [
        None,
        "invalid",
        "[]",
        "{}",
        '{"version":1,"version":1,"targets":{}}',
        {"version": True, "targets": {"dbx": {}}},
        {"version": 2, "targets": {}},
        {"version": 1, "targets": {"dbx": {"expected": "1" * 64, "path": "/private"}}},
        {"version": 1, "targets": {"dbx": {"expected": "1" * 64, "lists": [False]}}},
        {"version": 1, "targets": {"dbx": {"expected": "1" * 64, "prefixes": [{"entries": 1}]}}},
        {"version": 1, "targets": {"dbx": {"expected": None}}},
        {"version": 1, "targets": {"dbx": {"preview": True}}},
        {"version": 1, "targets": {"dbx": {"lists": [1]}}},
        {"version": 1, "targets": {"dbx": {"expected": "*" * 64}}},
        {"version": 1, "targets": {"dbx": {"observed": "1" * 64, "expected": "0" * 64}}},
        {"version": 1, "targets": {"db": {"expected": "2" * 64}}},
        {"version": 1, "targets": {"PK": {"expected": "2" * 64}}},
    ],
)
def test_bad_requests(case, call, doc):
    if doc is not None:
        (case / "targets.json").write_text(doc if isinstance(doc, str) else json.dumps(doc))
    output = call("analyze", case, exit_code=2)
    assert output["status"] == "error"
    assert str(case) not in json.dumps(output)
    assert "1" * 64 not in json.dumps(output)


def test_file_safety(case, call):
    assert call("inspect", case / "private-name", exit_code=2)["error"]["code"] == "directory"
    assert call("analyze", case, "--max-states", 0, exit_code=2)["error"]["code"] == "search_size"
    assert "secret" not in json.dumps(call("secret", exit_code=2))
    assert call("catalog", case, exit_code=2)["error"]["code"] == "empty_catalog"
    (case / "targets.json").write_bytes(bytes(65537))
    assert call("analyze", case, exit_code=2)["error"]["code"] == "file_size"
    f = case / "updates" / "dbx" / "x"
    f.write_bytes(b"invalid")
    assert call("catalog", case, exit_code=2)["error"]["code"] == "auth_size"
    f.unlink()
    if os.name != "nt":
        f.symlink_to(case / "targets.json")
        assert call("catalog", case, exit_code=2)["error"]["code"] == "file_type"
        f.unlink()
        os.mkfifo(f)
        assert call("catalog", case, exit_code=2)["error"]["code"] == "file_type"


def test_index_gzip_and_estimates(signed_case, call):
    case = signed_case
    auth = (case / "updates/dbx/example.bin").read_bytes()
    first = sha256(auth).hexdigest()
    index = case / "local.gz"
    doc = {
        first: {"fileInfo": {"size": len(auth)}, "windowsVersions": {"test": {"BASE": {}}}},
        "0" * 64: {
            "fileInfo": {"size": len(auth) - 48},
            "windowsVersions": {"test": {"KB1234567": {}, "do evil": {}}},
        },
    }
    index.write_bytes(gzip.compress(json.dumps(doc).encode()))
    data = call("sources", case, index)
    missing, found = data["versions"]
    assert missing["packages"] == ["KB1234567"]
    assert missing["estimated_prefix"] == {"source_sha256": first, "entries": 2}
    assert found["present"] and found["base_image"]
    assert "do evil" not in json.dumps(data)
    doc[first]["fileInfo"]["size"] += 2
    index.write_text(json.dumps(doc))
    assert call("sources", case, index, exit_code=2)["error"]["code"] == "index_size"


def test_incomplete_metadata_cannot_hide_invalid_data(case, call, capsys):
    index = case / "index"
    data = {"a" * 64: {"fileInfo": {}, "windowsVersions": {}}}
    index.write_text(json.dumps(data))
    assert call("sources", case, index, exit_code=2)["error"]["code"] == "index_incomplete"
    data["b" * 64] = {"fileInfo": {"size": 128, "sha256": "B" * 64}, "windowsVersions": {}}
    index.write_text(json.dumps(data))
    report = call("sources", case, index)
    assert report["incomplete_versions"] == 1 and len(report["versions"]) == 1
    assert main(["sources", str(case), str(index)]) == 0
    assert "Incomplete index records skipped  1" in capsys.readouterr().out
    for record in (
        {"fileInfo": {"size": False}},
        {"fileInfo": {"sha256": "b" * 64}},
        {"windowsVersions": {"x": None}},
    ):
        data["a" * 64] = record
        index.write_text(json.dumps(data))
        assert call("sources", case, index, exit_code=2)["error"]["code"] == "index_metadata"


@pytest.mark.parametrize(
    "bad",
    [b"\x1f\x8bnot gzip", b"{", b"{}", b'{"fake":{}}', gzip.compress(bytes(8 * 1024 * 1024 + 1))],
)
def test_index_malformed(case, call, bad):
    index = case / "bad"
    index.write_bytes(bad)
    assert call("sources", case, index, exit_code=2)["status"] == "error"
