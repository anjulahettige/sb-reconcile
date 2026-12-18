import json
import os
import shutil
from hashlib import sha256

import pytest
from conftest import hashes, signed, targets, x509

from sb_reconcile import media
from sb_reconcile.cli import main
from sb_reconcile.efi import event_hash
from sb_reconcile.errors import InputError
from sb_reconcile.inputs import load_case
from sb_reconcile.storage import write_new


@pytest.fixture
def card(tmp_path_factory):
    return tmp_path_factory.mktemp("media")


def test_failed_flush_drops_only_own_file(card, monkeypatch):
    def full(_):
        raise OSError

    monkeypatch.setattr(os, "fsync", full)
    name = card / "example"
    with pytest.raises(OSError):
        write_new(name, b"failed")
    assert not name.exists()
    name.write_bytes(b"existing")
    with pytest.raises(InputError) as exc:
        write_new(name, b"again")
    assert exc.value.code == "exists" and name.read_bytes() == b"existing"


def fragment(data):
    digest = event_hash("dbx", data)
    return digest[:4] + "..." + digest[-4:]


def partial(case, *, check=True):
    expected = fragment((case / "reference/dbx").read_bytes())
    (case / "reference/dbx").unlink()
    (case / "reference").rmdir()
    options = {"expected": expected}
    if check:
        options["observed"] = fragment((case / "export/dbx").read_bytes())
    targets(case, dbx=options)


def write(call, root, card, *args, rc=0):
    doc = call("prepare", root, *args, exit_code=rc)
    token = doc["media"]["plan_sha256"]
    return ["prepare", root, *args, "--write", card, "--confirm", token]


def test_preview_and_persistent_verification(signed_case, card, call, capsys):
    root = signed_case
    original = (root / "updates/dbx/example.bin").read_bytes()
    (card / "keep").write_bytes(b"unchanged")
    args = write(call, root, card)
    assert sorted(p.name for p in card.iterdir()) == ["keep"]
    assert main(["prepare", str(root)]) == 0
    assert "--confirm " + args[-1] in capsys.readouterr().out
    assert call(*args)["media"]["state"] == "written"
    folder = card / "SBFILES"
    assert sorted(p.name for p in folder.iterdir()) == ["01DBX.BIN", "ORDER.TXT"]
    assert (folder / "01DBX.BIN").read_bytes() == original
    order = (folder / "ORDER.TXT").read_text("ascii")
    assert "example.bin" not in order and str(root) not in order and args[-1] not in order
    assert sha256(original).hexdigest() in order and "Added lists [2]" in order
    assert "not assessed" in order
    assert call("verify-media", root, card)["media"]["state"] == "verified"
    assert call(*args, exit_code=2)["error"]["code"] == "exists"
    assert (card / "keep").read_bytes() == b"unchanged"


@pytest.mark.parametrize(
    "mutation,code",
    [
        ("extra", "media_extra"),
        ("hidden", "media_metadata"),
        ("edit", "media_changed"),
        ("truncated", "media_changed"),
        ("missing", "media_missing"),
        ("longer", "media_changed"),
    ],
)
def test_media_tampering(mutation, code, signed_case, card, call):
    call(*write(call, signed_case, card))
    folder = card / "SBFILES"
    name = folder / "01DBX.BIN"
    if mutation == "extra":
        (folder / "EXTRA.BIN").touch()
    elif mutation == "hidden":
        (folder / "._first").touch()
    elif mutation == "edit":
        name.write_bytes(bytes(len(name.read_bytes())))
    elif mutation == "missing":
        name.unlink()
    elif mutation == "truncated":
        (folder / "ORDER.TXT").write_bytes(b"")
    else:
        name.write_bytes(name.read_bytes() + b"?")
    assert call("verify-media", signed_case, card, exit_code=2)["error"]["code"] == code


def test_fresh_case_and_immutable_buffers(signed_case, card, call):
    args = write(call, signed_case, card)
    proposal = media.plan(load_case(signed_case))
    assert call(*args, "--max-states", 4000, exit_code=2)["error"]["code"] == "confirmation"
    assert call(*args, "--historical", exit_code=2)["error"]["code"] == "confirmation"
    assert call(*args[:-1], "fake", exit_code=2)["error"]["code"] == "confirmation"
    assert (
        call("prepare", signed_case, "--write", card, exit_code=2)["error"]["code"]
        == "confirmation"
    )
    assert (
        call("prepare", signed_case, "--accept-partial", exit_code=2)["error"]["code"]
        == "arguments"
    )
    file = signed_case / "updates/dbx/example.bin"
    good = file.read_bytes()
    file.write_bytes(good[:-1] + b"\xff")
    assert call(*args, exit_code=2)["error"]["code"] == "signature_failed"
    assert not list(card.iterdir())
    media.transfer(proposal, card, root=signed_case, store=None, checkpoint=None, confirm=args[-1])
    assert (card / "SBFILES/01DBX.BIN").read_bytes() == good
    assert (
        call("verify-media", signed_case, card, exit_code=2)["error"]["code"] == "signature_failed"
    )


def test_require_separate_output(signed_case, call, card):
    args = write(call, signed_case, signed_case)
    assert call(*args, exit_code=2)["error"]["code"] == "overlap"
    assert (
        call(*write(call, signed_case, card / "absent"), exit_code=2)["error"]["code"]
        == "directory"
    )
    assert not (signed_case / "SBFILES").exists()


@pytest.mark.skipif(os.name == "nt", reason="Creating Windows links requires privileges")
def test_no_links(signed_case, card, call):
    real = card / "real"
    real.mkdir()
    alias = card / "alias"
    alias.symlink_to(real)
    assert call(*write(call, signed_case, alias), exit_code=2)["error"]["code"] == "directory"
    (real / "dir").mkdir()
    assert (
        call(*write(call, signed_case, alias / "dir"), exit_code=2)["error"]["code"] == "directory"
    )
    call(*write(call, signed_case, real))
    target = real / "SBFILES/01DBX.BIN"
    target.unlink()
    target.symlink_to(signed_case / "updates/dbx/example.bin")
    assert call("verify-media", signed_case, real, exit_code=2)["error"]["code"] == "file_type"
    (card / "SBFILES").symlink_to(real / "SBFILES")
    assert call("verify-media", signed_case, card, exit_code=2)["error"]["code"] == "directory"


def test_partial_requires_checked_start(signed_case, card, call):
    partial(signed_case, check=False)
    doc = call("prepare", signed_case, exit_code=3)
    assert doc["media"]["state"] == "blocked"
    assert doc["media"]["reasons"] == ["unchecked_start"]
    assert not doc["media"]["files"] and "plan_sha256" not in doc["media"]
    data = json.loads((signed_case / "targets.json").read_bytes())
    data["targets"]["dbx"]["observed"] = fragment(hashes(1, 2))
    (signed_case / "targets.json").write_text(json.dumps(data))
    args = write(call, signed_case, card, rc=3)
    assert call(*args, exit_code=2)["error"]["code"] == "partial_evidence"
    result = call(*args, "--accept-partial", exit_code=3)
    assert result["media"]["state"] == "written" and result["status"] == "partial"
    assert "Partial evidence" in (card / "SBFILES/ORDER.TXT").read_text()
    assert call("verify-media", signed_case, card, exit_code=3)["media"]["state"] == "verified"


def test_both_acknowledgments_and_global_order(signed_case, certificates, card, call):
    root = signed_case
    partial(root)
    doc = json.loads((root / "targets.json").read_bytes())
    targets(root, KEK={"preview": True}, dbx=doc["targets"]["dbx"])
    pk = certificates[1]
    (root / "export/PK").write_bytes(x509(pk[2]))
    (root / "export/KEK").write_bytes(x509(pk[2]))
    (root / "updates/KEK").mkdir()
    (root / "updates/KEK/update").write_bytes(signed(x509(certificates[0][2]), pk, "KEK"))
    args = write(call, root, card, rc=3)
    assert call(*args, "--accept-partial", exit_code=2)["error"]["code"] == "modeled_kek"
    assert call(*args, "--accept-modeled-kek", exit_code=2)["error"]["code"] == "partial_evidence"
    out = call(*args, "--accept-modeled-kek", "--accept-partial", exit_code=3)
    assert out["media"]["requires"] == ["modeled_kek", "partial"]
    assert [item["name"] for item in out["media"]["files"]] == ["01KEK.BIN", "02DBX.BIN"]
    assert not any("event_sha256" in v for v in out["variables"].values())
    assert "simulation" in (card / "SBFILES/ORDER.TXT").read_text()
    point = card / "later"
    shutil.copytree(root / "export", point)
    (point / "dbx").write_bytes(hashes(1, 2) + hashes(3, 4))
    doc = call("prepare", root, "--checkpoint", point, exit_code=3)
    assert doc["status"] == "checkpoint_mismatch" and "out_of_order" in doc["media"]["reasons"]
    (point / "dbx").write_bytes(hashes(1, 2))
    (point / "KEK").write_bytes((root / "export/KEK").read_bytes() + x509(certificates[0][2]))
    resume = card / "resume"
    resume.mkdir()
    args = write(call, root, resume, "--checkpoint", point, rc=3)
    out = call(*args, "--accept-modeled-kek", "--accept-partial", exit_code=3)
    assert [item["name"] for item in out["media"]["files"]] == ["02DBX.BIN"]
    assert "checkpoint contains" in (resume / "SBFILES/ORDER.TXT").read_text()
    assert out["media"]["requires"] == ["modeled_kek", "partial"]


def test_checkpoint_only_remaining(signed_case, certificates, card, call):
    root = signed_case
    (root / "updates/dbx/next").write_bytes(signed(hashes(2, 3, 4, 5), certificates[0]))
    (root / "reference/dbx").write_bytes(hashes(1, 2) + hashes(3, 4) + hashes(5))
    later = card / "later"
    shutil.copytree(root / "export", later)
    (later / "dbx").write_bytes(hashes(1, 2) + hashes(3, 4))
    args = write(call, root, card, "--checkpoint", later)
    out = call(*args)["media"]
    assert out["completed_steps"] == 1 and [f["name"] for f in out["files"]] == ["02DBX.BIN"]
    assert call("verify-media", root, card, "--checkpoint", later)["media"]["state"] == "verified"
    (later / "dbx").write_bytes((root / "reference/dbx").read_bytes())
    assert call("prepare", root, "--checkpoint", later)["media"]["state"] == "nothing_to_write"
    (later / "KEK").unlink()
    bad = call("prepare", root, "--checkpoint", later, exit_code=3)
    assert "trust_changed" in bad["media"]["reasons"]
    assert call(*args, exit_code=2)["error"]["code"] == "media_blocked"


def test_unresolved_and_unsigned_never_written(signed_case, card, call):
    root = signed_case
    assert call("prepare", root, "--max-states", 1, exit_code=3)["media"]["state"] == "blocked"
    (root / "reference/dbx").write_bytes(hashes(1, 2) + hashes(3) + hashes(4))
    assert call("prepare", root, exit_code=4)["media"]["state"] == "blocked"
    pin = sha256((root / "updates/dbx/example.bin").read_bytes()).hexdigest()
    targets(root, dbx={"prefixes": [{"source_sha256": pin, "entries": 2}]})
    doc = call("prepare", root, exit_code=3)
    assert doc["media"]["reasons"] == ["unsigned"] and doc["media"]["files"] == []
    assert (
        call("prepare", root, "--write", card, "--accept-partial", exit_code=2)["error"]["code"]
        == "media_blocked"
    )
    assert not list(card.iterdir())


def test_full_disk_and_partial_write(signed_case, card, call, monkeypatch):
    args = write(call, signed_case, card)
    original = media.write_new

    def fail(path, data):
        if path.name.endswith(".BIN"):
            raise OSError
        original(path, data)

    monkeypatch.setattr(media, "write_new", fail)
    assert call(*args, exit_code=2)["error"]["code"] == "media_readback"
    assert (card / "SBFILES/PENDING.TXT").is_file()
    assert call(*args, exit_code=2)["error"]["code"] == "exists"
    assert call("verify-media", signed_case, card, exit_code=2)["error"]["code"] == "media_pending"


def test_canceled_write_is_distinct_from_previews(signed_case, card, call, monkeypatch):
    args = write(call, signed_case, card)
    original = media.write_new

    def interrupt(path, data):
        if path.name == media.ORDER:
            raise KeyboardInterrupt
        original(path, data)

    monkeypatch.setattr(media, "write_new", interrupt)
    error = call(*args, exit_code=130)["error"]
    assert error["code"] == "interrupted" and "SBFILES" in error["message"]
    assert (card / "SBFILES/PENDING.TXT").exists()
    assert call("verify-media", signed_case, card, exit_code=2)["error"]["code"] == "media_pending"


def test_unchanged_reference_kek_needs_no_pk(signed_case, card, call):
    shutil.copyfile(signed_case / "export/KEK", signed_case / "reference/KEK")
    point = card / "before"
    shutil.copytree(signed_case / "export", point)
    out = call("prepare", signed_case, "--checkpoint", point)
    assert out["media"]["state"] == "preview"
    assert [row["name"] for row in out["media"]["files"]] == ["01DBX.BIN"]


def test_checkpoint_with_extra_observations(signed_case, certificates, card, call):
    root = signed_case
    (root / "updates/dbx/next").write_bytes(signed(hashes(3, 4, 5), certificates[0]))
    (root / "reference/dbx").write_bytes(hashes(1, 2) + hashes(3, 4) + hashes(5))
    later = card / "later"
    shutil.copytree(root / "export", later)
    (later / "dbx").write_bytes(hashes(1, 2) + hashes(3, 4))
    (later / "PK").write_bytes(x509(certificates[1][2]))
    (later / "db").write_bytes(hashes(9))
    args = ["prepare", root, "--checkpoint", later]
    result = call(*args)
    assert result["variables"]["dbx"]["checkpoint"] == {"state": "intermediate", "step": 1}
    assert [r["name"] for r in result["media"]["files"]] == ["02DBX.BIN"]
    (root / "export/db").write_bytes(hashes(7))
    blocked = call(*args, exit_code=3)["media"]
    assert blocked["reasons"] == ["other_change"] and not blocked["files"]
    (root / "export/db").write_bytes(hashes(9))
    (later / "KEK").write_bytes(x509(certificates[1][2]))
    assert call(*args, exit_code=3)["media"]["reasons"] == ["trust_changed"]


def test_media_folder_missing_or_empty(signed_case, card, call):
    args = ["verify-media", signed_case, card]
    assert call(*args, exit_code=2)["error"]["code"] == "media_folder"
    (card / "SBFILES").mkdir()
    assert call(*args, exit_code=2)["error"]["code"] == "media_pending"
    for option, code in (("--store", "store_missing"), ("--checkpoint", "checkpoint_missing")):
        err = call("prepare", signed_case, option, card / "missing", exit_code=2)["error"]
        assert err["code"] == code and option in err["message"]


def test_read_only_destination(signed_case, card, call, monkeypatch):
    args = write(call, signed_case, card)
    original = type(card).mkdir

    def deny(path, *args, **kwargs):
        if path == card / "SBFILES":
            raise PermissionError
        return original(path, *args, **kwargs)

    monkeypatch.setattr(type(card), "mkdir", deny)
    error = call(*args, exit_code=2)["error"]
    assert error["code"] == "media_create" and "write protection" in error["message"]
    assert not (card / "SBFILES").exists()
