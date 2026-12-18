import json
import re
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import hashes, signed, targets, x509

from sb_reconcile import acquire, download, vendor
from sb_reconcile.cli import main
from sb_reconcile.efi import MAX_BYTES, event_hash
from sb_reconcile.errors import InputError
from sb_reconcile.inputs import load_case
from sb_reconcile.vendor import ARCHITECTURES, Catalog, Release, Source


def digest(data):
    return sha256(data).hexdigest()


def release(data, cert, *, name="dbx", key="sample", source=None):
    original = Source(
        "https://raw.githubusercontent.com/microsoft/secureboot_objects/test",
        len(data),
        digest(data),
    )
    return Release(
        key,
        name,
        len(data),
        digest(data),
        "PK" if name == "KEK" else "2011",
        digest(cert[2]),
        source or original,
    )


@pytest.fixture
def setup(case, certificates, tmp_path_factory, monkeypatch):
    key = certificates[0]
    (case / "export/KEK").write_bytes(x509(key[2]))
    (case / "reference").mkdir()
    (case / "reference/dbx").write_bytes(hashes(1, 2) + hashes(3))
    raw = signed(hashes(2, 3), key)
    offline = tmp_path_factory.mktemp("inputs")
    (offline / "unrelated-name").write_bytes(raw)
    store = tmp_path_factory.mktemp("stores") / "updates"
    state = SimpleNamespace(
        case=case, raw=raw, store=store, offline=offline, items=[release(raw, key)]
    )
    state.args = ["fetch", case, "--store", store, "--arch", "x64"]

    def select(_, arch):
        return Catalog("a" * 40, arch, "not_requested", tuple(state.items))

    monkeypatch.setattr(acquire, "select", select)
    return state


def test_public_catalog_integrity():
    index = vendor._resource("kek-index.json")
    data = vendor._resource("releases.json")
    assert index["revision"] == data["revision"]
    index = index["signers"]
    assert len(index) > 400
    for fingerprint, (path, size, pin) in index.items():
        assert re.fullmatch("[a-f0-9]{64}", fingerprint) and re.fullmatch("[a-f0-9]{64}", pin)
        assert path.endswith(".bin") and len(path.split("/")) == 2
        assert 0 < size <= MAX_BYTES
        download._address(vendor._direct(data["revision"], "KEK/" + path, size, pin).url)
    ids = set()
    for row in data["releases"]:
        item = vendor._release(row, data)
        assert item.key not in ids
        ids.add(item.key)
        assert re.fullmatch("[a-z0-9-]+", item.key)
        assert row["arch"] in (*ARCHITECTURES, "any")
        src = item.source
        assert 0 < item.size <= MAX_BYTES
        assert 0 < src.size <= 5_000_000_000
        assert (src.kind == "direct") == (src.digest == item.digest and src.size == item.size)
        assert all(
            re.fullmatch("[a-f0-9]{64}", h)
            for h in [item.anchor, item.digest, src.digest, *src.chunks]
        )
        download._address(src.url)
        if src.members:
            assert len(src.chunks) == (src.size + download.CHUNK - 1) // download.CHUNK
            assert all(not Path(p).is_absolute() and ".." not in p for p, _ in src.members)
        if src.chain:
            assert src.cix_id is not None
            assert src.chain[-1][2:] == (item.size, item.digest)
            assert all(step[0] in ("RAW", "PA30") and step[2] <= 8 << 20 for step in src.chain)
        if src.basis:
            download._address(src.basis.url)
            assert src.basis.total <= MAX_BYTES
    assert {"dbx-kb5048671", "dbx-kb5082198", "dbx-kb5012170", "dbx-ltsc21"} <= ids


@pytest.mark.parametrize("arch", ARCHITECTURES)
def test_discovery_is_offline_and_architecture_specific(signed_case, arch, call, monkeypatch):
    monkeypatch.setattr(download, "_request", lambda *_: pytest.fail("attempted a download"))
    doc = call("discover", signed_case, "--arch", arch)
    assert doc["candidates"] and doc["platform"] == "not_requested"
    assert all(row["state"] == "no_anchor" for row in doc["candidates"])
    assert doc["architecture"] == arch and doc["signature_check"] == "not_performed"
    assert doc["direct_bytes"] == doc["package_bytes"] == 0
    assert any(row["kind"] == "iso" for row in doc["candidates"]) == (arch == "x64")
    assert "example.bin" not in json.dumps(doc) and str(signed_case) not in json.dumps(doc)


def test_platform_match_uses_certificate(case, certificates, call, monkeypatch):
    targets(case, KEK={"preview": True})
    (case / "export/KEK").write_bytes(x509(certificates[0][2]))
    assert call("discover", case)["platform"] == "missing_pk"
    pk = certificates[1][2]
    (case / "export/PK").write_bytes(x509(pk))
    assert call("discover", case)["platform"] == "unlisted"
    read = vendor._resource

    def substitute(resource):
        if resource == "kek-index.json":
            return {
                "revision": read("releases.json")["revision"],
                "signers": {digest(pk): ["OEM Demo/Fixture.bin", 500, "a" * 64]},
            }
        return read(resource)

    monkeypatch.setattr(vendor, "_resource", substitute)
    out = call("discover", case)
    assert out["platform"] == "matched" and out["direct_bytes"] == 500
    assert "OEM%20Demo/Fixture.bin" in out["candidates"][0]["source"]["url"]
    assert digest(pk) not in json.dumps(out)


def test_offline_by_content_and_repeatability(setup, call, monkeypatch, capsys):
    def fail(*args, **kwargs):
        pytest.fail("offline access attempted HTTPS or external archive access")

    monkeypatch.setattr(download, "download", fail)
    monkeypatch.setattr(acquire, "helpers", fail)
    args = [*setup.args, "--offline", setup.offline]
    doc = call(*args)
    assert doc["analysis_status"] == "exact" and doc["added_files"] == 1
    assert doc["candidates"][0]["state"] == "verified"
    assert not list((setup.case / "updates/dbx").iterdir())
    assert (setup.store / "dbx/sample.bin").read_bytes() == setup.raw
    assert call(*args)["added_files"] == 0
    assert call("catalog", setup.case, "--store", setup.store)["files"][0]["file_sha256"] == digest(
        setup.raw
    )
    assert (
        call("prepare", setup.case, "--store", setup.store)["media"]["files"][0]["name"]
        == "01DBX.BIN"
    )
    assert main(list(map(str, args))) == 0
    assert "Added 0" in capsys.readouterr().out


def test_text_only_discovery_to_verified_media(setup, tmp_path_factory, capsys, monkeypatch):
    monkeypatch.setattr("sb_reconcile.cli.select", acquire.select)
    case = setup.case
    card = tmp_path_factory.mktemp("card")

    def run(*args, code=3):
        assert main(list(map(str, args))) == code
        result = capsys.readouterr().out
        assert str(case) not in result
        return result

    def fragment(name):
        value = event_hash("dbx", (case / name / "dbx").read_bytes())
        return value[:4] + "..." + value[-4:]

    targets(case, dbx={"expected": fragment("reference"), "observed": fragment("export")})
    (case / "reference/dbx").unlink()
    assert main(["discover", str(case)]) == 2
    assert "case/reference" in capsys.readouterr().err
    (case / "reference").rmdir()
    discovery = run("discover", case, "--arch", "x64", code=0)
    assert "candidate" in discovery and "KEK 2011" in discovery
    source = setup.offline / "unrelated-name"
    source.unlink()
    missing = run(*setup.args, "--offline", setup.offline)
    assert "unavailable" in missing and "Overall incomplete" in missing
    assert "blocked" in run("prepare", case, code=4)
    source.write_bytes(setup.raw)
    acquired = run(*setup.args, "--offline", setup.offline)
    assert "Added 1 file " in acquired and "Overall partial" in acquired
    opts = [case, "--store", setup.store]
    preview = run("prepare", *opts)
    assert "01DBX.BIN" in preview and "--accept-partial" in preview
    token = re.search(r"--confirm ([a-f0-9]{64})\b", preview)[1]
    args = ["prepare", *opts, "--write", card, "--confirm", token]
    run(*args, code=2)
    assert not list(card.iterdir())
    assert "Read-back passed" in run(*args, "--accept-partial")
    assert (card / "SBFILES/01DBX.BIN").read_bytes() == setup.raw
    assert "match the fresh plan" in run("verify-media", case, card, *opts[1:])


def test_package_deferral_and_loose_override(setup, call, monkeypatch):
    item = setup.items[0]
    package = Source(item.source.url, 120, "f" * 64, (("install.wim", 50),))
    setup.items[0] = replace(item, source=package)

    def fail(*a, **kw):
        pytest.fail("package processing without explicit permission")

    monkeypatch.setattr(acquire, "helpers", fail)
    out = call(*setup.args, exit_code=3)
    assert out["candidates"][0]["state"] == "deferred" and out["added_files"] == 0
    assert (
        call(*setup.args, "--only", "sample", exit_code=2)["error"]["code"] == "packages_required"
    )
    assert call(*setup.args, "--offline", setup.offline)["added_files"] == 1


def test_signature_must_match_even_if_pinned(setup, call, certificates):
    counterfeit = signed(hashes(4), certificates[1])
    setup.items.append(release(counterfeit, certificates[0], key="forged"))
    (setup.offline / "another.bin").write_bytes(counterfeit)
    doc = call(*setup.args, "--offline", setup.offline, exit_code=2)
    assert doc["error"]["code"] == "signature_failed"
    assert not setup.store.exists()
    doc = call(*setup.args, "--only", "sample", "--offline", setup.offline)
    assert doc["added_files"] == 1 and doc["candidates"][1]["state"] == "not_selected"


def test_expired_and_unsupported_selection(setup, call, monkeypatch):
    monkeypatch.setattr(acquire, "_obtain", lambda *a, **k: pytest.fail("unexpected acquisition"))
    setup.items[0] = replace(setup.items[0], expires="2020-01-01T00:00:00Z")
    doc = call(*setup.args, exit_code=3)
    assert doc["status"] == "incomplete" and doc["candidates"][0]["state"] == "expired"
    assert call(*setup.args, "--only", "sample", exit_code=2)["error"]["code"] == "expired_chain"
    assert call(*setup.args, "--only", "random", exit_code=2)["error"]["code"] == "unknown_release"
    setup.items[0] = replace(setup.items[0], anchor="a" * 64)
    assert call(*setup.args, exit_code=3)["candidates"][0]["state"] == "no_anchor"
    assert call(*setup.args, "--only", "sample", exit_code=2)["error"]["code"] == "no_anchors"
    assert not setup.store.exists()


def test_disjoint_inputs_and_no_overwrite(setup, call, certificates):
    assert (
        call("fetch", setup.case, "--store", setup.case / "updates", exit_code=2)["error"]["code"]
        == "overlap"
    )
    assert call(*setup.args, "--offline", setup.store, exit_code=2)["error"]["code"] == "overlap"
    assert call(*setup.args, "--cache", setup.case, exit_code=2)["error"]["code"] == "overlap"
    existing = signed(hashes(4), certificates[0])
    (setup.store / "dbx").mkdir(parents=True)
    target = setup.store / "dbx/sample.bin"
    target.write_bytes(existing)
    assert call(*setup.args, "--offline", setup.offline, exit_code=2)["error"]["code"] == "exists"
    assert target.read_bytes() == existing


def test_mixed_platform_trust_uses_only_reconciled_kek(setup, call, certificates, monkeypatch):
    pk, kek = certificates[1], certificates[0]
    (setup.case / "export/PK").write_bytes(x509(pk[2]))
    (setup.case / "export/KEK").write_bytes(x509(pk[2]))
    targets(setup.case, KEK={"preview": True})
    raw = signed(x509(kek[2]), pk, "KEK")
    item = release(raw, pk, name="KEK", key="platform")
    setup.items.insert(0, item)
    (setup.offline / "anchor").write_bytes(raw)
    monkeypatch.setattr(
        acquire, "select", lambda c, a: Catalog("a" * 40, a, "matched", tuple(setup.items))
    )
    monkeypatch.setattr(vendor, "_resource", lambda _: {"anchors": {"2023": digest(kek[2])}})
    doc = call(*setup.args, "--offline", setup.offline, exit_code=3)
    assert doc["analysis_status"] == doc["status"] == "modeled" and doc["added_files"] == 2
    assert (
        call("analyze", setup.case, "--store", setup.store, exit_code=3)["variables"]["dbx"][
            "status"
        ]
        == "conditional"
    )


def test_application_of_unsigned_hypothesis_superseded_by_real_file(setup, call, certificates):
    src = signed(hashes(2, 3, 4), certificates[0])
    (setup.case / "updates/dbx/bigger").write_bytes(src)
    targets(setup.case, dbx={"prefixes": [{"source_sha256": digest(src), "entries": 2}]})
    assert call("analyze", setup.case, exit_code=3)["status"] == "hypothesis"
    assert call(*setup.args, "--offline", setup.offline)["analysis_status"] == "exact"
    assert call("prepare", setup.case, "--store", setup.store)["media"]["state"] == "preview"


def test_check_container_before_extraction_and_pin_output(setup, call, monkeypatch):
    payload = b"synthetic archive"
    item = setup.items[0]
    setup.items[0] = replace(
        item, source=Source(item.source.url, len(payload), digest(payload), (("dummy", 3),))
    )
    monkeypatch.setattr(acquire, "helpers", lambda _: ("tool", None))
    (setup.offline / "unrelated-name").unlink()
    archive = setup.offline / "copy"
    archive.write_bytes(bytes(len(payload)))

    def extract(path, *_):
        assert path.read_bytes() == payload
        return b"invalid"

    monkeypatch.setattr(acquire, "extract", extract)
    args = [*setup.args, "--packages", "--offline", setup.offline, "--only", "sample"]
    assert call(*args, exit_code=2)["error"]["code"] == "offline_missing"
    archive.write_bytes(payload)
    assert call(*args, exit_code=2)["error"]["code"] == "update_hash"
    assert not list(setup.store.iterdir())


def test_partial_offline_inventory_and_strict_selection(setup, certificates, call):
    setup.items.append(
        release(signed(hashes(5, 6), certificates[0]), certificates[0], key="absent")
    )
    args = [*setup.args, "--offline", setup.offline]
    result = call(*args, exit_code=3)
    assert result["added_files"] == 1 and result["analysis_status"] == "exact"
    assert result["candidates"][1]["state"] == "unavailable"
    assert call(*args, "--only", "absent", exit_code=2)["error"]["code"] == "offline_missing"


def test_empty_case_already_at_target(setup, call):
    (setup.case / "reference/dbx").write_bytes((setup.case / "export/dbx").read_bytes())
    assert call(*setup.args)["analysis_status"] == "exact"
    assert not setup.store.exists()


def test_fetch_distinguishes_a_valid_download_from_a_match(setup, call):
    (setup.case / "reference/dbx").write_bytes(hashes(1, 2) + hashes(90))
    doc = call(*setup.args, "--offline", setup.offline, exit_code=4)
    assert doc["status"] == doc["analysis_status"] == "no_match" and doc["added_files"] == 1
    assert (
        call("prepare", setup.case, "--store", setup.store, exit_code=4)["media"]["state"]
        == "blocked"
    )


def test_missing_basis_keeps_verified_additions(setup, call, certificates, monkeypatch):
    raw = signed(hashes(4), certificates[0])
    base = Source(
        "https://raw.githubusercontent.com/microsoft/secureboot_objects/basis", 4, digest(b"base")
    )
    package = Source(base.url, 7, digest(b"archive"), (("synthetic", 1),), basis=base)
    setup.items.append(release(raw, certificates[0], key="dependent", source=package))
    (setup.offline / "package").write_bytes(b"archive")
    monkeypatch.setattr(acquire, "helpers", lambda s: ("tool", None))
    args = [*setup.args, "--packages", "--offline", setup.offline]
    doc = call(*args, exit_code=3)
    assert doc["added_files"] == 1 and doc["candidates"][1]["state"] == "unavailable"
    err = call(*args, "--only", "dependent", exit_code=2)["error"]
    assert "basis" in err["message"].lower() and err["code"] == "offline_missing"


def test_catalog_architecture_reuse_rejected(signed_case, monkeypatch):
    case = load_case(signed_case)
    original = vendor._resource

    def substitute(name):
        data = original(name)
        row = next(row for row in data["releases"] if row["arch"] == "arm64")
        row["sha256"] = case.files[0].digest
        return data

    monkeypatch.setattr(vendor, "_resource", substitute)
    with pytest.raises(InputError) as exc:
        vendor.select(case, "x64")
    assert exc.value.code == "architecture"
    assert vendor.select(case, "arm64").architecture == "arm64"


def test_expiry_preflight_before_any_network(setup, call, monkeypatch, certificates):
    second = release(signed(hashes(6), certificates[0]), certificates[0], key="expired")
    setup.items.append(replace(second, expires="2020-01-01T00:00:00Z"))
    monkeypatch.setattr(
        acquire, "_obtain", lambda *a, **k: pytest.fail("network before date preflight")
    )
    err = call(*setup.args, "--only", "sample", "--only", "expired", exit_code=2)["error"]
    assert err["code"] == "expired_chain" and "--only" in err["message"]
    assert not setup.store.exists()
    doc = call(*setup.args, "--offline", setup.offline)
    assert doc["added_files"] == 1 and doc["analysis_status"] == "exact"
    assert [i["state"] for i in doc["candidates"]] == ["verified", "expired"]


@pytest.mark.parametrize("skip", ["expired", "deferred"])
def test_skipped_releases_affect_only_incomplete_searches(setup, call, certificates, skip):
    extra = release(signed(hashes(7), certificates[0]), certificates[0], key="extra")
    if skip == "expired":
        extra = replace(extra, expires="2020-01-01T00:00:00Z")
    else:
        extra = replace(extra, source=Source(extra.source.url, 15, "f" * 64, (("archive", 5),)))
    setup.items.append(extra)
    (setup.case / "reference/dbx").write_bytes(hashes(1, 2) + hashes(7))
    args = [*setup.args, "--offline", setup.offline]
    doc = call(*args, exit_code=3)
    assert doc["analysis_status"] == "no_match" and doc["status"] == "incomplete"
    assert doc["added_files"] == 1 and doc["candidates"][1]["state"] == skip
    selected = call(*args, "--only", "sample", exit_code=4)
    assert selected["status"] == selected["analysis_status"] == "no_match"
    assert selected["candidates"][1]["state"] == "not_selected"


def test_unavailable_source_keeps_verified_files_only_in_broad_fetch(
    setup, call, certificates, monkeypatch
):
    setup.items.append(release(signed(hashes(5), certificates[0]), certificates[0], key="removed"))

    def obtain(item, *args, **kwargs):
        if item.key == "removed":
            raise InputError("source_unavailable", "The file is missing.")
        return setup.raw

    monkeypatch.setattr(acquire, "_obtain", obtain)
    doc = call(*setup.args, exit_code=3)
    assert doc["analysis_status"] == "exact" and doc["status"] == "incomplete"
    assert doc["added_files"] == 1 and doc["candidates"][1]["state"] == "unavailable"
    assert (setup.store / "dbx/sample.bin").read_bytes() == setup.raw
    assert (
        call(*setup.args, "--only", "removed", exit_code=2)["error"]["code"] == "source_unavailable"
    )
    (setup.offline / "new-file").write_bytes(signed(hashes(7), certificates[0]))
    setup.items[1] = release(
        (setup.offline / "new-file").read_bytes(), certificates[0], key="available"
    )
    selected = call(*setup.args, "--only", "available", "--offline", setup.offline)
    assert [i["state"] for i in selected["candidates"]] == ["present", "verified"]


def test_space_for_cache_and_scratch(setup, call, monkeypatch):
    cache = setup.store.parent / "cache"

    def check(_, size):
        assert size == 2 * len(setup.raw)
        raise InputError("space", "Insufficient space")

    monkeypatch.setattr(acquire, "space", check)
    monkeypatch.setattr(download, "_request", lambda *_: pytest.fail("unexpected network"))
    assert call(*setup.args, "--cache", cache, exit_code=2)["error"]["code"] == "space"


def test_unknown_architecture(case):
    targets(case, dbx={"expected": "0" * 64})
    with pytest.raises(InputError, match="architecture"):
        vendor.select(load_case(case), "unknown")


def test_fetch_requires_determined_architecture(setup, call):
    assert (
        call("fetch", setup.case, "--store", setup.store, exit_code=2)["error"]["code"]
        == "architecture"
    )
    assert not setup.store.exists()


def test_fat_large_package_preflight(setup, call, monkeypatch):
    item = setup.items[0]
    setup.items.append(
        replace(
            item, key="later", source=Source(item.source.url, 1 << 32, "f" * 64, (("member", 1),))
        )
    )
    monkeypatch.setattr(acquire, "filesystem", lambda _: "FAT32")
    monkeypatch.setattr(download, "download", lambda *a, **kw: pytest.fail("unexpected network"))
    assert call(*setup.args, "--packages", exit_code=2)["error"]["code"] == "large_file"


@pytest.mark.parametrize("failure", ["space", "extractor_missing"])
def test_preflight_considers_later_packages_before_transfer(setup, call, monkeypatch, failure):
    first = setup.items[0]
    basis = Source(first.source.url, 50, "c" * 64)
    archive = Source(first.source.url, 50000, "e" * 64, (("member", 4000),), basis=basis)
    setup.items.append(replace(first, key="later", source=archive))

    def programs(source):
        assert source == archive
        if failure == "extractor_missing":
            raise InputError("extractor_missing", "Install 7-Zip.")
        return ("7zz", None)

    def budget(folder, size):
        assert failure == "space" and folder == setup.store.resolve()
        assert size == first.size + 2 * archive.total + 4000
        raise InputError("space", "Insufficient space")

    monkeypatch.setattr(acquire, "helpers", programs)
    monkeypatch.setattr(acquire, "space", budget)
    monkeypatch.setattr(acquire, "_obtain", lambda *a, **kw: pytest.fail("unexpected transfer"))
    cache = setup.store.parent / "cache"
    assert (
        call(*setup.args, "--packages", "--cache", cache, exit_code=2)["error"]["code"] == failure
    )
    assert not list(setup.store.iterdir()) and not list(cache.iterdir())


def test_separate_cache_holds_all_ranges_during_serial_extraction(setup, monkeypatch):
    first = setup.items[0]
    later = replace(first, key="later", source=Source(first.source.url, 40000, "e" * 64))
    checks = []
    cache = setup.offline
    root = SimpleNamespace(stat=lambda: SimpleNamespace(st_dev=cache.stat().st_dev + 1))
    monkeypatch.setattr(acquire, "space", lambda path, size: checks.append((path, size)))
    assert acquire._preflight([first, later], root, cache) == {}
    assert checks == [(cache, first.size + 40000), (root, 40000)]
