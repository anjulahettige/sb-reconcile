"""Offline selection of candidate Microsoft updates from the bundled release catalog."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from importlib.resources import files
from typing import Any
from urllib.parse import quote

from .efi import Database
from .errors import InputError
from .inputs import Case

ARCHITECTURES = ("x64", "arm64", "x86", "arm")


@dataclass(frozen=True, slots=True)
class Source:
    url: str
    size: int
    digest: str
    members: tuple[tuple[str, int], ...] = ()
    chain: tuple[tuple[str, str, int, str], ...] = ()
    cix_id: int | None = None
    chunks: tuple[str, ...] = ()
    basis: Source | None = None

    @property
    def total(self) -> int:
        return self.size + (self.basis.size if self.basis else 0)

    def describe(self) -> dict[str, Any]:
        return {"url": self.url, "bytes": self.size, "sha256": self.digest}

    @property
    def kind(self) -> str:
        if not self.members:
            return "direct"
        return "msu" if self.chain else "iso"


@dataclass(frozen=True, slots=True)
class Release:
    key: str
    variable: str
    size: int
    digest: str
    signer: str
    anchor: str
    source: Source
    expires: str | None = None

    @property
    def expired(self) -> bool:
        return self.expires is not None and datetime.now(UTC) >= datetime.fromisoformat(
            self.expires
        )


@dataclass(frozen=True, slots=True)
class Catalog:
    revision: str
    architecture: str
    platform: str
    candidates: tuple[Release, ...]


def _resource(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(files("sb_reconcile").joinpath(name).read_bytes())
    return data


def _direct(revision: str, path: str, size: int, digest: str) -> Source:
    base = f"https://raw.githubusercontent.com/microsoft/secureboot_objects/{revision}"
    return Source(f"{base}/PostSignedObjects/{quote(path)}", size, digest)


def _release(row: dict[str, Any], data: dict[str, Any]) -> Release:
    if "package" in row:
        package = row["package"]
        seed = package.get("basis")
        source = Source(
            package["url"],
            package["bytes"],
            package["sha256"],
            tuple((member, size) for member, size in package["members"]),
            tuple((kind, name, size, pin) for kind, name, size, pin in package.get("chain", [])),
            package.get("cix_id"),
            tuple(package["chunks"]),
            _direct(data["revision"], seed["path"], seed["bytes"], seed["sha256"])
            if seed
            else None,
        )
    else:
        source = _direct(
            row.get("revision", data["revision"]), row["path"], row["bytes"], row["sha256"]
        )
    return Release(
        row["id"],
        row["variable"],
        row["bytes"],
        row["sha256"],
        row["anchor"],
        data["anchors"][row["anchor"]],
        source,
        data["expires"][row["anchor"]],
    )


def fingerprints(db: Database | None) -> set[str]:
    return {sha256(cert).hexdigest() for cert in db.certificates()} if db else set()


def select(case: Case, architecture: str) -> Catalog:
    if architecture not in ARCHITECTURES:
        raise InputError("architecture", "Specify the architecture of the target firmware.")
    data = _resource("releases.json")
    incompatible = {
        row["sha256"]
        for row in data["releases"]
        if row["variable"] == "dbx" and row["arch"] not in (architecture, "any")
    }
    if any(f.variable == "dbx" and f.digest in incompatible for f in case.files):
        raise InputError(
            "architecture",
            "A known dbx file is for another architecture. Check --arch and use a separate store.",
        )
    revision = data["revision"]
    releases = []
    platform = "not_requested"
    if "KEK" in case.targets:
        pk = case.current.get("PK")
        if pk is None or pk.counts != (1,) or len(pk.certificates()) != 1:
            platform = "missing_pk"
        else:
            fingerprint = sha256(pk.certificates()[0]).hexdigest()
            index = _resource("kek-index.json")
            if index.get("revision") != revision:
                raise InputError(
                    "source_metadata", "The KEK index and release catalog revisions differ."
                )
            entry = index["signers"].get(fingerprint)
            platform = "unlisted"
            if entry:
                platform = "matched"
                path, size, digest = entry
                source = _direct(revision, "KEK/" + path, size, digest)
                releases.append(
                    Release("oem-kek-2023", "KEK", size, digest, "PK", fingerprint, source)
                )
    for row in data["releases"]:
        if row["variable"] in case.targets and row["arch"] in (architecture, "any"):
            releases.append(_release(row, data))
    return Catalog(revision, architecture, platform, tuple(releases))


def discover(case: Case, catalog: Catalog) -> dict[str, Any]:
    """A platform match selects a candidate. Only verification can establish trust."""
    current = fingerprints(case.current.get("KEK"))
    possible = set()
    for item in case.files:
        if item.variable == "KEK":
            possible.update(fingerprints(item.envelope.database))
    if catalog.platform == "matched":
        possible.add(_resource("releases.json")["anchors"]["2023"])
    have = {(item.variable, item.digest) for item in case.files}
    rows = []
    for release in catalog.candidates:
        name = release.variable
        target = case.targets[name]
        initial = case.current[name]
        if (name, release.digest) in have:
            state = "present"
        elif target.evidence in ("reference", "full_event") and target.accepts(
            name, initial.raw, initial.counts
        ):
            state = "unchanged"
        elif name == "KEK" and target.preview and any(f.variable == name for f in case.files):
            state = "preview_supplied"
        elif name == "KEK" or release.anchor in current:
            state = "candidate"
        elif release.anchor in possible:
            state = "needs_kek"
        else:
            state = "no_anchor"
        rows.append(
            {
                "id": release.key,
                "variable": name,
                "signer": release.signer,
                "known_expired": release.expired,
                "state": state,
                "kind": release.source.kind,
                "source_bytes": release.source.total,
                "source": release.source.describe(),
                "basis": release.source.basis.describe() if release.source.basis else None,
                "cix_id": release.source.cix_id,
                "file_bytes": release.size,
                "file_sha256": release.digest,
            }
        )
    return {
        "status": "ok",
        "catalog_revision": catalog.revision,
        "architecture": catalog.architecture,
        "platform": catalog.platform,
        "signature_check": "not_performed",
        "candidates": rows,
        "direct_bytes": sum(
            r["source_bytes"]
            for r in rows
            if r["kind"] == "direct" and r["state"] in ("candidate", "needs_kek")
        ),
        "package_bytes": sum(
            r["source_bytes"]
            for r in rows
            if r["kind"] != "direct" and r["state"] in ("candidate", "needs_kek")
        ),
    }
