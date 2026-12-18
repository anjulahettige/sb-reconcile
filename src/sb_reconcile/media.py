"""Reconcile a private case and stage only the remaining signed updates."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from . import __version__
from .efi import MUTABLE, Database
from .errors import InputError
from .inputs import Case, check_directory, exists, read_bytes
from .model import DEFAULT_STATES
from .service import Report, analyze
from .storage import directory, filesystem, separate, space, write_new

FOLDER = "SBFILES"
ORDER = "ORDER.TXT"
PENDING = "PENDING.TXT"
VERIFY_OPTIONS = "Use the same case, --store, --historical and --checkpoint settings as the write."
RETRY = "Keep this folder unused. Move the incomplete SBFILES folder off the drive before retrying."
REASONS = {
    "unresolved": "Every requested variable needs a resolved result.",
    "unsigned": "Locate original signed updates for all hypothetical records.",
    "unchecked_start": "Include the observed event for each partial target to check the starting export.",
    "wrong_checkpoint": "Supply a consistent checkpoint at a complete update boundary for every target.",
    "trust_changed": "Match the PK for KEK steps or the unchanged KEK for db and dbx steps in both exports.",
    "other_change": "A variable outside the plan changed between exports. Compare the two snapshots before resuming.",
    "out_of_order": "The checkpoint must follow a single prefix of the KEK, db, dbx plan.",
}


@dataclass(frozen=True, slots=True)
class Plan:
    report: Report
    content: dict[str, bytes]


def _token(
    case: Case, report: Report, checkpoint: dict[str, Database] | None, max_states: int
) -> str:
    """Bind confirmation to this private snapshot, evidence, settings and selected bytes."""

    def digest(b: bytes) -> str:
        return sha256(b).hexdigest()

    data = {
        "version": __version__,
        "max_states": max_states,
        "export": {n: digest(db.raw) for n, db in case.current.items()},
        "checkpoint": {n: digest(db.raw) for n, db in checkpoint.items()} if checkpoint else None,
        "targets": {
            n: [
                t.expected,
                t.observed,
                t.preview,
                t.layout,
                digest(t.reference) if t.reference else None,
            ]
            for n, t in case.targets.items()
        },
        "prefixes": case.prefixes,
        "updates": [(f.variable, f.digest) for f in case.files],
        "result": report,
    }
    return digest(json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii"))


def _instructions(report: Report) -> bytes:
    media = report["media"]
    lines = [
        f"SB Reconcile {__version__}   Signed update files for manual review",
        "This folder contains data files. It does not boot or change firmware.",
        "One possible sequence under the supplied evidence. Check the device and starting state.",
        f"Certificate validation   {report['certificate_time']}",
        f"Steps already accounted for   {media['completed_steps']}",
    ]
    for name in MUTABLE:
        result = report["variables"].get(name)
        if result is None:
            lines.append(f"{name}   not assessed")
            continue
        lines.append(f"{name}   {result['status']}   {result['evidence']}")
    if "partial" in media["requires"]:
        lines.append("Partial evidence can match an unintended state.")
    if "modeled_kek" in media["requires"]:
        lines.append(
            "The KEK change is a simulation and expands trust without a confirmed KEK target."
            if any(r["variable"] == "KEK" for r in media["files"])
            else "The checkpoint contains the modeled KEK addition. Its original target is unconfirmed."
        )
    lines.extend(
        [
            "Keep recovery credentials and a fresh export separately.",
            "Stop if any variable, file, order or observed result differs from the plan.",
            "Use only the listed files for their named variables. Never clear keys or the TPM.",
            "Verify this folder against the private case after safely ejecting and remounting.",
            "",
        ]
    )
    for row in media["files"]:
        lists = ", ".join(str(n) for n in row["added_lists"])
        lines.extend(
            [
                f"{row['name']}   {row['variable']}   step {row['step']}   {row['bytes']} bytes",
                f"  SHA-256   {row['file_sha256']}",
                f"  Added lists [{lists}]   Result {row['result_bytes']} bytes",
            ]
        )
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def plan(
    case: Case,
    *,
    historical: bool = False,
    max_states: int = DEFAULT_STATES,
    checkpoint: dict[str, Database] | None = None,
) -> Plan:
    """Gate every variable, even when an overall partial status masks a bad checkpoint."""
    result = analyze(case, historical=historical, max_states=max_states, checkpoint=checkpoint)
    reasons: set[str] = set()
    required: set[str] = set()
    changes: list[Report] = []
    remaining = False
    completed = 0
    inputs = {(item.variable, item.digest): item for item in case.files}
    if checkpoint is not None:
        anchors = set()
        if result["variables"].get("KEK", {}).get("steps"):
            anchors.add("PK")
        elif "KEK" not in case.targets and any(
            result["variables"].get(n, {}).get("steps") for n in ("db", "dbx")
        ):
            anchors.add("KEK")
        if any(n not in checkpoint or checkpoint[n] != case.current.get(n) for n in anchors):
            reasons.add("trust_changed")
        # Later exports can contain extra observations absent from the starting snapshot.
        shared = case.current.keys() & checkpoint.keys()
        if any(case.current[n] != checkpoint[n] for n in shared - case.targets.keys() - anchors):
            reasons.add("other_change")
    for name, variable in result["variables"].items():
        status = variable["status"]
        if status == "hypothesis":
            reasons.add("unsigned")
        elif status not in {"exact", "partial", "conditional", "modeled"}:
            reasons.add("unresolved")
        if status == "partial":
            required.add("partial")
            if not variable["observed_checked"]:
                reasons.add("unchecked_start")
        if status == "modeled" and variable.get("steps"):
            required.add("modeled_kek")
        if status == "conditional" and variable.get("kek_evidence") not in ("modeled", "partial"):
            reasons.add("unresolved")
        offset = 0
        if checkpoint is not None:
            point = variable.get("checkpoint", {})
            if point.get("state") not in {"unchanged", "intermediate", "final"}:
                reasons.add("wrong_checkpoint")
            else:
                offset = point["step"]
                if remaining and offset:
                    reasons.add("out_of_order")
        completed += offset
        for index, step in enumerate(variable.get("steps", []), 1):
            if "hypothetical_prefix_entries" in step:
                reasons.add("unsigned")
                continue
            if index <= offset:
                continue
            remaining = True
            item = inputs[(name, step["file_sha256"])]
            changes.append(
                {
                    "variable": name,
                    "step": index,
                    "name": f"{completed + len(changes) + 1:02d}{name.upper()}.BIN",
                    "file_sha256": item.digest,
                    "bytes": item.size,
                    "added_lists": step["added_lists"],
                    "result_bytes": step["result_bytes"],
                }
            )
    if reasons:
        changes = []
    if result["status"] in {"exact", "partial", "modeled"} and reasons & {
        "wrong_checkpoint",
        "out_of_order",
        "trust_changed",
        "other_change",
    }:
        result["status"] = "checkpoint_mismatch"
    media: Report = {
        "state": "blocked" if reasons else "preview" if changes else "nothing_to_write",
        "reasons": sorted(reasons),
        "requires": sorted(required),
        "completed_steps": completed,
        "files": changes,
    }
    result["media"] = media
    content: dict[str, bytes] = {}
    if changes:
        for row in changes:
            content[row["name"]] = inputs[(row["variable"], row["file_sha256"])].raw
        content[ORDER] = _instructions(result)
        media["plan_sha256"] = _token(case, result, checkpoint, max_states)
    return Plan(result, content)


def verify(folder: Path, expected: dict[str, bytes]) -> None:
    """Check every entry against independently reconstructed bytes, including the order sheet."""
    if not expected:
        raise InputError("empty_media", "No verified update plan is available for comparison.")
    if not exists(folder):
        raise InputError(
            "media_folder",
            "No SBFILES folder here. Select the mounted directory containing SBFILES.",
        )
    check_directory(folder)
    if PENDING not in expected and exists(folder / PENDING):
        raise InputError("media_pending", f"An incomplete write was detected. {RETRY}")
    seen = set()
    with os.scandir(folder) as entries:
        for entry in entries:
            if entry.name not in expected or entry.name in seen:
                if entry.name.startswith(".") or entry.name.lower() in ("desktop.ini", "thumbs.db"):
                    raise InputError(
                        "media_metadata",
                        "Hidden files in SBFILES may be system metadata. Inspect them, move them out of the folder and verify again.",
                    )
                raise InputError("media_extra", f"Unexpected file in SBFILES. {VERIFY_OPTIONS}")
            data = expected[entry.name]
            try:
                matches = read_bytes(folder / entry.name, len(data)) == data
            except InputError as exc:
                if exc.code != "file_size":
                    raise
                matches = False
            if not matches:
                raise InputError(
                    "media_changed", f"A staged file differs from the new plan. {VERIFY_OPTIONS}"
                )
            seen.add(entry.name)
    if not seen:
        raise InputError("media_pending", f"SBFILES is empty. {RETRY}")
    if seen != set(expected):
        raise InputError("media_missing", f"An expected file is missing. {VERIFY_OPTIONS}")


def transfer(
    proposal: Plan,
    destination: Path,
    *,
    root: Path,
    store: Path | None,
    checkpoint: Path | None,
    verify_only: bool = False,
    confirm: str | None = None,
    accept_partial: bool = False,
    accept_modeled_kek: bool = False,
) -> Report:
    media = proposal.report["media"]
    if not proposal.content or media["state"] != "preview":
        hint = VERIFY_OPTIONS if verify_only else "Review the offline prepare result."
        raise InputError("media_blocked", f"No writable plan. {hint}")
    volume = directory(destination)
    folder = volume / FOLDER
    separate(folder, root, store, checkpoint)
    if verify_only:
        verify(folder, proposal.content)
        return {
            **proposal.report,
            "media": {**media, "state": "verified", "filesystem": filesystem(volume)},
        }
    if confirm != media["plan_sha256"]:
        raise InputError(
            "confirmation", "Preview again and pass the matching --confirm plan digest."
        )
    if "partial" in media["requires"] and not accept_partial:
        raise InputError("partial_evidence", "Partial evidence requires explicit --accept-partial.")
    if "modeled_kek" in media["requires"] and not accept_modeled_kek:
        raise InputError("modeled_kek", "Unconfirmed KEK changes require --accept-modeled-kek.")
    if exists(folder):
        raise InputError(
            "exists", "SBFILES already exists. Verify it or move it off the drive before retrying."
        )
    space(volume, sum(map(len, proposal.content.values())) + 65536 * (len(proposal.content) + 1))
    volume_type = filesystem(volume)
    marker = folder / PENDING
    warning = b"Incomplete. Do not use this folder.\r\n"
    created = False
    try:
        folder.mkdir(mode=0o700)
        created = True
        write_new(marker, warning)
        for name, raw in proposal.content.items():
            write_new(folder / name, raw)
        verify(folder, {**proposal.content, marker.name: warning})
        marker.unlink()
        verify(folder, proposal.content)
    except KeyboardInterrupt as exc:
        raise InputError("interrupted", f"Media write interrupted. {RETRY}") from exc
    except (OSError, InputError) as exc:
        if not created:
            raise InputError(
                "media_create",
                "Cannot create SBFILES. Check the destination, write protection and folder permissions.",
            ) from exc
        raise InputError("media_readback", f"Media write or verification failed. {RETRY}") from exc
    return {
        **proposal.report,
        "media": {**media, "state": "written", "filesystem": volume_type},
    }
