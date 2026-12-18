"""High-level operations shared by the CLI and local automation."""

from __future__ import annotations

import struct
from collections import Counter
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from typing import Any

from .efi import MUTABLE, NAMESPACES, SHA256, Database, Group, decode, event_hash
from .errors import InputError
from .inputs import Case, File, check_directory, load_case, load_files
from .model import DEFAULT_STATES, Result, Target, Update, hypothesis, solve
from .verify import openssl_binary, verify_update

Report = dict[str, Any]
TRUST_ERRORS = {
    "signature_failed",
    "no_anchors",
    "historical_window",
    "expired_chain",
    "future_chain",
}


def inventory(name: str, database: Database, details: bool) -> Report:
    summary: Report = {
        "bytes": len(database.raw),
        "entries": sum(database.counts),
        "lists": list(database.counts),
        "types": [g.label for g in database.groups],
    }
    if details:
        summary["variable_sha256"] = sha256(database.raw).hexdigest()
        summary["event_sha256"] = event_hash(name, database.raw)
        summary["certificate_sha256"] = [
            sha256(cert).hexdigest() for cert in database.certificates()
        ]
    return summary


def inspect(databases: dict[str, Database], *, details: bool = False) -> Report:
    return {name: inventory(name, db, details) for name, db in databases.items()}


def _records(db: Database | None) -> Counter[tuple[bytes, bytes]]:
    return Counter((g.kind, r) for g in db.groups for r in g.records) if db else Counter()


def compare(
    before: dict[str, Database], after: dict[str, Database], *, details: bool = False
) -> Report:
    results = {}
    for name in NAMESPACES:
        first, second = before.get(name), after.get(name)
        if first is None and second is None:
            continue
        old, new = _records(first), _records(second)
        if first is None:
            change = "only_after"
        elif second is None:
            change = "only_before"
        elif first.raw == second.raw:
            change = "identical"
        elif old == new:
            change = "order_or_layout"
        elif second.raw.startswith(first.raw):
            change = "appended"
        else:
            change = "changed"
        results[name] = {
            "change": change,
            "added": sum((new - old).values()),
            "removed": sum((old - new).values()),
            "before": inventory(name, first, details) if first else None,
            "after": inventory(name, second, details) if second else None,
        }
    return results


def catalog(
    root: Path, store: Path | None = None
) -> tuple[list[Report], dict[tuple[str, int], str]]:
    check_directory(root)
    files = load_case(root, store).files if store else load_files(root / "updates")
    if not files:
        raise InputError(
            "empty_catalog", "Put signed files under updates/KEK, updates/db or updates/dbx."
        )
    records = [
        {
            "variable": f.variable,
            "number": f.ordinal,
            "file_sha256": f.digest,
            "bytes": f.size,
            "lists": list(f.envelope.database.counts),
        }
        for f in files
    ]
    return records, {(f.variable, f.ordinal): f.filename for f in files}


def _verify(
    files: list[File],
    binary: str,
    anchors: tuple[bytes, ...],
    historical: bool,
    augmented: tuple[bytes, ...] = (),
) -> tuple[list[Update], set[str]]:
    items = []
    dependent: set[str] = set()
    for file in files:
        try:
            try:
                verify_update(binary, file.envelope, file.variable, anchors, historical=historical)
            except InputError as exc:
                if not augmented or exc.code not in TRUST_ERRORS:
                    raise
                verify_update(
                    binary, file.envelope, file.variable, augmented, historical=historical
                )
                dependent.add(file.digest)
        except InputError as exc:
            raise InputError(exc.code, f"{file.variable} file #{file.ordinal}. {exc}") from exc
        items.append(Update(file.digest, file.envelope.database))
    return items, dependent


def _report(
    name: str, current: Database, outcome: Result, numbers: dict[str, int], details: bool
) -> Report:
    result: Report = {
        "status": outcome.status,
        "evidence": outcome.evidence,
        "states": outcome.states,
        "matches_seen": outcome.matches,
        "initial": inventory(name, current, details),
    }
    if outcome.reason:
        result["reason"] = outcome.reason
    if outcome.candidate is not None:
        result["sequence_claim"] = (
            "one_possible_sequence" if outcome.candidate.steps else "unchanged"
        )
        steps = []
        for step in outcome.candidate.steps:
            source = step.update.fingerprint
            entry: Report = {
                "file_number": numbers[source],
                "file_sha256": source,
                "added_lists": list(step.appended),
                "result_bytes": step.size,
            }
            if step.update.inferred_count is not None:
                entry["hypothetical_prefix_entries"] = step.update.inferred_count
            steps.append(entry)
        result["steps"] = steps
        result["result"] = inventory(name, decode(outcome.candidate.raw), details)
    return result


def _include_prefixes(case: Case, updates: list[Update]) -> None:
    by_hash = {u.fingerprint: u for u in updates}
    signed = {u.database.raw for u in updates}
    existing: set[bytes] = set()
    for source, size in case.prefixes:
        if source not in by_hash:
            raise InputError("prefix_source", "A hypothesis refers to an unknown dbx source file.")
        proposed = hypothesis(by_hash[source], size)
        if proposed.database.raw in signed:
            continue
        if proposed.database.raw in existing:
            raise InputError("prefix_duplicate", "A proposed prefix duplicates another payload.")
        existing.add(proposed.database.raw)
        updates.append(proposed)


def _checkpoint(current: Database, outcome: Result, observed: Database | None) -> Report:
    """Identify exact byte boundaries only. Counts alone do not identify a snapshot."""
    if observed is None:
        return {"state": "missing_variable"}
    if outcome.candidate is None:
        return {"state": "unresolved"}
    if current.raw == observed.raw:
        return {"state": "unchanged", "step": 0}
    candidate = outcome.candidate
    if candidate.raw.startswith(observed.raw):
        for index, step in enumerate(candidate.steps, 1):
            if len(observed.raw) == step.size:
                return {
                    "state": "final" if index == len(candidate.steps) else "intermediate",
                    "step": index,
                }
    return {"state": "outside_sequence"}


def _reconcile(
    case: Case,
    *,
    historical: bool = False,
    details: bool = False,
    max_states: int = DEFAULT_STATES,
    checkpoint: dict[str, Database] | None = None,
) -> tuple[Report, Database | None]:
    binary = openssl_binary() if case.files else ""
    results: Report = {}
    kek = case.current.get("KEK")
    modeled_kek = False
    for name in MUTABLE:
        if name not in case.targets:
            continue
        current = case.current[name]
        target = case.targets[name]
        sources = [f for f in case.files if f.variable == name]
        trust = case.current.get("PK" if name == "KEK" else "KEK")
        if sources and (trust is None or (name == "KEK" and trust.counts != (1,))):
            raise InputError(
                "anchor_export", f"Supply the required PK or KEK export to verify {name}."
            )
        augmented = kek.certificates() if name != "KEK" and modeled_kek and kek else ()
        try:
            updates, dependent = _verify(
                sources, binary, trust.certificates() if trust else (), historical, augmented
            )
        except InputError as exc:
            if (
                name == "KEK"
                or "KEK" not in case.targets
                or kek is not None
                or exc.code not in TRUST_ERRORS
            ):
                raise
            results[name] = {"status": "blocked", "reason": "unresolved_kek"}
            continue
        # Prefer exported trust, then smaller files for equivalent cumulative updates.
        sizes = {f.digest: f.size for f in sources}
        updates.sort(
            key=lambda u: (u.fingerprint in dependent, sizes[u.fingerprint], u.fingerprint)
        )
        if name == "dbx" and case.prefixes:
            _include_prefixes(case, updates)
        observed = checkpoint.get(name) if checkpoint is not None else None
        result = solve(
            name,
            current,
            updates,
            target,
            max_states,
            checkpoint=observed.raw if observed else None,
        )
        # Equivalent file copies share a fingerprint. Consistently cite the first copy.
        numbers = {f.digest: f.ordinal for f in reversed(sources)}
        detail = _report(name, current, result, numbers, details)
        detail["observed_checked"] = target.observed is not None
        if checkpoint is not None:
            detail["checkpoint"] = _checkpoint(current, result, observed)
        detail["verified_files"] = len(sources)
        if sources:
            detail["anchors"] = (
                "exported_pk" if name == "KEK" else ("modeled_kek" if dependent else "exported_kek")
            )
            if dependent:
                detail["modeled_kek_files"] = sorted(numbers[digest] for digest in dependent)
            if any(step["file_sha256"] in dependent for step in detail.get("steps", [])):
                detail["kek_evidence"] = results["KEK"]["status"]
                if detail["kek_evidence"] in ("partial", "modeled") and detail["status"] == "exact":
                    detail["status"] = "conditional"
        results[name] = detail
        if name == "KEK":
            kek = decode(result.candidate.raw) if result.candidate else None
            modeled_kek = kek is not None and kek.raw != current.raw
    priority = (
        "incomplete",
        "ambiguous",
        "no_match",
        "hypothesis",
        "partial",
        "modeled",
        "exact",
    )
    status = next(s for s in priority if any(item["status"] == s for item in results.values()))
    if status == "exact" and any(
        v.get("checkpoint", {}).get("state") in ("outside_sequence", "missing_variable")
        for v in results.values()
    ):
        status = "checkpoint_mismatch"
    return {
        "status": status,
        "variables": results,
        "certificate_time": ("historical" if historical else "current")
        if case.files
        else "not_applicable",
    }, kek


def analyze(
    case: Case,
    *,
    historical: bool = False,
    details: bool = False,
    max_states: int = DEFAULT_STATES,
    checkpoint: dict[str, Database] | None = None,
) -> Report:
    report, _ = _reconcile(
        case, historical=historical, details=details, max_states=max_states, checkpoint=checkpoint
    )
    return report


def resolve_kek(case: Case, *, historical: bool) -> Database | None:
    """Use the same KEK search and signature checks before retrieving dependent candidates."""
    if "KEK" not in case.targets:
        return case.current.get("KEK")
    subset = replace(
        case,
        files=[f for f in case.files if f.variable == "KEK"],
        targets={"KEK": case.targets["KEK"]},
        prefixes=(),
    )
    _, kek = _reconcile(subset, historical=historical)
    return kek


def demo(*, details: bool = False) -> Report:
    """Exercise ordering and duplicate suppression with deterministic, unsigned dummy records."""

    def group(*numbers: int) -> bytes:
        records = tuple(bytes(16) + sha256(struct.pack("<I", n)).digest() for n in numbers)
        return Group(SHA256, b"", 48, records).encode()

    initial = decode(group(1, 2))
    # Build the reference independently from the search.
    reference = initial.raw + group(3) + group(4) + group(5, 6)
    updates = [
        Update(sha256(b).hexdigest(), decode(b)) for b in (group(5, 6), group(3, 4), group(2, 3))
    ]
    outcome = solve("dbx", initial, updates, Target(expected=event_hash("dbx", reference)))
    summary = _report(
        "dbx", initial, outcome, {u.fingerprint: i for i, u in enumerate(updates, 1)}, details
    )
    return {
        "status": outcome.status,
        "certificate_time": "not_applicable",
        "variables": {"dbx": summary},
    }
