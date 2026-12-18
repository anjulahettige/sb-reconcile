"""Bounded forward modeling of ordered, append-only firmware updates."""

from __future__ import annotations

import re
from dataclasses import dataclass
from hashlib import sha256

from .efi import MAX_BYTES, MAX_ENTRIES, MAX_LISTS, SHA256, Database, Group, decode, event_hash
from .errors import InputError

DEFAULT_STATES = 50_000
MAX_STATES = 250_000
MAX_UPDATES = 32
# Additional per-variable work caps also bound cases with many redundant edges.
MAX_WORK = 35_000_000
MAX_HASH_BYTES = 2_000_000_000


def normalize(value: str) -> str:
    token = value.strip().lower().replace("…", "...")
    if not re.fullmatch(r"[0-9a-f]{64}|[0-9a-f]{4}\.\.\.[0-9a-f]{4}", token):
        raise InputError(
            "digest",
            "Expected a 64-digit SHA-256 event digest or four hex digits on each side of an ellipsis.",
        )
    return token


def matches(pattern: str, actual: str) -> bool:
    return pattern == actual if len(pattern) == 64 else pattern == actual[:4] + "..." + actual[-4:]


@dataclass(frozen=True, slots=True)
class Target:
    expected: str | None = None
    observed: str | None = None
    reference: bytes | None = None
    layout: tuple[int, ...] | None = None
    preview: bool = False

    @property
    def evidence(self) -> str:
        if self.preview:
            return "simulation"
        if self.reference is not None:
            return "reference"
        if self.expected is None:
            raise InputError("no_target", "Provide an expected event digest or a reference export.")
        return "full_event" if len(self.expected) == 64 else "partial_event"

    def check(self, name: str, current: Database) -> None:
        if self.observed and not matches(self.observed, event_hash(name, current.raw)):
            raise InputError(
                "observed_mismatch",
                f"The {name} export disagrees with the observed event. Check the snapshot and variable.",
            )
        if self.reference is not None:
            reference = decode(self.reference)
            if self.expected and not matches(self.expected, event_hash(name, self.reference)):
                raise InputError(
                    "reference_mismatch", f"The {name} reference and expected event disagree."
                )
            if self.layout is not None and reference.counts != self.layout:
                raise InputError(
                    "reference_layout",
                    f"The {name} reference conflicts with the requested list counts.",
                )

    def viable(self, raw: bytes, counts: tuple[int, ...]) -> bool:
        return (self.reference is None or self.reference.startswith(raw)) and (
            self.layout is None or self.layout[: len(counts)] == counts
        )

    def accepts(self, name: str, raw: bytes, counts: tuple[int, ...]) -> bool:
        if self.layout is not None and self.layout != counts:
            return False
        if self.reference is not None:
            return self.reference == raw
        return self.expected is not None and matches(self.expected, event_hash(name, raw))


@dataclass(frozen=True, slots=True)
class Update:
    fingerprint: str
    database: Database
    inferred_count: int | None = None


@dataclass(frozen=True, slots=True)
class Step:
    update: Update
    appended: tuple[int, ...]
    size: int


@dataclass(frozen=True, slots=True)
class Candidate:
    raw: bytes
    steps: tuple[Step, ...]


@dataclass(frozen=True, slots=True)
class Result:
    status: str
    evidence: str
    states: int
    matches: int
    candidate: Candidate | None = None
    reason: str | None = None


def hypothesis(source: Update, size: int) -> Update:
    """Model an old cumulative list in memory. Never label a prefix as signed."""
    groups = source.database.groups
    if (
        source.inferred_count is not None
        or len(groups) != 1
        or groups[0].kind != SHA256
        or not 0 < size < len(groups[0].records)
    ):
        raise InputError("prefix_source", "A hypothesis must shorten one signed SHA-256 list.")
    raw = groups[0].encode(groups[0].records[:size])
    return Update(source.fingerprint, decode(raw), size)


Record = tuple[bytes, bytes]


@dataclass(frozen=True, slots=True)
class Segment:
    group: Group
    keys: frozenset[Record]
    encoded: bytes


def _prepare(updates: list[Update]) -> list[tuple[Update, list[Segment]]]:
    prepared = []
    for item in updates:
        item.database.supported()
        segments = []
        unique: set[Record] = set()
        for group in item.database.groups:
            keys = frozenset((group.kind, record) for record in group.records)
            if len(keys) != len(group.records) or not keys.isdisjoint(unique):
                raise InputError(
                    "duplicate_payload",
                    "A single update repeats records. Firmware behavior may differ.",
                )
            segments.append(Segment(group, keys, group.encode()))
            unique.update(keys)
        prepared.append((item, segments))
    return prepared


class _Limit(Exception):
    pass


def solve(
    name: str,
    current: Database,
    updates: list[Update],
    target: Target,
    max_states: int = DEFAULT_STATES,
    *,
    checkpoint: bytes | None = None,
) -> Result:
    """Search distinct database states. Equal states can safely share their descendants."""
    target.check(name, current)
    evidence = target.evidence
    if len(updates) > MAX_UPDATES or not 1 <= max_states <= MAX_STATES:
        raise InputError("search_size", "Excessive update count or invalid search budget.")
    if target.preview and (name != "KEK" or len(updates) != 1 or target != Target(preview=True)):
        raise InputError(
            "preview",
            "KEK preview needs exactly one signed KEK update. Use discover to check for a PK match or supply the signed file under updates/KEK.",
        )
    initial = {(g.kind, r) for g in current.groups for r in g.records}
    prepared = _prepare(updates)
    # False marks a state explored only toward the checkpoint. Revisit its other edges later.
    visited: dict[bytes, bool] = {}
    found: list[Candidate] = []
    reached = False
    work = hashed = 0

    def complete() -> bool:
        return len(found) > 1 or (bool(found) and evidence in ("reference", "full_event"))

    def visit(
        raw: bytes,
        counts: tuple[int, ...],
        present: set[Record],
        steps: tuple[Step, ...],
        toward: bytes | None = None,
    ) -> None:
        nonlocal work, hashed, reached
        hashed += len(raw)
        if hashed > MAX_HASH_BYTES:
            raise _Limit("bytes")
        if not target.viable(raw, counts):
            return
        if toward is not None:
            if not toward.startswith(raw):
                return
            if raw == toward:
                reached = True
                toward = None
        key = sha256(raw).digest()
        if key in visited:
            if visited[key] or toward is not None:
                return
        elif len(visited) >= max_states:
            raise _Limit("states")
        visited[key] = toward is None
        if toward is None and target.accepts(name, raw, counts):
            found.append(Candidate(raw, steps))
            if complete():
                return
        if target.layout and len(counts) == len(target.layout):
            return
        advanced = False
        for item, segments in prepared:
            parts = []
            added: set[Record] = set()
            layout = []
            for segment in segments:
                work += len(segment.keys)
                if work > MAX_WORK:
                    raise _Limit("records")
                novel = segment.keys - present
                if not novel:
                    continue
                added.update(novel)
                layout.append(len(novel))
                if len(novel) == len(segment.keys):
                    parts.append(segment.encoded)
                else:
                    group = segment.group
                    keep = tuple(r for r in group.records if (group.kind, r) in novel)
                    parts.append(group.encode(keep))
            if not parts:
                continue
            advanced = True
            new_counts = counts + tuple(layout)
            size = len(raw) + sum(map(len, parts))
            if toward is not None and size > len(toward):
                continue
            if size > MAX_BYTES or len(new_counts) > MAX_LISTS or sum(new_counts) > MAX_ENTRIES:
                raise _Limit("database")
            next_step = Step(item, tuple(layout), size)
            visit(raw + b"".join(parts), new_counts, present | added, (*steps, next_step), toward)
            if complete() or (toward is not None and reached):
                return
        if toward is None and target.preview and not advanced:
            found.append(Candidate(raw, steps))

    try:
        # A checkpoint can select a history, but must never remove alternative partial matches.
        if (
            checkpoint is not None
            and len(current.raw) < len(checkpoint)
            and checkpoint.startswith(current.raw)
            and (target.reference is None or target.reference.startswith(checkpoint))
        ):
            visit(current.raw, current.counts, initial, (), checkpoint)
        if not complete():
            visit(current.raw, current.counts, initial, ())
    except _Limit as error:
        return Result("incomplete", evidence, len(visited), len(found), reason=str(error))
    if not found:
        reason = "no_candidate"
        if target.reference is not None and not target.reference.startswith(current.raw):
            reason = "outside_append_model"
        return Result("no_match", evidence, len(visited), 0, reason=reason)
    if len(found) > 1:
        return Result("ambiguous", evidence, len(visited), len(found))
    chosen = found[0]
    status = {"partial_event": "partial", "simulation": "modeled"}.get(evidence, "exact")
    if any(step.update.inferred_count for step in chosen.steps):
        status = "hypothesis"
    return Result(status, evidence, len(visited), 1, chosen)
