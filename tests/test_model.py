import itertools
from dataclasses import replace
from hashlib import sha256

import pytest
from conftest import hashes, update

from sb_reconcile import model
from sb_reconcile.efi import LIST, SHA256, decode, event_hash, split_update
from sb_reconcile.errors import InputError
from sb_reconcile.model import Target, hypothesis, normalize, solve

START = decode(hashes(1, 2))
END = START.raw + hashes(3) + hashes(4)
EVENT = event_hash("dbx", END)


def test_tcg_encoding():
    # TCG UEFI_VARIABLE_DATA. GUID, two 64-bit lengths, UTF-16LE label, data.
    prefix = bytes.fromhex(
        "cbb219d73a3d9645a3bcdad00e67656f03000000000000000300000000000000640062007800"
    )
    assert event_hash("dbx", b"abc") == sha256(prefix + b"abc").hexdigest()
    assert event_hash("dbx", b"abc") != event_hash("db", b"abc")


@pytest.mark.parametrize(
    "bad",
    [
        b"",
        b"\x00" * 4,
        START.raw + b"x",
        START.raw[:-1],
        bytes(28),
        LIST.pack(SHA256, 28, 0, 0),
        LIST.pack(SHA256, 28, 1, 48),
        LIST.pack(SHA256, 28, 0, 19),
        LIST.pack(SHA256, 0xFFFFFFFF, 0, 48),
        LIST.pack(SHA256, 29, 0, 48) + b"\xff",
        LIST.pack(SHA256, 29, 1, 48) + b"\x00",
        hashes(1) * 2049,
    ],
)
def test_invalid_lists(bad):
    with pytest.raises(InputError):
        decode(bad)


@pytest.mark.parametrize("bad", [b"", b"garbage" * 10, bytes(41), bytes(100) + hashes(1)])
def test_invalid_envelope(bad):
    with pytest.raises(InputError):
        split_update(bad)


def test_unknown_type_carried_unchanged_in_starting_state_only():
    other = decode(LIST.pack(bytes(16), 28 + 2 + 17, 2, 17) + bytes(19))
    assert other.groups[0].encode() == other.raw
    assert other.groups[0].label == "other"
    target = Target(reference=other.raw + hashes(3))
    result = solve("dbx", other, [update(hashes(3))], target)
    assert result.candidate.raw == other.raw + hashes(3)
    with pytest.raises(InputError, match="SHA-256"):
        solve("dbx", START, [update(other.raw)], Target(reference=START.raw + other.raw))


def test_replay_uses_type_owner_and_layout():
    a, b = update(hashes(2, 3)), update(hashes(3, 4))
    for pool in ([a, b], [b, a]):
        result = solve("dbx", START, pool, Target(expected=EVENT))
        assert result.status == "exact"
        assert result.candidate.raw == END
        assert [s.update for s in result.candidate.steps] == [a, b]
    assert event_hash("dbx", START.raw + hashes(3, 4)) != EVENT
    assert solve("dbx", START, [b], Target(expected=EVENT)).status == "no_match"
    different = hashes(1, owner=1)
    assert (
        solve("dbx", START, [update(different)], Target(reference=START.raw + different)).status
        == "exact"
    )
    assert (
        solve("dbx", START, [update(hashes(2, 3) + hashes(4))], Target(reference=END)).status
        == "exact"
    )
    with pytest.raises(InputError, match="repeats"):
        solve("dbx", START, [update(hashes(3, 3))], Target(reference=END))


def test_duplicate_path_and_nonappend():
    pool = [update(hashes(2, 3)), update(hashes(3))]
    event = event_hash("dbx", START.raw + hashes(3))
    result = solve("dbx", START, pool, Target(expected=event[:4] + "..." + event[-4:]))
    assert (result.status, result.states, result.matches) == ("partial", 2, 1)
    assert solve("dbx", START, pool, Target(reference=hashes(2))).reason == "outside_append_model"


def test_checkpoint_chooses_compatible_history_under_shared_limits(monkeypatch):
    first = update(hashes(3))
    second = update(hashes(3, 4))
    combined = update(hashes(3) + hashes(4))
    observed = START.raw + hashes(3)
    pool = [combined, first, second]
    assert len(solve("dbx", START, pool, Target(reference=END)).candidate.steps) == 1
    partial = Target(expected=EVENT[:4] + "..." + EVENT[-4:])
    for ordered in itertools.permutations(pool):
        for target in (Target(reference=END), Target(expected=EVENT), partial):
            result = solve("dbx", START, list(ordered), target, checkpoint=observed)
            assert result.candidate.steps[0].update == first
            assert result.candidate.raw == END
            assert len(result.candidate.steps) == 2
    via = solve("dbx", START, pool, partial, checkpoint=observed, max_states=3)
    assert (via.status, via.states, via.matches, via.candidate) == ("incomplete", 3, 1, None)
    via = solve("dbx", START, pool, partial, checkpoint=observed, max_states=4)
    assert via.status == "partial" and via.states == 4
    monkeypatch.setattr(model, "matches", lambda *_: True)
    assert solve("dbx", START, pool, partial, checkpoint=END).status == "ambiguous"


def test_checkpoint_cannot_split_a_multilist_update():
    result = solve(
        "dbx",
        START,
        [update(hashes(3) + hashes(4))],
        Target(reference=END),
        checkpoint=START.raw + hashes(3),
    )
    assert result.status == "exact" and len(result.candidate.steps) == 1


def test_unreachable_checkpoint_keeps_starting_match():
    goal = Target(expected=event_hash("dbx", START.raw))
    result = solve("dbx", START, [update(hashes(3))], goal, checkpoint=START.raw + hashes(4))
    assert result.status == "exact" and result.candidate.steps == ()
    assert result.states == 1


def test_all_small_permutations_against_independent_oracle():
    batches = [(2, 4), (3, 5), (3, 6, 7), (4, 5)]
    pool = [update(hashes(*group)) for group in batches]
    for order in itertools.permutations(batches):
        raw = START.raw
        existing = {1, 2}
        for group in order:
            fresh = [n for n in group if n not in existing]
            if fresh:
                raw += hashes(*fresh)
                existing.update(fresh)
        result = solve("dbx", START, pool, Target(reference=raw))
        assert result.candidate.raw == raw


def test_hypotheses_never_give_exact_status():
    source = update(hashes(2, 3, 4))
    guess = hypothesis(source, 2)
    result = solve("dbx", START, [source, guess], Target(reference=END))
    assert result.status == "hypothesis"
    assert result.candidate.steps[0].update.inferred_count == 2
    for size in (0, -1, 3, 4):
        with pytest.raises(InputError):
            hypothesis(source, size)


def test_partial_can_be_ambiguous_or_unfinished(monkeypatch):
    monkeypatch.setattr(model, "matches", lambda *_: True)
    target = Target(expected="1234...abcd")
    result = solve("dbx", START, [update(hashes(3))], target)
    assert (result.status, result.matches, result.candidate) == ("ambiguous", 2, None)
    result = solve("dbx", START, [update(hashes(3))], target, max_states=1)
    assert (result.status, result.matches, result.candidate) == ("incomplete", 1, None)
    monkeypatch.setattr(model, "MAX_WORK", 0)
    assert solve("dbx", START, [update(hashes(3))], target).reason == "records"
    monkeypatch.setattr(model, "MAX_HASH_BYTES", 0)
    assert solve("dbx", START, [], target).reason == "bytes"


def test_noop_and_constraints():
    assert normalize(" CDEF…1234 ") == "cdef...1234"
    for bad in ("abcd", "1234....abcd", "g" * 64, "a" * 63, "1111...2222..."):
        with pytest.raises(InputError):
            normalize(bad)
    target = Target(expected=EVENT, reference=END, layout=(2, 1, 1))
    with pytest.raises(InputError, match="disagrees"):
        solve("dbx", START, [], replace(target, observed="1" * 64))
    with pytest.raises(InputError, match="disagree"):
        solve("dbx", START, [], replace(target, expected="1" * 64))
    with pytest.raises(InputError, match="counts"):
        solve("dbx", START, [], replace(target, layout=(2, 2)))
    assert solve("dbx", START, [], Target(reference=START.raw)).candidate.steps == ()
    assert (
        solve("dbx", START, [update(hashes(3, 4))], Target(expected=EVENT, layout=(2, 1, 1))).states
        == 1
    )
    with pytest.raises(InputError):
        solve("dbx", START, [], Target(preview=True))


def test_large_forward_reconstruction():
    # Cumulative and overlapping synthetic inputs in reverse order.
    sizes = [6, 184, 5, 40, 1, 169, 1, 1, 11, 2]
    pool = []
    raw = hashes(*range(77))
    current = decode(raw)
    first = 77
    for size in sizes:
        raw += hashes(*range(first, first + size))
        pool.append(update(hashes(*range(first + size))))
        first += size
    goal = event_hash("dbx", raw)
    result = solve("dbx", current, pool[::-1], Target(expected=goal[:4] + "..." + goal[-4:]))
    assert result.status == "partial"
    assert len(result.candidate.raw) == 24164
    assert result.candidate.raw == raw and len(result.candidate.steps) == 10
    assert sum(decode(raw).counts) == 497
