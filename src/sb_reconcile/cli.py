"""Human CLI and versioned JSON protocol."""

from __future__ import annotations

import argparse
import json
import sys
from importlib.resources import files
from pathlib import Path
from typing import Any, NoReturn

from . import __version__
from .errors import InputError
from .inputs import load_case, load_export
from .model import DEFAULT_STATES, MAX_STATES
from .service import Report, analyze, catalog, compare, demo, inspect
from .sources import lookup

EXITS = {
    "ok": 0,
    "exact": 0,
    "partial": 3,
    "modeled": 3,
    "hypothesis": 3,
    "ambiguous": 3,
    "incomplete": 3,
    "checkpoint_mismatch": 3,
    "no_match": 4,
    "error": 2,
}


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # Never echo user-controlled input in diagnostic JSON.
        raise InputError(
            "arguments", "Invalid arguments. Run sb-reconcile --help or COMMAND --help."
        )


def parser() -> Parser:
    cli = Parser(
        prog="sb-reconcile",
        description="Offline Secure Boot analysis. Reads copies of firmware variables and local update files.",
        allow_abbrev=False,
    )
    cli.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    cli.add_argument("--json", action="store_true", help="emit JSON for automation")
    commands = cli.add_subparsers(dest="command", required=True)
    for command, summary in (
        ("demo", "model a synthetic dbx case without files or OpenSSL"),
        ("inspect", "summarize a directory of exported variables"),
        ("compare", "compare two snapshots including record order and grouping"),
        ("catalog", "index update files in CASE/updates without checking signatures"),
        ("sources", "compare local dbx files with an offline Winbindex dbxupdate.bin index"),
        ("analyze", "verify updates and model the targets in a case directory"),
        ("schema", "print the JSON schema for targets or reports"),
    ):
        sub = commands.add_parser(command, help=summary, description=summary, allow_abbrev=False)
        sub.add_argument(
            "--json",
            action="store_true",
            default=argparse.SUPPRESS,
            help="write machine-readable output",
        )
        if command in ("inspect", "compare", "demo", "analyze"):
            sub.add_argument(
                "--details",
                action="store_true",
                help="include local event and certificate hashes (sensitive)",
            )
        if command == "inspect":
            sub.add_argument("export", type=Path)
        elif command == "compare":
            sub.add_argument("before", type=Path)
            sub.add_argument("after", type=Path)
        elif command in ("catalog", "analyze"):
            sub.add_argument(
                "case",
                type=Path,
                help="directory containing export/, updates/ and targets.json or reference/",
            )
            if command == "catalog":
                sub.add_argument(
                    "--names", action="store_true", help="show escaped local filenames in text only"
                )
            else:
                sub.add_argument(
                    "--checkpoint",
                    type=Path,
                    help="prefer a history through a second export and report its exact step",
                )
                sub.add_argument(
                    "--historical",
                    action="store_true",
                    help="validate each signature chain at a modeled past time",
                )
                sub.add_argument(
                    "--max-states",
                    type=int,
                    default=DEFAULT_STATES,
                    help=f"state budget per variable (default {DEFAULT_STATES}, up to {MAX_STATES})",
                )
        elif command == "sources":
            sub.add_argument("case", type=Path)
            sub.add_argument("index", type=Path, help="local dbxupdate.bin JSON or JSON.gz index")
        elif command == "schema":
            sub.add_argument("kind", choices=("targets", "report"))
    return cli


def _run(args: argparse.Namespace) -> tuple[Report, dict[tuple[str, int], str]]:
    command = args.command
    data: Report = {"status": "ok"}
    names: dict[tuple[str, int], str] = {}
    if command == "inspect":
        data["variables"] = inspect(load_export(args.export), details=args.details)
    elif command == "compare":
        data["variables"] = compare(
            load_export(args.before), load_export(args.after), details=args.details
        )
    elif command == "catalog":
        if args.names and args.json:
            raise InputError(
                "arguments", "Filename display is available only for local text output."
            )
        data["files"], mapping = catalog(args.case)
        if args.names:
            names = mapping
        data["signature_check"] = "not_performed"
    elif command == "sources":
        data = lookup(args.case, args.index)
    elif command == "demo":
        data = demo(details=args.details)
        data["synthetic"] = True
    else:
        if not 1 <= args.max_states <= MAX_STATES:
            raise InputError("search_size", f"Use a state budget between 1 and {MAX_STATES}.")
        data = analyze(
            load_case(args.case),
            historical=args.historical,
            details=args.details,
            max_states=args.max_states,
            checkpoint=load_export(args.checkpoint) if args.checkpoint is not None else None,
        )
    return data, names


def _describe(summary: Report) -> str:
    counts = ", ".join(map(str, summary["lists"]))
    return f"{summary['entries']} entries, {summary['bytes']} bytes, lists [{counts}]"


def _summary(label: str, item: Report) -> None:
    print(f"{label}  {_describe(item)}")
    if "other" in item["types"]:
        print("    Includes opaque signature types. Only their structure was checked.")
    if "event_sha256" in item:
        print("    Event SHA-256     ", item["event_sha256"])
        print("    Variable SHA-256  ", item["variable_sha256"])
        for cert in item["certificate_sha256"]:
            print("    Certificate SHA-256  ", cert)


def _text(doc: Report, names: dict[tuple[str, int], str]) -> None:
    command = doc["command"]
    if command == "sources":
        print("Unverified metadata. Missing indexed versions may be irrelevant to this device.")
        if doc["incomplete_versions"]:
            print(f"Incomplete index records skipped  {doc['incomplete_versions']}")
        for row in doc["versions"]:
            mark = "present" if row["present"] else "absent"
            sources = (["base image"] if row["base_image"] else []) + row["packages"]
            print(f"{mark}  {row['bytes']} bytes  {row['file_sha256']}  {', '.join(sources[:4])}")
            guess = row["estimated_prefix"]
            if guess:
                print(
                    f"  Size estimate only: {guess['entries']} entries from {guess['source_sha256'][:12]}"
                )
        print(f"Local files outside the index: {doc['unindexed_files']}")
        return
    if command == "catalog":
        print("Parsed update files. Signatures have not been checked.")
        for f in doc["files"]:
            label = (
                json.dumps(names[f["variable"], f["number"]], ensure_ascii=True) if names else ""
            )
            print(
                f"{f['variable']} #{f['number']}  {f['bytes']} bytes  lists {f['lists']}  {f['file_sha256']} {label}".rstrip()
            )
        return
    if command == "demo":
        print("Synthetic example. These records are unsigned.")
    if doc.get("certificate_time") == "historical":
        print(
            "Historical analysis. Certificate chains were checked at modeled dates, without proof of signing time."
        )
    for name, item in doc["variables"].items():
        if command == "inspect":
            _summary(name, item)
        elif command == "compare":
            print(f"{name}  {item['change']}  +{item['added']}  -{item['removed']}")
            for key in ("before", "after"):
                if item[key]:
                    _summary("  " + key, item[key])
        else:
            print(
                f"{name}  {item['status']}  {item.get('evidence', '')}  {item.get('reason', '')}".rstrip()
            )
            if item["status"] == "blocked":
                continue
            if item.get("verified_files"):
                print(f"  Signed files checked against {item['anchors']}  {item['verified_files']}")
            if item.get("observed_checked") is False and item["evidence"] == "partial_event":
                print("  The starting snapshot was not checked against an observed event.")
            print(
                f"  States explored  {item['states']}    Matching states found  {item['matches_seen']}"
            )
            _summary("  Start", item["initial"])
            if item.get("sequence_claim") == "one_possible_sequence":
                print("  One possible sequence. Other histories may yield the same bytes.")
            for step in item.get("steps", []):
                prefix = step.get("hypothetical_prefix_entries")
                kind = f"Hypothetical first {prefix} entries of" if prefix else "Input"
                print(
                    f"  {kind} #{step['file_number']}  {step['file_sha256'][:12]}  added lists {step['added_lists']}  {step['result_bytes']} bytes"
                )
            if "result" in item:
                _summary("  Result", item["result"])
            notes = {
                "partial": "Only the visible digest fragments match. Confirm against a full reference.",
                "modeled": "This is a preview without a comparison target.",
                "hypothesis": "This model uses unsigned prefixes. Locate the original signed files.",
                "incomplete": "Search limit reached. Narrow the input set or supply list counts.",
                "ambiguous": "Multiple states match. Supply stronger evidence.",
                "no_match": "Check the export, target, missing updates and whether this firmware groups records differently.",
                "conditional": "The target matches only under a provisional KEK model.",
                "exact": "Match covers this variable only.",
            }
            print("  " + notes[item["status"]])
            if checkpoint := item.get("checkpoint"):
                step = f" (step {checkpoint['step']})" if "step" in checkpoint else ""
                print(f"  Checkpoint  {checkpoint['state']}{step}")
    if command in ("analyze", "demo"):
        print(f"Overall result  {doc['status']}")
        if doc["status"] == "checkpoint_mismatch":
            print("The second snapshot does not fit the selected sequence for every target.")
        print("Offline model only. No firmware changes or unlock prediction.")


def main(argv: list[str] | None = None) -> int:
    tokens = sys.argv[1:] if argv is None else argv
    command = "unknown"
    try:
        args = parser().parse_args(tokens)
        command = args.command
        if command == "schema":
            print(
                files("sb_reconcile")
                .joinpath(f"{args.kind}.schema.json")
                .read_text("utf-8")
                .strip()
            )
            return 0
        data, names = _run(args)
    except KeyboardInterrupt:
        data = {
            "status": "error",
            "error": {"code": "interrupted", "message": "Analysis canceled."},
        }
        names = {}
    except (InputError, OSError) as exc:
        if isinstance(exc, InputError):
            code, message = exc.code, str(exc)
        else:
            code, message = "io", "Cannot read required input or open temporary verification files."
        data = {"status": "error", "error": {"code": code, "message": message}}
        names = {}
    doc: dict[str, Any] = {"version": 1, "tool_version": __version__, "command": command, **data}
    if "--json" in tokens:
        print(json.dumps(doc, sort_keys=True, allow_nan=False))
    elif doc["status"] == "error":
        print(f"Error [{doc['error']['code']}] {doc['error']['message']}", file=sys.stderr)
    else:
        _text(doc, names)
    if doc.get("error", {}).get("code") == "interrupted":
        return 130
    return EXITS[doc["status"]]
