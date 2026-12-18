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
from .inputs import load_case, load_checkpoint, load_export
from .media import FOLDER, REASONS, plan, transfer
from .model import DEFAULT_STATES, MAX_STATES
from .service import Report, analyze, catalog, compare, demo, inspect
from .sources import lookup
from .vendor import ARCHITECTURES, discover, select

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
ANCHORS = {
    "exported_pk": "exported PK",
    "exported_kek": "exported KEK",
    "modeled_kek": "exported or modeled KEK",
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
        description="Compare Secure Boot exports, find signed updates and stage an SD card or USB drive. Only fetch can use the network.",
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
        ("discover", "list candidate publisher files and sizes offline"),
        ("fetch", "get and verify candidates in a separate store via HTTPS or --offline"),
        ("analyze", "verify updates and model the targets in a case directory"),
        ("prepare", "preview ordered SD or USB files, or confirm a plan with --write"),
        ("verify-media", "compare an existing SBFILES folder with a fresh offline plan"),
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
        if command in (
            "discover",
            "fetch",
            "catalog",
            "sources",
            "analyze",
            "prepare",
            "verify-media",
        ):
            sub.add_argument(
                "--store",
                type=Path,
                required=command == "fetch",
                help="separate, case-specific directory for fetched candidates",
            )
        if command in ("discover", "fetch"):
            sub.add_argument("case", type=Path)
            sub.add_argument(
                "--arch",
                choices=ARCHITECTURES,
                default="x64" if command == "discover" else None,
                help="target UEFI architecture for dbx (required for fetch, default x64 for discovery)",
            )
            if command == "fetch":
                sub.add_argument(
                    "--packages",
                    action="store_true",
                    help="allow pinned MSU and ISO extraction, including multi-gigabyte downloads",
                )
                sub.add_argument(
                    "--only",
                    action="append",
                    default=[],
                    metavar="ID",
                    help="select a release ID from discover (repeatable)",
                )
                sub.add_argument(
                    "--historical",
                    action="store_true",
                    help="validate each chain at a modeled past time",
                )
                source = sub.add_mutually_exclusive_group()
                source.add_argument(
                    "--offline",
                    type=Path,
                    metavar="DIR",
                    help="use only local signed files or pinned packages from this flat folder",
                )
                source.add_argument(
                    "--cache",
                    type=Path,
                    metavar="DIR",
                    help="retain verified HTTPS ranges for resuming across runs",
                )
        elif command == "inspect":
            sub.add_argument("export", type=Path)
        elif command == "compare":
            sub.add_argument("before", type=Path)
            sub.add_argument("after", type=Path)
        elif command in ("catalog", "analyze", "prepare", "verify-media"):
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
                if command == "prepare":
                    sub.add_argument(
                        "--write",
                        type=Path,
                        metavar="DIR",
                        help="create SBFILES on this mounted SD card, USB drive or staging directory",
                    )
                    sub.add_argument(
                        "--confirm",
                        metavar="SHA256",
                        help="plan digest from the previous local preview",
                    )
                    sub.add_argument(
                        "--accept-partial",
                        action="store_true",
                        help="acknowledge a match based on digest fragments",
                    )
                    sub.add_argument(
                        "--accept-modeled-kek",
                        action="store_true",
                        help="acknowledge provisional KEK trust without an independent KEK target",
                    )
                if command == "verify-media":
                    sub.add_argument(
                        "volume", type=Path, help="the mounted directory containing SBFILES"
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
        data["files"], mapping = catalog(args.case, args.store)
        if args.names:
            names = mapping
        data["signature_check"] = "not_performed"
    elif command == "sources":
        data = lookup(args.case, args.index, args.store)
    elif command == "discover":
        case = load_case(args.case, args.store)
        data = discover(case, select(case, args.arch))
    elif command == "fetch":
        from .acquire import fetch

        def progress(line: str) -> None:
            if not args.json:
                print(line, file=sys.stderr, flush=True)

        data = fetch(
            args.case,
            args.store,
            architecture=args.arch,
            historical=args.historical,
            packages=args.packages,
            only=args.only,
            offline=args.offline,
            cache=args.cache,
            progress=progress,
        )
    elif command == "demo":
        data = demo(details=args.details)
        data["synthetic"] = True
    else:
        if not 1 <= args.max_states <= MAX_STATES:
            raise InputError("search_size", f"Use a state budget between 1 and {MAX_STATES}.")
        case = load_case(args.case, args.store)
        checkpoint = load_checkpoint(args.checkpoint)
        if command == "analyze":
            data = analyze(
                case,
                historical=args.historical,
                details=args.details,
                max_states=args.max_states,
                checkpoint=checkpoint,
            )
        else:
            proposal = plan(
                case, historical=args.historical, max_states=args.max_states, checkpoint=checkpoint
            )
            if command == "verify-media":
                data = transfer(
                    proposal,
                    args.volume,
                    root=args.case,
                    store=args.store,
                    checkpoint=args.checkpoint,
                    verify_only=True,
                )
            elif args.write:
                data = transfer(
                    proposal,
                    args.write,
                    root=args.case,
                    store=args.store,
                    checkpoint=args.checkpoint,
                    confirm=args.confirm,
                    accept_partial=args.accept_partial,
                    accept_modeled_kek=args.accept_modeled_kek,
                )
            elif args.confirm or args.accept_partial or args.accept_modeled_kek:
                raise InputError(
                    "arguments", "Confirmation options require --write and a mounted directory."
                )
            else:
                data = proposal.report
    return data, names


def _describe(summary: Report) -> str:
    counts = ", ".join(map(str, summary["lists"]))
    unit = "entry" if summary["entries"] == 1 else "entries"
    return f"{summary['entries']} {unit}, {summary['bytes']} bytes, lists [{counts}]"


def _discovery(doc: Report) -> None:
    print(
        f"Microsoft release inventory {doc['catalog_revision'][:12]}   UEFI {doc['architecture']}   Platform {doc['platform']}"
    )
    if doc["command"] == "discover":
        print("Offline candidates only. Signatures have not been checked.")
    for row in doc["candidates"]:
        signer = "PK" if row["signer"] == "PK" else f"KEK {row['signer']}"
        if row["known_expired"]:
            signer += " (expired)"
        print(
            f"  {row['id']}   {row['variable']}   {row['state']}   {signer}   {row['kind']}   {row['source_bytes']:,} bytes"
        )
    if doc["command"] == "discover":
        print(
            f"Direct candidates {doc['direct_bytes']:,} bytes   Optional packages {doc['package_bytes']:,} bytes"
        )
        if any(
            r["known_expired"] and r["state"] in ("candidate", "needs_kek")
            for r in doc["candidates"]
        ):
            print(
                "Current-date acquisition skips expired KEKs. Review --historical for archives or use --only to select current releases."
            )
        print(
            "Fetch selected candidates into a separate --store. Large downloads require --packages."
        )
    else:
        unit = "file" if doc["added_files"] == 1 else "files"
        print(
            f"Added {doc['added_files']} {unit}   Verification {doc['certificate_time']}   Analysis {doc['analysis_status']}   Overall {doc['status']}"
        )
        if any(r["state"] == "expired" for r in doc["candidates"]):
            print("Skipped releases with expired KEKs. Review --historical to include them.")
        if any(r["state"] == "deferred" for r in doc["candidates"]):
            print("Package sources deferred. Check discover for sizes before enabling --packages.")
        if any(r["state"] == "unavailable" for r in doc["candidates"]):
            print(
                "Sources unavailable. Verified candidates were kept. Use --only to require specific releases."
            )
        if doc["status"] == "incomplete":
            print(
                "The search is incomplete. Check the release list, trust anchors and analysis limits."
            )
        print(
            "Use the same certificate options with prepare. Include --store if the directory exists."
        )


def _media(data: Report) -> None:
    print(f"SD or USB   {data['state']}   Completed steps  {data['completed_steps']}")
    for code in data["reasons"]:
        print("  " + REASONS[code])
    if volume_type := data.get("filesystem"):
        print(f"  Destination filesystem   {volume_type}")
        if volume_type not in ("FAT", "FAT32"):
            print("  Check that the firmware can read the drive. Many devices expect FAT32.")
    for row in data["files"]:
        print(
            f"  {row['name']}   {row['variable']}   {row['file_sha256'][:12]}   {row['bytes']:,} bytes"
        )
    if data["state"] == "preview":
        print("No files written. Check the starting export, order and evidence before writing.")
        if "partial" in data["requires"]:
            print("A fragment can match the wrong state. Writing requires --accept-partial.")
        if "modeled_kek" in data["requires"]:
            print(
                "This plan relies on an unconfirmed KEK addition. Writing requires --accept-modeled-kek."
            )
        print(
            f"To create {FOLDER}, repeat the preview with --write DIR --confirm {data['plan_sha256']} and any acknowledgments above."
        )
    elif data["state"] == "nothing_to_write":
        print("No remaining update files. The supplied snapshots already account for this plan.")
    elif data["state"] == "written":
        print(f"Read-back passed for {FOLDER}. Safely eject, reconnect and run verify-media.")
    elif data["state"] == "verified":
        print(f"All files in {FOLDER} match the fresh plan.")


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
    if command in ("fetch", "discover"):
        _discovery(doc)
        return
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
                print(
                    f"  Signed files checked  {item['verified_files']}  against the {ANCHORS[item['anchors']]}"
                )
            if "modeled_kek_files" in item:
                print(
                    "  Inputs requiring the modeled KEK  ",
                    ", ".join(f"#{number}" for number in item["modeled_kek_files"]),
                )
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
    if command in ("analyze", "demo", "prepare", "verify-media"):
        print(f"Overall result  {doc['status']}")
        if doc["status"] == "checkpoint_mismatch" and "media" not in doc:
            print("The second snapshot does not fit the selected sequence for every target.")
        if "media" in doc:
            _media(doc["media"])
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
            "error": {"code": "interrupted", "message": "Operation canceled."},
        }
        names = {}
    except (InputError, OSError) as exc:
        if isinstance(exc, InputError):
            code, message = exc.code, str(exc)
        else:
            code, message = (
                "io",
                "Check file permissions, available space and source or output directories.",
            )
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
