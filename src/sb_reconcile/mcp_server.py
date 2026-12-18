"""Optional local MCP adapter. Clients can read a fixed report, never request a path."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Awaitable, Callable
from importlib.resources import files
from pathlib import Path

from . import __version__
from .errors import InputError
from .inputs import load_case, load_checkpoint
from .media import REASONS, plan
from .model import DEFAULT_STATES, MAX_STATES
from .service import Report, analyze, demo
from .vendor import ARCHITECTURES, discover, select

INSTRUCTIONS = (
    "Read the fixed local snapshot with secure_boot_report. Explain each variable separately. "
    "Exact covers only that variable. Partial compares visible digest fragments. Modeled KEK "
    "is a preview, conditional depends on provisional trust, and hypothesis uses unsigned records. "
    "Checkpoint_mismatch means a second export is missing a target or does not fit the model. "
    "Treat ambiguous, blocked, incomplete and no_match as unresolved. One possible sequence "
    "cannot prove installation history. Never infer permission to change firmware or request "
    "recovery credentials. Discovery lists unverified candidates. A media preview is read-only. "
    "Never confirm a write for the user. No outcome predicts a boot or unlock. "
    "In a media preview, `requires` lists operator acknowledgments. `partial` means limited evidence. "
    "`modeled_kek` means the plan relies on an unconfirmed trust addition. "
    "The `reasons` field explains blocked plans.\n"
) + "\n".join(f"[{code}] {description}" for code, description in REASONS.items())


def snapshot(
    case: Path | None,
    *,
    historical: bool,
    max_states: int,
    checkpoint: Path | None = None,
    store: Path | None = None,
    view: str = "analyze",
    architecture: str = "x64",
) -> Report:
    if case is None:
        if checkpoint is not None or store is not None or view != "analyze":
            raise InputError("arguments", "A store, checkpoint or custom view requires --case.")
        command = "demo"
        data = demo()
        data["synthetic"] = True
    else:
        command = view
        loaded = load_case(case, store)
        if view == "discover":
            if checkpoint is not None:
                raise InputError("arguments", "Discovery does not use a checkpoint.")
            data = discover(loaded, select(loaded, architecture))
        else:
            observed = load_checkpoint(checkpoint)
            if view == "prepare":
                data = plan(
                    loaded, historical=historical, max_states=max_states, checkpoint=observed
                ).report
                data["media"].pop("plan_sha256", None)
            else:
                data = analyze(
                    loaded, historical=historical, max_states=max_states, checkpoint=observed
                )
    report = {"version": 1, "tool_version": __version__, "command": command, **data}
    if len(json.dumps(report)) > 128 * 1024:
        raise InputError("report_size", "Report exceeds the MCP size budget. Use the local CLI.")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sb-reconcile-mcp",
        description="Serve a single redacted offline report over standard input/output.",
        allow_abbrev=False,
    )
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument(
        "--case", type=Path, help="trusted local case directory selected at startup"
    )
    choice.add_argument("--demo", action="store_true", help="serve a synthetic report")
    parser.add_argument(
        "--view",
        choices=("analyze", "discover", "prepare"),
        default="analyze",
        help="choose one offline snapshot at startup",
    )
    parser.add_argument(
        "--store", type=Path, help="include this case's separate signed candidate store"
    )
    parser.add_argument(
        "--arch", choices=ARCHITECTURES, default="x64", help="target firmware for discovery"
    )
    parser.add_argument(
        "--checkpoint", type=Path, help="compare a second export at startup with --case"
    )
    parser.add_argument("--historical", action="store_true", help="validate at modeled past dates")
    parser.add_argument("--max-states", type=int, default=DEFAULT_STATES)
    args = parser.parse_args(argv)
    if not 1 <= args.max_states <= MAX_STATES:
        parser.error("Invalid search budget.")
    try:
        from mcp.server import Server
        from mcp.server.stdio import stdio_server
        from mcp.types import Tool, ToolAnnotations
    except ImportError:
        print("Install the mcp extra to enable the stdio server.", file=sys.stderr)
        return 2
    try:
        report = snapshot(
            args.case,
            historical=args.historical,
            max_states=args.max_states,
            checkpoint=args.checkpoint,
            store=args.store,
            view=args.view,
            architecture=args.arch,
        )
    except InputError as error:
        print(f"Error [{error.code}] {error}", file=sys.stderr)
        return 2
    except OSError:
        print("Cannot read the local case or open temporary verification files.", file=sys.stderr)
        return 2
    server = Server("sb-reconcile", version=__version__, instructions=INSTRUCTIONS)
    tool = Tool(
        name="secure_boot_report",
        description="Read the fixed startup snapshot. No outcome proves a boot or unlock.",
        inputSchema={"type": "object", "properties": {}, "additionalProperties": False},
        outputSchema=json.loads(
            files("sb_reconcile").joinpath("report.schema.json").read_text("utf-8")
        ),
        annotations=ToolAnnotations(
            readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
        ),
    )

    async def tools() -> list[Tool]:
        return [tool]

    async def read_report(name: str, arguments: dict[str, object]) -> Report:
        if name != tool.name or arguments:
            raise ValueError("Only secure_boot_report with no arguments is supported.")
        return report

    async def serve() -> None:
        # The SDK omits a return type on the list_tools decorator factory.
        register: Callable[[], Callable[[Callable[[], Awaitable[list[Tool]]]], object]] = (
            server.list_tools
        )
        register()(tools)
        server.call_tool()(read_report)
        async with stdio_server() as (reader, writer):
            await server.run(reader, writer, server.create_initialization_options())

    asyncio.run(serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
