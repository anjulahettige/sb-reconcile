import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
from conftest import schema
from jsonschema import Draft202012Validator

from sb_reconcile import __version__
from sb_reconcile.mcp_server import main, snapshot


def test_snapshot_defaults(signed_case, capsys):
    doc = snapshot(signed_case, historical=False, max_states=50)
    assert doc["status"] == "exact"
    Draft202012Validator(schema("report")).validate(doc)
    assert "event_sha256" not in json.dumps(doc)
    assert snapshot(None, historical=False, max_states=50)["synthetic"]
    assert main(["--case", str(signed_case / "nonexistent")]) == 2
    assert "nonexistent" not in capsys.readouterr().err


@pytest.mark.parametrize("view", ["analyze", "discover", "prepare"])
def test_stdio_fixed_read_only_report(signed_case, view):
    mcp = pytest.importorskip("mcp")
    from mcp.client.stdio import StdioServerParameters, stdio_client

    async def exercise():
        server = StdioServerParameters(
            command=sys.executable,
            args=[
                "-m",
                "sb_reconcile.mcp_server",
                "--case",
                str(signed_case),
                "--view",
                view,
                *(["--checkpoint", str(signed_case / "reference")] if view == "analyze" else []),
            ],
            env={
                "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
                "PATH": os.environ["PATH"],
            },
        )
        async with (
            stdio_client(server, errlog=sys.__stderr__) as streams,
            mcp.ClientSession(*streams) as session,
        ):
            hello = await session.initialize()
            assert hello.serverInfo.version == __version__
            assert all(
                code in hello.instructions
                for code in ("trust_changed", "modeled_kek", "other_change")
            )
            assert "hypothesis" in hello.instructions and "conditional" in hello.instructions
            tools = (await session.list_tools()).tools
            assert len(tools) == 1
            tool = tools[0]
            assert tool.name == "secure_boot_report" and not tool.inputSchema["properties"]
            assert tool.outputSchema == schema("report")
            assert tool.inputSchema["additionalProperties"] is False
            assert tool.annotations.readOnlyHint and not tool.annotations.openWorldHint
            original = await session.call_tool(tool.name, {})
            assert not original.isError
            report = original.structuredContent
            Draft202012Validator(schema("report")).validate(report)
            assert report["command"] == view
            if view == "analyze":
                assert report["status"] == "exact"
                assert report["variables"]["dbx"]["checkpoint"] == {"state": "final", "step": 1}
            elif view == "prepare":
                assert report["media"]["state"] == "preview"
                assert "plan_sha256" not in report["media"]
            else:
                assert report["signature_check"] == "not_performed" and report["candidates"]
            text = json.dumps(report)
            assert (
                "example.bin" not in text
                and str(signed_case) not in text
                and "event_sha256" not in text
            )
            (signed_case / "reference/dbx").unlink()
            second = await session.call_tool(tool.name, {})
            assert second.structuredContent == report
            other = await session.call_tool(tool.name, {"case": "different", "details": True})
            assert other.isError and not other.structuredContent
            assert (await session.call_tool("unknown", {})).isError

    asyncio.run(asyncio.wait_for(exercise(), timeout=30))
