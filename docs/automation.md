# Scripts and AI clients

The same local engine produces text for humans, JSON for scripts and a fixed report for MCP clients. AI is optional. All classification decisions happen in the engine.

## JSON

```sh
sb-reconcile analyze case --json
```

Run `sb-reconcile schema targets` for the request schema and `sb-reconcile schema report` for the output schema. Both use JSON Schema 2020-12. The CLI validates the input layout, types and file relationships at runtime. The schema describes JSON structure. For example, it cannot determine whether a reference file exists.

For operational commands, JSON mode writes a single report to stdout, including input errors. Check both the exit code and the top-level `status`. Help, version and schema requests print their own output.

| Exit | Status | Interpretation |
| --- | --- | --- |
| 0 | ok | Inventory, comparison, catalog or source lookup completed. Check the returned differences. |
| 0 | exact | Every requested target matched its full event digest or reference under the model. |
| 2 | error | Input, format, I/O, dependency or verification error. Inspect `error.code`. |
| 3 | partial | One state matched only the visible fragment within the declared inputs. |
| 3 | modeled | A KEK update was explicitly simulated without a target. |
| 3 | hypothesis | The selected path uses a hypothetical unsigned prefix. |
| 3 | ambiguous | At least two distinct matching states exist. |
| 3 | incomplete | A work limit stopped the search. |
| 3 | checkpoint_mismatch | An otherwise exact model did not account for all requested variables in the second export. |
| 4 | no_match | No match under the input set, evidence and model. |
| 130 | error | The operator canceled the analysis. The error code is `interrupted`. |

Always check each variable. Two statuses apply only to individual variables. A `conditional` match relies on a provisional KEK. Read `kek_evidence` and the KEK result. A `blocked` variable needs an unresolved KEK. The overall status reflects the prerequisite or another higher-priority outcome.

When statuses differ, the overall priority is incomplete, ambiguous, no_match, hypothesis, partial, modeled, exact. A missing or incompatible checkpoint replaces an otherwise exact overall result with `checkpoint_mismatch`. The `certificate_time` field distinguishes current validation, historical modeling and runs without signatures. The `evidence` field names the criterion. A hypothesis can also have a partial target. Model results never guarantee a successful boot. Never interpret exit code 0 as permission to make changes.

The `sequence_claim` field distinguishes an unchanged variable from one possible sequence. A count of one matching state does not prove a unique history. Fully redundant updates leave no record in this model.

## Optional MCP server

Install the optional extra inside a dedicated virtual environment.

```sh
python -m pip install ".[mcp]"
```

For a first test, configure your MCP client to use the executable `sb-reconcile-mcp` and the single argument `--demo`. For a real case, use the absolute installed executable path and choose the directory at startup. A typical client configuration looks like this.

```json
{
  "mcpServers": {
    "sb-reconcile": {
      "command": "/path/to/venv/bin/sb-reconcile-mcp",
      "args": ["--case", "/path/to/case"]
    }
  }
}
```

The server uses stdio. It computes a snapshot once, before serving. Its only tool, `secure_boot_report`, takes no arguments. The client cannot select files, alter verification options, request detailed hashes or run shell commands through this adapter. Restart it to refresh the snapshot. The startup flags `--historical`, `--checkpoint` and `--max-states` have the same meaning with `--case` as in the CLI. Invalid cases stop startup. MCP reports are limited to 128 KiB.

The server publishes its package version, a short guide to the statuses and the same report schema as the CLI. It rejects tool arguments. A useful request for an assistant is “Read secure_boot_report. Explain each variable's evidence and any uncertainty. Tell me what additional evidence would be useful. Leave the machine unchanged.”

Inspect the regular JSON report before connecting an external AI service. Reports include file fingerprints, counts, layouts and statuses. The AI client may transmit them to its provider. For local-only analysis, use the CLI without a connected client.
