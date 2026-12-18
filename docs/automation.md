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
| 0 | ok | Inventory, comparison, catalog, source lookup or discovery completed. Inspect the report. |
| 0 | exact | Every requested target matched its full event digest or reference under the model. |
| 2 | error | Input, format, I/O, dependency or verification error. Inspect `error.code`. |
| 3 | partial | One state matched only the visible fragment within the declared inputs. |
| 3 | modeled | A KEK update was explicitly simulated without a target. |
| 3 | hypothesis | The selected path uses a hypothetical unsigned prefix. |
| 3 | ambiguous | At least two distinct matching states exist. |
| 3 | incomplete | A work limit stopped analysis or some acquisition inputs were unavailable. |
| 3 | checkpoint_mismatch | The checkpoint does not fit the model or fails the media continuity checks. |
| 4 | no_match | No match under the input set, evidence and model. |
| 130 | error | The operator canceled the operation. The error code is `interrupted`. |

Always check each variable. Two statuses apply only to individual variables. A `conditional` match relies on a provisional KEK. Read `kek_evidence` and the KEK result. A `blocked` variable needs an unresolved KEK. The overall status reflects the prerequisite or another higher-priority outcome.

When statuses differ, the overall priority is incomplete, ambiguous, no_match, hypothesis, partial, modeled, exact. A missing or incompatible checkpoint replaces an otherwise exact overall result with `checkpoint_mismatch`. The `certificate_time` field distinguishes current validation, historical modeling and runs without signatures. The `evidence` field names the criterion. A hypothesis can also have a partial target. Model results never guarantee a successful boot. Never interpret exit code 0 as permission to make changes.

The `sequence_claim` field distinguishes an unchanged variable from one possible sequence. A count of one matching state does not prove a unique history. Fully redundant updates leave no record in this model.

## Acquisition and media reports

Use `command` to select the report shape. In JSON mode, progress messages are suppressed.

- `discover` is offline. It reports a versioned inventory and byte estimates for the target architecture. It never verifies signatures. The public file URLs and fingerprints can reveal a manufacturer and update history.
- `fetch` is the only command that supports HTTPS. It reports one state per release and the number of files installed. `verified` indicates a newly checked candidate. `present` means the exact signed bytes were already supplied. `unavailable` indicates a missing offline file or HTTP 404 or 410 from a publisher. `deferred` means package extraction was excluded. `expired` means the current-date policy skipped a known expired KEK. Missing or blocked inputs make the overall result `incomplete`. Deferred or expired releases also produce `incomplete` unless the selected inputs already establish a full match. `--only` restricts this assessment to the selected releases and validated local files. `analysis_status` preserves the result for the candidates actually available. Run `analyze` or `prepare` on the same case and store for the full result.
- `prepare` adds a `media` object to the analysis report. Check `state`, `reasons`, `requires`, `completed_steps` and the ordered `files` array. Only `preview` has a plan to review. A blocked plan and a completed plan (`nothing_to_write`) have no files. For example, an unchecked partial start is blocked even if only one state matches.
- A local write requires the matching preview's `plan_sha256`. It recomputes the plan from the case, never accepts a report as input, and returns `written` only after read-back. `verify-media` recomputes it again and returns `verified` for an exact folder comparison. For provisional evidence, both successful operations still exit 3. After either succeeds, `media.filesystem` describes the detected volume as `FAT32`, `FAT`, `exFAT`, `other` or `unknown`. It cannot establish firmware compatibility. On failure check `error.code` and leave the media unused.

When using a checkpoint, media checks cover trust anchors and global step order as well as the per-variable comparisons. These checks can report `checkpoint_mismatch` for partial or modeled plans. A change to an untargeted variable shared by both snapshots produces `other_change`, unless it is a required trust anchor. Missing or changed anchors produce `trust_changed`. For each variable, `modeled_kek_files` lists the file numbers that required additional trust. The selected sequence can rely entirely on exported trust even if other candidates needed the modeled KEK.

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

Choose one startup view. `--view discover --arch x64` lists candidate releases, `--view analyze` is the default analysis, and `--view prepare` shows the media plan without the confirmation digest. For existing downloads, pass `--store` with their absolute path. Discovery does not use a checkpoint. The server offers no fetching, writing or drive selection operation. Any separate shell or filesystem access granted to an AI client remains outside these controls.

The server publishes its package version, a short guide to the statuses and the same report schema as the CLI. It rejects tool arguments. A useful request for an assistant is “Read secure_boot_report. Explain each variable's evidence and any uncertainty. Tell me what additional evidence would be useful. Leave the machine unchanged.”

Inspect the regular JSON report before connecting an external AI service. Reports include file fingerprints, counts, layouts and statuses. The AI client may transmit them to its provider. For local-only analysis, use the CLI without a connected client.
