# SB Reconcile

> [!IMPORTANT]
> **Locked out by BitLocker?** Before collecting any files, check [aka.ms/myrecoverykey](https://aka.ms/myrecoverykey) from another device. If you're still locked out, restore any changed BIOS/UEFI settings only if you know their previous values. **Do not load factory defaults.**

Determine how a UEFI Secure Boot configuration differs from a known snapshot and which signed updates could account for the difference. Useful after a firmware reset, when reviewing an update, or when investigating a BitLocker Secure Boot policy warning.

SB Reconcile checks authenticated updates against an export from the affected device, models how firmware appends signature lists, and compares the result with a trusted backup or a SHA-256 event measurement. It can find Microsoft update files and prepare a numbered folder on a mounted SD card or USB drive.

Run it as an ordinary user without an AI account. Only `fetch` can download files, and it also accepts offline inputs. An optional MCP server shares a single read-only report with an AI client.

The tool leaves firmware, TPM settings and encrypted drives untouched. Each match applies to one variable. A successful comparison cannot establish whether Windows will boot or BitLocker will unlock. See [Microsoft's recovery key guidance](https://support.microsoft.com/windows/find-your-bitlocker-recovery-key-6b71ad27-0b89-ea08-f143-056f5ab347d6) for other places to find your key.

## Try it

Use Python 3.11 or later. Download `sb-reconcile-0.2.0.pyz` from the [latest release](https://github.com/anjulahettige/sb-reconcile/releases/latest) and check it against `SHA256SUMS`, or [build it from source](CONTRIBUTING.md). Then run

```sh
python sb-reconcile-0.2.0.pyz demo
```

Use `python sb-reconcile-0.2.0.pyz` wherever a command starts with `sb-reconcile` below. The CLI has no Python package dependencies. For an installed command or MCP support, use a virtual environment. From the source directory, run

```sh
python -m pip install .
```

```sh
sb-reconcile demo
```

The built-in example starts with two synthetic entries and three unordered inputs. It finds the order 3, 2, 1 and reconstructs six entries across four lists. It exercises the model with fictional records. For a real case with signed updates you also need OpenSSL 3 on a trusted PATH. See the [walkthrough](docs/walkthrough.md) for inputs and examples.

## Find files and prepare media

Start with [a private case](docs/walkthrough.md) containing the exported variables, trust anchors and evidence of the intended state. Then follow [the SD and USB guide](docs/media.md) for discovery, acquisition, review, writing and independent read-back. The first three commands for an x64 case with current certificates are

```sh
sb-reconcile discover case --arch x64
```

```sh
sb-reconcile fetch case --store candidates --arch x64
```

```sh
sb-reconcile prepare case --store candidates
```

The last command previews a plan. A separate confirmation is required to create `SBFILES`. A broad fetch skips releases with known expired KEKs. For archived signatures, review [historical validation](docs/media.md#2-obtain-and-verify-candidates) and pass `--historical` consistently. If no candidate directory was created, omit `--store` from the preview. Older Windows releases can require large packages and optional extraction tools. The built-in catalog covers specific releases and hardware, with the broadest coverage on x64.

## Other commands

| Task | Command |
| --- | --- |
| Inspect raw exports | `sb-reconcile inspect case/export` |
| Compare earlier and later snapshots | `sb-reconcile compare case/export case/reference` |
| Map file numbers to local filenames | `sb-reconcile catalog case --names` |
| Look up local files in an offline Windows binary index | `sb-reconcile sources case dbxupdate.bin.json.gz` |
| Check signatures and reconstruct a configuration | `sb-reconcile analyze case` |
| Locate a second snapshot in the modeled sequence | `sb-reconcile analyze case --checkpoint later-export` |
| Read a report from a script | `sb-reconcile analyze case --json` |

Keep cases outside the source tree. Never include a recovery password, drive image, TPM secret or private key. The tool needs none of them.

## What a match means

`exact` means the modeled bytes match a supplied reference, or the complete event digest matches. Check the evidence field to see which. A screen fragment provides far less evidence. An eight-digit comparison checks only 32 bits. The tool reports `partial` even when only one reachable state fits.

The model can test whether an older update contained a shorter list. It reports any result relying on those unsigned records as `hypothesis`. Obtain the original signed file and rerun the analysis. No synthetic update files are produced.

The [model and trust assumptions](docs/model.md) describe the limits of reconstruction. Review [security and privacy](SECURITY.md) before sharing results.

## For agents and scripts

All analysis commands support `--json`. The optional [MCP adapter](docs/automation.md) runs over stdio with one read-only tool. The operator chooses the input directory and verification options before startup. The agent can only retrieve the resulting snapshot.

## Development

The core CLI uses the Python standard library. See [contributing](CONTRIBUTING.md) for local checks and the synthetic fixture policy. Distributed under the [MIT license](LICENSE).
