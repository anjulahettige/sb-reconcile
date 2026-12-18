# From a firmware export to an SD card or USB drive

Start with the [case walkthrough](walkthrough.md). Use a trusted backup or recorded evidence for each variable you want to investigate. Keep the case and the candidate store on the computer running the tool. Only the signed files chosen for the plan and a text order sheet go on the removable drive.

This tool creates a data folder for manual review. It cannot start a PC, apply firmware changes, test BitLocker access or guarantee that the next boot will work. Check [Microsoft's recovery guidance](https://support.microsoft.com/windows/find-your-bitlocker-recovery-key-6b71ad27-0b89-ea08-f143-056f5ab347d6) and the device manufacturer's instructions. Keep a separate backup. Changing trust or revocation records can make boot software unusable. Never clear the TPM, delete signatures or reset keys to try a different sequence.

## 1. Identify candidate files offline

The examples use sibling folders called `case`, `candidates`, `downloads` and `local-files`. Pick a fresh candidate store for each case, architecture and target set. Run each command from their parent directory. Choose the target PC's **UEFI architecture**, even when running the tool on another computer. Discovery defaults to x64. Fetch requires an explicit `--arch` for any case targeting dbx and rejects known candidates for a different architecture.

```sh
sb-reconcile discover case --arch x64
```

For x64, x86, arm64 and arm, discovery looks up database releases in a bundled snapshot of [Microsoft's signed objects](https://github.com/microsoft/secureboot_objects/tree/81b51ff1a4bcbba9f61464df6c2d9413b86f687d) and a limited set of historical Microsoft packages. Package extraction is currently available for x64. Coverage varies by architecture. Use `--json` to see each public source address, size and SHA-256.

- `candidate` means a release has a matching local trust anchor. `needs_kek` depends on an additional KEK file. `no_anchor` means the required certificate is unavailable.
- For a KEK target, discovery matches the single exported platform certificate against an index of supported signers. `unlisted` means there is no match in this snapshot. Check the manufacturer or supply a known signed KEK file. Never substitute a similar model's key.
- `present` identifies existing bytes by hash. `unchanged` means the current variable already satisfies the full target. `preview_supplied` means there is already a KEK input for a single-file simulation.

Discovery does no signature verification. It lists plausible inputs. The offline search determines which verified files can explain the evidence.

## 2. Obtain and verify candidates

Use Python 3.11+ and OpenSSL 3 on a trusted absolute PATH. The default policy checks today's certificate validity. A broad fetch skips releases whose catalog KEK has expired and labels them `expired`. Use `--only` with one or more current release IDs to limit the selection. An explicit request for an expired release stops before any download. Many archived files rely on an expired Microsoft KEK. The examples below use `--historical` for that reason. This option checks the signature and chain at a modeled past date. It cannot establish the actual signing time. Omit it consistently for current validation. See the [date checks](model.md).

For standalone files from pinned HTTPS sources, run

```sh
sb-reconcile fetch case --arch x64 --store candidates --historical
```

To check what remains, run

```sh
sb-reconcile discover case --arch x64 --store candidates
```

The store holds publicly signed candidates under `KEK`, `db` and `dbx`. The case stays unchanged. The tool checks signed bytes against the release pin and the selected exported or modeled key, then checks the combined case before writing new candidates. An invalid signed input, a failed integrity check or an extraction failure stops the run before new candidates are installed. Use `--cache` for large online transfers. If a public file has disappeared (HTTP 404 or 410), a broad fetch marks it `unavailable` and keeps other verified additions. An explicit request for the missing file fails. If no store was created, omit `--store` when reviewing the existing case.

`deferred` indicates a package outside the current download scope. Fetch exits 0 for a full match with no missing requested inputs. A provisional or incomplete result exits 3. If the search found no match and skipped packages or expired releases, the overall status is `incomplete`. Exit 4 means there was no match in a completed search of the selected inputs.

### Archived packages

Four additional x64 sources cover KB5012170, KB5048671, KB5082198 and a Windows 10 Enterprise LTSC 2021 evaluation image. Review the publishers' terms and the byte estimates first. A full run can download about 8.47 GB. Allow roughly 10 GB free on the store volume for temporary processing, plus another 9 GB if using a persistent cache. Choose a filesystem that supports files above 4 GiB for the store. The tool rejects an oversized package when it detects FAT on the store volume. The SD card or USB drive only needs room for the final small files.

Before the first transfer, the tool checks for the required programs and estimates peak disk space across the selected sources. The estimate includes temporary extraction files and any new cache ranges on each volume. Leave room for filesystem overhead and recovery of damaged cache files.

Install a current [7-Zip](https://www.7-zip.org/) with `7zz` or `7z` on a trusted PATH for archive extraction. For Windows update deltas, Windows uses the system MSDelta library. On macOS or Linux, install the optional [ms-delta CLI](https://crates.io/crates/ms-delta/0.1.0) with Rust 1.99.0. These commands use [rustup](https://rustup.rs/) and select that version for this build only. Cargo 1.100.1 uses the bundled lockfile for this crate, which pins a dependency without the required `pe` feature.

```sh
rustup toolchain install 1.99.0 --profile minimal
```

```sh
cargo +1.99.0 install --version '=0.1.0' --features cli,hexspell/pe ms-delta
```

You can avoid all archive helpers by supplying the original signed files directly. To opt into downloading and processing the pinned packages, run

```sh
sb-reconcile fetch case --arch x64 --store candidates --historical --packages --cache downloads
```

The tool checks the exact bytes of each range, the complete package, any required basis, each reconstructed delta result and the final Auth2 file. Fixed recipes select individual members. The tool never runs code from an archive. It processes one source at a time and removes ordinary scratch files on exit. Rerun the same command after a connection failure. Verified cache entries are reusable. The tool fetches a damaged range again and replaces its cache file only after hash verification. Use a dedicated cache directory. The cache contains public source data and can be removed once acquisition is complete.

Use `--only` once per requested release ID to limit downloads. Resolve prerequisite KEK updates first or include their IDs in the same request.

```sh
sb-reconcile fetch case --arch x64 --store candidates --historical --packages --only dbx-kb5012170
```

### Completely offline acquisition

Place the loose signed files in one flat `local-files` directory. Filenames can differ. Files are identified by size and SHA-256. A matching loose file takes precedence over a large package.

```sh
sb-reconcile fetch case --arch x64 --store candidates --historical --offline local-files
```

Add `--packages` to use the exact original packages in that directory. Include any separate `basis` shown by discovery. A repacked image or a newer release will have a different hash. Missing releases can produce `incomplete` while preserving verified additions. With `--only`, the named releases must be present or already available. For trusted signed updates beyond this catalog, use the manual `case/updates` directories from the walkthrough.

## 3. Review one possible sequence

```sh
sb-reconcile prepare case --store candidates --historical
```

Review each target, trust source, proposed order, list counts and the starting export. The tool will refuse an unresolved, ambiguous, incomplete or hypothetical plan. A partial target also requires an `observed` measurement matching the starting snapshot. Independent, full evidence is stronger. An eight-digit fragment checks just 32 bits. A matching state can be wrong even when the search finds only one.

Already partway through? Export the current variables to a new directory. Include every target and the trust anchors for its signed steps. Preserve the original starting export. A later snapshot may include extra variables. The tool checks untargeted variables present in both snapshots for unexpected changes. A variable seen only in the later export cannot establish a change. The checkpoint must match entire steps in KEK, db, dbx order. Only remaining updates appear, retaining their original numbers.

```sh
sb-reconcile prepare case --store candidates --historical --checkpoint later-export
```

Keep the same options, including any checkpoint, for writing and verification. If the state is `nothing_to_write`, no folder is needed. If the result is blocked, address the reason before trying again.

## 4. Write a new folder and verify it

Use an existing, backed-up and mounted volume supported by your firmware. FAT32 is a common choice. Confirm the mount path and filesystem in the operating system. After writing and verification, the tool reports the filesystem family when available. Linux often reports FAT without distinguishing the variant. The tool also accepts a local staging directory, so it cannot tell whether you chose a removable drive or whether the firmware will recognize it. It never partitions, formats, erases or makes the drive bootable.

Replace `PLAN_SHA256` with the digest from the local preview. The digest ties the reviewed plan to the input bytes and settings. It does not attest to the identity of the target PC or drive. On macOS a volume might be `/Volumes/RECOVERY`, on Linux `/media/user/RECOVERY` and on Windows `E:\`.

```sh
sb-reconcile prepare case --store candidates --historical --write /Volumes/RECOVERY --confirm PLAN_SHA256
```

If applicable, a partial match requires `--accept-partial`. A simulated KEK change with no confirmed target also requires `--accept-modeled-kek` because it expands trust. That acknowledgment still applies when the checkpoint includes the modeled change. Neither option overrides a blocked plan. Obtain independent review for uncertain results. The CLI preserves exit code 3 for provisional evidence even after successful writing or verification. Check the media state separately.

The tool creates a fresh `SBFILES` folder. It writes unmodified, signed Auth2 files under short names such as `01DBX.BIN`, plus `ORDER.TXT` with SHA-256 fingerprints, variables and predicted list additions. It refuses to overwrite an existing folder. If the tool cannot create the folder, check write protection and permissions. Treat an empty `SBFILES`, `PENDING.TXT` or an interrupted write as incomplete. Keep the folder unused. Move the incomplete `SBFILES` off the drive before retrying. The tool never removes an existing folder for you.

Safely eject and remount the drive. Verify it before opening the folder in Finder or Explorer. Compare every byte against a newly computed plan on the trusted computer.

```sh
sb-reconcile verify-media case /Volumes/RECOVERY --store candidates --historical
```

Verification rejects missing, modified, extra and hidden files inside `SBFILES`. If `media_metadata` appears, inspect hidden entries such as `.DS_Store` or `._ORDER.TXT`, move those entries outside the folder, then verify again. Verification ignores unrelated files outside `SBFILES`. Stop if the device state, filenames, expected list additions or order differ from the plan. The order sheet is a review aid. Only the administrator of the device can decide whether the signed appends are appropriate for its firmware. A fresh post-change export can be compared using `--checkpoint`.
