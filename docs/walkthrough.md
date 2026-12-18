# Working with a case

Use a dedicated local folder that you control. Work on copies and keep the originals unchanged. A typical case has this structure.

```text
case/
  export/
    PK
    KEK
    db
    dbx
  reference/
    dbx
  updates/
    dbx/
      first.bin
      another.efiauth2
```

## Start with an inventory

If you're still at a recovery prompt, use an existing backup or the manufacturer's documented **Export Secure Boot variables** option if available. Keep each export in a separate folder. Leave the TPM, key management settings and firmware defaults unchanged. Only the affected device can supply its current state.

If Windows is already running, an administrator can use Microsoft's [Get-SecureBootUEFI](https://learn.microsoft.com/en-us/powershell/module/secureboot/get-securebootuefi) to save copies. From a new private case folder, this Windows PowerShell example creates an `export` subdirectory and saves each variable's raw bytes. It stops if that subdirectory already exists or if Windows cannot read a variable. A failed capture may leave a partial folder. Run SB Reconcile under a regular user account.

```powershell
& { $folder = New-Item -ItemType Directory -Path .\export -ErrorAction Stop; foreach ($name in 'PK','KEK','db','dbx') { $value = Get-SecureBootUEFI -Name $name -ErrorAction Stop; [System.IO.File]::WriteAllBytes((Join-Path $folder.FullName "$name.bin"), $value.Bytes) } }
```

Use raw EFI signature lists from a firmware export, or copies of Linux efivarfs files with their original name and GUID suffix. The loader accepts PK, KEK, db, dbx and dbt, optionally ending in .esl or .bin. The Linux format requires the four-byte attributes prefix 0x27. A raw file starts at the first signature list. Keep one copy of each variable per snapshot.

```sh
sb-reconcile inspect case/export
```

For before-and-after comparison, use the first directory as the earlier snapshot. A later snapshot can have the same records and a different measurement because the ordering or grouping changed. The comparison preserves the owner GUID and signature type.

```sh
sb-reconcile compare case/export case/reference
```

An analysis only needs the variables under investigation and their trust anchors. For signed dbx or db inputs include the exported KEK. For signed KEK inputs include the exported PK. Keep PK and dbt unchanged. You can omit updates entirely to check the current export against an expected measurement.

## Choose the evidence

A trusted earlier backup is the strongest local reference. Put each target file directly in `case/reference/`. To investigate a recorded UEFI variable event, use `case/targets.json`. If you only have event measurements, omit the `reference` folder. An empty or unrecognized reference folder stops analysis so a missing backup cannot silently reduce the evidence to a fragment. This fictional example uses visible digest fragments.

```json
{
  "version": 1,
  "targets": {
    "dbx": {
      "observed": "1234...abcd",
      "expected": "5678...ef01"
    }
  }
}
```

Use only SHA-256 digests for the named EFI variable configuration event. Recovery key IDs, final PCR values, file checksums and authority events are different inputs. Check the label on the diagnostic screen. The optional `observed` field checks that the snapshot represents the state under investigation. A mismatch stops analysis. Omit it only when you have no corresponding observation.

A full digest uses 64 hex digits. For partial evidence use four hex digits on each side of three dots or a Unicode ellipsis. If both a reference and a digest are present they must agree. Optional `lists` holds the target number of entries in each list, in order. Only use independently known counts. Supplying a guessed layout can exclude the correct state.

## Supply signed inputs

For automatic discovery, leave the `updates` directory out and use the [file and media guide](media.md). Keep fetched candidates in a dedicated sibling directory. Include `--store candidates` when using that directory with other commands. Local inputs and downloaded candidates can be used together.

Use offline copies of original Auth2 updates from a trusted vendor package. [Microsoft's Secure Boot guidance](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-secure-boot-key-creation-and-management-guidance) describes the different databases. Keep files in separate `updates/KEK`, `updates/db` and `updates/dbx` directories. Put only relevant files in each, with no nested directories. A filename carries no trust. Numbering starts at 1 per directory in case-sensitive filename order. The SHA-256 identifies the specific file across renames.

```sh
sb-reconcile catalog case --names
```

Catalog parses the containers without verifying signatures. Run analysis to check them. The analyzer rejects the whole run if an input fails signature verification.

```sh
sb-reconcile analyze case
```

Every supplied update group needs a target. For an explicit simulation of one signed KEK addition without a KEK reference, include `"KEK": {"preview": true}` in `targets`. The combined result remains provisional. The `modeled_kek_files` list identifies inputs that need the modeled KEK. An exact db or dbx result becomes conditional if the chosen sequence uses such a file and the KEK evidence is provisional. Other inputs are checked against the exported KEK first.

The default checks certificate validity dates as of now. Archived files often produce `expired_chain`. To investigate them, run `sb-reconcile analyze case --historical`. Each signature chain must validate at a modeled point in the signer's past validity window. This cannot establish the actual signing time. See [trust boundaries](model.md).

## If a historical file is missing

If the built-in catalog leaves gaps, the optional `sources` command reads a local [Winbindex](https://winbindex.m417z.com/) per-file index for dbxupdate.bin in JSON or gzip form. Use the index for the architecture you're investigating. For x64, save a copy of the [compressed dbxupdate.bin metadata](https://winbindex.m417z.com/data/by_filename_compressed/dbxupdate.bin.json.gz). This third-party index is untrusted and can cover unrelated Windows versions. No URL or file from that index enters the downloader.

```sh
sb-reconcile sources case dbxupdate.bin.json.gz --json
```

Compare the package IDs and base image flags with the machine's service history. The report includes up to 50 KB identifiers per version. Check those identifiers in the [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/home.aspx). The field `incomplete_versions` counts skipped records missing size or release metadata. Contradictory metadata stops the lookup.

A missing file in the catalog is only a lead. For a larger local file containing a single SHA-256 list, the tool can estimate a possible earlier list length from the difference in file size. Different certificate sizes and reordered lists can invalidate this estimate.

To investigate a specific lead, copy its `estimated_prefix` object into a `prefixes` array on the dbx target. It contains `source_sha256` for the larger file and an `entries` count. Only specified hypotheses enter the search. The source file must pass the same signature checks as all other inputs. The prefix itself carries no signature. An inconclusive result stays inconclusive. Remove the hypothesis when you locate an authentic original.

## Review the result

With a second export, run `sb-reconcile analyze case --checkpoint later-export`. The tool looks for a sequence that passes through the second export's exact bytes at a complete update boundary. Step 0 is the starting state. An intermediate or final step means that snapshot is consistent with the model. It cannot establish which files were used. If there is a modeled result but no compatible history, the checkpoint is `outside_sequence`. An absent variable is reported separately. Other exported variables are outside this check. Use `compare` for the full inventory.

Check the per-variable statuses, signature mode and evidence. Each step points back to a numbered local input with a full file hash in JSON. The analyzer returns a possible sequence, and multiple update histories can produce identical bytes. A report is evidence for investigation. Firmware changes require independent review, a recoverable backup and guidance specific to the device. Keep Secure Boot and TPM settings intact while collecting evidence.
