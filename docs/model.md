# Model and trust assumptions

## Measurement

The tool decodes the EFI signature lists in each variable, including the signature type, header, record width and owner GUID. It computes the SHA-256 digest of one UEFI_VARIABLE_DATA event using the variable's vendor GUID, two little-endian 64-bit lengths, the UTF-16LE name without a terminator, and the unmodified EFI variable bytes. The name length counts UTF-16 code units. The data length counts bytes.

This is the variable event used for EV_EFI_VARIABLE_DRIVER_CONFIG. A full PCR 7 value also depends on other events and their order. A TPM policy can involve additional PCRs and conditions. A matching event alone makes no claim about TPM state.

## Signature checks

The supported profile uses Auth2 append operations with attributes 0x67, detached single-signer SHA-256 PKCS#7, a supplied PK or KEK containing X.509 certificates, and OpenSSL 3. Both bare SignedData and ContentInfo wrappers are supported. Other profiles can be valid on real firmware and still be rejected here.

The analyzer binds the variable name, namespace, attributes, timestamp and complete payload. It requires a direct PK signature for a KEK update. For db and dbx, this version checks a chain to a supplied or modeled KEK using partial-chain verification. The tool does not implement the optional direct PK path for db or dbx. It uses a generic CMS verification purpose and excludes the default CA directory and store. No online revocation, timestamp authority, vendor or origin check is performed. The export is a local trust assumption. A malicious replacement of the export and its updates can be internally consistent.

OpenSSL checks validity as of today by default. In historical mode, an initial authenticated pass without date checks identifies the signer. The tool then requires a complete verification at a point in the signer's validity window capped at the present. It starts at the midpoint and tries earlier or later dates when an issuer expires or becomes valid at a different time. It attempts at most eight dated checks per file. `historical_window` means none of the sampled dates worked. A narrow overlap can be missed. Future-only signers are rejected.

The modeled dates may differ across files. They cannot establish when an update was signed, distributed or installed. Neither mode simulates every firmware enforcement rule. The tool uses private temporary files for the detached content, signer and anchors. A forced shutdown may leave temporary data.

The separate acquisition command also requires a matching release pin and verifies the signature against the specific expected certificate in the device's PK or KEK. It never imports an anchor from the Internet. A modeled addition must itself validate against the exported PK. The analysis checks every file again, including existing store contents. See [discovery and media](media.md) for the distinction between a publisher pin and device trust.

## Search

For each variable the engine starts at the supplied byte stream. It drops records already present under the same type and owner, preserves input order, and appends each remaining nonempty group as its own signature list. An update containing duplicate records is rejected. Only SHA-256 and X.509 additions are supported. Other types already in the snapshot are structurally checked and preserved as opaque bytes. A missing or zero-length export cannot establish the starting state. No deletion, rollback, list merging, key substitution or general firmware emulation is attempted.

The engine explores distinct reachable byte streams. Equal streams share descendants. Reapplying an update has no effect once all its records are present. A reference prunes any state that cannot grow into its bytes. An optional target layout prunes incompatible list boundaries. A full reference or digest ends the search at the first matching state. For partial evidence the engine continues until it exhausts the permitted states or finds two distinct matches. A budget cutoff suppresses any tentative candidate. The state count covers distinct modeled databases. The report returns one consistent history. Different grouping or serialization on the device can produce a different outcome.

The planner considers KEK, db and dbx in that order. It can choose one history among several that yield the same state. The search tries files verifiable under the original export first, then prefers smaller files and breaks ties by SHA-256. Discovery does not establish an installation timeline. The per-variable search cannot recover the actual interleaving of changes to different variables.

A prefix hypothesis uses only a specified number of leading records from a verified single-list dbx input. No prefix is emitted as a file. The result can indicate which historical file to look for. Once identical payload bytes are available in a verified signed file, the engine drops that hypothesis. Catalog size estimates assume a similar authentication envelope and 48 bytes per SHA-256 record including its owner.

With a checkpoint, the search first follows complete update steps whose bytes can reach the second snapshot. From that boundary it explores possible target states. If needed, it examines histories that omit the checkpoint under the same work and state limits. This preserves ambiguity detection for partial digests. A checkpoint never splits a single update across two steps.

## Limits

Each variable is limited to 2 MiB, 2,048 lists and 32,768 entries. Inputs are limited to 32 updates per variable including hypotheses, 16 MiB of update files per case, 256 directory entries per folder, 64 KiB of target JSON, and 8 MiB of uncompressed index metadata. Use a local, stable case directory. Hidden files and common desktop metadata are ignored.

The default budget is 50,000 states per variable. The `--max-states` option accepts 1 through 250,000. Additional work limits bound attempted record scans and state hashing. Large or highly independent catalogs can exceed these limits. Narrow the case to updates supported by real evidence.

## Specifications

- [UEFI 2.11, Secure Boot and Driver Signing](https://uefi.org/specs/UEFI/2.11/32_Secure_Boot_and_Driver_Signing.html)
- [UEFI 2.11, Variable Services](https://uefi.org/specs/UEFI/2.11/08_Services_Runtime_Services.html)
- [TCG PC Client Platform Firmware Profile, measuring UEFI variables](https://medias.cdn.trustedcomputinggroup.org/production/TCG_PC_Client_Platform_Firmware_Profile_Version_1_06_Revision_52_pub_3_1184065dfc.pdf#page=112)
- [Microsoft BitLocker preboot recovery screen](https://learn.microsoft.com/windows/security/operating-system-security/data-protection/bitlocker/preboot-recovery-screen)
- [OpenSSL verification options](https://docs.openssl.org/3.0/man1/openssl-verification-options/)
