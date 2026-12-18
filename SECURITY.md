# Security and privacy

Use this tool on machines and evidence you are authorized to investigate. Start with a trusted, stable copy of the export. Keep backups and recovery credentials separately. Treat captured variables and candidate files as potentially sensitive.

Run as an ordinary user in a trusted working directory. Use a trusted Python installation, a trusted absolute PATH to OpenSSL 3, and a private temporary directory. Keep the project separate from downloaded cases. Do not point the tool at live firmware paths, mounted device nodes, writable shared directories, or a case being modified by another process. File checks are safeguards against mistakes. They do not provide a sandbox.

The standard reports omit local file paths, certificate contents, recovery credentials and event digests. Update hashes, public URLs, model-specific filenames and database layouts can still identify a configuration. Text catalog output with `--names` includes local filenames. The optional `--details` output includes event, variable and certificate hashes. Keep those outputs private. An MCP client can send the selected snapshot to an external provider.

Only `fetch` can use the network. HTTPS requests go to pinned paths at raw.githubusercontent.com, catalog.s.download.windowsupdate.com and software-download.microsoft.com. The servers can see the requester's IP address and selected public files. A KEK filename can identify a manufacturer. The application never uploads a snapshot or submits measurements as query parameters. Use `--offline` for local acquisition. The bundled inventory is part of the trusted program. A hash pin alone does not authenticate a publisher or establish trust on the target device.

Inspect available disk space before large transfers. Protect the store, cache and working directory against concurrent changes. Use a dedicated cache. The downloader can replace a corrupt SHA-256-named range in that cache. Keep optional extraction tools up to date. A pinned package can still expose an archive parser to risk. Scratch files from a terminated process can remain in the private store. Validate any recovered file again using the original export. A date model is a limited test of a historical chain.

Use only a trusted, mounted destination directory for media. The plan digest guards against stale inputs. Anyone with a local shell and access to the case can recompute it. It provides no access control. Verify the contents again after a safe eject and remount. The firmware can interpret appends differently. Unsuitable changes can block boot, expand trust or revoke working software. Never use the ordered folder as an automatic installation script.

For a vulnerability report, use the repository host's private security reporting mechanism when available. Include a minimal synthetic reproducer, affected version and impact. Keep real device data out of issues, pull requests and logs. Do not attach an exported database, recovery key, raw tool transcript or diagnostic screenshot.

This is diagnostic software. Follow [Microsoft's recovery guidance](https://learn.microsoft.com/windows/security/operating-system-security/data-protection/bitlocker/preboot-recovery-screen) and device-specific support procedures. Do not clear the TPM or replace Secure Boot keys based on a model result.
