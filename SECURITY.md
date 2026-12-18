# Security and privacy

Use this tool on machines and evidence you are authorized to investigate. Start with a trusted, stable copy of the export. Keep backups and recovery credentials separately. Treat captured variables and candidate files as potentially sensitive.

Run as an ordinary user in a trusted working directory. Use a trusted Python installation, a trusted absolute PATH to OpenSSL 3, and a private temporary directory. Keep the project separate from downloaded cases. Do not point the tool at live firmware paths, mounted device nodes, writable shared directories, or a case being modified by another process. File checks are safeguards against mistakes. They do not provide a sandbox.

The standard reports omit file paths, certificate contents, recovery credentials and event digests. Update file hashes and database layouts can still identify a configuration. Text catalog output with `--names` includes local filenames. The optional `--details` output includes event, variable and certificate hashes. Keep those outputs private.

For a vulnerability report, use the repository host's private security reporting mechanism when available. Include a minimal synthetic reproducer, affected version and impact. Keep real device data out of issues, pull requests and logs. Do not attach an exported database, recovery key, raw tool transcript or diagnostic screenshot.

This is diagnostic software. Follow [Microsoft's recovery guidance](https://learn.microsoft.com/windows/security/operating-system-security/data-protection/bitlocker/preboot-recovery-screen) and device-specific support procedures. Do not clear the TPM or replace Secure Boot keys based on a model result.
