# Contributing

Use Python 3.11 or later, OpenSSL 3 and uv. From the source directory run each command separately.

```sh
uv sync --locked --extra mcp
```

```sh
uv run --locked --extra mcp ruff check src tests tools
```

```sh
uv run --locked --extra mcp ruff format --check src tests tools
```

```sh
uv run --locked --extra mcp mypy
```

```sh
uv run --locked --extra mcp pytest --cov=sb_reconcile --cov-report=term-missing
```

```sh
uv build
```

After building the wheel and source archive, package the portable CLI, smoke-test the archive in isolation and generate `dist/SHA256SUMS`.

```sh
uv run --locked --extra mcp python tools/portable.py
```

Use synthetic records in tests. The signature tests generate temporary certificates with OpenSSL. Never submit a personal export, vendor binary, private key, diagnostic screenshot, service credential or real recovery identifier. Changes to the protocol should include tests against both JSON schemas. Keep the CLI usable without the optional AI dependencies.

The optional integration tests use 7-Zip and either Windows MSDelta or the ms-delta CLI for locally generated test vectors. See [extraction requirements](docs/media.md). A skip means that integration was not exercised on that host. The test suite uses synthetic transport data. It never needs a network or an attached drive.

## Catalog maintenance

`src/sb_reconcile/releases.json` records public metadata for supported database updates. Each release needs the target variable, architecture, signer, repository path or package recipe, byte count and exact SHA-256 of the signed object. For archives, record the exact Microsoft source, complete hash, ordered 32 MiB range hashes, literal archive members and expected sizes. For delta chains, also record the CIX target identifier, basis if applicable, and the size and SHA-256 of every reconstructed result. Pin the final signed file independently of the container and confirm the Auth2 binding with the intended certificate.

`src/sb_reconcile/kek-index.json` maps the SHA-256 of each supported DER platform certificate to a public update path, size and hash. Rebuild it from a trusted local ZIP of the Microsoft signed objects revision in `releases.json`. The tool checks the OEM map, requires a single KEK 2023 addition and verifies direct signatures. Review the resulting index diff and investigate removals or duplicates.

```sh
uv run --no-sync python tools/index_kek.py /path/to/publisher-snapshot.zip
```

Use a fresh store to test changes with the documented acquisition path. Compare direct and offline results. Verify historical chains independently, check duplicate and alternative signatures, and test an unmount and remount with a disposable FAT32 image. Keep local release artifacts and all inputs outside version control.
