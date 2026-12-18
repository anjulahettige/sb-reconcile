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
