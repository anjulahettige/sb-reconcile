"""Create an install-free CLI from the release wheel and checksum all three archives."""

import subprocess
import sys
import tomllib
from hashlib import file_digest
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


def build(wheel: Path, app: Path) -> None:
    """Copy runtime sources and schemas only. Keep archive metadata deterministic."""
    with ZipFile(wheel) as package, ZipFile(app, "w") as archive:
        for name in sorted(package.namelist()):
            path = PurePosixPath(name)
            if path.parent == PurePosixPath("sb_reconcile") and path.suffix in {".py", ".json"}:
                archive.writestr(ZipInfo(name), package.read(name), compress_type=ZIP_DEFLATED)
        archive.writestr(
            ZipInfo("LICENSE"),
            package.read(
                next(n for n in package.namelist() if n.endswith(".dist-info/licenses/LICENSE"))
            ),
        )
        archive.writestr(
            ZipInfo("__main__.py"),
            "import sys\n"
            "if sys.version_info < (3, 11):\n"
            "    sys.stderr.write('SB Reconcile requires Python 3.11 or later.\\n')\n"
            "    raise SystemExit(2)\n"
            "from sb_reconcile.cli import main\n"
            "raise SystemExit(main())\n",
        )


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    version = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    dist = root / "dist"
    wheel = dist / f"sb_reconcile-{version}-py3-none-any.whl"
    source = dist / f"sb_reconcile-{version}.tar.gz"
    app = dist / f"sb-reconcile-{version}.pyz"
    build(wheel, app)
    # Run without site packages so an editable install cannot mask missing modules.
    actual = subprocess.check_output(
        [sys.executable, "-I", "-S", str(app), "--version"], text=True, timeout=15
    ).strip()
    if actual != f"sb-reconcile {version}":
        raise ValueError("The package and project versions disagree.")
    for arguments in (["demo", "--json"], ["schema", "report"], ["schema", "targets"]):
        subprocess.run(
            [sys.executable, "-I", "-S", str(app), *arguments],
            stdout=subprocess.DEVNULL,
            timeout=15,
            check=True,
        )
    manifest = []
    for artifact in (app, wheel, source):
        with artifact.open("rb") as stream:
            manifest.append(f"{file_digest(stream, 'sha256').hexdigest()}  {artifact.name}\n")
    (dist / "SHA256SUMS").write_text("".join(manifest), encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
