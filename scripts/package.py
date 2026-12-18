#!/usr/bin/env python3
"""Create a local-only ZIP with just the two plugin binaries."""
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
OUTPUT = DIST / "NPatcher.zip"


def main() -> int:
    required = [
        DIST / "NPatcher.dll",
        DIST / "NPatcher.so",
    ]
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        raise SystemExit("missing build outputs: " + ", ".join(missing))

    with zipfile.ZipFile(OUTPUT, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        archive.write(required[0], "NPatcher.dll")
        archive.write(required[1], "NPatcher.so")

    print(f"wrote {OUTPUT} ({OUTPUT.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
