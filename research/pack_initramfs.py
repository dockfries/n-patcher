"""Pack a staged initramfs directory (newc cpio, optionally gzip) for local tests."""
import gzip
import os
import sys


def main() -> int:
    root, output = sys.argv[1], sys.argv[2]
    entries = []
    for base, dirs, files in os.walk(root):
        dirs.sort()
        files.sort()
        rel_base = os.path.relpath(base, root).replace(os.sep, "/")
        if rel_base != ".":
            entries.append((rel_base, True, b"", 0o040755))
        for name in files:
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            with open(path, "rb") as handle:
                data = handle.read()
            entries.append((rel, False, data, 0o100755 if os.access(path, os.X_OK) else 0o100644))

    # Executable bits are meaningful on the Linux side even though the staging
    # filesystem is Windows. Mark ELF payloads explicitly.
    fixed = []
    for rel, is_dir, data, mode in entries:
        if not is_dir and (rel in ("init", "samp/samp03svr") or rel.startswith("lib/")
                           or rel.endswith(".so") or rel.startswith("samp/plugins/")):
            mode = 0o100755
        fixed.append((rel, is_dir, data, mode))

    out = bytearray()
    inode = 1

    def add(name: str, data: bytes, mode: int) -> None:
        nonlocal inode
        encoded = name.encode() + b"\0"
        fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded), 0)
        out.extend(b"070701" + b"".join(f"{value:08x}".encode() for value in fields))
        inode += 1
        out.extend(encoded)
        out.extend(b"\0" * (-len(out) % 4))
        out.extend(data)
        out.extend(b"\0" * (-len(out) % 4))

    for rel, is_dir, data, mode in fixed:
        add(rel, data, mode)
    add("TRAILER!!!", b"", 0)
    raw = bytes(out)
    with open(output, "wb") as handle:
        handle.write(gzip.compress(raw, 6) if output.endswith(".gz") else raw)
    print(f"packed {len(fixed)} entries, {len(raw)} raw bytes -> {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
