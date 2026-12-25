"""Verify two files are byte-for-byte identical (lossless code transfer, #29).

Usage:
    python verify_code.py <original_file> <pasted_file>

Prints byte size, line count, line endings (CRLF/LF/CR/MIXED) and the SHA-256
of each file. Exit code 0 = exact match, 1 = mismatch, 2 = usage/file error.
Run it before committing or pasting updated code to catch silent mangling
(line-ending flips, stripped trailing spaces, added/removed blank lines).
"""
import hashlib
import sys
from pathlib import Path


def inspect_bytes(raw: bytes) -> dict:
    crlf = raw.count(b"\r\n")
    lf_only = raw.count(b"\n") - crlf
    cr_only = raw.count(b"\r") - crlf
    kinds = [name for name, n in (("CRLF", crlf), ("LF", lf_only), ("CR", cr_only)) if n]
    if len(kinds) > 1:
        eol = "MIXED (CRLF + LF)"
    elif kinds:
        eol = kinds[0]
    else:
        eol = "NONE"
    if not raw:
        lines = 0
    elif b"\n" in raw:
        lines = raw.count(b"\n") + (0 if raw.endswith(b"\n") else 1)
    elif b"\r" in raw:
        lines = raw.count(b"\r") + (0 if raw.endswith(b"\r") else 1)
    else:
        lines = 1
    return {"bytes": len(raw), "lines": lines, "eol": eol,
            "sha256": hashlib.sha256(raw).hexdigest()}


def inspect_file(path_str: str) -> dict:
    info = inspect_bytes(Path(path_str).read_bytes())
    info["path"] = path_str
    return info


def main():
    if len(sys.argv) != 3:
        print("Usage: python verify_code.py <original_file> <pasted_file>")
        sys.exit(2)
    try:
        a, b = inspect_file(sys.argv[1]), inspect_file(sys.argv[2])
    except OSError as e:
        print(f"Cannot read file: {e}")
        sys.exit(2)
    for info in (a, b):
        print(f"{info['path']}: {info['bytes']} bytes | {info['lines']} lines | {info['eol']}")
        print(f"  sha256: {info['sha256']}")
    if a["sha256"] == b["sha256"]:
        print("\nOK: Exact byte-for-byte match.")
        sys.exit(0)
    print("\nMISMATCH: Files differ!")
    if a["eol"] != b["eol"]:
        print(f"  Line endings changed: {a['eol']} -> {b['eol']}")
    if a["lines"] != b["lines"]:
        print(f"  Line count changed: {a['lines']} -> {b['lines']}")
    if a["bytes"] != b["bytes"]:
        print(f"  Byte length changed: {a['bytes']} -> {b['bytes']}")
    sys.exit(1)


if __name__ == "__main__":
    main()
