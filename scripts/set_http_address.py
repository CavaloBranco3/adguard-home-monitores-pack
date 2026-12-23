#!/usr/bin/env python3
"""Print or set http.address in an AdGuardHome.yaml (no yaml lib).

Usage:
  set_http_address.py FILE            -> prints current address (or empty)
  set_http_address.py FILE ADDRESS    -> rewrites address, prints the old one
Only the address line under the top-level `http:` block is touched.
"""
import re
import sys


def locate(lines):
    in_http = False
    for i, line in enumerate(lines):
        if re.match(r"^http:\s*$", line):
            in_http = True
            continue
        if in_http:
            if line and not line[0].isspace():
                return None  # next top-level block, no address found
            m = re.match(r"^(\s+)address:\s*(\S+)\s*$", line)
            if m:
                return i, m.group(1), m.group(2)
    return None


def main():
    path = sys.argv[1]
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines(keepends=True)
    found = locate(lines)
    if len(sys.argv) == 2:
        print(found[2] if found else "")
        return
    new = sys.argv[2]
    if found:
        i, indent, old = found
        lines[i] = f"{indent}address: {new}\n"
    else:
        old = ""
        # Insert a minimal http block at the top.
        lines = [f"http:\n  address: {new}\n"] + lines
    with open(path, "w", encoding="utf-8") as fh:
        fh.writelines(lines)
    print(old)


if __name__ == "__main__":
    main()
