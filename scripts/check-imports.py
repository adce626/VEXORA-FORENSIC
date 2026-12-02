"""Check that every DLL+symbol imported by a PE binary exists on this machine.

Usage: python scripts/check-imports.py <exe-or-dll>

Uses objdump (MSYS2) to read the import table, then compares each imported
symbol against the exports of the resolved DLL in C:\\Windows\\System32.
Read-only diagnostic helper.
"""

import os
import re
import subprocess
import sys

OBJDUMP = r"C:\msys64\mingw64\bin\objdump.exe"
SYSTEM32 = r"C:\Windows\System32"


def run_objdump(path):
    out = subprocess.run(
        [OBJDUMP, "-p", path], capture_output=True, text=True, errors="replace"
    ).stdout
    return out


def imports_of(path):
    """Return {dll_lower: [symbols]} from the import table."""
    text = run_objdump(path)
    blocks = re.split(r"\n\s*DLL Name:\s*", text)
    result = {}
    for block in blocks[1:]:
        lines = block.splitlines()
        dll = lines[0].strip()
        symbols = []
        for line in lines[1:]:
            if not line.strip():
                break
            m = re.match(r"\s*\S+\s+<none>\s+\S+\s+(\S+)", line)
            if m:
                symbols.append(m.group(1))
        result.setdefault(dll.lower(), []).extend(symbols)
    return result


def exports_of(dll_path):
    text = run_objdump(dll_path)
    return set(re.findall(r"\+base\[\s*\d+\]\s+\S+\s+(\S+)", text))


def locate(dll):
    direct = os.path.join(SYSTEM32, dll)
    if os.path.exists(direct):
        return direct
    return None


def main():
    target = sys.argv[1]
    imps = imports_of(target)
    problems = 0
    for dll, symbols in sorted(imps.items()):
        path = locate(dll)
        if path is None:
            print(f"MISSING DLL: {dll} (imported by target, not found in System32)")
            problems += 1
            continue
        have = exports_of(path)
        missing = [s for s in symbols if s not in have]
        status = "ok" if not missing else "MISSING " + ", ".join(missing)
        print(f"{dll}: {len(symbols)} imports -> {status}")
        if missing:
            problems += 1
    print(f"\n{problems} problem DLL(s)")


if __name__ == "__main__":
    main()
