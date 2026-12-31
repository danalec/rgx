#!/usr/bin/env python3
"""Verify a Windows PE32+ executable does not dynamically import MSVC runtime DLLs."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

FORBIDDEN_PREFIXES = ("vcruntime", "msvcp", "concrt", "ucrtbased")


def pe_imports(pe: bytes) -> list[str]:
    if len(pe) < 0x40 or pe[:2] != b"MZ":
        raise ValueError("not a DOS/PE image")
    pe_off = struct.unpack_from("<I", pe, 0x3C)[0]
    if pe_off + 24 > len(pe) or pe[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("missing PE signature")

    num_sec = struct.unpack_from("<H", pe, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", pe, pe_off + 20)[0]
    opt_off = pe_off + 24
    if opt_off + opt_sz > len(pe) or opt_sz < 128:
        raise ValueError("truncated PE optional header")

    magic = struct.unpack_from("<H", pe, opt_off)[0]
    if magic == 0x20B:  # PE32+
        dd_off = opt_off + 112
    elif magic == 0x10B:  # PE32
        dd_off = opt_off + 96
    else:
        raise ValueError(f"unsupported PE optional header magic: 0x{magic:x}")

    imp_rva, _imp_sz = struct.unpack_from("<II", pe, dd_off + 8)
    if imp_rva == 0:
        return []

    sec_off = opt_off + opt_sz
    secs: list[tuple[int, int, int]] = []
    for i in range(num_sec):
        o = sec_off + i * 40
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", pe, o + 8)
        secs.append((vaddr, max(vsize, rsize), rptr))

    def rva_to_off(rva: int) -> int | None:
        for va, sz, rp in secs:
            if va <= rva < va + sz:
                return rp + (rva - va)
        return None

    off = rva_to_off(imp_rva)
    if off is None:
        raise ValueError(f"import table RVA 0x{imp_rva:x} unmapped")

    dlls: list[str] = []
    while off + 20 <= len(pe):
        _ilt, _ts, _fwd, name_rva, _iat = struct.unpack_from("<IIIII", pe, off)
        if name_rva == 0:
            break
        noff = rva_to_off(name_rva)
        if noff is None:
            raise ValueError(f"import DLL name RVA 0x{name_rva:x} unmapped")
        end = pe.index(b"\x00", noff)
        dlls.append(pe[noff:end].decode("ascii", "replace"))
        off += 20
    return dlls


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <path-to-exe>", file=sys.stderr)
        return 2

    path = Path(sys.argv[1])
    dlls = pe_imports(path.read_bytes())
    print(f"PE imports for {path}:")
    bad: list[str] = []
    for dll in dlls:
        print(f"  - {dll}")
        if dll.lower().startswith(FORBIDDEN_PREFIXES):
            bad.append(dll)

    if bad:
        print(
            f"ERROR: dynamic MSVC runtime DLL(s) imported (expected +crt-static): {', '.join(bad)}",
            file=sys.stderr,
        )
        return 1

    print("OK: no dynamic VCRUNTIME/MSVCP/CONCRT imports")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
