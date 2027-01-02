#!/usr/bin/env python3
"""Rebuild a PE image with runtime-decrypted section bytes from a full-memory minidump.

Combines an existing minidump (streams ModuleList=4 and Memory64List=9 / MemoryList=5) with an
on-disk template PE (preserving template headers, preferred ImageBase, section raw layout, and
overlay bytes) by copying runtime memory pages into each section's PointerToRawData range.

Coverage honesty:
- Pages absent from the minidump are NEVER silently taken from live memory (they aren't there).
- `--absent zero` (default) writes 0x00 into output section bytes whose runtime pages were absent,
  and reports exact present/absent byte counts per section. `--absent keep` retains template bytes
  and still reports absent counts explicitly so callers must inspect coverage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path

PAGE = 0x1000
DIR_MODULE_LIST = 4
DIR_MEMORY_LIST = 5
DIR_MEMORY64_LIST = 9


def _u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def _u64(b: bytes, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0]


class MinidumpMemory:
    def __init__(self, data: bytes):
        if len(data) < 32 or data[:4] != b"MDMP":
            raise ValueError("not a valid MDMP minidump (bad signature)")
        nstreams = _u32(data, 8)
        dir_rva = _u32(data, 12)
        streams = {}
        for i in range(nstreams):
            st, sz, rva = struct.unpack_from("<III", data, dir_rva + i * 12)
            streams[st] = (rva, sz)
        self.data = data
        self.streams = streams
        self.mods: list[tuple[int, int, str]] = []
        if DIR_MODULE_LIST in streams:
            rva, _ = streams[DIR_MODULE_LIST]
            n = _u32(data, rva)
            off = rva + 4
            for _ in range(n):
                base, size, _cs, _ts, nrva = struct.unpack_from("<QIIII", data, off)
                ln = _u32(data, nrva)
                name = data[nrva + 4:nrva + 4 + ln].decode("utf-16le", errors="replace")
                self.mods.append((base, size, name))
                off += 108
        # segments: list of (va_start, va_end, file_offset) sorted by va_start
        segs: list[tuple[int, int, int]] = []
        if DIR_MEMORY64_LIST in streams:
            rva, _ = streams[DIR_MEMORY64_LIST]
            nr, base_rva = struct.unpack_from("<QQ", data, rva)
            off = rva + 16
            cur = base_rva
            for _ in range(nr):
                s, msz = struct.unpack_from("<QQ", data, off)
                segs.append((s, s + msz, cur))
                cur += msz
                off += 16
        if DIR_MEMORY_LIST in streams:
            rva, _ = streams[DIR_MEMORY_LIST]
            n = _u32(data, rva)
            off = rva + 4
            for _ in range(n):
                s, dsz, drva = struct.unpack_from("<QII", data, off)
                segs.append((s, s + dsz, drva))
                off += 16
        segs.sort()
        self.segs = segs
        self.starts = [s[0] for s in segs]

    def read_exact(self, va: int, n: int) -> bytes | None:
        """Return n bytes only if every byte of [va, va+n) is backed by minidump memory; else None."""
        import bisect
        i = bisect.bisect_right(self.starts, va) - 1
        out = bytearray()
        rem = n
        cur = va
        while rem > 0:
            if i < 0 or i >= len(self.segs):
                return None
            s, e, fo = self.segs[i]
            if cur >= e:
                i += 1
                continue
            if cur < s:
                return None
            take = min(rem, e - cur)
            out += self.data[fo + (cur - s): fo + (cur - s) + take]
            cur += take
            rem -= take
            i += 1
        return bytes(out)


def parse_pe_sections(template: bytes) -> tuple[int, int, int, list[dict]]:
    if len(template) < 0x40 or template[:2] != b"MZ":
        raise ValueError("template is not an MZ PE")
    pe_off = _u32(template, 0x3c)
    if template[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ValueError("template missing PE\\0\\0 signature")
    nsec = struct.unpack_from("<H", template, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", template, pe_off + 20)[0]
    opt = pe_off + 24
    image_base = _u64(template, opt + 24)
    size_of_image = _u32(template, opt + 56)
    sh_off = opt + opt_size
    sections = []
    for i in range(nsec):
        o = sh_off + i * 40
        name = template[o:o + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsz, va, rsz, praw = struct.unpack_from("<IIII", template, o + 8)
        sections.append({"name": name, "va": va, "virtual_size": vsz, "raw_size": rsz, "raw_offset": praw})
    return pe_off, image_base, size_of_image, sections


def rebuild_from_dump(dump_path: Path, template_path: Path, out_path: Path,
                      module_name: str, absent: str = "zero") -> dict:
    if absent not in ("zero", "keep"):
        raise ValueError("absent must be 'zero' or 'keep'")
    dmp = MinidumpMemory(dump_path.read_bytes())
    matches = [m for m in dmp.mods if module_name.lower() in Path(m[2]).name.lower()]
    if not matches:
        raise ValueError(f"module {module_name!r} not in minidump; modules: {[m[2] for m in dmp.mods]}")
    base, mod_size, full_name = matches[0]
    tmpl = template_path.read_bytes()
    _pe, image_base, _soi, sections = parse_pe_sections(tmpl)

    out = bytearray(tmpl)
    sec_report = []
    total_raw = 0
    total_present = 0
    for s in sections:
        va, rsz, roff = s["va"], s["raw_size"], s["raw_offset"]
        if rsz == 0:
            continue
        if roff + rsz > len(out):
            raise ValueError(f"section {s['name']} raw range exceeds template file size")
        present_b = 0
        absent_b = 0
        # Page-granular backing verification across section raw range
        for pg_off in range(0, rsz, PAGE):
            take = min(PAGE, rsz - pg_off)
            mem = dmp.read_exact(base + va + pg_off, take)
            dst_off = roff + pg_off
            if mem is not None:
                out[dst_off:dst_off + take] = mem
                present_b += take
            else:
                absent_b += take
                if absent == "zero":
                    out[dst_off:dst_off + take] = b"\x00" * take
        total_raw += rsz
        total_present += present_b
        sec_report.append({
            "name": s["name"], "va": hex(va), "raw_size": rsz,
            "present_bytes": present_b, "absent_bytes": absent_b,
            "coverage_pct": round(100.0 * present_b / rsz, 2) if rsz else 100.0,
        })

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out)
    out_bytes = bytes(out)
    return {
        "ok": True,
        "module": full_name,
        "runtime_base": hex(base),
        "size_of_image": hex(mod_size),
        "template_path": str(template_path),
        "template_sha256": hashlib.sha256(tmpl).hexdigest(),
        "out_path": str(out_path),
        "out_sha256": hashlib.sha256(out_bytes).hexdigest(),
        "preferred_imagebase_preserved": hex(image_base),
        "absent_mode": absent,
        "total_section_raw_bytes": total_raw,
        "total_present_bytes": total_present,
        "overall_section_coverage_pct": round(100.0 * total_present / total_raw, 2) if total_raw else 100.0,
        "sections": sec_report,
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("dump", type=Path)
    p.add_argument("--template", type=Path, required=True)
    p.add_argument("--module", required=True, help="module basename substring, e.g. target.dll")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--absent", choices=("zero", "keep"), default="zero")
    args = p.parse_args()
    res = rebuild_from_dump(args.dump, args.template, args.out, args.module, args.absent)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
