#!/usr/bin/env python3
"""Stdlib-only Windows minidump inspection, string search, and module PE carving.

Attributes every string match to module + RVA (or absolute VA when outside modules).
"""
from __future__ import annotations

import argparse
import json
import re
import struct
from pathlib import Path


class Minidump:
    def __init__(self, path: Path):
        self.path = path
        self.f = path.open("rb")
        hdr = self.f.read(32)
        sig, ver, nstreams, dir_rva, checksum, ts, flags = struct.unpack("<IIIIIIQ", hdr)
        if sig != 0x504D444D:
            raise ValueError(f"Not a minidump (MDMP magic missing): {hex(sig)}")
        self.flags = flags
        self.streams: dict[int, tuple[int, int]] = {}
        self.f.seek(dir_rva)
        for _ in range(nstreams):
            st, sz, rva = struct.unpack("<III", self.f.read(12))
            self.streams[st] = (sz, rva)
        self.modules = self._read_modules()
        self.ranges = self._read_memory_ranges()

    def close(self):
        self.f.close()

    def _read_utf16(self, rva: int) -> str:
        pos = self.f.tell()
        self.f.seek(rva)
        (ln,) = struct.unpack("<I", self.f.read(4))
        raw = self.f.read(min(ln, 65536))
        self.f.seek(pos)
        return raw.decode("utf-16-le", errors="replace")

    def _read_modules(self) -> list[dict]:
        if 4 not in self.streams:
            return []
        sz, rva = self.streams[4]
        self.f.seek(rva)
        (count,) = struct.unpack("<I", self.f.read(4))
        mods = []
        for _ in range(count):
            entry = self.f.read(108)
            base, size, csum, ts, name_rva = struct.unpack("<QIIII", entry[:24])
            name = self._read_utf16(name_rva)
            mods.append({"base": base, "size": size, "name": name, "shortName": Path(name).name})
        return mods

    def _read_memory_ranges(self) -> list[dict]:
        if 9 in self.streams:
            sz, rva = self.streams[9]
            self.f.seek(rva)
            count, base_rva = struct.unpack("<QQ", self.f.read(16))
            offset = base_rva
            ranges = []
            for _ in range(count):
                start, length = struct.unpack("<QQ", self.f.read(16))
                ranges.append({"va": start, "size": length, "fileOffset": offset})
                offset += length
            return ranges
        if 5 in self.streams:
            sz, rva = self.streams[5]
            self.f.seek(rva)
            (count,) = struct.unpack("<I", self.f.read(4))
            ranges = []
            for _ in range(count):
                start, length, off = struct.unpack("<QII", self.f.read(16))
                ranges.append({"va": start, "size": length, "fileOffset": off})
            return ranges
        return []

    def module_for_va(self, va: int) -> dict | None:
        for m in self.modules:
            if m["base"] <= va < m["base"] + m["size"]:
                return m
        return None

    def read_va(self, va: int, length: int) -> bytes | None:
        for r in self.ranges:
            if r["va"] <= va and va + length <= r["va"] + r["size"]:
                self.f.seek(r["fileOffset"] + (va - r["va"]))
                return self.f.read(length)
        # Partial read fallback
        for r in self.ranges:
            if r["va"] <= va < r["va"] + r["size"]:
                avail = min(length, r["size"] - (va - r["va"]))
                self.f.seek(r["fileOffset"] + (va - r["va"]))
                return self.f.read(avail)
        return None

    def carve_module(self, match: str, out_path: Path) -> dict:
        matches = [m for m in self.modules if match.lower() in m["shortName"].lower()]
        if not matches:
            raise ValueError(f"Module not found: {match}")
        m = sorted(matches, key=lambda x: (x["base"], x["shortName"]))[0]
        # Assemble page-by-page across discontinuous/unmapped memory ranges (fill gaps with zeros).
        image = bytearray(m["size"])
        for r in self.ranges:
            r_start, r_end = r["va"], r["va"] + r["size"]
            ov_start = max(m["base"], r_start)
            ov_end = min(m["base"] + m["size"], r_end)
            if ov_end > ov_start:
                pos = self.f.tell()
                self.f.seek(r["fileOffset"] + (ov_start - r["va"]))
                chunk = self.f.read(ov_end - ov_start)
                self.f.seek(pos)
                image[ov_start - m["base"]:ov_end - m["base"]] = chunk
        data = bytes(image)
        if data[:2] != b"MZ":
            raise ValueError(f"Module image header missing at {hex(m['base'])}")
        pe = bytearray(data)
        e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
        num_sections = struct.unpack_from("<H", pe, e_lfanew + 6)[0]
        opt_size = struct.unpack_from("<H", pe, e_lfanew + 20)[0]
        sec_off = e_lfanew + 24 + opt_size
        for i in range(num_sections):
            off = sec_off + i * 40
            if off + 40 > len(pe):
                break
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", pe, off + 8)
            struct.pack_into("<I", pe, off + 20, vaddr)
            struct.pack_into("<I", pe, off + 16, min(max(rawsize, vsize), max(0, len(pe) - vaddr)))
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(pe)
        return {"module": m, "output": str(out_path), "bytes": len(pe), "sections": num_sections}


ASCII_STR = re.compile(rb"[\x20-\x7e]{6,}")
UTF16_STR = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def iter_strings(data: bytes):
    for m in ASCII_STR.finditer(data):
        yield m.start(), m.group().decode("ascii", errors="replace")
    for m in UTF16_STR.finditer(data):
        yield m.start(), m.group().decode("utf-16-le", errors="replace")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dump", type=Path)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info")
    s = sub.add_parser("search")
    s.add_argument("--pattern", required=True)
    s.add_argument("--module", help="substring filter on module short name")
    s.add_argument("--max", type=int, default=60)
    s.add_argument("--context-bytes", type=int, default=0)
    c = sub.add_parser("carve-module")
    c.add_argument("--module", required=True)
    c.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    md = Minidump(args.dump)
    try:
        if args.cmd == "info":
            print(json.dumps({"modules": len(md.modules), "ranges": len(md.ranges), "totalMemoryBytes": sum(r["size"] for r in md.ranges), "sampleModules": [m["shortName"] for m in md.modules[:30]]}, indent=2))
        elif args.cmd == "search":
            pat = re.compile(args.pattern, re.IGNORECASE)
            mods = md.modules
            if args.module:
                mods = [m for m in mods if args.module.lower() in m["shortName"].lower()]
            hits = []
            seen = set()
            # Iterate actual captured memory ranges (handles unmapped gaps inside module SizeOfImage).
            for r in md.ranges:
                r_start, r_end = r["va"], r["va"] + r["size"]
                if mods:
                    overlaps = [m for m in mods if r_start < m["base"] + m["size"] and r_end > m["base"]]
                    if not overlaps:
                        continue
                pos = r["fileOffset"]
                left = r["size"]
                va = r_start
                overlap = b""
                prev_end_va = None
                while left > 0 and len(hits) < args.max:
                    step = min(4 * 1024 * 1024, left)
                    md.f.seek(pos)
                    chunk = md.f.read(step)
                    if not chunk:
                        break
                    cont = (prev_end_va == va)
                    buf = (overlap + chunk) if cont else chunk
                    buf_va = (va - len(overlap)) if cont else va
                    for off, text in iter_strings(buf):
                        addr = buf_va + off
                        if mods and not any(m["base"] <= addr < m["base"] + m["size"] for m in mods):
                            continue
                        if not pat.search(text):
                            continue
                        key = text[:160]
                        if key in seen:
                            continue
                        seen.add(key)
                        owner = md.module_for_va(addr)
                        hits.append({
                            "va": hex(addr),
                            "module": owner["shortName"] if owner else None,
                            "rva": hex(addr - owner["base"]) if owner else None,
                            "text": text[:240],
                        })
                        if len(hits) >= args.max:
                            break
                    overlap = chunk[-1024:]
                    prev_end_va = va + len(chunk)
                    pos += len(chunk)
                    va += len(chunk)
                    left -= len(chunk)
            print(json.dumps(hits, indent=2, ensure_ascii=False))
        elif args.cmd == "carve-module":
            print(json.dumps(md.carve_module(args.module, args.output), indent=2))
    finally:
        md.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
