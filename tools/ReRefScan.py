#!/usr/bin/env python3
"""Find direct and RIP-relative references to VAs in stripped x64 PE files."""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

import capstone
import pefile


def functions(export: Path) -> list[tuple[int, str]]:
    data = json.loads(export.read_text(encoding="utf-8"))
    return sorted((int(item["ea"], 16), item["name"]) for item in data.get("functions", []))


def owner(functions: list[tuple[int, str]], address: int) -> dict | None:
    current = None
    for start, name in functions:
        if start > address:
            break
        current = {"address": hex(start), "name": name}
    return current


def instructions(code: bytes, va: int, position: int, target: int, rip: bool) -> list[dict]:
    results = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for start in range(max(0, position - 15), position + 1):
        for insn in md.disasm(code[start:position + 16], va + start):
            end = insn.address + insn.size
            if rip and end != va + position + 4:
                continue
            if not rip and not (insn.address <= va + position < end):
                continue
            for operand in insn.operands:
                if rip and operand.type == capstone.CS_OP_MEM and operand.mem.base == capstone.x86.X86_REG_RIP and insn.address + insn.size + operand.mem.disp == target:
                    results.append({"address": hex(insn.address), "text": f"{insn.mnemonic} {insn.op_str}", "kind": "rip-relative"})
                elif not rip and ((operand.type == capstone.CS_OP_IMM and operand.imm == target) or (operand.type == capstone.CS_OP_MEM and operand.mem.disp == target)):
                    results.append({"address": hex(insn.address), "text": f"{insn.mnemonic} {insn.op_str}", "kind": "direct"})
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("addresses", nargs="+", help="virtual addresses in hex")
    parser.add_argument("--export", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    pe = pefile.PE(str(args.target), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    funcs = functions(args.export)
    results = []
    for text in args.addresses:
        target = int(text, 0)
        found = []
        for section in pe.sections:
            if not section.Characteristics & 0x20000000:
                continue
            code = section.get_data()
            section_va = base + section.VirtualAddress
            for fmt, value, kind in (("<Q", target, "direct-va"), ("<I", target - base, "direct-rva")):
                needle = struct.pack(fmt, value)
                offset = code.find(needle)
                while offset >= 0:
                    found.extend({**item, "section": section.Name.rstrip(b"\0").decode("ascii", "replace"), "file_offset": section.PointerToRawData + offset, "function": owner(funcs, section_va + offset)} for item in instructions(code, section_va, offset, target, False))
                    offset = code.find(needle, offset + 1)
            for offset in range(max(0, len(code) - 3)):
                displacement = target - (section_va + offset + 4)
                if not -0x80000000 <= displacement <= 0x7fffffff:
                    continue
                if code[offset:offset + 4] != struct.pack("<i", displacement):
                    continue
                found.extend({**item, "section": section.Name.rstrip(b"\0").decode("ascii", "replace"), "file_offset": section.PointerToRawData + offset, "function": owner(funcs, section_va + offset)} for item in instructions(code, section_va, offset, target, True))
        unique = {(item["address"], item["kind"], item["file_offset"]): item for item in found}
        results.append({"target": hex(target), "references": list(unique.values())})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({"target": str(args.target), "image_base": hex(base), "results": results}, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"target": str(args.target), "references": sum(len(item["references"]) for item in results), "output": str(args.output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
