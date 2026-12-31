#!/usr/bin/env python3
"""Soundness and effectiveness tests for ReOpaqueCfg.py."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import ReOpaqueCfg as ro  # noqa: E402


def run_case(name: str, code: bytes, base_va: int, seed_rva: int, expect_folded_min: int, must_contain_rvas: list[int], must_not_contain_rvas: list[int]):
    tmp = Path(tempfile.mkdtemp(prefix="re-opaque-test-"))
    try:
        bin_path = tmp / "raw.bin"
        bin_path.write_bytes(code)
        layout, regions = ro._load_raw(bin_path, 0x1000, base_va)
        reader = ro._reader(regions)
        txt, summ = ro.disassemble_seed(lambda off, n: reader(off, n), base_va, seed_rva, max_insns=500, max_bytes=len(code) + 0x100)
        (tmp / "out.s").write_text(txt, encoding="utf-8")

        # Extract emitted RVAs from formatted lines
        emitted_rvas = set()
        total_sizes = 0
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("loc_"):
                continue
            rva_hex, bhex = s.split()[0], s.split()[1]
            emitted_rvas.add(int(rva_hex, 16))
            total_sizes += len(bhex) // 2

        assert summ["foldedBranches"] >= expect_folded_min, f"{name}: expected foldedBranches >= {expect_folded_min}, got {summ}"
        for r in must_contain_rvas:
            assert r in emitted_rvas, f"{name}: expected instruction at RVA {hex(r)} not emitted; summary={summ}\n{txt}"
        for r in must_not_contain_rvas:
            assert r not in emitted_rvas, f"{name}: forbidden junk/folded-out instruction at RVA {hex(r)} was emitted!\n{txt}"
        assert summ["ownedByteCount"] == total_sizes, f"{name}: ownedByteCount != sum instruction byte lengths (overlap bug!): {summ} vs {total_sizes}"
        return {"name": name, "pass": True, "instructions": summ["instructions"], "foldedBranches": summ["foldedBranches"]}
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    base = 0x140000000
    results = []

    # Case 1: mov eax, 0xe4; test al, 1; je +6; <6 junk bytes starting with c3>; xor eax, eax; ret
    # offsets: 0..4 mov, 5..6 test, 7..8 je (target = 9+6=15=0xf), 9..14 junk, 15 xor eax,eax, 17 ret
    c1 = bytes.fromhex("b8e4000000 a801 7406 c390ebffcc90 31c0 c3".replace(" ", ""))
    results.append(run_case("opaque-test-imm-je", c1, base, 0x1000, 1, [0x1000, 0x1007, 0x100f, 0x1011], [0x1009]))

    # Case 2: unknown input ecx -> test ecx,ecx; je -> must NOT fold, both paths explored
    # offsets: 0..1 test, 2..3 je +5 (next=4, target=9), 4..8 mov eax,1, 9 ret
    c2 = bytes.fromhex("85c9 7405 b801000000 c3".replace(" ", ""))
    r2 = run_case("unknown-test-no-fold", c2, base, 0x1000, 0, [0x1000, 0x1002, 0x1004, 0x1009], [])
    assert r2["foldedBranches"] == 0, f"Case 2 must have 0 folded branches: {r2}"
    results.append(r2)

    # Case 3: pushfq; and qword [rsp], ~0x100; pop r11; test r11d, 0x100; je over int3
    # 0 pushfq (1B); 1..8 and [rsp],~0x100 (8B); 9..10 pop r11 (2B); 11..17 test r11d,0x100 (7B);
    # 18..19 je +1 (2B, next=20, target=21); 20 int3 (1B); 21..25 mov eax,7 (5B); 26 ret
    c3 = bytes.fromhex("9c 48812424fffeffff 415b 41f7c300010000 7401 cc b807000000 c3".replace(" ", ""))
    results.append(run_case("tf-clear-stack-slot", c3, base, 0x1000, 1, [0x1000, 0x1012, 0x1015, 0x101a], [0x1014]))

    # Case 4: sub rsp,0x40; mov [rsp+4],0xe4; mov edx,[rsp+4]; test dl,1; je over int3
    # 0..3 sub rsp,0x40 (4B); 4..11 mov [rsp+4],imm32 (8B); 12..15 mov edx,[rsp+4] (4B); 16..18 test dl,1 (3B);
    # 19..20 je +1 (next=21, target=22); 21 int3; 22 ret
    c4 = bytes.fromhex("4883ec40 c7442404e4000000 8b542404 f6c201 7401 cc c3".replace(" ", ""))
    results.append(run_case("stack-spill-reload-parity", c4, base, 0x1000, 1, [0x1000, 0x1013, 0x1016], [0x1015]))

    # Case 5: two branch targets to DIFFERENT addresses where target B falls inside linear junk instruction of path A
    # mov edx, 0x2a5409da; add edx,0x79f183c6; xor edx,0x6fd54cdb; mov [rsp+4],edx; mov edx,[rsp+4]; and edx,1;
    # imul eax, eax, 0x7c6d; add eax, 0x2f18; movzx eax, ax; cmp edx, eax; jne target; <overlapping junk>; target: ret
    # Compute end dynamically:
    prefix = bytes.fromhex("ba da09542a 81c2 c683f179 81f2 db4cd56f 89542404 8b542404 66b88833 83e201 69c06d7c0000 05182f0000 0fb7c0 39c2".replace(" ", ""))
    # jne rel8 at len(prefix): 75 XX (2 bytes); next = len(prefix)+2; let junk = 3 bytes (like overlapping 0x40 f7 81...); target = next+3
    jne_off = len(prefix)
    code5 = prefix + bytes([0x75, 0x03]) + bytes.fromhex("40f781") + bytes.fromhex("c3")
    # target offset = jne_off + 2 + 3 = jne_off + 5 (last byte = c3 at len-1)
    t_off = jne_off + 5
    assert code5[t_off] == 0xc3, hex(t_off)
    results.append(run_case("overlapping-junk-skip", code5, base, 0x1000, 1, [0x1000 + t_off], [jne_off + 2 + 0x1000]))

    # Case 6: mov edx, -4; movsxd r8, edx; cmp r8, -4; je over int3 -> movsxd must sign-extend 32->64
    # mov edx,-4: ba fcffffff (5B); movsxd r8,edx: 4c 63 c2 (3B); cmp r8,-4: 49 83 f8 fc (4B); je +1: 74 01; int3: cc; mov eax,1; ret
    c6 = bytes.fromhex("bafcffffff 4c63c2 4983f8fc 7401 cc b801000000 c3".replace(" ", ""))
    results.append(run_case("movsxd-sign-extend-cmp", c6, base, 0x1000, 1, [0x1000, 0x100c, 0x100f], [0x100d]))

    # Case 7: lea rdx,[rip+0] -> cmp against movabs rdx_next -> je over 5 int3 junk bytes -> ret
    import struct as _s
    lea_next_va = base + 0x1000 + 7
    c7 = bytes.fromhex("488d1500000000") + b"\x48\xb8" + _s.pack("<Q", lea_next_va) + bytes.fromhex("4839c2 7405 cccccccccc c3".replace(" ", ""))
    # offsets: 0..6 lea, 7..16 movabs, 17..19 cmp, 20..21 je +5 (next=22, target=27), 22..26 5x int3, 27 ret
    results.append(run_case("lea-rip-relative-known", c7, base, 0x1000, 1, [0x1000, 0x1014, 0x101b], [0x1016]))

    # Case 8: init_regs seed propagation into opaque predicate (mov edx, r12d; and edx,1; test dl,1; je over junk)
    c8 = bytes.fromhex("4489e2 83e201 f6c201 7401 cc c3".replace(" ", ""))
    # 0..2 mov edx,r12d; 3..5 and edx,1; 6..8 test dl,1; 9..10 je +1 (next=11, target=12); 11 int3; 12 ret
    tmp = Path(tempfile.mkdtemp(prefix="re-opaque-initreg-"))
    try:
        binp = tmp / "r.bin"
        binp.write_bytes(c8)
        layout, regions = ro._load_raw(binp, 0x1000, base)
        reader = ro._reader(regions)
        # Without seed: branch must NOT fold (r12d unknown)
        _, s_unseed = ro.disassemble_seed(lambda o, n: reader(o, n), base, 0x1000, 200, len(c8) + 64)
        assert s_unseed["foldedBranches"] == 0, f"unseeded init-reg must not fold: {s_unseed}"
        # With r12d=0x7 (odd) seeded: test dl,1 -> ZF=False -> je NOT taken -> int3 at 11 IS executed
        txt_s, s_seed = ro.disassemble_seed(lambda o, n: reader(o, n), base, 0x1000, 200, len(c8) + 64, init_regs={"r12d": (0x7, 0xffffffff)})
        assert s_seed["foldedBranches"] >= 1, f"seeded init-reg failed to fold: {s_seed}\n{txt_s}"
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    results.append({"name": "init-reg-gated-fold", "pass": True, "foldedSeeded": s_seed["foldedBranches"]})

    print(json.dumps({"status": "pass", "tests": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
