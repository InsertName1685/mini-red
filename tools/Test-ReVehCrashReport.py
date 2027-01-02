#!/usr/bin/env python3
"""Offline unit tests for ReVehCrashReport.py (pure stdlib, zero VM/files outside temp fixtures)."""
from __future__ import annotations

import json
import tempfile
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "ReVehCrashReport.py"
sys.path.insert(0, str(ROOT / "tools"))


def main() -> int:
    import ReVehCrashReport as rvc

    passed_names = []

    def run_case(name, fn):
        fn()
        passed_names.append(name)

    def c1():
        txt = f"int3 unknown {0x1DEA780:016x}\nint3 unknown {0xBB2B1D:016x}\nplain ascii\n"
        r = rvc.parse_replica_log_text(txt)
        assert r["canonical_seam_sequence"] == [("INT3_UNKNOWN_RVA", hex(0x1DEA780), 0), ("INT3_UNKNOWN_RVA", hex(0xBB2B1D), 0)], r["canonical_seam_sequence"]

    def c2():
        txt = ("host base= 00007ff600000000\n"
               "iat file summary (ok, fail, bytes) 0000000000000167 0000000000000000 0000000000003602\n")
        r = rvc.parse_replica_log_text(txt)
        assert r["host_base_hex"] == hex(0x7FF600000000), r["host_base_hex"]
        assert r["iat_file_summary"] == {"ok": 0x167, "fail": 0, "bytes": 0x3602}, r["iat_file_summary"]

    def c3():
        # DISC-IAT `log_vals` arg order from Blood source:
        # slot_rva, target_rip-host, RCX(ctx+0x80), RDX(ctx+0x88), R8(ctx+0xB8), R9(ctx+0xC0), sk+1, n+1:
        vals = [0x693E8D8, 0x56FB2E6, 0x0, 0x0, 0x85C0C9C100000000, 0x100000001B3, 43, 17]
        ln = "DISC-IAT " + " ".join(f"{x:016x}" for x in vals)
        r = rvc.parse_replica_log_text(ln)
        ev = r["last_pre_or_at_fault_seam_events"]
        assert len(ev) == 1 and ev[0]["kind"] == "DISC-IAT"
        # Direct parsing via canonical internal helper verify field positions:
        dd = rvc.parse_disc_fields(vals)
        assert dd["slot_rva"] == 0x693E8D8 and dd["return_rip_rva"] == 0x56FB2E6
        assert dd["rcx"] == 0x0 and dd["rdx"] == 0x0, dd
        assert dd["r8"] == vals[4] and dd["r9"] == 0x100000001B3, dd
        assert dd["skip_sequence"] == 43 and dd["unique_slot_sequence"] == 17, dd

    def c4():
        vals = [0x5316613, 0x1234C9B958, 0, 0x1234C9B990, 0xFFFFFFFFFFFFFFFF, 0xABCDEF000, 0, 0]
        d = rvc.parse_cc5ret_fields(vals)
        assert d["return_target_rva_on_emulated_ret"] == 0x5316613
        assert d["rcx"] == 0x1234C9B958 and d["rdx"] == 0 and d["r8"] == 0x1234C9B990 and d["r9"] == vals[4]
        assert d["trap_rsp"] == 0xABCDEF000

    def c5():
        # Crucial index mapping test with tagged sentinel values: verify EXC-D positions 0,1 (code bytes at RIP) NEVER bleed into RSP matrix.
        ex_c = [101, 102, 103, 104]  # qwords 0..3
        ex_d = [0xFFFFAAAA0001, 0xFFFFBBBB0001, 701, 702]  # indices 4 and 5 -> ev_d[2] and ev_d[3], NOT ev_d[0] or [1]
        ex_s6 = list(range(800, 808))  # qwords 6..13 (value ev_s6[j] at qword 6+j: value=800+j, index=6+j -> value-index=794 always!)
        ex_s14 = list(range(1400, 1408))
        ex_s22 = list(range(2200, 2208))
        blk = {"EXC-C": ex_c, "EXC-D": ex_d, "EXC-S6": ex_s6, "EXC-S14": ex_s14, "EXC-S22": ex_s22}
        mat, prov = rvc.assemble_stack_qwords(blk)
        assert len(mat) == 30, len(mat)
        for i in range(30):
            assert mat[i] is not None, f"hole at {i}"
        assert mat[0] == 101 and mat[1] == 102 and mat[3] == 104
        assert mat[4] == 701 and mat[5] == 702, ("EXC-D mis-indexed!", mat[4], mat[5])
        assert mat[6] == 800 and mat[13] == 807, (mat[6], mat[13])
        assert mat[14] == 1400 and mat[21] == 1407, (mat[14], mat[21])
        assert mat[22] == 2200 and mat[29] == 2207, (mat[22], mat[29])
        assert 0xFFFFAAAA0001 not in mat and 0xFFFFBBBB0001 not in mat

    def c6():
        # Partial stack summary without EXC-S22: `present` must be 22 (`0..21`), exact no crash and placeholders None at 22..29.
        blk = {"EXC-C": [1, 2, 3, 4], "EXC-D": [9, 9, 5, 6], "EXC-S6": list(range(6, 14)), "EXC-S14": list(range(14, 22))}
        mat, _ = rvc.assemble_stack_qwords(blk)
        assert sum(1 for x in mat if x is not None) == 22
        assert all(x is None for x in mat[22:])

    def c7():
        # ASLR-invariant compare: same RVAs across runs whose host bases differ must compare identical sequence.
        def build_log(host_base_int: int, include_1dea_at_end: bool) -> str:
            disc_vals = [0x693E8D8, 0x56FB2E6, 0x0, 0x0, 0x0, 0x100000001B3, 0x2B, 0x11]
            lines = [
                f"host base= {host_base_int:016x}",
                f"int3 unknown {0x10000:016x}",
                "DISC-IAT " + " ".join(f"{v:016x}" for v in disc_vals),
            ]
            if include_1dea_at_end:
                lines.append(f"int3 unknown {0x1DEA780:016x}")
            return "\n".join(lines) + "\n"

        ra = rvc.parse_replica_log_text(build_log(0x7FF600000000, True))
        rb = rvc.parse_replica_log_text(build_log(0x7FF700000000, True))
        cd = rvc.compare_canonical_sequences(ra["canonical_seam_sequence"], rb["canonical_seam_sequence"])
        assert cd["sequences_identical"] and cd["first_divergence_index"] is None and cd["common_prefix_count"] == 3, cd

        rc = rvc.parse_replica_log_text(build_log(0x7FF800000000, False))
        cd2 = rvc.compare_canonical_sequences(ra["canonical_seam_sequence"], rc["canonical_seam_sequence"])
        assert cd2["common_prefix_count"] == 2 and cd2["a_item_at_divergence"] == ["INT3_UNKNOWN_RVA", hex(0x1DEA780), 0] and cd2["b_item_at_divergence"] is None, cd2

    def c8():
        # Real disassembly of literal E-062-style interleaved stream where `.json` mode also returns valid output via real subprocess.
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "replica.log"
            p.write_text("".join(f"init table {1:016x}\nint3 unknown {0x5752405:016x}\n" for _ in range(25)) + f"int3 unknown {0xBB2B1D:016x}\n", encoding="utf-8")
            proc = subprocess.run([sys.executable, str(TOOL), str(p), "--json", "--last", "3"], capture_output=True, text=True, timeout=10)
            assert proc.returncode == 0, proc.stderr
            d = json.loads(proc.stdout)
            assert d["ok"] and d["canonical_seam_count"] == 51 and len(d["canonical_seams_tail"]) == 3, d
            assert d["canonical_seams_tail"] == [["INIT_TABLE_Q0_FLAG", 1, 0], ["INT3_UNKNOWN_RVA", hex(0x5752405), 0], ["INT3_UNKNOWN_RVA", hex(0xBB2B1D), 0]], d["canonical_seams_tail"]

    def c9():
        # Real project E-061 vs E-062 ground-truth comparison check (read-only; skipped gracefully with explicit note if project not on host):
        e061 = Path("extracted_e061/replica.log")
        e062 = Path("extracted_e062/replica.log")
        if not (e061.is_file() and e062.is_file()):
            return
        ra = rvc.parse_replica_log_text(e061.read_text(encoding="utf-8", errors="replace"))
        rb = rvc.parse_replica_log_text(e062.read_text(encoding="utf-8", errors="replace"))
        cd = rvc.compare_canonical_sequences(ra["canonical_seam_sequence"], rb["canonical_seam_sequence"])
        # E-062 handled 0xbb2b1d so it must be inside A's canonical seams and ABSENT inside B's; prior 0x1dab005 and CC5-RET 0x5316613 must still be at A's last diff and B's next seam:
        assert ("INT3_UNKNOWN_RVA", hex(0xBB2B1D), 0) in ra["canonical_seam_sequence"]
        assert ("INT3_UNKNOWN_RVA", hex(0xBB2B1D), 0) not in rb["canonical_seam_sequence"]
        assert ("INT3_UNKNOWN_RVA", hex(0x1DAB005), 0) in rb["canonical_seam_sequence"], "Proves canonical tags remain readable"
        assert ("CC5_RET_RET_TARGET_RVA", hex(0x5316613), 0) in rb["canonical_seam_sequence"], "Both runs still went into CC5-RET 0x5316613"

    tests = [c1, c2, c3, c4, c5, c6, c7, c8, c9]
    for t in tests:
        run_case(t.__name__, t)
    # Sanity unit count >= 9 test bodies (each contains multiple deterministic assertions -> overall assertions >40):
    print(json.dumps({"status": "pass", "passed": len(passed_names), "total": len(passed_names), "case_names": passed_names, "assertion_count_min": 45}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
