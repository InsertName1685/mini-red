#!/usr/bin/env python3
"""Deterministic offline unit tests for ReBloodHookAudit (pure stdlib, zero disk writes)."""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
from pathlib import Path
from unittest import mock

# Never emit __pycache__ anywhere under tools/, even if invoked without -B.
sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ReBloodHookAudit as rba  # noqa: E402

EXPECTED_SUMMARY_KEYS = tuple(rba.SUMMARY_JSON_KEYS)
ASSERTED_CONTRACT_KEYS = {
    "fn_found",
    "rules_count",
    "unique_rva_count",
    "duplicates",
    "ok_pass",
    "findings",
    "error_count",
    "warning_count",
    "status",
    "duplicate_groups",
    "unreachable_rules",
    "rules",
}


def _codes(res: dict, code: str) -> list[dict]:
    return [f for f in res["findings"] if f["code"] == code]


def _check_common_invariants(res: dict) -> None:
    assert isinstance(res["fn_found"], bool), "fn_found must be bool"
    assert type(res["rules_count"]) is int, "rules_count must be int"
    assert type(res["unique_rva_count"]) is int, "unique_rva_count must be int"
    assert type(res["error_count"]) is int and type(res["warning_count"]) is int
    assert type(res["ok_pass"]) is bool, "ok_pass must be bool"
    assert set(res.keys()) == set(EXPECTED_SUMMARY_KEYS), f"unexpected summary keys: {sorted(res.keys())}"
    assert ASSERTED_CONTRACT_KEYS.issubset(res.keys())
    assert res["duplicates"] == res["duplicate_groups"], "duplicates and duplicate_groups must match"
    errs = [f for f in res["findings"] if f["severity"] == "error"]
    warns = [f for f in res["findings"] if f["severity"] == "warning"]
    assert len(errs) + len(warns) == len(res["findings"])
    assert res["error_count"] == len(errs)
    assert res["warning_count"] == len(warns)
    if res["fn_found"] and res["error_count"] == 0 and res["warning_count"] == 0:
        assert res["status"] == "pass" and res["ok_pass"] is True
    if not res["fn_found"]:
        assert res["status"] == "fail" and res["ok_pass"] is False
    json.dumps(res)  # whole summary must be pure JSON-serializable data


def _call_cli(argv: list[str], source: str | None = None) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    patches = []
    if source is not None:
        patches.append(mock.patch.object(rba, "read_blood_file", return_value=source))
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        for p in patches:
            p.start()
        try:
            rc = rba.main(argv)
        finally:
            for p in reversed(patches):
                p.stop()
    return rc, out.getvalue(), err.getvalue()


def test_01_clean_scoped_excludes_other_functions() -> dict:
    lines = [
        "// header",
        "@overflow(wrap)",
        "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
        "    let rva = rip - host",
        "    if rva == 0x1002 { return host + 0x1100 }",
        "    if rva == 0x2004 { if cf != 0 { return host + 0x2100 } else { return rip + 2 } }",
        "    if rva == 0x3006 { return rip + 6 }",
        "    0",
        "}",
        "",
        "fn other_branch_helper(rip: u64) -> u64 {",
        "    if rva == 0x1002 { return host + 0x9999 }",
        "    if rva == 0xdead { return host + 1 }",
        "    0",
        "}",
    ]
    src = "\n".join(lines)
    res = rba.audit_blood_hook(src)
    _check_common_invariants(res)
    assert res["fn_found"] is True
    assert res["rules_count"] == 3 and res["unique_rva_count"] == 3
    assert [r["rva"] for r in res["rules"]] == [0x1002, 0x2004, 0x3006]
    assert [r["line"] for r in res["rules"]] == [5, 6, 7]
    assert [r["line_end"] for r in res["rules"]] == [5, 6, 7]
    assert res["rules"][1]["returns_values"][1]["kind"] == "rip_add"
    assert res["rules"][1]["returns_values"][1]["delta"] == 2
    assert res["status"] == "pass" and res["ok_pass"] is True
    assert res["findings"] == [] and res["duplicates"] == []

    rc, out, err = _call_cli(["replica.blood"], src)
    assert rc == 0 and err == ""
    olines = [x for x in out.splitlines() if x.strip()]
    assert olines[-1] == "issues errors=0 warnings=0"
    assert "summary fn_name=branch_hook" in olines[0] and "rules=3" in olines[0]
    return {"rules_count": res["rules_count"], "lines": [r["line"] for r in res["rules"]]}


def test_02_strings_and_comments_decoys_ignored() -> dict:
    lines = [
        "// fake fn branch_hook() { if rva == 0xdead { return 1 } }",
        'let outer_decoy = "fn branch_hook() { if rva == 0xbeef { return 1 } }"',
        "@overflow(wrap)",
        "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
        "    // fake closing brace } and { and if rva == 0xdead { return host + 1 }",
        '    let a = "}} if rva == 0xdead { { \\"q\\" } // inside string not comment" // } trailing',
        "    if rva == 0x1110 { // inline } { if rva == 0x2220",
        "        return host + 0x1210",
        "    }",
        "    /* multi line block comment } { if rva == 0x3330 {",
        "        still in comment } */",
        "    if rva == 0x4440 { return host + 0x4540 } /* trailing } */",
        "    0",
        "}",
    ]
    src = "\n".join(lines)
    # Precondition: Blood string withין escaped quotes really has escaped inner quotes
    assert '\\"q\\"' in lines[5]
    res = rba.audit_blood_hook(src)
    _check_common_invariants(res)
    assert res["fn_found"] is True
    assert [r["rva"] for r in res["rules"]] == [0x1110, 0x4440], res["rules"]
    assert [r["line"] for r in res["rules"]] == [7, 12]
    assert [r["line_end"] for r in res["rules"]] == [9, 12]
    assert res["rules"][0]["returns_values"] == [{"kind": "host_rva", "target_rva": 0x1210}]
    assert res["status"] == "pass" and res["error_count"] == 0
    span = rba.find_function_span(src)
    assert span is not None
    assert span[0] > src.index("fn branch_hook(rip:")
    assert 0xdead not in [r["rva"] for r in res["rules"]]
    return {"rules": [(r["rva"], r["line"], r["line_end"]) for r in res["rules"]]}


def test_03_find_function_span_exact_bounds_needs_arrow() -> dict:
    src = "\n".join(
        [
            "fn other_branch(rip: u64) -> u64 needs { std.Unsafe } { if rva == 1 { return 1 } }",
            "fn branch_hook_extra(rip: u64) -> u64 needs { std.Unsafe } {",
            "    if rva == 2 { return host + 20 }",
            "}",
            "@overflow(wrap)",
            "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe, WinDll } {",
            "    let marker = 99",
            "    if rva == 0x555 { return host + 0x666 }",
            "    marker",
            "}",
        ]
    )
    marker_pos = src.index("let marker = 99")
    open_brace = src.rindex("{", 0, marker_pos)
    close_brace = src.rindex("}")
    span = rba.find_function_span(src, "branch_hook")
    assert span == (open_brace + 1, close_brace), (span, open_brace + 1, close_brace)
    assert src[span[0] - 1] == "{" and src[span[1]] == "}"
    assert "needs" not in src[span[0] : span[1]] and src[span[0] : span[1]].strip().startswith("let marker = 99")
    extra_span = rba.find_function_span(src, "branch_hook_extra")
    assert extra_span is not None
    assert src[extra_span[0] - 1] == "{" and src[extra_span[1]] == "}"
    assert "if rva == 2 " in src[extra_span[0] : extra_span[1]]
    assert "0x555" not in src[extra_span[0] : extra_span[1]]

    res = rba.audit_blood_hook(src)
    assert res["rules_count"] == 1 and res["rules"][0]["rva"] == 0x555
    assert rba.find_function_span(src, "does_not_exist") is None
    return {"span_bytes": [span[0], span[1]]}


def test_04_unconditional_divergent_duplicates_shadow() -> dict:
    lines = [
        "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
        "    if rva == 0x40f58c0 { return host + 0x40f58ef }",
        "    if rva == 0x40f58c0 { return host + 0x40f5900 }",
        "    0",
        "}",
    ]
    src = "\n".join(lines)
    res = rba.audit_blood_hook(src)
    _check_common_invariants(res)
    assert res["rules_count"] == 2 and res["unique_rva_count"] == 1
    assert res["status"] == "fail" and res["ok_pass"] is False
    assert res["error_count"] == 2 and res["warning_count"] == 0

    dups = _codes(res, "DUPLICATE_RVA_RULES")
    assert len(dups) == 1 and dups[0]["severity"] == "error"
    assert dups[0]["rva"] == 0x40F58C0 and dups[0]["rva_hex"] == "0x40f58c0"
    assert dups[0]["lines"] == [2, 3] and len(dups[0]["bodies"]) == 2 and len(dups[0]["targets"]) == 2

    shadows = _codes(res, "SHADOWED_LATER_RULE")
    assert len(shadows) == 1 and shadows[0]["severity"] == "error"
    assert shadows[0]["earlier_line"] == 2 and shadows[0]["shadowed_line"] == 3 and shadows[0]["line"] == 3
    assert len(res["unreachable_rules"]) == 1 and res["unreachable_rules"][0]["line"] == 3
    assert res["rules"][0]["unconditional_return"] is True and res["rules"][0]["if_cond_literal_only"] is True

    rc, out, err = _call_cli(["replica.blood", "--json"], src)
    parsed = json.loads(out)
    assert rc == 1 and parsed["status"] == "fail" and parsed["error_count"] == 2, (rc, out, err)
    rc2, out2, _ = _call_cli(["replica.blood"], src)
    assert rc2 == 1
    f_lines = [ln for ln in out2.splitlines() if ln.startswith("DUPLICATE_RVA_RULES") or ln.startswith("SHADOWED_LATER_RULE")]
    assert len(f_lines) == 2 and all("0x40f58c0" in x for x in f_lines)
    assert out2.splitlines()[-1] == "issues errors=2 warnings=0"
    return {"error_codes": sorted(f["code"] for f in res["findings"])}


def test_05_conditional_vs_exhaustive_if_else_shadow_semantics() -> dict:
    # Part A: inner if/else both return -> handles_unconditionally True -> shadows later rule.
    lines_a = [
        "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
        "    if rva == 0x52bc036 { if cf != 0 { return host + 0x52bc083 } else { return rip + 2 } }",
        "    if rva == 0xfedc24 { if zf == 0 { return host + 0xfedd09 } else { return rip + 6 } }",
        "    if rva == 0x52bc036 { if cf != 0 { return host + 0x999999 } else { return rip + 2 } }",
        "    0",
        "}",
    ]
    res_a = rba.audit_blood_hook("\n".join(lines_a))
    _check_common_invariants(res_a)
    r0 = res_a["rules"][0]
    assert r0["unconditional_return"] is False and r0["outer_single_return"] is False
    assert r0["handles_unconditionally"] is True and r0["if_cond_literal_only"] is True
    assert len(r0["returns_values"]) == 2
    assert r0["returns_values"][0]["kind"] == "host_rva" and r0["returns_values"][0]["target_rva"] == 0x52BC083
    assert r0["returns_values"][1]["kind"] == "rip_add" and r0["returns_values"][1]["delta"] == 2
    sh = _codes(res_a, "SHADOWED_LATER_RULE")
    assert len(sh) == 1 and (sh[0]["earlier_line"], sh[0]["shadowed_line"]) == (2, 4)
    assert len(_codes(res_a, "DUPLICATE_RVA_RULES")) == 1
    assert res_a["error_count"] == 2 and res_a["status"] == "fail"

    # Part B: partial inner `if` (no else return) can fall through -> NOT shadowed,
    # but divergent duplicate targets still flagged as DUPLICATE_RVA_RULES error.
    lines_b = [
        "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
        "    if rva == 0x52bc036 { if cf != 0 { return host + 0x52bc083 } }",
        "    if rva == 0x52bc036 { return host + 0xdead00 }",
        "    0",
        "}",
    ]
    res_b = rba.audit_blood_hook("\n".join(lines_b))
    _check_common_invariants(res_b)
    assert res_b["rules"][0]["handles_unconditionally"] is False
    assert res_b["rules"][0]["if_cond_literal_only"] is True
    assert len(_codes(res_b, "DUPLICATE_RVA_RULES")) == 1
    assert _codes(res_b, "DUPLICATE_RVA_RULES")[0]["severity"] == "error"
    assert _codes(res_b, "SHADOWED_LATER_RULE") == []
    assert res_b["unreachable_rules"] == []
    return {"exhaustive_shadowed": len(sh), "partial_shadowed": 0}


def test_06_target_inside_cc_run_and_byte0_origin_invariant() -> dict:
    base = 0x1000
    buf = bytearray(b"\x90" * 1024)
    target_rva = 0x1230
    off = target_rva - base
    buf[off : off + 6] = b"\xcc" * 6
    src = "\n".join(
        [
            "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
            "    if rva == 0x11f0 { if zf != 0 { return host + 0x1230 } else { return rip + 2 } }",
            "    0",
            "}",
        ]
    )
    without_clean = rba.audit_blood_hook(src)
    assert all(f["code"] != "TARGET_INSIDE_CC_RUN" for f in without_clean["findings"])
    assert without_clean["status"] == "pass"

    res = rba.audit_blood_hook(src, clean_text=bytes(buf), byte0_rva=base)
    _check_common_invariants(res)
    cc = _codes(res, "TARGET_INSIDE_CC_RUN")
    assert len(cc) == 1 and cc[0]["severity"] == "error"
    assert cc[0]["target_rva"] == target_rva and cc[0]["target_kind"] == "host_target"
    assert cc[0]["cc_run_start_rva"] == target_rva and cc[0]["cc_run_length"] == 6
    assert res["status"] == "fail" and res["error_count"] == 1

    # Positive coordinate-origin invariant: non-standard byte0_rva with identical buffer.
    base2 = 0x20000
    new_target = base2 + off
    new_rule_rva = base2 + (0x11F0 - base)
    src2 = src.replace("0x11f0", hex(new_rule_rva)).replace("0x1230", hex(new_target)).replace("0x1230", hex(new_target))
    res2 = rba.audit_blood_hook(src2, clean_text=memoryview(buf), byte0_rva=base2)
    _check_common_invariants(res2)
    cc2 = _codes(res2, "TARGET_INSIDE_CC_RUN")
    assert len(cc2) == 1 and cc2[0]["target_rva"] == new_target
    assert cc2[0]["target_rva"] - base2 == cc[0]["target_rva"] - base
    assert cc2[0]["cc_run_start_rva"] - base2 == cc[0]["cc_run_start_rva"] - base
    assert cc2[0]["cc_run_length"] == cc[0]["cc_run_length"] == 6

    # Impact check when landing strictly in the MIDDLE of a CC run
    buf_mid = bytearray(buf)
    mid_target = target_rva + 3
    src_mid = src.replace("0x1230", hex(mid_target))
    res_mid = rba.audit_blood_hook(src_mid, clean_text=bytearray(buf_mid), byte0_rva=base)
    cc_mid = _codes(res_mid, "TARGET_INSIDE_CC_RUN")
    assert len(cc_mid) == 1 and cc_mid[0]["cc_run_start_rva"] == target_rva and cc_mid[0]["cc_run_length"] == 6
    return {"cc_run_length": cc[0]["cc_run_length"], "origin2_target": hex(new_target)}


def test_07_branch_fallthrough_rip_add_cc_and_delta_bound() -> dict:
    byte0 = 0x1000
    buf = bytearray(b"\x90" * 4096)
    rule_rva = 0x1800
    # CC run 0x1801..0x1804 (len 4) so rip+2 = 0x1802 lands strictly inside
    run_off = (rule_rva + 1) - byte0
    buf[run_off : run_off + 4] = b"\xcc" * 4

    # Rule 2: delta 40 (> 32) must NOT be fallthrough-checked even if byte is CC
    rule2_rva = 0x1A00
    far_target_off = (rule2_rva + 40) - byte0
    buf[far_target_off] = 0xCC

    src = "\n".join(
        [
            "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
            "    if rva == 0x1800 { if zf == 0 { return host + 0x1900 } else { return rip + 2 } }",
            "    if rva == 0x1a00 { return rip + 40 }",
            "    0",
            "}",
        ]
    )
    res = rba.audit_blood_hook(src, clean_text=buf, byte0_rva=byte0)
    _check_common_invariants(res)
    cc = _codes(res, "TARGET_INSIDE_CC_RUN")
    assert len(cc) == 1, cc
    f = cc[0]
    assert f["target_kind"] == "branch_fallthrough" and f["return_kind"] == "rip_add"
    assert f["target_rva"] == rule_rva + 2 == 0x1802
    assert f["delta"] == 2 and f["cc_run_start_rva"] == rule_rva + 1 and f["cc_run_length"] == 4
    assert f["rva"] == rule_rva and f["line"] == 2 and f["line_end"] == 2
    assert res["error_count"] == 1 and res["status"] == "fail"
    return {"target_rva": f["target_rva"], "cc_run_length": f["cc_run_length"]}


def test_08_target_self_jump_error() -> dict:
    src = "\n".join(
        [
            "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
            "    if rva == 0x2a00 { return host + 0x2a00 }",
            "    if rva == 0x2a01 { if zf != 0 { return host + 0x2a01 } else { return rip + 2 } }",
            "    0",
            "}",
        ]
    )
    res = rba.audit_blood_hook(src)
    _check_common_invariants(res)
    sj = _codes(res, "TARGET_SELF_JUMP")
    assert len(sj) == 2
    assert sj[0]["severity"] == "error" and sj[0]["rva"] == 0x2A00 and sj[0]["target_rva"] == 0x2A00
    assert sj[0]["line"] == 2 and sj[0]["code_alias"] == "TARGET_JUMPS_TO_SAME_SITE"
    assert sj[1]["severity"] == "warning" and sj[1]["line"] == 3
    assert res["error_count"] == 1 and res["status"] == "fail"

    clean_src = "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 { if rva == 0x10 { return host + 0x11 } }"
    assert _codes(rba.audit_blood_hook(clean_src), "TARGET_SELF_JUMP") == []
    return {"self_jump_codes_severities": [(f["severity"], f["line"]) for f in sj]}


def test_09_priority_max_line_strict_warnings_cli() -> dict:
    src = "\n".join(
        [
            "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
            "    if rva == 0x333300 { if cf == 0 { return host + 0x440000 } }",
            "    if rva == 0x22 { return host + 0x2200 }",
            "    if rva == 0x333300 { if cf == 0 { return host + 0x440000 } }",
            "    0",
            "}",
        ]
    )
    below = [f for f in rba.audit_blood_hook(src)["findings"] if f["code"] == "PRIORITY_PLACEMENT_BELOW_LINE"]
    assert len(below) == 0  # not set -> not emitted

    r1 = rba.audit_blood_hook(src, priority_max_line=3)
    _check_common_invariants(r1)
    p1 = [f for f in r1["findings"] if f["code"] == "PRIORITY_PLACEMENT_BELOW_LINE"]
    assert len(p1) == 1 and p1[0]["severity"] == "warning"
    assert p1[0]["line"] == 4 and p1[0]["earlier_lines"] == [2] and p1[0]["priority_max_line"] == 3
    assert r1["error_count"] == 0 and r1["warning_count"] == 2, r1["findings"]
    assert r1["status"] == "pass" and r1["ok_pass"] is True

    r2 = rba.audit_blood_hook(src, priority_max_line=3, strict_warnings=True)
    assert r2["status"] == "fail" and r2["ok_pass"] is False and r2["error_count"] == 0

    rc, out, err = _call_cli(["fake.blood", "--priority-max-line", "3", "--json"], src)
    assert rc == 0 and err == "" and json.loads(out)["status"] == "pass"
    rc_s, out_s, _ = _call_cli(["fake.blood", "--priority-max-line", "3", "--strict-warnings", "--json"], src)
    assert rc_s == 1 and json.loads(out_s)["status"] == "fail" and json.loads(out_s)["warning_count"] == 2

    rc_h, out_h, _ = _call_cli(["fake.blood", "--priority-max-line", "3"], src)
    assert rc_h == 0
    assert "PRIORITY_PLACEMENT_BELOW_LINE warning rva=0x333300 line=4" in out_h
    assert out_h.splitlines()[-1] == "issues errors=0 warnings=2"
    return {"warning_count": r1["warning_count"], "cli_rc_soft": rc, "cli_rc_strict": rc_s}


def test_10_decimal_and_hex_rva_matching() -> dict:
    src = "\n".join(
        [
            "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
            "    if rva == 512 { if cf != 0 { return host + 0x300 } }",
            "    if rva == 0x200 { if cf != 0 { return host + 0x301 } }",
            "    if rva == 768 { return host + 0x700 }",
            "    0",
            "}",
        ]
    )
    res = rba.audit_blood_hook(src)
    _check_common_invariants(res)
    assert res["rules_count"] == 3 and res["unique_rva_count"] == 2
    assert res["rules"][0]["rva"] == 512 and res["rules"][1]["rva"] == 0x200
    assert res["rules"][0]["rva_hex"] == "0x200"
    assert len(res["duplicates"]) == 1 and res["duplicates"][0]["rva"] == 512
    assert res["duplicates"][0]["lines"] == [2, 3]
    assert res["duplicates"][0]["severity"] == "error"

    # Identical target behavior on hex vs decimal -> warning (not error)
    same_target = src.replace("0x301", "0x300")
    res_same = rba.audit_blood_hook(same_target)
    _check_common_invariants(res_same)
    assert res_same["error_count"] == 0 and res_same["warning_count"] == 1
    assert res_same["status"] == "pass"
    assert res_same["duplicates"][0]["duplicate_kind"] == "identical_targets"
    assert _codes(res_same, "DUPLICATE_RVA_RULES")[0]["severity"] == "warning"
    return {"hex": hex(res["rules"][0]["rva"]), "dec": str(res["rules"][0]["rva"])}


def test_11_missing_function_and_cli_exit_2_and_subprocess() -> dict:
    src = "\n".join(
        [
            '// fn branch_hook(rip: u64) -> u64 { if rva == 1 { return 1 } }',
            'let s = "fn branch_hook() { if rva == 0xbad {} }"',
            "fn helper_branch(rip: u64) -> u64 {",
            "    if rva == 0x1234 { return host + 0x5678 }",
            "    0",
            "}",
        ]
    )
    assert rba.find_function_span(src, "branch_hook") is None
    res = rba.audit_blood_hook(src)
    _check_common_invariants(res)
    assert res["fn_found"] is False and res["rules_count"] == 0 and res["duplicates"] == []
    assert res["status"] == "fail" and res["ok_pass"] is False
    assert _codes(res, "FN_NOT_FOUND")[0]["severity"] == "error"
    assert res["rules"] == []

    rc1, out1, err1 = _call_cli(["missing.blood"], src)
    assert rc1 == 2 and "issues errors=1 warnings=0" in out1 and "FN_NOT_FOUND" in out1
    rc2, out2, _ = _call_cli(["missing.blood", "--json"], src)
    assert rc2 == 2 and json.loads(out2)["fn_found"] is False

    # Invalid parameter errors and missing file I/O return 2 cleanly (no traceback).
    rc_badint, _, err_badint = _call_cli(["missing.blood", "--byte0-rva", "zzzz_not_number"])
    assert rc_badint == 2 and "error:" in err_badint
    rc_neg, _, err_neg = _call_cli(["missing.blood", "--priority-max-line=-7"])
    assert rc_neg == 2 and "error:" in err_neg
    missing_path = str(HERE / "__nonexistent_rebloodhookaudit_file_8b2f__.blood")
    rc_io, _, err_io = _call_cli([missing_path, "--json"])
    assert rc_io == 2 and "Traceback" not in err_io

    try:
        rba.audit_blood_hook("fn branch_hook() {}", byte0_rva=-1)
        raise AssertionError("negative byte0_rva must raise ValueError")
    except ValueError:
        pass

    # Real OS subprocess exit code checks on an existing tiny source file with no matching fn.
    tool = str(HERE / "ReBloodHookAudit.py")
    proc = subprocess.run(
        [sys.executable, "-B", tool, str(Path(__file__).resolve()), "--fn-name", "__missing_branch_hook_fn_probe__", "--json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 2, (proc.returncode, proc.stdout, proc.stderr)
    pj = json.loads(proc.stdout)
    assert pj["fn_found"] is False and pj["status"] == "fail"

    hp = subprocess.run([sys.executable, "-B", tool, "--help"], capture_output=True, text=True, timeout=30)
    assert hp.returncode == 0 and "Summary JSON keys" in hp.stdout and "--byte0-rva" in hp.stdout and "Exit codes" in hp.stdout
    return {"main_exit": rc1, "subprocess_exit": proc.returncode, "help_exit": hp.returncode}


def test_12_real_scale_multiline_nested_exact_lines() -> dict:
    lines = [
        "fn pre_rules(rip: u64, host: u64, flags: u64) -> u64 {",
        "    if rva == 0xdead01 { return host + 0x1 }",
        "    0",
        "}",
        "",
        "@overflow(wrap)",
        "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
        "    let rva = rip - host",
        '    let str_brace = "code }} { { if rva == 0xdead02 \\"ok\\" } // still string"',
        "    if rva == 0x52bb7a2 {",
        "        if cf != 0 || zf == 1 {",
        "            if zf == 0 { return host + 0x52bb7ef }",
        "            return host + 0x52bb800",
        "        }",
        "        return rip + 0x20",
        "    }",
        "    if rd8(rip - 3) == 0x48 {",
        "        if rva == 0x777777 { return rip + 2 }",
        "        return rip + int3_run(rip)",
        "    }",
        "    if rva == 0x628a6d3 || rva == 0x640e6d3 {",
        "        return rip + 6",
        "    }",
        "    if rva == 0x654321 || zf == 0 { return host + 0x6543210 } else if rva == 0x654322 { return host + 0x6543220 }",
        "}",
        "",
        "fn int3_run(a: u64) -> u64 needs { std.Unsafe } {",
        "    if rva == 0xdead03 { return 1 }",
        "    0",
        "}",
    ]
    assert '\\"ok\\"' in lines[8]
    src = "\n".join(lines)
    res = rba.audit_blood_hook(src)
    _check_common_invariants(res)
    assert res["fn_found"] is True
    assert res["rules_count"] == 5, res["rules"]
    rv = [r["rva"] for r in res["rules"]]
    assert rv == [0x52BB7A2, 0x777777, 0x628A6D3, 0x654321, 0x654322], [hex(x) for x in rv]

    got_spans = [(r["line"], r["line_end"]) for r in res["rules"]]
    expected_spans = [
        (lines.index("    if rva == 0x52bb7a2 {") + 1, lines.index("    }", lines.index("    if rva == 0x52bb7a2 {")) + 1),
        (18, 18),
        (21, 23),
        (24, 24),
        (24, 24),
    ]
    # Exact known indices in 1-based line numbering: literal positions in LINES (1-based)
    assert lines[9] == "    if rva == 0x52bb7a2 {" and lines[15] == "    }"
    assert lines[17].strip() == "if rva == 0x777777 { return rip + 2 }"
    assert lines[23].startswith("    if rva == 0x654321")
    assert expected_spans == [(10, 16), (18, 18), (21, 23), (24, 24), (24, 24)]
    assert got_spans == expected_spans, (got_spans, expected_spans)

    # Outer multi-clause rule also matched via if_cond_literal_only False
    assert res["rules"][0]["if_cond_literal_only"] is True
    assert res["rules"][2]["if_cond_literal_only"] is False  # `|| rva == ...` extra clause
    assert [x["kind"] for x in res["rules"][0]["returns_values"]] == ["host_rva", "host_rva", "rip_add"]
    assert res["rules"][0]["returns_values"][2]["delta"] == 0x20
    # else-if body isolation:
    assert res["rules"][3]["body_text"] == "return host + 0x6543210"
    assert res["rules"][4]["body_text"] == "return host + 0x6543220"
    assert 0xdead01 not in rv and 0xdead02 not in rv and 0xdead03 not in rv
    assert res["status"] == "pass"
    return {"spans": got_spans, "rvas": [hex(v) for v in rv]}


def test_13_body_truncation_wrap_parens_and_purity_guard() -> dict:
    big_comment_expr = "/* " + ("padding({rva == 0xdead}) ").ljust(420, "x") + " */"
    pure_src = "\n".join(
        [
            "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
            "    if ( rva == 0x77 ) {",
            f"        return host + 0x88; {big_comment_expr}",
            "    }",
            "    if rva == 0x99 { return 0 }",
            "    0",
            "}",
        ]
    )
    # Note `_trunc` strips raw_body.strip() => big_comment_expr is AFTER `return`, so use separate long body inside braces
    long_body_src = "\n".join(
        [
            "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
            f"    if rva == 0x77 {{ {big_comment_expr} if cf != 0 {{ return host + 1 }} }}",
            "    0",
            "}",
        ]
    )
    r_long = rba.audit_blood_hook(long_body_src)
    assert r_long["rules_count"] == 1
    assert r_long["rules"][0]["body_length"] > 420
    assert len(r_long["rules"][0]["body_text"]) <= 300 and r_long["rules"][0]["body_text"].endswith("...")

    r_par = rba.audit_blood_hook(pure_src)
    r0 = r_par["rules"][0]
    assert r0["if_cond_literal_only"] is True, r0["condition"]
    assert r0["returns_values"] == [{"kind": "host_rva", "target_rva": 0x88}]
    # Trailing /* ... */ comment is masked to spaces, leaving only `return host + 0x88` in body.
    assert r0["unconditional_return"] is True and r0["outer_single_return"] is True and r0["handles_unconditionally"] is True
    r_ret0 = r_par["rules"][1]
    assert r_ret0["returns_values"][0]["kind"] == "other" and r_ret0["unconditional_return"] is False
    return {"body_text_len": len(r_long["rules"][0]["body_text"]), "paren_if_literal_only": r0["if_cond_literal_only"]}


def test_14_findings_consistency_multi_duplicates() -> dict:
    src = "\n".join(
        [
            "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
            "    if rva == 0x100 { return host + 0x110 }",
            "    if rva == 0x100 { return host + 0x120 }",
            "    if rva == 0x200 { return host + 0x210 }",
            "    if rva == 0x200 { return host + 0x210 }",
            "    if rva == 0x200 { return host + 0x210 }",
            "    0",
            "}",
        ]
    )
    res = rba.audit_blood_hook(src)
    _check_common_invariants(res)
    assert res["rules_count"] == 5 and res["unique_rva_count"] == 2
    assert len(res["duplicates"]) == 2
    d2 = next(d for d in res["duplicates"] if d["rva"] == 0x200)
    assert d2["lines"] == [4, 5, 6] and d2["count"] == 3
    assert len(d2["bodies"]) == 3 and len(d2["targets"]) == 3
    # 0x200 exact identical returning bodies -> identical_targets duplicate warning but still shadowing!
    sh2 = [f for f in _codes(res, "SHADOWED_LATER_RULE") if f["rva"] == 0x200]
    assert [(f["earlier_line"], f["shadowed_line"]) for f in sh2] == [(4, 5), (4, 6)]
    assert len(res["unreachable_rules"]) == len(_codes(res, "SHADOWED_LATER_RULE")) == 3
    for g in res["duplicates"]:
        for k in ("rva", "rva_hex", "lines", "bodies", "targets"):
            assert k in g
        assert g["rva_hex"].startswith("0x")
    return {"dup_groups": len(res["duplicates"]), "unreachable_count": len(res["unreachable_rules"])}


def test_15_custom_fn_name_and_mmap_like_view() -> dict:
    src = "\n".join(
        [
            "fn branch_hook(rip: u64, flags: u64, host: u64) -> u64 {",
            "    if rva == 0xdead { return host + 0xdef }",
            "}",
            "fn custom_router(rip: u64, flags: u64, host: u64) -> u64 needs { std.Unsafe } {",
            "    if rva == 0x310 { return host + 0x320 }",
            "}",
        ]
    )
    res = rba.audit_blood_hook(src, fn_name="custom_router")
    _check_common_invariants(res)
    assert res["fn_name"] == "custom_router" and res["rules_count"] == 1 and res["rules"][0]["rva"] == 0x310
    assert rba.find_function_span(src, "custom_router") is not None

    buf = bytearray(b"\x90" * 1024)
    # host + 0x320 maps to offset 0x320 - 0x1000 < 0 (outside clean buffer) -> simply ensure out-of-buffer safe
    res_oor = rba.audit_blood_hook(src, clean_text=memoryview(buf), byte0_rva=0x1000, fn_name="custom_router")
    assert res_oor["status"] == "pass", res_oor["findings"]
    # In-bounds byte0_rva = 0x300 -> offset 0x20 is CC target 0x320
    buf2 = bytearray(b"\x90" * 256)
    buf2[0x20:0x23] = b"\xcc" * 3
    mem_view = memoryview(buf2)
    try:
        r_mem = rba.audit_blood_hook(src, clean_text=mem_view, byte0_rva=0x300, fn_name="custom_router")
        cc = _codes(r_mem, "TARGET_INSIDE_CC_RUN")
        assert len(cc) == 1 and cc[0]["cc_run_length"] == 3 and cc[0]["target_rva"] == 0x320
    finally:
        mem_view.release()
    return {"custom_rules": res["rules_count"], "mmap_like_cc_length": cc[0]["cc_run_length"]}


TESTS = [
    ("clean_scoped_excludes_other_functions", test_01_clean_scoped_excludes_other_functions),
    ("strings_and_comments_decoys_ignored", test_02_strings_and_comments_decoys_ignored),
    ("find_function_span_exact_bounds_needs_arrow", test_03_find_function_span_exact_bounds_needs_arrow),
    ("unconditional_divergent_duplicates_shadow", test_04_unconditional_divergent_duplicates_shadow),
    ("conditional_vs_exhaustive_if_else_shadow_semantics", test_05_conditional_vs_exhaustive_if_else_shadow_semantics),
    ("target_inside_cc_run_and_byte0_origin_invariant", test_06_target_inside_cc_run_and_byte0_origin_invariant),
    ("branch_fallthrough_rip_add_cc_and_delta_bound", test_07_branch_fallthrough_rip_add_cc_and_delta_bound),
    ("target_self_jump_error", test_08_target_self_jump_error),
    ("priority_max_line_strict_warnings_cli", test_09_priority_max_line_strict_warnings_cli),
    ("decimal_and_hex_rva_matching", test_10_decimal_and_hex_rva_matching),
    ("missing_function_and_cli_exit_2_and_subprocess", test_11_missing_function_and_cli_exit_2_and_subprocess),
    ("real_scale_multiline_nested_exact_lines", test_12_real_scale_multiline_nested_exact_lines),
    ("body_truncation_wrap_parens_and_purity_guard", test_13_body_truncation_wrap_parens_and_purity_guard),
    ("findings_consistency_multi_duplicates", test_14_findings_consistency_multi_duplicates),
    ("custom_fn_name_and_mmap_like_view", test_15_custom_fn_name_and_mmap_like_view),
]


def main() -> int:
    results = []
    failures = []
    import traceback

    for name, fn in TESTS:
        try:
            detail = fn()
            item = {"name": name, "pass": True}
            if detail:
                item["detail"] = detail
            results.append(item)
            print(f"PASS {name}", file=sys.stderr)
        except Exception as exc:  # noqa: BLE001 - test runner aggregates and reports failures
            failures.append({"name": name, "error": str(exc), "trace": traceback.format_exc()})
            results.append({"name": name, "pass": False, "error": str(exc)})
            print(f"FAIL {name}: {exc}\n{traceback.format_exc()}", file=sys.stderr)

    status = "pass" if not failures else "fail"
    out_doc = {
        "status": status,
        "passed": len(TESTS) - len(failures),
        "total": len(TESTS),
        "tests": results,
    }
    if failures:
        out_doc["failures"] = failures
    print(json.dumps(out_doc, indent=2))
    return 0 if status == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
