#!/usr/bin/env python3
"""Functional test suite for RePatchBin.py (30 named test functions, fresh temp arena per case)."""
import hashlib
import importlib.util
import ctypes
import json
import os
from pathlib import Path
import random
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tracemalloc
from unittest import mock

sys.dont_write_bytecode = True
TOOLS_DIR = Path(__file__).resolve().parent
TOOL_PATH = TOOLS_DIR / "RePatchBin.py"


def load_repatch(alias_label):
    spec = importlib.util.spec_from_file_location(alias_label, str(TOOL_PATH))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = load_repatch("repatchbin_for_tests")


def decode_console(raw_bytes):
    b = bytes(raw_bytes or b"")
    if b.startswith(b"\xff\xfe") or b.startswith(b"\xfe\xff"):
        return b.decode("utf-16", errors="replace")
    sample = b[:200]
    if len(sample) >= 8 and sample.count(0) > len(sample) * 0.2:
        return b.decode("utf-16-le", errors="replace")
    return b.decode("utf-8", errors="replace")


def sha_hex_file(filepath):
    hasher = hashlib.sha256()
    with open(str(filepath), "rb") as fh:
        while True:
            block = fh.read(262144)
            if not block:
                break
            hasher.update(block)
    return hasher.hexdigest()


def sha_hex_bytes(data_bytes):
    return hashlib.sha256(bytes(data_bytes)).hexdigest()


def slice_edit_reference(original, edits_list):
    buf = bytearray(original)
    for offset, new_data in edits_list:
        assert offset >= 0 and offset + len(new_data) <= len(original)
        buf[offset:offset + len(new_data)] = new_data
    return bytes(buf)


def make_seeded_pattern_bytes(total_count):
    block_seed = bytes(((i * 31 + (i >> 3) + 11) & 255) for i in range(8192))
    result_parts, left_count = [], int(total_count)
    while left_count > 0:
        take = min(len(block_seed), left_count)
        result_parts.append(block_seed[:take])
        left_count -= take
    return b"".join(result_parts)


def cross_stream_expected_sha(backup_file, exact_total_size, sorted_offset_patches):
    digest = hashlib.sha256()
    cursor = [0]
    with open(str(backup_file), "rb") as fp_reference:
        def feed_known_span_bytes(requested_count):
            remain_local = int(requested_count)
            while remain_local > 0:
                piece = fp_reference.read(min(65536, remain_local))
                assert piece, "reference reader reached unexpected end of preimage backup"
                digest.update(piece)
                cursor[0] += len(piece)
                remain_local -= len(piece)
        for site_off, patch_data in sorted(sorted_offset_patches, key=lambda item: item[0]):
            feed_known_span_bytes(site_off - cursor[0])
            replaced_slot_data = fp_reference.read(len(patch_data))
            assert len(replaced_slot_data) == len(patch_data)
            cursor[0] += len(patch_data)
            digest.update(patch_data)
        feed_known_span_bytes(int(exact_total_size) - cursor[0])
    return digest.hexdigest()


def decode_last_json_or_none(lines_sequence):
    if not lines_sequence:
        return None
    try:
        return json.loads(lines_sequence[-1])
    except ValueError:
        return None


def run_tool_cli(argv_tail, cwd_path, timeout_s=45.0):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    cflags = int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) if os.name == "nt" else 0
    t0 = time.monotonic()
    cp = subprocess.run([sys.executable, "-B", str(TOOL_PATH)] + [str(x) for x in argv_tail],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        cwd=str(cwd_path), env=env, timeout=timeout_s, shell=False, creationflags=cflags)
    out_bytes = cp.stdout or b""
    nonblank_lines = [line for line in decode_console(out_bytes).splitlines() if line.strip()]
    parsed_obj = decode_last_json_or_none(nonblank_lines)
    return {
        "rc": int(cp.returncode), "obj": parsed_obj, "stderr": cp.stderr or b"", "raw": out_bytes,
        "nlines": len(nonblank_lines), "elapsed_s": round(time.monotonic() - t0, 4), "text": decode_console(out_bytes),
    }


def make_patch_flags(pairs_seq):
    out_flags = []
    for kv_off, kv_hex in pairs_seq:
        out_flags.extend(["--patch", str(kv_off) + ":" + str(kv_hex)])
    return out_flags


class SandboxArena:
    def __init__(self):
        self.tmp_holder = tempfile.TemporaryDirectory(prefix="mred_patch10k_")
        self.root_wdir = Path(self.tmp_holder.name)
        self.base = self.root_wdir / "base_root"
        self.base.mkdir(parents=True, exist_ok=True)
        self.cwd = self.root_wdir / "caller_cwd"
        self.cwd.mkdir(parents=True, exist_ok=True)
        self.target = self.base / "target.bin"
        self.original = make_seeded_pattern_bytes(32768)
        self.target.write_bytes(self.original)
        self.receipt_home = self.base / "receipts_home"

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.tmp_holder.cleanup()
        return False

    def fresh_manifest_dir(self, tag_text):
        return self.receipt_home / (tag_text + "_" + format(time.time_ns(), "x"))

    def plan(self, flags, extra_plan_flags=None):
        r = run_tool_cli(["plan", "--base-dir", str(self.base), "--target", str(self.target)] + list(flags) + list(extra_plan_flags or []), self.cwd)
        assert r["rc"] == 0 and r["obj"]["status"] == "pass", "plan CLI failed: rc=%s %s" % (r["rc"], r["text"][:400])
        assert r["stderr"] == b"", "plan wrote unexpected stderr"
        return r["obj"]

    def apply(self, flags, provided_plan=None, manifest_dir=None, extra_apply_flags=None, use_plan_lock=True):
        selected_plan = provided_plan or self.plan(flags)
        chosen_manifest = manifest_dir or self.fresh_manifest_dir("run")
        tail_flags = list(extra_apply_flags or [])
        argv = ["apply", "--base-dir", str(self.base), "--target", str(self.target)] + list(flags) + [
            "--expect-sha256", selected_plan["base_sha256"], "--expect-after-sha256", selected_plan["expected_after_sha256"],
            "--manifest-dir", str(chosen_manifest)]
        if use_plan_lock and "--plan-sha256" not in tail_flags and "--expect-sha256" not in tail_flags:
            argv.extend(["--plan-sha256", selected_plan["plan_sha256"]])
        argv.extend(tail_flags)
        r = run_tool_cli(argv, self.cwd)
        assert r["stderr"] == b"", "apply wrote stderr: " + decode_console(r["stderr"])[:500]
        return {"rc": r["rc"], "body": r["obj"], "manifest_dir": chosen_manifest, "object_plan": selected_plan, "raw": r["raw"]}

    def verify(self, target_or_dir):
        r = run_tool_cli(["verify", "--manifest", str(target_or_dir)], self.cwd)
        assert r["stderr"] == b""
        return r["rc"], r["obj"]


# 1..8: input grammar guards, self-test, clean CLI boundaries.

def test_01_self_test_pure_cwd_untouched():
    with tempfile.TemporaryDirectory() as fresh_empty_cwd:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
        t0 = time.monotonic()
        cp = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "--self-test"], cwd=fresh_empty_cwd, env=env, capture_output=True, timeout=7)
        span_s = time.monotonic() - t0
        obj = json.loads(cp.stdout.decode("utf-8"))
        assert cp.returncode == 0 and obj["status"] == "pass" and obj["failed"] == 0
        assert obj["count"] == obj["passed"] and obj["count"] >= 8
        assert span_s < 2.0 and cp.stderr == b""
        assert os.listdir(fresh_empty_cwd) == []


def test_02_help_and_all_garbage_missing_flags_exit2_clean():
    help_out = run_tool_cli(["--help"], os.getcwd())
    assert help_out["rc"] == 0
    for token in (b"plan", b"apply", b"verify", b"rollback"):
        assert token in help_out["raw"]
    with SandboxArena() as a:
        for vector in ([], ["apply", "--target", "X"], ["plan", "--target", "X"], ["apply", "--nonsense"],
                       ["rollback", "--target", "X"], ["verify"], ["nonexistent_command_xyz"]):
            result = run_tool_cli(vector, a.cwd)
            assert result["rc"] == 2 and result["nlines"] == 1 and result["stderr"] == b""
            body = result["obj"]
            assert body["status"] == "error" and body["ok"] is False
            for keyname in ("error_code", "message", "error_type"):
                assert keyname in body
            assert "Traceback" not in result["text"]


def test_03_module_import_creates_zero_processes():
    def forbidden_child(*args, **kwargs):
        raise AssertionError("module import spawned child process")
    with mock.patch.object(subprocess, "Popen", side_effect=forbidden_child), mock.patch.object(subprocess, "run", side_effect=forbidden_child):
        clean_mod = load_repatch("import_sideeffect_guard_module")
    assert callable(clean_mod.apply_transaction) and callable(clean_mod.verify_core)


def test_04_expect_hex_and_offset_direct_success_cases():
    flags_direct = ["--offset", "0x40", "--bytes", "de ad be ef"]
    with SandboxArena() as arena:
        plan1 = arena.plan(flags_direct)
        a1 = arena.apply(flags_direct, provided_plan=plan1)
        assert a1["rc"] == 0, a1["text"]
        assert arena.target.read_bytes() == slice_edit_reference(arena.original, [(64, bytes.fromhex("deadbeef"))])
        mat_expect_off = 300
        mat_expect_hex = arena.original[mat_expect_off:mat_expect_off + 4].hex()
        doc_good = {"schema": 1, "patches": [
            {"offset": str(mat_expect_off), "bytes_hex": "90 90 90 90", "expect_hex": mat_expect_hex, "comment": "verified prelude"}]}
        jp = arena.base / "json_given_expect.json"
        jp.write_text(json.dumps(doc_good), encoding="utf-8")
        j_flags = ["--patches-json-file", str(jp)]
        arena.target.write_bytes(arena.original)
        plan2 = arena.plan(j_flags)
        a2 = arena.apply(j_flags, provided_plan=plan2)
        assert a2["rc"] == 0
        assert arena.target.read_bytes() == slice_edit_reference(arena.original, [(mat_expect_off, b"\x90" * 4)])
        assert a2["body"]["patches"][0]["comment"] == "verified prelude"


def test_05_expected_before_mismatch_plan_and_apply_fail_clean_no_bytes_writes():
    with SandboxArena() as arena:
        off_m = 222
        real_hex = arena.original[off_m:off_m + 2].hex()
        wrong_expected_hex = "0000" if real_hex != "0000" else "ffff"
        j_path = arena.base / "expected_hex_wrong.json"
        payload_j = {"schema": 1, "patches": [{"offset": off_m, "bytes_hex": "a1b2", "expect_hex": wrong_expected_hex}]}
        j_path.write_text(json.dumps(payload_j), encoding="utf-8")
        flags = ["--patches-json-file", str(j_path)]
        forbidden_mdir = arena.base / "precond_manifest_should_not_exist"
        p_fail = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target)] + flags +
                              ["--plan-out", str(forbidden_mdir / "never_plan.json")], arena.cwd)
        assert p_fail["rc"] == 1 and p_fail["obj"]["status"] == "fail"
        assert p_fail["obj"]["refusal_reason"] == "expected_before_mismatch"
        assert not (forbidden_mdir / "never_plan.json").exists()
        after_if_forced = slice_edit_reference(arena.original, [(off_m, b"\xa1\xb2")])
        a_fail = run_tool_cli(["apply", "--base-dir", str(arena.base), "--target", str(arena.target)] + flags + [
            "--expect-sha256", sha_hex_file(arena.target), "--expect-after-sha256", sha_hex_bytes(after_if_forced),
            "--manifest-dir", str(forbidden_mdir)], arena.cwd)
        assert a_fail["rc"] == 1 and a_fail["obj"]["refusal_reason"] == "expected_before_mismatch"
        assert a_fail["stderr"] == b""
        assert not forbidden_mdir.exists(), "No backup directory may be created for expected-before refusal"
        assert arena.target.read_bytes() == arena.original


def test_06_overlap_refused_and_touching_intervals_succeed():
    with SandboxArena() as arena:
        for bad_groups in ([[100, "9090"], [101, "aabb"]], [[10, "909090"], [12, "aabb"]], [[35, "9090"], [35, "bb"]]):
            flags_bad = make_patch_flags(bad_groups)
            mdir_no = arena.fresh_manifest_dir("reject_overlap")
            p_rej = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target)] + flags_bad, arena.cwd)
            assert p_rej["rc"] == 2 and p_rej["obj"]["status"] == "error" and p_rej["stderr"] == b""
            a_rej = run_tool_cli(["apply", "--base-dir", str(arena.base), "--target", str(arena.target)] + flags_bad + [
                "--expect-sha256", "0" * 64, "--expect-after-sha256", "0" * 64, "--manifest-dir", str(mdir_no)], arena.cwd)
            assert a_rej["rc"] == 2 and a_rej["obj"]["status"] == "error"
            assert not mdir_no.exists()
        assert arena.target.read_bytes() == arena.original
        adj_pairs = [(100, bytes.fromhex("9090")), (102, bytes.fromhex("aabb"))]
        flags_touch = make_patch_flags([(100, "9090"), (102, "aabb")])
        p_adj = arena.plan(flags_touch)
        res_adj = arena.apply(flags_touch, provided_plan=p_adj)
        assert res_adj["rc"] == 0
        assert arena.target.read_bytes() == slice_edit_reference(arena.original, adj_pairs)


def test_07_negative_and_beyond_eof_offsets_and_last_valid_byte_boundary():
    with SandboxArena() as arena:
        neg_res = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target), "--patch=-77:9090"], arena.cwd)
        assert neg_res["rc"] == 2 and neg_res["obj"]["error_code"] == "negative_offset"
        far_offset = len(arena.original) - 1
        eof_over = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target),
                                 "--patch", str(far_offset) + ":9090"], arena.cwd)
        assert eof_over["rc"] == 2 and eof_over["obj"]["status"] == "error"
        self_m = arena.target.read_bytes()
        assert self_m == arena.original
        exact_one_flag = ["--patch", str(far_offset) + ":ab"]
        p_one = arena.plan(exact_one_flag)
        assert p_one["size_after"] == p_one["size_before"]
        a_one = arena.apply(exact_one_flag, provided_plan=p_one)
        assert a_one["rc"] == 0
        assert arena.target.read_bytes() == arena.original[:-1] + b"\xab"


def test_08_bad_hex_fields_and_spaced_multihex_token():
    with SandboxArena() as arena:
        for bad_string in ("0x10:abc", "0x10:zzdd", "0x10:", "0x10:aa:bb", "0x10:090"):
            r_bad = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target), "--patch", bad_string], arena.cwd)
            assert r_bad["rc"] == 2 and r_bad["obj"]["status"] == "error"
            assert r_bad["stderr"] == b""
            assert arena.target.read_bytes() == arena.original
        ws_flags = ["--patch", "21 : cA fE  0B"]
        p_w = arena.plan(ws_flags)
        res_w = arena.apply(ws_flags, provided_plan=p_w)
        assert res_w["rc"] == 0
        assert arena.target.read_bytes() == slice_edit_reference(arena.original, [(21, bytes.fromhex("cafe0b"))])


def test_09_unordered_multipatch_sorted_offsets_with_input_index_telemetry():
    with SandboxArena() as arena:
        flags_u = make_patch_flags([[700, "deadbeef"], [64, "aabbcc"], [256, "00112233"]])
        p_u = arena.plan(flags_u)
        assert [row["offset"] for row in p_u["patches"]] == [64, 256, 700]
        assert [row["input_index"] for row in p_u["patches"]] == [1, 2, 0]
        outcome_u = arena.apply(flags_u, provided_plan=p_u)
        assert outcome_u["rc"] == 0
        expected_all_u = slice_edit_reference(arena.original, [(64, bytes.fromhex("aabbcc")), (256, bytes.fromhex("00112233")), (700, bytes.fromhex("deadbeef"))])
        assert arena.target.read_bytes() == expected_all_u and len(arena.target.read_bytes()) == len(arena.original)


def test_10_json_boolean_or_float_offsets_and_schema_true_exit2():
    with SandboxArena() as arena:
        for idx_case, raw_off in enumerate([True, False, 1.0, -3]):
            doc = {"schema": 1, "patches": [{"offset": raw_off, "bytes_hex": "9090"}]}
            jp = arena.base / ("bad_offset_json_%d.json" % idx_case)
            jp.write_text(json.dumps(doc), encoding="utf-8")
            r_bad = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target), "--patches-json-file", str(jp)], arena.cwd)
            assert r_bad["rc"] == 2 and r_bad["obj"]["status"] == "error" and r_bad["stderr"] == b""
        schema_bool_doc = arena.base / "schema_bool_test.json"
        schema_bool_doc.write_text(json.dumps({"schema": True, "patches": [{"offset": 0, "bytes_hex": "aa"}]}), encoding="utf-8")
        r_bool_s = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target),
                                 "--patches-json-file", str(schema_bool_doc)], arena.cwd)
        assert r_bool_s["rc"] == 2 and r_bool_s["obj"]["error_code"] == "spec_schema_invalid"
        assert _pure_bool_offset_checker() == "offset_type_invalid"
        assert arena.target.read_bytes() == arena.original


def _pure_bool_offset_checker() -> str:
    try:
        MOD.parse_offset_field(True)
    except MOD.ToolInputError as exc_obj:
        return str(exc_obj.error_code)
    return "not_refused_unsafe"


def test_11_conflicting_or_partial_patch_sources_refuse_exit2():
    with SandboxArena() as arena:
        small_file = arena.base / "tiny_spec_doc_for_collision.json"
        small_file.write_text(json.dumps({"schema": 1, "patches": [{"offset": 6, "bytes_hex": "cd"}]}), encoding="utf-8")
        inline_doc = json.dumps({"schema": 1, "patches": [{"offset": 8, "bytes_hex": "ef"}]})
        all_bad_cases = [
            ["--patch", "5:aa", "--offset", "9", "--bytes", "bb"],
            ["--offset", "15"], ["--bytes", "aa"], ["--find-hex", "aabb"], ["--replace-hex", "cc"],
            ["--patch", "4:99", "--find-hex", "cc", "--replace-hex", "dd"],
            ["--patches-json", inline_doc, "--patches-json-file", str(small_file)],
        ]
        for field_combo in all_bad_cases:
            r_combo = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target)] + field_combo, arena.cwd)
            assert r_combo["rc"] == 2 and r_combo["obj"]["status"] == "error"
            assert r_combo["stderr"] == b"" and "Traceback" not in r_combo["text"]
        assert arena.target.read_bytes() == arena.original


def test_12_apply_requires_both_sha_gates_and_expected_after_digest_match():
    with SandboxArena() as arena:
        specs = make_patch_flags([[9, "c001d00d"]])
        no_sha_mdir = arena.fresh_manifest_dir("missing_required_shas_gate")
        miss_base = run_tool_cli(["apply", "--base-dir", str(arena.base), "--target", str(arena.target)] + specs +
                                 ["--manifest-dir", str(no_sha_mdir)], arena.cwd)
        assert miss_base["rc"] == 2 and miss_base["obj"]["status"] == "error" and miss_base["stderr"] == b""
        miss_after = run_tool_cli(["apply", "--base-dir", str(arena.base), "--target", str(arena.target)] + specs +
                                  ["--expect-sha256", "1" * 64, "--manifest-dir", str(no_sha_mdir)], arena.cwd)
        assert miss_after["rc"] == 2 and miss_after["obj"]["status"] == "error"
        p_clean_gates = arena.plan(specs)
        dir_bad_after = arena.fresh_manifest_dir("wrong_after_sha_value")
        args_after = ["apply", "--base-dir", str(arena.base), "--target", str(arena.target)] + specs + [
            "--expect-sha256", p_clean_gates["expect_sha_bounds_unused"] if "unused_key_hour" in p_clean_gates else p_clean_gates["base_sha256"],
            "--expect-after-sha256", "0" * 64, "--manifest-dir", str(dir_bad_after)]
        r_after = run_tool_cli(args_after, arena.cwd)
        assert r_after["rc"] == 1 and r_after["obj"]["status"] == "fail"
        assert r_after["obj"]["refusal_reason"] == "expected_after_sha256_mismatch"
        assert not dir_bad_after.exists()
        assert arena.target.read_bytes() == arena.original
    return "test_12_done"


def test_13_sha_drift_keeps_rival_edit_bytes_and_plan_sha_lock_checks():
    s_apply = make_patch_flags([[55, "deadbeef"]])
    with SandboxArena() as arena:
        old_plan_state = arena.plan(s_apply)
        rival_data = arena.preimage_unused_shorter() if hasattr(arena, "preimage_unused") else (arena.original[:380] + b"OTHER_AUTHOR_EDIT_BYTES_LONG_HERE" + arena.original[299:])
        # Override readable fixed explicit rival block preserving length.
        rival_data = arena.original[:300] + b"EXTERNAL_EDITOR_REPLACEMENT_BLOCK_001" + arena.original[339:]
        arena.target.write_bytes(rival_data)
        stale = arena.apply(s_apply, provided_plan=old_plan_state)
        assert stale["rc"] == 1 and stale["body"]["status"] == "fail"
        assert stale["body"]["refusal_reason"] == "drift_detected"
        assert arena.target.read_bytes() == rival_data, "Stale apply must not clobber rival writer's new bytes"
        assert not stale["manifest_dir"].exists()
        arena.target.write_bytes(arena.original)
        fresh_plan = arena.plan(s_apply)
        wrong_plan_sha_argv = (["apply", "--base-dir", str(arena.base), "--target", str(arena.target)] + s_apply + [
            "--expect-sha256", fresh_plan["base_sha256"], "--expect-after-sha256", fresh_plan["expected_after_sha256"],
            "--plan-sha256", "f" * 64, "--manifest-dir", str(arena.fresh_manifest_dir("lockreject"))])
        bad_plan_lock = run_tool_cli(wrong_plan_sha_argv, arena.cwd)
        assert bad_plan_lock["rc"] == 1 and bad_plan_lock["obj"]["status"] == "fail"
        assert bad_plan_lock["obj"]["refusal_reason"] == "plan_sha256_mismatch"
        assert arena.target.read_bytes() == arena.original
    return "test_13_done"


def test_14_deterministic_plan_hashes_expected_after_and_optional_plan_out_files():
    p_flags_arr = make_patch_flags([[70, "c001d00d"], [600, "11223344"]])
    with SandboxArena() as arena:
        plan_a = arena.plan(p_flags_arr)
        plan_b = arena.plan(p_flags_arr)
        for shared_key in ("base_sha256", "expected_after_sha256", "plan_sha256", "spec_sha256", "size_before", "size_after"):
            assert plan_a[shared_key] == plan_b[shared_key]
        expected_bytes_file = slice_edit_reference(arena.original, [(70, bytes.fromhex("c001d00d")), (600, bytes.fromhex("11223344"))])
        assert plan_a["expected_after_sha256"] == sha_hex_bytes(expected_bytes_file)
        assert plan_a["plan_sha256"] == sha_hex_bytes(MOD.canonical_json_bytes(plan_a["plan_hash_basis"]))
        out_dir_obj = arena.base / "planned_out_folder"
        out_dir_res = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target)] + p_flags_arr +
                                   ["--expect-sha256", plan_a["base_sha256"], "--plan-out", str(out_dir_obj)], arena.cwd)
        assert out_dir_res["rc"] == 0 and out_dir_res["obj"]["expect_sha_matches_actual"] is True
        saved_plan_file = Path(out_dir_res["obj"]["plan_out_file"])
        assert saved_plan_file.name == "patch_plan.json" and saved_plan_file.is_file()
        disk_parsed_info = json.loads(saved_plan_file.read_text(encoding="utf-8"))
        assert disk_parsed_info["expected_after_sha256"] == plan_a["expected_after_sha256"]
        assert out_dir_res["obj"]["plan_out_file_sha256"] == sha_hex_file(saved_plan_file)
        custom_fname_cmd = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target)] + p_flags_arr +
                                       ["--plan-out", str(arena.base / "nested_dir" / "custom_plan_name.json")], arena.cwd)
        assert Path(custom_fname_cmd["obj"]["plan_out_file"]).name == "custom_plan_name.json"
        info_mismatch_res = arena.plan(p_flags_arr, extra_plan_flags=["--expect-sha256", "9" * 64])
        assert info_mismatch_res["expect_sha_matches_actual"] is False and info_mismatch_res["warnings"]
        assert arena.target.read_bytes() == arena.original
    return "test_14_done"


def test_15_untouched_byte_regions_and_pristine_preimage_backup_are_exact():
    p_arg = make_patch_flags([[123, "aabbccddeeff001122"], [4095, "0102030405060708"], [12001, "ffeeddccbbaa9988"]])
    edits_expected = [(123, bytes.fromhex("aabbccddeeff001122")), (4095, bytes.fromhex("0102030405060708")), (12001, bytes.fromhex("ffeeddccbbaa9988"))]
    with SandboxArena() as arena:
        p_before = arena.plan(p_arg)
        m_choice = arena.fresh_manifest_dir("untouched_audit")
        applied_result = arena.apply(p_arg, provided_plan=p_before, manifest_dir=m_choice)
        assert applied_result["rc"] == 0, applied_result["raw"][:500]
        assert arena.target.read_bytes() == slice_edit_reference(arena.original, edits_expected)
        assert arena.target.stat().st_size == len(arena.original)
        dirname_backup = Path(applied_result["body"]["original_backup_resolved_path"])
        assert dirname_backup.is_file()
        assert dirname_backup.read_bytes() == arena.original
        assert sha_hex_file(dirname_backup) == sha_hex_bytes(arena.original)
        vrc, vbody = arena.verify(applied_result["body"]["receipt_path"])
        assert vrc == 0 and vbody["status"] == "pass" and vbody["state"] == "applied"
    return "test_15_done"


def test_16_search_all_expected_count_and_indexed_second_occurrence_only():
    tag = b"SKIPSIG77"
    tlen = len(tag)
    orig_search = b"hdr_" + tag + b"_a_" + tag + b"_b_" + tag + b"_c_" + tag + b"_tail_"
    exact_positions, seek_index = [], 0
    for _count in range(4):
        located_at = orig_search.index(tag, seek_index)
        exact_positions.append(located_at)
        seek_index = located_at + len(tag)
    assert [orig_search.count(tag)] == [4]
    replacement_bytevocab = (b"NEW_TAG_WORD_88" + b"00" * 8)[:tlen]
    with SandboxArena() as arena:
        arena.target.write_bytes(orig_search)
        ambig_flags = ["--find-hex", tag.hex(), "--replace-hex", "41" * len(tag), "--occurrence", "all"]
        unp = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target)] + ambig_flags, arena.cwd)
        assert unp["rc"] == 1 and unp["obj"]["refusal_reason"] == "expected_match_count_mismatch"
        assert arena.target.read_bytes() == orig_search
        all_flags = ["--find-hex", tag.hex(), "--replace-hex", replacement_bytevocab.hex(), "--occurrence", "all", "--expected-count", str(len(exact_positions))]
        arena.target.write_bytes(orig_search)
        plan_all = arena.plan(all_flags)
        ra = arena.apply(all_flags, provided_plan=plan_all)
        assert ra["rc"] == 0
        expected_all = slice_edit_reference(orig_search, [(p, replacement_bytevocab) for p in exact_positions])
        assert arena.target.read_bytes() == expected_all and expected_all.count(tag) == 0
        second_flags = ["--find-hex", tag.hex(), "--replace-hex", replacement_bytevocab.hex(), "--occurrence", "2"]
        arena.target.write_bytes(orig_search)
        plan_second = arena.plan(second_flags)
        rs = arena.apply(second_flags, provided_plan=plan_second)
        assert rs["rc"] == 0
        assert arena.target.read_bytes() == slice_edit_reference(orig_search, [(exact_positions[1], replacement_bytevocab)])
    return "test_16_done"


def test_17_variable_length_search_flag_gate_and_occurrence_count_mismatches():
    short_tag = b"SIGKEY88"
    rep_small = b"RW"
    source_search = b"0" + short_tag + b"aa" + short_tag + b"bb" + short_tag + b"cc" + short_tag + b"dd"
    with SandboxArena() as arena:
        arena.target.write_bytes(source_search)
        changed_len_basic_flags = ["--find-hex", short_tag.hex(), "--replace-hex", rep_small.hex(), "--occurrence", "2"]
        without_flag = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target)] + changed_len_basic_flags, arena.cwd)
        assert without_flag["rc"] == 2 and without_flag["obj"]["error_code"] == "length_change_requires_flag"
        assert arena.target.read_bytes() == source_search
        allowed_flags = ["--find-hex", short_tag.hex(), "--replace-hex", rep_small.hex(), "--occurrence", "2", "--allow-length-change"]
        arena.target.write_bytes(source_search)
        p_allowed = arena.plan(allowed_flags)
        ok_apply = arena.apply(allowed_flags, provided_plan=p_allowed)
        assert ok_apply["rc"] == 0
        pos_list = [at_i for at_i in range(len(source_search) - len(short_tag) + 1) if source_search[at_i:at_i + len(short_tag)] == short_tag]
        assert len(pos_list) == 4
        expected_small_view = source_search[:pos_list[1]] + rep_small + source_search[pos_list[1] + len(short_tag):]
        assert arena.target.read_bytes() == expected_small_view
        assert arena.target.stat().st_size == len(source_search) - (len(short_tag) - len(rep_small))
        arena.target.write_bytes(source_search)
        count_mismatch_flags = allowed_flags + ["--expected-count", "3"]
        bad_count_r = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(arena.target)] + count_mismatch_flags, arena.cwd)
        assert bad_count_r["rc"] == 1 and bad_count_r["obj"]["refusal_reason"] == "expected_match_count_mismatch"
    return "test_17_done"


def test_18_symlink_git_dot_dir_and_dotdot_base_escape_containment_gates():
    with SandboxArena() as arena:
        pure_symlink_code = None
        try:
            MOD.validate_symlink_status("synthetic_test_name", exists_resolver=lambda unused_p: True)
        except MOD.ToolInputError as caught_link_err:
            pure_symlink_code = caught_link_err.error_code
        assert pure_symlink_code == "symlink_forbidden"
        clean_return = MOD.validate_symlink_status("clean_path_check", exists_resolver=lambda unused_q: False)
        assert clean_return == Path("clean_path_check")
        for forbidden_path_sample in (r"C:\Windows\System32\nopbin.exe", r"C:\Program Files\Vendor\app.exe", r"C:\Program Files (x86)\Other\x.exe"):
            assert MOD.forbidden_zone_reason(forbidden_path_sample) is not None
        dot_git_dir = arena.base / ".git"
        dot_git_dir.mkdir(parents=True, exist_ok=True)
        dot_git_file = dot_git_dir / "do_not_patch.dat"
        dot_git_file.write_bytes(b"GIT_DIRECTORY_SENTINEL_BYTES")
        r_git = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(dot_git_file), "--patch", "0:aa"], arena.cwd)
        assert r_git["rc"] == 2 and r_git["obj"]["status"] == "error"
        assert dot_git_file.read_bytes() == b"GIT_DIRECTORY_SENTINEL_BYTES"
        traversal_alias = arena.base / ".." / "outside_traveller_target.bin"
        outside_traveller_target_file = arena.root_wdir / "outside_traveller_target.bin"
        outside_traveller_target_file.write_bytes(b"OUTSIDE_DOTDOT_PAYLOAD_UNCHANGED")
        r_traversal = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(traversal_alias), "--patch", "0:aa"], arena.cwd)
        assert r_traversal["rc"] == 2 and r_traversal["stderr"] == b""
        assert outside_traveller_target_file.read_bytes() == b"OUTSIDE_DOTDOT_PAYLOAD_UNCHANGED"
        outside_dir_ptr = arena.root_wdir / "outside_real_for_link_test"
        outside_dir_ptr.mkdir(exist_ok=True)
        outside_victim = outside_dir_ptr / "victim_replace_security.bin"
        outside_victim.write_bytes(b"OUTSIDE_VICTIM_BYTES_MUST_NEVER_CHANGE")
        link_container = arena.base / "os_symlink_bridge_container"
        made_link_os = True
        try:
            os.symlink(str(outside_dir_ptr), str(link_container), target_is_directory=True)
        except OSError:
            made_link_os = False
        if made_link_os:
            r_symlink_target = run_tool_cli(["plan", "--base-dir", str(arena.base), "--target", str(link_container / outside_victim.name), "--patch", "0:aa"], arena.cwd)
            assert r_symlink_target["rc"] == 2 and r_symlink_target["obj"]["status"] == "error"
        assert outside_victim.read_bytes() == b"OUTSIDE_VICTIM_BYTES_MUST_NEVER_CHANGE"
    return "test_18_done"


def test_19_clean_apply_verify_rollback_verify_full_cycle_and_immutable_manifest_receipts():
    spec_f = make_patch_flags([[180, "deadbeefcafe"], [900, "0102030405"]])
    with SandboxArena() as arena:
        m_space = arena.fresh_manifest_dir("clean_full_cycle")
        p_applied = arena.plan(spec_f)
        patched_res = arena.apply(spec_f, provided_plan=p_applied, manifest_dir=m_space)
        assert patched_res["rc"] == 0
        assert sha_hex_file(arena.target) == p_applied["expected_after_sha256"]
        immutable_apply_root_p = Path(patched_res["body"]["receipt_path"])
        last_txn_root_a_p = Path(patched_res["body"]["last_patch_transaction_path"])
        saved_immutable_bytes = immutable_apply_root_p.read_bytes()
        saved_last_txn_bytes = last_txn_root_a_p.read_bytes()
        rpre_rollback_sha = run_tool_cli(["verify", "--manifest", str(immutable_apply_root_p)], arena.cwd)
        assert rpre_rollback_sha["rc"] == 0 and rpre_rollback_sha["obj"]["state"] == "applied"
        rb_res = run_tool_cli(["rollback", "--base-dir", str(arena.base), "--manifest", str(last_txn_root_a_p)], arena.cwd)
        assert rb_res["rc"] == 0 and rb_res["obj"]["status"] == "pass", rb_res["text"][:400]
        assert rb_res["stderr"] == b""
        assert arena.target.read_bytes() == arena.original
        assert sha_hex_file(arena.target) == p_applied["base_sha256"]
        assert immutable_apply_root_p.read_bytes() == saved_immutable_bytes, "Rollback altered immutable apply receipt!"
        assert last_txn_root_a_p.read_bytes() == saved_last_txn_bytes, "Rollback rewrote last_patch_transaction.json!"
        verify_orig_rc, verify_orig_obj = arena.verify(immutable_apply_root_p)
        assert verify_orig_rc == 0 and verify_orig_obj["state"] == "rollback_complete"
        verify_dir_rc, verify_dir_obj = arena.verify(m_space)
        assert verify_dir_rc == 0 and verify_dir_obj["state"] == "rollback_complete"
        post_rb_file = m_space / "post_rollback_receipt.json"
        verify_post_rc, verify_post_obj = arena.verify(post_rb_file)
        assert verify_post_rc == 0 and verify_post_obj["state"] == "rollback_complete"
        backup_kept_path = Path(patched_res["body"]["original_backup_resolved_path"])
        assert backup_kept_path.exists() and backup_kept_path.read_bytes() == arena.original
    return "test_19_done"


def test_20_second_default_rollback_fails_explicitly_without_clobbering_target():
    pair_spec = make_patch_flags([[256, "feedfacecafebabe"]])
    with SandboxArena() as arena:
        save_plan = arena.plan(pair_spec)
        save_apply = arena.apply(pair_spec, provided_plan=save_plan)
        assert save_apply["rc"] == 0
        manifest_arg = save_apply["body"]["last_patch_transaction_path"]
            # First rollback via last_patch_transaction must clean back original.
        first_rb = run_tool_cli(["rollback", "--base-dir", str(arena.base), "--manifest", manifest_arg], arena.cwd)
        assert first_rb["rc"] == 0 and first_rb["obj"]["status"] == "pass"
        assert arena.target.read_bytes() == arena.original
        backup_path_before_second = Path(save_apply["body"]["original_backup_resolved_path"])
        backup_datum_before_second = backup_path_before_second.read_bytes()
        snapshot_right_after_first_rb = arena.target.read_bytes()
        second_rb = run_tool_cli(["rollback", "--base-dir", str(arena.base), "--manifest", manifest_arg], arena.cwd)
        assert second_rb["rc"] == 1 and second_rb["obj"]["status"] == "fail"
        assert second_rb["obj"]["refusal_reason"] == "already_rolled_back"
        assert second_rb["stderr"] == b""
        assert arena.target.read_bytes() == snapshot_right_after_first_rb
        assert backup_path_before_second.read_bytes() == backup_datum_before_second
    return "test_20_done"


def test_21_concurrent_target_edit_blocks_default_rollback_force_flag_allows_verified_restore():
    fix_spec = make_patch_flags([[128, "c0ffee123456"]])
    with SandboxArena() as arena:
        p_orig = arena.plan(fix_spec)
        a_orig = arena.apply(fix_spec, provided_plan=p_orig)
        assert a_orig["rc"] == 0
        last_tx_path = a_orig["body"]["last_patch_transaction_path"]
        external_writer_blob = arena.target.read_bytes()[:16] + b"FOREIGN_POST_PATCH_TRANSCRIPTION_FLAG" + arena.target.read_bytes()[1000:]
        arena.target.write_bytes(external_writer_blob)
        rival_snapshot = arena.target.read_bytes()
        default_refusal = run_tool_cli(["rollback", "--base-dir", str(arena.base), "--manifest", last_tx_path], arena.cwd)
        assert default_refusal["rc"] == 1 and default_refusal["obj"]["status"] == "fail"
        assert default_refusal["obj"]["refusal_reason"] == "stale_or_concurrent_change_detected"
        assert arena.target.read_bytes() == rival_snapshot, "Default rollback overwrote an external post-patch edit"
        accept_new_but_protected = run_tool_cli(["rollback", "--base-dir", str(arena.base), "--manifest", last_tx_path,
                                                "--accept-new-base-rollback"], arena.cwd)
        assert accept_new_but_protected["rc"] == 1 and accept_new_but_protected["obj"]["status"] == "fail"
        assert arena.target.read_bytes() == rival_snapshot, "Compatibility alias must not relax concurrent-write safety"
        force_ok = run_tool_cli(["rollback", "--base-dir", str(arena.base), "--manifest", last_tx_path,
                                 "--force-rollback-any"], arena.cwd)
        assert force_ok["rc"] == 0 and force_ok["obj"]["status"] == "pass", force_ok["text"][:400]
        assert force_ok["obj"]["forced_over_edited_target"] is True and force_ok["obj"]["force_rollback_any_used"] is True
        assert arena.target.read_bytes() == arena.original
    return "test_21_done"


def test_22_tampered_preimage_backup_blocks_rollback_even_with_force_flag():
    patch_spec_data = make_patch_flags([[72, "a5a5a5a5a5a5"]])
    with SandboxArena() as arena:
        p_b = arena.plan(patch_spec_data)
        pin_res = arena.apply(patch_spec_data, provided_plan=p_b)
        assert pin_res["rc"] == 0
        target_patched_bytes = arena.target.read_bytes()
        backup_file_exact = Path(pin_res["body"]["original_backup_resolved_path"])
        original_backup_copy = backup_file_exact.read_bytes()
        mud_array = bytearray(original_backup_copy)
        mud_array[17] = mud_array[17] ^ 0x5A
        corrupt_preimage_backup = bytes(mud_array)
        backup_file_exact.write_bytes(corrupt_preimage_backup)
        manifest_target_arg = pin_res["body"]["last_patch_transaction_path"]
        r_default_tamper = run_tool_cli(["rollback", "--base-dir", str(arena.base), "--manifest", manifest_target_arg], arena.cwd)
        assert r_default_tamper["rc"] == 1 and r_default_tamper["obj"]["status"] == "fail"
        assert arena.target.read_bytes() == target_patched_bytes
        r_force_tamper = run_tool_cli(["rollback", "--base-dir", str(arena.base), "--manifest", manifest_target_arg, "--force-rollback-any"], arena.cwd)
        assert r_force_tamper["rc"] == 1 and r_force_tamper["obj"]["status"] == "fail", "Force rollback must NEVER trust a tampered preimage backup"
        assert arena.target.read_bytes() == target_patched_bytes
        assert backup_file_exact.read_bytes() == corrupt_preimage_backup
    return "test_22_done"


def test_23_fault_injection_before_and_during_backup_leaves_exact_preimage_and_zero_temp_files():
    small_pairs_offsets = [(44, "deadbeef"), (380, "11223344")]
    cli_pairs = make_patch_flags(small_pairs_offsets)
    patch_list_for_core_api = [str(off_n) + ":" + hex_n for off_n, hex_n in small_pairs_offsets]
    stages_early = ["before_stage_write", "before_replace", "after_staging_copy", "during_backup_copy"]
    for mode_step in range(2):
        with SandboxArena() as arena:
            original_bytes_expected = arena.original
            pb = arena.plan(cli_pairs)
            for stg_text in stages_early:
                specific_manifest = arena.fresh_manifest_dir("early_fault_" + stg_text)
                opt_pack = {
                    "base_dir": str(arena.base), "target": str(arena.target), "patch": patch_list_for_core_api,
                    "expect_sha256": pb["base_sha256"], "expect_after_sha256": pb["expected_after_sha256"],
                    "manifest_dir": str(specific_manifest), "plan_sha256": pb["plan_sha256"],
                }
                if mode_step == 0:
                    rc_call, result_body = MOD.apply_transaction(opt_pack, _fault_stage=stg_text)
                else:
                    alternate_dispatch_keys = {"before_stage_write": "before_stage_write", "before_replace": "replace",
                                               "after_staging_copy": "staging_fault", "during_backup_copy": "backup_copy_fail"}
                    rc_call, result_body = MOD.apply_transaction(opt_pack, _self_test_inject_fail_stage=alternate_dispatch_keys[stg_text])
                assert rc_call == 1 and result_body["status"] == "fail", msg_string_check(result_body)
                assert result_body["rolled_back"] is True and result_body["rolled_back_true"] is True
                assert result_body["stderr"] == "" if "stderr" in result_body else result_body["status"] == "fail"
                assert arena.target.read_bytes() == original_bytes_expected
                assert list(arena.base.rglob(".mred_patch_tmp_*")) == [], "Fault recovery leaked .mred_patch_tmp files"
                for full_backup_path in arena.base.rglob("*.orig.*.bin"):
                    assert full_backup_path.read_bytes() == original_bytes_expected
    return "test_23_done"


def msg_string_check(info_dict):
    return str(info_dict.get("reason") or info_dict.get("message") or "unspecified failure detail")[:300]


def test_24_fault_injection_after_atomic_swap_restores_preimage_from_backup():
    scenario_matrix = [("_fault_stage", "after_replace"), ("_fault_stage", "post_swap_verify"), ("_self_test_inject_fail_stage", "post_verify")]
    test_pairs_chk = [(88, "feedface0102"), (512, "a1b2c3d4e5f6")]
    for kw_name_fault_obj, stage_key_str in scenario_matrix:
        with SandboxArena() as arena:
            data_original_snapshot = arena.target.read_bytes()
            mode_before_orig = stat.S_IMODE(arena.target.stat().st_mode)
            arg_hex_list = [str(o_n) + ":" + h_s for o_n, h_s in test_pairs_chk]
            arena_flag_list = make_patch_flags(test_pairs_chk)
            plan_snapshot_patch = arena.plan(arena_flag_list)
            clean_manifest = arena.fresh_manifest_dir("post_swap_rollback_fault")
            opts_test_parameters = {
                "base_dir": str(arena.base), "target": str(arena.target), "patch": arg_hex_list,
                "expect_sha256": plan_snapshot_patch["base_sha256"], "expect_after_sha256": plan_snapshot_patch["expected_after_sha256"],
                "plan_sha256": plan_snapshot_patch["plan_sha256"], "manifest_dir": str(clean_manifest),
            }
            dynamic_kw_pocket = {kw_name_fault_obj: stage_key_str}
            rc_done, rb_info = MOD.apply_transaction(opts_test_parameters, **dynamic_kw_pocket)
            assert rc_done == 1 and rb_info["status"] == "fail"
            assert rb_info["refusal_reason"] == "post_swap_verification_failed_and_rolled_back"
            assert rb_info["rolled_back"] is True and rb_info["rolled_back_true"] is True
            assert rb_info["backup_restoration_performed"] is True, "Post-swap fault must actually restore from preimage backup rather than merely tell a boolean"
            assert arena.target.read_bytes() == data_original_snapshot
            assert sha_hex_file(arena.target) == plan_snapshot_patch["base_sha256"]
            assert stat.S_IMODE(arena.target.stat().st_mode) == mode_before_orig
            audit_fail_json_file = Path(rb_info["failure_audit_path"])
            assert audit_fail_json_file.is_file()
            parsed_audit_in_file = json.loads(audit_fail_json_file.read_text(encoding="utf-8"))
            assert parsed_audit_in_file["status"] == "fail" and parsed_audit_in_file["rolled_back"] is True
            assert MOD.self_hash_valid(parsed_audit_in_file)
            assert list(arena.base.rglob(".mred_patch_tmp_*")) == []


def test_25_non_overwrite_backup_policy_across_repeated_applies_and_collision_names():
    with SandboxArena() as arena:
        backups_pool = arena.base / "shared_backups_nonoverwrite_pool"
        s1 = make_patch_flags([[40, "aabbccdd"]])
        m1 = arena.fresh_manifest_dir("first_apply_slot")
        p1 = arena.plan(s1)
        a1 = arena.apply(s1, provided_plan=p1, manifest_dir=m1, extra_apply_flags=["--backup-dir", str(backups_pool)])
        assert a1["rc"] == 0
        b1_path = Path(a1["body"]["original_backup_resolved_path"])
        bytes_b1_remembered = b1_path.read_bytes()
        mtime_b1_remembered = int(b1_path.stat().st_mtime_ns)
        sha_second_preimage = sha_hex_file(arena.target)
        s2 = make_patch_flags([[190, "cd341290"]])
        m2 = arena.fresh_manifest_dir("second_apply_slot")
        p2 = arena.plan(s2)
        a2 = arena.apply(s2, provided_plan=p2, manifest_dir=m2, extra_apply_flags=["--backup-dir", str(backups_pool)])
        assert a2["rc"] == 0, a2["raw"][:400]
        b2_path_new = Path(a2["body"]["original_backup_resolved_path"])
        assert b2_path_new.resolve() != b1_path.resolve(), "Second application reused and overwrote an earlier backup inode"
        assert sha_hex_file(b2_path_new) == sha_second_preimage
        assert b1_path.stat().st_mtime_ns == mtime_b1_remembered and b1_path.read_bytes() == bytes_b1_remembered
        arena.target.write_bytes(arena.original)
        pre_sha_clean_now = sha_hex_file(arena.target)
        fixed_collision_dir = arena.base / "collision_backups_explicit"
        fixed_collision_dir.mkdir(parents=True, exist_ok=True)
        pre_named_candidate_file = arena.target.name + ".orig." + pre_sha_clean_now[:8] + ".bin"
        existing_foreign_file = fixed_collision_dir / pre_named_candidate_file
        foreign_sentinel_content = b"PREEXISTING_DIVERGENT_FILE_CONTENT_DO_NOT_OVERWRITE_ME_999"
        existing_foreign_file.write_bytes(foreign_sentinel_content)
        s3 = make_patch_flags([[50, "77778888"]])
        m3 = arena.fresh_manifest_dir("third_collision_case")
        p3 = arena.plan(s3)
        a3 = arena.apply(s3, provided_plan=p3, manifest_dir=m3, extra_apply_flags=["--backup-dir", str(fixed_collision_dir)])
        assert a3["rc"] == 0
        chosen_b3 = Path(a3["body"]["original_backup_resolved_path"])
        assert chosen_b3.resolve() != existing_foreign_file.resolve()
        assert sha_hex_file(chosen_b3) == pre_sha_clean_now
        assert existing_foreign_file.read_bytes() == foreign_sentinel_content, "Divergent pre-existing back-up filename was overwritten"


def test_26_verify_detects_post_apply_target_change_and_backup_change_exactly():
    modify_cmd_flag_spec = make_patch_flags([[64, "deadbeef"], [512, "11223344"]])
    with SandboxArena() as arena:
        clean_p = arena.plan(modify_cmd_flag_spec)
        clean_ap = arena.apply(modify_cmd_flag_spec, provided_plan=clean_p)
        assert clean_ap["rc"] == 0
        applies_receipt_path = clean_ap["body"]["receipt_path"]
        pristine_target_post_bytes = arena.target.read_bytes()
        damaged_target_blob = pristine_target_post_bytes[:-1] + bytes([pristine_target_post_bytes[-1] ^ 1])
        arena.target.write_bytes(damaged_target_blob)
        rc_t_bad, body_t_bad = arena.verify(applies_receipt_path)
        assert rc_t_bad == 1 and body_t_bad["status"] == "fail"
        assert "current_sha256_mismatch" in body_t_bad["reasons"], body_t_bad
        arena.target.write_bytes(pristine_target_post_bytes)
        rc_clean_again, body_clean_again = arena.verify(applies_receipt_path)
        assert rc_clean_again == 0 and body_clean_again["status"] == "pass"
        backup_file_local = Path(clean_ap["body"]["original_backup_resolved_path"])
        pristine_backup_bytes_kept = backup_file_local.read_bytes()
        broken_backup_bytes = pristine_backup_bytes_kept[:-3] + bytes([pristine_backup_bytes_kept[-3] ^ 0x7F]) + pristine_backup_bytes_kept[-2:]
        backup_file_local.write_bytes(broken_backup_bytes)
        rc_b_bad, body_b_bad = arena.verify(applies_receipt_path)
        assert rc_b_bad == 1 and body_b_bad["status"] == "fail"
        assert "backup_sha256_mismatch" in body_b_bad["reasons"]
        backup_file_local.write_bytes(pristine_backup_bytes_kept)
        assert arena.verify(applies_receipt_path)[0] == 0


def test_27_verify_detects_receipt_payload_and_status_tamper_via_payload_sha256():
    clean_flags_v = make_patch_flags([[120, "babe1234dead"]])
    with SandboxArena() as arena:
        p_loc = arena.plan(clean_flags_v)
        a_loc = arena.apply(clean_flags_v, provided_plan=p_loc)
        assert a_loc["rc"] == 0
        manifest_json_file = Path(a_loc["body"]["receipt_path"])
        exact_good_bytes = manifest_json_file.read_bytes()
        edited_doc = json.loads(exact_good_bytes.decode("utf-8"))
        edited_doc["status"] = "forged_invalid_status_item"
        manifest_json_file.write_text(json.dumps(edited_doc, separators=(",", ":")), encoding="utf-8")
        rc_hash_bad1, obj_hash_bad1 = arena.verify(manifest_json_file)
        assert rc_hash_bad1 == 1 and obj_hash_bad1["status"] == "fail"
        assert "receipt_payload_hash_mismatch" in obj_hash_bad1["reasons"]
        assert "receipt_payload_hash_mismatch" in obj_hash_bad1["failure_hashes"]
        edited_doc_second = json.loads(exact_good_bytes.decode("utf-8"))
        edited_doc_second["receipt_payload_sha256"] = "0" * 64
        manifest_json_file.write_text(json.dumps(edited_doc_second, sort_keys=True, indent=1), encoding="utf-8")
        rc_hash_bad2, obj_hash_bad2 = arena.verify(manifest_json_file)
        assert rc_hash_bad2 == 1 and obj_hash_bad2["status"] == "fail"
        assert "receipt_payload_hash_mismatch" in obj_hash_bad2["reasons"]
        manifest_json_file.write_bytes(exact_good_bytes)
        assert arena.verify(manifest_json_file)[0] == 0


def test_28_verify_malformed_or_wrong_shape_json_manifests_exit2_clean_stderr():
    with SandboxArena() as arena:
        malformed_path = arena.base / "truncated_or_broken_json.json"
        malformed_path.write_bytes(b'{"schema":1,"status":"unterminated_string')
        r_jbad = run_tool_cli(["verify", "--manifest", str(malformed_path)], arena.cwd)
        assert r_jbad["rc"] == 2 and r_jbad["obj"]["status"] == "error"
        assert r_jbad["stderr"] == b"" and r_jbad["nlines"] == 1
        root_list_file = arena.base / "list_root_manifest.json"
        root_list_file.write_text("[]", encoding="utf-8")
        r_root_list = run_tool_cli(["verify", "--manifest", str(root_list_file)], arena.cwd)
        assert r_root_list["rc"] == 2 and r_root_list["obj"]["status"] == "error"
        vacant_directory = arena.base / "no_transaction_in_this_folder"
        vacant_directory.mkdir(parents=True, exist_ok=True)
        r_vacant = run_tool_cli(["verify", "--manifest", str(vacant_directory)], arena.cwd)
        assert r_vacant["rc"] == 2 and r_vacant["obj"]["status"] == "error"


def test_29_tampered_transaction_target_path_cannot_redirect_rollback_or_verify():
    tamper_spec_flags = make_patch_flags([[80, "90909090eef0"], [400, "cafe1234"]])
    with SandboxArena() as arena:
        tp_local = arena.plan(tamper_spec_flags)
        ta_local = arena.apply(tamper_spec_flags, provided_plan=tp_local)
        assert ta_local["rc"] == 0
        after_patched_sha_exact = sha_hex_file(arena.target)
        victim_innocent_file = arena.base / "unrelated_victim_nearby.bin"
        victim_exact_payload = b"UNRELATED_VICTIM_MUST_NEVER_BE_MODIFIED_" + b"K" * 512
        victim_innocent_file.write_bytes(victim_exact_payload)
        txn_original_text_file = Path(ta_local["body"]["last_patch_transaction_path"])
        parsed_txn_obj = json.loads(txn_original_text_file.read_text(encoding="utf-8"))
        parsed_txn_obj["target_resolved_path"] = str(victim_innocent_file.resolve())
        txn_original_text_file.write_text(json.dumps(parsed_txn_obj, separators=(",", ":")), encoding="utf-8")
        dirty_txn_disk_bytes = txn_original_text_file.read_bytes()
        bad_rollback_r = run_tool_cli(["rollback", "--base-dir", str(arena.base), "--manifest", str(txn_original_text_file)], arena.cwd)
        assert bad_rollback_r["rc"] == 1 and bad_rollback_r["obj"]["status"] == "fail", bad_rollback_r["text"][:300]
        assert bad_rollback_r["stderr"] == b""
        assert sha_hex_file(arena.target) == after_patched_sha_exact, "Tampered rollback overwrote patched transaction target"
        assert victim_innocent_file.read_bytes() == victim_exact_payload, "Tampered rollback redirected restore into victim file"
        assert txn_original_text_file.read_bytes() == dirty_txn_disk_bytes
        immutable_root_receipt_file = Path(ta_local["body"]["receipt_path"])
        edited_root_doc_json = json.loads(immutable_root_receipt_file.read_text(encoding="utf-8"))
        edited_root_doc_json["target_resolved_path"] = str(victim_innocent_file.resolve())
        immutable_root_receipt_file.write_text(json.dumps(edited_root_doc_json), encoding="utf-8")
        r_verify_redirect_bad, b_verify_redirect_bad = arena.verify(immutable_root_receipt_file)
        assert r_verify_redirect_bad == 1 and b_verify_redirect_bad["status"] == "fail"
        assert "receipt_payload_hash_mismatch" in b_verify_redirect_bad["reasons"]
        assert victim_innocent_file.read_bytes() == victim_exact_payload


def test_30_staged_mode_bits_preserved_and_post_restored_exact_octal():
    perm_spec_flags = make_patch_flags([[77, "0102030405060708090a"]])
    with SandboxArena() as arena:
        target_os_mode = 0o640
        try:
            os.chmod(str(arena.target), target_os_mode)
        except OSError as chmod_exc_safe_case:
            target_os_mode = None
            chmod_error_note_test = str(chmod_exc_safe_case)
        actual_mode_before_patch = stat.S_IMODE(arena.target.stat().st_mode)
        p_for_mode = arena.plan(perm_spec_flags)
        a_for_mode = arena.apply(perm_spec_flags, provided_plan=p_for_mode)
        assert a_for_mode["rc"] == 0
        mode_after_apply_target = stat.S_IMODE(arena.target.stat().st_mode)
        assert mode_after_apply_target == actual_mode_before_patch, "After patchunexpected file permission mode octal changed"
        last_tx_file_text = a_for_mode["body"]["last_patch_transaction_path"]
        rb_mode_ok = run_tool_cli(["rollback", "--base-dir", str(arena.base), "--manifest", last_tx_file_text], arena.cwd)
        assert rb_mode_ok["rc"] == 0 and rb_mode_ok["obj"]["status"] == "pass"
        mode_after_rollback_target = stat.S_IMODE(arena.target.stat().st_mode)
        assert sha_hex_file(arena.target) == p_for_mode["base_sha256"]
        assert mode_after_rollback_target == actual_mode_before_patch, "Rollback altered original target mode bits"
    return "test_30_done"


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong), ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t), ("q1", ctypes.c_size_t), ("q2", ctypes.c_size_t),
                ("q3", ctypes.c_size_t), ("q4", ctypes.c_size_t), ("q5", ctypes.c_size_t), ("q6", ctypes.c_size_t)]


def run_subprocess_with_peak_workingset(args_list, cwd_dir, timeout_s=60.0):
    env_child = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    cflags = int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) if os.name == "nt" else 0
    with tempfile.TemporaryDirectory() as log_dir:
        opath = Path(log_dir) / "child_stdout.bin"
        epath = Path(log_dir) / "child_stderr.bin"
        with open(str(opath), "wb") as out_fh, open(str(epath), "wb") as err_fh:
            proc = subprocess.Popen(list(args_list), cwd=str(cwd_dir), stdin=subprocess.DEVNULL,
                                    stdout=out_fh, stderr=err_fh, env=env_child, shell=False, creationflags=cflags)
            proc.wait(timeout=timeout_s)
        out_data = opath.read_bytes()
        err_data = epath.read_bytes()
        nonblank = [one_line for one_line in decode_console(out_data).splitlines() if one_line.strip()]
        parsed = json.loads(nonblank[-1]) if nonblank else {}
        peak_bytes_local = 0
        if os.name == "nt":
            psapi_dll = ctypes.WinDLL("psapi")
            getter = psapi_dll.GetProcessMemoryInfo
            getter.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
            getter.restype = ctypes.c_int
            counters_box = _ProcessMemoryCounters(cb=ctypes.sizeof(_ProcessMemoryCounters), PageFaultCount=0)
            call_ok = getter(ctypes.c_void_p(int(proc._handle)), ctypes.byref(counters_box), ctypes.sizeof(counters_box))
            assert call_ok == 1, "GetProcessMemoryInfo on spawned child process handle failed"
            peak_bytes_local = int(counters_box.PeakWorkingSetSize)
        return int(proc.returncode), parsed, err_data, peak_bytes_local


def test_31_transaction_receipt_required_schema_and_self_hashing_fields_exact():
    formal_flags_req = make_patch_flags([[33, "cafebabe"], [888, "decaf000"]])
    with SandboxArena() as arena:
        p_req = arena.plan(formal_flags_req)
        a_req = arena.apply(formal_flags_req, provided_plan=p_req)
        assert a_req["rc"] == 0
        tx_file_on_disk = Path(a_req["body"]["last_patch_transaction_path"])
        receipt_saved_path = Path(a_req["body"]["receipt_path"])
        assert tx_file_on_disk.is_file() and receipt_saved_path.is_file()
        for checked_art in (tx_file_on_disk, receipt_saved_path):
            doc_parsed_form = json.loads(checked_art.read_text(encoding="utf-8"))
            required_named_fields = ("transaction_id", "target_resolved_path", "original_backup_resolved_path",
                                     "before_sha256", "after_sha256", "expected_size_before",
                                     "size_after", "receipt_payload_sha256", "status", "kind", "patches")
            for field_name_check in required_named_fields:
                assert field_name_check in doc_parsed_form, "Missing canonical receipt key " + field_name_check + " in " + checked_art.name
            assert doc_parsed_form["status"] == "pass"
            assert doc_parsed_form["expected_size_before"] == len(arena.original)
            assert doc_parsed_form["size_after"] == len(arena.original)
            assert doc_parsed_form["after_sha256"] == p_req["expected_after_sha256"]
            assert doc_parsed_form["before_sha256"] == p_req["base_sha256"]
            for field_sha_name in ("transaction_id", "before_sha256", "after_sha256", "receipt_payload_sha256"):
                val_hex_text = str(doc_parsed_form[field_sha_name]).lower()
                assert len(val_hex_text) == 64 and set(val_hex_text).issubset(set("0123456789abcdef"))
            assert MOD.self_hash_valid(doc_parsed_form)
            stripped_keys = dict(doc_parsed_form)
            del stripped_keys["receipt_payload_sha256"]
            assert sha_hex_bytes(MOD.canonical_json_bytes(stripped_keys)) == doc_parsed_form["receipt_payload_sha256"]


def test_32_sixty_four_mib_streaming_tracemalloc_and_workingset_and_independent_oracle():
    total_bytes_64 = 64 * 1024 * 1024
    rng_fixture_writer = random.Random(20271231)
    pair_a_start = (0, bytes.fromhex("deadbeef01020304"))
    pair_b_mid = (33554437, bytes.fromhex("a1b2c3d4e5"))
    pair_c_end = (total_bytes_64 - 11, bytes.fromhex("0102030405060708090a0b"))
    input_order_pairs = [pair_c_end, pair_a_start, pair_b_mid]
    patch_arg_strings_in_input_order = [
        str(offset_part) + ":" + bytes_part.hex() for offset_part, bytes_part in input_order_pairs
    ]
    patch_cli_flags = []
    for chip_only in patch_arg_strings_in_input_order:
        patch_cli_flags.extend(["--patch", chip_only])
    with SandboxArena() as arena:
        huge_target_path = arena.base / "huge_64mib_payload_target.bin"
        with open(str(huge_target_path), "wb") as stream_target_out:
            for _write_chunk_number in range(1024):
                stream_target_out.write(rng_fixture_writer.randbytes(65536))
        assert huge_target_path.stat().st_size == total_bytes_64
        base_sha_before_big = sha_hex_file(huge_target_path)
        m_folder_subprocess = arena.fresh_manifest_dir("huge_subprocess_manifest")
        m_folder_direct_core = arena.fresh_manifest_dir("huge_direct_core_manifest")
        shared_64m_backup_directory = arena.base / "shared_64m_backup_pool_pure"
        base_path_flags = ["--base-dir", str(arena.base), "--target", str(huge_target_path)]
        plan_result_verbose_cli = run_tool_cli(["plan"] + base_path_flags + patch_cli_flags, arena.cwd)
        assert plan_result_verbose_cli["rc"] == 0 and plan_result_verbose_cli["stderr"] == b""
        p64_doc = plan_result_verbose_cli["obj"]
        assert p64_doc["base_sha256"] == base_sha_before_big
        p64_order_telemetry_got = [row_d["input_index"] for row_d in p64_doc["patches"]]
        assert p64_order_telemetry_got == [1, 2, 0]
        size_gates_cli_appended = ["--expect-sha256", p64_doc["base_sha256"], "--expect-after-sha256", p64_doc["expected_after_sha256"],
                                  "--plan-sha256", p64_doc["plan_sha256"], "--manifest-dir", str(m_folder_subprocess),
                                  "--backup-dir", str(shared_64m_backup_directory)]
        apply_child_full_command = [sys.executable, "-B", "-S", str(TOOL_PATH), "apply"] + base_path_flags + patch_cli_flags + size_gates_cli_appended
        rc_sub_ap, obj_sub_ap, err_sub_ap, peak_wss_child_bytes = run_subprocess_with_peak_workingset(apply_child_full_command, arena.cwd, timeout_s=90.0)
        assert rc_sub_ap == 0 and obj_sub_ap.get("status") == "pass", str(obj_sub_ap)[:400]
        assert err_sub_ap == b""
        assert sha_hex_file(huge_target_path) == p64_doc["expected_after_sha256"]
        if os.name == "nt":
            assert peak_wss_child_bytes > 0 and peak_wss_child_bytes < 32 * 1024 * 1024, "64 MiB child PeakWorkingSet exceeded 32 MiB cap: " + str(peak_wss_child_bytes)
        clean_middle_rollback = run_tool_cli(["rollback", "--base-dir", str(arena.base), "--manifest", obj_sub_ap["last_patch_transaction_path"]], arena.cwd)
        assert clean_middle_rollback["rc"] == 0 and clean_middle_rollback["obj"]["status"] == "pass"
        assert sha_hex_file(huge_target_path) == base_sha_before_big
        direct_core_options = {
            "base_dir": str(arena.base), "target": str(huge_target_path), "patch": list(patch_arg_strings_in_input_order),
            "expect_sha256": p64_doc["base_sha256"], "expect_after_sha256": p64_doc["expected_after_sha256"],
            "plan_sha256": p64_doc["plan_sha256"], "manifest_dir": str(m_folder_direct_core),
            "backup_dir": str(shared_64m_backup_directory),
        }
        peak_py_bytes_local = 0
        tracemalloc.start()
        try:
            rc_core_mem, b_core_mem = MOD.apply_transaction(direct_core_options)
            peak_py_bytes_local = int(tracemalloc.get_traced_memory()[1])
        finally:
            tracemalloc.stop()
        assert rc_core_mem == 0 and b_core_mem["status"] == "pass"
        assert peak_py_bytes_local < 32 * 1024 * 1024, "64 MiB tracemalloc peak exceeded 32 MiB cap: " + str(peak_py_bytes_local)
        reference_stream_sha_value = cross_stream_expected_sha(Path(b_core_mem["original_backup_resolved_path"]), total_bytes_64, input_order_pairs)
        disk_stream_sha_after_64m = sha_hex_file(huge_target_path)
        assert huge_target_path.stat().st_size == total_bytes_64
        assert plan_expected_after_value_check(p64_doc, disk_stream_sha_after_64m, reference_stream_sha_value)
        assert b_core_mem["after_sha256"] == reference_stream_sha_value
        assert arena.verify(b_core_mem["receipt_path"])[0] == 0


def plan_expected_after_value_check(plan_doc_value, disk_sha_actual, reference_sha_expected):
    expected_from_plan = str(plan_doc_value.get("expected_after_sha256", ""))
    return bool(disk_sha_actual) and disk_sha_actual == expected_from_plan and reference_sha_expected == disk_sha_actual


# --- TEST_SUITE_FIXED_INSERT_ANCHOR ---


def handle_repatch_test_cli_arguments() -> None:
    raw_tail_args_p = list(sys.argv[1:])
    if len(raw_tail_args_p) == 0:
        return None
    if raw_tail_args_p in (["-h"], ["--help"]):
        sys.stdout.write("usage: Test-RePatchBin.py [--help]\n\nRuns deterministic functional test suites (32 cases) on own temporary sandboxes when run without options.\n")
        sys.stdout.flush()
        raise SystemExit(0)
    error_body_p = {"status": "error", "ok": False, "error_code": "unsupported_test_suite_cli_arguments",
                    "message": "Run test suite without options; use --help for usage.", "error_type": "ToolInputError",
                    "exit_code": 2, "received_argument_count": len(raw_tail_args_p)}
    sys.stdout.write(json.dumps(error_body_p, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    raise SystemExit(2)


def run_all_tests_entry():
    handle_repatch_test_cli_arguments()
    import traceback
    test_names_found = sorted(name_item for name_item in list(globals().keys()) if name_item.startswith("test_") and callable(globals()[name_item]))
    failure_case_records = []
    passed_cases_counter = 0
    suite_start_timestamp = time.monotonic()
    for test_function_name in test_names_found:
        try:
            ignored_test_return = globals()[test_function_name]()
            passed_cases_counter = passed_cases_counter + 1
        except Exception as caught_test_exception:
            formatted_trace_text = traceback.format_exc()
            failure_lines = formatted_trace_text.splitlines()
            concise_summary_frame = failure_lines[-1] if failure_lines else str(caught_test_exception)
            failure_case_records.append({
                "name": test_function_name,
                "error_type": type(caught_test_exception).__name__,
                "message": str(caught_test_exception)[:300],
                "last_message": concise_summary_frame[:300],
            })
            sys.stderr.write("=== FAILED CASE %s ===\n%s\n" % (test_function_name, formatted_trace_text))
            sys.stderr.flush()
    failed_cases_number = len(failure_case_records)
    suite_status_word = "pass"
    if failed_cases_number > 0:
        suite_status_word = "fail"
    total_executed = len(test_names_found)
    exact_success_condition = (failed_cases_number == 0 and total_executed == 32)
    summary_obj_output = {
        "status": suite_status_word if exact_success_condition else "fail",
        "ok": bool(exact_success_condition),
        "count": total_executed,
        "passed": passed_cases_counter,
        "failed": failed_cases_number,
        "skipped": 0,
        "testsRun": total_executed,
        "duration_s": round(time.monotonic() - suite_start_timestamp, 3),
        "tests": test_names_found,
        "failures": failure_case_records,
    }
    print(json.dumps(summary_obj_output, sort_keys=True, separators=(",", ":")), flush=True)
    if overall_success_result(summary_obj_output, total_executed):
        return 0
    return 1


def overall_success_result(summary_dict, total_items):
    return summary_dict["failed"] == 0 and summary_dict["passed"] == total_items and total_items >= 24


if __name__ == "__main__":
    sys.exit(run_all_tests_entry())
