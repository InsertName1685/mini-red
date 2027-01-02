#!/usr/bin/env python3
"""Deterministic offline tests (pure stdlib + optional Capstone E2E + CLI subprocess) for ReBranchConsensus."""
from __future__ import annotations

import itertools
import json
import mmap
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

import ReBranchConsensus as rbc


def has_capstone() -> bool:
    try:
        rbc._cs_deps()
        return True
    except RuntimeError:
        return False


def test_decoder_and_eflags_truth() -> str:
    assert rbc.decode_jcc(b"\x74\x05", 0x1000) == ("je", 4, 2, 0x1007)
    assert rbc.decode_jcc(bytes.fromhex("0f84e0000000"), 0x1000) == ("je", 4, 6, 0x10E6)
    assert rbc.decode_jcc(b"\x72\x08", 0x2000) == ("jb", 2, 2, 0x200A)
    assert rbc.decode_jcc(b"\x75\xf9", 0x2007) == ("jne", 5, 2, 0x2002), "signed negative rel8 must branch backwards"

    # Explicit consumer-facing traps (catch sloppy ZF-only approximations of jbe/jle/jg and shift precedence bugs):
    CF1, ZF1, SF1, OF1, PF1 = 0x1, 0x40, 0x80, 0x800, 0x4
    assert rbc.jcc_truth(6, CF1), "jbe must be true when CF=1,ZF=0"
    assert rbc.jcc_truth(6, ZF1), "jbe must be true when CF=0,ZF=1"
    assert not rbc.jcc_truth(6, 0), "jbe must be false when CF=0,ZF=0"
    assert rbc.jcc_truth(14, SF1), "jle must be true when SF=1,OF=0 even with ZF=0"
    assert not rbc.jcc_truth(14, SF1 | OF1), "jle must be false when SF==OF and ZF=0"
    assert rbc.jcc_truth(15, 0) and not rbc.jcc_truth(15, ZF1) and not rbc.jcc_truth(15, SF1), "jg requires ZF=0 AND SF==OF (flags=0 has ZF=0,SF=OF hence true; ZF1 is false, SF1!=OF is false)"

    known_mask_bits = 0x1 | 0x4 | 0x40 | 0x80 | 0x800
    for cf, pf, zf, sf, of in itertools.product([False, True], repeat=5):
        base = int(cf) * 1 + int(pf) * 4 + int(zf) * 64 + int(sf) * 128 + int(of) * 2048
        for noise in (0, 0x100, 0x4000, 0x11220000):
            flags = base | (noise & ~known_mask_bits)
            for nib in range(16):
                want = rbc.jcc_truth(nib, flags)
                got = rbc.eval_bool_expr_on_flags(rbc.BLOOD_JCC_EXPRS[nib], flags)
                assert got == want, f"nib={nib} flags={flags:#x}: Blood expression mismatch expected={want} got={got}"

    helper = rbc.blood_helper_lines()
    for line in helper:
        assert "} return " not in line, f"Blood newline-separated statement violation: {line}"
    assert sum(x.count("{") for x in helper) == sum(x.count("}") for x in helper) == 33  # fn(1) + 16 outer nib(if) + 16 inner if = 33

    rule = rbc.format_blood_rule(0x7DA3CE, 2, 4, 0x7DA3D4)
    assert rule == "  if rva == 0x7da3ce { if jcc_take(4, flags) != 0 { return host + 0x7da3d4 } else { return rip + 2 } }"
    return "JCC_decode_signed_rel8_jbe_jle_jg_trap_cases_full_32x4x16_Blood_truth_and_grammar_pass"


def test_masked_regex_and_edge_inputs() -> str:
    # Empty slice rejection:
    for bad_pre, bad_post in (([], [(b"\x90", set())]), ([(b"\x90", set())], [])):
        try:
            rbc.build_sibling_pattern(bad_pre, bad_post)
            raise AssertionError("expected ValueError for empty pre/post pattern slices")
        except ValueError:
            pass

    # Exact vs wildcard positions: non-wildcarded test immediate `0x7f` and ModRM must NOT wildcard, RIP disp32 must wildcard.
    pattern = rbc.build_sibling_pattern(
        [(bytes.fromhex("40f6c67f"), set())],  # `test sil,0x7f` (4B, exact including imm 0x7f)
        [(b"\x48\x8b\x05\x00\x00\x00\x00", {3, 4, 5, 6})],  # `mov rax,[rip+disp32]` masked disp
    )
    short_jcc_branch = b"\x74\x20"
    near_jcc_branch = bytes.fromhex("0f8490120000")
    for br in (short_jcc_branch, near_jcc_branch):
        good = bytes.fromhex("40f6c67f") + br + b"\x48\x8b\x05" + bytes.fromhex("deadbeaf")
        m = rbc.re.search(pattern, good, flags=rbc.re.DOTALL)
        assert m is not None
        assert m.span("br") == (4, 4 + len(br))
    bad_imm = bytes.fromhex("40f6c67b") + short_jcc_branch + b"\x48\x8b\x05\x01\x02\x03\x04"
    assert rbc.re.search(pattern, bad_imm, flags=rbc.re.DOTALL) is None, "flag/test immediate 0x7f must stay exact"
    int3_fake = bytes.fromhex("40f6c67f") + b"\xcc\xcc" + b"\x48\x8b\x05\x01\x02\x03\x04"
    assert rbc.re.search(pattern, int3_fake, flags=rbc.re.DOTALL) is None, "Jcc group must never accept CC runs"
    return "masked_regex_struct_flag_imm_exactness_RIP_wildcards_JCC_enc_only_and_empty_input_guards_pass"


def test_capstone_mask_and_e2e_consensus() -> str:
    if not has_capstone():
        return "skipped_no_capstone_runtime"

    cs, consts = rbc._cs_deps()
    ins_test_rip = next(cs.disasm(bytes.fromhex("44383578123400"), 0x1000, count=1))
    b, wc = rbc.instruction_mask_info(ins_test_rip, consts)
    assert b[0:3] == bytes.fromhex("443835") and not (set(range(3)) & wc)
    assert {3, 4, 5, 6}.issubset(wc), f"RIP disp32 bytes must be wildcarded: {wc}"

    ins_test_imm = next(cs.disasm(bytes.fromhex("40f6c67f"), 0x1000, count=1))
    _, wc_imm = rbc.instruction_mask_info(ins_test_imm, consts)
    assert wc_imm == set(), f"`test sil,0x7f` immediate mask must not be wildcarded: {wc_imm}"

    cases = [
        (0x1000, 2),
        (0x8000, 2),
        (0x7DA000, 6),  # non-0x1000 origin catching prepended-file-offset vs RVA math confusion
        (0x5550, 6),    # non-page-aligned byte0 RVA catching page-rounded assumptions
    ]
    for byte0_rva, cc_len in cases:
        blob, s_rva, expected_target = rbc.build_synthetic_family_fixture(
            byte0_rva=byte0_rva, cc_len=cc_len, mixed_decoys=0)
        res = rbc.analyze_site(blob, byte0_rva, s_rva, cc_len, min_count=5, min_agree_widths=2)
        assert res["verdict"] == "PROVEN_UNANIMOUS_SAME_SIZE", res
        br = res["branch_rule"]
        assert br is not None and br["mnemonic"] == "je" and br["jcc_nib"] == 4, br
        assert int(br["taken_target_rva"], 16) == expected_target, res
        assert expected_target == s_rva + cc_len + 13  # indigenous body byte distance ground truth

    # Ambiguous `je` vs `jne` mix on otherwise equivalent contexts must NOT be promoted:
    for cc_len in (2, 6):
        mblob, ms_rva, _ = rbc.build_synthetic_family_fixture(byte0_rva=0x73000, cc_len=cc_len, mixed_decoys=3)
        mres = rbc.analyze_site(mblob, 0x73000, ms_rva, cc_len, min_count=2, min_agree_widths=2)
        assert mres["verdict"] != "PROVEN_UNANIMOUS_SAME_SIZE", mres
        assert mres["branch_rule"] is None, mres
    return f"Capstone_E2E_{len(cases)}_coordinate_origin_cases_and_{2}_ambiguous_JCC_mix_refusals_pass"


def test_cli_subprocess_surface() -> str:
    if not has_capstone():
        return "skipped_no_capstone_runtime"
    byte0_rva = 0x64000  # non-default byte0-rva passed as CLI string hex tests parse_int_auto
    cc_len = 6
    blob, s_rva, expected_target = rbc.build_synthetic_family_fixture(
        byte0_rva=byte0_rva, cc_len=cc_len, mixed_decoys=0)
    mblob, mixed_site, _ = rbc.build_synthetic_family_fixture(
        byte0_rva=byte0_rva, cc_len=2, mixed_decoys=3)

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    with tempfile.TemporaryDirectory() as td:
        path_q = Path(td) / "clean_text.bin"
        path_q.write_bytes(blob)
        completed = subprocess.run(
            [sys.executable, "-B", str(TOOLS / "ReBranchConsensus.py"),
             "--clean-text", str(path_q), "--byte0-rva", hex(byte0_rva),
             "--sites", f"{hex(s_rva)}:{cc_len}", "--min-count", "5", "--emit-blood"],
            capture_output=True, text=True, timeout=30, env=env,
        )
        assert completed.returncode == 0, (completed.returncode, completed.stdout[-500:], completed.stderr[-500:])
        json_lines = [ln for ln in completed.stdout.splitlines() if ln.startswith('{"rva"')]
        assert len(json_lines) == 1, completed.stdout
        row = json.loads(json_lines[0])
        assert row["byte0_rva"] == hex(byte0_rva) and isinstance(row["branch_rule_summary"], dict), row
        out_low_taken = int(row["branch_rule_summary"]["taken_target_rva"], 16)
        assert out_low_taken == expected_target
        r_begin = completed.stdout.index("<<BLOOD_RULES_BEGIN>>")
        r_end = completed.stdout.index("<<BLOOD_RULES_END>>")
        rule_stream = "\n".join(s for s in completed.stdout[r_begin + len("<<BLOOD_RULES_BEGIN>>"):r_end].splitlines() if s.strip())
        expected_line = rbc.format_blood_rule(s_rva, cc_len, 4, expected_target).strip()
        assert rule_stream.strip() == expected_line, (rule_stream, expected_line)

        # Mixed ambiguous site must not emit any `if rva ==` line in --emit-blood block:
        mb_path = Path(td) / "mixed_clean.bin"
        mb_path.write_bytes(mblob)
        cm = subprocess.run(
            [sys.executable, "-B", str(TOOLS / "ReBranchConsensus.py"),
             "--clean-text", str(mb_path), "--sites", f"{hex(mixed_site)}:2", "--min-count", "2", "--emit-blood"],
            capture_output=True, text=True, timeout=30, env=env,
        )
        assert cm.returncode == 0, cm.stderr
        rb0 = cm.stdout[cm.stdout.index("<<BLOOD_RULES_BEGIN>>"):cm.stdout.index("<<BLOOD_RULES_END>>")]
        assert "if rva ==" not in rb0, "ambiguous site produced emitted Blood hook rule!"
        # Also confirm jcc_take helper was emitted and only in helper block, non-empty:
        hb0 = cm.stdout[cm.stdout.index("<<BLOOD_HELPER_BEGIN>>"):cm.stdout.index("<<BLOOD_HELPER_END>>")]
        assert "fn jcc_take(" in hb0

        # Missing sites argument -> argparse error exit code 2 (rough CLI validation rather than silent empty run):
        bad = subprocess.run([sys.executable, "-B", str(TOOLS / "ReBranchConsensus.py"), "--clean-text", str(path_q)],
                             capture_output=True, text=True, timeout=15, env=env)
        assert bad.returncode == 2 and "usage" in bad.stderr.lower()
    return "CLI_json_and_Blood_rule_exact_match_mixed_no_rule_disabled_grammar_argparse_exit_codes_pass"


def test_post_layout_index_mode() -> str:
    if not has_capstone():
        return "skipped_no_capstone_runtime"
    for cc_len in (2, 6):
        for byte0_rva in (0x5000, 0x29CA0):
            blob, s_rva, expected_t = rbc.build_synthetic_family_fixture(
                byte0_rva=byte0_rva, cc_len=cc_len, mixed_decoys=0)
            res = rbc.analyze_post_layout_index(blob, byte0_rva, s_rva, cc_len, min_count=3, min_agree_widths=2)
            assert res["verdict"] == "PROVEN_POST_LAYOUT_INDEX", res
            br = res["branch_rule"]
            assert br is not None and br["jcc_nib"] == 4 and br["mnemonic"] == "je", br
            assert int(br["taken_target_rva"], 16) == expected_t, (hex(expected_t), res)
            assert br.get("recovery_mode") == "post_layout_index_instruction_anchor", br
            assert br["blood_rule"] == rbc.format_blood_rule(s_rva, cc_len, 4, expected_t)

        # Mixed opposing `je`/`jne` polarity on common layout must be refused and never produce a hook rule:
        mblob, ms_rva, _ = rbc.build_synthetic_family_fixture(
            byte0_rva=0x44100, cc_len=cc_len, mixed_decoys=3)
        mres = rbc.analyze_post_layout_index(mblob, 0x44100, ms_rva, cc_len, min_count=2, min_agree_widths=2)
        assert mres["verdict"] != "PROVEN_POST_LAYOUT_INDEX" and mres["branch_rule"] is None, mres

    # Input validation on servant gate parameters:
    try:
        rbc.analyze_post_layout_index(b"", 0x1000, 0x2000, 2, min_count=0)
        raise AssertionError("expected ValueError for min_count <= 0")
    except ValueError:
        pass
    return "Post_layout_index_landmark_2_modes_position_transfer_truth_and_mixed_refusal_pass"


def test_anchored_candidate_span_parity() -> str:
    """Parity of anchored candidate-span generator vs filtered `re.finditer` `(ms, me)` spans.

    Exercises standalone cache-less, shared-cache, and explicit pre-tail shared-anchor modes on
    overlapping cross-width Jcc chains, periodic anchors, boundary truncations, wildcards, and mmap.
    """
    def ref_spans(buf, pre_parts, post_parts, cc_len):
        pat = rbc.build_sibling_pattern(pre_parts, post_parts)
        return [
            m.span("br")
            for m in rbc.re.finditer(pat, buf, flags=rbc.re.DOTALL)
            if (m.span("br")[1] - m.span("br")[0]) == cc_len
        ]

    def check_one(buf, pre_parts, post_parts, cc_len, tail_k):
        want = ref_spans(buf, pre_parts, post_parts, cc_len)
        got_plain = list(rbc._iter_sibling_br_spans(buf, pre_parts, post_parts, cc_len))
        assert got_plain == want, ("plain", cc_len, got_plain[:8], want[:8])
        shared_cache = {}
        got_cached = list(rbc._iter_sibling_br_spans(buf, pre_parts, post_parts, cc_len, cache=shared_cache))
        assert got_cached == want, ("cache", cc_len, got_cached[:8], want[:8])
        tail_anchor, tail_rel = rbc._pre_literal_anchor(pre_parts[-tail_k:])
        if tail_anchor is not None:
            got_shared = list(
                rbc._iter_sibling_br_spans(buf, pre_parts, post_parts, cc_len,
                                           cache=shared_cache, anchor_spec=(tail_anchor, tail_rel))
            )
            assert got_shared == want, ("shared_anchor", cc_len, got_shared[:8], want[:8])
        return len(want)

    pure_cases = 0

    # Cross-width suppression trap: original pattern matches 6-byte Jcc at offset 0 consuming to offset 8,
    # hiding an overlapping 2-byte-Jcc-structured match at start=3 (naive fixed-width finditer would emit it).
    trap_pre = [(b"\x41", set())]
    trap_post = [(b"\x42", set())]
    trap_buf = bytes.fromhex("410f844174424242")
    assert ref_spans(trap_buf, trap_pre, trap_post, 2) == []
    pure_cases += check_one(trap_buf, trap_pre, trap_post, 2, 1)
    pure_cases += check_one(trap_buf, trap_pre, trap_post, 6, 1)

    for non_jcc_cc in (0, 1, 3, 4, 5, 7, 8):
        want_empty = ref_spans(trap_buf, trap_pre, trap_post, non_jcc_cc)
        assert want_empty == []
        pure_cases += check_one(trap_buf, trap_pre, trap_post, non_jcc_cc, 1)

    # All-wildcard pre slice (literal anchor is None -> fallback search path):
    wild_pre = [(b"\x00\x00\x00", {0, 1, 2})]
    wild_post = [(b"\x89\x00", set())]
    wild_buf = (
        b"\x01\x02\x03" + b"\x75\x10" + b"\x89\x00"
        + b"\x5a" * 20
        + b"\xa1\xb2\xc3" + bytes([0x0F, 0x84, 1, 2, 3, 4]) + b"\x89\x00"
        + b"\x5a" * 20
        + b"\xfe\xdc\xba" + b"\x7f\x33" + b"\x89\x00"
    )
    wild_matches_2 = ref_spans(wild_buf, wild_pre, wild_post, 2)
    wild_matches_6 = ref_spans(wild_buf, wild_pre, wild_post, 6)
    assert len(wild_matches_2) >= 1 and len(wild_matches_6) >= 1
    pure_cases += check_one(wild_buf, wild_pre, wild_post, 2, 1)
    pure_cases += check_one(wild_buf, wild_pre, wild_post, 6, 1)

    def synth_parts(rng, n_min=1, n_max=5):
        n_ins = rng.randint(n_min, n_max)
        parts = []
        mode = rng.choice(("clean", "mixed_wild", "periodic", "short_runs"))
        for _ in range(n_ins):
            ins_len = rng.randint(2, 11)
            raw = bytearray(rng.randrange(256) for _ in range(ins_len))
            wild = set()
            if mode == "periodic":
                for i in range(ins_len):
                    raw[i] = rng.choice((0x41, 0x48, 0x90))
            for i in range(ins_len):
                if (mode == "mixed_wild" and rng.random() < 0.35) or (mode == "short_runs" and rng.random() < 0.45):
                    wild.add(i)
            if ins_len >= 7 and rng.random() < 0.4:
                # RIP-relative disp32-like four trailing wildcards:
                for i in range(ins_len - 4, ins_len):
                    wild.add(i)
            parts.append((bytes(raw), wild))
        return parts

    def materialize(parts, rng):
        out = bytearray()
        for seq, wild in parts:
            for idx, val in enumerate(seq):
                out.append(rng.randrange(256) if idx in wild else val)
        return out

    def random_jcc(rng, width):
        if width == 2:
            return bytes([rng.randint(0x70, 0x7F), rng.randrange(256)])
        return bytes([0x0F, rng.randint(0x80, 0x8F)]) + bytes(rng.randrange(256) for _ in range(4))

    # Crafted overlapping / periodic-anchor / tampered buffers at byte 0 and buffer tail bounds:
    with tempfile.TemporaryDirectory() as td:
        tpath = Path(td) / "craft.bin"
        for cc_len in (2, 6):
            for pre_n in (1, 2, 3):
                for periodic_kind in (0, 1, 2):
                    for post_n in (1, 3):
                        rng = random.Random(0x77AA + cc_len * 1000 + pre_n * 100 + post_n * 11 + periodic_kind)
                        pre_parts = synth_parts(rng, pre_n, pre_n)
                        if periodic_kind == 1:
                            # Self-overlapping periodic anchor bytes repeated everywhere:
                            pre_parts = [(b"\x41\x41", set()) for _ in range(pre_n)]
                        elif periodic_kind == 2:
                            # Partially wildcarded repeated 2-byte prefix leaving short runs:
                            pre_parts = [(b"\xaa\x55", {1}) for _ in range(pre_n)]
                        post_parts = synth_parts(rng, post_n, post_n)
                        pre_t = materialize(pre_parts, rng)
                        post_t = materialize(post_parts, rng)
                        raw_b = bytearray(pre_t + bytes([0x75, 0x22]) + post_t + pre_t + bytes([0x74, 0x01, 0x0F]))
                        for slot in range(12):
                            if slot % 3 == 0:
                                br = random_jcc(rng, 2)
                            elif slot % 3 == 1:
                                br = random_jcc(rng, 6)
                            else:
                                # Fake non-Jcc header (0xCC int3, 0x6F, or 0x0F with bad second opcode byte):
                                hdr = rng.choice((b"\xcc\xcc", b"\x0f\x9c\x01\x02", b"\x6f\x01"))
                                br = hdr
                            seg = bytearray(pre_t + br + post_t)
                            for _ in range(periodic_kind):
                                seg[rng.randrange(len(seg))] = rng.choice((0x0F, 0x84, 0x70, 0x7F, 0xCC, 0x41))
                            base = (slot % 3) + slot * max(1, len(seg) // 2)
                            end_need = base + len(seg)
                            if end_need > len(raw_b):
                                raw_b.extend(rng.randrange(256) for _ in range(end_need - len(raw_b)))
                            for j, bv in enumerate(seg):
                                raw_b[base + j] = bv
                        raw_b.extend(pre_t[-min(4, len(pre_t)):])

                        raw_b_val = bytes(raw_b)
                        for cc_probe in (2, 6):
                            pure_cases += check_one(raw_b_val, pre_parts, post_parts, cc_probe, min(2, pre_n))
                            non_jcc_cc = 5 if cc_probe == 2 else 3
                            pure_cases += check_one(raw_b_val, pre_parts, post_parts, non_jcc_cc, min(2, pre_n))
                        tpath.write_bytes(raw_b_val)
                        with open(tpath, "rb") as fh:
                            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
                            try:
                                for cc_probe in (2, 6):
                                    pure_cases += check_one(mm, pre_parts, post_parts, cc_probe, min(1, pre_n))
                            finally:
                                mm.close()
                        # Truncations right around the start/end boundaries:
                        cuts = itertools.chain(
                            range(1, min(len(raw_b_val), 12)),
                            range(max(1, len(raw_b_val) - 18), len(raw_b_val)),
                        )
                        for cut in cuts:
                            sub = raw_b_val[:cut]
                            for cc_probe in (2, 6):
                                pure_cases += check_one(sub, pre_parts, post_parts, cc_probe, min(2, pre_n))

        # Deterministic pseudo-random sweep across layouts, wildcards, overlaps and gaps:
        rng = random.Random(0xC0FFEE1234)
        for _trial in range(160):
            pre_parts = synth_parts(rng)
            post_parts = synth_parts(rng)
            target_cc = rng.choice((2, 2, 6, 6))
            anc_b, _rel = rbc._pre_literal_anchor(pre_parts)
            pre_seed_byte = pre_parts[0][0][0]
            noise_alphabet = [0x41, 0x48, 0x0F, 0x84, 0x74, 0xCC, pre_seed_byte]
            if anc_b:
                noise_alphabet.append(anc_b[0])
            blob = bytearray(rng.choice(noise_alphabet) for _ in range(rng.randint(0, 10)))
            last_end = 0
            for _clone in range(rng.randint(2, 12)):
                pre_c = materialize(pre_parts, rng)
                post_c = materialize(post_parts, rng)
                w = target_cc if rng.random() >= 0.28 else (6 if target_cc == 2 else 2)
                seg = bytearray(pre_c + random_jcc(rng, w) + post_c)
                if rng.random() < 0.35 and seg:
                    t_idx = rng.randrange(len(seg))
                    seg[t_idx] = rng.choice((0x0F, 0x84, 0x70, 0x7F, 0xCC, anc_b[0] if anc_b else 0x41, rng.randrange(256)))
                place_off = rng.choice((
                    last_end,
                    max(0, last_end - rng.randint(1, max(1, len(seg) - 1))),
                    last_end + rng.randint(1, 8),
                ))
                need_end = place_off + len(seg)
                if need_end > len(blob):
                    tail_n = need_end - len(blob)
                    if anc_b and rng.random() < 0.4:
                        blob.extend((bytes(anc_b) * (tail_n // len(anc_b) + 2))[:tail_n])
                    else:
                        blob.extend(rng.randrange(256) for _ in range(tail_n))
                for j, bv in enumerate(seg):
                    blob[place_off + j] = bv
                last_end = max(last_end, place_off + len(seg))
            blob.extend(rng.choice(noise_alphabet) for _ in range(rng.randint(0, 4)))
            bval = bytes(blob)
            for cc_probe in (target_cc, 2, 6, 5):
                pure_cases += check_one(bval, pre_parts, post_parts, cc_probe, rng.randint(1, min(3, len(pre_parts))))

        # Positive-match mmap consistency on real family fixture bytes (no Capstone needed):
        fam_bytes, _s_rva, _t_rva = rbc.build_synthetic_family_fixture(byte0_rva=0x1000, cc_len=6, mixed_decoys=2)
        tpath.write_bytes(fam_bytes)
        pre_parts_mm = [(b"\x48\x83", set())]
        post_parts_mm = [(b"\x48\x8b\x01", set())]
        with open(tpath, "rb") as fh:
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                for cc_probe in (2, 6):
                    want_mm = ref_spans(mm, pre_parts_mm, post_parts_mm, cc_probe)
                    got_mm = list(rbc._iter_sibling_br_spans(mm, pre_parts_mm, post_parts_mm, cc_probe))
                    got_mm_cached = list(rbc._iter_sibling_br_spans(mm, pre_parts_mm, post_parts_mm, cc_probe, cache={}))
                    assert got_mm == want_mm and got_mm_cached == want_mm
                    pure_cases += 1
            finally:
                mm.close()

    return f"anchored_br_span_exact_finditer_sequence_parity_{pure_cases}_cases_mixed_width_periodic_mmap_bounds_pass"


def main() -> int:
    tests = [test_decoder_and_eflags_truth(), test_masked_regex_and_edge_inputs(),
             test_capstone_mask_and_e2e_consensus(), test_cli_subprocess_surface(),
             test_post_layout_index_mode(), test_anchored_candidate_span_parity()]
    print(json.dumps({"status": "pass", "count": len(tests), "tests": tests}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
