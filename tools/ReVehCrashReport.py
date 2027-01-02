#!/usr/bin/env python3
"""Offline Blood VEH `replica.log` reader, decoder, 30-qword trap-stack assembly, and ASLR-independent A/B seam sequence diff.

Pure Python stdlib; never opens or alters any runner, VM, lease, or process. Designed for instrumented target Blood logs and
similar Blood VEH logs using prefix tags emitted by `log_hex` / `log_vals` (trailing 16-hex-digit fields).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from collections.abc import Mapping
from typing import Any
from pathlib import Path

HEX16_LINE_RE = re.compile(r"^[0-9A-Fa-f]{16}$")
HEX_LINE_RE = re.compile(r"^(?:0x)?[0-9A-Fa-f]{1,16}$")

# Exact Blood VEH pointer-signal tag inventory recognized in `parse_replica_log`.
KNOWN_TAGS = (
    "DISC-IAT",
    "int3 unknown",
    "CC5-RET",
    "EXC-A",
    "EXC-B",
    "EXC-C",
    "EXC-D",
    "EXC-S6",
    "EXC-S14",
    "EXC-S22",
    "CFG-TRAP",
    "init table",
    "init q0",
    "AV fix",
)


def parse_flexible_hex(s: str) -> int:
    t = s.strip()
    if t.startswith(("0x", "0X")):
        return int(t, 16)
    return int(t, 16)


def split_label_and_fields(raw_line: str) -> tuple[str, list[str]]:
    parts = raw_line.strip().split()
    if not parts:
        return "", []
    cut = len(parts)
    # Extract trailing hex word block (blood prints un-prefixed 16-hex padded 64-bit words by default).
    while cut > 0:
        tok = parts[cut - 1]
        if HEX16_LINE_RE.fullmatch(tok) or HEX_LINE_RE.fullmatch(tok):
            cut -= 1
            continue
        break
    label = " ".join(parts[cut:]) if cut < len(parts) else raw_line.strip()
    vals = parts[cut:] if cut < len(parts) else []
    # Special multi-token text labels such as `init table`: keep known exact labels after removing partial digits:
    if label.endswith("int table"):
        label = "init table"
    # Re-anchor nicely for fixed known labels by checking ordered known label prefixes of raw string:
    raw_stripped = raw_line.strip()
    for full_label, short_name in (
        ("EXC-A(code,rip_rva,rsp,rax,rcx,rdx,rbx,fault_va)", "EXC-A"),
        ("EXC-B(r8,r9,rbp,rsi,rdi,rip_abs,ea,p0)", "EXC-B"),
        ("EXC-C(stk qwords, r10,r11,r12)", "EXC-C"),
        ("EXC-D(code bytes at rip, stk mem)", "EXC-D"),
        ("EXC-S6", "EXC-S6"),
        ("EXC-S14", "EXC-S14"),
        ("EXC-S22", "EXC-S22"),
        ("CFG-TRAP", "CFG-TRAP"),
        ("DISC-IAT", "DISC-IAT"),
        ("int3 unknown", "int3 unknown"),
        ("CC5-RET", "CC5-RET"),
        ("iat file summary (ok, fail, bytes)", "iat file summary"),
        ("iat file summary", "iat file summary"),
        ("init table", "init table"),
        ("init q0", "init q0"),
        ("AV fix 7423ab rdx=", "AV fix"),
        ("AV fix", "AV fix"),
        ("AV 7423ab unwritable", "AV 7423ab unwritable"),
    ):
        if raw_stripped.startswith(full_label + " ") or raw_stripped == full_label:
            tail_fields = [x for x in raw_stripped[len(full_label):].split() if HEX_LINE_RE.fullmatch(x)]
            return short_name, tail_fields
    return label, vals


def parse_disc_fields(vals: list[int]) -> dict:
    # Exact order in Blood VEH source:
    # log_vals("DISC-IAT", slot_rva, target_rip - host, RCX, RDX, R8, R9, sk+1, n+1)
    keys = ("slot_rva", "return_rip_rva", "rcx", "rdx", "r8", "r9", "skip_sequence", "unique_slot_sequence")
    out = {keys[i]: vals[i] for i in range(min(len(keys), len(vals)))}
    out["raw_values_hex"] = [hex(x) for x in vals]
    return out


def parse_cc5ret_fields(vals: list[int]) -> dict:
    # Exact Blood order:
    # log_vals("CC5-RET", retv5 - host, rd64(ctx+0x80)=RCX, rd64(ctx+0x88)=RDX, rd64(ctx+0xB8)=R8, rd64(ctx+0xC0)=R9, rspd5, 0, 0)
    keys = ("return_target_rva_on_emulated_ret", "rcx", "rdx", "r8", "r9", "trap_rsp")
    out = {keys[i]: vals[i] for i in range(min(len(keys), len(vals)))}
    out["raw_values_hex"] = [hex(x) for x in vals]
    return out


def parse_exca_faillog(vals: list[int], host_base: int | None = None) -> dict:
    labels = ("code", "rip", "rsp", "rax", "rcx", "rdx", "rbx", "fault_va")
    out = {labels[i]: vals[i] for i in range(min(len(labels), len(vals)))}
    for rk in ("rip",):
        if rk in out:
            out["rip_rva_or_low"] = out[rk]
            if host_base is not None and out[rk] is not None and 0 <= int(out[rk]) < 0x1000000000 and out.get("rip") == out["rip_rva_or_low"]:
                out["rip_full_canonical_from_host_plus_rva"] = hex(int(host_base) + out[rk])
    return out


def assemble_stack_qwords(ex_blocks: dict[str, list]) -> tuple[list[int | None], list[dict]]:
    """Reconstruct exact 30-qword trap frame (`[RSP + i*8]` for `i` in `0..29`) from Blood VEH layout:
      EXC-C indices 0..3 -> qwords 0..3 (`stk+0,8,16,24`)
      EXC-D indices 0..1 are code bytes AT RIP (NOT stack); indices 2,3 are `stk+32, stk+40` = qwords 4,5!
      EXC-S6  eight values -> qwords 6..13 (`stk+48..stk+55`)
      EXC-S14 eight values -> qwords 14..21 (`stk+112..stk+119`)
      EXC-S22 eight values -> qwords 22..29 (`stk+176..stk+183`)
    Returns `(qwords_list_30_slots_with_Truncated_GUI_Nones_if_partial, slot_records_in_verified_order)`.
    """
    matrix: list[int | None] = [None] * 30
    provenance = []

    ev_c = ex_blocks.get("EXC-C") or []
    for i in range(min(4, len(ev_c))):
        matrix[i] = ev_c[i]
        provenance.append({"index": i, "rsp_offset": i * 8, "source": f"EXC-C[{i}]", "value": ev_c[i]})

    ev_d = ex_blocks.get("EXC-D") or []
    for local_src_idx, matrix_idx in ((2, 4), (3, 5)):
        if len(ev_d) > local_src_idx:
            matrix[matrix_idx] = ev_d[local_src_idx]
            provenance.append({"index": matrix_idx, "rsp_offset": matrix_idx * 8, "source": f"EXC-D[{local_src_idx}]", "value": ev_d[local_src_idx]})

    for label_name, start_idx in (("EXC-S6", 6), ("EXC-S14", 14), ("EXC-S22", 22)):
        vals = ex_blocks.get(label_name) or []
        for j in range(min(8, len(vals))):
            midx = start_idx + j
            if 0 <= midx < 30:
                matrix[midx] = vals[j]
                provenance.append({"index": midx, "rsp_offset": midx * 8, "source": f"{label_name}[{j}]", "value": vals[j]})

    return matrix, provenance


def canonical_seam_key(ev: dict) -> tuple | None:
    """Reduce a typed VEH event into an ASLR-invariant identity tuple appropriate for sequence comparisons."""
    kind = ev["kind"]
    row_values = ev["values"]
    if kind == "DISC-IAT" and len(row_values) >= 2:
        slot = row_values[0]
        ret_rip = row_values[1]
        return ("DISC_IAT_SLOT_AND_RET_RVA", hex(slot), hex(ret_rip))
    if kind == "int3 unknown" and len(row_values) >= 1:
        if row_values[0] >= 0:
            return ("INT3_UNKNOWN_RVA", hex(row_values[0]), 0)
    if kind == "CC5-RET" and len(row_values) >= 1:
        ret_t = row_values[0]
        # ret_target_rva is module-relative by Blood's `retv5 - host` subtraction; only consider plausible offsets:
        return ("CC5_RET_RET_TARGET_RVA", hex(ret_t), 0)
    if kind == "CFG-TRAP" and len(row_values) >= 7:
        # log_vals("CFG-TRAP", fva_nt, rcx, rdx, r8, r9, rt_nt - host, rsp_nt, nct+1) where slot6 is code RVA return:
        fields_idx6 = row_values[6]
        if 0 <= fields_idx6 < 0x10000000:
            return ("CFG_TRAP_RETURN_RVA", hex(fields_idx6), 0)
    if kind == "init table" and len(row_values) >= 1:
        return ("INIT_TABLE_Q0_FLAG", int(row_values[0]), 0)
    return None


def compare_canonical_sequences(seq_a: list[tuple], seq_b: list[tuple]) -> dict:
    prefix_n = 0
    upper = min(len(seq_a), len(seq_b))
    while prefix_n < upper and seq_a[prefix_n] == seq_b[prefix_n]:
        prefix_n += 1

    ev_a_at = list(seq_a[prefix_n]) if prefix_n < len(seq_a) else None
    ev_b_at = list(seq_b[prefix_n]) if prefix_n < len(seq_b) else None

    same_multiset = Counter(seq_a) == Counter(seq_b)
    same_order_exact = Counter(seq_a) == Counter(seq_b) and seq_a == seq_b

    return {
        "a_length": len(seq_a),
        "b_length": len(seq_b),
        "common_prefix_count": prefix_n,
        "sequences_identical": same_order_exact and len(seq_a) == len(seq_b),
        "multiset_same_identical_order_flag": same_order_exact,
        "first_divergence_index": (prefix_n if not (len(seq_a) == len(seq_b) and seq_a == seq_b) else None),
        "a_item_at_divergence": ev_a_at,
        "b_item_at_divergence": ev_b_at,
        "a_window_around_divergence": seq_a[max(0, prefix_n - 3):prefix_n + 5],
        "b_window_around_divergence": seq_b[max(0, prefix_n - 3):prefix_n + 5],
    }


def parse_replica_log_text(text: str) -> dict:
    lines = text.splitlines()
    host_base = None
    summary = None
    ordered_events = []
    canvas_blocks = {"EXC-C": [], "EXC-D": [], "EXC-S6": [], "EXC-S14": [], "EXC-S22": []}
    raw_first_exc_order = []
    last_constraint_before_exc = []
    seen_exc_reply = False

    for line_no, raw in enumerate(lines, 1):
        st = raw.strip()
        if not st:
            continue
        # Parse host base line explicitly:
        if st.startswith("host base=") or st.startswith("host base ="):
            tail_h = st.split("=", 1)[1].strip().split()
            if tail_h and HEX_LINE_RE.fullmatch(tail_h[0]):
                host_base = parse_flexible_hex(tail_h[0])
            continue
        if st.startswith("init host="):
            tail_h = st.split("=", 1)[1].strip().split()
            if tail_h and HEX_LINE_RE.fullmatch(tail_h[0]):
                hb2 = parse_flexible_hex(tail_h[0])
                if 0x10000 < hb2 < (1 << 63):
                    host_base = hb2

        label, hfields = split_label_and_fields(raw)
        vals = [parse_flexible_hex(h) for h in hfields]

        # Grab specific named structured records:
        if label.startswith("iat file summary"):
            summary = {"ok": vals[0] if len(vals) > 0 else None, "fail": vals[1] if len(vals) > 1 else None, "bytes": vals[2] if len(vals) > 2 else None}
            continue

        # Canonical seam events in their live execution order:
        if label == "DISC-IAT" and vals:
            ordered_events.append({"kind": "DISC-IAT", "line_no": line_no, "values": vals, "decoded": parse_disc_fields(vals)})
            if not seen_exc_reply:
                last_constraint_before_exc.append(ordered_events[-1])
        elif label == "int3 unknown" and vals:
            ordered_events.append({"kind": "int3 unknown", "line_no": line_no, "values": vals, "rva_hex": hex(vals[0] & 0xFFFFFFFFFFFFFFFF)})
            if not seen_exc_reply:
                last_constraint_before_exc.append(ordered_events[-1])
        elif label == "CC5-RET" and vals:
            entry = {"kind": "CC5-RET", "line_no": line_no, "values": vals, "decoded": parse_cc5ret_fields(vals)}
            ordered_events.append(entry)
            if not seen_exc_reply:
                last_constraint_before_exc.append(entry)
        elif label == "CFG-TRAP" and vals:
            entry = {"kind": "CFG-TRAP", "line_no": line_no, "values": vals}
            ordered_events.append(entry)
            if not seen_exc_reply:
                last_constraint_before_exc.append(entry)
        elif label == "init table" and vals:
            ordered_events.append({"kind": "init table", "line_no": line_no, "values": vals})
        elif label == "EXC-A" and vals:
            seen_exc_reply = True
            ex_obj = {
                "kind": "EXC-A",
                "line_no": line_no,
                "values": vals,
                "decoded": {
                    "code_hex": hex(vals[0]),
                    "rip_field_hex": hex(vals[1]),
                    "rsp_hex": hex(vals[2]),
                    "rax_hex": hex(vals[3]),
                    "rcx_hex": hex(vals[4]),
                    "rdx_hex": hex(vals[5]),
                    "rbx_hex": hex(vals[6]),
                    "fault_va_hex": (hex(vals[7]) if len(vals) > 7 else None),
                },
                "host_hint_for_rip": (hex(host_base + vals[1]) if (host_base is not None and vals[1] < 0x1000000000) else None),
            }
            ordered_events.append(ex_obj)
        elif label == "EXC-B" and vals:
            ex_obj_b = {
                "kind": "EXC-B",
                "line_no": line_no,
                "values": vals,
                "decoded": {
                    "r8_hex": hex(vals[0]) if len(vals) > 0 else None,
                    "r9_hex": hex(vals[1]) if len(vals) > 1 else None,
                    "rbp_hex": hex(vals[2]) if len(vals) > 2 else None,
                    "rsi_hex": hex(vals[3]) if len(vals) > 3 else None,
                    "rdi_hex": hex(vals[4]) if len(vals) > 4 else None,
                    "rip_abs_hex": hex(vals[5]) if len(vals) > 5 else None,
                    "exception_address_hex": hex(vals[6]) if len(vals) > 6 else None,
                    "exception_information0_p0_hex": hex(vals[7]) if len(vals) > 7 else None,
                },
            }
            ordered_events.append(ex_obj_b)
        elif label in canvas_blocks:
            canvas_blocks[label] = vals
            ordered_events.append({"kind": label, "line_no": line_no, "values": vals})

    matrix_qwords, provenance = assemble_stack_qwords(canvas_blocks)
    present_qword_count = sum(1 for q in matrix_qwords if q is not None)
    last_seams = last_constraint_before_exc[-6:]
    canonical_sqs = []
    for e in ordered_events:
        ck = canonical_seam_key(e)
        if ck is not None:
            canonical_sqs.append(ck)

    last_exc_a = next((e["decoded"] for e in reversed(ordered_events) if e["kind"] == "EXC-A"), None)
    last_exc_b = next((e["decoded"] for e in reversed(ordered_events) if e["kind"] == "EXC-B"), None)

    out = {
        "host_base_hex": (hex(host_base) if host_base is not None else None),
        "iat_file_summary": summary,
        "canonical_seam_sequence": canonical_sqs,
        "canonical_seam_count": len(canonical_sqs),
        "last_pre_or_at_fault_seam_events": [str(obj.get("kind")) + ":" + " ".join(obj["values"][:8].__iter__() and [hex(v) for v in obj["values"][:8]]) for obj in last_seams],
        "first_exception": {"exc_a": last_exc_a, "exc_b": last_exc_b},
        "stack_qwords_count_present": present_qword_count,
        "stack_qwords_expected_total": 30,
        "stack_qwords_by_index_hex": [hex(v) if isinstance(v, int) else None for v in matrix_qwords],
        "stack_qwords_with_rsp_address_hex": [
            (hex((int(last_exc_a["rsp_hex"], 16) + idx * 8))) if (last_exc_a and last_exc_a.get("rsp_hex") is not None) else None
            for idx in range(30)
        ],
        "explicit_note": (
            "Stack slots are positionally exact ONLY when captured at first-chance trap time; later external dumps may hold partially "
            "overwritten stack regions after nested handlers run. EXC-D positions 0..1 are code bytes at RIP, never stack qwords."
        ),
    }
    # Add clean string keys rather than weird math: direct concise list `last_seam_pretty` of kind/values:
    pretty_tail = []
    for obj in last_seams:
        pretty_tail.append({"kind": obj["kind"], "line_no": obj.get("line_no"), "hex_values": [hex(v) for v in obj["values"]]})
    out["last_pre_or_at_fault_seam_events"] = pretty_tail
    return out


U64_MASK = 0xFFFFFFFFFFFFFFFF
CURRENT_PROCESS_PSEUDO_HANDLE_U64 = 0xFFFFFFFFFFFFFFFF  # `(HANDLE)-1` produced by `GetCurrentProcess()`
NT_STATUS_LIKE_PASS_EXIT_CODES = {0xC0000005, 0xC000001D, 0xC0000409}  # STATUS_ACCESS_VIOLATION, STATUS_ILLEGAL_INSTRUCTION, STATUS_STACK_BUFFER_OVERRUN/fast-fail


def _u64(v: int) -> int:
    if not isinstance(v, int) or isinstance(v, bool):
        raise ValueError(f"integer expected, got {v!r}")
    return v & U64_MASK


def canonical_u64(value: int) -> int:
    """Normalize signed `-10` or unsigned `0xfffffffffffffff6` sentinels to the same canonical 64-bit RAX bit pattern."""
    return _u64(value)


def signed_i64(value: int) -> int:
    u = _u64(value)
    return u - (1 << 64) if u >= (1 << 63) else u


def _parse_int_flexible(val: Any) -> int:
    if isinstance(val, bool):
        raise ValueError(f"boolean is not an integer quantity: {val!r}")
    if isinstance(val, int):
        return val
    t = str(val).strip()
    sneg = t.startswith("-")
    check_t = t[1:] if sneg else t
    base = 16 if check_t.lower().startswith("0x") else 10
    n = int(t, base)
    return n


def build_checked_rax_overrides(tag_to_rax_map: Mapping[Any, Any] | None) -> dict[int, int]:
    """Normalize `{tag_value: rax_value}` overrides (signed `-10` or unsigned hex strings both accepted) into canonical u64 table."""
    out_map: dict[int, int] = {}
    if tag_to_rax_map is None:
        return out_map
    for k, v in tag_to_rax_map.items():
        ku = _u64(_parse_int_flexible(k))
        rv = _u64(_parse_int_flexible(v))
        out_map[ku] = rv
    return out_map


def resolve_tag_rax_override(
    tag_rax_input: Any,
    tag_to_rax_overrides: Mapping[Any, Any] | None = None,
    *,
    default_rax: Any = 1,
) -> dict[str, Any]:
    """Exact-tag VEH trap RAX resolution (`-7` and `-10` negative sentinels example).

    Generic univariate `RAX=1` default is preserved for any tag with no explicit per-tag entry (`default_rax` caller-visible
    parameter defaults to 1 to mirror the existing handler). Only tags listed in `tag_to_rax_overrides` override it — e.g.
    setting only sentinel `-10` (u64 `0xfffffffffffffff6`) to return `RAX=0` (`0`) leaves `-7` deliberately untouched.
    """
    tag_u = _u64(_parse_int_flexible(tag_rax_input))
    def_u = _u64(_parse_int_flexible(default_rax))
    lookup = build_checked_rax_overrides(tag_to_rax_overrides)
    overridden = (tag_u in lookup)
    result_u = lookup[tag_u] if overridden else def_u
    return {
        "input_tag_u64": tag_u,
        "input_tag_hex_u64": hex(tag_u),
        "input_tag_signed_i64": signed_i64(tag_u),
        "default_rax_input_u64": def_u,
        "default_rax_input_hex": hex(def_u),
        "matched_exact_tag_override": overridden,
        "selected_rax_value_u64": result_u,
        "rax_return": result_u,
        "selected_rax_return_hex": hex(result_u),
        "selected_rax_signed_i64": signed_i64(result_u),
        "global_default_used_for_unmatched_tag": (def_u if not overridden else None),
        "policy_restores_default_on_other_tags": (def_u if not overridden else True),
        "signature_contract": "Match RAX spoof against tag value predicate (boolean-vs-HANDLE-ptr return) rather than universal constant",
    }


def assess_veh_trap_exit_cause(
    trap_exit_code_u32: Any,
    first_chance_exception_events: Any,
    termination_process_events: Any = (),
) -> dict[str, Any]:
    """Distinguish real CPU/Veh trap chain vs explicit `TerminateProcess(CurrentProcess, 0xC0000005)` self-exit.

    Inputs are structured offline event lists (NEVER processes):
      `first_chance_exception_events`: chronological sequence of dicts with `code` (int or hex str), optional `fault_va` / `info0` / `rip` / `tid`.
      `termination_process_events`: sequence of dicts recording observed `TerminateProcess` calls with `status` / `exit_code` / `u_exit_code` / `edx`
      integer field (value written into `uExitCode` parameter) and optional `targets_current_process` bool or `handle` (`-1`/0xffffffffffffffff pseudo handle).
    Verdict rationale:
      - If `exit_code` equals an observed `TerminateProcess(..., uExitCode=exit_code)` parameter and there were ZERO first-chance
        exceptions of code equal to `exit_code`: process ended by explicit `ExitProcess`/`TerminateProcess` with status `0xC0000005` (exit code
        alone masks as AV with zero logged VEH faults!). Tag `exit_is_self_injected_status_not_kernel_cpu_av=True`.
      - If first-chance exceptions exist before terminal exit with different codes (for example an earlier `C0000005` followed by
        `C000001D` Crashpad/fatal `ud2` or `0xE06D7363` C++ throw): primary candidate root is the EARLIEST first-chance event,
        and terminal code is secondary camouflage (`secondary_terminal_status_is_not_root=True`).
    """
    exit_u = _parse_int_flexible(trap_exit_code_u32) & 0xFFFFFFFF
    exc_list_in = first_chance_exception_events if first_chance_exception_events is not None else ()
    tp_list_in = termination_process_events if termination_process_events is not None else ()

    def _get_code_or_none(ev: Any, keys: tuple[str, ...]) -> int | None:
        if isinstance(ev, Mapping):
            for k in keys:
                if k in ev and ev[k] is not None:
                    return _parse_int_flexible(ev[k]) & 0xFFFFFFFF
        elif isinstance(ev, (int, str)) and not isinstance(ev, bool):
            return _parse_int_flexible(ev) & 0xFFFFFFFF
        return None

    codes_in_order: list[int] = []
    exc_items = list(exc_list_in)
    for ev in exc_items:
        cv = _get_code_or_none(ev, ("code", "exception_code", "ExceptionCode", "ExceptionCode_hex"))
        if cv is not None:
            codes_in_order.append(cv)

    tp_items_from_map = list(tp_list_in)
    exact_terminate_matches: list[dict[str, Any]] = []
    all_observed_tp_statuses: list[int] = []
    for t in tp_items_from_map:
        st = _get_code_or_none(t if isinstance(t, (Mapping, int)) else {}, ("status", "u_exit_code", "exit_code", "uExitCode", "edx"))
        if st is None:
            continue
        cast_u = int(st) & 0xFFFFFFFF
        all_observed_tp_statuses.append(cast_u)
        target_current_ok = True
        if isinstance(t, Mapping) and t.get("targets_current_process") is False:
            target_current_ok = False
        if cast_u == exit_u and target_current_ok:
            exact_terminate_matches.append({"matched_status_uint32_hex": hex(cast_u), "targets_current_process_assumed_or_seen": target_current_ok})

    execute_av_info8 = 0
    av_exception_count = 0
    for ev in exc_items:
        cv = _get_code_or_none(ev, ("code", "exception_code", "ExceptionCode"))
        if cv == 0xC0000005:
            av_exception_count += 1
            if isinstance(ev, Mapping):
                i0 = ev.get("info0", ev.get("exception_information0", ev.get("ExceptionInformation0")))
                if i0 is not None and (_parse_int_flexible(i0) == 8):
                    execute_av_info8 += 1

    first_chance_codes_for_exit = [c for c in codes_in_order if c == exit_u]
    has_first_chance_for_exit_code = bool(first_chance_codes_for_exit)
    first_exception_code = codes_in_order[0] if codes_in_order else None
    exit_status_is_nt_failure_style = (exit_u >= 0x80000000)
    zero_pairs = len(exact_terminate_matches)
    codes_set = [hex(x) for x in sorted(set(codes_in_order))]

    if exact_terminate_matches and not has_first_chance_for_exit_code:
        attribution_class = "explicit_self_termination_deliberate_exit_status_not_cpu_trap"
        cpu_av_caused_exit = False
        root_hypothesis = "TerminateProcess/ExitProcess with explicit exit code argument produced exit status (zero matching first-chance VEH exception)"
        secondary_mask = True
    elif codes_in_order and first_exception_code != exit_u:
        attribution_class = "secondary_error_or_fatal_termination_masks_earlier_first_chance_exception"
        cpu_av_caused_exit = (exit_u == 0xC0000005 and av_exception_count > 0)
        root_hypothesis = f"Earlier first-chance exception 0x{int(first_exception_code):08x} preceded terminal status 0x{exit_u:08x}; examine earliest EXC-A first, treat later FATAL/ud2/throw status as secondary"
        secondary_mask = True
    elif codes_in_order and first_exception_code == exit_u:
        attribution_class = "first_chance_exception_stream_reaches_terminal_exception"
        cpu_av_caused_exit = (exit_u == 0xC0000005 and av_exception_count > 0)
        root_hypothesis = f"Observed first-chance {hex(first_exception_code)} precedes exit code {hex(exit_u)}; trace chain originates at index 0 of supplied chronological list"
        secondary_mask = False if zero_pairs == 0 else True
    else:
        attribution_class = "exit_code_alone_no_matching_veh_or_terminate_events_supplied"
        cpu_av_caused_exit = False
        root_hypothesis = "Insufficient first-chance VEH or TerminateProcess evidence supplied; never claim CPU fault proven by exit code alone"
        secondary_mask = False  # uncertain rather than proven mask

    return {
        "trap_exit_code": exit_u,
        "exit_code_hex": f"0x{exit_u:08x}",
        "exit_status_is_nt_style_severity": exit_status_is_nt_failure_style,
        "first_chance_exception_count": len(codes_in_order),
        "first_chance_unique_exception_codes_hex_and_int": {hex(k): codes_in_order.count(k) for k in sorted(set(codes_in_order))},
        "first_chance_distinct_codes_hex": codes_set,
        "first_chance_earliest_exception_code_hex": (f"0x{first_exception_code:08x}" if first_exception_code is not None else None),
        "execute_fault_c0000005_info0_8_count": execute_av_info8,
        "first_chance_access_violation_c0000005_count": av_exception_count,
        "matching_exit_status_terminate_process_calls_count": len(exact_terminate_matches),
        "observed_terminate_process_statuses_hex": list(dict.fromkeys(f"0x{s:08x}" for s in all_observed_tp_statuses)),
        "self_exit_status_matches_observed_terminate_without_matching_first_chance": bool(exact_terminate_matches and not has_first_chance_for_exit_code),
        "terminal_exit_status_looks_injected_via_self_terminate": bool(exact_terminate_matches and not has_first_chance_for_exit_code),
        "terminal_status_is_not_cpu_access_violation_proven": bool(attribution_class == "explicit_self_termination_deliberate_exit_status_not_cpu_trap"),
        "secondary_terminal_status_masks_earlier_or_external_root": secondary_mask,
        "earliest_recorded_first_chance_is_primary_fault_candidate": (first_exception_code is not None and attribution_class != "explicit_self_termination_deliberate_exit_status_not_cpu_trap"),
        "root_cause_requirement": root_hypothesis,
        "attribution_class": attribution_class,
        "av_processor_access_violation_confirmed_as_exit_origin_in_this_set": bool(attribution_class == "first_chance_exception_stream_reaches_terminal_exception" and cpu_av_caused_exit),
        "cpu_av_caused_exit_bool": cpu_av_caused_exit,
    }


def correlate_close_handle_and_last_error_probes(probe_samples: Any) -> dict[str, Any]:
    """Correlate 1-argument handle-close probes (`RCX` handle argument and immediate `RAX` return) against GetLastError.

    Pure helper over offline lists of dict observations with fields:
      - `handle_arg` (or `rcx_arg`): handle value passed in RCX to `CloseHandle`
      - `return_rax` (or `return_eax`): immediate `RAX` value returned by `CloseHandle` (64-bit; TRUE non-zero vs FALSE 0)
      - optional `last_error_observed` (or `get_last_error_value`): `GetLastError()` value queried afterwards
      - `handler_win32_calls_before_last_error_read`: number of Win32/API logging or kernel calls made by the VEH handler between
        app entry/exit and reading LastError in that same thread.

    Why LastError is unreliable inside VEH hooks:
      Windows thread-local error state (`TEB.LastErrorValue`, accessed via GetLastError/SetLastError) is shared per-thread across every function on that
      thread. If the VEH hardware breakpoint / trap handler calls logging, heap, file, VM or synchronization Win32 functions
      before the application's next `GetLastError()`, those handler API calls can overwrite the thread's LastError value.
      Meanwhile `RCX` at function entry and the callee's immediate `RAX` return (`CloseHandle` return RAX==0 on failure, RAX!=0 on success) are direct CPU register facts.
    """
    samples_list = list(probe_samples)
    per_entry: list[dict[str, Any]] = []
    null_handle_indices: list[int] = []
    null_close_failed_indices: list[int] = []
    nonnull_close_success_indices: list[int] = []
    reliable_last_error_indices: list[int] = []
    handler_perturbation_count = 0

    for idx, item in enumerate(samples_list):
        if not isinstance(item, Mapping):
            raise ValueError(f"probe_samples[{idx}] must be a mapping, got {type(item).__name__}")
        raw_arg = item.get("handle_arg", item.get("rcx_arg"))
        raw_ret = item.get("return_rax", item.get("return_eax"))
        raw_err = item.get("last_error_observed", item.get("get_last_error_value"))
        handler_calls_v = item.get("handler_win32_calls_before_last_error_read", item.get("handler_win32_calls", 0)) or 0
        h_calls_n = int(_parse_int_flexible(handler_calls_v))
        handle_val = _u64(_parse_int_flexible(raw_arg)) if raw_arg is not None else None
        ret_val = _u64(_parse_int_flexible(raw_ret)) if raw_ret is not None else None
        le_val = (int(_parse_int_flexible(raw_err)) & 0xFFFFFFFF) if raw_err is not None else None
        is_null_arg = (handle_val == 0)
        failed_bool0 = (ret_val is not None and (ret_val & 0xFFFFFFFF) == 0)
        success_bool_nz = (ret_val is not None and (ret_val & 0xFFFFFFFF) != 0)
        le_perturbed = h_calls_n > 0
        if le_perturbed:
            handler_perturbation_count += 1
        else:
            reliable_last_error_indices.append(idx)
        if is_null_arg:
            null_handle_indices.append(idx)
        if is_null_arg and failed_bool0:
            null_close_failed_indices.append(idx)
        if (handle_val is not None and not is_null_arg) and success_bool_nz:
            nonnull_close_success_indices.append(idx)
        per_entry.append({
            "index": idx,
            "handle_arg_rcx_u64_hex": hex(handle_val) if handle_val is not None else None,
            "is_null_handle_argument": is_null_arg,
            "immediate_return_rax_hex": hex(ret_val) if ret_val is not None else None,
            "immediate_bool_return_true_nonzero": success_bool_nz if ret_val is not None else None,
            "last_error_value_observed_hex": hex(le_val) if le_val is not None else None,
            "handler_win32_calls_before_last_error_read": h_calls_n,
            "last_error_perturbed_by_handler_calls": le_perturbed,
            "direct_cpu_register_facts_trustworthy": True,
        })

    first_null_err_idx: int | None = null_close_failed_indices[0] if null_close_failed_indices else None
    prior_nonnull_success = (
        [i for i in nonnull_close_success_indices if (first_null_err_idx is not None and i < first_null_err_idx)]
        if first_null_err_idx is not None else []
    )
    root_proven_by_reg_args = bool(null_close_failed_indices and prior_nonnull_success)
    last_err_contaminated = (handler_perturbation_count > 0)

    return {
        "sample_count": len(samples_list),
        "entries": per_entry,
        "null_handle_argument_indices": null_handle_indices,
        "null_handle_argument_and_false0_return_indices": null_close_failed_indices,
        "nonnull_handle_and_nonzero_return_indices": nonnull_close_success_indices,
        "null_handle_indices_returning_zero": null_close_failed_indices,
        "prior_nonnull_handle_calls_succeeding_before_null_call_indices": prior_nonnull_success,
        "null_handle_failure_proven_against_prior_working_close_sequence": root_proven_by_reg_args,
        "close_handle_null_arg_is_symptom_of_upstream_file_open_or_lock_failure": root_proven_by_reg_args,
        "recommended_root_probe_note": (
            "Failing call received RCX=0 (NULL FileHandle) and returned RAX=0 (FALSE), preceded by successful CloseHandle on nonzero handles. "
            "That pinpoints the upstream open/file-lock/handle-producer step failing to pass a valid handle, not a CloseHandle mapping swap."
            if root_proven_by_reg_args else "No earlier-nonzero-handle followed by NULL-argument FALSE-return pattern established in supplied samples."
        ),
        "handler_win32_call_perturbation_samples_count": handler_perturbation_count,
        "get_last_error_results_influenced_by_handler_api_calls": last_err_contaminated,
        "last_error_values_trustworthy_as_api_error_code_ground_truth": not last_err_contaminated,
        "indices_with_unperturbed_get_last_error_reads": reliable_last_error_indices,
        "ground_truth_correlation_sources": [
            "RCX handle argument at CloseHandle entry (direct CPU register state)",
            "Immediate RAX return of CloseHandle after execution (direct CPU register result)",
        ] + (["GetLastError ONLY for reads where zero handler Win32 calls intervened on the same thread"] if last_err_contaminated else ["GetLastError reads (no handler Win32 calls intervened in supplied samples)"]),
        "codes": (["CLOSE_HANDLE_NULL_ARG_LASTERROR_UNTRUSTWORTHY_CORRELATE_RCX_AND_RAX"] if (last_err_contaminated and null_handle_indices) else []),
    }


def render_human(report: dict) -> str:
    lines = []
    lines.append(f"host_base={report['host_base_hex']} iat_summary={report['iat_file_summary']}")
    lines.append("canonical_seams=" + str(report.get("canonical_seam_count", 0)) + " first_exc=" + repr(report.get("first_exception", {}).get("exc_a")))
    lines.append("present_stack_qwords_of_30=" + str(report["stack_qwords_count_present"]))
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("log_path", help="Path to Blood `replica.log` (default baseline when comparing).")
    ap.add_argument("--compare-other", default="", help="Second replica.log (candidate run B) for ASLR-invariant seam-sequence diff.")
    ap.add_argument("--last", type=int, default=12, help="Human report display count of last canonical seams (default 12).")
    ap.add_argument("--json", action="store_true", help="Emit machine JSON summary.")
    args = ap.parse_args()

    p1 = Path(args.log_path)
    if not p1.is_file():
        print(f"Error: log not found: {p1}", file=sys.stderr)
        return 2
    rep1 = parse_replica_log_text(p1.read_text(encoding="utf-8", errors="replace"))

    comp = None
    if args.compare_other:
        p2 = Path(args.compare_other)
        if not p2.is_file():
            print(f"Error: compare-other log not found: {p2}", file=sys.stderr)
            return 2
        rep2 = parse_replica_log_text(p2.read_text(encoding="utf-8", errors="replace"))
        c_diff = compare_canonical_sequences(rep1["canonical_seam_sequence"], rep2["canonical_seam_sequence"])
        comp = {
            "baseline_a_log": str(p1),
            "candidate_b_log": str(p2),
            "diff_ab_in_difflib_style_universal_prefix_count": c_diff,
            "only_in_a_unique_keys_head": [list(x) for x in list(dict.fromkeys(k for k in rep1["canonical_seam_sequence"] if k not in set(rep2["canonical_seam_sequence"])))[:20]],
            "only_in_b_unique_keys_head": [list(x) for x in list(dict.fromkeys(k for k in rep2["canonical_seam_sequence"] if k not in set(rep1["canonical_seam_sequence"])))[:20]],
            "a_discovery_slots_without_b": sorted({item[1] for item in rep1["canonical_seam_sequence"] if item[0] == "DISC_IAT_SLOT_AND_RET_RVA" and item not in set(rep2["canonical_seam_sequence"])}),
            "b_discovery_slots_not_in_a_in_order_first_40": [item[1] for item in rep2["canonical_seam_sequence"] if item[0] == "DISC_IAT_SLOT_AND_RET_RVA" and item not in set(rep1["canonical_seam_sequence"])][:40],
            "a_unmatched_unknown_int3_rvas_not_in_b": [item[1] for item in rep1["canonical_seam_sequence"] if item[0] == "INT3_UNKNOWN_RVA" and item not in set(rep2["canonical_seam_sequence"])][:40],
            "b_unmatched_unknown_int3_rvas_not_in_a": [item[1] for item in rep2["canonical_seam_sequence"] if item[0] == "INT3_UNKNOWN_RVA" and item not in set(rep1["canonical_seam_sequence"])][:40],
        }

    summary_out = {
        "ok": True,
        "baseline_log": str(p1),
        "host_base_hex": rep1["host_base_hex"],
        "iat_file_summary": rep1["iat_file_summary"],
        "canonical_seam_count": rep1["canonical_seam_count"],
        "canonical_seams_tail": rep1["canonical_seam_sequence"][-max(0, args.last):] if args.last > 0 else [],
        "first_exception": rep1["first_exception"],
        "stack_qwords_present_count": rep1["stack_qwords_count_present"],
        "stack_qwords_hex": rep1["stack_qwords_by_index_hex"],
        "comparison": comp,
    }
    if args.json:
        print(json.dumps(summary_out, indent=2))
    else:
        print(render_human(rep1))
        if comp:
            d_pos = comp["diff_ab_in_difflib_style_universal_prefix_count"]
            print(f"Comparison A vs B: common_prefix={d_pos['common_prefix_count']} a_len={d_pos['a_length']} b_len={d_pos['b_length']} first_diff={d_pos['first_divergence_index']}")
            print("  A item at diff:", d_pos["a_item_at_divergence"])
            print("  B item at diff:", d_pos["b_item_at_divergence"])
            if comp["b_discovery_slots_not_in_a_in_order_first_40"]:
                print("  B DISC slots not found in A (hex slot values):", comp["b_discovery_slots_not_in_a_in_order_first_40"])
            if comp["b_unmatched_unknown_int3_rvas_not_in_a"]:
                print("  B unknown INT3 RVAs not found in A:", comp["b_unmatched_unknown_int3_rvas_not_in_a"])
            if comp["a_unmatched_unknown_int3_rvas_not_in_b"]:
                print("  A unknown INT3 RVAs absent from B (handled by rule or not reached):", comp["a_unmatched_unknown_int3_rvas_not_in_b"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
