#!/usr/bin/env python3
"""Outer Bash timeout / guest self-termination budget planner and PowerShell generator.

Root failure mode ($label: observed fleet lesson, offline-verified planner only):
When an analyst runs a VM experiment behind an outer host shell deadline (Bash `timeout`
or a terminal command timeout) that kills host Python controller processes
(for example a `run_e_live.py` experiment controller or `Invoke-ReGuest.py` wrapper)
mid-experiment, killing the host client does NOT automatically stop processes already
launched inside the Windows guest. The guest target process can keep running, hold
file/log/dump handles open, wedge PowerShell Direct or checkpoint snapshot restore,
leave snapshot chains locked, and strand a worker/VM lock that blocks the next run.
Outer Bash timeouts protect only the host caller's process lifetime; the guest itself
must own a guest-internal monotonic timer and watchdog that stops the spawned target
process tree, closes/releases handles, and atomically publishes its completion marker
strictly before the outer host timeout fires.

This module is a pure standard-library offline planner and text/bytes generator:
it never spawns processes, never contacts hypervisors or guests, and never executes
PowerShell or target scripts. Runtime margin arithmetic uses exact decimal.Decimal
with integer ceiling math.ceil (never binary-float drift).
"""

from __future__ import annotations

import argparse
from contextlib import suppress
from decimal import Decimal, InvalidOperation
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys
from typing import Any, Sequence

MAX_BUDGET_S = 7 * 24 * 3600  # 604800 seconds = one week cap on input phase budgets.
MIN_GUEST_RUN_BUDGET_S = 1
MIN_GUEST_STOP_GRACE_S = 10
MIN_OUTER_MARGIN_MIN_S = 15
MAX_SAFETY_FACTOR = Decimal("4.0")
MIN_SAFETY_FACTOR = Decimal("1.0")

MATURITY_LABEL = "offline_planner_and_static_ps_syntax_only_no_live_vm_execution"

RUNNER_PS1_FILENAME = "guard_orchestrator.ps1"
EMERGENCY_PS1_FILENAME = "guard_emergency_stop.ps1"
POLL_STOP_GUARD_FILENAME = "guest_emergency_stop_guarded_targets_ps.ps1"

_SCRIPT_PATH_RE = re.compile(r"^[A-Za-z0-9_./:\\-]{1,512}$")
_INNER_ARG_RE = re.compile(r"^[A-Za-z0-9_./:=,+%-]{1,256}$")
_EXP_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
_GUEST_WORK_DIR_RE = re.compile(r"^[A-Za-z]:\\[A-Za-z0-9_.\\-]{3,220}$")
_REL_EXE_RE = re.compile(r"^[A-Za-z0-9_.\\-]{1,80}\.exe$")
_DONE_MARKER_RE = re.compile(r"^[A-Za-z0-9_]{1,60}\.(txt|json|flag)$")
_DONE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
_GUEST_SCRIPT_ARG_RE = re.compile(r"^[A-Za-z0-9_=,.-]{1,160}$")
_INT_TEXT_RE = re.compile(r"^-?[0-9]{1,12}$")
_RESERVED_MARKER_NAMES = frozenset({"guard_running.flag", "guard_released.flag"})

OUTER_BASH_WARNING = (
    "Outer Bash timeout (SIGTERM then SIGKILL after --kill-after) bounds only the host client "
    "process tree when signals are delivered cooperatively. SIGKILL on a process group, host "
    "hang, power loss, or machine crash can prevent host finally-block checkpoint rollback or "
    "client-side guest_exec cleanup. A guest-internal timer watchdog is therefore required so "
    "the guest stops its spawned target process tree and publishes its marker independently; "
    "this planner never claims that host signal kill makes that impossible case safe."
)


class BudgetInputError(ValueError):
    """Raised when budget, path, token, or identifier input fails strict validation."""


OuterBudgetError = BudgetInputError


class _GuardArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises BudgetInputError instead of printing text and exiting."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("add_help", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> Any:
        raise BudgetInputError(f"invalid CLI arguments: {message}")


class PsScriptArtifact(str):
    """ASCII PowerShell text with attached filename/metadata usable as str or mapping."""

    def __new__(cls, script_text: str, filename: str, metadata: dict[str, Any]) -> "PsScriptArtifact":
        obj = str.__new__(cls, script_text)
        obj.filename = filename
        obj.file_name = filename
        obj.script_text = str(script_text)
        obj.metadata = dict(metadata)
        return obj

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, str):
            if key in ("script_text", "ps1_text", "text"):
                return self.script_text
            if key in ("filename", "file_name"):
                return self.filename
            if key == "metadata":
                return self.metadata
            raise KeyError(key)
        return str.__getitem__(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default


def _decimal_exact(value: Any, field_name: str) -> Decimal:
    if isinstance(value, bool):
        raise BudgetInputError(f"{field_name} must not be boolean")
    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise BudgetInputError(f"{field_name} must be finite; NaN/inf are refused")
        dec = Decimal(str(value))
    else:
        raise BudgetInputError(
            f"{field_name} must be int or finite float (got {type(value).__name__})"
        )
    if not dec.is_finite() or dec.is_nan():
        raise BudgetInputError(f"{field_name} must be a finite decimal value")
    return dec


def _int_budget(value: Any, field_name: str, minimum: int, maximum: int = MAX_BUDGET_S) -> int:
    dec = _decimal_exact(value, field_name)
    if dec < Decimal(0):
        raise BudgetInputError(f"{field_name} must not be negative (got {value!r})")
    if dec > Decimal(maximum):
        raise BudgetInputError(f"{field_name} exceeds maximum {maximum} seconds (got {value!r})")
    rounded = math.ceil(dec)
    if rounded < minimum or rounded > maximum:
        raise BudgetInputError(
            f"{field_name} integer budget {rounded} outside allowed range {minimum}..{maximum} (got {value!r})"
        )
    return int(rounded)


def _validate_closed_range_string(value: Any, pattern: re.Pattern[str], field_name: str) -> str:
    if not isinstance(value, str):
        raise BudgetInputError(f"{field_name} must be a str (got {type(value).__name__})")
    if pattern.fullmatch(value) is None:
        raise BudgetInputError(f"{field_name} rejected by strict whitelist pattern: {value!r}")
    return value


def validate_exp_id(exp_id: Any) -> str:
    exp = _validate_closed_range_string(exp_id, _EXP_ID_RE, "exp_id")
    if exp.startswith("-") or exp.startswith(".") or ".." in exp:
        raise BudgetInputError(
            f"exp_id must not start with '-' or '.' or contain '..': {exp_id!r}"
        )
    return exp


def validate_guest_work_dir(guest_work_dir: Any) -> str:
    work_dir = _validate_closed_range_string(guest_work_dir, _GUEST_WORK_DIR_RE, "guest_work_dir")
    if ".." in work_dir or "$" in work_dir or "'" in work_dir or '"' in work_dir or "`" in work_dir:
        raise BudgetInputError(f"guest_work_dir contains refused traversal or metacharacter: {guest_work_dir!r}")
    if work_dir.endswith("\\") or "\\ " in work_dir:
        raise BudgetInputError(f"guest_work_dir must not end in backslash: {guest_work_dir!r}")
    return work_dir


def validate_relative_exe(program_name_or_relative_exe: Any) -> str:
    rel_exe = _validate_closed_range_string(
        program_name_or_relative_exe, _REL_EXE_RE, "program_name_or_relative_exe"
    )
    if rel_exe.startswith(".") or rel_exe.startswith("-") or ".." in rel_exe:
        raise BudgetInputError(
            f"program_name_or_relative_exe refuses leading dot/dash or '..' traversal: {rel_exe!r}"
        )
    return rel_exe


def validate_done_marker_name(done_marker_name: Any) -> str:
    marker = _validate_closed_range_string(done_marker_name, _DONE_MARKER_RE, "done_marker_name")
    if marker in _RESERVED_MARKER_NAMES:
        raise BudgetInputError(
            f"done_marker_name collides with internal guard_running/released marker: {done_marker_name!r}"
        )
    return marker


def validate_done_token(done_token: Any) -> str:
    return _validate_closed_range_string(done_token, _DONE_TOKEN_RE, "done_token")


def validate_guest_script_args(guest_script_args: Any) -> list[str]:
    if guest_script_args is None:
        return []
    if isinstance(guest_script_args, (str, bytes)) or not isinstance(guest_script_args, Sequence):
        raise BudgetInputError("guest_script_args must be a sequence of strings (not a bare string)")
    args_list = list(guest_script_args)
    if len(args_list) > 16:
        raise BudgetInputError(f"guest_script_args has {len(args_list)} items; maximum allowed is 16")
    out: list[str] = []
    for idx, item in enumerate(args_list):
        if not isinstance(item, str) or _GUEST_SCRIPT_ARG_RE.fullmatch(item) is None:
            raise BudgetInputError(
                f"guest_script_args[{idx}] must match ^[A-Za-z0-9_=,.-]{{1,160}}$ (ASCII-safe single token): {item!r}"
            )
        out.append(item)
    return out


def validate_target_pids(target_pids: Any) -> list[int]:
    if target_pids is None:
        return []
    if isinstance(target_pids, (str, bytes)) or not isinstance(target_pids, Sequence):
        raise BudgetInputError("target_pids must be a sequence of explicit integer PIDs")
    raw_list = list(target_pids)
    if len(raw_list) > 16:
        raise BudgetInputError(f"target_pids accepts at most 16 explicit PIDs (got {len(raw_list)})")
    out: list[int] = []
    for item in raw_list:
        if isinstance(item, bool) or not isinstance(item, int):
            raise BudgetInputError(f"target_pids item must be an int (never bool): {item!r}")
        if item <= 0 or item > 2147483647 or item in (0, 4):
            raise BudgetInputError(
                f"target_pids item must be in 1..2147483647 and never PID 0 or PID 4: {item!r}"
            )
        out.append(int(item))
    return sorted(set(out))


def build_deadline_budget(
    guest_run_budget_s: Any,
    *,
    guest_stop_grace_s: Any = 20,
    pre_run_upload_s: Any = 60,
    pre_run_restore_s: Any = 45,
    post_run_dump_s: Any = 60,
    post_stop_poll_s: Any = 10,
    host_rollback_restore_s: Any = 90,
    host_overhead_s: Any = 5,
    outer_margin_min_s: Any = 45,
    outer_safety_factor: Any = 1.25,
) -> dict[str, Any]:
    """Compute exact integer-second outer and guest quiesce deadlines.

    Float phase budgets are rounded UP via math.ceil(Decimal(str(v))) to integer seconds.
    Margin computation is exact decimal arithmetic: Decimal(base_work_sum_s) * (Decimal(sf) - 1),
    ceiled with math.ceil. guest_run_budget_s must round to >=1, guest_stop_grace_s >=10,
    outer_margin_min_s >=15; other phase budgets in 0..604800; outer_safety_factor finite in 1.0..4.0.
    """
    run_s = _int_budget(guest_run_budget_s, "guest_run_budget_s", MIN_GUEST_RUN_BUDGET_S)
    grace_s = _int_budget(guest_stop_grace_s, "guest_stop_grace_s", MIN_GUEST_STOP_GRACE_S)
    upload_s = _int_budget(pre_run_upload_s, "pre_run_upload_s", 0)
    restore_s = _int_budget(pre_run_restore_s, "pre_run_restore_s", 0)
    dump_s = _int_budget(post_run_dump_s, "post_run_dump_s", 0)
    poll_s = _int_budget(post_stop_poll_s, "post_stop_poll_s", 0)
    host_rb_s = _int_budget(host_rollback_restore_s, "host_rollback_restore_s", 0)
    host_oh_s = _int_budget(host_overhead_s, "host_overhead_s", 0)
    margin_min_s = _int_budget(outer_margin_min_s, "outer_margin_min_s", MIN_OUTER_MARGIN_MIN_S)

    sf_dec = _decimal_exact(outer_safety_factor, "outer_safety_factor")
    if sf_dec < MIN_SAFETY_FACTOR or sf_dec > MAX_SAFETY_FACTOR:
        raise BudgetInputError(f"outer_safety_factor must lie in [1.0, 4.0] (got {outer_safety_factor!r})")

    restore_plus_upload_s = restore_s + upload_s
    guest_quiesce_confirm_s = restore_plus_upload_s + run_s + grace_s
    post_run_allowance_s = dump_s + poll_s + host_rb_s + host_oh_s
    base_work_sum_s = guest_quiesce_confirm_s + post_run_allowance_s

    exact_margin_extra = Decimal(base_work_sum_s) * (sf_dec - Decimal(1))
    margin_extra_int = math.ceil(exact_margin_extra)
    margin_s = max(margin_min_s, margin_extra_int)
    outer_hard_deadline_s = base_work_sum_s + margin_s

    quiesce_id_lhs = guest_quiesce_confirm_s - grace_s
    assert quiesce_id_lhs == restore_plus_upload_s + run_s
    stop_lead_s = outer_hard_deadline_s - (restore_plus_upload_s + run_s)
    assert stop_lead_s == grace_s + post_run_allowance_s + margin_s
    assert outer_hard_deadline_s >= guest_quiesce_confirm_s + post_run_allowance_s + margin_min_s

    sf_text = format(sf_dec.normalize(), "f") if sf_dec != Decimal(1) else "1"
    summary_formulas = {
        "restore_plus_upload_s": "restore_plus_upload_s = pre_run_restore_s + pre_run_upload_s",
        "guest_quiesce_confirm_s": (
            "guest_quiesce_confirm_s = restore_plus_upload_s + guest_run_budget_s + guest_stop_grace_s "
            "(guest watchdog has initiated/attempted stop and atomically published done marker by this point)"
        ),
        "post_run_allowance_s": (
            "post_run_allowance_s = post_run_dump_s + post_stop_poll_s + host_rollback_restore_s + host_overhead_s"
        ),
        "base_work_sum_s": "base_work_sum_s = guest_quiesce_confirm_s + post_run_allowance_s",
        "margin_s": (
            "margin_s = max(outer_margin_min_s, math.ceil(Decimal(base_work_sum_s) * "
            "(Decimal(str(outer_safety_factor)) - Decimal('1')))) via exact Decimal"
        ),
        "outer_hard_deadline_s": "outer_hard_deadline_s = base_work_sum_s + margin_s",
        "guest_stop_lead_identity": (
            "outer_hard_deadline_s - (restore_plus_upload_s + guest_run_budget_s) == "
            "guest_stop_grace_s + post_run_allowance_s + margin_s (guest stop starts at least this many "
            "seconds before an outer timeout configured to outer_hard_deadline_s)"
        ),
        "quiesce_identity": (
            "guest_quiesce_confirm_s - guest_stop_grace_s == restore_plus_upload_s + guest_run_budget_s"
        ),
        "outer_lower_bound": (
            "outer_hard_deadline_s >= guest_quiesce_confirm_s + post_run_allowance_s + outer_margin_min_s"
        ),
    }
    return {
        "status": "pass",
        "ok": True,
        "maturity": MATURITY_LABEL,
        "restore_plus_upload_s": int(restore_plus_upload_s),
        "guest_run_budget_s": int(run_s),
        "guest_stop_grace_s": int(grace_s),
        "guest_quiesce_confirm_s": int(guest_quiesce_confirm_s),
        "guest_stop_deadline_from_pre_run_s": int(restore_plus_upload_s + run_s),
        "pre_run_restore_s": int(restore_s),
        "pre_run_upload_s": int(upload_s),
        "post_run_dump_s": int(dump_s),
        "post_stop_poll_s": int(poll_s),
        "host_rollback_restore_s": int(host_rb_s),
        "host_overhead_s": int(host_oh_s),
        "post_run_allowance_s": int(post_run_allowance_s),
        "base_work_sum_s": int(base_work_sum_s),
        "outer_margin_min_s": int(margin_min_s),
        "outer_safety_factor": float(sf_dec),
        "outer_safety_factor_exact_text": sf_text,
        "edge_case_exact_margin_extra": str(exact_margin_extra),
        "margin_extra_s": int(margin_extra_int),
        "margin_s": int(margin_s),
        "outer_hard_deadline_s": int(outer_hard_deadline_s),
        "guest_stop_lead_over_outer_s": int(stop_lead_s),
        "outer_timeout_argument": f"{required_int_str(outer_hard_deadline_s)}s",
        "summary_formulas": summary_formulas,
    }


def required_int_str(v: int) -> str:
    return str(int(v))


def build_outer_bash_guard_command(
    script_path: Any,
    guest_run_budget_s: Any,
    inner_args: Sequence[str] | None = None,
    *,
    guest_stop_grace_s: Any = 20,
    pre_run_upload_s: Any = 60,
    pre_run_restore_s: Any = 45,
    post_run_dump_s: Any = 60,
    post_stop_poll_s: Any = 10,
    host_rollback_restore_s: Any = 90,
    host_overhead_s: Any = 5,
    outer_margin_min_s: Any = 45,
    outer_safety_factor: Any = 1.25,
    kill_after_s: Any = 15,
) -> dict[str, Any]:
    """Build a copy-paste Bash timeout wrapper string (pure string; never executed here)."""
    if not isinstance(script_path, str) or not script_path or len(script_path) > 512:
        raise BudgetInputError("script_path must be a non-empty string of length <= 512")
    if _SCRIPT_PATH_RE.fullmatch(script_path) is None:
        raise BudgetInputError(f"script_path rejected by charset whitelist ^[A-Za-z0-9_./:\\\\-]+$: {script_path!r}")
    if script_path.startswith("-"):
        raise BudgetInputError("script_path must not start with '-' (option-looking executable argument)")

    clean_inner: list[str] = []
    if inner_args is not None:
        if isinstance(inner_args, (str, bytes)) or not isinstance(inner_args, Sequence):
            raise BudgetInputError("inner_args must be a sequence of safe argument strings")
        raw_inner = list(inner_args)
        if len(raw_inner) > 128:
            raise BudgetInputError(f"at most 128 inner_args allowed (got {len(raw_inner)})")
        for idx, arg_item in enumerate(raw_inner):
            if not isinstance(arg_item, str) or _INNER_ARG_RE.fullmatch(arg_item) is None:
                raise BudgetInputError(
                    f"inner_args[{idx}] rejected by charset ^[A-Za-z0-9_./:=,+%-]$ (max 256): {arg_item!r}"
                )
            clean_inner.append(arg_item)

    kill_dec = _decimal_exact(kill_after_s, "kill_after_s")
    if kill_dec < Decimal(1) or kill_dec > Decimal(3600):
        raise BudgetInputError(f"kill_after_s must lie in 1..3600 (got {kill_after_s!r})")
    kill_int = math.ceil(kill_dec)

    budget = build_deadline_budget(
        guest_run_budget_s,
        guest_stop_grace_s=guest_stop_grace_s,
        pre_run_upload_s=pre_run_upload_s,
        pre_run_restore_s=pre_run_restore_s,
        post_run_dump_s=post_run_dump_s,
        post_stop_poll_s=post_stop_poll_s,
        host_rollback_restore_s=host_rollback_restore_s,
        host_overhead_s=host_overhead_s,
        outer_margin_min_s=outer_margin_min_s,
        outer_safety_factor=outer_safety_factor,
    )
    outer_hard_deadline_s = budget["outer_hard_deadline_s"]
    parts = [
        "timeout",
        "--signal=TERM",
        f"--kill-after={kill_int}",
        f"{outer_hard_deadline_s}s",
        "python",
        "-B",
        script_path,
    ] + clean_inner
    bash_command_text = " ".join(parts)
    for forbidden_sub in ("\r", "\n", "`", "$("):
        if forbidden_sub in bash_command_text:
            raise BudgetInputError("internal guard: composed bash command contains forbidden metacharacter")

    return {
        "status": "pass",
        "ok": True,
        "maturity": MATURITY_LABEL,
        "outer_hard_deadline_s": outer_hard_deadline_s,
        "kill_after_s": int(kill_int),
        "script_path": script_path,
        "inner_args": clean_inner,
        "bash_command_text": bash_command_text,
        "warning": OUTER_BASH_WARNING,
        "warnings": [OUTER_BASH_WARNING],
        "budget": budget,
    }


def compute_outer_budget_plan(
    restore_checkpoint_s: Any,
    upload_s: Any,
    guest_guard_s: Any,
    monitor_poll_s: Any,
    dump_capture_and_pull_s: Any,
    rollback_restore_s: Any,
    *,
    safety_factor: Any = 1.2,
    floor_margin_s: Any = 15,
    host_cleanup_overhead_s: Any = 5,
    guest_stop_grace_s: Any = 20,
) -> dict[str, Any]:
    """Positional-phase convenience adapter for callers using named checkpoint stages.

    Delegates to build_deadline_budget and adds the equivalent named-output keys, keeping
    exact Decimal integer-ceiling margin computation. floor_margin_s permits >=0 here.
    """
    floor_dec = _decimal_exact(floor_margin_s, "floor_margin_s")
    if floor_dec < Decimal(0) or floor_dec > Decimal(MAX_BUDGET_S):
        raise BudgetInputError(f"floor_margin_s must lie in 0..{MAX_BUDGET_S}: {floor_margin_s!r}")
    floor_int = math.ceil(floor_dec)
    canonical = build_deadline_budget(
        guest_guard_s,
        guest_stop_grace_s=guest_stop_grace_s,
        pre_run_upload_s=upload_s,
        pre_run_restore_s=restore_checkpoint_s,
        post_run_dump_s=dump_capture_and_pull_s,
        post_stop_poll_s=monitor_poll_s,
        host_rollback_restore_s=rollback_restore_s,
        host_overhead_s=host_cleanup_overhead_s,
        outer_margin_min_s=max(MIN_OUTER_MARGIN_MIN_S, floor_int),
        outer_safety_factor=safety_factor,
    )
    sf_dec = _decimal_exact(safety_factor, "safety_factor")
    inner_sum_s = canonical["base_work_sum_s"] - int(canonical["host_overhead_s"])
    exact_extra = Decimal(canonical["base_work_sum_s"]) * (sf_dec - Decimal(1))
    outer_margin_s = max(floor_int, math.ceil(exact_extra))
    recommended_outer = canonical["base_work_sum_s"] + outer_margin_s
    quiesce_target = canonical["guest_quiesce_confirm_s"]
    non_run_overhead = (
        canonical["pre_run_restore_s"]
        + canonical["pre_run_upload_s"]
        + canonical["post_run_dump_s"]
        + canonical["post_stop_poll_s"]
        + canonical["host_rollback_restore_s"]
        + canonical["host_overhead_s"]
    )
    out = dict(canonical)
    out.update(
        {
            "inner_stage_sum_s": int(canonical["base_work_sum_s"]),
            "inner_sum_s": int(inner_sum_s),
            "outer_margin_s": int(outer_margin_s),
            "margin_s": int(outer_margin_s),
            "outer_hard_deadline_s": int(recommended_outer),
            "recommended_outer_deadline_s": int(recommended_outer),
            "total_required_internal_s": int(recommended_outer),
            "guest_watchdog_stop_budget_s": int(canonical["guest_run_budget_s"]),
            "guest_quiesce_target_s": int(quiesce_target),
            "guest_self_termination_deadline_s": int(
                canonical["pre_run_restore_s"] + canonical["pre_run_upload_s"] + canonical["guest_run_budget_s"] + canonical["guest_stop_grace_s"]
            ),
            "off_target_post_allowance_s": int(non_run_overhead),
            "phases": {
                "restore_checkpoint_s": int(canonical["pre_run_restore_s"]),
                "upload_s": int(canonical["pre_run_upload_s"]),
                "guest_guard_s": int(canonical["guest_run_budget_s"]),
                "guest_stop_grace_s": int(canonical["guest_stop_grace_s"]),
                "monitor_poll_s": int(canonical["post_stop_poll_s"]),
                "dump_capture_and_pull_s": int(canonical["post_run_dump_s"]),
                "rollback_restore_s": int(canonical["host_rollback_restore_s"]),
                "host_cleanup_overhead_s": int(canonical["host_overhead_s"]),
                "safety_factor": float(sf_dec),
                "floor_margin_s": int(floor_int),
            },
        }
    )
    return out


def render_guest_watchdog_ps(
    exp_id: Any = "guard_exp",
    guest_work_dir: Any = "C:\\lab\\run",
    **kwargs: Any,
) -> dict[str, Any]:
    """Positional-compatible adapter returning both canonical and named script mapping keys."""
    built = build_guest_watchdog_scripts(exp_id=exp_id, guest_work_dir=guest_work_dir, **kwargs)
    return {
        "runner_script_text": built["runner_script_text"],
        "emergency_stop_script_text": built["emergency_stop_script_text"],
        "watchdog_script_text": built["runner_script_text"],
        "guest_stop_wrapper_script_text": built["emergency_stop_script_text"],
        "metadata": built["generator_metadata"],
        "generator_metadata": built["generator_metadata"],
        "stage_ids": [
            "write_guard_running_flag",
            "start_target_process",
            "poll_monotonic_budget_with_heartbeat",
            "bfs_stop_spawned_child_tree",
            "atomic_publish_done_marker",
            "release_running_flag_marker",
            "exit_runner_code",
        ],
        "sha256_of_scripts": {
            RUNNER_PS1_FILENAME: built["generator_metadata"]["script_hashes_utf8"][RUNNER_PS1_FILENAME],
            EMERGENCY_PS1_FILENAME: built["generator_metadata"]["script_hashes_utf8"][EMERGENCY_PS1_FILENAME],
        },
    }


_PS_HELPER_BLOCK = r"""
function Get-ChildPidTree {
    param(
        [Parameter(Mandatory = $true)][int]$RootPid,
        [int]$MaxDepth = 4
    )
    [int[]]$emptyTree = @()
    if ($RootPid -le 4) {
        return ,$emptyTree
    }
    $cimSnap = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | Select-Object -Property ProcessId, ParentProcessId)
    $adjMap = @{}
    foreach ($procRow in $cimSnap) {
        [int]$parentKey = [int]$procRow.ParentProcessId
        if (-not $adjMap.ContainsKey($parentKey)) {
            $adjMap[$parentKey] = New-Object 'System.Collections.Generic.List[int]'
        }
        $adjMap[$parentKey].Add([int]$procRow.ProcessId)
    }
    $bfsQueue = New-Object System.Collections.Queue
    $bfsQueue.Enqueue(($RootPid.ToString() + ':0'))
    $seenTable = @{}
    $seenTable[$RootPid] = $true
    $collected = New-Object 'System.Collections.Generic.List[int]'
    while ($bfsQueue.Count -gt 0) {
        $itemText = [string]$bfsQueue.Dequeue()
        $parts = $itemText.Split(':')
        [int]$curPid = [int]$parts[0]
        [int]$curDepth = [int]$parts[1]
        $collected.Add($curPid)
        if ($curDepth -ge $MaxDepth) {
            continue
        }
        if ($adjMap.ContainsKey($curPid)) {
            foreach ($kidPid in $adjMap[$curPid]) {
                [int]$kidInt = [int]$kidPid
                if (-not $seenTable.ContainsKey($kidInt) -and $kidInt -gt 4 -and $kidInt -ne $PID) {
                    $seenTable[$kidInt] = $true
                    $bfsQueue.Enqueue(($kidInt.ToString() + ':' + ($curDepth + 1).ToString()))
                }
            }
        }
    }
    [int[]]$retList = $collected.ToArray()
    return ,$retList
}
"""


_RUNNER_PS_TEMPLATE = r'''#Requires -Version 5.1
<#
Guest self-terminating target watchdog (generated offline by ReOuterRunGuard.py).
Maturity: offline planner and static PowerShell syntax verification only; live VM behavior is untested here.
Stops only the spawned target PID and its bounded BFS child tree (never by process image name).
#>
[CmdletBinding()]
param(
    [int]$RunBudgetSec = @RUN_BUDGET@,
    [int]$StopGraceSec = @STOP_GRACE@,
    [int]$HeartbeatEverySec = @HEARTBEAT_EVERY@
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

__HELPER_BLOCK__

$workFull = [System.IO.Path]::GetFullPath('@GUEST_WORK_DIR@').TrimEnd('\')
$workDir = $workFull
$relExe = '@REL_EXE@'
$doneToken = '@DONE_TOKEN@'
$donePath = [System.IO.Path]::Combine($workFull, '@DONE_MARKER@')
$doneTmpPath = $donePath + '.tmp'
$runFlagPath = [System.IO.Path]::Combine($workFull, 'guard_running.flag')
$releasedFlagPath = [System.IO.Path]::Combine($workFull, 'guard_released.flag')
$heartbeatPath = [System.IO.Path]::Combine($workFull, 'guard_heartbeat.log')

if ($RunBudgetSec -lt 1) { throw 'RunBudgetSec must be >= 1' }
if ($StopGraceSec -lt 10) { throw 'StopGraceSec must be >= 10' }
if ($HeartbeatEverySec -lt 1) { $HeartbeatEverySec = 1 }

$proc = $null
$timedOut = $false
$doneStatus = 'error'
$exitCode = 2
$errorSummary = ''
$TargetPids = [int[]]@()
$rootTargetPid = 0
$sw = [System.Diagnostics.Stopwatch]::StartNew()

try {
    if (-not [System.IO.Directory]::Exists($workFull)) {
        [void][System.IO.Directory]::CreateDirectory($workFull)
    }
    $startStamp = [DateTime]::UtcNow.ToString('o')
    Set-Content -LiteralPath $runFlagPath -Value ("STATUS=started utc=" + $startStamp) -Encoding utf8

    $exeFull = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($workDir, $relExe))
    $exitCode = 3
    $doneStatus = 'containment_refused'
    if (-not $exeFull.StartsWith($workFull + '\')) { exit 3 }
    $exitCode = 2
    $doneStatus = 'error'
    if (-not [System.IO.File]::Exists($exeFull)) {
        throw ('Target executable not found at expected path: ' + $exeFull)
    }

    $exitCode = 0
    $doneStatus = 'running'

    $argList = @(@GUEST_ARGS_PS@)
    $sw.Restart()
    if ($argList.Count -gt 0) {
        $proc = Start-Process -FilePath $exeFull -ArgumentList $argList -WorkingDirectory $workDir -PassThru
    } else {
        $proc = Start-Process -FilePath $exeFull -WorkingDirectory $workDir -PassThru
    }
    $rootTargetPid = [int]$proc.Id
    $lastHbSec = -1

    while (-not $proc.HasExited) {
        $elapsedSec = [int][Math]::Floor($sw.Elapsed.TotalSeconds)
        if ($elapsedSec -ge $RunBudgetSec) {
            $timedOut = $true
            break
        }
        if ($HeartbeatEverySec -gt 0 -and (($elapsedSec % $HeartbeatEverySec) -eq 0) -and ($elapsedSec -ne $lastHbSec)) {
            $lastHbSec = $elapsedSec
            $hbLine = ('HEARTBEAT elapsed_s=' + $elapsedSec.ToString() + ' utc=' + [DateTime]::UtcNow.ToString('o') + ' root_pid=' + $rootTargetPid.ToString()) + [Environment]::NewLine
            [IO.File]::AppendAllText($heartbeatPath, $hbLine, [System.Text.Encoding]::ASCII)
        }
        Start-Sleep -Milliseconds 250
    }
    $sw.Stop()
    if ($timedOut) {
        $doneStatus = 'timeout'
        $exitCode = 124
    } else {
        $doneStatus = 'completed'
        $exitCode = 0
    }
} catch {
    $doneStatus = 'error'
    $exitCode = 2
    $errorSummary = [string]$_.Exception.Message
    Write-Output ('GUARD_ERR ' + $errorSummary)
} finally {
    $sw.Stop()

    # Stop spawned PID plus BFS descendants and bounded 10s handle-exit wait, isolated in its own catch.
    try {
        if ($rootTargetPid -gt 4) {
            $treePids = @(Get-ChildPidTree -RootPid $rootTargetPid -MaxDepth 4)
            [int[]]$mergedPids = @($treePids | Where-Object { $_ -gt 4 -and $_ -ne $PID } | Sort-Object -Unique)
            [array]::Reverse($mergedPids)
            [int[]]$TargetPids = $mergedPids
            foreach ($targetPidItem in $TargetPids) {
                if ($targetPidItem -gt 4 -and $targetPidItem -ne $PID) {
                    Stop-Process -Id $targetPidItem -Force -ErrorAction SilentlyContinue
                }
            }
            $stopWaitSw = [System.Diagnostics.Stopwatch]::StartNew()
            while ($stopWaitSw.Elapsed.TotalSeconds -lt 10) {
                $anyStillAlive = $false
                foreach ($pidCheck in $TargetPids) {
                    if ($pidCheck -gt 4 -and $pidCheck -ne 0 -and $pidCheck -ne $PID) {
                        $aliveHits = @(Get-Process -Id $pidCheck -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne 0 -and $_.Id -ne 4 -and $_.Id -ne $PID })
                        if ($aliveHits.Count -gt 0) { $anyStillAlive = $true }
                    }
                }
                if (-not $anyStillAlive) { break }
                Start-Sleep -Milliseconds 250
            }
            $stopWaitSw.Stop()
        }
    } catch {
        Write-Output ('GUARD_STOP_WARN ' + [string]$_.Exception.Message)
    }

    # Atomic done marker publish via .tmp + Move-Item -Force, isolated so stop errors never skip it.
    try {
        $elapsedFinal = [int][Math]::Floor($sw.Elapsed.TotalSeconds)
        $doneBody = ('token=' + $doneToken + ' status=' + $doneStatus + ' elapsed_s=' + $elapsedFinal.ToString() + ' target_count=' + ([string]@($TargetPids).Count) + ' script_pid=' + $PID.ToString())
        Set-Content -LiteralPath $doneTmpPath -Value $doneBody -Encoding utf8
        Move-Item -LiteralPath $doneTmpPath -Destination $donePath -Force
    } catch {
        Write-Output ('GUARD_DONE_WARN ' + [string]$_.Exception.Message)
    }

    # Atomic running-to-released marker handoff via Move-Item -Force.
    try {
        if (Test-Path -LiteralPath $runFlagPath) {
            Set-Content -LiteralPath $runFlagPath -Value ("STATUS=released original_status=" + $doneStatus + " utc=" + [DateTime]::UtcNow.ToString('o')) -Encoding utf8
            Move-Item -LiteralPath $runFlagPath -Destination $releasedFlagPath -Force
        }
    } catch {
        Write-Output ('GUARD_RELEASE_WARN ' + [string]$_.Exception.Message)
    }

    # Release process object handles held by the runner.
    try {
        if ($null -ne $proc) {
            $proc.Dispose()
        }
    } catch {
        Write-Output ('GUARD_HANDLE_WARN ' + [string]$_.Exception.Message)
    }
}

if ($timedOut -and $exitCode -ne 124) { $exitCode = 124 }
# Exit numeric code: exit 0 normal completion, exit 124 guest run-budget timeout (GNU timeout convention).
exit $exitCode
'''

_EMERGENCY_PS_TEMPLATE = r'''#Requires -Version 5.1
<#
Bounded operator escalate stop script (generated offline by ReOuterRunGuard.py).
Only explicit integer process IDs (and their bounded BFS descendants) are stopped.
PID 0, PID 4 (System), and this runner's own $PID are always excluded. Never kills by process name.
#>
[CmdletBinding()]
param(
    [int[]]$TargetPids = @()
)

$ErrorActionPreference = 'Continue'
Set-StrictMode -Version 2

__HELPER_BLOCK__

$workFull = [System.IO.Path]::GetFullPath('@GUEST_WORK_DIR@').TrimEnd('\')
$doneToken = '@DONE_TOKEN@'
$doneMarkerHint = '@DONE_MARKER@'
$receiptName = ('guard_escalate_' + $doneToken + '.flag')
$receiptPath = [System.IO.Path]::Combine($workFull, $receiptName)
$receiptTmpPath = $receiptPath + '.tmp'
[int[]]$defaultExplicitPids = [int[]]@(@DEFAULT_PIDS_PS@)

[int[]]$requestedPids = @()
if ($null -ne $TargetPids -and @($TargetPids).Count -gt 0) {
    $requestedPids = @($TargetPids)
} elseif (@($defaultExplicitPids).Count -gt 0) {
    $requestedPids = [int[]]$defaultExplicitPids
}

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$stoppedIds = New-Object 'System.Collections.Generic.List[string]'

if (@($requestedPids).Count -eq 0) {
    Write-Output 'status=no_explicit_target_pids examined_count=0'
    exit 2
}

try {
    if (-not [System.IO.Directory]::Exists($workFull)) {
        [void][System.IO.Directory]::CreateDirectory($workFull)
    }
    [int[]]$rootIds = @()
    foreach ($candidatePid in $requestedPids) {
        [int]$cpid = [int]$candidatePid
        if ($cpid -gt 4 -and $cpid -ne $PID) {
            $rootIds += $cpid
        }
    }
    $rootIds = @($rootIds | Sort-Object -Unique | Select-Object -First 16)
    if (@($rootIds).Count -eq 0) {
        Write-Output 'status=all_explicit_pids_refused filtered_count=0'
        exit 3
    }

    $allTreeRoots = New-Object 'System.Collections.Generic.List[int]'
    foreach ($rootOne in $rootIds) {
        $allTreeRoots.Add([int]$rootOne)
        $childTreeItems = @(Get-ChildPidTree -RootPid $rootOne -MaxDepth 4)
        foreach ($kidOne in $childTreeItems) {
            [int]$kint = [int]$kidOne
            if ($kint -gt 4 -and $kint -ne $PID -and ($allTreeRoots -notcontains $kint)) {
                $allTreeRoots.Add($kint)
            }
        }
    }
    $flatStops = @($allTreeRoots.ToArray() | Sort-Object -Unique)

    foreach ($stopPid in $flatStops) {
        [int]$sp = [int]$stopPid
        if ($sp -gt 4 -and $sp -ne $PID) {
            $directHits = @(Get-Process -Id $sp -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne 0 -and $_.Id -ne 4 -and $_.Id -ne $PID })
            foreach ($ph in $directHits) {
                Stop-Process -Id $ph.Id -Force -ErrorAction SilentlyContinue
                $stoppedIds.Add($ph.Id.ToString())
            }
        }
    }

    $waitSw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($waitSw.Elapsed.TotalSeconds -lt 10) {
        $stillAny = $false
        foreach ($wp in $flatStops) {
            [int]$wpi = [int]$wp
            if ($wpi -gt 4 -and $wpi -ne $PID) {
                $stillList = @(Get-Process -Id $wpi -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne 0 -and $_.Id -ne 4 -and $_.Id -ne $PID })
                if ($stillList.Count -gt 0) { $stillAny = $true }
            }
        }
        if (-not $stillAny) { break }
        Start-Sleep -Milliseconds 250
    }
    $waitSw.Stop()
} finally {
    try {
        if (-not [System.IO.Directory]::Exists($workFull)) {
            [void][System.IO.Directory]::CreateDirectory($workFull)
        }
        $receiptBody = 'token=' + $doneToken + ' status=escalate_completed marker_ref=' + $doneMarkerHint + ' stopped_count=' + $stoppedIds.Count.ToString() + ' utc=' + [DateTime]::UtcNow.ToString('o')
        Set-Content -LiteralPath $receiptTmpPath -Value $receiptBody -Encoding utf8
        Move-Item -LiteralPath $receiptTmpPath -Destination $receiptPath -Force
    } catch {
        Write-Output ('ESCALATE_RECEIPT_WARN ' + [string]$_.Exception.Message)
    }
    $sw.Stop()
}

Write-Output ('status=escalate_completed stopped_count=' + $stoppedIds.Count.ToString())
exit 0
'''


def _ps_array_of_quoted_strings(items: Sequence[str]) -> str:
    if not items:
        return ""
    return ", ".join("'" + s + "'" for s in items)


def _render_ps_template(template: str, replacements: dict[str, str]) -> str:
    template_tokens = set(re.findall(r"@[A-Z][A-Z0-9_]+@", template))
    supplied_keys = set(replacements.keys())
    unused_keys = sorted(supplied_keys - template_tokens)
    omitted_tokens = sorted(template_tokens - supplied_keys)
    if unused_keys or omitted_tokens:
        raise RuntimeError(f"PS template marker mismatch: unused={unused_keys} omitted={omitted_tokens}")
    text = template.replace("__HELPER_BLOCK__", _PS_HELPER_BLOCK.rstrip("\n"))
    for key, val in replacements.items():
        if key not in template:
            raise RuntimeError(f"PS template marker {key!r} absent before replacement")
        text = text.replace(key, val)
    leftover = re.findall(r"@[A-Z][A-Z0-9_]*", text)
    if leftover:
        raise RuntimeError(f"unexpanded PS template markers remaining: {sorted(set(leftover))}")
    text.encode("ascii")
    return text


def build_guest_poll_stop_script_tokens(
    guest_work_dir: Any,
    done_token: Any,
    done_marker_name: Any,
    target_pids: Any = None,
) -> dict[str, Any]:
    """Generate the bounded explicit-PID escalate recovery script.

    Only explicit PIDs in 1..2147483647 (max 16 unique PIDs, never 0 or 4) plus their bounded
    BFS child trees are stopped; if no explicit/default PIDs resolve, script exits 2 with no kill.
    Returns a PsScriptArtifact (a str carrying filename, file_name, and metadata properties and
    supporting s['script_text'] / s['filename'] lookup for mapping-oriented callers).
    """
    work_dir = validate_guest_work_dir(guest_work_dir)
    token = validate_done_token(done_token)
    marker = validate_done_marker_name(done_marker_name)
    valid_pids = validate_target_pids(target_pids)
    pids_ps = ""
    if valid_pids:
        pids_ps = ", ".join(str(p) for p in valid_pids)

    script_text = _render_ps_template(
        _EMERGENCY_PS_TEMPLATE,
        {
            "@GUEST_WORK_DIR@": work_dir,
            "@DONE_TOKEN@": token,
            "@DONE_MARKER@": marker,
            "@DEFAULT_PIDS_PS@": pids_ps,
        },
    )
    metadata = {
        "maturity": MATURITY_LABEL,
        "ascii_only": True,
        "kills_by_name": False,
        "excluded_special_pids": [0, 4],
        "max_root_pids": 16,
        "bfs_source_class": "Win32_Process",
        "bfs_adjudicator_field": "ParentProcessId",
        "bfs_max_depth": 4,
        "embedded_explicit_pids": valid_pids,
        "script_sha256": hashlib.sha256(script_text.encode("ascii")).hexdigest(),
        "script_size_bytes": len(script_text.encode("ascii")),
    }
    return PsScriptArtifact(script_text, POLL_STOP_GUARD_FILENAME, metadata)


def build_guest_watchdog_scripts(
    *,
    exp_id: Any = "guard_exp",
    guest_work_dir: Any = "C:\\lab\\run",
    program_name_or_relative_exe: Any = "sample.exe",
    done_marker_name: Any = "guard_done.flag",
    done_token: Any = "DONE",
    guest_script_args: Sequence[str] | None = None,
    guest_run_budget_s: Any = 120,
    guest_stop_grace_s: Any = 20,
    heartbeat_interval_s: Any = 2,
    target_pids: Any = None,
    pre_run_upload_s: Any = 60,
    pre_run_restore_s: Any = 45,
    post_run_dump_s: Any = 60,
    post_stop_poll_s: Any = 10,
    host_rollback_restore_s: Any = 90,
    host_overhead_s: Any = 5,
    outer_margin_min_s: Any = 45,
    outer_safety_factor: Any = 1.25,
) -> dict[str, Any]:
    """Render the guest runner watchdog and bounded escalate stop PowerShell scripts."""
    exp = validate_exp_id(exp_id)
    work_dir = validate_guest_work_dir(guest_work_dir)
    rel_exe = validate_relative_exe(program_name_or_relative_exe)
    marker = validate_done_marker_name(done_marker_name)
    token = validate_done_token(done_token)
    gargs = validate_guest_script_args(guest_script_args)
    valid_pids = validate_target_pids(target_pids)

    hb_dec = _decimal_exact(heartbeat_interval_s, "heartbeat_interval_s")
    if hb_dec < Decimal(1) or hb_dec > Decimal(86400):
        raise BudgetInputError(f"heartbeat_interval_s must lie in 1..86400 (got {heartbeat_interval_s!r})")
    hb_int = math.ceil(hb_dec)

    budget = build_deadline_budget(
        guest_run_budget_s,
        guest_stop_grace_s=guest_stop_grace_s,
        pre_run_upload_s=pre_run_upload_s,
        pre_run_restore_s=pre_run_restore_s,
        post_run_dump_s=post_run_dump_s,
        post_stop_poll_s=post_stop_poll_s,
        host_rollback_restore_s=host_rollback_restore_s,
        host_overhead_s=host_overhead_s,
        outer_margin_min_s=outer_margin_min_s,
        outer_safety_factor=outer_safety_factor,
    )

    args_ps = _ps_array_of_quoted_strings(gargs)
    runner_text = _render_ps_template(
        _RUNNER_PS_TEMPLATE,
        {
            "@RUN_BUDGET@": str(budget["guest_run_budget_s"]),
            "@STOP_GRACE@": str(budget["guest_stop_grace_s"]),
            "@HEARTBEAT_EVERY@": str(hb_int),
            "@GUEST_WORK_DIR@": work_dir,
            "@REL_EXE@": rel_exe,
            "@DONE_MARKER@": marker,
            "@DONE_TOKEN@": token,
            "@GUEST_ARGS_PS@": args_ps,
        },
    )
    emergency_artifact = build_guest_poll_stop_script_tokens(
        work_dir, token, marker, target_pids=valid_pids
    )
    emergency_text = str(emergency_artifact)

    _assert_generated_ps_contract(runner_text)
    _assert_generated_ps_contract(emergency_text)

    runner_bytes = runner_text.encode("utf-8")
    emergency_bytes = emergency_text.encode("utf-8")
    generator_metadata = {
        "schema": "re-outer-run-guard-scripts/1",
        "maturity": MATURITY_LABEL,
        "exp_id": exp,
        "guest_work_dir": work_dir,
        "program_name_or_relative_exe": rel_exe,
        "done_marker_name": marker,
        "done_token": token,
        "guest_script_args": gargs,
        "guest_run_budget_s": budget["guest_run_budget_s"],
        "guest_stop_grace_s": budget["guest_stop_grace_s"],
        "heartbeat_interval_s": int(hb_int),
        "target_pids": valid_pids,
        "runner_ps1_filename": RUNNER_PS1_FILENAME,
        "emergency_ps1_filename": EMERGENCY_PS1_FILENAME,
        "logical_escalate_filename": POLL_STOP_GUARD_FILENAME,
        "suggested_typical_outer_budget_plan": budget,
        "server_timeout_budget_note": (
            "For Invoke-ReGuest.py --exec-file usage, --timeout sets guest_exec timeout_seconds=N and "
            "MCP budget=N+20s. Choose server N > guest_quiesce_confirm_s and < outer_hard_deadline_s "
            "so guest stop and marker publish precede both guest_exec timeout and outer shell timeout."
        ),
        "liveness_markers": {
            "running_marker": "guard_running.flag",
            "released_marker": "guard_released.flag",
            "heartbeat_log": "guard_heartbeat.log",
            "done_marker": marker,
        },
        "emergency_metadata": emergency_artifact.metadata,
        "script_hashes_utf8": {
            RUNNER_PS1_FILENAME: hashlib.sha256(runner_bytes).hexdigest(),
            EMERGENCY_PS1_FILENAME: hashlib.sha256(emergency_bytes).hexdigest(),
        },
        "script_sizes_bytes": {
            RUNNER_PS1_FILENAME: len(runner_bytes),
            EMERGENCY_PS1_FILENAME: len(emergency_bytes),
        },
    }
    return {
        "runner_script_text": runner_text,
        "emergency_stop_script_text": emergency_text,
        "generator_metadata": generator_metadata,
    }


def _assert_generated_ps_contract(text: str) -> None:
    text.encode("ascii")
    lower_txt = text.lower()
    forbidden_phrases = (
        "stop-process -name",
        "get-process -name",
        "taskkill",
        "bcdedit",
        "reboot",
        "restart-computer",
        "stop-computer",
        "invoke-expression",
    )
    for bad in forbidden_phrases:
        if bad in lower_txt:
            raise RuntimeError(f"internal PS guard rejected forbidden phrase {bad!r}")
    if re.search(r"Get-Process(?!\s+-Id)", text) is not None:
        raise RuntimeError("internal PS guard rejected unfiltered Get-Process usage")
    for required_piece in ("ParentProcessId", "Stop-Process -Id", "try", "finally", "Move-Item"):
        if required_piece not in text:
            raise RuntimeError(f"internal PS guard missing required construct {required_piece!r}")


def _serialized_error(code: str, message: str) -> dict[str, Any]:
    return {
        "status": "error",
        "ok": False,
        "error_code": code,
        "error_type": code,
        "message": str(message),
    }


def _emit_single_json(obj: dict[str, Any]) -> None:
    payload_bytes = (json.dumps(obj, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
    bin_stream = getattr(sys.stdout, "buffer", None)
    if bin_stream is not None:
        bin_stream.write(payload_bytes)
        bin_stream.flush()
        return
    sys.stdout.write(payload_bytes.decode("utf-8"))


def _validate_cli_out_dir(path_text: Any) -> Path:
    if not isinstance(path_text, str) or not path_text.strip():
        raise BudgetInputError("--out must be a non-empty explicit directory path")
    raw = path_text.strip()
    if "\x00" in raw or "\r" in raw or "\n" in raw:
        raise BudgetInputError("--out contains refused control characters")
    candidate = Path(raw).resolve()
    root_anchor = Path(candidate.anchor).resolve()
    if candidate == root_anchor or candidate.parent == candidate:
        raise BudgetInputError(f"--out must not be a filesystem or drive root: {candidate}")

    protected_dirs: set[str] = set()
    if os.name == "nt":
        for env_key in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "USERPROFILE"):
            env_val = os.environ.get(env_key)
            if env_val:
                with suppress(OSError):
                    protected_dirs.add(os.path.normcase(str(Path(env_val).resolve())))
        for extra in ("C:\\", "C:\\Windows", "C:\\Windows\\System32"):
            protected_dirs.add(os.path.normcase(str(Path(extra).resolve())))
    protected_dirs.update({os.path.normcase(str(Path(p).resolve())) for p in ("/", "/bin", "/etc", "/usr", "/var")})
    if os.path.normcase(str(candidate)) in protected_dirs:
        raise BudgetInputError(f"--out points to a protected system/user root directory: {candidate}")
    if candidate.exists() and not candidate.is_dir():
        raise BudgetInputError(f"--out exists and is not a directory: {candidate}")
    return candidate


def _atomic_write_bytes_file(dest_path: Path, data: bytes) -> None:
    parent = dest_path.parent
    tmp_path = parent / f"{dest_path.name}.tmp.{os.getpid()}"
    try:
        with open(tmp_path, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest_path)
    finally:
        if tmp_path.exists():
            with suppress(OSError):
                tmp_path.unlink()


def _run_self_test() -> dict[str, Any]:
    checks: list[tuple[str, bool]] = []

    def record(name: str, fn: Any) -> None:
        try:
            ok_flag = bool(fn())
        except Exception:
            ok_flag = False
        checks.append((name, ok_flag))

    def refused(fn: Any) -> bool:
        try:
            fn()
            return False
        except BudgetInputError:
            return True

    b0 = build_deadline_budget(120, pre_run_restore_s=30, pre_run_upload_s=45)
    record("default_quiesce_identity", lambda: b0["guest_quiesce_confirm_s"] - 20 == 75 + 120)
    record("default_exact_sums", lambda: (b0["post_run_allowance_s"] == 165 and b0["base_work_sum_s"] == 380))
    record("default_exact_margin_95_outer_485", lambda: (b0["margin_s"] == 95 and b0["outer_hard_deadline_s"] == 475))
    record("outer_lower_bound_holds", lambda: b0["outer_hard_deadline_s"] >= b0["guest_quiesce_confirm_s"] + b0["post_run_allowance_s"] + b0["outer_margin_min_s"])
    record("exact_lead_identity", lambda: b0["outer_hard_deadline_s"] - 195 == 20 + 165 + 95)
    def check_decimal_drift_case() -> bool:
        base_offset_fixed = (30 + 45) + 10 + 20  # restore + upload + run(10) + grace(20) = 105
        for sf_text in ("1.1", "1.2", "1.3"):
            for target_base in range(200, 3000):
                naive_float_margin_ceil = math.ceil(target_base * (float(sf_text) - 1.0))
                exact_dec_margin_ceil = math.ceil(Decimal(target_base) * (Decimal(sf_text) - Decimal("1")))
                if naive_float_margin_ceil != exact_dec_margin_ceil:
                    dump_need = target_base - base_offset_fixed
                    if dump_need < 0:
                        continue
                    plan_d = build_deadline_budget(
                        10,
                        pre_run_restore_s=30,
                        pre_run_upload_s=45,
                        post_run_dump_s=dump_need,
                        post_stop_poll_s=0,
                        host_rollback_restore_s=0,
                        host_overhead_s=0,
                        outer_safety_factor=float(sf_text),
                        outer_margin_min_s=15,
                    )
                    return (
                        plan_d["base_work_sum_s"] == target_base
                        and plan_d["margin_s"] == max(15, exact_dec_margin_ceil)
                        and plan_d["margin_s"] != max(15, naive_float_margin_ceil)
                    )
        return False

    record("decimal_safety_factor_no_float_drift", check_decimal_drift_case)
    adapter_p = compute_outer_budget_plan(30, 45, 120, 10, 60, 90)
    record("compute_outer_budget_plan_adapter_consistent", lambda: adapter_p["recommended_outer_deadline_s"] == adapter_p["guest_quiesce_target_s"] + adapter_p["post_run_allowance_s"] + adapter_p["outer_margin_s"])
    adapter_s = render_guest_watchdog_ps("exp01", "C:\\lab\\adaptrun")
    record("render_guest_watchdog_ps_adapter_consistent", lambda: adapter_s["watchdog_script_text"] == adapter_s["runner_script_text"] and adapter_s["metadata"]["exp_id"] == "exp01")

    record("refuses_bool_true_run", lambda: refused(lambda: build_deadline_budget(True)))
    record("refuses_bool_false_upload", lambda: refused(lambda: build_deadline_budget(10, pre_run_upload_s=False)))
    record("refuses_nan_run", lambda: refused(lambda: build_deadline_budget(float("nan"))))
    record("refuses_inf_factor", lambda: refused(lambda: build_deadline_budget(10, outer_safety_factor=float("inf"))))
    record("refuses_zero_run", lambda: refused(lambda: build_deadline_budget(0)))
    record("refuses_low_grace", lambda: refused(lambda: build_deadline_budget(10, guest_stop_grace_s=9)))
    record("refuses_low_outer_margin_min", lambda: refused(lambda: build_deadline_budget(10, outer_margin_min_s=14)))
    record("refuses_low_safety_factor", lambda: refused(lambda: build_deadline_budget(10, outer_safety_factor=0.5)))
    record("refuses_week_overflow", lambda: refused(lambda: build_deadline_budget(MAX_BUDGET_S + 1)))

    for sp_index, bad_sp in enumerate(("x; rm -rf /", "$(id)", "x`id`", "a\nb.py", "two words.py", 'q".py')):
        record(f"refuses_bad_script_{sp_index}", lambda bad_sp=bad_sp: refused(lambda: build_outer_bash_guard_command(bad_sp, 30)))

    wg = build_outer_bash_guard_command("F:/tools/run_controller.py", 120, ["--mode=run", "--n=3"])
    record("bash_wrap_contains_timeout_shape", lambda: wg["bash_command_text"].startswith("timeout --signal=TERM --kill-after=15 ") and f"{wg['outer_hard_deadline_s']}s python -B F:/tools/run_controller.py" in wg["bash_command_text"])
    record("bash_wrap_no_newline_backtick", lambda: "\n" not in wg["bash_command_text"] and "`" not in wg["bash_command_text"] and wg["warning"])

    sc = build_guest_watchdog_scripts()
    rt = sc["runner_script_text"]
    et = sc["emergency_stop_script_text"]
    record("runner_ps_ascii_only", lambda: (rt.encode("ascii"), True)[1])
    record("emergency_ps_ascii_only", lambda: (et.encode("ascii"), True)[1])
    record("runner_has_bfs_parentprocessid", lambda: "ParentProcessId" in rt and "Get-ChildPidTree" in rt)
    record("runner_has_stop_process_id_not_name", lambda: "Stop-Process -Id" in rt and "Stop-Process -Name" not in rt and "Stop-Process -Name" not in et)
    record("runner_try_finally_atomic_tmp_move", lambda: all(tok in rt for tok in ("try {", "} finally {", ".tmp", "Move-Item", "124")))
    record("runner_running_and_released_markers", lambda: "guard_running.flag" in rt and "guard_released.flag" in rt)
    record("runner_present_exact_runtime_containment_guard", lambda: r"if (-not $exeFull.StartsWith($workFull + '\')) { exit 3 }" in rt)
    record("emergency_default_no_unsafe_kill", lambda: "$defaultExplicitPids" in et and "Stop-Process -Id" in et)

    record("refuses_workdir_quote_newline_space_traversal", lambda: all(
        refused(lambda wd=wd: build_guest_watchdog_scripts(guest_work_dir=wd))
        for wd in ("C:\\lab\\r'un", "C:\\lab\\$x", "C:\\lab\\a\nb", "C:\\lab\\two words", "C:\\lab\\..")
    ))
    record("refuses_program_traversal_and_dot_prefix", lambda: all(
        refused(lambda p=pp: build_guest_watchdog_scripts(program_name_or_relative_exe=p))
        for pp in ("..\\evil.exe", ".hidden.exe", "..\\x.exe")
    ))
    record("refuses_bad_done_token", lambda: refused(lambda: build_guest_watchdog_scripts(done_token="'$x")) and refused(lambda: build_guest_watchdog_scripts(done_token="$(id)")))
    record("refuses_bad_target_pids", lambda: all(refused(lambda tp=tp: build_guest_poll_stop_script_tokens("C:\\lab\\run", "DONE", "guard_done.flag", tp)) for tp in ([0], [4], [True], [2147483648], list(range(101, 118)))))
    bad_exp_samples = ("$(whoami)", 'evil"d', "a\nb", "\u202e", "-lead", "a;b")
    record("refuses_exp_id_injection", lambda: all(refused(lambda x=x: validate_exp_id(x)) for x in bad_exp_samples))

    p_shell_error_raised = False
    try:
        _GuardArgumentParser(prog="selftest-probe").error("synthetic parse failure")
    except BudgetInputError:
        p_shell_error_raised = True
    _ = p_shell_error_raised
    record("custom_argparse_error_raises_budget_error", lambda: p_shell_error_raised)

    failed_checks = [name for name, ok_f in checks if not ok_f]
    passed_n = sum(1 for _, ok_f in checks if ok_f)
    return {
        "status": "pass" if not failed_checks else "fail",
        "ok": not failed_checks,
        "count": len(checks),
        "passed": passed_n,
        "failed": len(failed_checks),
        "failures": failed_checks,
        "maturity": MATURITY_LABEL,
    }


def build_cli_parser() -> _GuardArgumentParser:
    parser = _GuardArgumentParser(
        prog="ReOuterRunGuard.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="subcommand")

    def add_budget_options(p_obj: argparse.ArgumentParser, run_required: bool, run_default: Any = None) -> None:
        p_obj.add_argument("--guest-run-budget-s", type=_cli_float, required=run_required, default=run_default)
        p_obj.add_argument("--guest-stop-grace-s", type=_cli_float, default=20)
        p_obj.add_argument("--pre-run-upload-s", type=_cli_float, default=60)
        p_obj.add_argument("--pre-run-restore-s", type=_cli_float, default=45)
        p_obj.add_argument("--post-run-dump-s", type=_cli_float, default=60)
        p_obj.add_argument("--post-stop-poll-s", type=_cli_float, default=10)
        p_obj.add_argument("--host-rollback-restore-s", type=_cli_float, default=90)
        p_obj.add_argument("--host-overhead-s", type=_cli_float, default=5)
        p_obj.add_argument("--outer-margin-min-s", type=_cli_float, default=45)
        p_obj.add_argument("--outer-safety-factor", type=_cli_float, default=1.25)

    p_plan = sub.add_parser("plan-budget", help="Print exact integer deadline budget plan as single-line JSON")
    add_budget_options(p_plan, True)
    p_plan.set_defaults(_route="plan-budget")

    p_wrap = sub.add_parser("wrap-bash", help="Compose outer Bash timeout wrapper command string")
    p_wrap.add_argument("--script-path", required=True)
    p_wrap.add_argument("--inner-arg", action="append", dest="inner_args", default=[])
    p_wrap.add_argument("--kill-after-s", type=_cli_float, default=15)
    add_budget_options(p_wrap, True)
    p_wrap.set_defaults(_route="wrap-bash")

    p_render = sub.add_parser("render-guest-scripts", help="Render ASCII guest watchdog PowerShell scripts")
    p_render.add_argument("--exp-id", default="guard_exp")
    p_render.add_argument("--guest-work-dir", default="C:\\lab\\run")
    p_render.add_argument("--program-name-or-relative-exe", "--program-name", dest="program_name_or_relative_exe", default="sample.exe")
    p_render.add_argument("--done-marker-name", default="guard_done.flag")
    p_render.add_argument("--done-token", default="DONE")
    p_render.add_argument("--guest-script-arg", "--guest-arg", action="append", dest="guest_script_args", default=[])
    p_render.add_argument("--heartbeat-interval-s", type=_cli_float, default=2)
    p_render.add_argument("--target-pid", action="append", type=_cli_strict_int, dest="target_pids", default=[])
    p_render.add_argument("--out", default=None)
    add_budget_options(p_render, False, 120)
    p_render.set_defaults(_route="render-guest-scripts")
    return parser


def _cli_float(text: str) -> float:
    if not isinstance(text, str):
        raise ValueError("expected string value")
    if text.strip().lower() in ("true", "false"):
        raise ValueError("boolean strings are not valid numeric budgets")
    try:
        v = float(text)
    except ValueError as exc:
        raise ValueError(f"not a float: {text!r}") from exc
    return v


def _cli_strict_int(text: str) -> int:
    if not isinstance(text, str) or not re.fullmatch(r"[0-9]{1,10}", text):
        raise ValueError(f"not a non-negative integer literal: {text!r}")
    return int(text)


def _ns_budget_kwargs(ns: argparse.Namespace) -> dict[str, Any]:
    return {
        "guest_stop_grace_s": ns.guest_stop_grace_s,
        "pre_run_upload_s": ns.pre_run_upload_s,
        "pre_run_restore_s": ns.pre_run_restore_s,
        "post_run_dump_s": ns.post_run_dump_s,
        "post_stop_poll_s": ns.post_stop_poll_s,
        "host_rollback_restore_s": ns.host_rollback_restore_s,
        "host_overhead_s": ns.host_overhead_s,
        "outer_margin_min_s": ns.outer_margin_min_s,
        "outer_safety_factor": ns.outer_safety_factor,
    }


def _dispatch_cli(subcommand: str, ns: argparse.Namespace) -> dict[str, Any]:
    if hasattr(ns, "guest_run_budget_s") and ns.guest_run_budget_s is None and subcommand != "render-guest-scripts":
        raise BudgetInputError("--guest-run-budget-s is required")
    kwargs = _ns_budget_kwargs(ns)
    if subcommand == "plan-budget":
        return build_deadline_budget(ns.guest_run_budget_s, **kwargs)
    if subcommand == "wrap-bash":
        return build_outer_bash_guard_command(
            ns.script_path,
            ns.guest_run_budget_s,
            inner_args=ns.inner_args,
            kill_after_s=ns.kill_after_s,
            **kwargs,
        )
    if subcommand == "render-guest-scripts":
        scripts = build_guest_watchdog_scripts(
            exp_id=ns.exp_id,
            guest_work_dir=ns.guest_work_dir,
            program_name_or_relative_exe=ns.program_name_or_relative_exe,
            done_marker_name=ns.done_marker_name,
            done_token=ns.done_token,
            guest_script_args=ns.guest_script_args,
            guest_run_budget_s=ns.guest_run_budget_s,
            guest_stop_grace_s=kwargs.pop("guest_stop_grace_s"),
            heartbeat_interval_s=ns.heartbeat_interval_s,
            target_pids=ns.target_pids,
            **kwargs,
        )
        runner_text = scripts["runner_script_text"]
        emergency_text = scripts["emergency_stop_script_text"]
        runner_bytes = runner_text.encode("utf-8")
        emergency_bytes = emergency_text.encode("utf-8")
        base_receipt: dict[str, Any] = {
            "status": "pass",
            "ok": True,
            "maturity": MATURITY_LABEL,
            "runner_filename": RUNNER_PS1_FILENAME,
            "emergency_filename": EMERGENCY_PS1_FILENAME,
            "runner_size_bytes": len(runner_bytes),
            "emergency_size_bytes": len(emergency_bytes),
            "runner_sha256": hashlib.sha256(runner_bytes).hexdigest(),
            "emergency_sha256": hashlib.sha256(emergency_bytes).hexdigest(),
            "sha256_of_scripts": {
                RUNNER_PS1_FILENAME: hashlib.sha256(runner_bytes).hexdigest(),
                EMERGENCY_PS1_FILENAME: hashlib.sha256(emergency_bytes).hexdigest(),
            },
            "generator_metadata": scripts["generator_metadata"],
            "written_to_disk": False,
        }
        if ns.out is not None:
            out_dir = _validate_cli_out_dir(ns.out)
            os.makedirs(out_dir, exist_ok=True)
            runner_dest = out_dir / RUNNER_PS1_FILENAME
            emergency_dest = out_dir / EMERGENCY_PS1_FILENAME
            _atomic_write_bytes_file(runner_dest, runner_bytes)
            _atomic_write_bytes_file(emergency_dest, emergency_bytes)
            # Read exact on-disk bytes through open() so file hash receipts match disk bytes byte-for-byte.
            with open(runner_dest, "rb") as f_r:
                real_runner_disk = f_r.read()
            with open(emergency_dest, "rb") as f_e:
                real_emergency_disk = f_e.read()
            if real_runner_disk != runner_bytes or real_emergency_disk != emergency_bytes:
                raise OSError("on-disk atomic script verification failed byte comparison")
            base_receipt.update(
                {
                    "written_to_disk": True,
                    "out_dir": str(out_dir),
                    "runner_path": str(runner_dest),
                    "emergency_path": str(emergency_dest),
                    "runner_size_bytes": len(real_runner_disk),
                    "emergency_size_bytes": len(real_emergency_disk),
                    "runner_sha256": hashlib.sha256(real_runner_disk).hexdigest(),
                    "emergency_sha256": hashlib.sha256(real_emergency_disk).hexdigest(),
                    "sha256_of_scripts": {
                        RUNNER_PS1_FILENAME: hashlib.sha256(real_runner_disk).hexdigest(),
                        EMERGENCY_PS1_FILENAME: hashlib.sha256(real_emergency_disk).hexdigest(),
                    },
                    "file_sha256_by_full_path": {
                        str(runner_dest): hashlib.sha256(real_runner_disk).hexdigest(),
                        str(emergency_dest): hashlib.sha256(real_emergency_disk).hexdigest(),
                    },
                    "files": [
                        {
                            "path": str(runner_dest),
                            "size_bytes": len(real_runner_disk),
                            "sha256": hashlib.sha256(real_runner_disk).hexdigest(),
                        },
                        {
                            "path": str(emergency_dest),
                            "size_bytes": len(real_emergency_disk),
                            "sha256": hashlib.sha256(real_emergency_disk).hexdigest(),
                        },
                    ],
                }
            )
        else:
            base_receipt["runner_script_text"] = runner_text
            base_receipt["emergency_stop_script_text"] = emergency_text
        return base_receipt
    raise BudgetInputError(f"unsupported subcommand {subcommand!r}")


def _fold_option_attached_values(raw_args: Sequence[str]) -> list[str]:
    """Fold `--inner-arg --switch` into `--inner-arg=--switch` when value matches strict charset.

    Python's stock argparse mistakes option-looking values ('--foo') for new option flags when
    separated by a space. Folding only strict-whitelist value tokens with '=' removes ambiguity
    while leaving unsafe tokens untouched for normal clean JSON refusal (exit 2).
    """
    inner_safe = re.compile(r"^[A-Za-z0-9_./:=,+%-]{1,256}$")
    guest_safe = re.compile(r"^[A-Za-z0-9_=,.-]{1,160}$")
    conv_rules = {
        "--inner-arg": inner_safe,
        "--guest-script-arg": guest_safe,
        "--guest-arg": guest_safe,
    }
    out_list: list[str] = []
    i_idx = 0
    items = list(raw_args)
    while i_idx < len(items):
        tok = items[i_idx]
        pat_rx = conv_rules.get(tok)
        if pat_rx is not None and i_idx + 1 < len(items):
            nxt = items[i_idx + 1]
            if isinstance(nxt, str) and pat_rx.fullmatch(nxt) is not None:
                out_list.append(f"{tok}={nxt}")
                i_idx += 2
                continue
        out_list.append(tok)
        i_idx += 1
    return out_list


def main(argv: Sequence[str] | None = None) -> int:
    raw_input_args = list(sys.argv[1:] if argv is None else argv)
    args_in = _fold_option_attached_values(raw_input_args)
    if args_in == ["--self-test"]:
        res = _run_self_test()
        _emit_single_json(res)
        return 0 if res["status"] == "pass" else 1
    if any(flag in ("--help", "-h") for flag in args_in):
        hp = build_cli_parser()
        _emit_single_json(
            {
                "status": "ok",
                "ok": True,
                "usage": hp.format_usage().strip(),
                "subcommands": ["plan-budget", "wrap-bash", "render-guest-scripts"],
                "options_top": ["--help (or -h) single-line JSON", "--self-test single-line JSON no writes no stdin"],
                "help": hp.format_help(),
            }
        )
        return 0
    try:
        parser = build_cli_parser()
        ns = parser.parse_args(args_in)
        if not getattr(ns, "_route", None):
            raise BudgetInputError("a subcommand is required (plan-budget, wrap-bash, render-guest-scripts, or --self-test)")
        route = ns._route
        result_obj = _dispatch_cli(route, ns)
        _emit_single_json(result_obj)
        return 0
    except BudgetInputError as exc:
        _emit_single_json(_serialized_error("BudgetInputError", str(exc)))
        return 2
    except (ValueError, InvalidOperation) as exc:
        _emit_single_json(_serialized_error(type(exc).__name__, str(exc)))
        return 2
    except OSError as exc:
        _emit_single_json(_serialized_error("OSError", str(exc)))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
