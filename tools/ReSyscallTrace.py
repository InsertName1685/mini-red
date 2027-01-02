#!/usr/bin/env python3
"""Offline guest syscall trace planner and pulled trace-artifact streaming verifier (stdlib-only).

PURITY & SAFETY CONTRACT
- NEVER imports or calls ``subprocess`` and NEVER runs PowerShell, Hyper-V cmdlets, WPR, logman,
  kd.exe, or any VM/debugger control tool. All helpers (`plan`, `verify`) are pure local logic
  plus ordinary stdlib file hashing / line / CSV / XML streaming on host filesystem paths.
- A live trace experiment requires a single operator holding the `vm:<vm_name>` lease and the
  host ReVmLock process lock (already enforced inside Invoke-ReGuest.py unless `--no-lock`).

CAPABILITY HONESTY
- Windows 10/11 ETW kernel providers are provider- and keyword-filtered streams for lifecycle
  and I/O activity, NOT a complete universal "every syscall opcode number for all processes"
  stream. Use selective `kd-breakpoints` on `nt!Nt*` / `module!Routine` for exact syscall entry
  observation, with explicit timing/risk acknowledgements.
- This module never claims syscall events when files are missing, empty, unparseable, or unverified.

EXIT CODES
- `plan`:   0 on success; 2 on refusal or invalid arguments (structured JSON on stdout).
- `verify`: 0 on verified_complete_manifest or verified_partial_stream;
            1 on verification_failed; 2 on invalid arguments.
- `--self-test`: 0 on pass, 1 on failure.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Sequence

SCHEMA_VERSION = 1

EXPERIMENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
VM_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_. -]{0,63}$")
OWNER_RE = re.compile(r"^[A-Za-z0-9_.:@/\\-]{1,128}$")
CASE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
SYMBOL_RE = re.compile(r"^[A-Za-z0-9_]+![A-Za-z0-9_?$@]+$")
WILDCARD_SYMBOL_RE = re.compile(r"^[A-Za-z0-9_]+![A-Za-z0-9_?$@*]+$")
PROVIDER_NAME_RE = re.compile(r"^[A-Za-z0-9_.{}-]{1,128}$")
WPR_PROFILE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
PROCESS_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")
GUEST_PATH_RE = re.compile(r"^[A-Za-z]:\\lab\\[A-Za-z0-9_.-]+(?:\\[A-Za-z0-9_.-]+)*$")
MAC_HASH_RE = re.compile(r"^[0-9a-fA-F]{64}$")
TS_FIELD_RE = re.compile(r"(?:clock-time|timestamp|time)\s*[=:]\s*(0x[0-9a-fA-F]+|[0-9]+:[0-9A-Fa-f]{1,16}|[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)

MIN_DURATION_S = 1
DEFAULT_DURATION_S = 60
MAX_DURATION_S = 3600
HARD_MAX_DURATION_S = 86400
DEFAULT_KD_SYMBOL_CAP = 64
HARD_KD_SYMBOL_CAP = 512
KISYSCALL_WIDE_LEAVES = {"kisystemcall64", "kisystemcall64shadow"}
TRACERPT_FORMATS = {"csv": "CSV", "xml": "XML"}

MODE_ALIASES = {
    "etw-wpr": "etw-wpr",
    "wpr": "etw-wpr",
    "etw-logman": "etw-logman",
    "logman": "etw-logman",
    "kd-breakpoints": "kd-breakpoints",
    "kd": "kd-breakpoints",
    "procmon": "procmon",
    "ttd": "ttd",
    "hyperdbg-syscall": "hyperdbg-syscall",
    "hyperdbg": "hyperdbg-syscall",
}

ETW_PROVIDER_GROUPS: dict[str, dict[str, str]] = {
    "process_thread_image": {
        "provider": "Microsoft-Windows-Kernel-Process",
        "guid": "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}",
        "coverage": "process/thread/image lifecycle events (process/thread start-stop, image load; NOT syscall numbers)",
    },
    "file": {
        "provider": "Microsoft-Windows-Kernel-File",
        "guid": "{EDD08927-9CC4-4E65-B970-C2560FB5C289}",
        "coverage": "file create/read/write/set-information I/O activity",
    },
    "registry": {
        "provider": "Microsoft-Windows-Kernel-Registry",
        "guid": "{70EB4F03-C1DE-4F73-A051-33D13D5413BD}",
        "coverage": "registry key/value open/query/set/delete activity",
    },
    "network": {
        "provider": "Microsoft-Windows-Kernel-Network",
        "guid": "{7DD6F968-D2A0-4BF1-A326-BB9C25F32E48}",
        "coverage": "TCP/UDP kernel transport activity (availability varies by Windows build)",
    },
}
DEFAULT_WPR_PROFILES = ["CPU", "FirstLevelTriage", "FileIO", "Registry", "Networking"]

KD_COMPLETE_MARKER = "MRED_KD_TRACE_COMPLETE"
SHA256_PLACEHOLDER = "TO_FILL_AFTER_HASHING_OR_USE_GUEST_MANIFEST"

TEXT_EXTENSIONS = {".csv", ".xml", ".txt", ".log", ".kdlog", ".out"}
BINARY_ETL_EXT = ".etl"
TRUNCATION_PHRASES = (
    "events lost",
    "lost events",
    "event buffer overflow",
    "buffers lost",
    "maximum log size reached",
    "trace file size limit",
    "trace truncated",
)
AUX_TEXT_TOKENS = ("status", "command", "manifest", "tracerpt", "verify_after", "provider_avail", "marker")

ETW_SYSCALL_LIMITATION_TEXT = (
    "Windows 10/11 ETW provider caveat: kernel ETW providers (Kernel-Process for process/thread/image lifecycle, "
    "Kernel-File, Kernel-Registry, Kernel-Network) emit provider-filtered and keyword-filtered lifecycle / I/O / "
    "activity events, NOT a complete universal syscall opcode-number stream for every syscall across all processes. "
    "Exact keywords/event IDs and even provider availability vary by OS build: verify with `logman query providers` "
    "in the guest and treat post-export CSV/XML counts as ETW event coverage, never as exhaustive syscall-subnumber truth. "
    "For exact entry observation on specific syscall routines use kd-breakpoints on selective nt!Nt* or module!Routine."
)

TIMING_PERTURBATION_CORE_WARNING = (
    "rdtsc / timing-sensitivity warning: tracing perturbs guest timing. On anti-tamper targets with rdtsc/tsc checks, "
    "prefer selective nt!Nt* (or specific module!Routine) breakpoints or narrow provider-filtered ETW over "
    "trace-everything. KiSystemCall64 / KiSystemCall64Shadow breakpoints trap every system-wide syscall, creating "
    "orders-of-magnitude rdtsc offsets and severe KDNET load; they are refused unless --allow-kisyscall-wide is explicit."
)

KD_LOG_LOCATION_NOTE = (
    "kd `.logopen` writes its log on the machine running kd.exe: for host-side KDNET `kd.exe` that is a host-local path; "
    "for an in-guest local debugger it is a guest path. If driving kd via MCP (`kd_execute` / `kd_wait_for_event`), "
    "save the kd transcript or host `.logopen` log under expected local_name in the host artifact directory before verifying."
)


class SafetyGateError(ValueError):
    """Deterministic safety-gate or input-format refusal with structured reason code."""

    def __init__(self, reason: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": False,
            "status": "error",
            "tool": "ReSyscallTrace.py",
            "error": self.message,
            "message": self.message,
            "reason": self.reason,
            "rejected": True,
            "details": self.details,
        }


# ---------------------------------------------------------------------------
# Validators (pure, VM-free)
# ---------------------------------------------------------------------------


def _split_list_values(values: Sequence[str] | str | None) -> list[str]:
    if values is None:
        return []
    items: Sequence[str] = [values] if isinstance(values, str) else values
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, str):
            raise SafetyGateError("invalid_list_item_type", f"expected string list entry, got {type(item).__name__}")
        for part in item.split(","):
            s = part.strip()
            if s and s.lower() not in seen:
                seen.add(s.lower())
                out.append(s)
    return out


def ps_quote(value: str) -> str:
    if "'" in value or "`" in value or "\n" in value or "\r" in value:
        raise SafetyGateError("powershell_quote_invariant", f"value {value!r} contains single quote, backtick, or newline; refused in PowerShell script interpolation")
    return f"'{value}'"


def validate_experiment_id(experiment_id: str) -> str:
    if not isinstance(experiment_id, str) or not EXPERIMENT_ID_RE.fullmatch(experiment_id):
        raise SafetyGateError("unsafe_experiment_id", f"experiment_id must match {EXPERIMENT_ID_RE.pattern} (alphanumeric/dot/dash/underscore, no spaces, quotes, or shell metacharacters)", {"value": experiment_id})
    if ".." in experiment_id or experiment_id.endswith("."):
        raise SafetyGateError("unsafe_experiment_id", "experiment_id must not contain '..' or end with '.'")
    return experiment_id


def validate_vm_name(vm_name: str) -> str:
    if not isinstance(vm_name, str) or not VM_NAME_RE.fullmatch(vm_name) or ".." in vm_name:
        raise SafetyGateError("unsafe_vm_name", f"vm_name must match {VM_NAME_RE.pattern} without '..'")
    for ch in ("'", '"', "$", "`", "\n", "\r"):
        if ch in vm_name:
            raise SafetyGateError("unsafe_vm_name", f"vm_name contains forbidden quote/shell character {ch!r}")
    return vm_name


def validate_owner_text(value: str, field_name: str, pattern: re.Pattern[str] = OWNER_RE) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise SafetyGateError(f"unsafe_{field_name}", f"{field_name} must match {pattern.pattern} (got {value!r})")
    return value


def validate_symbol(symbol: str, *, allow_broad: bool = False) -> str:
    """Require module!Symbol regex `^[A-Za-z0-9_]+![A-Za-z0-9_?$@]+$` (wildcards only with allow_broad on non-blanket prefixes)."""
    if not isinstance(symbol, str) or not symbol:
        raise SafetyGateError("unsafe_symbol_syntax", "symbol must be non-empty and formatted as module!Symbol, e.g. nt!NtCreateFile")
    if "*" in symbol:
        if not allow_broad:
            raise SafetyGateError("broad_trace_requires_allow_broad", f"wildcard symbol {symbol!r} refused without explicit --allow-broad (even then blanket module!* catch-alls stay refused)")
        if not WILDCARD_SYMBOL_RE.fullmatch(symbol):
            raise SafetyGateError("unsafe_symbol_syntax", f"wildcard symbol {symbol!r} failed safe prefix pattern {WILDCARD_SYMBOL_RE.pattern}")
        _, leaf = symbol.split("!", 1)
        rest = leaf.replace("*", "")
        if leaf == "*" or rest == "" or not re.search(r"[A-Za-z]", rest):
            raise SafetyGateError(
                "catch_all_star_refused",
                f"Catch-all symbol {symbol!r} matches essentially every function in its module (trace-everything). Refused even with --allow-broad; choose selective nt!Nt* or narrowed module!NtSpecific* scopes.",
            )
        return symbol
    if not SYMBOL_RE.fullmatch(symbol):
        raise SafetyGateError(
            "unsafe_symbol_syntax",
            f"symbol {symbol!r} violates strict regex {SYMBOL_RE.pattern} (must be qualified module!Routine, with no spaces, semicolons, backticks, pipes, ampersands, or quotes)",
            {"symbol": symbol},
        )
    return symbol


def is_kisyscall_wide(symbol: str) -> bool:
    leaf = symbol.split("!", 1)[1].lower()
    if "*" in leaf:
        return "kisystemcall" in leaf
    return leaf in KISYSCALL_WIDE_LEAVES


def validate_duration(duration_s: int, *, allow_long_duration: bool = False) -> int:
    if isinstance(duration_s, bool) or not isinstance(duration_s, int):
        raise SafetyGateError("duration_not_int", f"duration_s must be an integer in seconds, got {type(duration_s).__name__}")
    if duration_s < MIN_DURATION_S:
        raise SafetyGateError("duration_below_minimum", f"duration_s must be >= {MIN_DURATION_S} second (got {duration_s})")
    if duration_s > HARD_MAX_DURATION_S:
        raise SafetyGateError("duration_above_hard_ceiling", f"duration_s={duration_s} exceeds hard ceiling {HARD_MAX_DURATION_S}s (even overrides cannot disable bounds)")
    if duration_s > MAX_DURATION_S and not allow_long_duration:
        raise SafetyGateError("duration_above_safe_max", f"duration_s={duration_s} exceeds default safe maximum {MAX_DURATION_S}s; pass --allow-long-duration explicitly to override up to {HARD_MAX_DURATION_S}s")
    return duration_s


def validate_guest_output_dir(path: str) -> str:
    if not isinstance(path, str) or not GUEST_PATH_RE.fullmatch(path):
        raise SafetyGateError("unsafe_output_path", f"guest output directory {path!r} refused: must live under <Drive>:\\lab\\ with segments drawn strictly from [A-Za-z0-9_.-] (no spaces, quotes, $, backticks, wildcards, or '..')")
    rel = path.split(":\\", 1)[1]
    parts = rel.split("\\")
    reserved = {"con", "prn", "aux", "nul", "com1", "lpt1"}
    for seg in parts:
        if seg in (".", "..") or seg.endswith(".") or seg.lower() in reserved:
            raise SafetyGateError("unsafe_output_path", f"guest output path segment {seg!r} is unsafe or Windows-reserved")
    if len(parts) < 2:
        raise SafetyGateError("unsafe_output_path", "trace outputs must go into a subdirectory of C:\\lab (for example C:\\lab\\traces\\<exp_id>)")
    return path.rstrip("\\")


def validate_kd_log_path(path: str) -> str:
    if not isinstance(path, str) or "\\" not in path:
        raise SafetyGateError("unsafe_kd_log_path", "kd_log_path must be a Windows path under <Drive>:\\lab\\ ending in a safe .log or .txt filename")
    parts = path.split("\\")
    leaf = parts[-1]
    parent = "\\".join(parts[:-1])
    validate_guest_output_dir(parent)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}\.(log|txt)", leaf):
        raise SafetyGateError("unsafe_kd_log_path", f"kd .logopen filename {leaf!r} must match [A-Za-z0-9_.-]{{1,100}}\\.(log|txt)")
    return path


def validate_provider_name(name: str, *, allow_broad: bool = False) -> str:
    if name in ("*", "* *", "all") and not allow_broad:
        raise SafetyGateError("broad_trace_requires_allow_broad", f"ETW provider wildcard {name!r} is broad trace-everything scope and requires explicit --allow-broad")
    if not isinstance(name, str) or not PROVIDER_NAME_RE.fullmatch(name):
        raise SafetyGateError("unsafe_provider_name", f"ETW provider {name!r} must match {PROVIDER_NAME_RE.pattern} (no spaces, quotes, or metacharacters)")
    return name


def resolve_etw_providers(
    providers: Sequence[str] | str | None,
    etw_groups: Sequence[str] | str | None,
    *,
    allow_broad: bool = False,
) -> tuple[list[str], list[str]]:
    custom = _split_list_values(providers)
    groups = _split_list_values(etw_groups)
    selected_groups: list[str] = []
    selected_providers: list[str] = []
    if not custom and not groups:
        groups = list(ETW_PROVIDER_GROUPS.keys())
    for g in groups:
        if g in ("*", "all"):
            if not allow_broad:
                raise SafetyGateError("broad_trace_requires_allow_broad", f"etw-group {g!r} is broad trace-all groups; pass --allow-broad or named groups")
            groups_iter = list(ETW_PROVIDER_GROUPS.keys())
        else:
            groups_iter = [g]
        for rg in groups_iter:
            if rg not in ETW_PROVIDER_GROUPS:
                raise SafetyGateError("unknown_etw_group", f"unknown ETW group {rg!r}; allowed groups: {sorted(ETW_PROVIDER_GROUPS)}")
            if rg not in selected_groups:
                selected_groups.append(rg)
            pname = ETW_PROVIDER_GROUPS[rg]["provider"]
            if pname.lower() not in [p.lower() for p in selected_providers]:
                selected_providers.append(pname)
    for p in custom:
        validate_provider_name(p, allow_broad=allow_broad)
        if p.lower() not in [s.lower() for s in selected_providers]:
            selected_providers.append(p)
    if not selected_providers:
        raise SafetyGateError("empty_provider_scope", "ETW configuration resolved to an empty provider set")
    return selected_providers, selected_groups


# ---------------------------------------------------------------------------
# Script text builders (pure string construction; zero system interaction)
# ---------------------------------------------------------------------------


def build_kd_scripts(symbol_names: Sequence[str], kd_log_path: str) -> tuple[str, str]:
    q = '"'
    bs = "\\"
    arm = [
        "$$ Mini Red offline generated kd script: selective kernel breakpoints with logging and immediate continue (g)",
        ".symfix",
        ".reload",
        f".logopen {kd_log_path}",
        ".echo MRED_KD_BEGIN_SESSION",
    ]
    for sym in symbol_names:
        op = "bm" if ("*" in sym) else "bp"
        inner = f".printf {bs}{q}MRED_HIT symbol={sym} tid=%p pid=%p rip=%p{bs}{bs}n{bs}{q}, @$tid, @$pid, @rip; g"
        arm.append(f"{op} {sym} " + q + inner + q)
    arm.extend([
        ".echo MRED_KD_BREAKPOINTS_ARMED",
        "bl",
        ".echo MRED_KD_READY",
    ])

    stop = [
        "$$ Mini Red kd cleanup: clear/disable breakpoints BEFORE detaching/resuming so guest never re-traps our hooks",
        ".echo MRED_KD_STOP_BEGIN",
        "bc *",
        "bl",
        ".echo MRED_KD_BREAKPOINTS_CLEARED",
        ".logflush",
        f".echo {KD_COMPLETE_MARKER}",
        ".logclose",
        "qd",
    ]
    return "\n".join(arm) + "\n", "\n".join(stop) + "\n"


def _ps_header_lines(experiment_id: str, guest_out_dir: str) -> list[str]:
    return [
        "# ReSyscallTrace.py generated guest PowerShell. Execute only via single-owner VM operator channel.",
        "$ErrorActionPreference = 'Stop'",
        f"$OutDir = {ps_quote(guest_out_dir)}",
        f"$ExpId = {ps_quote(experiment_id)}",
        "New-Item -ItemType Directory -Path $OutDir -Force | Out-Null",
    ]


def _ps_marker_lines(process_name: str | None, phase: str) -> list[str]:
    label_expr = ps_quote(process_name) if process_name else "$null"
    obj_line = (
        "$MarkerObj = [pscustomobject]@{ phase = '" + phase + "'; experiment_id = $ExpId; "
        "recorded_utc = [DateTime]::UtcNow.ToString('o'); target_process_label = " + label_expr + "; target_pids = $TargetPids }"
    )
    out_lines: list[str] = []
    if process_name:
        out_lines.append(f"$TargetProcs = @(Get-Process -Name {ps_quote(process_name)} -ErrorAction SilentlyContinue)")
        out_lines.append("if ($TargetProcs.Count -eq 0) { Write-Warning 'Target process name not running in guest at marker time (explicit zero PID baseline)' }")
    else:
        out_lines.append("$TargetProcs = @()")
    out_lines.append("$TargetPids = @($TargetProcs | ForEach-Object { $_.Id })")
    out_lines.append(obj_line)
    out_lines.append(f"($MarkerObj | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath (Join-Path $OutDir '{phase}_marker.json') -Encoding UTF8")
    out_lines.append("Write-Output ('MRED_MARKER " + phase + " pids=' + ($TargetPids -join ','))")
    return out_lines


def _ps_hash_manifest_lines() -> list[str]:
    return [
        "# Write guest-side SHA-256 manifest of every file to be pulled (excluding the manifest file itself)",
        "$HashManifestPath = Join-Path $OutDir 'manifest_sha256.json'",
        "$HashEntries = @()",
        "Get-ChildItem -LiteralPath $OutDir -File | Where-Object { $_.Name -ne 'manifest_sha256.json' } | Sort-Object Name | ForEach-Object {",
        "    $fh = Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256",
        "    $HashEntries += [pscustomobject]@{ path = $_.Name; size_bytes = [int64]$_.Length; sha256 = $fh.Hash.ToLowerInvariant() }",
        "}",
        "$HashManifest = [pscustomobject]@{ algorithm = 'SHA-256'; origin = 'guest_ps1'; experiment_id = $ExpId; generated_utc = [DateTime]::UtcNow.ToString('o'); files = $HashEntries }",
        "($HashManifest | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $HashManifestPath -Encoding UTF8",
        "Write-Output ('MRED_SHA256_WRITTEN count=' + @($HashEntries).Count)",
    ]


def _indent_lines(lines: Sequence[str], spaces: int) -> list[str]:
    pad = " " * spaces
    return [pad + ln if ln.strip() else "" for ln in lines]


def build_etw_scripts(
    *,
    mode: str,
    experiment_id: str,
    guest_out_dir: str,
    duration_s: int,
    export_format: str,
    providers: list[str] | None,
    wpr_profiles: list[str] | None,
    process_name: str | None,
) -> dict[str, Any]:
    tr_format = TRACERPT_FORMATS[export_format]
    ext = "csv" if export_format == "csv" else "xml"
    trace_name = f"{experiment_id}.etl"
    trace_guest_path = f"{guest_out_dir}\\{trace_name}"
    export_name = f"trace_export.{ext}"
    export_guest_path = f"{guest_out_dir}\\{export_name}"
    hdr = _ps_header_lines(experiment_id, guest_out_dir)
    start_markers = _ps_marker_lines(process_name, "start")
    verify_markers = _ps_marker_lines(process_name, "verify")

    if mode == "etw-logman":
        provs = list(providers or [])
        session = f"mred-{experiment_id}"[:100]
        prov_ps_array = "@(" + ", ".join(ps_quote(p) for p in provs) + ")"

        logman_args = [ps_quote(x) for x in ["create", "trace", session, "-o", trace_guest_path, "-ets"]]
        for p in provs:
            logman_args.extend([ps_quote(x) for x in ["-p", p, "0xffffffffffffffff", "4"]])
        logman_args.extend([ps_quote(x) for x in ["-bs", "256", "-nb", "64", "256", "-max", "256"]])
        create_argv_ps = "@(" + ", ".join(logman_args) + ")"

        start_core = [
            f"$SessionName = {ps_quote(session)}",
            f"$ProviderNames = {prov_ps_array}",
            "foreach ($p in $ProviderNames) {",
            "    & logman query providers $p > $null 2>&1",
            "    if ($LASTEXITCODE -ne 0) { Write-Warning ('ETW provider unavailable on this guest build: ' + $p) }",
            "}",
            "& logman query $SessionName -ets > $null 2>&1",
            "if ($LASTEXITCODE -eq 0) { & logman stop $SessionName -ets > $null 2>&1; Start-Sleep -Seconds 1 }",
            f"$CreateArgv = {create_argv_ps}",
            "& logman @CreateArgv",
            "if ($LASTEXITCODE -ne 0) { throw ('logman create trace -ets failed exit=' + $LASTEXITCODE) }",
            "# NOTE: `logman create trace ... -ets` creates AND starts the in-memory session; a separate `logman start` returns 0x800700B7 (already exists).",
            "& logman query $SessionName -ets 2>&1 | Out-String | Set-Content -LiteralPath (Join-Path $OutDir 'verify_session.txt') -Encoding UTF8",
            "if ($LASTEXITCODE -ne 0) { throw 'logman session not present in -ets runtime list after create -ets' }",
            "Write-Output 'MRED_TRACE_STARTED mode=etw-logman'",
        ] + start_markers

        start_ps = "\n".join(hdr + start_core) + "\n"

        verify_core = [
            f"$SessionName = {ps_quote(session)}",
            "$qOut = & logman query $SessionName -ets 2>&1",
            "$qCode = $LASTEXITCODE",
            "$qOut | Set-Content -LiteralPath (Join-Path $OutDir 'verify_query.txt') -Encoding UTF8",
            "Write-Output ('MRED_VERIFY_LOGMAN_ACTIVE=' + ($qCode -eq 0) + ' query_exit=' + $qCode)",
            "Get-ChildItem -LiteralPath $OutDir -File | Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Output",
        ] + verify_markers
        verify_ps = "\n".join(hdr + verify_core) + "\n"

        stop_core = [
            f"$SessionName = {ps_quote(session)}",
            "$SessionAbsent = $false",
            "for ($tryIdx = 1; $tryIdx -le 2 -and -not $SessionAbsent; $tryIdx++) {",
            "    & logman stop $SessionName -ets > $null 2>&1",
            "    Start-Sleep -Seconds 2",
            "    & logman query $SessionName -ets > $null 2>&1",
            "    if ($LASTEXITCODE -ne 0) { $SessionAbsent = $true }",
            "}",
            "if (-not $SessionAbsent) {",
            "    & logman cancel $SessionName -ets > $null 2>&1",
            "    Start-Sleep -Seconds 2",
            "    & logman query $SessionName -ets > $null 2>&1",
            "    $SessionAbsent = ($LASTEXITCODE -ne 0)",
            "}",
            "if (-not $SessionAbsent) {",
            "    Write-Warning ('Trace session ' + $SessionName + ' STILL present after stop/cancel retries; lease-holding operator must run manual logman stop/cancel')",
            "} else {",
            "    # Stopped -ets sessions vanish from kernel ETW table; `logman delete` afterwards returns 0x80070002 (file not found).",
            "    Write-Output ('MRED_TRACE_SESSION_ABSENT=' + $true)",
            "}",
            f"$EtlInput = {ps_quote(trace_guest_path)}",
            "$EtwTraceOk = $false",
            f"if ((Test-Path -LiteralPath $EtlInput) -and (Get-Item -LiteralPath $EtlInput).Length -gt 0) {{ & tracerpt $EtlInput -of {tr_format} -o {ps_quote(export_guest_path)} -y 2>&1; $trExit = $LASTEXITCODE; Write-Output ('MRED_TRACERPT_EXIT=' + $trExit); if ($trExit -eq 0 -and (Test-Path -LiteralPath {ps_quote(export_guest_path)}) -and (Get-Item -LiteralPath {ps_quote(export_guest_path)}).Length -gt 0) {{ $EtwTraceOk = $true }} }} else {{ Write-Warning ('ETL trace file missing or empty after stop: ' + $EtlInput) }}",
            "Write-Output 'MRED_TRACE_STOP_COMPLETE mode=etw-logman'",
        ]
        stop_fail_check = ["if (-not $SessionAbsent -or -not $EtwTraceOk) { Write-Error 'etw-logman capture/export or session-stop verification failed after cleanup and manifest write'; exit 3 }"]
        stop_collect_lines = hdr + stop_core + _ps_hash_manifest_lines() + stop_fail_check
        stop_collect_ps = "\n".join(stop_collect_lines) + "\n"

        bounded_lines = hdr + ["try {"] + _indent_lines(start_core, 4)
        bounded_lines.append("    # Hard runtime deadline enforced INSIDE guest script as defense-in-depth alongside host timer.")
        bounded_lines.append(f"    $OurDeadline = (Get-Date).AddSeconds({int(duration_s)})")
        bounded_lines.append("    while ((Get-Date) -lt $OurDeadline) { Start-Sleep -Seconds ([Math]::Min(2, [int][Math]::Ceiling(($OurDeadline - (Get-Date)).TotalSeconds))) }")
        bounded_lines.append("} finally {")
        bounded_lines.extend(_indent_lines(stop_core + _ps_hash_manifest_lines() + stop_fail_check, 4))
        bounded_lines.append("}")
        bounded_run_ps = "\n".join(bounded_lines) + "\n"

        pull_list = [
            {"guest_path": trace_guest_path, "local_name": trace_name, "kind": "raw_etl", "required": True, "note": "binary ETL; hash/size verified, event counts come from CSV/XML export"},
            {"guest_path": export_guest_path, "local_name": export_name, "kind": f"etw_{export_format}_export", "required": False},
            {"guest_path": f"{guest_out_dir}\\verify_session.txt", "local_name": "verify_session.txt", "kind": "session_receipt", "required": False},
            {"guest_path": f"{guest_out_dir}\\start_marker.json", "local_name": "start_marker.json", "kind": "pid_marker", "required": False},
            {"guest_path": f"{guest_out_dir}\\manifest_sha256.json", "local_name": "manifest_sha256.json", "kind": "sha256_manifest", "required": True},
        ]
        session_absent_verify_cmd = (
            f"logman query \"{session}\" -ets  # in guest: MUST exit non-zero (session not in -ets list); otherwise re-run `logman stop \"{session}\" -ets`"
        )
        stop_instruction = f"in guest run `logman stop \"{session}\" -ets` (fallback `logman cancel \"{session}\" -ets` only if still running after repeated stop, recording cancelled status explicitly; stopped -ets session vanishes from kernel table so no delete step is needed)"

        return {
            "start_ps": start_ps,
            "verify_ps": verify_ps,
            "stop_collect_ps": stop_collect_ps,
            "bounded_run_ps": bounded_run_ps,
            "pull_list": pull_list,
            "stop_instruction": stop_instruction,
            "session_absent_verify": session_absent_verify_cmd,
        }

    # etw-wpr
    profs = list(wpr_profiles or DEFAULT_WPR_PROFILES)
    wpr_argv_toks = []
    for p in profs:
        wpr_argv_toks.extend([ps_quote("-start"), ps_quote(p)])
    wpr_argv_toks.append(ps_quote("-filemode"))
    wpr_start_ps = "@(" + ", ".join(wpr_argv_toks) + ")"

    start_core = [
        "try { $null = Get-Command wpr.exe -ErrorAction Stop } catch { throw 'wpr.exe missing in guest: install Windows Performance Toolkit (ADK/WPT), or use etw-logman mode which uses inbox logman' }",
        "$PreStatus = & wpr -status 2>&1 | Out-String",
        "if ($PreStatus -match 'currently running') { Write-Warning 'WPR reports an active session before our start; verify single owner / stop prior session first' }",
        f"$wprStartArgs = {wpr_start_ps}",
        "& wpr @wprStartArgs",
        "if ($LASTEXITCODE -ne 0) { throw ('wpr -start failed exit=' + $LASTEXITCODE + '; bounded profile package did not start') }",
        "Start-Sleep -Seconds 1",
        "& wpr -status 2>&1 | Out-String | Set-Content -LiteralPath (Join-Path $OutDir 'verify_wpr_status_start.txt') -Encoding UTF8",
        "Write-Output 'MRED_TRACE_STARTED mode=etw-wpr'",
    ] + start_markers
    start_ps = "\n".join(hdr + start_core) + "\n"

    verify_lines = hdr + [
        "$ws = & wpr -status 2>&1 | Out-String",
        "$ws",
        "Write-Output ('MRED_WPR_RECORDING_PRESENT=' + ($ws -match 'currently running'))",
    ] + verify_markers
    verify_ps = "\n".join(verify_lines) + "\n"

    stop_core = [
        f"$WprTracePath = {ps_quote(trace_guest_path)}",
        "& wpr -stop $WprTracePath 2>&1 | Out-File -FilePath (Join-Path $OutDir 'wpr_stop_output.txt') -Encoding UTF8",
        "$wprStopExit = $LASTEXITCODE",
        "Start-Sleep -Seconds 2",
        "$AfterStopStatus = & wpr -status 2>&1 | Out-String",
        "$AfterStopStatus | Set-Content -LiteralPath (Join-Path $OutDir 'wpr_status_after_stop.txt') -Encoding UTF8",
        "if ($wprStopExit -ne 0 -and ($AfterStopStatus -match 'currently running')) {",
        "    Write-Warning 'wpr -stop failed while recording still active; issuing bounded fallback wpr -cancel'",
        "    & wpr -cancel > $null 2>&1",
        "    Start-Sleep -Seconds 2",
        "    $AfterStopStatus = & wpr -status 2>&1 | Out-String",
        "    $AfterStopStatus | Set-Content -LiteralPath (Join-Path $OutDir 'wpr_status_after_cancel.txt') -Encoding UTF8",
        "}",
        "Write-Output ('MRED_WPR_STILL_RECORDING=' + ($AfterStopStatus -match 'currently running'))",
        f"if (Test-Path -LiteralPath $WprTracePath) {{ & tracerpt $WprTracePath -of {tr_format} -o {ps_quote(export_guest_path)} -y 2>&1; Write-Output ('MRED_TRACERPT_EXIT=' + $LASTEXITCODE) }} else {{ Write-Warning ('WPR ETL output absent (cancelled path discards unsaved ring data by design): ' + $WprTracePath) }}",
        "Write-Output 'MRED_TRACE_STOP_COMPLETE mode=etw-wpr'",
    ]
    stop_collect_ps = "\n".join(hdr + stop_core + _ps_hash_manifest_lines()) + "\n"

    bounded_lines = hdr + ["try {"] + _indent_lines(start_core, 4)
    bounded_lines.append(f"    $OurDeadline = (Get-Date).AddSeconds({int(duration_s)})")
    bounded_lines.append("    while ((Get-Date) -lt $OurDeadline) { Start-Sleep -Seconds ([Math]::Min(2, [int][Math]::Ceiling(($OurDeadline - (Get-Date)).TotalSeconds))) }")
    bounded_lines.append("} finally {")
    bounded_lines.extend(_indent_lines(stop_core + _ps_hash_manifest_lines(), 4))
    bounded_lines.append("}")
    bounded_run_ps = "\n".join(bounded_lines) + "\n"

    pull_list = [
        {"guest_path": trace_guest_path, "local_name": trace_name, "kind": "raw_etl", "required": True, "note": "WPR saved .etl; hash/size verified, parse exported CSV/XML for text evidence"},
        {"guest_path": export_guest_path, "local_name": export_name, "kind": f"etw_{export_format}_export", "required": False},
        {"guest_path": f"{guest_out_dir}\\wpr_status_after_stop.txt", "local_name": "wpr_status_after_stop.txt", "kind": "session_status", "required": False},
        {"guest_path": f"{guest_out_dir}\\manifest_sha256.json", "local_name": "manifest_sha256.json", "kind": "sha256_manifest", "required": True},
    ]

    return {
        "start_ps": start_ps,
        "verify_ps": verify_ps,
        "stop_collect_ps": stop_collect_ps,
        "bounded_run_ps": bounded_run_ps,
        "pull_list": pull_list,
        "stop_instruction": f"in guest run `wpr -stop \"{trace_guest_path}\"` (bounded path {trace_guest_path}; `wpr -stop` takes the destination ETL path, NOT `-filemode` — `-filemode` belongs only on `wpr -start`); fallback `wpr -cancel` ONLY for stuck recording session (cancel discards unsaved ring buffers — report cancelled capture explicitly, never claim complete capture)",
        "session_absent_verify": "wpr -status  # in guest: status output must NOT report 'currently running'; check verify_wpr_status_start.txt and post-stop wpr -status receipt",
    }


# ---------------------------------------------------------------------------
# Top-level plan builder
# ---------------------------------------------------------------------------


def build_syscall_trace_plan(
    *,
    mode: str,
    experiment_id: str,
    target_description: str,
    vm_name: str = "RE-Win11-Lab",
    duration_s: int = DEFAULT_DURATION_S,
    symbols: Sequence[str] | str | None = None,
    providers: Sequence[str] | str | None = None,
    etw_groups: Sequence[str] | str | None = None,
    wpr_profiles: Sequence[str] | str | None = None,
    process_name: str | None = None,
    guest_output_dir: str | None = None,
    lease_owner: str = "mini-red-operator",
    case_name: str = "vm-lab",
    export_format: str = "csv",
    kd_log_path: str | None = None,
    allow_broad: bool = False,
    allow_large_set: bool = False,
    allow_kisyscall_wide: bool = False,
    allow_long_duration: bool = False,
    extra_options: dict | None = None,
) -> dict[str, Any]:
    """Build a deterministic, fully validated dry-run trace plan. Pure and side-effect free on OS state."""
    if not isinstance(mode, str) or mode.strip().lower() not in MODE_ALIASES:
        raise SafetyGateError("unknown_trace_mode", f"mode must be one of etw-wpr, etw-logman, kd-breakpoints (got {mode!r})")
    mode_norm = MODE_ALIASES[mode.strip().lower()]
    validate_experiment_id(experiment_id)
    validate_vm_name(vm_name)
    validate_owner_text(lease_owner, "lease_owner", OWNER_RE)
    validate_owner_text(case_name, "case_name", CASE_NAME_RE)
    duration = validate_duration(duration_s, allow_long_duration=allow_long_duration)
    if not isinstance(target_description, str) or not target_description.strip():
        raise SafetyGateError("missing_target_description", "target_description (non-secret local operator label) must be a non-empty string")
    if len(target_description) > 256 or any(ord(c) < 32 for c in target_description):
        raise SafetyGateError("invalid_target_description", "target_description must be <=256 printable chars with no control characters")
    if export_format not in TRACERPT_FORMATS:
        raise SafetyGateError("unsafe_export_format", f"export_format must be 'csv' or 'xml' (got {export_format!r})")
    if process_name is not None and not PROCESS_NAME_RE.fullmatch(process_name):
        raise SafetyGateError("unsafe_process_name", f"process_name filter label {process_name!r} must match {PROCESS_NAME_RE.pattern}")
    guest_dir = validate_guest_output_dir(guest_output_dir or f"C:\\lab\\traces\\{experiment_id}")
    if extra_options is not None and not isinstance(extra_options, dict):
        raise SafetyGateError("invalid_extra_options", f"extra_options must be a dict or None (got {type(extra_options).__name__})", {"param": "extra_options"})
    if mode_norm in EXTENDED_TRACE_MODES:
        return build_extended_mode_plan(
            mode_norm=mode_norm,
            experiment_id=experiment_id,
            target_description=target_description,
            vm_name=vm_name,
            duration_s=duration,
            process_name=process_name,
            guest_out_dir=guest_dir,
            lease_owner=lease_owner,
            case_name=case_name,
            allow_broad=allow_broad,
            extra_options=extra_options,
        )

    resource = f"vm:{vm_name}"
    ttl_s = max(900, duration + 1800)
    acquire_cmd = f"python tools/re_memory.py --case {case_name} acquire --resource {resource} --owner {lease_owner} --ttl {ttl_s}"
    release_cmd = f"python tools/re_memory.py --case {case_name} release --resource {resource} --owner {lease_owner} --token <LEASE_TOKEN_FROM_ACQUIRE_JSON>"

    warnings: list[str] = [
        TIMING_PERTURBATION_CORE_WARNING,
        "target_description is a non-secret local label; never place passwords, KDNET keys, tokens, or encrypted credentials in plan labels or scripts",
    ]
    stop_conditions = [
        f"Bounded time budget: stop trace session and run rollback at duration_s={duration}s maximum from verified session start (host monotonic timer guardianship).",
        "If VM lease (`vm:<name>`) or single-owner ReVmLock is lost/stolen/expired, or operator instruction is revoked.",
        "If target process exits/crashes unexpectedly, guest bugchecks/BSODs, kernel debugger loses connection, or guest stops responding to heartbeat.",
        "If trace file growth exceeds configured budget (session max 256 MB circular logman bound, or observed kd log growing past expected capture size before guest evidence budget).",
    ]
    filter_parameters: dict[str, Any] = {
        "duration_s": duration,
        "process_name": process_name,
        "export_format": export_format,
    }

    if mode_norm == "kd-breakpoints":
        sym_list = _split_list_values(symbols)
        if not sym_list:
            raise SafetyGateError("kd_empty_symbol_set", "kd-breakpoints requires explicit non-empty --symbols list (module!Routine items); empty or default all-syscall scope is refused")
        clean_syms = [validate_symbol(s, allow_broad=allow_broad) for s in sym_list]
        clean_syms = _split_list_values(clean_syms)
        if len(clean_syms) > HARD_KD_SYMBOL_CAP:
            raise SafetyGateError("kd_hard_symbol_cap_exceeded", f"{len(clean_syms)} symbols exceeds hard cap {HARD_KD_SYMBOL_CAP}")

        wide_items = [s for s in clean_syms if s.split("!", 1)[1].lower() in KISYSCALL_WIDE_LEAVES]
        if wide_items and not allow_kisyscall_wide:
            raise SafetyGateError(
                "kisyscall_wide_refused",
                f"KiSystemCall64 / KiSystemCall64Shadow breakpoints ({wide_items}) trace EVERY syscall on the system, destroy timing on rdtsc targets, and can render guest unusable. Pass --allow-kisyscall-wide ONLY for an explicitly approved disposable lab scope.",
                {"offending_symbols": wide_items, "suggested_flag": "--allow-kisyscall-wide"},
            )

        wildcard_items = [s for s in clean_syms if "*" in s]
        risk = "medium"
        if wide_items:
            risk = "high"
            warnings.append(f"HIGH TIMING RISK: explicit wide KiSystemCall breakpoint(s) {wide_items} enabled via allow_kisyscall_wide; stop on bounded duration or N hits, expect severe rdtsc skew.")
        if wildcard_items:
            if not allow_broad:
                raise SafetyGateError("broad_trace_requires_allow_broad", f"Wildcard symbols {wildcard_items} require explicit --allow-broad")
            if risk != "high":
                risk = "high"
            warnings.append(f"BROAD WILDCARD RISK: `bm` symbol pattern(s) {wildcard_items} allowed via --allow-broad; confirm matched breakpoint count via `bl` before continuing target. Blanket `module!*` catch-alls remain refused.")
        if len(clean_syms) > DEFAULT_KD_SYMBOL_CAP and not allow_large_set:
            raise SafetyGateError(
                "kd_symbol_cap_exceeded",
                f"{len(clean_syms)} explicit kd symbols exceeds default cap {DEFAULT_KD_SYMBOL_CAP}; pass --allow-large-set after evaluating breakpoint-storm impact (hard cap {HARD_KD_SYMBOL_CAP})",
            )
        if len(clean_syms) > DEFAULT_KD_SYMBOL_CAP:
            if len(clean_syms) > 128 and risk == "medium":
                risk = "medium"
            warnings.append(f"Large explicit breakpoint set ({len(clean_syms)} > {DEFAULT_KD_SYMBOL_CAP}) permitted via --allow-large-set; verify all resolved slots with `bl` and monitor latency.")
        warnings.append("kd breakpoints in kernel mode fire system-wide across all processes/threads entering the hooked routine unless gated by a debugger condition; scope note records process filter label where given.")
        warnings.append(KD_LOG_LOCATION_NOTE)

        if kd_log_path is not None:
            final_kd_log_path = validate_kd_log_path(kd_log_path)
        else:
            final_kd_log_path = f"{guest_dir}\\kd_{experiment_id}.log"

        kd_start_text, kd_stop_text = build_kd_scripts(clean_syms, final_kd_log_path)
        kd_log_pull_name = f"kd_{experiment_id}_combined.log"

        guest_start_lines = _ps_header_lines(experiment_id, guest_dir) + [
            f"Set-Content -LiteralPath (Join-Path $OutDir 'kd_trace_plan_info.txt') -Value ('Plan duration_s={duration}; symbols={len(clean_syms)}; configured .logopen={final_kd_log_path}') -Encoding UTF8",
        ] + _ps_marker_lines(process_name, "start")
        guest_start_lines.extend([
            "Get-Date -Format o | Set-Content -LiteralPath (Join-Path $OutDir 'guest_feasibility_marker.txt') -Encoding UTF8",
            "Write-Output 'MRED_KD_GUEST_SETUP_OK (breakpoints are armed on debugger channel via kd_breakpoint_script_text, not guest PowerShell)'",
        ])
        start_ps = "\n".join(guest_start_lines) + "\n"

        verify_lines = _ps_header_lines(experiment_id, guest_dir)
        verify_lines.extend([
            "# Read-only guest liveness proof: kernel debugger operator must have target continued (not halted in breakpoint) before running guest commands.",
            "Get-Date -Format o",
            "Get-Process -Id $PID | Select-Object Id, ProcessName, StartTime | Format-List",
        ] + _ps_marker_lines(process_name, "verify"))
        verify_ps = "\n".join(verify_lines) + "\n"

        stop_collect_lines = _ps_header_lines(experiment_id, guest_dir) + [
            "# PRECONDITION: kd cleanup script (kd_stop_script_text: `bc *`, `.logclose`, `qd`) ALREADY finished and debugger detached from target.",
            "Get-Date -Format o | Set-Content -LiteralPath (Join-Path $OutDir 'stop_marker.txt') -Encoding UTF8",
        ] + _ps_hash_manifest_lines()
        stop_ps = "\n".join(stop_collect_lines) + "\n"

        host_pull_list = [
            {"guest_path": None, "debugger_or_host_path": final_kd_log_path, "local_name": kd_log_pull_name, "kind": "kd_log_file", "required": True, "recorded_via": "kd `.logopen` (if host kd.exe, copy directly on host debugger machine) OR save MCP kd transcript output to this local_name", "note": KD_LOG_LOCATION_NOTE},
            {"guest_path": f"{guest_dir}\\kd_trace_plan_info.txt", "local_name": "kd_trace_plan_info.txt", "kind": "capture_parameter_receipt", "required": False},
            {"guest_path": f"{guest_dir}\\start_marker.json", "local_name": "start_marker.json", "kind": "pid_baseline", "required": False},
            {"guest_path": f"{guest_dir}\\manifest_sha256.json", "local_name": "manifest_sha256.json", "kind": "sha256_manifest", "required": True, "note": "Hashess generated from guest-script-issued hash of guest files (plus host-computed sha256 for kd log; guest manifest may not contain machine-local host kd log -> verify merged manifest built after host pull)"},
        ]

        filter_parameters.update({
            "symbols": clean_syms,
            "symbol_count": len(clean_syms),
            "symbol_regex": SYMBOL_RE.pattern,
            "allow_broad": allow_broad,
            "allow_large_set": allow_large_set,
            "allow_kisyscall_wide": allow_kisyscall_wide,
            "kd_logopen_path": final_kd_log_path,
            "breakpoint_filter_effect": "system-wide kernel routine breakpoint (logs @$tid and @$pid on hit); use post-hoc matching on target_pids in start_marker.json or WinDbg conditional expressions outside the bp string",
        })
        risk_rationale = (
            "high: unconditional whole-syscall trampoline breakpoint or wildcard resolution traps massive per-syscall rates over KDNET."
            if risk == "high"
            else "medium perturbation: selective routine breakpoints trap only on selected functions, but EACH hit halts target processors into debugger over debug transport; run clean uninstrumented control run to measure timing shift before comparing with rdtsc-instrumented runs."
        )
        rollback_steps = [
            f"0. Acquire single-operator lease BEFORE starting debugger tracing (`python tools/re_memory.py --case {case_name} acquire --resource {resource} --owner {lease_owner} --ttl {ttl_s}`) and confirm `Invoke-ReGuest.py` ReVmLock single-owner exclusivity; verify immutable baseline checkpoint exists.",
            "1. Break into target system safely from debugger owner only (e.g. debugger break / Ctrl+Break or MCP `kd_break` when target is running) and enter kernel break context; never run kd breakpoint writes against an unsynchronized halt.",
            f"2. Disable and CLEAR all experiment breakpoints via `kd_stop_script_text` (`bc *` then `bl` MUST show no enabled breakpoints; confirm `MRED_KD_BREAKPOINTS_CLEARED` marker).",
            "3. Flush and close debug log explicitly (`.logflush`, `.echo " + KD_COMPLETE_MARKER + "`, `.logclose`) so on-disk/remote log handle is closed BEFORE pulling it.",
            "4. Detach cleanly with `qd` inside kd script (or `kd_disconnect` MCP channel after explicit `g` / `kd_continue` so guest CPUs are resumed, never left halted at a breakpoint); then confirm VM running and verify guest clean/responsive via `guest_verify_script_text` and `guest_stop_and_collect_script_text`.",
            "5. Copy/save kd log from `.logopen` location " + final_kd_log_path + f" (or MCP log transcript) to `<host_artifact_dir>{os.sep}{kd_log_pull_name}` and pull guest artifacts to `<host_artifact_dir>`; compute SHA-256 on host with `Get-FileHash -Algorithm SHA256` and write a final pinned manifest JSON from `artifact_sha256_manifest_template`.",
            "6. Preserve SHA-256 manifest and run offline verifier (`verify --artifact-dir ... --manifest ...`) BEFORE any checkpoint rollback; verify hash match & file non-zero & inspect hit/negative coverage.",
            f"7. Only AFTER artifact verification (or after recording explicit partial/unverified loss cause if guest crashed), restore pre-experiment checkpoint via authorized VM operator (`Restore-VMSnapshot` / MCP checkpoint restore on `{vm_name}`) to guarantee guest pure clean state and verify guest boot + `(Get-VM).State == 'Running'`.",
            f"8. Release lease in a `finally` block (always executes even on exception or interruption): `{release_cmd}` and verify owner ReVmLock was released (process exit / `ReVmLock.__exit__`).",
        ]
        bounded_run_text = "N/A for kd mode: duration stop is enforced by debugger host watchdog (must halt kernel safely, run `.echo`/kd_stop_script_text, close log, `qd`) OR user process lifetime exit / `bl` breakpoint hit count check. Use independent host timer."
    else:
        provs: list[str] | None = None
        used_groups: list[str] = []
        wpr_list: list[str] | None = None
        if mode_norm == "etw-logman":
            provs, used_groups = resolve_etw_providers(providers, etw_groups, allow_broad=allow_broad)
        else:
            wpr_list = _split_list_values(wpr_profiles) or list(DEFAULT_WPR_PROFILES)
            for wp in wpr_list:
                if not WPR_PROFILE_RE.fullmatch(wp):
                    raise SafetyGateError("unsafe_wpr_profile_name", f"WPR profile name {wp!r} must match {WPR_PROFILE_RE.pattern} (no wildcards/spaces/shell operators)")

        etw_bundle = build_etw_scripts(
            mode=mode_norm,
            experiment_id=experiment_id,
            guest_out_dir=guest_dir,
            duration_s=duration,
            export_format=export_format,
            providers=provs,
            wpr_profiles=wpr_list,
            process_name=process_name,
        )
        start_ps = etw_bundle["start_ps"]
        verify_ps = etw_bundle["verify_ps"]
        stop_ps = etw_bundle["stop_collect_ps"]
        bounded_run_text = etw_bundle["bounded_run_ps"]
        host_pull_list = etw_bundle["pull_list"]
        kd_start_text = ""
        kd_stop_text = ""

        risk = "medium"  # bounded kernel activity ETW carries context/DPC & ring-buffer overhead; avoids bp traps but non-zero on rdtsc
        if allow_broad:
            risk = "high"
            warnings.append("Broad/unfiltered ETW scope enabled with --allow-broad: timing and disk impact explicitly elevated to high.")
        risk_rationale = (
            "medium: ETW kernel event logging avoids debugger break-ins and is orders of magnitude gentler than full KiSystemCall64 tracing, "
            "but file/registry/network provider activity still consumes kernel CPU and adds context/DPC timestamps that rdtsc loops can detect. "
            "Run with narrow providers and a clean uninstrumented control baseline."
        )
        filter_format = "CSV" if export_format == "csv" else "XML"
        if mode_norm == "etw-logman":
            filter_parameters.update({
                "providers": provs,
                "provider_groups": used_groups,
                "provider_coverage_notes": [ETW_PROVIDER_GROUPS[g]["coverage"] for g in used_groups if g in ETW_PROVIDER_GROUPS],
                "etw_session_name": f"mred-{experiment_id}"[:100],
                "keywords": "0xffffffffffffffff (all provider keywords; constrain via custom ETW keyword list if narrowing categories)",
                "level": 4,
                "buffer_size_kb": 256,
                "min_buffers": 64,
                "max_buffers_before_capture_settings": 256,
                "max_trace_file_mb": 256,
                "tracerpt_args": f"-of {filter_format} -y",
                "provider_keyword_limit_note": ETW_SYSCALL_LIMITATION_TEXT,
            })
        else:
            lots_missing_note = "WPR built-in profiles bundle their own process/thread/file/registry/network keywords depending on WPT version; expected mapping: CPU/FirstLevelTriage process/thread sampling, FileIO file, Registry registry, Networking network"
            filter_parameters.update({
                "wpr_profiles": wpr_list,
                "wpr_profile_coverage_note": lots_missing_note,
                "wpr_mode": "filemode (`wpr -start <profiles> -filemode`, bounded by guest all-in-one deadline and host watchdog)",
                "tracerpt_args": f"-of {filter_format} -y",
            })
        warnings.append(ETW_SYSCALL_LIMITATION_TEXT)
        warnings.append("WPR mode requires WPT `wpr.exe` in guest; verify `wpr -status` non-empty recording state in status step. logman mode uses inbox `logman.exe` + `tracerpt.exe` (no WPT needed for capture; manifests help decode text exports).")
        warnings.append("ETW trace sessions and trace outputs are present on guest kernel/disk while running; never execute two concurrent trace planners or restore checkpoints while an ETW/WPR recording ring buffer is still active.")

        session_stop_step = f"1. Stop trace recording on guest via single-operator channel `python tools/Invoke-ReGuest.py --vm {vm_name} --exec-file <guest_stop_or_stop_for_session.ps1> --timeout 120`: {etw_bundle['stop_instruction']}. Must operate while holding `{resource}` lease; `Invoke-ReGuest.py` also provides single-owner `ReVmLock` unless caller already holds the lock."
        absent_step = f"2. Verify trace session absent: {etw_bundle['session_absent_verify']}"
        guest_out_files = ", ".join(it["local_name"] for it in host_pull_list)
        export_guest_path = f"{guest_dir}\\trace_export.{'csv' if export_format == 'csv' else 'xml'}"

        rollback_steps = [
            f"0. Precondition: acquire `{resource}` lease with `re_memory.py` (`{acquire_cmd}`; exit code 3 means already leased by another owner -> DO NOT proceed), and execute guest commands only via `Invoke-ReGuest.py` so `ReVmLock` single-operator lock is held. Confirm clean baseline checkpoint (configured clean base snapshot known to owner).",
            session_stop_step,
            absent_step,
            f"3. Verify guest is clean of our trace sessions/steps: check `Verify` script (`guest_verify_script_text`), confirm process target still exists or exited within documented stop_conditions, check disk space on `C:\\lab` and ensure no background `tracerpt`/`wpr` process remains (`Get-Process wpr,tracerpt -ErrorAction SilentlyContinue`).",
            f"4. Preserve and pull artifacts BEFORE any checkpoint restore or guest cleanup (restoring a snapshot first would discard captured guest trace buffers/files): pull from `{guest_dir}` into the host pull folder via `python tools/Invoke-ReGuest.py --vm {vm_name} --get <guest_path> <host_artifact_dir\\local_name>` for local names: {guest_out_files} (including `manifest_sha256.json` and raw ETL `{etw_bundle['pull_list'][0]['local_name']}`).",
            "5. Recompute SHA-256 on every pulled file on host (`Get-FileHash -Algorithm SHA256`) and cross-check against guest `manifest_sha256.json` hashes plus any externally pinned expected hash manifest; run offline `verify --artifact-dir ... --manifest ... --manifest-out ...` and retain all explicitly labeled `unverified` items if result is `verified_partial_stream`.",
            f"6. Rollback guest state after evidence preservation: remove `{guest_dir}` in guest OR restore pre-experiment baseline VM checkpoint (configured clean base snapshot) via authorized VM operator and verify restore status & VM Running state cleanly.",
            f"7. Release exclusive lease in `finally` (must run even if step 1/2 or verification fails): `{release_cmd}`; confirm `ReVmLock` lock directory released and lease absent in `re_memory.py status`.",
        ]

    # Build deterministic artifact manifest template
    manifest_files: list[dict[str, Any]] = []
    seen_local_names: set[str] = set()
    for item in host_pull_list:
        ln = item["local_name"]
        if ln in seen_local_names or ln == "manifest_sha256.json":
            continue
        seen_local_names.add(ln)
        manifest_files.append({
            "path": ln,
            "sha256": SHA256_PLACEHOLDER,
            "size_bytes": None,
            "required": bool(item.get("required", True)),
        })

    artifact_manifest_template = {
        "schema_version": SCHEMA_VERSION,
        "algorithm": "SHA-256",
        "experiment_id": experiment_id,
        "vm_name": vm_name,
        "lease_resource": resource,
        "generated_by": "ReSyscallTrace.py plan",
        "notes": "Fill sha256 with actual lowercase 64-hex host SHA-256 of each pulled file; size_bytes optional. Alternatively use guest-generated manifest_sha256.json directly (only if kd log is also hashed or added).",
        "files": manifest_files,
    }

    lease_obj = {
        "resource": resource,
        "owner": lease_owner,
        "case": case_name,
        "ttl_s": ttl_s,
        "acquire_command": acquire_cmd,
        "status_command": f"python tools/re_memory.py --case {case_name} status",
        "release_command": release_cmd,
        "release_rules_in_finally": [
            "Acquire only after verifying VM name matches intended target.",
            "Always release with exact owner AND token returned by acquire JSON (never release someone else's lease).",
            "Put release call inside an outer-most Python try...finally or PowerShell try...finally block so abnormal exits still release.",
            "Also respect ReVmLock file lock (enforced by Invoke-ReGuest unless caller already holds lock and passes --no-lock).",
        ],
    }

    guest_scripts_note = (
        "kd mode: run kd_breakpoint_script_text on kernel debugger (KDNET kd.exe or kd MCP kd_execute); then guest_start_script_text while tracing (only while target scheduled/running), "
        "guest_verify_script_text for liveness checks during scheduled intervals, then kd_stop_script_text (bc * -> bl -> .logclose -> qd) and finally guest_stop_and_collect_script_text to hash guest receipts."
        if mode_norm == "kd-breakpoints"
        else "ETW mode: run guest_start_script_text via Invoke-ReGuest.py --exec-file, verify bounded window state via guest_verify_script_text, collect via guest_stop_and_collect_script_text. Alternatively run guest_bounded_run_script_text for a single self-bounded guest run with stop/hash logic inside `finally`."
    )

    return {
        "ok": True,
        "status": "pass",
        "schema_version": SCHEMA_VERSION,
        "tool": "ReSyscallTrace.py",
        "dry_run_only": True,
        "module_execution_model": "pure offline planner + local streaming file verifier; zero subprocess / zero VM calls in module",
        "experiment_id": experiment_id,
        "target_description": target_description,
        "vm_name": vm_name,
        "lease_resource": resource,
        "single_operator_lease_resource": resource,
        "lease": lease_obj,
        "mode": mode_norm,
        "filter_parameters": filter_parameters,
        "timing_perturbation_risk": risk,
        "timing_perturbation_risk_classification": risk,
        "timing_perturbation_risk_explanation": risk_rationale,
        "warnings": warnings,
        "etw_provider_syscall_limit": ETW_SYSCALL_LIMITATION_TEXT,
        "guest_output_dir": guest_dir,
        "duration_s": duration,
        "guest_start_script_text": start_ps,
        "guest_verify_script_text": verify_ps,
        "guest_stop_and_collect_script_text": stop_ps,
        "guest_bounded_run_script_text": bounded_run_text,
        "kd_breakpoint_script_text": kd_start_text,
        "kd_stop_script_text": kd_stop_text,
        "guest_scripts_execution_sequence": guest_scripts_note,
        "host_execution_commands_template": [
            f"python tools/Invoke-ReGuest.py --vm {vm_name} --exec-file <guest_start.ps1> --timeout 120",
            f"python tools/Invoke-ReGuest.py --vm {vm_name} --exec-file <guest_verify.ps1> --timeout 120",
            f"python tools/Invoke-ReGuest.py --vm {vm_name} --exec-file <guest_stop_collect.ps1> --timeout 180",
            f"python tools/Invoke-ReGuest.py --vm {vm_name} --get <guest_path_from_pull_list> <host_artifact_dir\\local_name>",
        ],
        "host_pull_artifact_list": host_pull_list,
        "rollback_steps": rollback_steps,
        "stop_conditions": stop_conditions,
        "artifact_sha256_manifest_template": artifact_manifest_template,
    }


# ---------------------------------------------------------------------------
# Offline streaming verifier
# ---------------------------------------------------------------------------


# === BEGIN MRED EXTENDED SYSCALL TRACE MODES (procmon, ttd, hyperdbg-syscall) ===
import xml.sax as _xml_sax
import xml.sax.handler as _sax_handler

EXTENDED_TRACE_MODES = ("procmon", "ttd", "hyperdbg-syscall")
EXT_PROCmon_OPTION_KEYS_DOC = "extra_options keyword dictionary on build_syscall_trace_plan"
TTD_DEFAULT_EXE = "C:\\lab\\tools\\TTD\\TTD.exe"
PROCMON_DEFAULT_EXE = "C:\\lab\\tools\\Procmon64.exe"
TTD_VMWARE_REQUIREMENT_PHRASE = "requires a VMware guest + WinDbg TTD runtime"
TTD_TURNKEY_REQUIREMENT_TEXT = (
    "requires a VMware guest + WinDbg TTD runtime for Mini Red turnkey windbg-vmware MCP "
    "umd_ttd / umd_ttd_query automation"
)
TTD_LIMITATION_TEXT = (
    "WinDbg Time Travel Debugging (TTD) records user-mode execution only: official Microsoft Learn documentation "
    "states 'TTD currently supports only user mode operation, so you can't trace a kernel mode process'. "
    "Kernel-mode execution after a syscall transition (kernel syscall body inner execution) is NOT present in a TTD trace; "
    "replay breakpoints observe user-mode syscall instruction entry only. Recording is invasive (roughly 5x-20x+ slowdown) "
    "and .run trace files are large, so -maxFile is always bounded explicitly (planner default 256 MB; official full-mode "
    "TTD default ceiling is much larger). Once TTD attaches to a target process, Microsoft documents it cannot cleanly "
    "detach without closing/ending the recorded process (or bounded trace stop followed by lab restore). Trace files can "
    "capture memory contents including PII and secrets - keep all artifacts local and respect case scope."
)
PROCMON_COVERAGE_NOTE = (
    "Procmon captures kernel file, registry, process/thread and network activity via Procmon's minifilter/kernel drivers "
    "and event callbacks; Procmon events are NOT raw CPU syscall numbers and direct or un-monitored kernel activity is "
    "outside Procmon callback visibility. CSV export rows are counted as the primary Procmon unit; /SaveAs1 XML stack "
    "exports are a second representation of the same PML session and are summarized separately, NEVER added to CSV rows. "
    "Zero filtered rows within a bounded capture window is a negative sample of that window/filter, never proof that the "
    "target process never performs such operations."
)
HYPERDBG_SECURITY_WARNING = (
    "HyperDbg !syscall SECURITY AND STABILITY WARNING (official HyperDbg docs): !syscall is NOT PatchGuard compatible and "
    "can trigger PatchGuard BSOD. Disabling Driver Signature Enforcement (DSE) or enabling test signing ALONE does NOT "
    "disable PatchGuard; official docs reference EfiGuard or attaching a kernel-mode WinDbg debugger at boot only as research "
    "approaches (this planner emits NO bcdedit, test-signing toggle, or EfiGuard steps - read warnings only and obtain "
    "explicit security/risk approval). !syscall hooks SYSCALL and SYSRET internally via #UD virtualization interception "
    "which is heavily resource-intensive and causes severe timing/rdtsc perturbation. Maturity label: "
    "experimental_unvalidated_in_this_lab (offline planner and fixture-tested parser ONLY; not validated live in this lab)."
)
HYPERDBG_IMM_FORWARDING_NOTE = (
    "HyperDbg official docs document imm yes (default, immediate delivery of printed script output) and imm no (buffered "
    "batch delivery up to substantially faster throughput). The official output command page also carries a caution hint "
    "about event forwarding and immediate messaging wording, while the !syscall page itself illustrates `script { ... } imm no`. "
    "Default imm=yes follows documented default delivery; if imm=no is selected, run an explicit disposable dry test to verify "
    "file forwarding flushes cleanly on output close under that setting. A closed output source CANNOT be reopened in HyperDbg, "
    "so this planner always uses a fresh output source name per experiment."
)
TTD_REPLAY_USAGE_NOTES_BASE = [
    "Pure command list contains NO shell syntax, wildcards, or comments; paste one line per line into WinDbg TTD replay window, execute via MCP debugger command channels after verifying live tool schemas (never assume a tool executed), or use .logopen to record a pulled transcript.",
    "In WinDbg TTD replay, `g` navigates trace execution FORWARD to the next breakpoint/event hit and `g-` navigates BACKWARD; pairs of `!positions` after each bounded step record exact active thread positions.",
    "`!positions` position syntax is '<SequenceHex>:<StepsHex>' for `!tt <pos>` travel, `!tt 0` is beginning, `!tt 100` is end, `!tt 50` is percentage; `~s#` switches the current debugger thread WITHOUT changing trace time position.",
    "CRITICAL: `!tt ba` / `!tt br` search arguments must be numeric literal addresses/sizes - official !tt syntax states 'Symbols are not supported'. Compute numeric hex addresses from module load address + RVA (e.g. via `?` expression in a separate manual query first, read result, THEN pass literal 0x... address to this planner).",
    "At a breakpoint placed on a user-mode wrapper: eax/rax holds the syscall service number and, prior to executing the CPU `syscall` instruction, rcx holds the user caller return address while r10 holds the original arg1 copy (Linux-style r10 fourth arg used by NT syscall convention for arg 4). Never assume fixed ntdll instruction byte offsets across builds: rely on u @rip disassembly output.",
    "TTD traces user mode only: kernel inner syscall handler execution after CPU syscall entry does NOT appear in replay traces. Finish replay sessions by saving the transcript containing MRED_TTD_REPLAY_SESSION_END into a pulled .log file so the offline verifier can count positions and `syscall` disassembly lines.",
]

_EXT_SAFE_EXTRA_SCRIPT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,80}$")
_EXT_SAFE_WINDOW_TARGET_ARG_RE = re.compile(r"[A-Za-z0-9_.:/\\-]{1,160}")
_EXT_SAFE_MODULE_RE = re.compile(r"[A-Za-z0-9-]{1,64}\.(dll|exe)", re.IGNORECASE)
_EXT_TTD_BREAK_SPEC_RE = re.compile(r"^(?:0x[0-9A-Fa-f]{1,16}|[A-Za-z0-9_]+![A-Za-z0-9_?$@]{1,120}(?:\+0x[0-9A-Fa-f]{1,8})?)$")
_EXT_TTD_HEX_ADDR_RE = re.compile(r"^0x[0-9A-Fa-f]{1,16}$")
_EXT_PROCmon_PS_TOKEN_RE = re.compile(r"__[A-Z][A-Z0-9_]{2,}__")
_EXT_WINDOWS_RESERVED_STEMS = {"con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "lpt1", "lpt2", "lpt3"}


def _ext_bool_opt(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise SafetyGateError("invalid_" + field_name, f"{field_name} must be a boolean (got {value!r})")
    return value


def _validate_bounded_int_ext(value: Any, field_name: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SafetyGateError("invalid_" + field_name, f"{field_name} must be an integer in {lo}..{hi} (got {value!r})")
    if value < lo or value > hi:
        raise SafetyGateError("invalid_" + field_name, f"{field_name} must be in {lo}..{hi} (got {value})")
    return value


def validate_ext_extra_script_name(name: str) -> str:
    if not isinstance(name, str) or not _EXT_SAFE_EXTRA_SCRIPT_RE.fullmatch(name) or ".." in name:
        raise SafetyGateError("unsafe_extra_script_entry", f"extra_script_files filename {name!r} must match {_EXT_SAFE_EXTRA_SCRIPT_RE.pattern} with no '..'")
    return name


def _validate_extra_script_map(mapping: dict[str, str]) -> dict[str, str]:
    if mapping is None:
        return {}
    if not isinstance(mapping, dict):
        raise SafetyGateError("unsafe_extra_script_entry", "extra_script_files must be a dict of filename -> text")
    clean: dict[str, str] = {}
    for k, v in mapping.items():
        validate_ext_extra_script_name(k)
        if not isinstance(v, str) or not v.strip():
            raise SafetyGateError("unsafe_extra_script_entry", f"extra_script_files entry {k!r} must be non-empty string text")
        clean[k] = v
    return clean


def _validate_ext_guest_leaf_file(path_value: Any, field_name: str, ext_re: str, allowed_basenames: tuple[str, ...] = ()) -> str:
    generic_err = "unsafe_guest_executable_path" if ext_re.lower() == r"\.exe" else "unsafe_guest_file_path"
    if not isinstance(path_value, str) or path_value != path_value.strip() or not path_value or len(path_value) > 240:
        raise SafetyGateError(generic_err, f"{field_name} must be a non-empty space-free Windows path under <Drive>:\\lab\\... (got {path_value!r})")
    s = path_value
    if "\\" not in s or any(ord(c) < 32 or c.isspace() for c in s) or ".." in s or '"' in s or "'" in s:
        raise SafetyGateError(generic_err, f"{field_name} contains spaces, parent traversal '..', or quotes/backslashes layout issues: {s!r}")
    parent, leaf = s.rsplit("\\", 1)
    stem = leaf.rsplit(".", 1)[0].lower() if "." in leaf else leaf.lower()
    if not leaf or stem in _EXT_WINDOWS_RESERVED_STEMS:
        raise SafetyGateError(generic_err, f"{field_name} leaf {leaf!r} is empty or Windows-device-reserved")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,120}" + ext_re, leaf, re.IGNORECASE):
        raise SafetyGateError(generic_err, f"{field_name} leaf {leaf!r} must start with alnumeric and match strict [A-Za-z0-9_.-] filename ending in {ext_re}")
    if allowed_basenames and leaf.lower() not in tuple(b.lower() for b in allowed_basenames):
        raise SafetyGateError("unsafe_guest_executable_path", f"{field_name} leaf {leaf!r} is not an allowed executable basename {list(allowed_basenames)}")
    try:
        validate_guest_output_dir(parent)
    except SafetyGateError as exc:
        raise SafetyGateError(generic_err, f"{field_name} parent directory {parent!r} refused by strict guest path policy: {exc.message}") from exc
    return parent + "\\" + leaf


def validate_ext_guest_exe_path(path_value: Any, field_name: str = "tool_exe", allowed_basenames: tuple[str, ...] = ()) -> str:
    return _validate_ext_guest_leaf_file(path_value, field_name, r"\.exe", allowed_basenames)


def _split_plain_csv_list(raw: Any, field_name: str, max_count: int) -> list[str]:
    if raw is None:
        return []
    out: list[str] = []
    if isinstance(raw, str):
        pieces = raw.split(",")
        for p in pieces:
            s = p.strip()
            if s:
                out.append(s)
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if not isinstance(item, str) or " " in item or "\t" in item or "\r" in item or "\n" in item:
                raise SafetyGateError("unsafe_" + field_name, f"{field_name} list entry {item!r} must be whitespace-free string")
            out.append(item)
    else:
        raise SafetyGateError("invalid_" + field_name, f"{field_name} must be string or list/tuple of strings (got {type(raw).__name__})")
    if len(out) > max_count:
        raise SafetyGateError("too_many_list_items", f"{field_name} has {len(out)} entries; maximum allowed is {max_count}")
    return out


def _validate_target_arguments_list(raw: Any, field_name: str = "target_arguments") -> list[str]:
    toks: list[str] = []
    if raw is None:
        return toks
    if isinstance(raw, str):
        toks = [p.strip() for p in raw.split(",") if p.strip()]
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if not isinstance(item, str):
                raise SafetyGateError("unsafe_" + field_name, f"{field_name} argument must be string (got {type(item).__name__})")
            toks.append(item)
    else:
        raise SafetyGateError("unsafe_" + field_name, f"{field_name} must be a list of safe tokens or comma-separated string")
    if len(toks) > 16:
        raise SafetyGateError("too_many_target_arguments", f"{len(toks)} program argument tokens exceeds cap 16")
    for i, tok in enumerate(toks):
        if not _EXT_SAFE_WINDOW_TARGET_ARG_RE.fullmatch(tok):
            raise SafetyGateError(
                "unsafe_" + field_name + "_token",
                f"{field_name}[{i}]={tok!r} violates strict pattern {_EXT_SAFE_WINDOW_TARGET_ARG_RE.pattern} (only space-free safe chars; no quotes, $, semicolon, pipe, ampersand, or commas)",
            )
    return toks


def validate_ext_decimal_pid(value: Any, field_name: str = "target_pid") -> int:
    if isinstance(value, bool):
        raise SafetyGateError("unsafe_decimal_pid", f"{field_name} must be a decimal PID integer (got bool)")
    if isinstance(value, int):
        iv = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value.strip()):
        iv = int(value.strip(), 10)
    else:
        raise SafetyGateError("unsafe_decimal_pid", f"{field_name} must contain decimal digits only (Microsoft TTD uses decimal PID); got {value!r}")
    if iv < 1 or iv > 0x7FFFFFFF:
        raise SafetyGateError("unsafe_decimal_pid", f"{field_name} must be in 1..2147483647 (got {iv})")
    return iv


def _validate_hyperdbg_u16_hex_token(value: Any, field_name: str, max_int: int, hex_digits_max: int = 8) -> int:
    if isinstance(value, bool):
        raise SafetyGateError("unsafe_hex_token_" + field_name, f"{field_name} cannot be boolean")
    if isinstance(value, int):
        iv = value
    elif isinstance(value, str):
        s = value.strip()
        m = re.fullmatch(r"(?:0[xX])?([0-9a-fA-F]{1," + str(hex_digits_max) + "})", s)
        if not m:
            raise SafetyGateError("unsafe_hex_token_" + field_name, f"{field_name} must be bare hex like '55' or 0x-prefixed hex (got {s!r}); HyperDbg hex tokens use hex base")
        iv = int(m.group(1), 16)
    else:
        raise SafetyGateError("unsafe_hex_token_" + field_name, f"{field_name} must be string hex token or int")
    if iv < 0 or iv > max_int:
        raise SafetyGateError("unsafe_hex_token_" + field_name, f"{field_name} value 0x{iv:x} exceeds max 0x{max_int:x}")
    return iv


def _ps_literal_expr(token: str) -> str:
    if isinstance(token, str) and re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", token):
        return token
    if not isinstance(token, str) or not token or any(c.isspace() for c in token):
        raise SafetyGateError("powershell_arg_whitespace", f"PowerShell ArgumentList token must be non-empty and space-free (got {token!r})")
    return ps_quote(token)


def _ps_arg_array(token_list: Sequence[str]) -> str:
    return "@(" + ", ".join(_ps_literal_expr(t) for t in token_list) + ")"


def _render_ps_raw_template(template: str, replacements: dict[str, str]) -> str:
    found = set(_EXT_PROCmon_PS_TOKEN_RE.findall(template))
    expected = set(replacements.keys())
    if found != expected:
        raise ValueError(f"PowerShell template token mismatch: missing={sorted(found - expected)}, unused={sorted(expected - found)}")
    out = template
    for k in sorted(replacements.keys(), key=len, reverse=True):
        out = out.replace(k, replacements[k])
    leftover = _EXT_PROCmon_PS_TOKEN_RE.findall(out)
    if leftover:
        raise ValueError(f"Unresolved uppercase template tokens remained after replacement: {leftover[:8]}")
    return out.rstrip("\r\n") + "\n"


def validate_procmon_csv_header(header_row: Sequence[str]) -> bool:
    if not header_row:
        return False
    cols = {h_full_cell.strip().strip("\ufeff").lower() for h_full_cell in header_row if isinstance(h_full_cell, str)}
    return {"operation", "path", "result", "process name"}.issubset(cols)


def _ps_pull_manifest_hash_lines(origin_label: str, pull_entries: Sequence[tuple[str, bool]]) -> list[str]:
    names = [n for n, _ in pull_entries]
    for n in names:
        if "\\" not in n and "/" not in n and ".." not in n and n != "manifest_sha256.json":
            continue
        raise SafetyGateError("unsafe_pull_local_name", f"Invalid local pull basename {n!r} in manifest generator")
    req_names = [n for n, r in pull_entries if r]
    return [
        "# Write guest SHA-256 manifest LAST over only files present at hash time among planned pull basenames (never hashes itself).",
        f"$ManifestNames = {_ps_arg_array(names)}",
        f"$RequiredNames = {_ps_arg_array(req_names)}",
        "$HashEntries = @()",
        "$missingRequired = @()",
        "foreach ($mRelName in $ManifestNames) {",
        "    $mFullPath = Join-Path -Path $OutDir -ChildPath $mRelName",
        "    $mIsRequired = [bool]($RequiredNames -contains $mRelName)",
        "    if (Test-Path -LiteralPath $mFullPath -PathType Leaf) {",
        "        $mFileInfo = Get-Item -LiteralPath $mFullPath -Force",
        "        $mHashResult = Get-FileHash -LiteralPath $mFullPath -Algorithm SHA256",
        "        $HashEntries += [pscustomobject]@{ path = $mRelName; required = [bool]$mIsRequired; size_bytes = [int64]$mFileInfo.Length; sha256 = $mHashResult.Hash.ToLowerInvariant() }",
        "    } elseif ($mIsRequired) {",
        "        $missingRequired += $mRelName",
        "    }",
        "}",
        f"$manifestObject = [pscustomobject]@{{ schema_version = 1; algorithm = 'SHA-256'; origin = {ps_quote(origin_label)}; experiment_id = $ExpId; generated_utc = [DateTime]::UtcNow.ToString('o'); files = @($HashEntries); missing_required_files = @($missingRequired) }}",
        "$ManifestPath = Join-Path -Path $OutDir -ChildPath 'manifest_sha256.json'",
        "($manifestObject | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath $ManifestPath -Encoding UTF8",
        "Write-Output ('MRED_SHA256_WRITTEN count=' + (@($HashEntries).Count).ToString() + ' missing_required=' + (@($missingRequired).Count).ToString())",
    ]


def _build_ext_lease_info(vm_name: str, duration_s: int, lease_owner: str, case_name: str) -> tuple[dict[str, Any], str, str]:
    resource = f"vm:{vm_name}"
    ttl_s = max(900, int(duration_s) + 1800)
    acquire_cmd = f"python tools/re_memory.py --case {case_name} acquire --resource {resource} --owner {lease_owner} --ttl {ttl_s}"
    status_cmd = f"python tools/re_memory.py --case {case_name} status"
    release_cmd = f"python tools/re_memory.py --case {case_name} release --resource {resource} --owner {lease_owner} --token <LEASE_TOKEN_FROM_ACQUIRE_JSON>"
    lease_obj = {
        "resource": resource,
        "owner": lease_owner,
        "case": case_name,
        "ttl_s": ttl_s,
        "acquire_command": acquire_cmd,
        "status_command": status_cmd,
        "release_command": release_cmd,
        "release_rules_in_finally": [
            "Acquire only after confirming target VM name and single-operator obligations match coordinator ownership.",
            "Always release with exact owner AND token from the acquire JSON response (never release a lease owned by someone else).",
            "Place lease release inside outer try/finally (or PowerShell try/finally) so errors, operator aborts, and verification refusals still release.",
            "Do NOT touch guest files or restore VM checkpoints unless caller separately holds proper authorized VM operator rights; honor any shared ReVmLock boundary.",
        ],
    }
    return lease_obj, acquire_cmd, release_cmd


def _assemble_extended_plan(
    *,
    mode_norm: str,
    experiment_id: str,
    target_description: str,
    vm_name: str,
    duration_s: int,
    process_name: str | None,
    guest_dir: str,
    lease_owner: str,
    case_name: str,
    start_ps: str,
    verify_ps: str,
    stop_ps: str,
    bounded_ps: str,
    non_manifest_pull: list[dict[str, Any]],
    kd_text: str,
    kd_stop_text: str,
    warnings: list[str],
    stop_conditions: list[str],
    rollback_steps: list[str],
    risk: str,
    risk_explanation: str,
    limitation_text: str,
    execution_note: str,
    filter_parameters: dict[str, Any],
    extra_fields: dict[str, Any],
    extra_script_files: dict[str, str],
) -> dict[str, Any]:
    manifest_row = {
        "guest_path": f"{guest_dir}\\manifest_sha256.json",
        "local_name": "manifest_sha256.json",
        "kind": "sha256_manifest",
        "required": True,
        "note": "Pull last from guest; guest manifest files[] lists only files present at guest hash time and missing_required_files lists missing required basenames.",
    }
    host_pull_list = list(non_manifest_pull) + [manifest_row]
    seen_ln: set[str] = set()
    manifest_template_files: list[dict[str, Any]] = []
    non_manifest_names: list[tuple[str, bool]] = []
    for it in non_manifest_pull:
        ln = it["local_name"]
        if not isinstance(ln, str) or not ln or ln in (".", "..", "manifest_sha256.json") or ".." in ln or "/" in ln or "\\" in ln:
            raise SafetyGateError("unsafe_pull_local_name", f"host_pull_artifact_list local_name {ln!r} must be a plain basename")
        if ln in seen_ln:
            raise SafetyGateError("duplicate_pull_local_name", f"Duplicate local_name {ln!r} in host_pull_artifact_list")
        seen_ln.add(ln)
        req_b = it.get("required", True)
        if not isinstance(req_b, bool):
            raise SafetyGateError("invalid_pull_required_flag", f"required flag for {ln!r} must be bool")
        manifest_template_files.append({
            "path": ln,
            "sha256": SHA256_PLACEHOLDER,
            "size_bytes": None,
            "required": req_b,
        })
        non_manifest_names.append((ln, req_b))
    for field_label, txt in (("start", start_ps), ("verify", verify_ps), ("stop", stop_ps), ("bounded", bounded_ps)):
        if not isinstance(txt, str) or not txt.strip():
            raise ValueError(f"Internal extended plan invariant: {field_label} script text must be non-empty")
    if len(rollback_steps) < 7 or len(stop_conditions) < 4:
        raise ValueError("Internal extended plan invariant: rollback_steps>=7 and stop_conditions>=4 required")
    if risk not in ("low", "medium", "high"):
        raise ValueError(f"Internal extended plan risk value {risk!r} invalid")

    resource = f"vm:{vm_name}"
    lease_obj, _acquire_cmd, release_cmd = _build_ext_lease_info(vm_name, duration_s, lease_owner, case_name)
    pull_cmds = [
        f"python tools/Invoke-ReGuest.py --vm {vm_name} --get {it['guest_path']} <host_artifact_dir\\{it['local_name']}>"
        for it in host_pull_list
    ]
    clean_extra_scripts = _validate_extra_script_map(extra_script_files)
    fp = dict(filter_parameters)
    fp.setdefault("duration_s", duration_s)
    result: dict[str, Any] = {
        "ok": True,
        "status": "pass",
        "schema_version": SCHEMA_VERSION,
        "tool": "ReSyscallTrace.py",
        "dry_run_only": True,
        "module_execution_model": "pure offline planner and local streaming file verifier; never imports system command runner and never issues live VM commands",
        "experiment_id": experiment_id,
        "target_description": target_description,
        "vm_name": vm_name,
        "lease_resource": resource,
        "single_operator_lease_resource": resource,
        "lease": lease_obj,
        "mode": mode_norm,
        "filter_parameters": fp,
        "timing_perturbation_risk": risk,
        "timing_perturbation_risk_classification": risk,
        "timing_perturbation_risk_explanation": risk_explanation,
        "timing_perturbation_warning": TIMING_PERTURBATION_CORE_WARNING,
        "warnings": list(warnings),
        "etw_provider_syscall_limit": limitation_text,
        "guest_output_dir": guest_dir,
        "duration_s": duration_s,
        "process_name": process_name,
        "guest_start_script_text": start_ps,
        "guest_verify_script_text": verify_ps,
        "guest_stop_and_collect_script_text": stop_ps,
        "guest_bounded_run_script_text": bounded_ps,
        "kd_breakpoint_script_text": kd_text,
        "kd_stop_script_text": kd_stop_text,
        "guest_scripts_execution_sequence": execution_note,
        "host_execution_commands_template": [
            f"python tools/Invoke-ReGuest.py --vm {vm_name} --exec-file <guest_start.ps1> --timeout 180",
            f"python tools/Invoke-ReGuest.py --vm {vm_name} --exec-file <guest_verify.ps1> --timeout 90",
            "python tools/Invoke-ReGuest.py --vm {0} --exec-file <guest_bounded_run_or_stop_collect.ps1> --timeout {1}".format(vm_name, max(300, duration_s * 4 + 600)),
        ] + pull_cmds + [
            f"python tools/ReSyscallTrace.py verify --artifact-dir <host_artifact_dir> --manifest <host_artifact_dir\\manifest_sha256.json> --mode {mode_norm}",
        ],
        "host_pull_artifact_list": host_pull_list,
        "rollback_steps": list(rollback_steps),
        "stop_conditions": stop_conditions,
        "artifact_sha256_manifest_template": {
            "schema_version": SCHEMA_VERSION,
            "algorithm": "SHA-256",
            "experiment_id": experiment_id,
            "vm_name": vm_name,
            "lease_resource": resource,
            "generated_by": "ReSyscallTrace.py plan (extended mode)",
            "notes": "Guest scripts emit manifest_sha256.json with concrete 64-hex hashes for every present planned pull filename row and missing_required_files. Pull every file listed in guest manifest files[] (plus any desired optional unpulled bulk files verified separately) and run verify.",
            "files": manifest_template_files,
        },
        "extra_script_files": clean_extra_scripts,
        "manifest_pull_local_names_declared": [it["local_name"] for it in non_manifest_pull] + ["manifest_sha256.json"],
        "lease_release_exact_owner_token_string": release_cmd,
    }
    result.update(extra_fields)
    return result


# ---------------------------------------------------------------------------
# Mode 1: Procmon (plan + bounded guest PowerShell builders)
# ---------------------------------------------------------------------------


def _procmon_ps_env_and_function_lines(
    experiment_id: str, guest_dir: str, procmon_exe: str, pml_path: str, csv_path: str,
    xml_path: str | None, cmd_timeout_s: int, poll_s: int, load_config: str | None, profiling_enabled: bool,
) -> list[str]:
    lines = _ps_header_lines(experiment_id, guest_dir) + [
        f"$ProcmonExe = {ps_quote(procmon_exe)}",
        f"$PmlPath = {ps_quote(pml_path)}",
        f"$CsvPath = {ps_quote(csv_path)}",
        f"$XmlPath = {ps_quote(xml_path) if xml_path else '$null'}",
        f"$CommandTimeoutSec = {int(cmd_timeout_s)}",
        f"$PollSeconds = {int(poll_s)}",
        "$capArgs = @('/AcceptEula', '/Quiet', '/Minimized', '/BackingFile', $PmlPath)",
    ]
    if load_config:
        lines.append(f"$capArgs = $capArgs + @('/LoadConfig', {ps_quote(load_config)})")
    if profiling_enabled:
        lines.append("$capArgs = $capArgs + @('/Profiling')")
    lines.extend([
        "function Invoke-MredBoundedProcmon {",
        "    param(",
        "        [string[]]$ProcmonArgTokens,",
        "        [string]$Label,",
        "        [int]$TimeoutSec",
        "    )",
        "    $p = $null",
        "    try {",
        "        $p = Start-Process -FilePath $ProcmonExe -ArgumentList $ProcmonArgTokens -PassThru -ErrorAction Stop",
        "    } catch {",
        "        return [pscustomobject]@{ role = $Label; started = $false; completed_on_time = $false; process_exited = $false; exit_code = $null; pid = $null; error_message = $_.Exception.Message }",
        "    }",
        "    $msBudget = [int]([Math]::Max(1000, ($TimeoutSec * 1000)))",
        "    $exitedInitial = $false",
        "    try { $exitedInitial = $p.WaitForExit($msBudget) } catch { $exitedInitial = $false }",
        "    if (-not $exitedInitial) {",
        "        try {",
        "            $tTerm = Start-Process -FilePath $ProcmonExe -ArgumentList @('/AcceptEula', '/Quiet', '/Terminate') -PassThru -ErrorAction Stop",
        "            [void]$tTerm.WaitForExit(20000)",
        "        } catch {",
        "            Write-Verbose ('Bounded timeout /Terminate helper note: ' + $_.Exception.Message)",
        "        }",
        "        try { [void]$p.WaitForExit(15000) } catch { Write-Verbose ('Bounded post-terminate WaitForExit note: ' + $_.Exception.Message) }",
        "    }",
        "    $hasExitedNow = $false",
        "    try { $p.Refresh(); $hasExitedNow = $p.HasExited } catch { $hasExitedNow = $true }",
        "    $exitCodeNow = $null",
        "    if ($hasExitedNow) { try { $exitCodeNow = $p.ExitCode } catch { $exitCodeNow = $null } }",
        "    return [pscustomobject]@{ role = $Label; started = $true; completed_on_time = [bool]($exitedInitial -and $hasExitedNow); process_exited = [bool]$hasExitedNow; exit_code = $exitCodeNow; pid = [int]$p.Id }",
        "}",
    ])
    return "\n".join(lines) + "\n"


def _procmon_start_body_lines(process_name: str | None, duration_s: int, load_config: str | None) -> list[str]:
    lines = [
        "# Precondition checks: documented window switches only (/AcceptEula /Quiet /Minimized /BackingFile [/LoadConfig]).",
        "# Filter load pipeline: if /LoadConfig supplied, saved filter config is loaded and filter-confirm dialog is suppressed by /Quiet.",
        "if (-not (Test-Path -LiteralPath $ProcmonExe -PathType Leaf)) { throw ('Procmon executable not found or is not a file: ' + $ProcmonExe) }",
        "$existingProcmonProcs = @(Get-Process -Name 'Procmon', 'Procmon64' -ErrorAction SilentlyContinue)",
        "if ($existingProcmonProcs.Count -gt 0) { throw ('Refusing Procmon capture because pre-existing Procmon instance(s) are running (count=' + $existingProcmonProcs.Count + '). Never mix over someone else session.') }",
        "if (Test-Path -LiteralPath $PmlPath) { throw ('Refusing Procmon capture because backing PML already exists (refusing overwrite): ' + $PmlPath) }",
        "Write-Output ('MRED_PROCMON_CAPTURE_ARGV ' + ($capArgs -join ' '))",
        "$StartedProcmon = Start-Process -FilePath $ProcmonExe -ArgumentList $capArgs -PassThru",
        "$procmonReadyObserved = $false",
        "for ($r = 0; $r -lt 15; $r++) {",
        "    $procAliveCheck = $false",
        "    try { $StartedProcmon.Refresh(); $procAliveCheck = (-not $StartedProcmon.HasExited) } catch { $procAliveCheck = $false }",
        "    $pmlPathNow = Test-Path -LiteralPath $PmlPath -PathType Leaf",
        "    if ($procAliveCheck -or $pmlPathNow) { $procmonReadyObserved = $true; break }",
        "    Start-Sleep -Seconds 1",
        "}",
        "$initPmlBytesVal = [int64]0",
        "if (Test-Path -LiteralPath $PmlPath -PathType Leaf) { $initPmlBytesVal = [int64](Get-Item -LiteralPath $PmlPath -Force).Length }",
    ]
    lines.extend(_ps_marker_lines(process_name, "start"))
    lines.extend([
        "$startPidField = $null",
        "if ($null -ne $StartedProcmon) { $startPidField = [int]$StartedProcmon.Id }",
        f"$loadCfgPathText = {ps_quote(load_config) if load_config else '$null'}",
        f"$startRcObj = [pscustomobject]@{{ experiment_id = $ExpId; role = 'procmon_start_receipt'; procmon_exe = $ProcmonExe; pid = $startPidField; launcher_pid = $startPidField; argument_tokens = @($capArgs); documented_switch_set = @('/OpenLog', '/BackingFile', '/AcceptEula', '/Quiet', '/Minimized', '/Terminate', '/SaveAs', '/SaveAs1', '/LoadConfig'); started_utc = [DateTime]::UtcNow.ToString('o'); pml_path = $PmlPath; pml_initial_bytes = [int64]$initPmlBytesVal; readiness_observed_within_15s = [bool]$procmonReadyObserved; duration_budget_s = {int(duration_s)}; load_config_path = $loadCfgPathText; target_pids = @($TargetPids); live_procmon_window_verified_by_this_script_alone = $false }}",
        "($startRcObj | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath (Join-Path -Path $OutDir -ChildPath 'procmon_start_receipt.json') -Encoding UTF8",
        "Write-Output ('MRED_PROCMON_START_OK pid=' + ([string]$startPidField) + ' ready_seen=' + $procmonReadyObserved.ToString() + ' initial_pml_bytes=' + $initPmlBytesVal.ToString())",
    ])
    return lines


def _procmon_verify_body_lines() -> list[str]:
    return [
        "# Read-only liveness proof: does NOT start, stop, or modify Procmon and never alters kernel drivers.",
        "$RunningPmNow = @(Get-Process -Name 'Procmon', 'Procmon64' -ErrorAction SilentlyContinue)",
        "$runningPmPidsNow = @($RunningPmNow | ForEach-Object { [int]$_.Id })",
        "$PmlExistsNow = Test-Path -LiteralPath $PmlPath -PathType Leaf",
        "$PmlBytesNow = [int64]0",
        "if ($PmlExistsNow) { $PmlBytesNow = [int64](Get-Item -LiteralPath $PmlPath -Force).Length }",
        "$pmDriverRows = @()",
        "$pmDriverQueryError = $null",
        "try {",
        "    $driverListQ = @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop | Where-Object { $_.Name -like 'PROCMON*' })",
        "    foreach ($dEntry in $driverListQ) {",
        "        $pmDriverRows += [pscustomobject]@{ name = [string]$dEntry.Name; display_name = [string]$dEntry.DisplayName; state = [string]$dEntry.State; status = [string]$dEntry.Status }",
        "    }",
        "} catch {",
        "    $pmDriverQueryError = $_.Exception.Message",
        "}",
        f"$verifyPmRc = [pscustomobject]@{{ experiment_id = $ExpId; role = 'procmon_verify_receipt'; verified_utc = [DateTime]::UtcNow.ToString('o'); running_procmon_process_count = [int]$RunningPmNow.Count; procmon_process_ids = @($runningPmPidsNow); pml_exists = [bool]$PmlExistsNow; pml_size_bytes = [int64]$PmlBytesNow; pml_nonzero_now = [bool]($PmlExistsNow -and $PmlBytesNow -gt 0); procmon_driver_like_count = [int]@($pmDriverRows).Count; procmon_driver_rows = @($pmDriverRows); driver_query_error = $pmDriverQueryError; kernel_driver_unload_proven_by_process_exit = $false }}",
        "($verifyPmRc | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath (Join-Path -Path $OutDir -ChildPath 'procmon_verify_receipt.json') -Encoding UTF8",
        "Write-Output ('MRED_PROCMON_VERIFY running_count=' + $RunningPmNow.Count.ToString() + ' pml_exists=' + $PmlExistsNow.ToString() + ' pml_size_bytes=' + $PmlBytesNow.ToString() + ' driver_matches=' + @($pmDriverRows).Count.ToString())",
    ]


def _procmon_stop_collect_body_lines(pull_pairs: Sequence[tuple[str, bool]], xml_enabled: bool) -> list[str]:
    export_plan_comment_line = (
        "# Export flow: CSV via /OpenLog + /SaveAs into .csv path; /SaveAs1 stack XML export enabled too."
        if xml_enabled
        else "# Export flow: CSV via /OpenLog + /SaveAs into .csv path only (XML stack export disabled)."
    )
    lines = [
        "# Stop capture and close capture/openlog viewers through documented /Terminate, with bounded WaitForExit(ms) AND finite process exit poller.",
        export_plan_comment_line,
        "$stopOps = @()",
        "$stopErrors = @()",
        "$afterTermPIDollCount = [int]-1",
        "$afterCloseViewersCount = 0",
        "try {",
        "    $rTermCapture = Invoke-MredBoundedProcmon -ProcmonArgTokens @('/AcceptEula', '/Quiet', '/Terminate') -Label 'terminate_all_procmon_instances' -TimeoutSec 60",
        "    $stopOps += $rTermCapture",
        "    for ($i = 0; $i -lt $PollSeconds; $i++) {",
        "        $procsStillUp = @(Get-Process -Name 'Procmon', 'Procmon64' -ErrorAction SilentlyContinue)",
        "        if ($procsStillUp.Count -eq 0) { break }",
        "        Start-Sleep -Seconds 1",
        "    }",
        "    $afterTermPIDollCount = @(Get-Process -Name 'Procmon', 'Procmon64' -ErrorAction SilentlyContinue).Count",
        "    if ($afterTermPIDollCount -gt 0) { $stopErrors += ('Procmon process(es) still present after /Terminate poll count=' + $afterTermPIDollCount.ToString()) }",
        "    if (Test-Path -LiteralPath $PmlPath -PathType Leaf) {",
        "        $csvCmd = @('/AcceptEula', '/Quiet', '/OpenLog', $PmlPath, '/SaveAs', $CsvPath)",
        "        $rCsvExport = Invoke-MredBoundedProcmon -ProcmonArgTokens $csvCmd -Label 'export_csv_saveas' -TimeoutSec $CommandTimeoutSec",
        "        $stopOps += $rCsvExport",
        "        if (-not $rCsvExport.completed_on_time) { $stopErrors += 'CSV export helper did not observe self-exit within command timeout; see export opResults' }",
    ]
    if xml_enabled:
        lines.extend([
            "        $xmlCmd = @('/AcceptEula', '/Quiet', '/OpenLog', $PmlPath, '/SaveAs1', $XmlPath)",
            "        $rXmlExport = Invoke-MredBoundedProcmon -ProcmonArgTokens $xmlCmd -Label 'export_xml_saveas1_stacks' -TimeoutSec $CommandTimeoutSec",
            "        $stopOps += $rXmlExport",
            "        if (-not $rXmlExport.completed_on_time) { $stopErrors += 'Optional XML stack export (/SaveAs1) helper did not self-exit within command timeout; XML is optional in pull metadata' }",
        ])
    else:
        lines.append("        # Optional XML stack export disabled by procmon_xml_stacks=False.")
    lines.extend([
        "    } else {",
        "        $stopErrors += ('Backing PML was not found on guest during stop/collect: ' + $PmlPath)",
        "    }",
        "} catch {",
        "    $stopErrors += ('Procmon stop/export step threw exception: ' + $_.Exception.Message)",
        "} finally {",
        "    try {",
        "        $rCloseViewers = Invoke-MredBoundedProcmon -ProcmonArgTokens @('/AcceptEula', '/Quiet', '/Terminate') -Label 'close_openlog_viewers_after_export' -TimeoutSec 60",
        "        $stopOps += $rCloseViewers",
        "    } catch {",
        "        $stopErrors += ('Final finally /Terminate helper threw: ' + $_.Exception.Message)",
        "    }",
        "    $viewerCloseBound = $PollSeconds",
        "    for ($j = 0; $j -lt $viewerCloseBound; $j++) {",
        "        $remViewerProcs = @(Get-Process -Name 'Procmon', 'Procmon64' -ErrorAction SilentlyContinue)",
        "        if ($remViewerProcs.Count -eq 0) { break }",
        "        Start-Sleep -Seconds 1",
        "    }",
        "    $afterCloseViewersCount = @(Get-Process -Name 'Procmon', 'Procmon64' -ErrorAction SilentlyContinue).Count",
        "}",
        "# Compute guest PML hash and write stop receipt AFTER all export helpers closed and AFTER /OpenLog cleanup loop; receipt precedes manifest.",
        "$stopPmlPresent = Test-Path -LiteralPath $PmlPath -PathType Leaf",
        "$stopPmlSize = [int64]0",
        "$guestPmlSha = $null",
        "if ($stopPmlPresent) {",
        "    $stopPmlSize = [int64](Get-Item -LiteralPath $PmlPath -Force).Length",
        "    if ($stopPmlSize -gt 0) {",
        "        $pmFHash = Get-FileHash -LiteralPath $PmlPath -Algorithm SHA256",
        "        $guestPmlSha = $pmFHash.Hash.ToLowerInvariant()",
        "    }",
        "}",
        "$csvNowPresent = Test-Path -LiteralPath $CsvPath -PathType Leaf",
        "$csvNowBytes = [int64]0",
        "if ($csvNowPresent) { $csvNowBytes = [int64](Get-Item -LiteralPath $CsvPath -Force).Length }",
        "$xmlNowPresent = $false",
        "$xmlNowBytes = [int64]0",
        "if ($null -ne $XmlPath) { if (Test-Path -LiteralPath $XmlPath -PathType Leaf) { $xmlNowPresent = $true; $xmlNowBytes = [int64](Get-Item -LiteralPath $XmlPath -Force).Length } }",
        "$xmlPathSerializable = $null",
        "if ($null -ne $XmlPath) { $xmlPathSerializable = $XmlPath }",
        f"$stopRcObj = [pscustomobject]@{{ experiment_id = $ExpId; role = 'procmon_stop_collect_receipt'; completed_utc = [DateTime]::UtcNow.ToString('o'); stop_export_ops = @($stopOps); errors = @($stopErrors); error_count = $stopErrors.Count; leftover_procmon_process_count = [int]$afterCloseViewersCount; remaining_procmon_process_count = [int]$afterCloseViewersCount; leftover_after_capture_terminate_count = [int]$afterTermPIDollCount; pml_exists = [bool]$stopPmlPresent; pml_size_bytes = [int64]$stopPmlSize; guest_pml_sha256 = $guestPmlSha; pml_sha256 = $guestPmlSha; csv_exists = [bool]$csvNowPresent; csv_size_bytes = [int64]$csvNowBytes; xml_stacks_export_enabled = [bool]('{str(bool(xml_enabled)).lower()}' -eq 'true'); xml_exists = [bool]$xmlNowPresent; xml_size_bytes = [int64]$xmlNowBytes; xml_path = $xmlPathSerializable; kernel_driver_unload_proven_by_process_exit = $false; driver_unload_note = 'Process exit and /Terminate do not prove kernel driver unloading; offline VM checkpoint restore AFTER evidence pull and host SHA-256 verification resets driver/kernel state cleanly.' }}",
    ])
    stop_rc_setcontent = "($stopRcObj | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath (Join-Path -Path $OutDir -ChildPath 'procmon_stop_collect_receipt.json') -Encoding UTF8"
    rendered: list[str] = list(lines) + [stop_rc_setcontent]
    rendered.extend(_ps_pull_manifest_hash_lines("guest_ps1_procmon_manifest", pull_pairs))
    rendered.append("Write-Output 'MRED_PROCMON_STOP_COLLECT_DONE'")
    return rendered


def _build_procmon_guest_scripts(opts: dict[str, Any], pull_pairs: Sequence[tuple[str, bool]]) -> dict[str, str]:
    exp_id = opts["experiment_id"]
    gdir = opts["guest_out_dir"]
    exe = opts["procmon_exe"]
    pml_p = opts["pml_path"]
    csv_p = opts["csv_path"]
    xml_p = opts["xml_path"] if opts["xml_stacks_enabled"] else None
    cmd_to = opts["procmon_command_timeout_s"]
    poll_s = opts["procmon_terminate_poll_s"]
    load_cfg = opts["procmon_load_config"]
    prof = opts.get("profiling_enabled", False)
    env_lines = _procmon_ps_env_and_function_lines(exp_id, gdir, exe, pml_p, csv_p, xml_p, cmd_to, poll_s, load_cfg, prof)

    start_body = _procmon_start_body_lines(opts.get("process_name"), opts["duration_s"], load_cfg)
    start_ps = "\n".join(env_lines.splitlines() + start_body) + "\n"

    verify_ps = "\n".join(
        list(env_lines.splitlines()[:7]) + [f"$PmlPath = {ps_quote(pml_p)}", f"$ProcmonExe = {ps_quote(exe)}"] + _procmon_verify_body_lines()
    ) + "\n"

    stop_body = _procmon_stop_collect_body_lines(pull_pairs, opts["xml_stacks_enabled"])
    stop_ps = "\n".join(env_lines.splitlines() + stop_body) + "\n"

    window_lines = [
        "# Self-bounded all-in-one Procmon capture window: start -> liveness receipt -> bounded loop -> stop/export/hash.",
        "Write-Output 'MRED_PROCMON_WINDOW_BEGIN'",
        f"for ($s = 0; $s -lt {int(opts['duration_s'])}; $s++) {{ Start-Sleep -Seconds 1 }}",
        "Write-Output 'MRED_PROCMON_WINDOW_END'",
    ]
    bounded_lines = (
        env_lines.splitlines()
        + ["$pmStartPhase = $true", "# Inline start phase (same function scope: preconditions evaluated once before capture start)."]
        + start_body
        + _procmon_verify_body_lines()
        + window_lines
        + stop_body
    )
    bounded_ps = "\n".join(bounded_lines) + "\n"

    cleanup_ps = _render_ps_raw_template(
        r"""
__PS_HEADER__
# DESTRUCTIVE CLEANUP ONLY: run ONLY AFTER host offline verifier confirms manifest SHA-256 and required files integrity.
# Never run this script before host evidence verification and never run it as part of stop/collect.
$CleanTargets = @(
    __PML_PATH_EXPR__,
    __CSV_PATH_EXPR__
)
__XML_OF_CLEAN__
foreach ($cleanPath in $CleanTargets) {
    if ($cleanPath -and (Test-Path -LiteralPath $cleanPath -PathType Leaf)) {
        Remove-Item -LiteralPath $cleanPath -Force -ErrorAction Stop
        Write-Output ('MRED_PROCMON_CLEANUP_REMOVED ' + $cleanPath)
    }
}
Write-Output 'MRED_PROCMON_CLEANUP_DONE_NOT_A_REPLACEMENT_FOR_HOST_MANIFEST'
""".lstrip("\n"),
        {
            "__PS_HEADER__": "\n".join(_ps_header_lines(exp_id, gdir)),
            "__PML_PATH_EXPR__": ps_quote(pml_p),
            "__CSV_PATH_EXPR__": ps_quote(csv_p),
            "__XML_OF_CLEAN__": ("$CleanTargets = $CleanTargets + @(" + ps_quote(xml_p) + ")") if xml_p else "Write-Verbose 'XML stack export disabled in this plan; cleanup skips XML path.'",
        },
    )
    return {"start_ps": start_ps, "verify_ps": verify_ps, "stop_ps": stop_ps, "bounded_ps": bounded_ps, "cleanup_ps": cleanup_ps}


def build_procmon_trace_plan(
    *,
    experiment_id: str,
    target_description: str,
    vm_name: str,
    duration_s: int,
    process_name: str | None,
    guest_out_dir: str,
    lease_owner: str,
    case_name: str,
    allow_broad: bool = False,
    extra_options: dict | None = None,
) -> dict[str, Any]:
    extra = dict(extra_options or {})
    exe_default = extra.get("procmon_exe") if extra.get("procmon_exe") is not None else PROCMON_DEFAULT_EXE
    procmon_exe = validate_ext_guest_exe_path(exe_default, "procmon_exe", ("Procmon64.exe", "Procmon.exe"))
    load_cfg_raw = extra.get("procmon_load_config")
    load_cfg: str | None = None
    if load_cfg_raw is not None and load_cfg_raw != "":
        load_cfg = _validate_ext_guest_leaf_file(load_cfg_raw, "procmon_load_config", r"\.pmc")
    xml_stacks = True if extra.get("procmon_xml_stacks") is None else _ext_bool_opt(extra["procmon_xml_stacks"], "procmon_xml_stacks")
    cmd_to = _validate_bounded_int_ext(extra.get("procmon_command_timeout_s", 120), "procmon_command_timeout_s", 10, 900)
    poll_s = _validate_bounded_int_ext(extra.get("procmon_terminate_poll_s", 60), "procmon_terminate_poll_s", 5, 300)
    prof = False if extra.get("procmon_profiling") is None else _ext_bool_opt(extra["procmon_profiling"], "procmon_profiling")

    pml_name = f"capture_{experiment_id}.pml"
    csv_name = f"trace_export_{experiment_id}.csv"
    xml_name = f"trace_stacks_{experiment_id}.xml"
    pml_path = f"{guest_out_dir}\\{pml_name}"
    csv_path = f"{guest_out_dir}\\{csv_name}"
    xml_path = f"{guest_out_dir}\\{xml_name}" if xml_stacks else None

    non_manifest_pull: list[dict[str, Any]] = [
        {"guest_path": csv_path, "local_name": csv_name, "kind": "trace_csv_export", "required": True},
    ]
    if xml_path:
        non_manifest_pull.append({"guest_path": xml_path, "local_name": xml_name, "kind": "trace_xml_stacks_optional", "required": False})
    non_manifest_pull.extend([
        {"guest_path": f"{guest_out_dir}\\procmon_stop_collect_receipt.json", "local_name": "procmon_stop_collect_receipt.json", "kind": "capture_parameter_receipt", "required": True},
        {"guest_path": f"{guest_out_dir}\\procmon_start_receipt.json", "local_name": "procmon_start_receipt.json", "kind": "capture_step_receipt", "required": False},
        {"guest_path": f"{guest_out_dir}\\procmon_verify_receipt.json", "local_name": "procmon_verify_receipt.json", "kind": "capture_step_receipt", "required": False},
        {"guest_path": pml_path, "local_name": pml_name, "kind": "pml_binary_trace", "required": False, "note": "Large raw backing log; optional host pull. Guest PML SHA-256 and size are bound inside required procmon_stop_collect_receipt.json even when raw PML is not pulled. Unpulled optional PML manifest rows are reported under optional unpulled rows without failing integrity."},
        {"guest_path": f"{guest_out_dir}\\start_marker.json", "local_name": "start_marker.json", "kind": "pid_baseline", "required": False},
    ])
    pull_pairs = [(it["local_name"], bool(it["required"])) for it in non_manifest_pull]
    opts = {
        "experiment_id": experiment_id,
        "guest_out_dir": guest_out_dir,
        "process_name": process_name,
        "duration_s": duration_s,
        "procmon_exe": procmon_exe,
        "procmon_load_config": load_cfg,
        "xml_stacks_enabled": xml_stacks,
        "pml_path": pml_path,
        "csv_path": csv_path,
        "xml_path": xml_path,
        "procmon_command_timeout_s": cmd_to,
        "procmon_terminate_poll_s": poll_s,
        "profiling_enabled": prof,
    }
    ps_bundle = _build_procmon_guest_scripts(opts, pull_pairs)

    warnings = [
        PROCMON_COVERAGE_NOTE,
        TIMING_PERTURBATION_CORE_WARNING,
        "Procmon kernel driver overhead: process, file, registry, and network callback filtering adds CPU and context cost on hot paths; prefer documented .pmc filter configs and short bounded capture windows with clean uninstrumented control runs.",
        "Only official command-line switches are used in capture, export, and close sequences: /OpenLog, /BackingFile, /AcceptEula, /Quiet, /Minimized, /Terminate, /SaveAs, /SaveAs1, and optional /LoadConfig (never combined with filter-clearing switches). Non-starting and unlisted duration switches are never passed.",
        "Pre-existing Procmon instances are REFUSED by guest start script; run a single operator capture at a time under an exclusive VM lease.",
    ]
    stop_conditions = [
        f"Bounded capture deadline: initiate stop at or before duration_s={duration_s}s window budget (guest bounded loop and host timer).",
        "VM lease (`vm:<name>`) or single-operator ownership lost, expired, intervened by another owner, or operator abort instruction received.",
        "Guest BSOD/reboot, guest unresponsive heartbeat, unauthorized pre-existing Procmon instance, or target application anti-tamper anomaly/crash unexpected to baseline.",
        f"Backing PML growth nearing guest disk budget or capture stop exceeding bounded /Terminate poll ({poll_s}s) and export command timeout bounds ({cmd_to}s each).",
    ]
    resource = f"vm:{vm_name}"
    rel_cmd = f"python tools/re_memory.py --case {case_name} release --resource {resource} --owner {lease_owner} --token <LEASE_TOKEN_FROM_ACQUIRE_JSON>"
    rollback_steps = [
        f"0. Acquire and hold `{resource}` lease with owner `{lease_owner}` via `python tools/re_memory.py --case {case_name} acquire --resource {resource} --owner {lease_owner} --ttl {max(900, duration_s + 1800)}` (exit 3 means already leased by another owner -> stop immediately). Run guest scripts through single-operator VM operator channel and confirm clean pre-experiment baseline checkpoint exists.",
        "1. Start guest capture with `guest_start_script_text` (or run self-bounded `guest_bounded_run_script_text` end to end). Poll guest liveness read-only via `guest_verify_script_text` to check running Procmon count and PML size.",
        "2. Stop capture and export on guest via `guest_stop_and_collect_script_text`: try/finally bounded /Terminate passes and bounded WaitForExit(ms) helpers stop capture processes (never leaving trace handle open), export CSV via /OpenLog + /SaveAs (`.csv`), export optional XML stacks via /OpenLog + /SaveAs1 (`.xml`), close lingering OpenLog viewer windows with documented /Terminate, THEN write `procmon_stop_collect_receipt.json` (including `guest_pml_sha256` and `pml_size_bytes`) and write `manifest_sha256.json` last.",
        f"3. Pull evidence BEFORE any guest cleanup or checkpoint rollback: pull `manifest_sha256.json` first, confirm `missing_required_files` is `[]`, and pull every file listed in guest manifest `files[]` to `<host_artifact_dir>` (bulk optional `.pml` and unpulled optional `required=false` entries on explicit host manifests are reported under optional unpulled manifest rows rather than fabricated missing failures).",
        f"4. On host recompute SHA-256 for every pulled file and verify against manifest; run offline `python tools/ReSyscallTrace.py verify --artifact-dir <host_artifact_dir> --manifest <host_artifact_dir>\\manifest_sha256.json --mode procmon` (exit code 0 expected on verified_complete_manifest or verified_partial_stream; exit 1 on verification_failed; exit 2 on invalid manifest).",
        f"5. Only AFTER host SHA-256 verification has passed (or after documenting explicit evidence loss if guest crashed/BSOD), remove temporary guest trace files via destructive guest_cleanup_after_pull_script_text or restore pre-experiment baseline VM checkpoint on `{vm_name}` via authorized VM operator and verify clean driver-free VM baseline restored.",
        f"6. Release exclusive lease in an outer-most `finally` block with exact owner and acquire token (always executes even on exception or refusal): `python tools/re_memory.py --case {case_name} release --resource {resource} --owner {lease_owner} --token <LEASE_TOKEN_FROM_ACQUIRE_JSON>` -> `{rel_cmd}` (confirm release_command string matches owner/token template).",
    ]
    filter_parameters = {
        "duration_s": duration_s,
        "process_name": process_name,
        "procmon_exe": procmon_exe,
        "procmon_load_config": load_cfg,
        "procmon_xml_stacks": xml_stacks,
        "procmon_command_timeout_s": cmd_to,
        "procmon_terminate_poll_s": poll_s,
        "procmon_profiling": prof,
        "pml_path": pml_path,
        "csv_path": csv_path,
        "xml_path": xml_path,
        "allowed_switches_catalog": ["/Openlog", "/Backingfile", "/BackingFile", "/Pagingfile", "/Nofilter", "/AcceptEula", "/Profiling", "/Minimized", "/WaitForIdle", "/Terminate", "/Quiet", "/LoadConfig", "/SaveAs", "/SaveAs1", "/SaveAs2"],
        "capture_argument_fixed_prefix": ["/AcceptEula", "/Quiet", "/Minimized", "/BackingFile"],
        "terminate_argument_array": ["/AcceptEula", "/Quiet", "/Terminate"],
        "csv_export_argument_template": ["/AcceptEula", "/Quiet", "/OpenLog", "$PmlPath", "/SaveAs", "$CsvPath"],
        "xml_export_argument_template": ["/AcceptEula", "/Quiet", "/OpenLog", "$PmlPath", "/SaveAs1", "$XmlPath"] if xml_stacks else None,
        "switches_rule_note": "Auto-logging suppression switches are never passed to active capture; filter-clearing switches are never combined with LoadConfig; unlisted fixed runtime-budget switches are not relied on because duration is bounded by guest PowerShell loops plus documented Terminate.",
        "concrete_csv_export_argument_tokens_with_paths": ["/AcceptEula", "/Quiet", "/OpenLog", pml_path, "/SaveAs", csv_path],
        "concrete_xml_stacks_export_argument_tokens_if_enabled_with_paths": ["/AcceptEula", "/Quiet", "/OpenLog", pml_path, "/SaveAs1", xml_path] if xml_path else None,
        "concrete_capture_argument_tokens_example_with_paths": (["/AcceptEula", "/Quiet", "/Minimized", "/BackingFile", pml_path] + (["/LoadConfig", load_cfg] if load_cfg else [])),
        "procmon_xml_variant": "/SaveAs1 (adds stack information to XML export)" if xml_stacks else "disabled",
        "coverage_note": PROCMON_COVERAGE_NOTE,
    }
    extra_fields = {
        "guest_cleanup_after_pull_script_text": ps_bundle["cleanup_ps"],
        "cleanup_script_warning": "guest_cleanup_after_pull_script_text executes Remove-Item destructively and must ONLY be run after host SHA-256 verification has passed.",
        "kd_breakpoint_note": "Procmon mode observes kernel minifilter/process/registry callbacks through Procmon, not kernel debugger breakpoints; kd script role text is informational only.",
        "procmon_verify_cli_documentation": "verify accepted flags: --mode procmon (or auto header detection), --process-filter <exact case-insensitive Process Name>, --path-filter <case-insensitive Path substring>, --max-buckets (1..2048 default 64).",
    }
    return _assemble_extended_plan(
        mode_norm="procmon",
        experiment_id=experiment_id,
        target_description=target_description,
        vm_name=vm_name,
        duration_s=duration_s,
        process_name=process_name,
        guest_dir=guest_out_dir,
        lease_owner=lease_owner,
        case_name=case_name,
        start_ps=ps_bundle["start_ps"],
        verify_ps=ps_bundle["verify_ps"],
        stop_ps=ps_bundle["stop_ps"],
        bounded_ps=ps_bundle["bounded_ps"],
        non_manifest_pull=non_manifest_pull,
        kd_text="kd breakpoint tracking is not used for procmon capture; Procmon kernel driver callbacks monitor file, registry, and process/thread activity.\n",
        kd_stop_text="Stop Procmon via documented `/Terminate` in guest PowerShell stop script (bounded try/catch/finally), not kernel debugger breakpoint clears.\n",
        warnings=warnings,
        stop_conditions=stop_conditions,
        rollback_steps=rollback_steps,
        risk="medium",
        risk_explanation="Checksum/driver event hooks perturb file, registry, and process callbacks without global KiSystemCall breakpoint halts; narrow /LoadConfig filters reduce scope. Assign medium (or high when operator enables extremely broad filtering on production-like telemetry).",
        limitation_text="ETW is not used in procmon mode; Procmon is a Sysinternals kernel driver event monitor, not an ETW provider stream and not raw CPU syscall-number tracing. " + PROCMON_COVERAGE_NOTE,
        execution_note="Option A: run guest_start_script_text, poll read-only guest_verify_script_text, run guest_stop_and_collect_script_text (never start twice on same PML). Option B (recommended self-bounded workflow): run guest_bounded_run_script_text which performs start precondition checks, start, verify snapshot, bounded window loop, try/finally stop/close, exports, receipt and manifest hashing in one PowerShell runtime. Pull manifest_sha256.json and its existing files[] entries; run verify (auto mode detects Procmon CSV header).",
        filter_parameters=filter_parameters,
        extra_fields=extra_fields,
        extra_script_files={
            "procmon_cleanup_after_host_verify.ps1.txt": ps_bundle["cleanup_ps"],
        },
    )


# ---------------------------------------------------------------------------
# Mode 2: WinDbg Time Travel Debugging (TTD) plan + command blocks
# ---------------------------------------------------------------------------


def _ttd_common_ps_env_lines(
    exp_id: str, gdir: str, ttd_exe: str, out_run_path: str, target_program_path: str | None,
) -> list[str]:
    lines = _ps_header_lines(exp_id, gdir) + [
        f"$TtdExe = {ps_quote(ttd_exe)}",
        f"$OutTraceFile = {ps_quote(out_run_path)}",
        f"$TargetProgramPath = {ps_quote(target_program_path) if target_program_path else '$null'}",
    ]
    return lines


def _ttd_common_static_options_ps_lines(max_mb: int, ring_on: bool, mod_filters: Sequence[str], out_var: str = "$ttdBaseOptions") -> list[str]:
    lines = [
        f"{out_var} = @('-accepteula', '-noUI', '-out', $OutTraceFile, '-maxFile', '{int(max_mb)}')",
    ]
    if ring_on:
        lines.append(f"{out_var} = {out_var} + @('-ring')")
    for mf in mod_filters:
        lines.append(f"{out_var} = {out_var} + @('-module', {ps_quote(mf)})")
    return lines


def _ttd_replay_command_list(
    break_specs_in: Any, hop_info: tuple[Any, str], scan_addr_raw: Any, scan_size_raw: Any,
) -> tuple[list[str], dict[str, Any]]:
    raw_bp_items: list[str] = []
    if isinstance(break_specs_in, str):
        for part in break_specs_in.split(","):
            s = part.strip()
            if s:
                raw_bp_items.append(s)
    elif isinstance(break_specs_in, (list, tuple)):
        for item in break_specs_in:
            if not isinstance(item, str):
                raise SafetyGateError("unsafe_ttd_break_spec", f"ttd_break_specs item {item!r} must be string")
            for part in item.split(","):
                s = part.strip()
                if s:
                    raw_bp_items.append(s)
    elif break_specs_in is not None:
        raise SafetyGateError("unsafe_ttd_break_spec", "ttd_break_specs must be string or list of strings")
    clean_bps: list[str] = []
    seen_bp: set[str] = set()
    for b in raw_bp_items:
        if not _EXT_TTD_BREAK_SPEC_RE.fullmatch(b) or "*" in b or "|" in b or ";" in b or '"' in b:
            raise SafetyGateError(
                "unsafe_ttd_break_spec",
                f"Replay breakpoint spec {b!r} rejected by strict pattern {_EXT_TTD_BREAK_SPEC_RE.pattern} (no wildcards/spaces/pipes/quotes)",
            )
        if b not in seen_bp:
            seen_bp.add(b)
            clean_bps.append(b)
    if len(clean_bps) > 32:
        raise SafetyGateError("too_many_ttd_break_specs", f"{len(clean_bps)} replay breakpoint specs exceeds cap 32")

    hop_val_raw, hop_src_key = hop_info
    max_hop_cap = 16 if hop_src_key == "max_hops_per_bp" else 32
    max_hops = _validate_bounded_int_ext(hop_val_raw, hop_src_key, 1, max_hop_cap)

    has_addr = scan_addr_raw is not None
    has_size = scan_size_raw is not None
    if has_addr != has_size:
        raise SafetyGateError(
            "incomplete_ttd_scan_range",
            "ttd_scan_address_hex and ttd_scan_size_bytes must be supplied together or both omitted (incomplete_ttd_scan_range)",
        )
    use_scan = has_addr and has_size
    addr_token = ""
    size_val = 0
    if use_scan:
        if not isinstance(scan_addr_raw, str) or scan_addr_raw != scan_addr_raw.strip() or not _EXT_TTD_HEX_ADDR_RE.fullmatch(scan_addr_raw):
            raise SafetyGateError(
                "unsafe_ttd_scan_address",
                f"ttd_scan_address_hex={scan_addr_raw!r} must be literal numeric hex matching ^0x[0-9A-Fa-f]{{1,16}}$; official !tt docs require numbers and do not support module!Symbol expressions on !tt ba",
            )
        if isinstance(scan_size_raw, bool) or not isinstance(scan_size_raw, int) or scan_size_raw < 1 or scan_size_raw > 0x7FFFFFFF:
            raise SafetyGateError("invalid_ttd_scan_size_bytes", f"ttd_scan_size_bytes must be integer in 1..0x7fffffff (got {scan_size_raw!r})")
        addr_token = scan_addr_raw.lower()
        size_val = int(scan_size_raw)
    cmds: list[str] = ["!index", "!tt 0", "!positions"]
    if use_scan:
        cmds.append("!tt 100")
        scan_body = [f"!tt ba- e {addr_token} 0x{size_val:x}", "!positions", "u @rip L4", "r"]
        for _scan_i in range(min(max_hops, 16)):
            cmds.extend(scan_body)
    cmds.extend(f"bp {b}" for b in clean_bps)
    if clean_bps:
        cmds.extend(["!tt 0", "!positions"])
        for _g_i in range(max_hops):
            cmds.extend(["g", "!positions", "u @rip L3", "r"])
    cmds.extend(["!positions", ".echo MRED_TTD_REPLAY_SESSION_END"])
    if len(cmds) >= 3000:
        raise SafetyGateError("ttd_replay_command_cap_exceeded", f"Generated replay command list has {len(cmds)} entries; bounded policy requires < 3000")
    for cmd_txt in cmds:
        if not cmd_txt or "*" in cmd_txt or "\r" in cmd_txt or "\n" in cmd_txt or "#" in cmd_txt:
            raise ValueError(f"Replay command cleanliness invariant violated by {cmd_txt!r}")
    meta = {
        "ttd_break_specs_clean": clean_bps,
        "ttd_break_specs_count": len(clean_bps),
        "max_hops_per_bp": max_hops,
        "max_hops_option_source": hop_src_key,
        "scan_range_enabled": use_scan,
        "ttd_scan_address_hex": addr_token or None,
        "ttd_scan_size_bytes": size_val if use_scan else None,
        "replay_command_count": len(cmds),
    }
    return cmds, meta


def _ttd_spawn_script_lines(
    ttd_base_lines: Sequence[str], mode_op: str, spawn_token_list: Sequence[str], target_exec_for_ps: str | None,
    pid_dec_for_ps: int | None, proc_stem_for_ps: str | None,
) -> list[str]:
    lines = list(ttd_base_lines)
    lines.extend([
        "# Microsoft Learn TTD -out preflight: $OutTraceFile is a trace file target, so it must not already exist.",
        "if (-not (Test-Path -LiteralPath $TtdExe -PathType Leaf)) { throw ('TTD executable not found on guest: ' + $TtdExe) }",
        "if (Test-Path -LiteralPath $OutTraceFile) { throw 'Trace file specified with TTD -out must NOT already exist before recorder launch. Choose fresh guest_output_dir or clean prior trace after host verification.' }",
    ])
    if mode_op == "launch":
        lines.append(f"$TargetProgramPath = {ps_quote(target_exec_for_ps)}")
        lines.append("if (-not (Test-Path -LiteralPath $TargetProgramPath -PathType Leaf)) { throw ('Target executable for TTD -launch not found on guest: ' + $TargetProgramPath) }")
        launch_tail = spawn_token_list[spawn_token_list.index("-launch") + 2:]
        tail_expr = "@()"
        if launch_tail:
            tail_expr = _ps_arg_array(launch_tail)
        lines.append(f"$ttdArgs = $ttdBaseOptions + @('-launch', $TargetProgramPath) + {tail_expr}")
    elif pid_dec_for_ps is not None:
        lines.append(f"$ttdArgs = $ttdBaseOptions + @('-attach', '{int(pid_dec_for_ps)}')")
    elif mode_op == "attach" and proc_stem_for_ps:
        stem_safe = ps_quote(proc_stem_for_ps)
        lines.extend([
            f"$matchProcExactOne = @(Get-Process -Name {stem_safe} -ErrorAction SilentlyContinue)",
            "if ($matchProcExactOne.Count -ne 1) { throw ('Ambiguous or missing process target for TTD process-name attach: expected exactly 1 process named ' + " + stem_safe + " + ', got ' + $matchProcExactOne.Count.ToString() + '. Supply explicit target_pid to remove ambiguity.') }",
            "$resolvedTtdPidToken = [string]$matchProcExactOne[0].Id",
            "$ttdArgs = $ttdBaseOptions + @('-attach', $resolvedTtdPidToken)",
        ])
    else:
        raise SafetyGateError("missing_ttd_attach_selector", "attach mode requires either target_pid or process_name")

    lines.extend([
        "Write-Output ('MRED_TTD_SPAWN_ARGV_HEAD ' + ($ttdArgs -join '|'))",
        "$ttdLauncherProc = Start-Process -FilePath $TtdExe -ArgumentList $ttdArgs -PassThru",
        "$startProcPidVal = [int]$ttdLauncherProc.Id",
    ])
    return lines


def _ttd_start_body_after_spawn_lines(op_label: str, max_mb: int, target_pid_int: int | None, target_label: str | None, marker_process_name: str | None) -> list[str]:
    lines = _ps_marker_lines(marker_process_name, "start")
    pid_literal = str(int(target_pid_int)) if target_pid_int is not None else "$null"
    target_label_q = ps_quote(target_label) if target_label else "$null"
    lines.extend([
        f"$ttdStartRc = [pscustomobject]@{{ experiment_id = $ExpId; role = 'ttd_start_receipt'; recorded_utc = [DateTime]::UtcNow.ToString('o'); pid = [int]$startProcPidVal; launcher_pid = [int]$startProcPidVal; ttd_exe = $TtdExe; operation = {ps_quote(op_label)}; argument_tokens = @($ttdArgs); out_trace_file = $OutTraceFile; max_trace_file_mb = {int(max_mb)}; target_process_label = {target_label_q}; requested_target_pid = {pid_literal}; target_pids = @($TargetPids) }}",
        "($ttdStartRc | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath (Join-Path -Path $OutDir -ChildPath 'ttd_start_receipt.json') -Encoding UTF8",
        f"Write-Output ('MRED_TTD_START_OK launcher_pid=' + $startProcPidVal.ToString() + ' operation=' + {ps_quote(op_label)})",
    ])
    return lines


def _ttd_stop_collect_body_lines(
    stop_log_name: str, stop_target_for_receipt: str, wait_s: int, stop_rec_name: str,
    pull_pairs: Sequence[tuple[str, bool]],
) -> list[str]:
    lines = [
        f"$StopLogPath = Join-Path -Path $OutDir -ChildPath {ps_quote(stop_log_name)}",
        f"# Documented trace control vector: TTD.exe -stop {stop_target_for_receipt} -accepteula",
        f"# Documented bounded trace wait vector: TTD.exe -wait {int(wait_s)} -accepteula (finite integer seconds only, never unbounded).",
        f"# Token-list form equivalent: ('-stop', '{stop_target_for_receipt}', '-accepteula') and ('-wait', '{int(wait_s)}', '-accepteula').",
        "$ttdStopErrors = @()",
        "$ttdStopCodes = [pscustomobject]@{ stop_exit_code = $null; wait_exit_code = $null; wait_completed = $false }",
        "$SavedEapForTtdStop = $ErrorActionPreference",
        "Set-Content -LiteralPath $StopLogPath -Value ('MRED_TTD_STOP_TRANSCRIPT_BEGIN exp=' + $ExpId + ' utc=' + [DateTime]::UtcNow.ToString('o')) -Encoding UTF8",
        "('MRED_TTD_STOP_PARAMS -stop ' + $TtdStopTargetValue + ' -accepteula ; -wait ' + ([string]$TtdWaitBoundedSeconds) + ' -accepteula (bounded finite seconds)') | Out-File -LiteralPath $StopLogPath -Append -Encoding UTF8",
        "try {",
        "    $ErrorActionPreference = 'Continue'",
        "    & $TtdExe '-stop' $TtdStopTargetValue '-accepteula' 2>&1 | Out-File -LiteralPath $StopLogPath -Append -Encoding UTF8",
        "    $ttdStopCodes.stop_exit_code = $LASTEXITCODE",
        "} catch {",
        "    $ttdStopErrors += ('TTD -stop control invocation error: ' + $_.Exception.Message)",
        "} finally {",
        "    $ErrorActionPreference = 'Continue'",
        "    try {",
        "        & $TtdExe '-wait' ([string]$TtdWaitBoundedSeconds) '-accepteula' 2>&1 | Out-File -LiteralPath $StopLogPath -Append -Encoding UTF8",
        "        $ttdStopCodes.wait_exit_code = $LASTEXITCODE",
        "        $ttdStopCodes.wait_completed = $true",
        "    } catch {",
        "        $ttdStopErrors += ('TTD -wait control invocation error: ' + $_.Exception.Message)",
        "    } finally {",
        "        $ErrorActionPreference = $SavedEapForTtdStop",
        "    }",
        "}",
        "# Append final transcript complete marker BEFORE hashing StopLogPath into manifest.",
        "('MRED_TTD_STOP_TRANSCRIPT_COMPLETE exp=' + $ExpId + ' utc=' + [DateTime]::UtcNow.ToString('o')) | Out-File -LiteralPath $StopLogPath -Append -Encoding UTF8",
        "$traceFinalPresent = Test-Path -LiteralPath $OutTraceFile -PathType Leaf",
        "$traceFinalBytes = [int64]0",
        "$traceFinalSha = $null",
        "if ($traceFinalPresent) {",
        "    $traceFinalBytes = [int64](Get-Item -LiteralPath $OutTraceFile -Force).Length",
        "    if ($traceFinalBytes -gt 0) {",
        "        $traceHashObj = Get-FileHash -LiteralPath $OutTraceFile -Algorithm SHA256",
        "        $traceFinalSha = $traceHashObj.Hash.ToLowerInvariant()",
        "    }",
        "}",
    ]
    lines.extend([
        f"$ttdStopRc = [pscustomobject]@{{ experiment_id = $ExpId; role = 'ttd_stop_receipt'; recorded_utc = [DateTime]::UtcNow.ToString('o'); stop_target = {ps_quote(stop_target_for_receipt)}; wait_timeout_seconds_finite = [int]$TtdWaitBoundedSeconds; wait_negative_infinity_used = $false; stop_and_wait_exit_codes = $ttdStopCodes; errors = @($ttdStopErrors); error_count = [int]@($ttdStopErrors).Count; trace_file_path = $OutTraceFile; trace_file_exists = [bool]$traceFinalPresent; trace_file_size_bytes_in_guest = [int64]$traceFinalBytes; trace_size_bytes = [int64]$traceFinalBytes; trace_file_sha256_in_guest = $traceFinalSha; trace_file_sha256 = $traceFinalSha; stop_transcript_path = $StopLogPath }}",
        f"($ttdStopRc | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath (Join-Path -Path $OutDir -ChildPath {ps_quote(stop_rec_name)}) -Encoding UTF8",
    ])
    lines.extend(_ps_pull_manifest_hash_lines("guest_ps1_ttd_manifest", pull_pairs))
    lines.append("Write-Output 'MRED_TTD_TRANSCRIPT_CLEANLY_CLOSED'")
    return lines


def build_ttd_trace_plan(
    *,
    experiment_id: str,
    target_description: str,
    vm_name: str,
    duration_s: int,
    process_name: str | None,
    guest_out_dir: str,
    lease_owner: str,
    case_name: str,
    allow_broad: bool = False,
    extra_options: dict | None = None,
) -> dict[str, Any]:
    extra = dict(extra_options or {})
    resource = f"vm:{vm_name}"
    ttd_exe = validate_ext_guest_exe_path(extra.get("ttd_exe") or TTD_DEFAULT_EXE, "ttd_exe", ("TTD.exe",))
    op = str(extra.get("ttd_operation", "launch") if extra.get("ttd_operation") is not None else "launch").strip().lower()
    if op not in ("launch", "attach"):
        raise SafetyGateError("invalid_ttd_operation", f"ttd_operation must be 'launch' or 'attach' (got {op!r})")
    if bool(extra.get("record_children", False)):
        raise SafetyGateError(
            "unsupported_ttd_children_combinatorics",
            "record_children=True (-children) creates dynamic multiple sequence run files (e.g. app01.run, app02.run); deterministic single-file planner refuses dynamic multi-output traces. Trace the target process directly via -launch or -attach",
        )
    max_mb = _validate_bounded_int_ext(extra.get("ttd_max_file_mb", 256), "ttd_max_file_mb", 1, 32768)
    allow_large_file = extra.get("allow_large_ttd_file", False)
    if allow_large_file is None:
        allow_large_file = False
    if not isinstance(allow_large_file, bool):
        raise SafetyGateError("invalid_allow_large_ttd_file", "allow_large_ttd_file must be boolean")
    if max_mb > 1024 and not allow_large_file:
        raise SafetyGateError(
            "ttd_max_file_above_default_cap",
            f"ttd_max_file_mb={max_mb} MB exceeds default planner per-trace budget ceiling 1024 MB (official TTD full-mode ceiling default is far larger at 1024 GB; -maxFile unit is MB). Pass allow_large_ttd_file=True with explicit disk sizing",
            {"max_file_mb": max_mb, "ceiling_without_flag_mb": 1024, "hard_max_file_mb": 32768},
        )
    ring_on = False if extra.get("ttd_ring_buffer") is None else _ext_bool_opt(extra["ttd_ring_buffer"], "ttd_ring_buffer")
    raw_mod_filters = _split_plain_csv_list(extra.get("ttd_module_filters"), "ttd_module_filters", 32)
    mod_filters: list[str] = []
    for mf in raw_mod_filters:
        if not _EXT_SAFE_MODULE_RE.fullmatch(mf):
            raise SafetyGateError("unsafe_ttd_module_filter", f"Module filter {mf!r} must be a bare leaf name matching {_EXT_SAFE_MODULE_RE.pattern} (case-insensitive .dll or .exe; no wildcards/slashes/spaces)")
        mod_filters.append(mf)

    out_run_name = f"trace_{experiment_id}.run"
    out_run_path = f"{guest_out_dir}\\{out_run_name}"
    common_ttd_tokens: list[str] = ["-accepteula", "-noUI", "-out", out_run_path, "-maxFile", str(max_mb)]
    if ring_on:
        common_ttd_tokens.append("-ring")
    for mf in mod_filters:
        common_ttd_tokens.extend(["-module", mf])
    ttd_base_lines = _ttd_common_ps_env_lines(experiment_id, guest_out_dir, ttd_exe, out_run_path, None)
    ttd_base_lines.extend(_ttd_common_static_options_ps_lines(max_mb, ring_on, mod_filters))

    target_exec_for_ps: str | None = None
    target_exec_resolved: str | None = None
    target_args_list: list[str] = []
    target_pid_int: int | None = None
    proc_stem: str | None = None
    resolved_pid_at_runtime = False

    if op == "launch":
        raw_tgt_exec = extra.get("target_executable")
        if raw_tgt_exec:
            target_exec_resolved = validate_ext_guest_exe_path(raw_tgt_exec, "target_executable")
        elif process_name and process_name.lower().endswith(".exe"):
            candidate_target_default = r"C:\lab\target" + "\\" + process_name
            target_exec_resolved = validate_ext_guest_exe_path(candidate_target_default, "target_executable")
        else:
            raise SafetyGateError(
                "missing_ttd_target_executable",
                "ttd_operation='launch' requires target_executable under <Drive>:\\lab\\... or process_name ending in '.exe' (default C:\\lab\\target\\<process_name>)",
            )
        target_exec_for_ps = target_exec_resolved
        target_args_list = _validate_target_arguments_list(extra.get("target_arguments"), "target_arguments")
        spawn_tokens = common_ttd_tokens + ["-launch", target_exec_resolved] + target_args_list
        tail_leaf = target_exec_resolved.rsplit("\\", 1)[1]
        proc_stem = re.sub(r"(?i)\.exe$", "", tail_leaf)
        spawn_lines = _ttd_spawn_script_lines(ttd_base_lines, "launch", spawn_tokens, target_exec_resolved, None, None)
    else:
        raw_pid = extra.get("target_pid")
        if raw_pid is not None and raw_pid != "":
            target_pid_int = validate_ext_decimal_pid(raw_pid, "target_pid")
            spawn_tokens = common_ttd_tokens + ["-attach", str(target_pid_int)]
            proc_stem = f"process_target_{target_pid_int}"
            spawn_lines = _ttd_spawn_script_lines(ttd_base_lines, "attach", spawn_tokens, None, target_pid_int, None)
        elif process_name:
            stem_try = process_name[:-4] if process_name.lower().endswith(".exe") else process_name
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", stem_try):
                raise SafetyGateError("unsafe_ttd_process_name", f"process_name stem {stem_try!r} unsafe for TTD process attach (must match [A-Za-z0-9_.-])")
            resolved_pid_at_runtime = True
            proc_stem = stem_try
            spawn_tokens = list(common_ttd_tokens) + ["-attach", "<resolved_pid_at_runtime>"]
            spawn_lines = _ttd_spawn_script_lines(ttd_base_lines, "attach", spawn_tokens, None, None, proc_stem)
        else:
            raise SafetyGateError("missing_ttd_attach_selector", "ttd_operation='attach' requires target_pid (decimal integer) or process_name to locate running target")

    start_after_spawn = _ttd_start_body_after_spawn_lines(op, max_mb, target_pid_int, process_name or proc_stem, process_name)
    start_ps = "\n".join(spawn_lines + start_after_spawn) + "\n"

    verify_ps_lines = _ttd_common_ps_env_lines(experiment_id, guest_out_dir, ttd_exe, out_run_path, target_exec_for_ps) + [
        "$startRcPathForVerify = Join-Path -Path $OutDir -ChildPath 'ttd_start_receipt.json'",
        "$checkPid = $null",
        "if (Test-Path -LiteralPath $startRcPathForVerify -PathType Leaf) { try { $rcJson = Get-Content -LiteralPath $startRcPathForVerify -Raw -Encoding UTF8 | ConvertFrom-Json; if ($null -ne $rcJson.pid) { $checkPid = [int]$rcJson.pid } } catch { Write-Verbose ('Start receipt parse note: ' + $_.Exception.Message) } }",
        "$launcherAliveNow = $false",
        "if ($null -ne $checkPid) { $launcherAliveNow = [bool](@(Get-Process -Id $checkPid -ErrorAction SilentlyContinue).Count -gt 0) }",
        "$traceExistsV = Test-Path -LiteralPath $OutTraceFile -PathType Leaf",
        "$traceBytesV = [int64]0",
        "if ($traceExistsV) { $traceBytesV = [int64](Get-Item -LiteralPath $OutTraceFile -Force).Length }",
        "$ttdVerifyRc = [pscustomobject]@{ experiment_id = $ExpId; role = 'ttd_verify_receipt'; verified_utc = [DateTime]::UtcNow.ToString('o'); recorder_launcher_pid = $checkPid; recorder_launcher_alive = [bool]$launcherAliveNow; trace_file_path = $OutTraceFile; trace_file_exists = [bool]$traceExistsV; trace_file_size_bytes = [int64]$traceBytesV }",
        "($ttdVerifyRc | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath (Join-Path -Path $OutDir -ChildPath 'ttd_verify_receipt.json') -Encoding UTF8",
        "Write-Output ('MRED_TTD_VERIFY launcher_pid=' + [string]$checkPid + ' alive=' + $launcherAliveNow.ToString() + ' trace_exists=' + $traceExistsV.ToString() + ' size_bytes=' + $traceBytesV.ToString())",
    ]
    verify_ps = "\n".join(verify_ps_lines) + "\n"

    stop_target_token = str(target_pid_int) if target_pid_int is not None else str(proc_stem)
    wait_s = max(int(duration_s) + 60, 90)
    stop_log_name = f"ttd_stop_transcript_{experiment_id}.log"
    stop_rec_name = "ttd_stop_receipt.json"
    pull_bin_trace = extra.get("pull_binary_trace", False)
    if pull_bin_trace is None:
        pull_bin_trace = False
    if not isinstance(pull_bin_trace, bool):
        raise SafetyGateError("invalid_pull_binary_trace", "pull_binary_trace must be boolean")
    non_manifest_pull = [
        {"guest_path": f"{guest_out_dir}\\{stop_log_name}", "local_name": stop_log_name, "kind": "ttd_stop_control_log", "required": True},
        {"guest_path": f"{guest_out_dir}\\{stop_rec_name}", "local_name": stop_rec_name, "kind": "capture_parameter_receipt", "required": True},
        {"guest_path": out_run_path, "local_name": out_run_name, "kind": "ttd_trace_run_binary", "kind_alias": "ttd_run_binary", "required": bool(pull_bin_trace), "note": "Binary .run recording is quoted by guest SHA-256 and byte size inside required ttd_stop_receipt.json even when raw binary pull is skipped by default policy"},
        {"guest_path": f"{guest_out_dir}\\ttd_start_receipt.json", "local_name": "ttd_start_receipt.json", "kind": "capture_step_receipt", "required": False},
        {"guest_path": f"{guest_out_dir}\\ttd_verify_receipt.json", "local_name": "ttd_verify_receipt.json", "kind": "capture_step_receipt", "required": False},
        {"guest_path": f"{guest_out_dir}\\start_marker.json", "local_name": "start_marker.json", "kind": "pid_baseline", "required": False},
    ]

    stop_body_lines = _ttd_stop_collect_body_lines(
        stop_log_name, stop_target_token, wait_s, stop_rec_name, [(it["local_name"], bool(it["required"])) for it in non_manifest_pull],
    )
    stop_ps = "\n".join(_ttd_common_ps_env_lines(experiment_id, guest_out_dir, ttd_exe, out_run_path, target_exec_for_ps) + [
        f"$TtdStopTargetValue = {ps_quote(stop_target_token)}",
        f"$TtdWaitBoundedSeconds = {int(wait_s)}",
    ] + stop_body_lines) + "\n"

    bounded_lines = (
        _ttd_common_ps_env_lines(experiment_id, guest_out_dir, ttd_exe, out_run_path, target_exec_for_ps)
        + [f"$TtdStopTargetValue = {ps_quote(stop_target_token)}", f"$TtdWaitBoundedSeconds = {int(wait_s)}"]
        + spawn_lines
        + start_after_spawn
        + [
            "Write-Output ('MRED_TTD_WINDOW_BEGIN duration_s=' + '" + str(int(duration_s)) + "')",
            f"for ($b = 0; $b -lt {int(duration_s)}; $b++) {{ Start-Sleep -Seconds 1 }}",
            "Write-Output 'MRED_TTD_WINDOW_END'",
        ]
        + stop_body_lines
    )
    bounded_ps = "\n".join(bounded_lines) + "\n"

    hop_raw_info: tuple[Any, str]
    if extra.get("max_hops_per_bp") is not None:
        hop_raw_info = (extra.get("max_hops_per_bp"), "max_hops_per_bp")
    elif extra.get("ttd_max_replay_nav_steps") is not None:
        hop_raw_info = (extra.get("ttd_max_replay_nav_steps"), "ttd_max_replay_nav_steps")
    else:
        hop_raw_info = (4, "max_hops_per_bp")

    replay_cmds, replay_meta = _ttd_replay_command_list(
        extra.get("ttd_break_specs", extra.get("ttd_break_spec")),
        hop_raw_info,
        extra.get("ttd_scan_address_hex"),
        extra.get("ttd_scan_size_bytes"),
    )
    replay_text = "\n".join(replay_cmds) + "\n"
    maturity_label = 'ttd_planner_offline_verified__windbg_vmware_mcp_runtime_requires_vmware_guest_plus_windbg_ttd_runtime'
    req_string = "Mini Red's turnkey TTD MCP interface (" + TTD_TURNKEY_REQUIREMENT_TEXT + "; server `windbg-vmware` tools `umd_ttd` and `umd_ttd_query`). " + (
        "In contrast, Microsoft's TTD.exe recorder user-mode CLI itself can run inside Windows user-mode guests generally after staging its portable binaries (for example under space-free C:\\lab\\tools\\TTD\\TTD.exe) and replay can be driven in donor WinDbg outside windbg-vmware MCP, but the turnkey MCP tools listed in Mini Red's vm-operator tools target VMware guests via windbg-vmware with a configured VMware guest OS/account profile."
    )
    warnings = [
        TIMING_PERTURBATION_CORE_WARNING,
        TTD_LIMITATION_TEXT,
        f"{TTD_TURNKEY_REQUIREMENT_TEXT} - exact requirement token '{TTD_VMWARE_REQUIREMENT_PHRASE}'; planner verified offline only and never claims live TTD session start, attach, recording, or replay execution.",
    ]
    if vm_name == "RE-Win11-Lab":
        warnings.append(
            "TARGET VM PLATFORM MISMATCH WARNING: VM name RE-Win11-Lab in Mini Red's lab context is expected to be a Hyper-V guest, whereas the turnkey windbg-vmware MCP server targets VMware guests; RE-Win11-Lab requires a VMware guest + WinDbg TTD runtime for that windbg-vmware MCP turnkey path (use a configured VMware guest for umd_ttd/umd_ttd_query, OR manually stage TTD.exe + host WinDbg outside windbg-vmware MCP on Hyper-V if licensed/configured for research)."
        )
    warnings.append("TTD user-mode-only recording: kernel-mode part of every syscall after `syscall` entry is not recorded. Observe user-mode syscall instruction entry via replay bp on numeric/library stub if desired (wrappers vary across OS builds; X64 service index is in eax/rax, arg1 input in r10, and rcx still caller chain at entry prior to instruction execution).")
    warnings.append("TTD captures full user-mode memory in trace files (potential credentials, tokens, usernames, and application secrets / PII). Confidentiality, local-only storage, and checkpoint cleanup after verified pull are mandatory.")
    warnings.append("Once recording attaches, official docs state TTD cannot cleanly detach without terminating recorded process; -stop + -wait control closes trace session but rebooting/restoring baseline checkpoint AFTER evidence pull is the clean state reset.")

    fp = {
        "ttd_operation": op,
        "ttd_exe": ttd_exe,
        "out_trace_path": out_run_path,
        "out_trace_local_name": out_run_name,
        "ttd_max_file_mb": max_mb,
        "ttd_ring_buffer": ring_on,
        "ttd_ring_mode": ring_on,
        "ttd_module_filters": mod_filters,
        "ttd_spawn_argument_tokens": list(spawn_tokens),
        "ttd_recorder_argument_tokens": list(spawn_tokens),
        "spawn_argument_tokens": list(spawn_tokens),
        "ttd_target_arguments": list(target_args_list),
        "target_executable": target_exec_resolved,
        "target_arguments": list(target_args_list),
        "target_pid": target_pid_int,
        "resolved_pid_at_runtime": bool(resolved_pid_at_runtime),
        "ttd_resolved_pid_at_runtime": bool(resolved_pid_at_runtime),
        "ttd_stop_target": stop_target_token,
        "stop_target_kind": "decimal_pid" if target_pid_int is not None else "process_name_stem",
        "ttd_wait_seconds": wait_s,
        "pull_binary_trace": bool(pull_bin_trace),
        "requires_vmware_guest_plus_windbg_ttd_runtime_for_mcp": True,
        "windbg_vmware_mcp_reference_tool_names": ["umd_ttd", "umd_ttd_query"],
        "windbg_vmware_mcp_tool_names_verified_in_vm_operator_doc": ["umd_ttd", "umd_ttd_query"],
    }
    fp.update(replay_meta)
    fp["max_hops_per_bp"] = int(replay_meta["max_hops_per_bp"])

    stop_conditions = [
        f"Hard wall-clock capture budget duration_s={duration_s}s: run stop/control sequence `TTD.exe -stop <pid_or_name> -accepteula` plus `TTD.exe -wait {wait_s} -accepteula` with finite integer wait (never -1).",
        "Trace file size approaching explicit `-maxFile " + str(max_mb) + "`-MB cap before window end (file grows rapidly and includes memory snapshots).",
        "VM lease lease-owner loss/expiry or lost heartbeat, guest BSOD/reboot, or target process crashes/terminates unexpectedly (TTD records user-mode crash context; pull any trace written).",
        "TTD cannot detach from target without stopping target/process close; stop on security policy threshold, abnormal memory secret capture, or explicit operator abort.",
    ]
    rel_cmd = f"python tools/re_memory.py --case {case_name} release --resource vm:{vm_name} --owner {lease_owner} --token <LEASE_TOKEN_FROM_ACQUIRE_JSON>"
    rollback_steps = [
        f"0. Hold exclusive `{resource}` lease with owner `{lease_owner}` via re_memory acquire. Confirm clean guest checkpoint exists and enough guest disk is free for `-maxFile {max_mb}` (MB) trace budget beyond concurrent TTD ring growth.",
        "1. Stage portable TTD tools (for example space-free `C:\\lab\\tools\\TTD\\TTD.exe` per official Microsoft portable path instructions) and run `guest_start_script_text` (refuses pre-existing `$OutTraceFile` and refuses ambiguous multi-process name attach).",
        "2. Monitor bounded window via `guest_verify_script_text` (read-only trace size and launcher liveness checks) until `duration_s=" + str(duration_s) + "s` budget or earlier stop condition triggers. Do NOT omit host timer as TTD target slowdown is multi-fold.",
        f"3. Stop and close recording via `guest_stop_and_collect_script_text` (or use embedded bounded copy in `guest_bounded_run_script_text`): runs documented `TTD.exe -stop {stop_target_token} -accepteula` (never `-stop all` by default, so unrelated traces are not stopped) then `TTD.exe -wait {wait_s} -accepteula` with finite integer timeout inside try/catch/finally, appends final transcript marker before hashing, writes `ttd_stop_receipt.json` with on-disk trace SHA-256 and size and writes `manifest_sha256.json` last.",
        "4. Pull manifest_sha256.json FIRST on host, confirm missing_required_files is empty (and required ttd_stop_receipt.json + stop transcript present), then pull every file row listed in manifest `files[]` (pulling raw `.run` binary only when your manifest/inventory policy requires it or `pull_binary_trace=True` — guest SHA-256/size already inside required receipt reload).",
        "5. Compute host SHA-256 streams to cross-check pulled files and run `python tools/ReSyscallTrace.py verify --artifact-dir <host_artifact_dir> --manifest <host_artifact_dir>\\manifest_sha256.json --mode ttd`. Binary `.run` files are hash/size/non-zero verified and NEVER byte-decoded as text; replay evidence claims require separate pulled WinDbg replay logs containing position & syscall disassembly lines.",
        f"6. AFTER verified host pull, acknowledge target process closure/cleanup: TTD cannot detach cleanly from a running recorded process; close the recorded process per host policy OR restore the clean pre-experiment VM checkpoint on `{vm_name}` via authorized VM operator and verify guest boots cleanly before reuse.",
        f"7. Release exclusive lease in an outer try/finally block (always runs even after verification failure): `{rel_cmd}` (uses lease owner `{lease_owner}` and token `<LEASE_TOKEN_FROM_ACQUIRE_JSON>`).",
    ]
    extra_fields = {
        "windbg_ttd_replay_commands": list(replay_cmds),
        "windbg_ttd_replay_commands_text": replay_text,
        "windbg_ttd_replay_script_text": replay_text,
        "ttd_replay_usage_notes": list(TTD_REPLAY_USAGE_NOTES_BASE),
        "ttd_integration_requirement_text": TTD_TURNKEY_REQUIREMENT_TEXT + " - " + req_string,
        "integration_notes_and_mcp_boundary": req_string,
        "maturity_label": maturity_label,
        "capability_label": maturity_label,
        "maturity_and_platform_requirements": {
            "maturity_label": maturity_label,
            "requires_vmware_guest_plus_windbg_ttd_runtime_for_mcp": True,
            "requirement_phrase": TTD_VMWARE_REQUIREMENT_PHRASE,
            "integration_requirement_text": TTD_TURNKEY_REQUIREMENT_TEXT,
            "windbg_vmware_mcp_reference_tool_names": ["umd_ttd", "umd_ttd_query"],
            "verify_mcp_tool_schemas_before_live_execution": True,
            "live_ttd_session_executed_by_planner": False,
            "user_mode_recording_only": True,
            "clean_detach_without_target_close_supported_per_official_docs": False,
            "pii_and_secret_capture_in_trace_files": True,
            "approximate_slowdown_range_factor": "5x-20x+",
            "integration_label": "requires a VMware guest + WinDbg TTD runtime",
        },
        "windbg_vmware_mcp_reference_tool_names": ["umd_ttd", "umd_ttd_query"],
        "executable_traversal_note": "TTD spawn argv tokens are space-free; target argument tokens forbid whitespace/quotes/metacharacters so Windows CreateProcess argument serialization via Start-Process -ArgumentList is unambiguous.",
    }
    return _assemble_extended_plan(
        mode_norm="ttd",
        experiment_id=experiment_id,
        target_description=target_description,
        vm_name=vm_name,
        duration_s=duration_s,
        process_name=process_name,
        guest_dir=guest_out_dir,
        lease_owner=lease_owner,
        case_name=case_name,
        start_ps=start_ps,
        verify_ps=verify_ps,
        stop_ps=stop_ps,
        bounded_ps=bounded_ps,
        non_manifest_pull=non_manifest_pull,
        kd_text="kd kernel breakpoints are not used during TTD capture: TTD.exe performs user-mode time-travel recording while kernel inner handlers remain outside trace scope. WinDbg user-mode replay on donor host uses windbg_ttd_replay_commands_text.\n",
        kd_stop_text="TTD recording is stopped on the guest via TTD.exe -stop <pid_or_process_name> -accepteula and closed via TTD.exe -wait <finite_seconds> -accepteula (never -wait -1); see guest_stop_and_collect_script_text.\n",
        warnings=warnings,
        stop_conditions=stop_conditions,
        rollback_steps=rollback_steps,
        risk="high",
        risk_explanation="TTD recording is user-mode invasive with approximately 5x-20x+ slowdown and large memory/time trace overhead; rdtsc-sensitive anti-cheat or timing checks detect heavy perturbation easily. Window must be explicit bounded seconds and trace size capped with -maxFile MB.",
        limitation_text="ETW is not used in TTD recording mode. " + TTD_LIMITATION_TEXT + " " + TTD_TURNKEY_REQUIREMENT_TEXT + ".",
        execution_note="Capture path: run guest_start_script_text (or guest_bounded_run_script_text end-to-end) via single-owner operator channel; stop/collect via guest_stop_and_collect_script_text; pull manifest_sha256.json plus manifest files[]. Replay path (offline after pull on matching TTD runtime): open both WinDbg replay and reproduce via `!tt` replay commands (`windbg_ttd_replay_commands_text`, extra_script_files windbg_ttd_replay_commands.txt) under host level WinDbg, logging to transcript (.log) containing MRED_TTD_REPLAY_SESSION_END; pull that .log with manifest hashes into verify with --mode ttd.",
        filter_parameters=fp,
        extra_fields=extra_fields,
        extra_script_files={
            "win_dbg_ttd_replay_commands.txt": replay_text,
            "windbg_ttd_replay_commands.txt": replay_text,
            "ttd_operator_replay_guide.txt": "\n".join([
                "Mini Red TTD offline operator guide (pure reference text - never executed automatically)",
                "1. Batch replay command list also exported as windbg_ttd_replay_commands.txt (one WinDbg command per line; no wildcard or shell characters).",
                "2. Recommended on WinDbg replay host with matching OS/runtime tools: start log with .logopen <path_to_save>.log before replay and run !index then bounded replay commands; stop log with .logclose AFTER .echo MRED_TTD_REPLAY_SESSION_END.",
                "3. To use windbg-vmware MCP: target MUST be VMware with WinDbg TTD runtime configured; verify live MCP tools schema for umd_ttd / umd_ttd_query first; never treat planner output as proof the tool ran.",
            "4. Copy finished replay transcript to host artifact folder listed in hash manifest before running `verify --mode ttd`.",
        ]) + "\n",
        },
    )


# ---------------------------------------------------------------------------
# Mode 3: HyperDbg !syscall (plan; maturity experimental_unvalidated_in_this_lab)
# ---------------------------------------------------------------------------


def _parse_hyperdbg_event_number_hex_list(raw: Any) -> list[str]:
    if raw is None or raw == "":
        return []
    items: list[Any] = []
    if isinstance(raw, str):
        items = [part.strip() for part in raw.split(",") if part.strip()]
    elif isinstance(raw, (list, tuple)):
        for entry in raw:
            if isinstance(entry, str):
                items.extend(p.strip() for p in entry.split(",") if p.strip())
            else:
                items.append(entry)
    else:
        raise SafetyGateError("unsafe_hyperdbg_event_numbers", f"hyperdbg_event_numbers must be comma-separated hex string or list of hex values (got {type(raw).__name__})")
    if len(items) > 64:
        raise SafetyGateError("too_many_hyperdbg_event_numbers", "hyperdbg_event_numbers supports at most 64 explicit event numbers per plan")
    clean_hex_list: list[str] = []
    seen_hex: set[str] = set()
    for one in items:
        val = _validate_hyperdbg_u16_hex_token(one, "hyperdbg_event_number", 0xFFFF, hex_digits_max=4)
        fmt_hex = f"{val:x}"
        if fmt_hex not in seen_hex:
            seen_hex.add(fmt_hex)
            clean_hex_list.append(fmt_hex)
    return clean_hex_list


def _build_hyperdbg_sfn_setup_and_teardown_lines(
    out_name: str, guest_log_path: str, sys_num_hex: str | None, pid_hex_or_all: str | None,
    imm_mode: str, include_sysret: bool, event_numbers_clean: Sequence[str], clear_all_events_flag: bool,
) -> tuple[str, str]:
    setup_lines = [
        f"output create {out_name} file {guest_log_path}",
        f"output open {out_name}",
    ]
    syscall_cmd_parts = ["!syscall"]
    if sys_num_hex is not None:
        syscall_cmd_parts.append(sys_num_hex)
    if pid_hex_or_all is not None:
        syscall_cmd_parts.extend(["pid", pid_hex_or_all])
    syscall_cmd = " ".join(syscall_cmd_parts) + f" script {{ print(@rax); }} output {{{out_name}}} imm {imm_mode}"
    setup_lines.append(syscall_cmd)
    if include_sysret:
        sysret_parts = ["!sysret"]
        if pid_hex_or_all is not None:
            sysret_parts.extend(["pid", pid_hex_or_all])
        sysret_cmd = " ".join(sysret_parts) + f" script {{ print(@rax); }} output {{{out_name}}} imm {imm_mode}"
        setup_lines.append(sysret_cmd)
    setup_lines.extend(["events", "output"])
    # Setup batch rule (.script spec): exactly one literal command per line, no comments in this .ds batch body.
    for sc_cmd in setup_lines:
        if not sc_cmd or "\n" in sc_cmd or "sc on" in sc_cmd.lower().split():
            raise ValueError(f"Unsafe HyperDbg setup line invariant failed: {sc_cmd!r}")

    # Teardown order: list existing events -> disable and clear ONLY explicit caller event numbers (or explicit audit all clear) BEFORE output close.
    teardown_lines = ["events"]
    for idx_hex in event_numbers_clean:
        teardown_lines.extend([f"events d {idx_hex}", f"events c {idx_hex}"])
    if clear_all_events_flag:
        teardown_lines.extend(["events d all", "events c all"])
    teardown_lines.extend(["events", f"output close {out_name}", "output"])
    for td_cmd in teardown_lines:
        if not td_cmd or "\n" in td_cmd or "sc on" in td_cmd.lower().split():
            raise ValueError(f"Unsafe HyperDbg teardown line invariant failed: {td_cmd!r}")
        if not clear_all_events_flag and td_cmd in ("events c all", "events d all"):
            raise ValueError("Default teardown must never clear all operator events")
    return "\n".join(setup_lines) + "\n", "\n".join(teardown_lines) + "\n"


def _hyperdbg_stop_body_ps_lines(pull_pairs: Sequence[tuple[str, bool]], guest_log_path: str) -> list[str]:
    lines = [
        "# Stop-collect hashes the HyperDbg forwarding output file AFTER the operator executes hyperdbg_teardown_targeted.ds (which closes output cleanly).",
        "# Note local-vs-remote controller file truth: if hyperdbg controller runs on host, move/save the forwarded stream to local_name before verifying.",
        f"$HdbLogTarget = {ps_quote(guest_log_path)}",
        "$hdbLogPresent = Test-Path -LiteralPath $HdbLogTarget -PathType Leaf",
        "$hdbLogBytes = [int64]0",
        "$hdbGuestSha = $null",
        "if ($hdbLogPresent) {",
        "    $hdbLogBytes = [int64](Get-Item -LiteralPath $HdbLogTarget -Force).Length",
        "    if ($hdbLogBytes -gt 0) {",
        "        $hdbFhObj = Get-FileHash -LiteralPath $HdbLogTarget -Algorithm SHA256",
        "        $hdbGuestSha = $hdbFhObj.Hash.ToLowerInvariant()",
        "    }",
        "}",
        f"$hdbStopRc = [pscustomobject]@{{ experiment_id = $ExpId; role = 'hyperdbg_stop_receipt'; recorded_utc = [DateTime]::UtcNow.ToString('o'); log_path = $HdbLogTarget; log_exists = [bool]$hdbLogPresent; log_size_bytes = [int64]$hdbLogBytes; guest_log_sha256 = $hdbGuestSha; log_sha256 = $hdbGuestSha; output_close_expected_before_hash = $true; requires_valid_patchguard_research_lab_preconditions_acknowledged = $true; maturity_label = 'experimental_unvalidated_in_this_lab'; restart_after_checkpoint_restore_note = 'A closed HyperDbg output source cannot be reopened per official docs; each repeat run must use a fresh output source name via new experiment_id (or explicit new name configured in fresh plan).' }}",
        "($hdbStopRc | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath (Join-Path -Path $OutDir -ChildPath 'hyperdbg_stop_receipt.json') -Encoding UTF8",
    ]
    lines.extend(_ps_pull_manifest_hash_lines("guest_ps1_hyperdbg_manifest", pull_pairs))
    lines.append("Write-Output 'MRED_HYPERDBG_STOP_COLLECT_DONE'")
    return lines


def build_hyperdbg_syscall_plan(
    *,
    experiment_id: str,
    target_description: str,
    vm_name: str,
    duration_s: int,
    process_name: str | None,
    guest_out_dir: str,
    lease_owner: str,
    case_name: str,
    allow_broad: bool = False,
    extra_options: dict | None = None,
) -> dict[str, Any]:
    extra = dict(extra_options or {})
    raw_sysnum = extra.get("hyperdbg_syscall_number")
    if raw_sysnum is None and "syscall_number" in extra:
        raw_sysnum = extra.get("syscall_number")
    sys_num_hex: str | None = None
    if raw_sysnum is not None and raw_sysnum != "":
        sys_num_val = _validate_hyperdbg_u16_hex_token(raw_sysnum, "hyperdbg_syscall_number", 0xFFFF, hex_digits_max=4)
        sys_num_hex = f"{sys_num_val:x}"

    pid_arg_raw: Any = None
    for candidate_key in ("hyperdbg_pid", "hyperdbg_target_pid", "target_pid"):
        if candidate_key in extra and extra.get(candidate_key) is not None and extra.get(candidate_key) != "":
            pid_arg_raw = extra.get(candidate_key)
            break
    pid_hex_or_all: str | None = None
    pid_was_all_flag = False
    if pid_arg_raw is not None:
        if isinstance(pid_arg_raw, str) and pid_arg_raw.strip().lower() == "all":
            pid_hex_or_all = "all"
            pid_was_all_flag = True
        else:
            p_int = _validate_hyperdbg_u16_hex_token(pid_arg_raw, "hyperdbg_pid", 0x7FFFFFFF, hex_digits_max=8)
            pid_hex_or_all = f"{p_int:x}"

    if (sys_num_hex is None and pid_hex_or_all is None and not allow_broad) or (pid_was_all_flag and not allow_broad):
        raise SafetyGateError(
            "broad_trace_requires_allow_broad",
            "HyperDbg !syscall with no specific hex syscall number and no specific hex pid (or explicit pid all) requests all-system syscall interception and requires explicit allow_broad=True / --allow-broad after acknowledging PatchGuard BSOD and severe timing risk",
            {"required_scope_example": {"hyperdbg_syscall_number": "55", "hyperdbg_target_pid": "1a2b"}, "tip": "Pass explicit HyperDbg hex syscall number like '55' (=0x55) and/or hex PID token (bare hex per official !syscall syntax)."},
        )

    imm_mode = str(extra.get("hyperdbg_imm", "yes") if extra.get("hyperdbg_imm") is not None else "yes")
    if imm_mode not in ("yes", "no"):
        raise SafetyGateError("invalid_hyperdbg_imm", f"hyperdbg_imm must be 'yes' or 'no' (official !syscall [imm IsImmediate (yesno)] examples use `imm yes` or `imm no`; got {imm_mode!r})")
    explicit_sysret = extra.get("hyperdbg_include_sysret") if extra.get("hyperdbg_include_sysret") is not None else extra.get("include_sysret", False)
    include_sysret = False if explicit_sysret is False else _ext_bool_opt(explicit_sysret, "hyperdbg_include_sysret")
    explicit_track_hide = extra.get("include_hyperdbg_transparent_mode", extra.get("hyperdbg_include_transparent_mode", False))
    use_transparent_hide = False if explicit_track_hide is False else _ext_bool_opt(explicit_track_hide, "include_hyperdbg_transparent_mode")
    raw_clear_all = extra.get("allow_hyperdbg_clear_all_events") if extra.get("allow_hyperdbg_clear_all_events") is not None else extra.get("allow_events_clear_all", False)
    clear_all_flag = False if raw_clear_all is False else _ext_bool_opt(raw_clear_all, "allow_hyperdbg_clear_all_events")
    ev_nums_raw = extra.get("hyperdbg_event_numbers") if extra.get("hyperdbg_event_numbers") is not None else extra.get("event_indices")
    event_numbers_clean = _parse_hyperdbg_event_number_hex_list(ev_nums_raw)
    resource = f"vm:{vm_name}"
    event_indices_with_hide: list[str] = list(event_numbers_clean)
    alnum_part = "".join(ch for ch in experiment_id if ch.isalnum())[:18]
    if not alnum_part:
        alnum_part = "Run"
    out_name = "MredOut" + alnum_part
    if not re.fullmatch(r"^[A-Za-z][A-Za-z0-9]{0,24}$", out_name):
        raise ValueError(f"Internal HyperDbg output source name {out_name!r} failed safe alphanumeric token rule")
    guest_log_name = f"hyperdbg_forward_{experiment_id}.log"
    guest_log_path = f"{guest_out_dir}\\{guest_log_name}"

    setup_text, teardown_text = _build_hyperdbg_sfn_setup_and_teardown_lines(
        out_name, guest_log_path, sys_num_hex, pid_hex_or_all, imm_mode, include_sysret, event_indices_with_hide, clear_all_flag,
    )
    if use_transparent_hide:
        setup_lines_list = setup_text.rstrip("\n").splitlines()
        events_listing_index = setup_lines_list.index("events")
        setup_lines_list.insert(events_listing_index, "!hide")
        setup_text = "\n".join(setup_lines_list) + "\n"
        teardown_text = "!unhide\n" + teardown_text

    full_unload_text = (
        "// WARNING - SESSION-WIDE UNLOAD ONLY: the following detach/exit helper unloads HyperDbg kernel modules and terminates the debugger session.\n"
        "// Per official exit command reference, `exit` executes an unload before closing the debugger. Never run as part of routine per-event teardown while keeping HyperDbg loaded for other traces.\n"
        "exit\n"
    )

    non_manifest_pull = [
        {"guest_path": guest_log_path, "local_name": guest_log_name, "kind": "trace_log", "required": True},
        {"guest_path": f"{guest_out_dir}\\hyperdbg_stop_receipt.json", "local_name": "hyperdbg_stop_receipt.json", "kind": "capture_parameter_receipt", "required": True},
        {"guest_path": f"{guest_out_dir}\\hyperdbg_verify_receipt.json", "local_name": "hyperdbg_verify_receipt.json", "kind": "capture_step_receipt", "required": False},
    ]
    pull_pairs = [(it["local_name"], bool(it["required"])) for it in non_manifest_pull]
    header_4 = _ps_header_lines(experiment_id, guest_out_dir)
    guide_body_text_ps = (
        "HyperDbg session invocation reference (instructions only; PowerShell does not interpret HyperDbg commands). "
        "Run hyperdbg_setup.ds from HyperDbg console via .script followed by the absolute path of hyperdbg_setup.ds on the machine running HyperDbg console. "
        "Run hyperdbg_teardown_targeted.ds (or verified targeted event numbers plus output close) in HyperDbg console BEFORE hashing and pulling logs. "
        "If HyperDbg controller CLI executes on operator host over serial/named-pipe rather than inside guest, verify where output file writer lives and place the controller-opened log at "
        + guest_log_name + "."
    )
    start_ps = "\n".join(header_4 + [
        f"$HdbForwardLogTarget = {ps_quote(guest_log_path)}",
        "if (Test-Path -LiteralPath $HdbForwardLogTarget -PathType Leaf) {",
        "    $earlySizeVal = [int64](Get-Item -LiteralPath $HdbForwardLogTarget -Force).Length",
        "    if ($earlySizeVal -gt 0) { throw ('Refusing HyperDbg staging because target log already exists and is non-empty (closed HyperDbg output names cannot be reopened for fresh provenance): ' + $HdbForwardLogTarget) }",
        "}",
        f"$opGuideBody = {ps_quote(guide_body_text_ps)}",
        "Set-Content -LiteralPath (Join-Path -Path $OutDir -ChildPath 'hyperdbg_operator_run_guide.txt') -Value $opGuideBody -Encoding UTF8",
        "Write-Output 'MRED_HYPERDBG_SYSCALL_STAGE_OK (run hyperdbg_setup.ds in HyperDbg console via documented .script meta-command; PowerShell script stages folder and checks non-clobber only)'",
    ]) + "\n"

    verify_ps = "\n".join(_ps_header_lines(experiment_id, guest_out_dir) + [
        f"$HdbVerifyLogPath = {ps_quote(guest_log_path)}",
        "$hdbVExists = Test-Path -LiteralPath $HdbVerifyLogPath -PathType Leaf",
        "$hdbVBytes = [int64]0",
        "if ($hdbVExists) { $hdbVBytes = [int64](Get-Item -LiteralPath $HdbVerifyLogPath -Force).Length }",
        "$hdbVerifyRc = [pscustomobject]@{ experiment_id = $ExpId; role = 'hyperdbg_verify_receipt'; verified_utc = [DateTime]::UtcNow.ToString('o'); log_path = $HdbVerifyLogPath; log_exists = [bool]$hdbVExists; log_size_bytes = [int64]$hdbVBytes; log_nonzero = [bool]($hdbVExists -and $hdbVBytes -gt 0); note = 'Read-only guest file observation only; if HyperDbg controller runs on remote host controller machine, file is created on that controller host and must be exported there.' }",
        "($hdbVerifyRc | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath (Join-Path -Path $OutDir -ChildPath 'hyperdbg_verify_receipt.json') -Encoding UTF8",
        "Write-Output ('MRED_HYPERDBG_SYSCALL_VERIFY log_exists=' + $hdbVExists.ToString() + ' log_size_bytes=' + $hdbVBytes.ToString())",
    ]) + "\n"

    hdb_stop_b = _hyperdbg_stop_body_ps_lines(pull_pairs, guest_log_path)
    stop_ps = "\n".join(_ps_header_lines(experiment_id, guest_out_dir) + hdb_stop_b) + "\n"
    bounded_h = _ps_header_lines(experiment_id, guest_out_dir) + [
        "# Self-bounded observation window: operator loads !syscall event batch over HyperDbg console prior to executing window loop (or runs in parallel after console instrument setup).",
        "Write-Output 'MRED_HYPERDBG_SYSCALL_WINDOW_BEGIN'",
        f"for ($w = 0; $w -lt {int(duration_s)}; $w++) {{ Start-Sleep -Seconds 1 }}",
        "Write-Output 'MRED_HYPERDBG_SYSCALL_WINDOW_END (operator executes output-close teardown in console before offline verify; script hashes flushed bytes now on disk)'",
    ]
    bounded_ps = "\n".join(bounded_h + hdb_stop_b) + "\n"

    scope_note = (
        "HyperDbg !syscall scope semantics: official docs state syscall numbers and pid arguments are hex (e.g. `55` = 0x55, `pid 490` = PID 0x490). Hardware intercepts SYSCALL/SYSRET via #UD virtualization globally on cores; `pid` filters event trigger. Without `pid` in user-mode debugging scope applies to current active debugging process; `pid all` forces all-process interception."
    )
    warnings = [
        HYPERDBG_SECURITY_WARNING,
        TIMING_PERTURBATION_CORE_WARNING,
        scope_note,
        HYPERDBG_IMM_FORWARDING_NOTE,
        "HyperDbg output close is ONE-WAY: official `output` doc states once `output close <name>` runs, that output cannot be opened again; every subsequent experiment MUST use a fresh output source name (planner mints fresh MredOut<alnum_exp> per experiment_id; rename experiment_id for repeat runs).",
        "Version/offset reality check: HyperDbg relies on OS build offsets, VBS/HVCI/Secure Boot/Windows hypervisor (hvix64) coexistence or nested VT-x configuration. Mini Red treats HyperDbg loading and execution here as experimental_unvalidated_in_this_lab; never run inside Main's live production lab VM without separate disposable snapshot lab and owner approval.",
    ]
    if pid_was_all_flag or sys_num_hex is None:
        warnings.append("BROAD HYPERDBG SCOPE EXPLICIT CLAIM: all-syscalls or pid-all interception enabled only with allow_broad=True; cpu overhead and timing alteration are extreme and whole-system context lines mix processes.")
    if pid_hex_or_all is None and sys_num_hex is not None:
        warnings.append("pid field omitted from !syscall hook arguments: in kernel session official docs warn hardware cannot restrict instruction trigger per process and user-mode scope defaults to current active debug process. Prefer explicit hex pid token for scoped tracing.")
    if include_sysret:
        warnings.append("include_sysret=True adds `!sysret` hook in addition to `!syscall` (which docs state hooks both SYSCALL and SYSRET internally); trace lines in one shared forwarding file mix syscall-entry and sysret-stage observations and carry extra overhead.")
    if use_transparent_hide:
        warnings.append("include_hyperdbg_transparent_mode=True emits `!hide` for HyperDbg itself ONLY: official docs explicitly warn transparent mode is NOT 100% transparent (especially nested virtualization), can cause undefined command behavior and continues debuggee with context change; it does NOT hide VMware/VirtualBox/Hyper-V host hypervisor vendor signatures or CPUID features (`!unhide` prepended in teardown before clearing events).")
    if clear_all_flag:
        warnings.append("DESTRUCTIVE BROAD EVENT CLEAR enabled by caller; will clear ALL other HyperDbg events in same debugger session including unrelated operator hooks. Never use in a shared debugging session with someone else's hooks present.")
    if imm_mode == "no":
        warnings.append("hyperdbg_imm='no' requests buffered delivery: verify in an isolated disposable test that file forwarding flushes on `output close` because official docs contain conflicting wording on immediate vs buffered forwarding mode.")

    hidden_events_list_statement = (
        "When explicit event_indices were supplied, `events` lists then targeted `events d <hex>` and `events c <hex>` and `events` verification list run BEFORE `output close <name>`; never trust auto-inferred numeric-looking strings inside file text to guess event indices. When event_indices omitted, teardown closes output cleanly and writes `events` listings for operator to execute `events d <idx>` / `events c <idx>` manually. Remember Debugger Mode `clear` only disables immediately and removes hook effect when target is continued."
    )
    hook_event_line_count = sum(1 for ln_row in setup_text.splitlines() if ln_row.startswith("!syscall ") or ln_row.startswith("!sysret "))
    fp = {
        "hyperdbg_syscall_number_hex_bare": sys_num_hex,
        "hyperdbg_hex_input_regex_documentation": "^(?:0[xX])?[0-9a-fA-F]+$ (parsed as base-16 hex digits)",
        "hyperdbg_pid_hex_bare_or_all": pid_hex_or_all,
        "hyperdbg_argument_number_base": "hexadecimal",
        "hex_encoding_note": "HyperDbg arguments emitted as bare lowercase hexadecimal tokens with no 0x prefix matching official examples (`!syscall 55 pid 490`); int Python inputs use given numeric value converted to hex digits, string inputs parsed strictly as hex.",
        "hyperdbg_imm": imm_mode,
        "hyperdbg_include_sysret": include_sysret,
        "include_hyperdbg_transparent_mode": use_transparent_hide,
        "hyperdbg_event_numbers_clean_hex_tokens": event_indices_with_hide,
        "allow_hyperdbg_clear_all_events": clear_all_flag,
        "hyperdbg_output_source_name": out_name,
        "hyperdbg_output_log_guest_path": guest_log_path,
        "hyperdbg_output_log_local_name": guest_log_name,
        "hyperdbg_hook_event_line_count": hook_event_line_count,
        "mcp_or_vm_automation_executed_live": False,
        "maturity_label": "experimental_unvalidated_in_this_lab",
    }
    fp["setup_console_command_lines"] = len(setup_text.splitlines())
    fp["teardown_console_command_lines"] = len(teardown_text.splitlines())
    fp["setup_console_command_list"] = setup_text.splitlines()
    fp["teardown_console_command_list"] = teardown_text.splitlines()

    extra_fields = {
        "maturity_label": "experimental_unvalidated_in_this_lab",
        "capability_label": "experimental_unvalidated_in_this_lab",
        "is_patchguard_compatible": False,
        "hyperdbg_output_file_name": out_name,
        "hyperdbg_setup_script_text": setup_text,
        "hyperdbg_teardown_script_text": teardown_text,
        "hyperdbg_full_unload_script_text": full_unload_text,
        "hyperdbg_full_unload_session_script_text": full_unload_text,
        "hyperdbg_teardown_operator_notes": [scope_note, hidden_events_list_statement, "Official remarks: on Debugger Mode clearing an event only processes removal on target continue; keep target unsuspended or halted per lab safety plan when detaching, and restore clean checkpoint AFTER verified evidence pull."],
        "hyperdbg_output_file_location_note": (
            "If HyperDbg cli (local controller) runs INSIDE target guest, `output create ... file <path>` writes a file opened by that process at guest path "
            f"{guest_log_path} (pulled with Invoke-ReGuest-like guest file pull). If HyperDbg controller runs REMOTELY on operator host attaching to guest over serial/named pipe/network, "
            "verify in the live controller environment where output file handle is opened: if file resides on controller host, move/save it to <host_artifact_dir>\\" + guest_log_name + " before running offline verify and compute a host-pinned SHA-256 manifest for pulled files."
        ),
        "maturity_and_platform_requirements": {
            "maturity_label": "experimental_unvalidated_in_this_lab",
            "is_patchguard_compatible": False,
            "dse_off_or_testsigning_disables_patchguard": False,
            "research_patchguard_mitigation_keys_mentioned_only_not_executed": ["EfiGuard (third-party external project cited by official docs)", "kernel-mode debugger attached at Windows boot cited by official docs"],
            "dse_and_testsigning_commands_emitted_by_planner": False,
            "hook_mechanism_documented": "!syscall hooks SYSCALL/SYSRET via #UD virtualization handling",
            "requires_clean_isolated_vm_checkpoint_and_patchguard_lab_policy": True,
        },
        "hyperdbg_console_commands_only_per_line": True,
    }
    rollback_steps = [
        f"0. Acquire `{resource}` lease with re_memory under exact owner `{lease_owner}` (resource `vm:{vm_name}`); obtain explicit security owner sign-off for PatchGuard/kernel debugging research: run ONLY on isolated, checkpointed disposable VM (NEVER shared production/live debugging VM); verify rollback baseline checkpoint and boot record BEFORE any module load.",
        "1. Stage HyperDbg binary/driver bundle already verified offline on clean isolated target (this planner does NOT load drivers, toggle DSE/test signing, or modify bcdedit); run `guest_start_script_text` to stage `$OutDir` and preflight that fresh log destination does not already have data.",
        f"2. In HyperDbg debugger console execute documented meta-command `.script \"<path>\\hyperdbg_setup.ds\"` (written via --write-scripts or `extra_script_files`) which runs `output create {out_name} file ...`, `output open {out_name}`, `!syscall ... script {{ print(@rax); }} output {{{out_name}}} imm {imm_mode}`, `events` and `output` listings so operator confirms correct event numbers and sources before starting target/continuing debuggee (Docs warn creating events continues and resumes debuggee briefly losing breakpoint context unless pre-created then enabled).",
        "3. Run bounded observation window (`guest_bounded_run_script_text` window loop or host timer bounded to duration_s + explicit stop conditions). Do NOT emit pause or break mode blindly on production-like process.",
        "4. Stop experiment hooks safely in targeted order: run `hyperdbg_teardown_targeted.ds` in HyperDbg console — target indices supplied as hex `events d <hex>` then `events c <hex>` run BEFORE `output close " + out_name + "`, so closing output cannot lose an open writer and old events cannot write into closed output. If event numbers were not known offline, use `events` output listing to identify ONLY indices created by this experiment and run targeted `events d`/`events c` manually before `output close` (never clear someone else's hooks). `output close` is irreversible for that source name: use fresh output name on next run.",
        "5. Collect on guest via `guest_stop_and_collect_script_text` (or tail of bounded script, run AFTER `output close` completed so buffered lines flush), writing `hyperdbg_stop_receipt.json` with guest log SHA-256 & size and `manifest_sha256.json` LAST. Pull guest files from " + guest_out_dir + " into host artifact directory (or if controller file writer was on host, place/save controller log into `<host_artifact_dir>\\" + guest_log_name + "` and compute host manifest hashes directly for all pulled files).",
        f"6. On host compute SHA-256 of every pulled file, cross-check guest-provenance manifest rows where applicable (<guest_pml_or_log_hash>), and run `python tools/ReSyscallTrace.py verify --artifact-dir <host_artifact_dir> --manifest <host_artifact_dir>\\manifest_sha256.json --mode hyperdbg-syscall`. Investigate any hash mismatch or missing required file BEFORE any cleanup.",
        f"7. Restore clean pre-HyperDbg lab checkpoint via authorized VM operator (`" + vm_name + "`) AFTER evidence verification so PatchGuard/VBS/driver behavior returns to known state (or run documented full session detach via separate full unload helper `" + "exit" + "` which unloads HyperDbg modules and exits CLI when keeping unused isolated debug session not required — exit closes entire session).",
        f"8. Release lease in outer `finally` with exact owner token: `python tools/re_memory.py --case {case_name} release --resource {resource} --owner {lease_owner} --token <LEASE_TOKEN_FROM_ACQUIRE_JSON>` after state verified.",
    ]
    pull_cmds = [
        f"python tools/Invoke-ReGuest.py --vm {vm_name} --get {it['guest_path']} <host_artifact_dir\\{it['local_name']}>"
        for it in non_manifest_pull
    ]
    return _assemble_extended_plan(
        mode_norm="hyperdbg-syscall",
        experiment_id=experiment_id,
        target_description=target_description,
        vm_name=vm_name,
        duration_s=duration_s,
        process_name=process_name,
        guest_dir=guest_out_dir,
        lease_owner=lease_owner,
        case_name=case_name,
        start_ps=start_ps,
        verify_ps=verify_ps,
        stop_ps=stop_ps,
        bounded_ps=bounded_ps,
        non_manifest_pull=non_manifest_pull,
        kd_text=setup_text,
        kd_stop_text=teardown_text,
        warnings=warnings,
        stop_conditions=[
            f"Bounded observation window duration_s={duration_s}s reached on host timer (or guest bounded loop completes).",
            "Any guest BSOD, unexpected reboot, kernel crash dump trigger, PatchGuard termination, or target anti-cheat VM detection/liveness loss.",
            f"DEBUGGER HALT OR DEBUG MODE LOSS: HyperDbg unexpectedly stops responding to serial/console heartbeats (hooks freeze guest CPUs under int handler starvation) or forwarded log file exceeds operator disk budget during the time-bounded window.",
            "VM lease vm:<vm_name> lost/expired or any unauthorised second operator/owner contention.",
        ],
        rollback_steps=rollback_steps,
        risk="high",
        risk_explanation="!syscall syscall/virtualization interception points execute on processor boundaries through #UD handling; official docs state the mechanism is not PatchGuard compatible and makes the OS substantially slower (severe rdtsc skew and real crash instability risk). Planner changes zero bcdedit or boot signing settings; risk=high mandatory.",
        limitation_text="ETW is not used in hyperdbg-syscall mode; observation comes from HyperDbg hypervisor #UD SYSCALL/SYSRET event script (`print(@rax)`) forwarded through an `output` stream, not kernel WPR/logman ETW providers.",
        execution_note="IMPORTANT: guest PowerShell scripts only stage/verify/hash the host log; they do NOT execute HyperDbg itself. Operator runs `.ds` scripts inside HyperDbg CLI console via .script \"<path>\" one meta-command per batch file. Setup before window, targeted teardown console script (events d/c on target indices then output close) BEFORE stop/collect hashing script, then pull & verify. Use full unload script (exit) only when ending entire HyperDbg session.",
        filter_parameters=fp,
        extra_fields=extra_fields,
        extra_script_files={
            "hyperdbg_setup.ds": setup_text,
            "hyperdbg_teardown_targeted.ds": teardown_text,
            "hyperdbg_full_unload_session.txt": full_unload_text,
            "hyperdbg_console_command_help.txt": "\n".join([
                "HyperDbg .script batch invocation syntax (verified official meta-commands/.script documentation):",
                f"  .script \"{guest_out_dir}\\hyperdbg_setup.ds\"",
                f"  .script \"{guest_out_dir}\\hyperdbg_teardown_targeted.ds\"",
                "Notes: .script executes ONE command per line from a batch text file; C-like // comments are supported by HyperDbg scripts.",
                "Where <path> lives depends on which machine runs hyperdbg-cli console and whether .script reads disk on that machine: place copied .ds files on the file system read by your HyperDbg console and pass that exact path to .script.",
            ]) + "\n",
        },
    )


def build_hyperdbg_trace_plan(**kwargs: Any) -> dict[str, Any]:
    return build_hyperdbg_syscall_plan(**kwargs)


def build_extended_mode_plan(
    *,
    mode_norm: str,
    experiment_id: str,
    target_description: str,
    vm_name: str,
    duration_s: int,
    process_name: str | None,
    guest_out_dir: str,
    lease_owner: str,
    case_name: str,
    allow_broad: bool = False,
    extra_options: dict | None = None,
) -> dict[str, Any]:
    if mode_norm not in EXTENDED_TRACE_MODES:
        raise SafetyGateError("unknown_trace_mode", f"build_extended_mode_plan received non-extended mode {mode_norm!r}")
    if extra_options is not None and not isinstance(extra_options, dict):
        raise SafetyGateError("invalid_extra_options", f"extra_options must be dict or None (got {type(extra_options).__name__})")
    common_kwargs = {
        "experiment_id": experiment_id,
        "target_description": target_description,
        "vm_name": vm_name,
        "duration_s": duration_s,
        "process_name": process_name,
        "guest_out_dir": guest_out_dir,
        "lease_owner": lease_owner,
        "case_name": case_name,
        "allow_broad": allow_broad,
        "extra_options": extra_options,
    }
    if mode_norm == "procmon":
        return build_procmon_trace_plan(**common_kwargs)
    if mode_norm == "ttd":
        return build_ttd_trace_plan(**common_kwargs)
    return build_hyperdbg_syscall_plan(**common_kwargs)

# ---------------------------------------------------------------------------
# Streaming bounded verifiers: shared manifest filter helpers and counters
# ---------------------------------------------------------------------------

_EXT_ZERO_UNITS_PREFIX = "Zero primary trace event units observed across stream-parsed files"
_EXT_OVERFLOW_BUCKET_KEY = "__other_buckets_overflow__"
_EXT_TTD_TIME_POS_LINE_RE = re.compile(r"Time Travel Position:\s*([0-9A-Fa-f]+:[0-9A-Fa-f]+)")
_EXT_TTD_THREAD_POS_LINE_RE = re.compile(r"Thread ID=0x([0-9A-Fa-f]+)\s*-\s*Position:\s*([0-9A-Fa-f]+:[0-9A-Fa-f]+)")
_EXT_TTD_DISASM_ADDR_PREFIX_RE = re.compile(r"^\s*(?:[0-9a-fA-F]{1,16}`)?[0-9a-fA-F]{6,16}\s+(.+?)\s*$")
_EXT_TTD_HEX_BYTE_RUN_RE = re.compile(r"[0-9a-fA-F]{2}(?:[0-9a-fA-F]{2}){0,31}")
_EXT_HYPERDBG_NUMERIC_LINE_RE = re.compile(r"(?:0[xX])?[0-9a-fA-F]{1,16}")


def _quiet_is_file_check(path_obj: Path) -> bool:
    try:
        return bool(path_obj.is_file())
    except OSError:
        return False


def _load_raw_extended_manifest_spec(artifact_dir: Any, manifest: Any) -> tuple[Path, Any, str | None]:
    """Load manifest as same manifest forms accepted by inner verifier (dict, JSON text, JSON file, auto manifest_sha256.json)."""
    base_dir: Path
    manifest_to_use: Any = manifest
    if isinstance(artifact_dir, (str, os.PathLike)):
        ad_path = Path(artifact_dir)
        if _quiet_is_file_check(ad_path):
            if ad_path.suffix.lower() == ".json" and manifest is None:
                base_dir = ad_path.resolve().parent
                manifest_to_use = str(ad_path.resolve())
            else:
                raise SafetyGateError("artifact_dir_is_file", f"--artifact-dir {ad_path} points to a file (pass trace directory via --artifact-dir and manifest via --manifest)")
        else:
            base_dir = ad_path.resolve()
    elif isinstance(manifest, (str, os.PathLike)):
        try:
            m_as_path = Path(manifest)
        except (TypeError, ValueError) as exc:
            raise SafetyGateError("missing_artifact_dir", f"verify requires --artifact-dir <dir> ({exc})") from exc
        if _quiet_is_file_check(m_as_path):
            base_dir = m_as_path.resolve().parent
        else:
            raise SafetyGateError("missing_artifact_dir", "verify requires --artifact-dir <host_dir> (manifest file alone was not a readable existing file)")
    else:
        raise SafetyGateError("missing_artifact_dir", "verify requires --artifact-dir <host_dir>")

    raw_obj: Any = None
    m_file_str: str | None = None

    def _read_json_file_to_obj(jp: Path) -> Any:
        try:
            text_body = jp.read_text(encoding="utf-8-sig")
        except UnicodeError as exc:
            raise SafetyGateError("manifest_json_invalid", f"Manifest file {jp} text decoding failed: {exc}") from exc
        try:
            return json.loads(text_body)
        except json.JSONDecodeError as excj:
            raise SafetyGateError("manifest_json_invalid", f"manifest JSON file {jp} failed to parse: {excj}") from excj

    spec_now = manifest_to_use
    if isinstance(spec_now, dict):
        raw_obj = spec_now
    elif spec_now is not None:
        try:
            spec_str = os.fspath(spec_now)
        except TypeError as exc:
            raise SafetyGateError("manifest_schema_unrecognized", f"Unsupported manifest argument type {type(spec_now).__name__}") from exc
        if isinstance(spec_str, str) and spec_str.lstrip().startswith("{"):
            try:
                raw_obj = json.loads(spec_str)
            except json.JSONDecodeError as exc_json:
                raise SafetyGateError("manifest_json_invalid", f"manifest JSON text could not be decoded: {exc_json}") from exc_json
        else:
            try:
                mp_arg = Path(spec_str)
            except (TypeError, ValueError) as exc_p:
                raise SafetyGateError("manifest_file_missing", f"Supplied manifest path invalid: {exc_p}") from exc_p
            if not _quiet_is_file_check(mp_arg):
                raise SafetyGateError("manifest_file_missing", f"Supplied manifest file not found: {mp_arg}")
            m_file_str = str(mp_arg.resolve())
            raw_obj = _read_json_file_to_obj(mp_arg.resolve())
    else:
        if base_dir.is_dir():
            auto_p = base_dir / "manifest_sha256.json"
            if _quiet_is_file_check(auto_p):
                m_file_str = str(auto_p.resolve())
                raw_obj = _read_json_file_to_obj(auto_p.resolve())

    if raw_obj is not None:
        _manifest_entries_from_obj(raw_obj)
    return base_dir, raw_obj, m_file_str


def _load_manifest_for_extended(artifact_dir: Any, manifest: Any = None) -> tuple[Path, Any, str | None]:
    """Canonical loader alias produced for clarity and tests: returns (base_dir, parsed_raw_obj_or_None, manifest_file_path_str)."""
    return _load_raw_extended_manifest_spec(artifact_dir, manifest)


def _prepare_filtered_inner_manifest(base_dir: Path, raw_obj: Any) -> tuple[Any, list[str], list[dict[str, Any]], list[str]]:
    """Return inner manifest arg, unpulled optional path names, optional row details, missing_required_files names."""
    if raw_obj is None:
        return None, [], [], []

    guest_missing_names: list[str] = []
    if isinstance(raw_obj, dict) and "missing_required_files" in raw_obj:
        mf_val = raw_obj.get("missing_required_files")
        if isinstance(mf_val, list):
            for entry_m in mf_val:
                guest_missing_names.append(str(entry_m)[:256])
        elif mf_val is not None:
            guest_missing_names.append(f"<non_list_missing_required_files_value={type(mf_val).__name__}>")

    inner_keep_rows: list[Any] = []
    unpulled_names: list[str] = []
    unpulled_details: list[dict[str, Any]] = []

    def _safe_dest_and_presence(rel_candidate: str) -> tuple[bool, bool]:
        try:
            resolved_dest = _safe_under_dir(base_dir, rel_candidate)
        except SafetyGateError:
            return False, False
        return True, _quiet_is_file_check(resolved_dest)

    if isinstance(raw_obj, dict) and isinstance(raw_obj.get("files"), list):
        ordered_items = raw_obj["files"]
        for raw_element in ordered_items:
            if isinstance(raw_element, dict):
                path_str = raw_element.get("path", "")
                explicit_opt_false = (raw_element.get("required") is False)
                keep_obj: Any = dict(raw_element)
            elif isinstance(raw_element, str):
                path_str = raw_element
                explicit_opt_false = False
                keep_obj = raw_element
            else:
                continue
            rel_text = path_str if isinstance(path_str, str) else str(path_str)
            inside_ok, present_ok = _safe_dest_and_presence(rel_text) if rel_text else (False, False)
            if explicit_opt_false and (not inside_ok or not present_ok):
                unpulled_names.append(rel_text)
                unpulled_details.append({
                    "path": rel_text,
                    "required": False,
                    "reason": "row declares required=false and file is absent on host; excluded from inner hard-missing list and reported under optional unpulled manifest rows",
                })
            else:
                inner_keep_rows.append(keep_obj)
    else:
        for norm_entry in _manifest_entries_from_obj(raw_obj):
            rel_text = str(norm_entry["path"])
            inner_keep_rows.append({"path": rel_text, "sha256": norm_entry["sha256_raw"], "required": True})

    if isinstance(raw_obj, dict) and isinstance(raw_obj.get("files"), list):
        inner_manifest_arg: Any = dict(raw_obj)
        inner_manifest_arg["files"] = inner_keep_rows
    else:
        inner_manifest_arg = {"files": inner_keep_rows}
    return inner_manifest_arg, unpulled_names, unpulled_details, guest_missing_names


def _sanitize_counter_label(raw_text: Any, max_len: int = 120) -> str:
    s_in = "" if raw_text is None else str(raw_text)[:2048]
    replaced_rev: list[str] = []
    for ch_c in s_in:
        oc = ord(ch_c)
        replaced_rev.append(ch_c if (oc >= 32 and oc != 127) else " ")
    joined_compact = " ".join("".join(replaced_rev).split())
    truncated_v = joined_compact[:max_len].rstrip()
    return truncated_v if truncated_v else "(blank)"


class _BoundedLabelCounter:
    """Bounded CounterMap with constant string storage: at most max_buckets primary exact labels + 1 overflow label key."""

    def __init__(self, max_buckets: int) -> None:
        self.max_buckets = int(max_buckets)
        self.counts: dict[str, int] = {}
        self.primary_unique_buckets_used = 0
        self.overflow_event_rows_folded = 0
        self._overflow_seen_memo: set[str] = set()
        self._overflow_memo_cap = 8192
        self.overflow_memo_overflowed_cap = False

    def add(self, raw_value: Any) -> None:
        k_clean = _sanitize_counter_label(raw_value, 120)
        if k_clean == _EXT_OVERFLOW_BUCKET_KEY:
            k_clean = "_" + k_clean
        existing_count = self.counts.get(k_clean)
        if existing_count is not None:
            self.counts[k_clean] = existing_count + 1
            return
        if self.primary_unique_buckets_used < self.max_buckets:
            self.counts[k_clean] = 1
            self.primary_unique_buckets_used += 1
            return
        self.counts[_EXT_OVERFLOW_BUCKET_KEY] = self.counts.get(_EXT_OVERFLOW_BUCKET_KEY, 0) + 1
        self.overflow_event_rows_folded += 1
        if len(self._overflow_seen_memo) < self._overflow_memo_cap:
            self._overflow_seen_memo.add(k_clean)
        else:
            self.overflow_memo_overflowed_cap = True

    def total_rows_counted(self) -> int:
        return sum(self.counts.values())

    def snapshot_counts(self) -> dict[str, int]:
        return dict(self.counts)

    def overflow_metadata(self) -> dict[str, Any]:
        exact_flag = not self.overflow_memo_overflowed_cap
        return {
            "overflow_bucket_label": _EXT_OVERFLOW_BUCKET_KEY,
            "overflow_event_rows_folded_exact": self.overflow_event_rows_folded,
            "overflow_unique_keys_count": len(self._overflow_seen_memo) if exact_flag else None,
            "overflow_unique_keys_looked_at_least_count": len(self._overflow_seen_memo),
            "overflow_unique_keys_count_is_exact": exact_flag,
            "overflow_memo_cap": self._overflow_memo_cap,
            "primary_buckets_used": self.primary_unique_buckets_used,
            "buckets_len_le_max_bucket_plus_one": len(self.counts) <= (self.max_buckets + 1),
            "max_buckets": self.max_buckets,
        }


def _csv_cell_at(row: Sequence[str], idx_opt: int | None) -> str:
    if idx_opt is None or idx_opt < 0 or idx_opt >= len(row):
        return ""
    val_s = row[idx_opt]
    return val_s if isinstance(val_s, str) else str(val_s)


def _local_xml_tag_lower(raw_tag: Any) -> str:
    s_tag = str(raw_tag if raw_tag is not None else "")
    if ":" in s_tag:
        s_tag = s_tag.rsplit(":", 1)[-1]
    if "}" in s_tag:
        s_tag = s_tag.rsplit("}", 1)[-1]
    return s_tag.lower()


class _ProcmonXmlStacksHandler(_sax_handler.ContentHandler):
    """External-parser-friendly bounded-depth SAX handler counting completed Procmon-like event records and stack content."""

    _event_like_tags = ("event", "procmonevent", "procmoneventrecord", "eventdataitem", "record")
    _stack_structural_frame_tags = ("frame", "stackframe", "stackentry")
    _max_depth_guard = 128

    def __init__(self) -> None:
        super().__init__()
        self.tag_stack: list[str] = []
        self.text_by_depth: dict[int, str] = {}
        self.open_events: list[tuple[int, dict[str, int]]] = []
        self.feature_disable_error_notes: list[str] = []
        self.completed_xml_event_like_records = 0
        self.completed_events_with_non_empty_stack = 0
        self.completed_frame_like_tags_total = 0
        self.completed_nonempty_text_stack_nodes_total = 0

    def startElement(self, name: Any, attrs: Any) -> None:
        tag_l = _local_xml_tag_lower(name)
        if len(self.tag_stack) >= self._max_depth_guard:
            raise _xml_sax.SAXException(f"XML nesting depth exceeded streamer hard bound ({self._max_depth_guard})")
        self.tag_stack.append(tag_l)
        cur_depth = len(self.tag_stack)
        self.text_by_depth[cur_depth] = ""
        if tag_l in self._event_like_tags:
            self.open_events.append((cur_depth, {"frame_nodes": 0, "stack_text_nodes": 0}))
            return
        if self.open_events:
            top_event_ctx = self.open_events[-1]
            if cur_depth > top_event_ctx[0] and tag_l in self._stack_structural_frame_tags:
                top_event_ctx[1]["frame_nodes"] += 1

    def characters(self, content: Any) -> None:
        if not self.tag_stack or not content:
            return
        d_lvl = len(self.tag_stack)
        prior_text = self.text_by_depth.get(d_lvl, "")
        if len(prior_text) < 512:
            self.text_by_depth[d_lvl] = (prior_text + str(content)[:512])[:512]

    def endElement(self, name: Any) -> None:
        if not self.tag_stack:
            return
        depth_cur = len(self.tag_stack)
        tag_close_l = self.tag_stack[-1]
        own_direct_text = self.text_by_depth.pop(depth_cur, "")
        if self.open_events and self.open_events[-1][0] < depth_cur:
            if ("stack" in tag_close_l) and own_direct_text.strip():
                self.open_events[-1][1]["stack_text_nodes"] += 1

        if self.open_events and self.open_events[-1][0] == depth_cur:
            _open_d, ev_info = self.open_events.pop()
            self.completed_xml_event_like_records += 1
            f_cnt = ev_info.get("frame_nodes", 0)
            s_txt_cnt = ev_info.get("stack_text_nodes", 0)
            self.completed_frame_like_tags_total += f_cnt
            self.completed_nonempty_text_stack_nodes_total += s_txt_cnt
            if f_cnt > 0 or s_txt_cnt > 0:
                self.completed_events_with_non_empty_stack += 1
        self.tag_stack.pop()

    def snapshot_counts_dict(self) -> dict[str, int]:
        return {
            "xml_event_like_records": self.completed_xml_event_like_records,
            "events_with_non_empty_stack": self.completed_events_with_non_empty_stack,
            "xml_frame_element_tags_in_completed_events": self.completed_frame_like_tags_total,
            "xml_nonempty_stack_text_container_nodes_in_completed_events": self.completed_nonempty_text_stack_nodes_total,
        }


def _compute_xml_stack_summary_for_file(xml_path: Path) -> tuple[dict[str, int], str | None]:
    x_handler = _ProcmonXmlStacksHandler()
    parser_obj = None
    caught_error: str | None = None
    try:
        parser_obj = _xml_sax.make_parser()
        for feature_name in (_sax_handler.feature_external_ges, _sax_handler.feature_external_pes):
            try:
                parser_obj.setFeature(feature_name, False)
            except Exception as feature_err:
                x_handler.feature_disable_error_notes.append(type(feature_err).__name__)
        parser_obj.setContentHandler(x_handler)
        with open(xml_path, "rb", buffering=65536) as sf_bytes_handle:
            parser_obj.parse(sf_bytes_handle)
    except Exception as xml_err_all:
        caught_error = f"{type(xml_err_all).__name__}: {str(xml_err_all)[:220]}"
    return x_handler.snapshot_counts_dict(), caught_error


def _is_windbg_syscall_disasm_line(raw_line_text: str) -> bool:
    """Match realistic WinDbg disassembly address column + hex machine bytes + `syscall` instruction mnemonic."""
    s_line = raw_line_text.rstrip("\r\n")
    if not s_line or len(s_line) > 4096:
        return False
    m_prefix = _EXT_TTD_DISASM_ADDR_PREFIX_RE.match(s_line)
    if not m_prefix:
        return False
    tokens_after_addr = m_prefix.group(1).split()
    if len(tokens_after_addr) < 2:
        return False
    for token_idx, token_val in enumerate(tokens_after_addr):
        if token_val.lower().rstrip(";") == "syscall":
            if token_idx < 1:
                return False
            return all(_EXT_TTD_HEX_BYTE_RUN_RE.fullmatch(tokens_after_addr[k_pre]) is not None for k_pre in range(token_idx))
    return False

# ---------------------------------------------------------------------------
# Extended mode streaming summaries and unified verification wrapper
# ---------------------------------------------------------------------------


def _build_procmon_raw_summary(
    base_dir: Path, inner_report: dict[str, Any], process_filter: str | None, path_filter: str | None, max_buckets: int,
) -> tuple[dict[str, Any], dict[str, Any]]:
    p_proc_map = _BoundedLabelCounter(max_buckets)
    op_u_map = _BoundedLabelCounter(max_buckets)
    res_u_map = _BoundedLabelCounter(max_buckets)
    f_proc_map = _BoundedLabelCounter(max_buckets)
    f_op_map = _BoundedLabelCounter(max_buckets)
    f_res_map = _BoundedLabelCounter(max_buckets)

    p_filter_clean = process_filter.strip() if isinstance(process_filter, str) and process_filter.strip() else None
    k_filter_clean = path_filter.strip() if isinstance(path_filter, str) and path_filter.strip() else None
    filter_is_active = (p_filter_clean is not None or k_filter_clean is not None)

    total_csv_data_rows = 0
    total_malformed = 0
    non_success_rows_total = 0
    csv_stack_nonempty_total = 0
    f_rows_total = 0
    f_non_success_total = 0
    procmon_csv_file_count = 0
    csv_files_inner_seen = 0
    non_procmon_csv_names_skipped: list[str] = []
    csv_stream_errors: list[str] = []
    xml_counts_sum = {
        "xml_event_like_records": 0,
        "events_with_non_empty_stack": 0,
        "xml_frame_element_tags_in_completed_events": 0,
        "xml_nonempty_stack_text_container_nodes_in_completed_events": 0,
        "stack_frame_or_stack_nodes_seen": 0,
        "xml_files_scanned": 0,
    }
    xml_parse_errors: list[str] = []
    xml_escape_note_extra_partial: list[str] = []

    parsed_labels_sorted = sorted(list((inner_report.get("per_text_file_parse") or {}).keys()), key=lambda s: str(s).lower())
    for rel_key_item in parsed_labels_sorted:
        rel_clean_t = str(rel_key_item)
        norm_suffix = Path(rel_clean_t).suffix.lower()
        if norm_suffix == ".csv":
            csv_files_inner_seen += 1
            try:
                f_path = _safe_under_dir(base_dir, rel_clean_t)
            except SafetyGateError:
                continue
            if not _quiet_is_file_check(f_path):
                continue
            hdr_fields: list[str] | None = None
            is_pmon_hdr = False
            bool_proc_idx: int | None = None
            op_idx_v: int | None = None
            path_col_idx: int | None = None
            res_idx_v: int | None = None
            stack_col_idx: int | None = None
            try:
                with _open_text_stream(f_path) as fh_yaml_stream:
                    csv_reader_stream = csv.reader(fh_yaml_stream)
                    for row_obj_r in csv_reader_stream:
                        if hdr_fields is None:
                            if not row_obj_r or all(not str(m_cell).strip() for m_cell in row_obj_r):
                                continue
                            hdr_fields = [str(c_v).strip() for c_v in row_obj_r]
                            lower_hdr_cols = [h_col.strip().lstrip("\ufeff").lower() for h_col in hdr_fields]
                            is_pmon_hdr = bool(set(lower_hdr_cols).issuperset({"operation", "path", "result", "process name"}))
                            if is_pmon_hdr:
                                for idx_j_c, col_n in enumerate(lower_hdr_cols):
                                    if col_n == "process name" and bool_proc_idx is None:
                                        bool_proc_idx = idx_j_c
                                    elif col_n == "operation" and op_idx_v is None:
                                        op_idx_v = idx_j_c
                                    elif col_n == "path" and path_col_idx is None:
                                        path_col_idx = idx_j_c
                                    elif col_n == "result" and res_idx_v is None:
                                        res_idx_v = idx_j_c
                                    elif col_n in ("stack", "call stack") and stack_col_idx is None:
                                        stack_col_idx = idx_j_c
                            else:
                                non_procmon_csv_names_skipped.append(f_path.name)
                                break
                            continue
                        if not row_obj_r or all(not str(c_el).strip() for c_el in row_obj_r):
                            continue
                        total_csv_data_rows += 1
                        if len(row_obj_r) != len(hdr_fields):
                            total_malformed += 1
                        prow_raw = _csv_cell_at(row_obj_r, bool_proc_idx)
                        orow_raw = _csv_cell_at(row_obj_r, op_idx_v)
                        patrow_raw = _csv_cell_at(row_obj_r, path_col_idx)
                        rrow_raw = _csv_cell_at(row_obj_r, res_idx_v)
                        if rrow_raw.strip().upper() != "SUCCESS":
                            non_success_rows_total += 1
                        if stack_col_idx is not None and _csv_cell_at(row_obj_r, stack_col_idx).strip() != "":
                            csv_stack_nonempty_total += 1
                        p_proc_map.add(prow_raw)
                        op_u_map.add(orow_raw)
                        res_u_map.add(rrow_raw)

                        fil_match_ok = True
                        if p_filter_clean is not None and prow_raw.strip().casefold() != p_filter_clean.casefold():
                            fil_match_ok = False
                        if fil_match_ok and k_filter_clean is not None and k_filter_clean.casefold() not in patrow_raw.casefold():
                            fil_match_ok = False
                        if fil_match_ok:
                            f_rows_total += 1
                            f_proc_map.add(prow_raw)
                            f_op_map.add(orow_raw)
                            f_res_map.add(rrow_raw)
                            if rrow_raw.strip().upper() != "SUCCESS":
                                f_non_success_total += 1
            except csv.Error as csv_err_ex:
                msg_e = f"{rel_clean_t}: csv.Error during incremental Procmon streaming CSV parse: {str(csv_err_ex)[:180]}"
                csv_stream_errors.append(msg_e)
                xml_escape_note_extra_partial.append(msg_e + " (partial_readable_csv_prefix_may_be_counted_in_diagnostic_counters_only)")
            except (OSError, UnicodeError) as io_err_ex:
                msg_io = f"{rel_clean_t}: OSError/UnicodeError streaming Procmon CSV: {str(io_err_ex)[:180]}"
                csv_stream_errors.append(msg_io)
                xml_escape_note_extra_partial.append(msg_io)
            if is_pmon_hdr and hdr_fields is not None:
                procmon_csv_file_count += 1

    for rel_x_item in parsed_labels_sorted:
        rel_x = str(rel_x_item)
        if Path(rel_x).suffix.lower() != ".xml":
            continue
        try:
            xp_obj = _safe_under_dir(base_dir, rel_x)
        except SafetyGateError:
            continue
        if not xp_obj.is_file() or xp_obj.name.lower() == "manifest_sha256.json":
            continue
        xml_counts_sum["xml_files_scanned"] += 1
        x_counts_chunk, x_parse_err_str = _compute_xml_stack_summary_for_file(xp_obj)
        xml_counts_sum["xml_event_like_records"] += x_counts_chunk["xml_event_like_records"]
        xml_counts_sum["events_with_non_empty_stack"] += x_counts_chunk["events_with_non_empty_stack"]
        xml_counts_sum["xml_frame_element_tags_in_completed_events"] += x_counts_chunk["xml_frame_element_tags_in_completed_events"]
        xml_counts_sum["xml_nonempty_stack_text_container_nodes_in_completed_events"] += x_counts_chunk["xml_nonempty_stack_text_container_nodes_in_completed_events"]
        if x_parse_err_str is not None:
            short_err_msg = f"{rel_x}: XML streaming SAX parse stopped early ({x_parse_err_str})"
            xml_parse_errors.append(short_err_msg)
            xml_escape_note_extra_partial.append(
                f"procmon XML stream partial/unparseable content in {rel_x}: {x_parse_err_str}; only complete event elements closed before error were tallied in xml_event_like_records ({x_counts_chunk['xml_event_like_records']} cumulative from this file)"
            )

    xml_counts_sum["stack_frame_or_stack_nodes_seen"] = xml_counts_sum["xml_frame_element_tags_in_completed_events"]

    # Algebraic invariants: every counted row lands in exactly one bucket of that CounterMap.
    sum_unfiltered_p = sum(p_proc_map.snapshot_counts().values())
    sum_unfiltered_o = sum(op_u_map.snapshot_counts().values())
    sum_unfiltered_r = sum(res_u_map.snapshot_counts().values())
    sum_filtered_p = sum(f_proc_map.snapshot_counts().values())
    if not (sum_unfiltered_p == total_csv_data_rows == sum_unfiltered_o == sum_unfiltered_r):
        raise ValueError(f"Bounded counter invariant broken on unfiltered Procmon rows: {sum_unfiltered_p}/{sum_unfiltered_o}/{sum_unfiltered_r} != {total_csv_data_rows}")
    if sum_filtered_p != f_rows_total or sum(f_op_map.snapshot_counts().values()) != f_rows_total or sum(f_res_map.snapshot_counts().values()) != f_rows_total:
        raise ValueError("Bounded counter invariant broken on filtered Procmon rows")

    filter_applied_obj = {
        "process_filter_exact_name_case_insensitive": p_filter_clean,
        "path_filter_substring_case_insensitive": k_filter_clean,
        "filter_active": filter_is_active,
        "process_match_rule": "case-insensitive exact equality on trimmed Process Name column value",
        "path_match_rule": "case-insensitive substring containment on Path column value",
    }
    all_capture_bundle = {
        "csv_data_rows": total_csv_data_rows,
        "process_counts": p_proc_map.snapshot_counts(),
        "operation_counts": op_u_map.snapshot_counts(),
        "result_counts": res_u_map.snapshot_counts(),
        "non_success_result_rows": non_success_rows_total,
    }
    filtered_bundle = {
        "filtered_rows": f_rows_total,
        "process_counts": f_proc_map.snapshot_counts(),
        "operation_counts": f_op_map.snapshot_counts(),
        "result_counts": f_res_map.snapshot_counts(),
        "non_success_result_rows": f_non_success_total,
    }

    summary_p: dict[str, Any] = {
        "mode": "procmon",
        "trace_mode": "procmon",
        "csv_data_rows": total_csv_data_rows,
        "csv_data_rows_definition": "Exact non-blank data rows parsed across Procmon-schema CSV files (header columns must contain case-insensitive operation, path, result, process name); quoted multi-comma Detail strings handled by stdlib csv.reader.",
        "csv_malformed_field_row_counts": total_malformed,
        "malformed_field_row_count": total_malformed,
        "process_counts": p_proc_map.snapshot_counts(),
        "bucket_counts": p_proc_map.snapshot_counts(),
        "bucket_counts_meaning_note": "Convenience alias mirroring process_counts CounterMap (top process name distribution); operation_counts and result_counts expose other dimensions.",
        "operation_counts": op_u_map.snapshot_counts(),
        "result_counts": res_u_map.snapshot_counts(),
        "non_success_result_rows": non_success_rows_total,
        "non_success_results_count": non_success_rows_total,
        "max_buckets_configured": max_buckets,
        "overflow_bucket_label": _EXT_OVERFLOW_BUCKET_KEY,
        "bucket_model_invariant_note": "Every counted row increments exactly one bucket including __other_buckets_overflow__ on bucket cap overflow so sum(process_counts.values()) == csv_data_rows (and filtered equivalent). Len(counts) <= max_buckets + 1 with O(1) string retention.",
        "counter_overflow_metadata": {
            "process": p_proc_map.overflow_metadata(),
            "operation": op_u_map.overflow_metadata(),
            "result": res_u_map.overflow_metadata(),
            "filtered_process": f_proc_map.overflow_metadata(),
        },
        "process_counts_overflow_unique_keys": p_proc_map.overflow_metadata()["overflow_unique_keys_count"],
        "filter_applied": filter_applied_obj,
        "filters_applied": dict(filter_applied_obj),
        "filtered_rows": f_rows_total,
        "filtered_row_count": f_rows_total,
        "filtered_non_success_result_rows": f_non_success_total,
        "filtered_process_counts": f_proc_map.snapshot_counts(),
        "filtered_operation_counts": f_op_map.snapshot_counts(),
        "filtered_result_counts": f_res_map.snapshot_counts(),
        "filtered": filtered_bundle,
        "all_capture": all_capture_bundle,
        "csv_rows_with_nonempty_stack_field": csv_stack_nonempty_total,
        "csv_rows_with_stack_column_data": csv_stack_nonempty_total,
        "stack_column_input_source_note": "CSV standard /OpenLog + /SaveAs export typically lacks Stack columns; /SaveAs1 XML export carries stack information – stack observations from XML are never summed with CSV rows.",
        "xml_event_like_records": xml_counts_sum["xml_event_like_records"],
        "events_with_non_empty_stack": xml_counts_sum["events_with_non_empty_stack"],
        "xml_records_with_nonempty_stack": xml_counts_sum["events_with_non_empty_stack"],
        "stack_frame_or_stack_nodes_seen": xml_counts_sum["stack_frame_or_stack_nodes_seen"],
        "xml_frame_element_tags_in_completed_events": xml_counts_sum["xml_frame_element_tags_in_completed_events"],
        "xml_files_scanned": xml_counts_sum["xml_files_scanned"],
        "xml_stack_counting_method": (
            "Streaming xml.sax over listed XML files with external general/parameter entity features disabled best-effort (counts kept bounded RAM: <=512 text chars per open tag depth, depth<=128). "
            "xml_event_like_records = completed elements whose case-insensitive local tag lower is in ('event','procmonevent','procmoneventrecord','eventdataitem','record') "
            "(root <procmon>/<events> wrappers never counted). events_with_non_empty_stack (alias xml_records_with_nonempty_stack) = completed such records containing >=1 stack-frame-like child tag "
            "('frame','stackframe','stackentry') OR >=1 stack-like leaf text node (local tag containing 'stack' with non-whitespace direct text). stack_frame_or_stack_nodes_seen = total counted frame-like tags inside completed event records. "
            "XML stress counts are never summed together with CSV rows as primary syscall units (they describe a second export of the same PML log)."
        ),
        "xml_stack_counting_method_explicit_label": "sax_completed_event_like_closures_non_root_plus_frame_or_nonblank_stacktext_presence",
        "xml_parse_errors": xml_parse_errors,
        "csv_stream_errors": csv_stream_errors,
        "non_procmon_header_csv_files_skipped_count": len(non_procmon_csv_names_skipped),
        "non_procmon_header_csv_filenames_skipped": sorted(set(non_procmon_csv_names_skipped))[:32],
        "procmon_header_csv_file_count": procmon_csv_file_count,
        "observed_zero_filtered_rows_negative_sample": False,
        "negative_coverage_note": (
            "Zero CSV rows (either physically zero filtered rows in a header-only file or zero rows matching process/path filters) are an observed negative sample constrained to this capture window, PML scope, filters, and Procmon driver hooks. "
            "They NEVER prove that the target process/system never performs syscalls, file I/O, registry calls, or filtered operations (activity outside this window, direct syscalls bypassing monitored object callbacks, filter misses, or unpulled exports prevent universal absence claims). "
            "A physical zero-byte or missing required capture file is NOT a negative sample and MUST fail verification_failed."
        ),
        "procmon_capability_note": PROCMON_COVERAGE_NOTE,
        "primary_units_rule_note": "primary_event_units for selected procmon mode equals csv_data_rows (Procmon CSV data rows only) so optional XML stack exports never dilute or double-count the CSV primary unit.",
    }
    info_internal = {
        "total_csv_data_rows": total_csv_data_rows,
        "total_malformed_rows": total_malformed,
        "procmon_header_csv_file_count": procmon_csv_file_count,
        "csv_files_inner_seen": csv_files_inner_seen,
        "filter_is_active": filter_is_active,
        "f_rows_total": f_rows_total,
        "xml_parse_error_present": bool(xml_parse_errors),
        "csv_stream_error_present": bool(csv_stream_errors),
        "extra_partial_reasons": xml_escape_note_extra_partial,
    }
    return summary_p, info_internal


def _verified_sha_relpath_keys_set(inner_report: dict[str, Any]) -> set[str]:
    verified_keys_out: set[str] = set()
    for f_row in (inner_report.get("files") or []):
        if not isinstance(f_row, dict):
            continue
        if (
            f_row.get("sha256_match") is True
            and f_row.get("size_match") is not False
            and f_row.get("exists")
            and not f_row.get("empty_zero_byte")
        ):
            verified_keys_out.add(str(f_row.get("path", "")).replace("\\", "/"))
    return verified_keys_out


def _summarize_ttd_binary_run_rows(inner_report: dict[str, Any]) -> dict[str, Any]:
    run_rows_meta = [r for r in (inner_report.get("files") or []) if str(r.get("path", "")).lower().endswith(".run")]
    total_run_listed = len(run_rows_meta)
    hashed_nonzero_local = 0
    sha_ver_local = 0
    rejected_local = 0
    run_basenames_list: list[str] = []
    for rm in run_rows_meta:
        run_basenames_list.append(Path(str(rm.get("path", "run"))).name)
        if rm.get("status") == "hashed" and rm.get("exists") and not rm.get("empty_zero_byte"):
            hashed_nonzero_local += 1
        if rm.get("sha256_match") is True and rm.get("status") == "hashed" and not rm.get("empty_zero_byte") and rm.get("size_match") is not False:
            sha_ver_local += 1
        if (
            rm.get("status") in ("missing", "unreadable")
            or bool(rm.get("empty_zero_byte"))
            or rm.get("sha256_match") is False
            or rm.get("size_match") is False
        ):
            rejected_local += 1
    return {
        "run_binary_files_listed_total_in_inner": total_run_listed,
        "run_binary_files_hashed_nonzero": int(hashed_nonzero_local),
        "run_files_on_host_nonzero_hashed": int(hashed_nonzero_local),
        "run_binary_files_sha256_verified": int(sha_ver_local),
        "run_files_sha256_verified_on_host": int(sha_ver_local),
        "run_binary_files_hash_rejected": int(rejected_local),
        "run_files_hash_rejected": int(rejected_local),
        "run_files_listed_local_names": run_basenames_list[:64],
        "run_binary_container_provenance_note": (
            "Raw .run files are binary WinDbg time-travel trace containers. Host verifier computes streaming SHA-256 and byte size against supplied manifest where listed and checks non-zero state; "
            "verifier NEVER decodes binary .run headers/offsets into claimed syscall or line counts, nor claims instruction observations from binary presence."
        ),
    }


def _compute_ttd_replay_evidence(base_dir: Path, inner_report: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    verified_relpath_keys = _verified_sha_relpath_keys_set(inner_report)
    file_labels_all = [str(k) for k in (inner_report.get("per_text_file_parse") or {}).keys()]
    replay_files: list[str] = []
    for rel_s in sorted(file_labels_all, key=lambda s: s.lower()):
        r_path = Path(rel_s)
        if r_path.suffix.lower() in (".log", ".txt") and not _is_aux_text(r_path):
            replay_files.append(rel_s)

    tt_pos_lines_count = 0
    tt_pos_samples: list[str] = []
    thread_pos_entries_count = 0
    thread_pos_samples: list[str] = []
    disasm_sys_total_lines = 0
    disasm_sys_verified_lines = 0
    disasm_sys_samples: list[str] = []
    session_end_markers_total = 0
    branch_hit_outcomes_count = 0
    gain_Last_line_termination_issues: list[str] = []
    replay_stream_error_notes: list[str] = []
    extra_partial_out: list[str] = []
    text_files_streamed_counter = 0
    hash_verified_log_paths_counted = 0

    for rel_t_log in replay_files:
        try:
            lg_path = _safe_under_dir(base_dir, rel_t_log)
        except SafetyGateError:
            continue
        if not _quiet_is_file_check(lg_path):
            continue
        text_files_streamed_counter += 1
        norm_key = rel_t_log.replace("\\", "/")
        is_this_hash_verified = norm_key in verified_relpath_keys
        if is_this_hash_verified:
            hash_verified_log_paths_counted += 1
        file_disasm_count_local = 0
        try:
            with _open_text_stream(lg_path) as lg_stream_h:
                for line_raw_t in lg_stream_h:
                    line_clean_no_crlf = str(line_raw_t).rstrip("\r\n")
                    m_tt_loc = _EXT_TTD_TIME_POS_LINE_RE.search(line_clean_no_crlf)
                    if m_tt_loc is not None:
                        tt_pos_lines_count += 1
                        if len(tt_pos_samples) < 32:
                            tt_pos_samples.append(m_tt_loc.group(1))
                    m_th_pos = _EXT_TTD_THREAD_POS_LINE_RE.search(line_clean_no_crlf)
                    if m_th_pos is not None:
                        thread_pos_entries_count += 1
                        if len(thread_pos_samples) < 32:
                            thread_pos_samples.append(m_th_pos.group(0).strip()[:120])
                    if "MRED_TTD_REPLAY_SESSION_END" in line_clean_no_crlf:
                        session_end_markers_total += line_clean_no_crlf.count("MRED_TTD_REPLAY_SESSION_END")
                    if "Breakpoint" in line_clean_no_crlf and "hit" in line_clean_no_crlf.lower():
                        branch_hit_outcomes_count += 1
                    if _is_windbg_syscall_disasm_line(line_clean_no_crlf):
                        disasm_sys_total_lines += 1
                        file_disasm_count_local += 1
                        if len(disasm_sys_samples) < 16:
                            disasm_sys_samples.append(line_clean_no_crlf.strip()[:160])
        except (OSError, UnicodeError) as read_log_err_ex:
            pe_note = f"Replay text log {rel_t_log} experienced bounded stream read error: {str(read_log_err_ex)[:180]}"
            replay_stream_error_notes.append(pe_note)
            extra_partial_out.append(f"Replay text stream partial ({rel_t_log}): {str(read_log_err_ex)[:160]}")

        if is_this_hash_verified:
            disasm_sys_verified_lines += file_disasm_count_local

    obs_label_sym = (
        "observed_syscall_instruction_disassembly_in_hash_verified_replay_log"
        if disasm_sys_verified_lines > 0
        else "unproven_no_syscall_instruction_disassembly_observed_in_pulled_streamed_logs"
    )
    capture_status_label = (
        "observed_direct_syscall_instruction_disassembly_lines_in_sha_verify_matching_replay_logs"
        if disasm_sys_verified_lines > 0
        else "unproven_no_direct_syscall_instruction_disassembly_lines_observed_in_hashed_replay_logs"
    )
    replay_dict = {
        "time_travel_position_lines": int(tt_pos_lines_count),
        "sample_positions": tt_pos_samples,
        "positions_thread_position_entries": int(thread_pos_entries_count),
        "positions_thread_markers": int(thread_pos_entries_count),
        "sample_thread_positions": thread_pos_samples,
        "disassembly_syscall_lines": int(disasm_sys_total_lines),
        "disassembly_syscall_instruction_lines": int(disasm_sys_total_lines),
        "disasm_syscall_lines": int(disasm_sys_total_lines),
        "verified_disassembly_syscall_lines": int(disasm_sys_verified_lines),
        "sample_disassembly_lines": list(disasm_sys_samples),
        "disassembly_syscall_sample_lines": list(disasm_sys_samples),
        "disasm_syscall_sample_lines": list(disasm_sys_samples),
        "clean_replay_end_markers": int(session_end_markers_total),
        "replay_session_end_markers": int(session_end_markers_total),
        "breakpoint_hit_event_lines_diagnostic": int(branch_hit_outcomes_count),
        "replay_text_files_streamed_count": int(text_files_streamed_counter),
        "sha256_hash_verified_replay_text_files_counted": int(hash_verified_log_paths_counted),
        "replay_stream_error_notes": replay_stream_error_notes,
        "syscall_instruction_observation_label": obs_label_sym,
        "syscall_capture_status": capture_status_label,
        "syscall_instruction_evidence_scope_note": (
            "Disassembly counts only WinDbg-shaped lines matching (hex address [opt backtick segment]) + whitespace + one or more hex byte-pair tokens + mnemonic `syscall`; "
            "URLs containing /syscall, prose lines mentioning `syscall` without machine code hex tokens, and source `.c` names never increment counts. "
            "A positive observation label is asserted ONLY when matching lines occurred inside replay text files hash-verified against inner manifest SHA-256 (size match not failed). "
            "TD user-mode trace scope excludes inner kernel syscall body even when user `syscall` instruction boundary was replayed."
        ),
    }
    return replay_dict, extra_partial_out


def _compute_hyperdbg_forward_stream_summary(base_dir: Path, inner_report: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    labels_l_all = [str(k) for k in (inner_report.get("per_text_file_parse") or {}).keys()]
    hdb_text_targets: list[str] = []
    for rel_h in sorted(labels_l_all, key=lambda s: s.lower()):
        hp_obj = Path(rel_h)
        suf_l = hp_obj.suffix.lower()
        if suf_l == ".log" or (suf_l == ".txt" and hp_obj.name.lower().startswith("hyperdbg") and not _is_aux_text(hp_obj)):
            hdb_text_targets.append(rel_h)

    verified_h_keys = _verified_sha_relpath_keys_set(inner_report)
    non_blank_lines_total = 0
    numeric_line_count_total = 0
    numeric_line_in_verified_files = 0
    numeric_samples: list[str] = []
    all_text_lines_read_count = 0
    files_streamed_n = 0
    partial_extra_msgs: list[str] = []

    for rel_hlog in hdb_text_targets:
        try:
            h_dest_p = _safe_under_dir(base_dir, rel_hlog)
        except SafetyGateError:
            continue
        if not _quiet_is_file_check(h_dest_p):
            continue
        files_streamed_n += 1
        is_this_h_v = rel_hlog.replace("\\", "/") in verified_h_keys
        try:
            with _open_text_stream(h_dest_p) as handle_h:
                for raw_ln_h in handle_h:
                    st_flat = str(raw_ln_h).rstrip("\r\n").strip()
                    all_text_lines_read_count += 1
                    if not st_flat:
                        continue
                    non_blank_lines_total += 1
                    if _EXT_HYPERDBG_NUMERIC_LINE_RE.fullmatch(st_flat) is not None:
                        numeric_line_count_total += 1
                        if is_this_h_v:
                            numeric_line_in_verified_files += 1
                        if len(numeric_samples) < 16:
                            numeric_samples.append(st_flat[:32])
        except (OSError, UnicodeError) as h_read_err:
            partial_extra_msgs.append(f"HyperDbg forward log {rel_hlog} stream read incomplete or error ({type(h_read_err).__name__}); candidate token counts only cover readable prefix")

    other_non_numeric_n = non_blank_lines_total - numeric_line_count_total
    numeric_tok_label = (
        "observed_numeric_token_lines_in_forwarded_hyperdbg_log_bounded_to_presentation_not_syscalls_named"
        if numeric_line_count_total > 0
        else "unproven_no_pure_hex_or_decimal_line_tokens_observed_in_streamed_hyperdbg_files"
    )
    summary_h = {
        "mode": "hyperdbg-syscall",
        "trace_mode": "hyperdbg-syscall",
        "maturity_label": "experimental_unvalidated_in_this_lab",
        "capability_label": "experimental_unvalidated_in_this_lab",
        "is_patchguard_compatible": False,
        "dse_alone_disables_patchguard": False,
        "files_streamed_for_hyperdbg_forward_lines": files_streamed_n,
        "observed_non_blank_lines_total": int(non_blank_lines_total),
        "non_blank_lines_read": int(non_blank_lines_total),
        "total_lines_read_all": int(all_text_lines_read_count),
        "hyperdbg_forward_numeric_hex_or_decimal_lines": int(numeric_line_count_total),
        "numeric_hex_or_decimal_lines": int(numeric_line_count_total),
        "hex_or_decimal_numeric_lines_parsed": int(numeric_line_count_total),
        "numeric_lines_in_sha256_verified_files": int(numeric_line_in_verified_files),
        "other_non_blank_hdbg_log_lines": int(other_non_numeric_n),
        "other_non_numeric_non_blank_lines": int(other_non_numeric_n),
        "sample_numeric_token_lines_bounded": numeric_samples,
        "observation_label": numeric_tok_label,
        "syscall_names_resolved": False,
        "numeric_token_regex_definition": r"Full line after stripping outer whitespace matched by ^(?:0[xX])?[0-9a-fA-F]{1,16}$ (covers bare hex print(@rax) outputs like 55 and 0x7a and pure decimal / hex digit strings).",
        "line_framing_and_identity_caveats": [
            "Each accepted line is a numeric atom candidate printed via `print(@rax)` in !syscall script action; verifier intentionally DOES NOT map bare tokens to Win32 API or NT syscall names without a build-exact OS syscall table manifest.",
            "HyperDbg forwarded log line framing depends on `print` message newline semantics and flush boundaries; concatenated tokens or partial message fragments can fall into non-numeric lines and are counted under other_non_blank_hdbg_log_lines.",
            "Other non-blank log lines are NOT automatically syscalls (may include console banners, errors, headers, or non-numeric text).",
            "Even correct numeric RAX token observation reflects only presented window and selected hooks/filter scope; zero or small numeric count never proves target executes zero syscalls.",
            "PatchGuard risk is independent of DSE/test signing: never claim PatchGuard compatibility from any verification result.",
        ],
        "primary_event_units_source_inner": inner_report.get("coverage", {}).get("primary_event_units"),
    }
    return summary_h, partial_extra_msgs


def _apply_extended_stream_status_policy(
    inner_base_report: dict[str, Any],
    *,
    extra_hard: Sequence[str],
    extra_partial: Sequence[str],
    extra_unverified: Sequence[str],
    zero_drop_policy: str = "keep",
    zero_partial_note: str = "",
    negative_complete_note: str = "",
) -> dict[str, Any]:
    rep = dict(inner_base_report)
    hard_elements = [str(x) for x in (inner_base_report.get("hard_failures") or []) if x]
    for item_h_extra in extra_hard:
        if item_h_extra and str(item_h_extra) not in hard_elements:
            hard_elements.append(str(item_h_extra))

    partial_elements = [str(x) for x in (inner_base_report.get("partial_reasons") or []) if x]
    for item_p_extra in extra_partial:
        if item_p_extra and str(item_p_extra) not in partial_elements:
            partial_elements.append(str(item_p_extra))

    zero_transition_detail = "not_activated"
    non_zero_hard_list = [h_str for h_str in hard_elements if not h_str.startswith(_EXT_ZERO_UNITS_PREFIX)]
    had_zero_prefixed_fails = len(non_zero_hard_list) != len(hard_elements)

    if zero_drop_policy == "negative_complete":
        hard_final = non_zero_hard_list
        if had_zero_prefixed_fails:
            zero_transition_detail = "removed_generic_zero_primary_units_failure_for_clean_header_only_procmon_zero_row_negative_sample"
        else:
            zero_transition_detail = "header_only_zero_row_procmon_negative_sample_clean_inner_integrity"
    elif zero_drop_policy == "partial" and (not non_zero_hard_list) and had_zero_prefixed_fails:
        hard_final = []
        zero_final_note = zero_partial_note or (
            "Non-empty binary trace container(s) verified non-zero by hash/size check; generic zero text-unit failure converted to partial stream because binary containers are not byte-decoded as text and independent stream observations live in separate exported logs."
        )
        if zero_final_note not in partial_elements:
            partial_elements.append(zero_final_note)
        zero_transition_detail = "zero_primary_units_failure_converted_to_partial_stream_only_because_no_other_hard_failures_remain"
    else:
        hard_final = list(hard_elements)
        zero_transition_detail = zero_drop_policy

    ok_flag = True
    if hard_final:
        status_val = "verification_failed"
        ok_flag = False
        conf_val = "high_failure_specificity"
    elif partial_elements:
        status_val = "verified_partial_stream"
        ok_flag = True
        conf_val = "medium_coverage_bounded_by_listed_assumptions"
    else:
        status_val = "verified_complete_manifest"
        ok_flag = True
        conf_val = "high_for_pulled_manifest_artifact_integrity_and_stream_counts"

    if hard_final:
        reasons_final = list(hard_final)
    elif status_val == "verified_partial_stream":
        reasons_final = list(partial_elements)
    else:
        reasons_final = [negative_complete_note] if negative_complete_note else list(inner_base_report.get("reasons") or [])

    unverified_list = list(inner_base_report.get("unverified") or [])
    for u_txt in extra_unverified:
        if u_txt and u_txt not in unverified_list:
            unverified_list.append(u_txt)
    # Keep unverified list consistent when complete manifest ended clean of hash unverifications (inner reasons already matched)
    if status_val == "verified_complete_manifest":
        unverified_list = [u for u in unverified_list if "Hash provenance unverified" not in u and "No expected-hash manifest used" not in u]

    rep["status"] = status_val
    rep["ok"] = ok_flag
    rep["confidence"] = conf_val
    rep["hard_failures"] = hard_final
    rep["partial_reasons"] = partial_elements
    rep["reasons"] = reasons_final
    rep["unverified"] = unverified_list
    cl_new = dict(inner_base_report.get("confidence_labels") or {})
    cl_new["stream_counts_by_extended_policy"] = zero_transition_detail
    rep["confidence_labels"] = cl_new
    summary_policies_obj = {
        "inner_status_before_extended_policy": inner_base_report.get("status"),
        "final_status_after_extended_policy": status_val,
        "zero_primary_units_transition_policy": zero_transition_detail,
        "extra_hard_reasons_added": list(extra_hard),
        "extra_partial_reasons_added": list(extra_partial),
        "status_explanation": "Inner verify_trace_artifacts performed file presence, size, SHA-256 and non-zero checks. Only exact mode-scoped rules documented here may remove the generic Zero primary trace event units string (for Procmon clean header-only verified CSV negative sample or verified-non-empty TTD .run binary-only case). SHA mismatches, missing required files, non-zero size mismatch, zero-byte traces, guest missing_required_files, path escapes and unfilled-hash provenance partials are never swallowed.",
    }
    rep["verification_effects_and_policy"] = summary_policies_obj
    return rep


def verify_extended_trace_artifacts(
    artifact_dir: Any,
    manifest: Any = None,
    expected_symbols: Any = None,
    expected_providers: Any = None,
    strict_non_monotonic: bool = False,
    mode: str | None = "auto",
    process_filter: str | None = None,
    path_filter: str | None = None,
    max_buckets: int = 64,
) -> dict[str, Any]:
    """Streaming verifier wrapper: auto-detects Procmon CSV signature or dispatches selected trace mode.

    For 'auto' without Procmon header signature or explicit original modes, delegates to verify_trace_artifacts
    and returns its result dictionary UNMODIFIED (exact backward compatibility).
    """
    if isinstance(max_buckets, bool) or not isinstance(max_buckets, int) or max_buckets < 1 or max_buckets > 2048:
        raise SafetyGateError("invalid_max_buckets", f"max_buckets must be integer in 1..2048 (got {max_buckets!r})")
    for f_param_name, f_param_val in (("process_filter", process_filter), ("path_filter", path_filter)):
        if f_param_val is not None and (not isinstance(f_param_val, str) or len(f_param_val) > 4096):
            raise SafetyGateError("invalid_" + f_param_name, f"{f_param_name} must be string of <=4096 chars or None (got type {type(f_param_val).__name__})")

    mode_norm_requested = str("auto" if mode is None else mode).strip().lower()
    if mode_norm_requested != "auto" and mode_norm_requested not in MODE_ALIASES:
        raise SafetyGateError("unknown_trace_mode", f"verify mode must be 'auto' or one of {sorted(MODE_ALIASES)} (got {mode!r})", {"mode": mode})
    canonical_map_mode = MODE_ALIASES.get(mode_norm_requested, mode_norm_requested)

    if mode_norm_requested == "auto":
        probe_base_report = verify_trace_artifacts(
            artifact_dir=artifact_dir,
            manifest=manifest,
            expected_symbols=expected_symbols,
            expected_providers=expected_providers,
            strict_non_monotonic=bool(strict_non_monotonic),
        )
        auto_detected_pmon = False
        for _lbl_chk_p, p_file_meta_c in (probe_base_report.get("per_text_file_parse") or {}).items():
            if str(_lbl_chk_p).lower().endswith(".csv"):
                if validate_procmon_csv_header(p_file_meta_c.get("header_columns") or []):
                    auto_detected_pmon = True
                    break
        if not auto_detected_pmon:
            return probe_base_report
        effective_trace_mode = "procmon"
        mode_was_explicit = False
    elif canonical_map_mode in MODE_ALIASES.values() and canonical_map_mode not in EXTENDED_TRACE_MODES:
        return verify_trace_artifacts(
            artifact_dir=artifact_dir,
            manifest=manifest,
            expected_symbols=expected_symbols,
            expected_providers=expected_providers,
            strict_non_monotonic=bool(strict_non_monotonic),
        )
    else:
        effective_trace_mode = canonical_map_mode
        mode_was_explicit = True

    base_dir_res, raw_manifest_obj, manifest_path_loaded_str = _load_raw_extended_manifest_spec(artifact_dir, manifest)
    inner_manifest_arg, unpulled_opt_names, unpulled_opt_details, guest_missing_names = _prepare_filtered_inner_manifest(base_dir_res, raw_manifest_obj)

    if inner_manifest_arg is None and effective_trace_mode == "ttd" and base_dir_res.is_dir():
        had_any_manifest_explicit = manifest is not None or _quiet_is_file_check(base_dir_res / "manifest_sha256.json")
        if not had_any_manifest_explicit:
            allowed_unmanifested_exts = set(TEXT_EXTENSIONS) | {".run", ".pml", BINARY_ETL_EXT}
            discovered_present_bins_or_t = [
                p for p in sorted(base_dir_res.iterdir(), key=lambda q: q.name.lower())
                if p.is_file() and p.suffix.lower() in allowed_unmanifested_exts
            ]
            if discovered_present_bins_or_t:
                inner_manifest_arg = {
                    "files": [
                        {"path": p.name, "sha256": SHA256_PLACEHOLDER, "size_bytes": None, "required": False}
                        for p in discovered_present_bins_or_t
                    ]
                }

    inner_res_core = verify_trace_artifacts(
        artifact_dir=base_dir_res,
        manifest=inner_manifest_arg,
        expected_symbols=expected_symbols,
        expected_providers=expected_providers,
        strict_non_monotonic=bool(strict_non_monotonic),
    )
    inner_status_orig = inner_res_core["status"]
    inner_primary_units_orig = int(inner_res_core.get("coverage", {}).get("primary_event_units", 0))

    extra_hard_all: list[str] = []
    if guest_missing_names:
        shown_list_str = repr(guest_missing_names[:32])
        extra_hard_all.append(f"Guest manifest reported non-empty missing_required_files ({len(guest_missing_names)} items missing at guest hash time): sample={shown_list_str}")

    unpulled_extra_unverified: list[str] = []
    if unpulled_opt_names or unpulled_opt_details:
        unpulled_extra_unverified.append(
            f"{len(unpulled_opt_details)} optional manifest row(s) with explicit required=false were absent on host, excluded from inner hard-missing list, and reported in mode_specific_summary optional_unpulled_manifest_rows (never treated as verified bytes)."
        )

    inner_files_rows_all = list(inner_res_core.get("files") or [])
    bad_integrity_file_rows = [
        rf for rf in inner_files_rows_all
        if not (rf.get("exists") and not rf.get("empty_zero_byte") and rf.get("sha256_match") is True and rf.get("size_match") is not False)
    ]
    hash_confidence_issue_noticed = bool(bad_integrity_file_rows) or not inner_files_rows_all or str(inner_res_core.get("manifest_info", {}).get("source", "none")) == "none"
    has_any_expected_concrete_sha_in_inner = int(inner_res_core.get("manifest_info", {}).get("rows_with_concrete_expected_sha256", 0)) > 0

    common_meta_summary_fields = {
        "optional_unpulled_manifest_rows": list(unpulled_opt_names),
        "optional_unpulled_files": list(unpulled_opt_names),
        "unpulled_optional_manifest_rows": list(unpulled_opt_names),
        "optional_unpulled_manifest_details": unpulled_opt_details,
        "missing_required_files_reported_from_guest_manifest": list(guest_missing_names),
        "manifest_source_path_loaded_for_wrapper": manifest_path_loaded_str,
        "inner_manifest_source_reported_by_inner": inner_res_core.get("manifest_info", {}).get("source"),
        "inner_rows_checked_by_inner_status": len(inner_files_rows_all),
        "inner_rows_failing_presence_hash_size_nonzero_completeness": len(bad_integrity_file_rows),
        "counts_derived_from_hash_failed_files_not_verified_content": bool(not has_any_expected_concrete_sha_in_inner or bad_integrity_file_rows),
    }

    extra_partials_global: list[str] = []

    if effective_trace_mode == "procmon":
        pm_summary, pm_info = _build_procmon_raw_summary(base_dir_res, inner_res_core, process_filter, path_filter, max_buckets)
        csv_c_verified_all_nonempty = bool(inner_files_rows_all) and all(
            rf.get("exists") and not rf.get("empty_zero_byte") and rf.get("sha256_match") is True and rf.get("size_match") is not False
            for rf in inner_files_rows_all
        )
        header_only_clean_zero_negative = bool(
            pm_info["total_csv_data_rows"] == 0
            and pm_info["total_malformed_rows"] == 0
            and pm_info["procmon_header_csv_file_count"] >= 1
            and csv_c_verified_all_nonempty
            and not pm_info["csv_stream_error_present"]
        )
        trimmed_csv_header_only_or_zero_filter = bool(
            csv_c_verified_all_nonempty and pm_info["filter_is_active"] and pm_info["f_rows_total"] == 0 and not guest_missing_names
        )
        pm_summary["observed_zero_filtered_rows_negative_sample"] = bool(header_only_clean_zero_negative or trimmed_csv_header_only_or_zero_filter)

        explicit_non_pmon_csv_reject = bool(
            mode_was_explicit and pm_info["csv_files_inner_seen"] >= 1 and pm_info["procmon_header_csv_file_count"] == 0
        )
        if explicit_non_pmon_csv_reject:
            extra_hard_all.append("Explicit --mode procmon selected but every inner-parsed .csv file lacked required Procmon header columns {process name, operation, path, result} (refusing to count non-Procmon CSV schemas).")

        zero_policy_to_send = "keep"
        zero_partial_note_str = ""
        negative_complete_reason_str = ""
        if header_only_clean_zero_negative:
            zero_policy_to_send = "negative_complete"
            negative_complete_reason_str = (
                "All inner-manifest listed files were present, non-empty, and SHA-256 verified against supplied concrete expected hashes; "
                "Procmon-header CSV parsing completed cleanly with 0 data rows and 0 malformed field rows (hash-verified header-only Procmon CSV negative observation window). "
                "Only the generic zero-primary-structured-event-units failure string was superseded per documented Procmon zero-row negative sampling policy."
            )
        elif (pm_info["xml_parse_error_present"] or pm_info["csv_stream_error_present"]) and not guest_missing_names:
            zero_policy_to_send = "partial"
            zero_partial_note_str = (
                "Generic zero primary trace event units hard failure was removed because file-level manifest integrity checks pass and stream parser reported structure truncation/parse-error downgrades in partial_reasons; only complete records parsed before truncation were counted."
            )
        extra_partials_global.extend(pm_info["extra_partial_reasons"])

        for k_common_k, v_common_v in common_meta_summary_fields.items():
            pm_summary[k_common_k] = v_common_v
        pm_summary["inner_verifiers_primary_event_units"] = inner_primary_units_orig
        pm_summary["inner_verifiers_primary_event_units_definition"] = inner_res_core.get("coverage", {}).get("primary_event_units_definition")
        pm_summary["zero_row_negative_sample_status_evidence"] = {
            "header_only_zero_row_clean_hard_manifest_verified_csv": header_only_clean_zero_negative,
            "active_filter_with_zero_matching_rows_on_clean_verified_csv": trimmed_csv_header_only_or_zero_filter,
            "physical_zero_byte_or_missing_required_failure_is_separate_from_negative_sample": True,
        }

        if bad_integrity_file_rows:
            unpulled_extra_unverified.append(
                "Diagnostic candidate line/counter statistics in mode_specific_summary may were streamed from present on-disk files that are missing expected SHA-256 hashes or have mismatched/unverified sizes; NEVER treat those diagnostic counts as hash-pinned verified capture content (counts_derived_from_hash_failed_files_not_verified_content is True)."
            )
        if mode_was_explicit and pm_summary["xml_parse_errors"]:
            unpulled_extra_unverified.extend([str(e_item)[:200] for e_item in pm_summary["xml_parse_errors"][:4]])

        report_done = _apply_extended_stream_status_policy(
            inner_res_core,
            extra_hard=extra_hard_all,
            extra_partial=extra_partials_global,
            extra_unverified=unpulled_extra_unverified,
            zero_drop_policy=zero_policy_to_send,
            zero_partial_note=zero_partial_note_str,
            negative_complete_note=negative_complete_reason_str,
        )
        report_done["trace_mode"] = "procmon"
        cov_dict_p = dict(report_done.get("coverage") or {})
        cov_dict_p["inner_verifier_primary_event_units_unchanged_before_procmon_unit_rule"] = inner_primary_units_orig
        cov_dict_p["inner_verifier_primary_event_units_definition_unmodified"] = cov_dict_p.get("primary_event_units_definition")
        cov_dict_p["primary_event_units"] = int(pm_info["total_csv_data_rows"])
        cov_dict_p["primary_event_units_definition"] = pm_summary["primary_units_rule_note"]
        report_done["coverage"] = cov_dict_p
        cl_p = dict(report_done.get("confidence_labels") or {})
        cl_p["stream_counts"] = (
            "absent_zero_procmon_csv_rows_observed_clean_negative_sample_of_window_only"
            if pm_info["total_csv_data_rows"] == 0
            else "proven_exact_csv_row_counts_per_present_pulled_rows_streamed (hash provenance confidence gated in files/sha256_match)"
        )
        report_done["confidence_labels"] = cl_p
        neg_list_existing = list(report_done.get("negative_coverage_and_explicit_non_claims") or [])
        if pm_summary["negative_coverage_note"] not in neg_list_existing:
            neg_list_existing.append(pm_summary["negative_coverage_note"])
        report_done["negative_coverage_and_explicit_non_claims"] = neg_list_existing
        report_done["mode_specific_summary"] = pm_summary
        return report_done

    if effective_trace_mode == "ttd":
        t_run_part = _summarize_ttd_binary_run_rows(inner_res_core)
        for r_zero_row in (inner_res_core.get("files") or []):
            if str(r_zero_row.get("path", "")).lower().endswith(".run") and r_zero_row.get("empty_zero_byte") is True:
                extra_hard_all.append(f"TTD trace container file {r_zero_row.get('path')} is physically present with 0 bytes on host (must be non-empty binary trace capture); refusing to ignore zero-byte .run")
        replay_ev_dict, replay_extra_p = _compute_ttd_replay_evidence(base_dir_res, inner_res_core)
        extra_partials_global.extend(replay_extra_p)

        t_combined_summary: dict[str, Any] = {"mode": "ttd", "trace_mode": "ttd"}
        t_combined_summary.update(t_run_part)
        t_combined_summary.update({
            k_r: replay_ev_dict[k_r]
            for k_r in (
                "time_travel_position_lines", "positions_thread_position_entries", "positions_thread_markers",
                "disassembly_syscall_lines", "disassembly_syscall_instruction_lines", "clean_replay_end_markers",
                "replay_session_end_markers", "verified_disassembly_syscall_lines",
                "syscall_instruction_observation_label", "syscall_capture_status",
            )
        })
        t_combined_summary["replay_evidence"] = replay_ev_dict
        t_combined_summary["ttd_summary"] = dict(replay_ev_dict)
        t_combined_summary["inner_verifiers_primary_event_units"] = inner_primary_units_orig
        t_combined_summary["ttd_capability_and_limitations_note"] = TTD_LIMITATION_TEXT
        t_combined_summary["requires_vmware_guest_plus_windbg_ttd_runtime_for_mcp"] = True

        zero_t_policy = "keep"
        z_t_note = ""
        if t_run_part["run_binary_files_hashed_nonzero"] >= 1:
            zero_t_policy = "partial"
            z_t_note = (
                "Binary TTD .run trace container file(s) are present, non-zero and hashed on host against listed inner manifest entries; host verifier NEVER byte-decodes raw binary .run offsets into pseudo-text strings. "
                "Syscall/instruction/position observation counts require exported WinDbg replay .log/.txt transcripts or umd_ttd_query output recorded into listed pulled replay log files and hash-verified against manifest where integrity proof is needed."
            )

        for k_cm_t, v_cm_t in common_meta_summary_fields.items():
            t_combined_summary[k_cm_t] = v_cm_t

        if bad_integrity_file_rows:
            unpulled_extra_unverified.append("TTD summary counters computed on listable on-disk files include files whose hash/size status was not verified_match; consult inner files sha256_status and verification_failed status.")
        report_t = _apply_extended_stream_status_policy(
            inner_res_core,
            extra_hard=extra_hard_all,
            extra_partial=extra_partials_global,
            extra_unverified=unpulled_extra_unverified,
            zero_drop_policy=zero_t_policy,
            zero_partial_note=z_t_note,
        )
        report_t["trace_mode"] = "ttd"
        report_t["mode_specific_summary"] = t_combined_summary
        neg_l_t = list(report_t.get("negative_coverage_and_explicit_non_claims") or [])
        neg_l_t.append("Zero disassembly `syscall` lines observed in pulled replay logs yields status label unproven_no_syscall_instruction_disassembly_observed_in_pulled_streamed_logs (NOT proof target performed zero syscalls: kernel handler is outside TTD, breakpoints may miss non-hooked ranges/window threads, or replay logs were not exported).")
        report_t["negative_coverage_and_explicit_non_claims"] = neg_l_t
        return report_t

    # effective_trace_mode == 'hyperdbg-syscall'
    h_summary, h_partials = _compute_hyperdbg_forward_stream_summary(base_dir_res, inner_res_core)
    extra_partials_global.extend(h_partials)
    for k_cmh, v_cmh in common_meta_summary_fields.items():
        h_summary[k_cmh] = v_cmh
    if bad_integrity_file_rows:
        unpulled_extra_unverified.append("HyperDbg streamed numeric-line counts over listed physical files were computed for triage even when some listed entries have unverified/mismatched SHA-256; only files with sha256_match==True bind that subset and report remains verification_failed on inner mismatch.")
    report_hdb = _apply_extended_stream_status_policy(
        inner_res_core,
        extra_hard=extra_hard_all,
        extra_partial=extra_partials_global,
        extra_unverified=unpulled_extra_unverified,
        zero_drop_policy="keep",
    )
    report_hdb["trace_mode"] = "hyperdbg-syscall"
    report_hdb["maturity_label"] = "experimental_unvalidated_in_this_lab"
    report_hdb["mode_specific_summary"] = h_summary
    neg_h_list = list(report_hdb.get("negative_coverage_and_explicit_non_claims") or [])
    for caveat_ln in h_summary["line_framing_and_identity_caveats"]:
        if caveat_ln not in neg_h_list:
            neg_h_list.append(caveat_ln)
    report_hdb["negative_coverage_and_explicit_non_claims"] = neg_h_list
    _ = inner_status_orig
    return report_hdb

# ---------------------------------------------------------------------------
# CLI options mapping helpers and extended self-test checks
# ---------------------------------------------------------------------------


def _add_extended_plan_cli_flags(parser_obj) -> None:
    p_obj = parser_obj
    # Procmon options validated in planner (paths space-free under <Drive>:\lab\...).
    p_obj.add_argument("--procmon-exe", type=str, default=None, help="Path to Procmon64.exe/Procmon.exe under <Drive>:\\lab\\... (default C:\\lab\\tools\\Procmon64.exe).")
    p_obj.add_argument("--procmon-load-config", type=str, default=None, help="Optional documented /LoadConfig .pmc path under <Drive>:\\lab\\... (never mixed with filter-clear).")
    p_obj.add_argument("--procmon-no-xml-stacks", action="store_true", default=False, dest="procmon_no_xml_stacks", help="Skip optional /OpenLog + /SaveAs1 stack XML export so plan/pull concentrates on CSV.")
    p_obj.add_argument("--procmon-command-timeout-s", type=int, default=None, dest="procmon_command_timeout_s", help="Bounded per-helper Procmon command WaitForExit timeout seconds (int 10..900, default 120).")
    p_obj.add_argument("--procmon-terminate-poll-s", type=int, default=None, dest="procmon_terminate_poll_s", help="Bounded process exit polling seconds after /Terminate (int 5..300, default 60).")

    # TTD options verified against official Microsoft Learn TTD.exe CLI table.
    p_obj.add_argument("--ttd-exe", type=str, default=None, help="Path to TTD.exe under <Drive>:\\lab\\... (default C:\\lab\\tools\\TTD\\TTD.exe; leaf TTD.exe only).")
    p_obj.add_argument("--ttd-operation", choices=["launch", "attach"], default="launch", help="TTD recording mode: -launch <Program> [args] or -attach <PID> (default launch).")
    p_obj.add_argument("--target-executable", type=str, default=None, help="For --ttd-operation launch: target executable path under <Drive>:\\lab\\... (default C:\\lab\\target\\<process_name> when process_name ends with .exe).")
    p_obj.add_argument("--target-arguments", action="append", type=str, default=None, help="Optional program argument tokens AFTER -launch program path (max 16, each matching [A-Za-z0-9_.:/\\\\-]{1,160}, no spaces/quotes).")
    p_obj.add_argument("--target-pid", type=str, default=None, help="Decimal PID token for --ttd-operation attach (strict decimal digits 1..2147483647 per Microsoft default TTD -attach docs).")
    p_obj.add_argument("--ttd-max-file-mb", type=int, default=256, dest="ttd_max_file_mb", help="Explicit bounded -maxFile MB size passed to TTD (range 1..32768; values >1024 require --allow-large-ttd-file; default 256).")
    p_obj.add_argument("--allow-large-ttd-file", action="store_true", default=False, dest="allow_large_ttd_file", help="Permit TTD -maxFile above 1024 MB up to hard maximum 32768 MB (still bounded, never default).")
    p_obj.add_argument("--ttd-ring-buffer", action="store_true", default=False, dest="ttd_ring_buffer", help="Enable bounded TTD ring buffer recording (-ring).")
    p_obj.add_argument("--ttd-module-filter", action="append", type=str, default=None, help="Repeatable TTD -module bare module filter leaf name matching [A-Za-z0-9-]{1,64}.(dll|exe) case-insensitive.")
    p_obj.add_argument("--ttd-break-spec", "--ttd-break-specs", dest="ttd_break_spec", action="append", type=str, default=None, help="Replay breakpoint specs for planned WinDbg TTD commands (hex VA 0x... or module!Routine[+0xoff], max 32; wildcards refused). Use --ttd-break-spec for exact cli key compatibility.")
    p_obj.add_argument("--ttd-scan-address-hex", type=str, default=None, dest="ttd_scan_address_hex", help="Optional numeric literal hex start address 0x... for !tt ba- e (symbols refused; official !tt supports numbers only).")
    p_obj.add_argument("--ttd-scan-size-bytes", type=int, default=None, dest="ttd_scan_size_bytes", help="Optional integer size bytes 1..0x7fffffff for ttd_scan_address_hex (must pass with --ttd-scan-address-hex or both omitted).")
    p_obj.add_argument("--ttd-max-replay-nav-steps", type=int, default=None, dest="ttd_max_replay_nav_steps", help="Bounded forward navigation g loop hop count for replay script (up to 32; planner default hop count is max_hops_per_bp).")
    p_obj.add_argument("--ttd-max-hops-per-bp", dest="max_hops_per_bp", type=int, default=None, help="Bounded forward g loop hops per break block hop setting (range 1..16, planner default 4).")
    p_obj.add_argument("--pull-binary-trace", action="store_true", default=False, dest="pull_binary_trace", help="Mark raw .run binary trace file required=True in host pull list (default False; guest receipt SHA-256 still recorded).")

    # HyperDbg !syscall options (maturity experimental_unvalidated_in_this_lab; arguments parsed as HEX per official syntax).
    p_obj.add_argument("--hyperdbg-syscall-number", type=str, default=None, dest="hyperdbg_syscall_number", help="Hex syscall number token (e.g. '55' or '0x55' -> emitted as bare hex '55' per HyperDbg syntax).")
    p_obj.add_argument("--hyperdbg-target-pid", type=str, default=None, dest="hyperdbg_target_pid", help="Hex PID token in HyperDbg hex format (e.g. '490' means 0x490, or literal 'all' with --allow-broad); numeric value from extra_options int converted to hex string.")
    p_obj.add_argument("--hyperdbg-imm", choices=["yes", "no"], default="yes", help="HyperDbg !syscall imm yes/no argument (default yes matching official default; note imm no buffering + output caveat in warnings).")
    p_obj.add_argument("--hyperdbg-include-sysret", action="store_true", default=False, dest="hyperdbg_include_sysret", help="Also emit an optional !sysret print(@rax) output event line alongside !syscall (heavier observation overhead).")
    p_obj.add_argument("--hyperdbg-event-numbers", type=str, default=None, dest="hyperdbg_event_numbers", help="Comma-separated hex event numbers shown by HyperDbg `events` command (e.g. '0,1,a') for targeted teardown via events d <hex> and events c <hex>; default NEVER clears unknown operator events.")
    p_obj.add_argument("--allow-hyperdbg-clear-all-events", action="store_true", default=False, dest="allow_hyperdbg_clear_all_events", help="DESTRUCTIVE OVERRIDE ONLY: permits emitting mass-clear-all HyperDbg event commands in teardown helper (destroys unrelated operator events; default False).")
    p_obj.add_argument("--include-hyperdbg-transparent-mode", action="store_true", default=False, dest="include_hyperdbg_transparent_mode", help="Optionally include HyperDbg !hide in setup and paired !unhide in teardown (official docs say transparency not 100% and nested-virtualization/vendor signs remain visible).")


def _add_extended_verify_cli_flags(parser_obj) -> None:
    parser_obj.add_argument(
        "--mode",
        default="auto",
        choices=["auto", "etw-wpr", "etw-logman", "kd-breakpoints", "wpr", "logman", "kd", "procmon", "ttd", "hyperdbg-syscall", "hyperdbg"],
        help="Verification trace mode: auto (Procmon header detection else exact default verify_trace_artifacts), explicit named mode, or original mode.",
    )
    parser_obj.add_argument("--process-filter", type=str, default=None, dest="process_filter", help="Procmon summary filter: case-insensitive exact match on trimmed Process Name value.")
    parser_obj.add_argument("--path-filter", type=str, default=None, dest="path_filter", help="Procmon summary filter: case-insensitive substring containment on Path value.")
    parser_obj.add_argument("--max-buckets", type=int, default=64, dest="max_buckets", help="Bounded CounterMap maximum distinct exact key buckets per counter (int 1..2048, default 64; overflow folds into __other_buckets_overflow__).")
    parser_obj.add_argument("--strict-non-monotonic", action="store_true", default=False, dest="strict_non_monotonic", help="Forward strict_non_monotonic=True to inner verify_trace_artifacts (timestamp regressions become hard failure).")


def _flatten_cli_comma_tokens(arg_items: list[str] | None) -> list[str]:
    flat_out: list[str] = []
    if not arg_items:
        return flat_out
    for raw_it in arg_items:
        if not isinstance(raw_it, str):
            flat_out.append(str(raw_it))
            continue
        for chunk in raw_it.split(","):
            piece_s = chunk.strip()
            if piece_s:
                flat_out.append(piece_s)
    return flat_out


def _collect_extended_plan_cli_extra_options(args) -> dict[str, Any] | None:
    mode_folded = str(getattr(args, "mode", "")).strip().lower()
    resolved_m = MODE_ALIASES.get(mode_folded, mode_folded)
    if resolved_m not in EXTENDED_TRACE_MODES:
        return None

    out_extra: dict[str, Any] = {}
    if resolved_m == "procmon":
        out_extra["procmon_xml_stacks"] = (not bool(getattr(args, "procmon_no_xml_stacks", False)))
        for cli_attr, opt_key in (
            ("procmon_exe", "procmon_exe"),
            ("procmon_load_config", "procmon_load_config"),
            ("procmon_command_timeout_s", "procmon_command_timeout_s"),
            ("procmon_terminate_poll_s", "procmon_terminate_poll_s"),
        ):
            val_attr = getattr(args, cli_attr, None)
            if val_attr is not None:
                out_extra[opt_key] = val_attr
        return out_extra

    if resolved_m == "ttd":
        out_extra["ttd_operation"] = getattr(args, "ttd_operation", "launch")
        out_extra["ttd_max_file_mb"] = getattr(args, "ttd_max_file_mb", 256)
        out_extra["allow_large_ttd_file"] = bool(getattr(args, "allow_large_ttd_file", False))
        out_extra["pull_binary_trace"] = bool(getattr(args, "pull_binary_trace", False))
        out_extra["ttd_ring_buffer"] = bool(getattr(args, "ttd_ring_buffer", False))
        for cli_attr, opt_key in (
            ("ttd_exe", "ttd_exe"),
            ("target_executable", "target_executable"),
            ("target_pid", "target_pid"),
            ("ttd_scan_address_hex", "ttd_scan_address_hex"),
            ("ttd_scan_size_bytes", "ttd_scan_size_bytes"),
            ("ttd_max_replay_nav_steps", "ttd_max_replay_nav_steps"),
            ("max_hops_per_bp", "max_hops_per_bp"),
        ):
            val_k = getattr(args, cli_attr, None)
            if val_k is not None:
                out_extra[opt_key] = val_k
        targs_flat = _flatten_cli_comma_tokens(getattr(args, "target_arguments", None))
        if targs_flat:
            out_extra["target_arguments"] = targs_flat
        mod_flat = _flatten_cli_comma_tokens(getattr(args, "ttd_module_filter", None))
        if mod_flat:
            out_extra["ttd_module_filters"] = mod_flat
        bps_flat = _flatten_cli_comma_tokens(getattr(args, "ttd_break_spec", None))
        if bps_flat:
            out_extra["ttd_break_specs"] = bps_flat
        return out_extra

    # hyperdbg-syscall extended options
    out_extra["hyperdbg_imm"] = getattr(args, "hyperdbg_imm", "yes") or "yes"
    out_extra["hyperdbg_include_sysret"] = bool(getattr(args, "hyperdbg_include_sysret", False))
    out_extra["allow_hyperdbg_clear_all_events"] = bool(getattr(args, "allow_hyperdbg_clear_all_events", False))
    for h_attr, h_key in (
        ("hyperdbg_syscall_number", "hyperdbg_syscall_number"),
        ("hyperdbg_target_pid", "hyperdbg_target_pid"),
        ("hyperdbg_event_numbers", "hyperdbg_event_numbers"),
    ):
        h_val_at = getattr(args, h_attr, None)
        if h_val_at is not None:
            out_extra[h_key] = h_val_at
    if bool(getattr(args, "include_hyperdbg_transparent_mode", False)):
        out_extra["include_hyperdbg_transparent_mode"] = True
    return out_extra


def _run_extended_self_test_checks(expect) -> None:
    # All checks pure in-memory + small temporary LOCAL host test files only (zero VM/live actions).
    p_pm = build_syscall_trace_plan(mode="procmon", experiment_id="st-pm1", target_description="st procmon")
    p_ttd = build_syscall_trace_plan(mode="ttd", experiment_id="st-ttd1", target_description="st ttd target", process_name="TargetCheckerApp.exe")
    p_hd = build_syscall_trace_plan(mode="hyperdbg-syscall", experiment_id="st-hd1", target_description="st hyperdbg", extra_options={"hyperdbg_syscall_number": "0x55", "hyperdbg_target_pid": "0x490"})

    expect(
        "ext_procmon_mode_canonical",
        p_pm["ok"] is True and p_pm["mode"] == "procmon" and p_pm["lease_resource"] == "vm:RE-Win11-Lab" and SCHEMA_VERSION == 1,
    )
    expect(
        "ext_procmon_no_unverified_start_or_duration_switches",
        all_switches_absent_in_texts(p_pm),
    )
    expect(
        "ext_procmon_stop_has_terminate_saveas_and_manifest_last",
        ("/Terminate" in p_pm["guest_stop_and_collect_script_text"])
        and ("/SaveAs" in p_pm["guest_stop_and_collect_script_text"])
        and (p_pm["guest_stop_and_collect_script_text"].index("Set-Content -LiteralPath $ManifestPath") > p_pm["guest_stop_and_collect_script_text"].index("Set-Content -LiteralPath $StopReceiptPath") if "Set-Content -LiteralPath $StopReceiptPath" in p_pm["guest_stop_and_collect_script_text"] else p_pm["guest_stop_and_collect_script_text"].rindex("manifest_sha256.json") > p_pm["guest_stop_and_collect_script_text"].rindex("/SaveAs")),
    )
    expect(
        "ext_procmon_script_strings_nonempty_and_pull_manifest_consistent",
        all(bool(p_pm[k].strip()) for k in ("guest_start_script_text", "guest_verify_script_text", "guest_stop_and_collect_script_text", "guest_bounded_run_script_text", "kd_breakpoint_script_text", "guest_cleanup_after_pull_script_text"))
        and p_pm["host_pull_artifact_list"][-1]["local_name"] == "manifest_sha256.json"
        and all(".." not in it["local_name"] and "/" not in it["local_name"] and "\\" not in it["local_name"] for it in p_pm["host_pull_artifact_list"])
        and p_pm["lease"]["ttl_s"] >= max(900, p_pm["duration_s"] + 1800)
        and len(p_pm["rollback_steps"]) >= 7 and len(p_pm["stop_conditions"]) >= 4,
    )
    pm_load_cfg_rep = build_syscall_trace_plan(mode="procmon", experiment_id="st-pm2", target_description="pm cfg", extra_options={"procmon_load_config": r"C:\lab\tools\filter.pmc", "procmon_xml_stacks": False})
    expect(
        "ext_procmon_load_config_swap_variants",
        ("'/LoadConfig'" in pm_load_cfg_rep["guest_start_script_text"])
        and "filter.pmc" in pm_load_cfg_rep["guest_start_script_text"]
        and "/SaveAs1" not in pm_load_cfg_rep["guest_stop_and_collect_script_text"]
        and not any(it["local_name"].lower().endswith(".xml") for it in pm_load_cfg_rep["host_pull_artifact_list"] if it["kind"] != "sha256_manifest"),
    )

    l_p = p_ttd["filter_parameters"]["ttd_spawn_argument_tokens"]
    li_l = l_p.index("-launch")
    expect(
        "ext_ttd_launch_last_option_and_bounded_maxfile",
        li_l >= 6 and l_p[li_l - 1] != "-launch"
        and l_p[li_l:] == ["-launch", r"C:\lab\target\TargetCheckerApp.exe"]
        and "-maxFile" in l_p and l_p[l_p.index("-maxFile") + 1] == "256"
        and l_p.index("-out") < li_l and l_p.index("-accepteula") < li_l,
    )
    expect(
        "ext_ttd_out_must_not_exist_once_and_finite_wait",
        (p_ttd["guest_bounded_run_script_text"].count("Trace file specified with TTD -out must NOT already exist") == 1)
        and p_ttd["guest_bounded_run_script_text"].index("Start-Process -FilePath $TtdExe") > p_ttd["guest_bounded_run_script_text"].index("must NOT already exist")
        and "'-wait', '-1'" not in p_ttd["guest_stop_and_collect_script_text"],
    )
    expect(
        "ext_ttd_vmware_windbg_requirement_phrase_and_pair",
        any("requires a VMware guest + WinDbg TTD runtime" in w_s for w_s in p_ttd["warnings"])
        and "requires a VMware guest + WinDbg TTD runtime" in p_ttd["ttd_integration_requirement_text"]
        and p_ttd["filter_parameters"]["requires_vmware_guest_plus_windbg_ttd_runtime_for_mcp"] is True,
    )
    expect(
        "ext_ttd_hyperv_vm_warning_explicit_mismatch",
        any(s_w in p_ttd["warnings"] for s_w in p_ttd["warnings"] if ("Hyper-V" in s_w and "VMware" in s_w and "windbg-vmware" in s_w and "RE-Win11-Lab" in s_w)),
    )
    expect(
        "ext_ttd_replay_pure_commands_end_marker_and_scan_numeric",
        p_ttd["windbg_ttd_replay_commands_text"].endswith(".echo MRED_TTD_REPLAY_SESSION_END\n")
        and "*" not in p_ttd["windbg_ttd_replay_commands_text"] and "#" not in p_ttd["windbg_ttd_replay_commands_text"]
        and "windbg_ttd_replay_commands.txt" in p_ttd["extra_script_files"],
    )
    p_ttd_sc = build_syscall_trace_plan(
        mode="ttd", experiment_id="st-ttd2", target_description="ttd scan vary",
        extra_options={"target_executable": r"D:\lab\apps\t.exe", "ttd_scan_address_hex": "0x7fffe000a000", "ttd_scan_size_bytes": 512},
    )
    expect(
        "ext_ttd_numeric_ba_and_filter_range",
        ("!tt ba- e 0x7fffe000a000 0x200" in p_ttd_sc["windbg_ttd_replay_commands_text"])
        and p_ttd_sc["filter_parameters"]["ttd_scan_size_bytes"] == 512,
    )
    expect(
        "ext_ttd_refusal_policies_children_and_large_maxfile",
        _check_expected_safety_reason(lambda: build_syscall_trace_plan(mode="ttd", experiment_id="ttc1", target_description="t", process_name="a.exe", extra_options={"record_children": True}), "unsupported_ttd_children_combinatorics")
        and _check_expected_safety_reason(lambda: build_syscall_trace_plan(mode="ttd", experiment_id="ttc2", target_description="t", process_name="a.exe", extra_options={"ttd_max_file_mb": 2048}), "ttd_max_file_above_default_cap")
        and _check_expected_safety_reason(lambda: build_syscall_trace_plan(mode="ttd", experiment_id="ttc3", target_description="t", process_name="a.exe", extra_options={"ttd_scan_address_hex": "0x100"}), "incomplete_ttd_scan_range")
        and _check_expected_safety_reason(lambda: build_syscall_trace_plan(mode="ttd", experiment_id="ttc4", target_description="t", process_name="a.exe", extra_options={"ttd_scan_address_hex": "nt!Sym", "ttd_scan_size_bytes": 16}), "unsafe_ttd_scan_address")
    )

    expect(
        "ext_hyperdbg_maturity_and_syntax_and_hex_format",
        p_hd["mode"] == "hyperdbg-syscall"
        and p_hd["maturity_label"] == "experimental_unvalidated_in_this_lab"
        and p_hd["is_patchguard_compatible"] is False
        and ("!syscall 55 pid 490 script { print(@rax); } output {MredOut" in p_hd["hyperdbg_setup_script_text"])
        and "imm yes" in p_hd["hyperdbg_setup_script_text"]
        and "output open MredOut" in p_hd["hyperdbg_setup_script_text"]
        and "events c all" not in p_hd["hyperdbg_teardown_script_text"]
        and "sc on" not in p_hd["hyperdbg_setup_script_text"].lower(),
    )
    expect(
        "ext_hyperdbg_patchguard_warning_and_no_bcdedit_scripts",
        ("PatchGuard" in " ".join(p_hd["warnings"]))
        and ("disabling Driver Signature Enforcement" in HYPERDBG_SECURITY_WARNING or "Driver Signature Enforcement" in HYPERDBG_SECURITY_WARNING)
        and "bcdedit" not in (p_hd["guest_start_script_text"] + p_hd["guest_stop_and_collect_script_text"]).lower(),
    )
    p_alias_hd = build_syscall_trace_plan(mode="hyperdbg", experiment_id="sthda", target_description="t", extra_options={"hyperdbg_pid": "10"})
    expect(
        "ext_hyperdbg_alias_hex_pi_base_16",
        p_alias_hd["mode"] == "hyperdbg-syscall" and "pid 10" in p_alias_hd["hyperdbg_setup_script_text"] and "<resolved" not in p_alias_hd["hyperdbg_setup_script_text"],
    )
    p_hd_targets = build_syscall_trace_plan(
        mode="hyperdbg-syscall", experiment_id="sthd2", target_description="idx", extra_options={"hyperdbg_syscall_number": "55", "hyperdbg_event_numbers": "0,3,a", "hyperdbg_imm": "no"},
    )
    expect(
        "ext_hyperdbg_targeted_event_disabled_cleared_before_output_close",
        ("events d a" in p_hd_targets["hyperdbg_teardown_script_text"] and "events c a" in p_hd_targets["hyperdbg_teardown_script_text"])
        and p_hd_targets["hyperdbg_teardown_script_text"].index("events c a") < p_hd_targets["hyperdbg_teardown_script_text"].index("output close")
        and "events c all" not in p_hd_targets["hyperdbg_teardown_script_text"]
        and "imm no" in p_hd_targets["hyperdbg_setup_script_text"],
    )
    reject_reason_checks_good = (
        _check_expected_safety_reason(lambda: build_syscall_trace_plan(mode="hyperdbg-syscall", experiment_id="hr1", target_description="t"), "broad_trace_requires_allow_broad")
        and _check_expected_safety_reason(lambda: build_syscall_trace_plan(mode="procmon", experiment_id="pr1", target_description="t", extra_options={"procmon_exe": r"C:\lab\Procmon64.exe & calc"}), "unsafe_guest_executable_path")
        and _check_expected_safety_reason(lambda: build_syscall_trace_plan(mode="procmon", experiment_id="pr2", target_description="t", extra_options={"procmon_command_timeout_s": 999}), "invalid_procmon_command_timeout_s")
        and _check_expected_safety_reason(lambda: build_syscall_trace_plan(mode="kd-breakpoints", experiment_id="ex1", target_description="t", symbols=["nt!NtReadFile"], extra_options=["not-a-dict"]), "invalid_extra_options")
    )
    expect("ext_unsafe_extra_options_and_hyperdbg_wide_refusals_clean_reasons", reject_reason_checks_good)

    # File-backed hash-verifying mini fixtures in local OS tempdir only (deleted in context cleanup):
    with tempfile.TemporaryDirectory(prefix="mred_ext_selftest_") as _tmp_st:
        st_dir = Path(_tmp_st)
        pm_rows_t = [
            "Time of Day,Process Name,PID,Operation,Path,Result,Detail",
            "10:00:00.1,app.exe,44,CreateFile,C:\\a\\b.txt,SUCCESS,\"Opt: A, B\"",
            "10:00:00.2,tool.exe,45,CreateFile,C:\\a\\x.log,ACCESS DENIED,Denied path",
        ]
        pm_csv_p = st_dir / "mred_st_pm.csv"
        pm_csv_p.write_text("\n".join(pm_rows_t) + "\n", encoding="utf-8")
        s_a, s_sz = sha256_file_stream(pm_csv_p)
        t_manifest_st = {"files": [{"path": pm_csv_p.name, "sha256": s_a, "size_bytes": s_sz, "required": True}]}
        v_pm_auto = verify_extended_trace_artifacts(st_dir, manifest=t_manifest_st)
        expect(
            "ext_verify_procmon_auto_detect_and_exact_csv_counts",
            v_pm_auto["trace_mode"] == "procmon" and v_pm_auto["status"] == "verified_complete_manifest" and v_pm_auto["mode_specific_summary"]["csv_data_rows"] == 2 and v_pm_auto["mode_specific_summary"]["non_success_result_rows"] == 1,
        )

        # Backward compatibility wrapper unmodified default return for non-Procmon mode:
        etw_st_log = st_dir / "kd_fix_test.log"
        etw_st_log.write_text("some line A\nsome line B\nMRED_KD_TRACE_COMPLETE\n", encoding="utf-8")
        s_b, sb_n = sha256_file_stream(etw_st_log)
        m_st_base = {"files": [{"path": etw_st_log.name, "sha256": s_b, "size_bytes": sb_n, "required": True}]}
        w_default_res = verify_extended_trace_artifacts(st_dir, manifest=m_st_base)
        v_default_orig = verify_trace_artifacts(st_dir, manifest=m_st_base)
        expect("ext_verify_auto_nonprocmon_equals_unmodified_verify_trace_artifacts", w_default_res == v_default_orig)

        # TTD binary-only .run -> verified_partial_stream; mismatched -> fail; HyperDbg numeric lines:
        t_run_p = st_dir / "s_amp.run"
        t_run_p.write_bytes(b"BINARY_RUN_BYTES_MRED" * 20)
        w_a, w_sz = sha256_file_stream(t_run_p)
        t_m_run = {"files": [{"path": t_run_p.name, "sha256": w_a, "size_bytes": w_sz, "required": True}]}
        v_t_m = verify_extended_trace_artifacts(st_dir, manifest=t_m_run, mode="ttd")
        expect("ext_verify_ttd_binary_container_partial_ok", v_t_m["status"] == "verified_partial_stream" and v_t_m["mode_specific_summary"]["run_binary_files_hashed_nonzero"] == 1)
        t_m_run_bad = {"files": [{"path": t_run_p.name, "sha256": "0" * 64, "size_bytes": w_sz, "required": True}]}
        v_t_bad_st = verify_extended_trace_artifacts(st_dir, manifest=t_m_run_bad, mode="ttd")
        expect("ext_verify_ttd_bad_hash_fails", v_t_bad_st["status"] == "verification_failed" and v_t_bad_st["ok"] is False)

        hd_st_log = st_dir / "hyperdbg_st_verify.log"
        hd_st_log.write_text("55\n0x7a\nconsole header text\n", encoding="utf-8")
        h_sh, h_sz = sha256_file_stream(hd_st_log)
        v_h_st = verify_extended_trace_artifacts(st_dir, manifest={"files": [{"path": hd_st_log.name, "sha256": h_sh, "size_bytes": h_sz, "required": True}]}, mode="hyperdbg-syscall")
        expect(
            "ext_verify_hyperdbg_stream_numeric_line_counts_exact",
            v_h_st["status"] in ("verified_complete_manifest", "verified_partial_stream")
            and v_h_st["mode_specific_summary"]["hyperdbg_forward_numeric_hex_or_decimal_lines"] == 2
            and v_h_st["mode_specific_summary"]["other_non_blank_hdbg_log_lines"] == 1,
        )


def _check_expected_safety_reason(callable_fn, expected_reason_code: str) -> bool:
    try:
        callable_fn()
    except SafetyGateError as sgate_exc:
        return sgate_exc.reason == expected_reason_code
    except Exception:
        return False
    return False


def all_switches_absent_in_texts(plan_obj: dict[str, Any]) -> bool:
    t_tuple_scripts = (plan_obj["guest_start_script_text"], plan_obj["guest_verify_script_text"], plan_obj["guest_stop_and_collect_script_text"], plan_obj["guest_bounded_run_script_text"])
    joint_txt = "\n".join(t_tuple_scripts).lower()
    forbidden_subs = ("/noconnect", "/runtime", "while ($true)", "while(1)", "for (;;")
    return all(s_bad not in joint_txt for s_bad in forbidden_subs)


def sha256_file_stream(path: Path | str, chunk_bytes: int = 1024 * 1024) -> tuple[str, int]:
    """Stream file digest in fixed-size chunks (bounded RAM for multi-GB ETL files)."""
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb", buffering=chunk_bytes) as stream:
        while True:
            block = stream.read(chunk_bytes)
            if not block:
                break
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


def _open_text_stream(path: Path) -> io.TextIOWrapper:
    """Open text export with streaming wrapper (handles UTF-8/SIG or UTF-16 kd logs via BOM/ASCII-interleave sniff)."""
    with open(path, "rb") as probe:
        head = probe.read(4096)
    encoding = "utf-8"
    if head.startswith(b"\xff\xfe") or head.startswith(b"\xfe\xff"):
        encoding = "utf-16"
    elif len(head) > 4 and head.count(b"\x00") > (len(head) // 8):
        # UTF-16 code unit stream without prefix BOM
        encoding = "utf-16"
    elif head.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8-sig"
    return open(path, "r", encoding=encoding, errors="replace", buffering=65536, newline="")


def _is_aux_text(path: Path) -> bool:
    lname = path.name.lower()
    if path.suffix.lower() in (".log", ".kdlog"):
        return False
    return any(tok in lname for tok in AUX_TEXT_TOKENS)


def _is_placeholder_hash(raw: Any) -> bool:
    if raw is None:
        return True
    s = str(raw).strip()
    return s == "" or s == SHA256_PLACEHOLDER or s.upper().startswith("TO_FILL")


def _manifest_entries_from_obj(obj: Any) -> list[dict[str, Any]]:
    """Accept ``{"files": [...]}`` manifests or plain mapping ``{"file": "shahex"}``."""
    entries: list[dict[str, Any]] = []
    if isinstance(obj, dict) and isinstance(obj.get("files"), list):
        for item in obj["files"]:
            if isinstance(item, str):
                entries.append({"path": item, "sha256_raw": None, "size_bytes": None, "required": False, "form": "path_only"})
                continue
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                raise SafetyGateError("manifest_entry_invalid", f"Manifest files[] entry must be a dict with string 'path' (got {item!r})")
            size_val = item.get("size_bytes")
            if size_val is not None and (isinstance(size_val, bool) or not isinstance(size_val, int) or size_val < 0):
                raise SafetyGateError("manifest_size_invalid", f"size_bytes for entry {item['path']!r} must be non-negative integer")
            entries.append({
                "path": item["path"],
                "sha256_raw": item.get("sha256"),
                "size_bytes": size_val,
                "required": bool(item.get("required", True)),
                "form": "object",
            })
        return entries
    if isinstance(obj, dict):
        body = obj.get("hashes", obj)
        if isinstance(body, dict) and all(isinstance(v, (str, type(None))) for v in body.values()):
            for name, sha in body.items():
                entries.append({"path": str(name), "sha256_raw": sha, "size_bytes": None, "required": True, "form": "mapping"})
            return entries
    raise SafetyGateError("manifest_schema_unrecognized", "Expected-hash manifest must be {'files': [...]} or {filename: sha256hex} mapping (non-empty)")


def _safe_under_dir(base_dir: Path, rel_path: str) -> Path:
    p = Path(rel_path)
    candidates: list[Path]
    if p.is_absolute():
        candidates = [p.resolve()]
    else:
        candidates = [(base_dir / p).resolve(), (base_dir / p.name).resolve()]
    base_resolved = base_dir.resolve()
    for cand in candidates:
        try:
            cand.relative_to(base_resolved)
        except ValueError:
            continue
        return cand
    raise SafetyGateError("manifest_path_escapes_artifact_dir", f"Manifest file path {rel_path!r} escapes artifact directory {base_resolved}")


class _VerifyCounts:
    """Aggregate O(1)-per-item counters (never retains trace lines or event records in RAM)."""

    def __init__(self, expected_symbols: list[str], expected_providers: list[str]) -> None:
        self.expected_symbols = list(expected_symbols)
        self.expected_providers = list(expected_providers)
        self.symbol_hits: dict[str, int] = {s: 0 for s in self.expected_symbols}
        self.provider_hits: dict[str, int] = {p: 0 for p in self.expected_providers}
        self.csv_data_rows_total = 0
        self.xml_event_elems_total = 0
        self.text_trace_event_units_total = 0
        self.text_lines_total = 0
        self.mred_hit_lines_total = 0
        self.ts_values = 0
        self.ts_unparsable = 0
        self.ts_regressions = 0
        self.ts_equal_pairs = 0
        self.truncation_markers: list[str] = []
        self.unterminated_last_line_files: list[str] = []
        self.missing_kd_clean_stop_marker_files: list[str] = []
        self.parse_errors: list[str] = []
        self.per_text_file: dict[str, dict[str, Any]] = {}

    def record_symbol_and_provider(self, text_blob: str, provider_hint: str | None = None) -> None:
        for sym in self.expected_symbols:
            if sym in text_blob:
                self.symbol_hits[sym] += 1
        if provider_hint is not None:
            prov_l = provider_hint.lower()
            for p in self.expected_providers:
                pl = p.lower()
                if prov_l == pl or (prov_l and pl in prov_l):
                    self.provider_hits[p] += 1
        else:
            low_all = text_blob.lower()
            for p in self.expected_providers:
                if p.lower() in low_all:
                    self.provider_hits[p] += 1

    def record_ts_value(self, value_obj: Any, prev_local: float | int | None) -> float | int | None:
        if value_obj is _UNPARSEABLE_TS:
            self.ts_unparsable += 1
            return prev_local
        self.ts_values += 1
        if prev_local is not None:
            if value_obj < prev_local:
                self.ts_regressions += 1
            elif value_obj == prev_local:
                self.ts_equal_pairs += 1
        return value_obj


_UNPARSEABLE_TS = object()


def _parse_ts(raw: str) -> float | int | object:
    s = raw.strip().strip('"').strip()
    if not s:
        return _UNPARSEABLE_TS
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        if ":" in s and re.fullmatch(r"[0-9]+:[0-9A-Fa-f]{1,16}", s):
            hi_s, lo_s = s.split(":", 1)
            return (int(hi_s, 10) << 32) | int(lo_s, 16)
        try:
            if s.isdigit():
                return int(s, 10)
            return float(s)
        except ValueError:
            iso = s[:-1] + "+00:00" if s.endswith("Z") else s
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
    except (ValueError, OverflowError):
        return _UNPARSEABLE_TS


def _stream_csv_file(path: Path, rel_label: str, counts: _VerifyCounts, expect_symbols_flag: bool) -> None:
    with _open_text_stream(path) as stream:
        reader = csv.reader(stream)
        header: list[str] | None = None
        rows_seen = 0
        malformed_field_counts = 0
        provider_idx: int | None = None
        ts_idx: int | None = None
        prev_ts: float | int | None = None

        for row in reader:
            if header is None:
                if not row or all(not c.strip() for c in row):
                    continue
                # Guard: first "header" line in an actual kd text log mislabeled .csv has no provider/timestamp columns; treat gracefully.
                header = [c.strip() for c in row]
                lower_cols = [h.lower() for h in header]
                for idx, name in enumerate(lower_cols):
                    if name in ("provider name", "provider", "provider_name") and provider_idx is None:
                        provider_idx = idx
                    if name in ("clock-time", "timestamp", "time", "systemtime", "clock_time") and ts_idx is None:
                        ts_idx = idx
                if expect_symbols_flag:
                    continue  # header row is schema, never a syscall observation
                continue
            if not row or all(not c.strip() for c in row):
                continue
            rows_seen += 1
            if len(row) != len(header):
                malformed_field_counts += 1
            joined = ",".join(row)
            p_hint = row[provider_idx].strip() if (provider_idx is not None and provider_idx < len(row)) else None
            counts.record_symbol_and_provider(joined, provider_hint=p_hint)
            if ts_idx is not None and ts_idx < len(row):
                prev_ts = counts.record_ts_value(_parse_ts(row[ts_idx]), prev_ts)
            else:
                m = TS_FIELD_RE.search(joined)
                if m:
                    prev_ts = counts.record_ts_value(_parse_ts(m.group(1)), prev_ts)

    counts.csv_data_rows_total += rows_seen
    counts.text_lines_total += rows_seen
    counts.per_text_file[rel_label] = {
        "parser": "streaming_csv_reader",
        "header_columns": (header or [])[:64],
        "data_rows": rows_seen,
        "rows_with_field_count_mismatch": malformed_field_counts,
        "provider_column": header[provider_idx] if (provider_idx is not None and header and provider_idx < len(header)) else None,
        "timestamp_column": header[ts_idx] if (ts_idx is not None and header and ts_idx < len(header)) else None,
    }


def _stream_xml_file(path: Path, rel_label: str, counts: _VerifyCounts, expect_symbols_flag: bool) -> None:
    event_rows = 0
    saw_xml_parse_eof_or_error: str | None = None
    prev_ts: float | int | None = None
    try:
        with open(path, "rb", buffering=65536) as stream:
            context = ET.iterparse(stream, events=("start", "end"))
            try:
                _, root_elem = next(context)
            except StopIteration:
                root_elem = None
            for event_kind, elem in context:
                if event_kind != "end":
                    continue
                tag_local = elem.tag.rsplit("}", 1)[-1] if isinstance(elem.tag, str) else ""
                if tag_local != "Event":
                    # Do not clear non-Event child text while its ancestor Event is open; only prune completed non-Event subtrees at root level.
                    if root_elem is not None and root_elem is elem:
                        continue
                    continue
                # Complete Event subtree closed -> its own child elements and text are intact.
                provider_name: str | None = None
                blob_parts: list[str] = list(elem.attrib.values())
                sys_time_iso: str | None = None
                for sub in elem.iter():
                    st = sub.tag.rsplit("}", 1)[-1] if isinstance(sub.tag, str) else ""
                    if st == "Provider":
                        nm = sub.attrib.get("Name") or sub.attrib.get("name")
                        if nm and provider_name is None:
                            provider_name = nm
                    elif st == "TimeCreated":
                        stv = sub.attrib.get("SystemTime")
                        if stv:
                            sys_time_iso = stv
                    for _k, v in sub.attrib.items():
                        blob_parts.append(v)
                    if sub.text:
                        blob_parts.append(sub.text)
                joined = " ".join(blob_parts)
                if expect_symbols_flag:
                    counts.record_symbol_and_provider(joined, provider_hint=provider_name)
                if sys_time_iso:
                    prev_ts = counts.record_ts_value(_parse_ts(sys_time_iso), prev_ts)
                event_rows += 1
                elem.clear()
                if root_elem is not None and len(root_elem) >= 512:
                    del root_elem[:256]
    except ET.ParseError as exc:
        saw_xml_parse_eof_or_error = f"XML parse stopped at token before end of stream ({exc}); counts reflect only complete <Event> blocks closed before error"
        counts.truncation_markers.append(f"{rel_label}: xml_parse_error_partial_stream ({exc})")
        counts.parse_errors.append(f"{rel_label}: ET.ParseError: {exc}")

    counts.xml_event_elems_total += event_rows
    counts.text_lines_total += event_rows
    counts.per_text_file[rel_label] = {
        "parser": "ElementTree.iterparse_streaming_pull",
        "xml_event_elements_closed": event_rows,
        "xml_stream_parse_error": saw_xml_parse_eof_or_error,
    }


def _stream_log_or_text_file(path: Path, rel_label: str, counts: _VerifyCounts, is_aux: bool) -> None:
    lines = 0
    nonempty = 0
    mred_hits = 0
    kd_marker_seen = False
    clean_stop_marker = False
    loss_marker_phrases: list[str] = []
    last_raw_terminated = True
    prev_ts: float | int | None = None
    syms_list = counts.expected_symbols
    syms_all_lines: dict[str, int] = {s: 0 for s in syms_list}
    syms_on_mred_hit: dict[str, int] = {s: 0 for s in syms_list}

    with _open_text_stream(path) as stream:
        for raw_line in stream:
            lines += 1
            last_raw_terminated = raw_line.endswith("\n")
            txt = raw_line.rstrip("\r\n")
            has_hit_marker = "MRED_HIT" in txt
            if txt.strip():
                nonempty += 1
            if has_hit_marker:
                mred_hits += 1
            if "MRED_KD_" in txt:
                kd_marker_seen = True
            if KD_COMPLETE_MARKER in txt:
                clean_stop_marker = True
            lower_txt = txt.lower()
            m_blost = re.match(r"^\s*Buffers Lost\s*:\s*(\d+)\s*$", txt, flags=re.I)
            blost_zero_counter_line = bool(m_blost and int(m_blost.group(1)) == 0)
            for phrase in TRUNCATION_PHRASES:
                # logman query prints a counter row "Buffers Lost: 0" on healthy runs: value 0 is not a loss.
                if phrase == "buffers lost" and blost_zero_counter_line:
                    continue
                if phrase in lower_txt and phrase not in loss_marker_phrases:
                    loss_marker_phrases.append(phrase)
            m = TS_FIELD_RE.search(txt)
            if m:
                prev_ts = counts.record_ts_value(_parse_ts(m.group(1)), prev_ts)

            # Provider counting for text logs (line mentions provider name once per provider per line)
            for p_prov in counts.expected_providers:
                if p_prov.lower() in lower_txt:
                    counts.provider_hits[p_prov] += 1
            for s_sym in syms_list:
                if s_sym in txt:
                    syms_all_lines[s_sym] += 1
                    if has_hit_marker:
                        syms_on_mred_hit[s_sym] += 1

    # Anti-noise rule: on kd transcripts, `bp nt!Nt*` command echoes or `x nt!*` listings also quote symbol names.
    # Only lines emitted by our breakpoint command carrying MRED_HIT (or plain trace lines when no MRED_HIT markers exist) count as observations.
    use_marker_hits_only = mred_hits > 0
    for s_key in syms_list:
        counts.symbol_hits[s_key] += (syms_on_mred_hit[s_key] if use_marker_hits_only else syms_all_lines[s_key])

    fname_l = path.name.lower()
    is_kd_log = ("kd" in fname_l) or kd_marker_seen or mred_hits > 0
    for ph in loss_marker_phrases:
        counts.truncation_markers.append(f"{rel_label}: marker phrase '{ph}'")
    if (not last_raw_terminated) and nonempty > 0:
        counts.unterminated_last_line_files.append(rel_label)
    if is_kd_log and not clean_stop_marker:
        counts.missing_kd_clean_stop_marker_files.append(rel_label)

    eff_units = 0
    if not is_aux:
        if mred_hits > 0:
            eff_units = mred_hits
        else:
            eff_units = nonempty

    counts.text_lines_total += nonempty
    counts.mred_hit_lines_total += mred_hits
    counts.text_trace_event_units_total += eff_units
    counts.per_text_file[rel_label] = {
        "parser": "streaming_line_reader",
        "lines_read": lines,
        "non_empty_lines": nonempty,
        "mred_hit_lines": mred_hits,
        "symbol_hits_counted_from_MRED_HIT_lines_only": use_marker_hits_only,
        "is_kd_log_profile": is_kd_log,
        "kd_clean_stop_marker_found": clean_stop_marker,
        "truncation_phrases_found": loss_marker_phrases,
        "unterminated_last_line": (not last_raw_terminated and nonempty > 0),
        "counted_in_primary_event_units": (0 if is_aux else eff_units),
    }


def verify_trace_artifacts(
    artifact_dir: str | os.PathLike[str] | None = None,
    *,
    manifest: Any = None,
    expected_symbols: Sequence[str] | str | None = None,
    expected_providers: Sequence[str] | str | None = None,
    strict_non_monotonic: bool = False,
) -> dict[str, Any]:
    """Verify locally pulled trace artifacts offline using bounded streaming readers.

    Status semantics:
    - ``verified_complete_manifest``: expected manifest supplied with concrete 64-hex sha256 for ALL listed
      files, every file exists, non-zero, hash (+ optional size) matches, stream-parsed primary trace
      event units > 0, and no truncation/tail/parse-error/clean-stop/timestamp regression partial signals.
    - ``verified_partial_stream``: files parse and yield event evidence, but coverage/provenance is partial
      (no expected manifest supplied, unfilled placeholder hashes in manifest, truncation indicators,
      unterminated tail, partial XML parse, missing kd clean-stop marker, timestamp regressions).
    - ``verification_failed``: missing listed file, zero-byte trace file, SHA-256 or size mismatch,
      path traversal in manifest, nonexistent artifact directory, or zero parsed trace event units overall.
      Even on failure, symbol hit counts in report ONLY reflect lines actually streamed from readable files.
    """
    exp_symbols = _split_list_values(expected_symbols)
    exp_providers = _split_list_values(expected_providers)

    reason_failures: list[str] = []
    partial_reasons: list[str] = []

    # 1. Resolve artifact_dir and manifest location inputs
    base_dir: Path
    manifest_file_path: Path | None = None
    if isinstance(artifact_dir, (str, os.PathLike)):
        ad_path = Path(artifact_dir)
        if ad_path.is_file():
            if ad_path.suffix.lower() == ".json" and manifest is None:
                manifest = ad_path.resolve()
                base_dir = ad_path.resolve().parent
            else:
                raise SafetyGateError("artifact_dir_is_file", f"--artifact-dir {ad_path} points to a file (pass trace directory via --artifact-dir and manifest separately via --manifest)")
        else:
            base_dir = ad_path.resolve()
    elif isinstance(manifest, (str, os.PathLike)) and Path(manifest).is_file():
        manifest_file_path = Path(manifest).resolve()
        base_dir = manifest_file_path.parent
    else:
        raise SafetyGateError("missing_artifact_dir", "verify requires --artifact-dir <host_dir> (or --artifact-dir <manifest.json> paired with manifest hashes)")

    if isinstance(manifest, (str, os.PathLike)) and Path(manifest).is_file() and manifest_file_path is None:
        manifest_file_path = Path(manifest).resolve()

    used_manifest_source = "none"
    auto_mode = False
    manifest_spec: Any = manifest
    if manifest_spec is None and base_dir.is_dir():
        auto_cand = base_dir / "manifest_sha256.json"
        if auto_cand.is_file():
            manifest_file_path = auto_cand.resolve()
            manifest_spec = manifest_file_path.read_text(encoding="utf-8-sig")
            auto_mode = True

    raw_manifest_obj: Any = None
    entries: list[dict[str, Any]] = []
    has_expected_hash_rows = False
    if isinstance(manifest_spec, dict):
        raw_manifest_obj = manifest_spec
        used_manifest_source = "explicit:dict_manifest"
    elif manifest_spec is not None:
        if isinstance(manifest_spec, str) and manifest_spec.lstrip().startswith("{"):
            try:
                raw_manifest_obj = json.loads(manifest_spec)
            except json.JSONDecodeError as exc:
                raise SafetyGateError("manifest_json_invalid", f"manifest JSON text could not be decoded: {exc}") from exc
        else:
            mpath = Path(manifest_spec).resolve()
            if not mpath.is_file():
                raise SafetyGateError("manifest_file_missing", f"Supplied manifest file not found: {mpath}")
            manifest_file_path = mpath
            try:
                raw_manifest_obj = json.loads(mpath.read_text(encoding="utf-8-sig"))
            except json.JSONDecodeError as exc:
                raise SafetyGateError("manifest_json_invalid", f"manifest JSON file {mpath} failed to parse: {exc}") from exc
        used_manifest_source = ("auto:" + str(manifest_file_path.name)) if auto_mode else ("explicit:" + (str(manifest_file_path) if manifest_file_path else "manifest_json_text"))
    else:
        raw_manifest_obj = None
        used_manifest_source = "none"

    if raw_manifest_obj is not None:
        entries = _manifest_entries_from_obj(raw_manifest_obj)
        for it in entries:
            sr = it.get("sha256_raw")
            if _is_placeholder_hash(sr):
                it["sha256_norm"] = None
                it["has_concrete_sha"] = False
                continue
            if not isinstance(sr, str) or not MAC_HASH_RE.fullmatch(sr.strip()):
                raise SafetyGateError("manifest_sha256_format_invalid", f"sha256 for {it['path']!r} must be 64 hex characters or an explicit unfilled placeholder (got {sr!r})")
            it["sha256_norm"] = sr.strip().lower()
            has_expected_hash_rows = True
            it["has_concrete_sha"] = True

    counts = _VerifyCounts(exp_symbols, exp_providers)
    binary_etls: list[str] = []
    parse_targets: list[tuple[Path, str]] = []

    if not base_dir.is_dir():
        reason_failures.append(f"Artifact directory {base_dir} does not exist or is not a directory; zero trace files verified")
    elif used_manifest_source == "none":
        # Only inventory files locally present when caller explicitly omitted manifest; never pull other files during a manifest check.
        discovered = sorted(
            [p for p in base_dir.iterdir() if p.is_file() and p.suffix.lower() in (TEXT_EXTENSIONS | {BINARY_ETL_EXT}) and p.suffix.lower() != ".json"],
            key=lambda p: p.name.lower(),
        )
        for p in discovered:
            entries.append({"path": p.name, "sha256_raw": None, "sha256_norm": None, "size_bytes": None, "required": False, "form": "discovered", "has_concrete_sha": False})
        if not entries:
            reason_failures.append(f"Artifact directory {base_dir} contains no trace artifacts (.etl/.log/.csv/.xml/.txt); zero events observed")
    elif not entries:
        reason_failures.append("Expected manifest supplied empty file list; nothing listed to verify (and directory discovery is intentionally disabled during manifest checks)")

    checked_files_meta: list[dict[str, Any]] = []
    any_zero_byte_text_trace = False

    if base_dir.is_dir():
        for it in entries:
            rel = it["path"]
            try:
                fpath = _safe_under_dir(base_dir, rel)
            except SafetyGateError as se:
                reason_failures.append(f"{se.reason}: {se.message}")
                checked_files_meta.append({"path": rel, "exists": False, "error": se.reason})
                continue
            rel_clean = rel.replace("\\", "/")
            p_info: dict[str, Any] = {
                "path": rel_clean,
                "exists": fpath.is_file(),
                "expected_sha256": it.get("sha256_norm"),
                "has_expected_sha256": bool(it.get("has_concrete_sha")),
                "expected_size_bytes": it.get("size_bytes"),
            }
            if not fpath.is_file():
                p_info["status"] = "missing"
                reason_failures.append(f"Listed trace file missing: {rel_clean} (not present under {base_dir}); contributes ZERO events")
                checked_files_meta.append(p_info)
                continue
            try:
                actual_sha, actual_size = sha256_file_stream(fpath)
            except OSError as exc:
                p_info["status"] = "unreadable"
                reason_failures.append(f"Trace file unreadable {rel_clean}: {exc}")
                checked_files_meta.append(p_info)
                continue

            p_info["size_bytes"] = actual_size
            p_info["actual_sha256"] = actual_sha
            if actual_size == 0:
                p_info["empty_zero_byte"] = True
                if fpath.suffix.lower() in (TEXT_EXTENSIONS | {BINARY_ETL_EXT}) or it.get("required", True):
                    any_zero_byte_text_trace = True
                    reason_failures.append(f"Trace artifact {rel_clean} is 0 bytes (empty); refusing to treat empty capture as valid trace")
            else:
                p_info["empty_zero_byte"] = False

            if it.get("has_concrete_sha"):
                sha_ok = (it["sha256_norm"] == actual_sha)
                p_info["sha256_match"] = sha_ok
                p_info["sha256_status"] = "verified_match" if sha_ok else "mismatch_refuted"
                if not sha_ok:
                    reason_failures.append(f"SHA-256 mismatch for {rel_clean}: manifest expected {it['sha256_norm']}, recomputed {actual_sha}")
            elif _is_placeholder_hash(it.get("sha256_raw")):
                p_info["sha256_match"] = None
                p_info["sha256_status"] = "unverified_no_expected_hash_in_manifest"
            else:
                p_info["sha256_match"] = None
                p_info["sha256_status"] = "path_only_manifest_entry_unverified"

            if it.get("size_bytes") is not None:
                size_ok = (int(it["size_bytes"]) == actual_size)
                p_info["size_match"] = size_ok
                if not size_ok:
                    reason_failures.append(f"Byte length mismatch for {rel_clean}: manifest expected {it['size_bytes']}, actual {actual_size}")

            p_info["status"] = "hashed"
            checked_files_meta.append(p_info)

            sext = fpath.suffix.lower()
            if sext == BINARY_ETL_EXT:
                binary_etls.append(rel_clean)
            elif sext in TEXT_EXTENSIONS and fpath.name != "manifest_sha256.json":
                parse_targets.append((fpath, rel_clean))

    # Stream parse only text exports (CSV/XML/log) — never pretend raw ETL bytes are events.
    for fpath, rel_clean in parse_targets:
        suffix = fpath.suffix.lower()
        is_aux = _is_aux_text(fpath)
        try:
            if suffix == ".csv":
                _stream_csv_file(fpath, rel_clean, counts, True)
            elif suffix == ".xml":
                _stream_xml_file(fpath, rel_clean, counts, True)
            else:
                _stream_log_or_text_file(fpath, rel_clean, counts, is_aux)
        except (OSError, UnicodeError, ValueError, csv.Error) as exc:
            counts.parse_errors.append(f"{rel_clean}: {type(exc).__name__} during bounded stream parsing: {exc}")

    primary_structured_units = counts.csv_data_rows_total + counts.xml_event_elems_total
    if primary_structured_units > 0:
        primary_event_units = primary_structured_units
        primary_source = "structured_csv_data_rows_plus_xml_Event_elements (raw ETL not text-counted)"
    else:
        primary_event_units = counts.text_trace_event_units_total
        primary_source = "text/kd_log unit count (kd MRED_HIT hit lines where present, otherwise non-empty lines of non-auxiliary trace logs)"

    if primary_event_units == 0 and not any_zero_byte_text_trace:
        reason_failures.append(
            f"Zero primary trace event units observed across stream-parsed files (primary_source={primary_source}); "
            "missing/empty/unparseable traces never claim raw syscalls. If only raw .etl was pulled, export via guest tracerpt (CSV/XML) or supply XML/CSV export before counting events."
        )

    for mr in counts.truncation_markers:
        partial_reasons.append(f"Capture truncation/loss indicator: {mr}")
    if counts.parse_errors:
        for pe in counts.parse_errors:
            partial_reasons.append(f"Bounded stream parser encountered partial/unparseable content: {pe}")
    for ufile in counts.unterminated_last_line_files:
        partial_reasons.append(f"Tail integrity warning: last line of {ufile} has no newline terminator (possible mid-write cut of capture)")
    for kf in counts.missing_kd_clean_stop_marker_files:
        partial_reasons.append(
            f"kd trace {kf} lacks clean stop marker {KD_COMPLETE_MARKER}; breakpoints/log close sequence completion is UNVERIFIED (capture may predate kd cleanup)"
        )
    if counts.ts_regressions > 0:
        msg = f"Timestamp monotonicity diagnostics: {counts.ts_regressions} backward timestamp steps across streamed records (multi-core phase reorder/clock wrap or segment splice)"
        if strict_non_monotonic:
            reason_failures.append(msg + " [strict_non_monotonic=True]")
        else:
            partial_reasons.append(msg)

    has_unverified_hashes = False
    unfilled_count = 0
    for a_row, meta_row in zip(entries, checked_files_meta):
        st = meta_row.get("sha256_status")
        if st != "verified_match":
            has_unverified_hashes = True
            if a_row.get("sha256_raw") is None or _is_placeholder_hash(a_row.get("sha256_raw")):
                unfilled_count += 1

    if has_unverified_hashes or used_manifest_source == "none":
        partial_reasons.append(
            f"Hash provenance coverage partial: {unfilled_count} listed file(s) have no filled expected SHA-256 "
            f"and {used_manifest_source} expected-manifest source; counts reflect locally streamed data, not external hash-pinned pre-capture commitments."
        )

    if reason_failures:
        status = "verification_failed"
        ok_flag = False
        confidence_label = "high_failure_specificity"
    elif partial_reasons:
        status = "verified_partial_stream"
        ok_flag = True
        confidence_label = "medium_coverage_bounded_by_listed_assumptions"
    else:
        status = "verified_complete_manifest"
        ok_flag = True
        confidence_label = "high_for_pulled_manifest_artifact_integrity_and_stream_counts"

    all_reasons = list(reason_failures) + (partial_reasons if status == "verified_partial_stream" else (list(partial_reasons) if unfilled_count == len(checked_files_meta) and not checked_files_meta else []))
    if status == "verified_complete_manifest" and not all_reasons:
        all_reasons = [
            "All listed files were present, non-empty, SHA-256 verified against supplied concrete expected hashes"
            + (" and byte-length verified where declared" if all(m.get("expected_size_bytes") is not None for m in checked_files_meta) else "")
            + f". Parsed primary trace units = {primary_event_units}. Coverage claims stay bounded to this captured window and filter set."
        ]

    zero_hit_syms = [s for s in exp_symbols if counts.symbol_hits[s] == 0]
    zero_hit_provs = [p for p in exp_providers if counts.provider_hits[p] == 0]
    unverified_items: list[str] = []
    for mr in checked_files_meta:
        if mr.get("sha256_status") != "verified_match":
            unverified_items.append(f"Hash provenance unverified for {mr['path']} ({mr.get('sha256_status', 'missing/unreadable')})")
    if used_manifest_source == "none":
        unverified_items.append("No expected-hash manifest used; files discovered on disk are inventoried and stream-counted, but not bound to external pre-pull hashes.")
    if zero_hit_syms:
        unverified_items.append(f"Expected symbols with 0 line hits inside verified/readable streams: {zero_hit_syms} — negative coverage bounded ONLY to these streams and window length, NOT proof the program never calls them (they may run outside trace window, filter out, JIT/dynamic-module differ, or live in accounts whose ends were dropped).")
    if zero_hit_provs:
        unverified_items.append(f"Expected ETW providers with 0 matched provider rows: {zero_hit_provs} — verify provider events exist/active on this build via logman before generalizing.")

    evidence_labels = {
        "integrity": ("proven_against_supplied_manifest" if used_manifest_source != "none" and not has_unverified_hashes and not reason_failures else ("observed_mismatch_or_missing_present_on_disk" if reason_failures else "observed_hashes_without_external_expected_commit")),
        "stream_counts": ("proven_for_every_counted_line_row_or_XML_Event_closure" if primary_event_units > 0 else "absent_zero_events_observed"),
        "timing_or_perfpertubation_effect": "untested_offline_plan_and_verifier_never_measured_guest_rdtsc_contribution",
    }

    report: dict[str, Any] = {
        "ok": ok_flag,
        "status": status,
        "tool": "ReSyscallTrace.py",
        "schema_version": SCHEMA_VERSION,
        "confidence": confidence_label,
        "confidence_labels": evidence_labels,
        "artifact_dir": str(base_dir),
        "manifest_info": {
            "provided_or_auto_loaded": used_manifest_source != "none",
            "source": used_manifest_source,
            "manifest_file_path": str(manifest_file_path) if manifest_file_path else None,
            "expected_manifest_rows": len(entries),
            "rows_with_concrete_expected_sha256": sum(1 for it in entries if it.get("has_concrete_sha")),
            "unfilled_placeholder_or_path_only_rows": unfilled_count,
        },
        "reasons": all_reasons,
        "hard_failures": reason_failures,
        "partial_reasons": partial_reasons,
        "unverified": unverified_items,
        "coverage": {
            "files_listed_total": len(checked_files_meta),
            "files_existing_non_empty": sum(1 for r in checked_files_meta if r.get("exists") and not r.get("empty_zero_byte")),
            "binary_etl_files_present_and_hashed": binary_etls,
            "binary_etl_event_count_note": "Raw .etl files are binary Windows trace containers; verifier hashes/sizes them and NEVER fabricates text line counts from raw bytes. Only parsed CSV/XML/text files yield event counts.",
            "primary_event_units": primary_event_units,
            "primary_event_units_definition": primary_source,
            "structured_csv_data_rows": counts.csv_data_rows_total,
            "structured_xml_event_elements": counts.xml_event_elems_total,
            "kd_MRED_HIT_log_lines_total": counts.mred_hit_lines_total,
            "text_trace_event_units_sum_unweighted": counts.text_trace_event_units_total,
            "total_lines_or_rows_streamed": counts.text_lines_total,
        },
        "expected_symbols_filter": exp_symbols,
        "results_by_expected_symbol": {
            s: {"hits": counts.symbol_hits[s], "observed_in_parsed_streams": counts.symbol_hits[s] > 0}
            for s in exp_symbols
        },
        "expected_providers_filter": exp_providers,
        "results_by_expected_provider": {
            p: {"hits": counts.provider_hits[p], "observed_in_parsed_streams": counts.provider_hits[p] > 0}
            for p in exp_providers
        },
        # Convenient flat alias maps matching common tests / callers
        "matched_symbols": counts.symbol_hits,
        "expected_symbol_hit_counts": counts.symbol_hits,
        "matched_providers": counts.provider_hits,
        "timestamp_diagnostics": {
            "parseable_timestamps_seen": counts.ts_values,
            "unparsable_timestamp_values": counts.ts_unparsable,
            "backward_monotonic_steps": counts.ts_regressions,
            "equal_timestamp_pairs": counts.ts_equal_pairs,
            "strict_non_monotonic_mode": strict_non_monotonic,
            "note": "Coefficient clock units (ETW cycles vs ms) and CPU skew can create small cross-core regressions; equal timestamps are NOT counted as non-monotonic.",
        },
        "truncation_and_tail_checks": {
            "loss_or_truncation_phrases": counts.truncation_markers,
            "unterminated_last_line_files": counts.unterminated_last_line_files,
            "kd_logs_missing_clean_stop_marker": counts.missing_kd_clean_stop_marker_files,
            "stream_parse_errors": counts.parse_errors,
        },
        "files": checked_files_meta,
        "per_text_file_parse": counts.per_text_file,
        "negative_coverage_and_explicit_non_claims": [
            "An empty output and a zero-byte file never yield positive syscall events.",
            "A file whose SHA-256 mismatches expected manifest SHA-256 is NEVER considered verified content even if line hits were recorded for diagnostic detail.",
            "Counts are line/row/element evidence counts from local pulled exports; they do not replace system-wide OS syscall call-pages tables or prove server-side/remote behavior.",
        ] + [f"Zero hits observed for expected symbol '{s}' within verified/readable lines only." for s in zero_hit_syms],
    }
    return report


# ---------------------------------------------------------------------------
# Self-test (pure offline checks in memory and temp dir)
# ---------------------------------------------------------------------------


def run_self_test() -> dict[str, Any]:
    checks_total = 0
    failures_list: list[str] = []

    def expect(label: str, cond: bool) -> None:
        nonlocal checks_total
        checks_total += 1
        if not cond:
            failures_list.append(label)

    for mode, extra in [
        ("etw-wpr", {"wpr_profiles": ["CPU", "FileIO"]}),
        ("etw-logman", {"providers": [ETW_PROVIDER_GROUPS["process_thread_image"]["provider"]]}),
        ("kd-breakpoints", {"symbols": ["nt!NtCreateFile", "nt!NtReadFile"]}),
    ]:
        p = build_syscall_trace_plan(
            mode=mode,
            experiment_id="st-001",
            target_description="self-test label",
            vm_name="RE-Win11-Lab",
            duration_s=20,
            **extra,
        )
        expect(f"{mode}_lease", p["lease_resource"] == "vm:RE-Win11-Lab")
        expect(f"{mode}_scripts", bool(p["guest_start_script_text"] and p["guest_verify_script_text"] and p["guest_stop_and_collect_script_text"]))
        expect(f"{mode}_risk", p["timing_perturbation_risk"] in ("low", "medium", "high"))
        expect(f"{mode}_rollback_nonempty", len(p["rollback_steps"]) >= 7 and len(p["stop_conditions"]) >= 4)
        expect(f"{mode}_manifest_template", p["artifact_sha256_manifest_template"]["files"])
        joined_all = p["guest_start_script_text"] + p["guest_stop_and_collect_script_text"]
        expect(f"{mode}_no_host_execution_substfriend", "subprocess" not in joined_all)

    refusal_cases = [
        (lambda: build_syscall_trace_plan(mode="kd-breakpoints", experiment_id="e1", target_description="t", symbols=[]), "kd_empty_symbol_set"),
        (lambda: build_syscall_trace_plan(mode="kd-breakpoints", experiment_id="e1", target_description="t", symbols=["nt!NtReadFile; g"]), "unsafe_symbol_syntax"),
        (lambda: build_syscall_trace_plan(mode="kd-breakpoints", experiment_id="e1", target_description="t", symbols=["nt!KiSystemCall64"]), "kisyscall_wide_refused"),
        (lambda: build_syscall_trace_plan(mode="kd-breakpoints", experiment_id="e1", target_description="t", symbols=["nt!*"]), "broad_trace_requires_allow_broad"),
        (lambda: build_syscall_trace_plan(mode="kd-breakpoints", experiment_id="bad; id", target_description="t", symbols=["nt!NtReadFile"]), "unsafe_experiment_id"),
        (lambda: build_syscall_trace_plan(mode="etw-logman", experiment_id="e1", target_description="t", duration_s=7200), "duration_above_safe_max"),
        (lambda: build_syscall_trace_plan(mode="etw-logman", experiment_id="e1", target_description="t", duration_s=86401, allow_long_duration=True), "duration_above_hard_ceiling"),
        (lambda: build_syscall_trace_plan(mode="etw-logman", experiment_id="e1", target_description="t", guest_output_dir="C:\\temp\\traces"), "unsafe_output_path"),
    ]
    for call, want_reason in refusal_cases:
        got_reason = None
        refused_clean = False
        try:
            call()
        except SafetyGateError as e:
            refused_clean = True
            got_reason = e.reason
        expect(f"refuse_{want_reason}", refused_clean and got_reason == want_reason)

    p_wide = build_syscall_trace_plan(
        mode="kd-breakpoints", experiment_id="w1", target_description="t",
        symbols=["nt!KiSystemCall64Shadow"], allow_kisyscall_wide=True,
    )
    expect("wide_flag_sets_high_risk", p_wide["timing_perturbation_risk"] == "high")

    with tempfile.TemporaryDirectory(prefix="rsst_selftest_") as tmp:
        td = Path(tmp)
        kd_log = td / "kd_session.log"
        kd_log.write_text(
            "some kd banner without hits yet\n"
            "MRED_HIT symbol=nt!NtCreateFile tid=0x1 pid=0x2 rip=0x10 time=10\n"
            "MRED_HIT symbol=nt!NtCreateFile tid=0x2 pid=0x2 rip=0x10 time=20\n"
            "MRED_HIT symbol=nt!NtReadFile tid=0x3 pid=0x2 rip=0x20 time=30\n"
            "MRED_KD_BREAKPOINTS_CLEARED\n"
            f".echo {KD_COMPLETE_MARKER}\n{KD_COMPLETE_MARKER}\n",
            encoding="utf-8",
        )
        actual_sha, actual_bytes = sha256_file_stream(kd_log)
        manifest_good = {"algorithm": "SHA-256", "files": [{"path": "kd_session.log", "sha256": actual_sha, "size_bytes": actual_bytes, "required": True}]}
        r_good = verify_trace_artifacts(td, manifest=manifest_good, expected_symbols=["nt!NtCreateFile", "nt!NtReadFile", "nt!NtClose"])
        expect("verify_real_kd_complete", r_good["status"] == "verified_complete_manifest")
        expect("verify_real_kd_symbol_counts", r_good["matched_symbols"] == {"nt!NtCreateFile": 2, "nt!NtReadFile": 1, "nt!NtClose": 0})

        imm_good = dict(manifest_good)
        imm_good["files"] = [{"path": "kd_session.log", "sha256": "f" * 64, "size_bytes": actual_bytes, "required": True}]
        r_mism = verify_trace_artifacts(td, manifest=imm_good, expected_symbols=["nt!NtCreateFile"])
        expect("verify_mismatch_fails", r_mism["status"] == "verification_failed")

        r_missing = verify_trace_artifacts(td, manifest={"files": [{"path": "not_found.log", "sha256": "a" * 64, "required": True}]}, expected_symbols=["nt!NtReadFile"])
        expect("verify_missing_zero_hits", r_missing["status"] == "verification_failed" and r_missing["matched_symbols"]["nt!NtReadFile"] == 0)

    _run_extended_self_test_checks(expect)
    passed_count = checks_total - len(failures_list)
    return {
        "status": "pass" if not failures_list else "fail",
        "tool": "ReSyscallTrace.py",
        "count": checks_total,
        "passed": passed_count,
        "failed": len(failures_list),
        "failed_checks": failures_list,
    }


# ---------------------------------------------------------------------------
# CLI (structured JSON on every error; never tracebacks)
# ---------------------------------------------------------------------------


class JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        print(json.dumps({"ok": False, "status": "error", "reason": "invalid_cli_arguments", "message": message, "rejected": True}, ensure_ascii=False))
        raise SystemExit(2)


def _duration_int(text: str) -> int:
    try:
        return int(text, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"--duration-s accepts integer seconds, got {text!r}") from exc


def build_arg_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(
        prog="ReSyscallTrace.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap = parser
    ap.add_argument("--self-test", action="store_true", help="Run deterministic pure self-tests in memory and temporary directory; print JSON summary.")
    sub = ap.add_subparsers(dest="subcommand", required=False)

    p = sub.add_parser("plan", help="Generate dry-run syscall trace experiment plan JSON (never touches a VM)", formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--mode", required=True, choices=["etw-wpr", "etw-logman", "kd-breakpoints", "wpr", "logman", "kd", "procmon", "ttd", "hyperdbg-syscall", "hyperdbg"], help="Trace mode: etw-wpr, etw-logman, kd-breakpoints, or extended offline-planned modes procmon, ttd, hyperdbg-syscall (aliases procmon/ttd/hyperdbg/hyperdbg-syscall plus existing wpr/logman/kd shortcuts).")
    p.add_argument("--experiment-id", required=True, help="Safe experiment id matching [A-Za-z0-9][A-Za-z0-9_.-]{0,63} (used in session/file names under C:\\lab\\traces\\<id>).")
    p.add_argument("--target", "--target-description", dest="target_description", required=True, help="Non-secret local operator-supplied target description label.")
    p.add_argument("--vm-name", default="RE-Win11-Lab", help="VM name; single-operator lease resource becomes vm:<vm_name> (default: RE-Win11-Lab).")
    p.add_argument("--duration-s", type=_duration_int, default=DEFAULT_DURATION_S, help=f"Bounded duration seconds in {MIN_DURATION_S}..{MAX_DURATION_S} (default {DEFAULT_DURATION_S}; >{MAX_DURATION_S} needs --allow-long-duration; hard ceiling {HARD_MAX_DURATION_S}s).")
    p.add_argument("--symbols", action="append", default=None, help="For kd-breakpoints: explicit qualified symbol(s) matching ^[A-Za-z0-9_]+![A-Za-z0-9_?$@]+$ (repeat flag or comma-separate, e.g. nt!NtCreateFile,nt!NtReadFile).")
    p.add_argument("--providers", action="append", default=None, help="For etw-logman: explicit ETW provider names or GUIDs to include (repeat or comma-separate).")
    p.add_argument("--etw-groups", action="append", default=None, help="For etw-logman: named provider categories (default all: process_thread_image,file,registry,network).")
    p.add_argument("--wpr-profiles", action="append", default=None, help=f"For etw-wpr: WPR built-in profile names passed via multiple -start (default: {','.join(DEFAULT_WPR_PROFILES)}; availability depends on guest WPT).")
    p.add_argument("--process-name", default=None, help="Target process image name label used for baseline TargetPids markers (validated [A-Za-z0-9_.-]).")
    p.add_argument("--guest-output-dir", default=None, help=f"Guest output directory under <Drive>:\\lab\\... (default C:\\lab\\traces\\<experiment_id>); strict path grammar.")
    p.add_argument("--kd-log-path", default=None, help="Explicit path inside kd `.logopen` (default C:\\lab\\traces\\<id>\\kd_<id>.log; note host kd.exe writes on host disk).")
    p.add_argument("--lease-owner", default="mini-red-operator", help="Unique operator/agent lease owner string used in generated to-be-executed lease commands.")
    p.add_argument("--case", dest="case_name", default="vm-lab", help="Case id/name passed to re_memory.py --case in lease commands (default vm-lab).")
    p.add_argument("--export-format", choices=["csv", "xml"], default="csv", help="Format for tracerpt ETL conversion during guest stop-and-collect (default csv).")
    p.add_argument("--allow-broad", action="store_true", help="Override broad-scope refusals on non-blanket prefixes (wildcards like nt!Ki* allowed -> bm, risk high) or provider wildcard '*'. Blanket module!* is ALWAYS refused.")
    p.add_argument("--allow-large-set", action="store_true", help=f"Permit more than {DEFAULT_KD_SYMBOL_CAP} explicit kd symbols (up to hard cap {HARD_KD_SYMBOL_CAP}).")
    p.add_argument("--allow-kisyscall-wide", action="store_true", help="Permit KiSystemCall64 / KiSystemCall64Shadow breakpoints; sets timing_perturbation_risk=high and emits strong rdtsc warnings.")
    p.add_argument("--allow-long-duration", action="store_true", help=f"Permit duration_s > {MAX_DURATION_S} up to hard ceiling {HARD_MAX_DURATION_S}s.")
    p.add_argument("--out", type=str, default=None, help="Optional local host path to write plan JSON file (stdout always prints plan JSON).")
    p.add_argument("--write-scripts", type=str, default=None, help="Optional existing host directory to write the generated script texts (.ps1, .kd) as text files only (never executes).")
    _add_extended_plan_cli_flags(p)

    v = sub.add_parser("verify", help="Offline streaming verifier of already-pulled trace files and optional expected hash manifest.")
    v.add_argument("--artifact-dir", default=None, help="Host directory containing pulled trace artifacts (or if --manifest is omitted and no manifest_sha256.json exists, discover trace files locally).")
    v.add_argument("--manifest", default=None, help="JSON expected-hash manifest file path, or inline JSON dict string ({'files':[...]} or {filename: sha256}). If omitted and manifest_sha256.json is in artifact-dir, uses it automatically.")
    v.add_argument("--expected-symbols", action="append", default=None, help="Symbol substrings to count in streamed lines/rows (repeat or comma-separate, e.g. nt!NtCreateFile,nt!NtReadFile).")
    v.add_argument("--expected-providers", action="append", default=None, help="ETW provider names to count (repeat or comma-separate).")
    v.add_argument("--manifest-out", default=None, help="Write deterministic verification JSON report to this path as well as stdout.")
    _add_extended_verify_cli_flags(v)

    ap.add_argument("--only-subcommand-help", action="store_true", help=argparse.SUPPRESS)
    return ap


def _write_text_scripts(out_dir_text: str, plan: dict[str, Any]) -> list[str]:
    dest = Path(out_dir_text)
    dest.mkdir(parents=True, exist_ok=True)
    files_to_write = {
        "guest_start.ps1": plan["guest_start_script_text"],
        "guest_verify.ps1": plan["guest_verify_script_text"],
        "guest_stop_and_collect.ps1": plan["guest_stop_and_collect_script_text"],
        "artifact_sha256_manifest_template.json": json.dumps(plan["artifact_sha256_manifest_template"], indent=2, ensure_ascii=False) + "\n",
    }
    if plan["guest_bounded_run_script_text"] and not plan["guest_bounded_run_script_text"].startswith("N/A"):
        files_to_write["guest_bounded_run.ps1"] = plan["guest_bounded_run_script_text"]
    if plan["kd_breakpoint_script_text"] and str(plan.get("mode", "")).lower() not in EXTENDED_TRACE_MODES:
        files_to_write["kd_start_breakpoints.txt"] = plan["kd_breakpoint_script_text"]
        files_to_write["kd_stop_clear_and_detach.txt"] = plan["kd_stop_script_text"]
    if plan.get("guest_cleanup_after_pull_script_text"):
        files_to_write["guest_cleanup_after_pull.ps1"] = plan["guest_cleanup_after_pull_script_text"]
    for extra_script_file_key, extra_script_file_text in (plan.get("extra_script_files") or {}).items():
        validate_ext_extra_script_name(extra_script_file_key)
        if not isinstance(extra_script_file_text, str) or not extra_script_file_text.strip():
            raise ValueError(f"extra_script_files entry {extra_script_file_key!r} must be non-empty text")
        files_to_write[extra_script_file_key] = extra_script_file_text
    written: list[str] = []
    for name, text in files_to_write.items():
        target = dest / name
        target.write_text(text, encoding="utf-8")
        written.append(str(target))
    return written


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_arg_parser()
    args = parser.parse_args(raw_argv)

    if getattr(args, "self_test", False):
        result = run_self_test()
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["status"] == "pass" else 1

    subcommand = args.subcommand
    if subcommand == "plan":
        try:
            plan = build_syscall_trace_plan(
                mode=args.mode,
                experiment_id=args.experiment_id,
                target_description=args.target_description,
                vm_name=args.vm_name,
                duration_s=args.duration_s,
                symbols=args.symbols,
                providers=args.providers,
                etw_groups=args.etw_groups,
                wpr_profiles=args.wpr_profiles,
                process_name=args.process_name,
                guest_output_dir=args.guest_output_dir,
                lease_owner=args.lease_owner,
                case_name=args.case_name,
                export_format=args.export_format,
                kd_log_path=args.kd_log_path,
                allow_broad=args.allow_broad,
                allow_large_set=args.allow_large_set,
                allow_kisyscall_wide=args.allow_kisyscall_wide,
                allow_long_duration=args.allow_long_duration,
                extra_options=_collect_extended_plan_cli_extra_options(args),
            )
        except SafetyGateError as exc:
            print(json.dumps(exc.to_dict(), indent=2, ensure_ascii=False))
            return 2
        output_payload = dict(plan)
        if args.write_scripts:
            try:
                written_list = _write_text_scripts(args.write_scripts, plan)
            except (OSError, ValueError) as exc:
                print(json.dumps({"ok": False, "status": "error", "reason": "write_scripts_failed", "message": f"--write-scripts failed on local path: {exc}"}, indent=2, ensure_ascii=False))
                return 2
            output_payload["written_script_files_on_host"] = written_list
        json_text = json.dumps(output_payload, indent=2, ensure_ascii=False)
        if args.out:
            try:
                out_path = Path(args.out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json_text + "\n", encoding="utf-8")
            except OSError as exc:
                print(json.dumps({"ok": False, "status": "error", "reason": "write_out_failed", "message": f"--out failed on local path: {exc}"}, indent=2, ensure_ascii=False))
                return 2
        print(json_text)
        return 0

    if subcommand == "verify":
        try:
            report = verify_extended_trace_artifacts(
                artifact_dir=args.artifact_dir,
                manifest=args.manifest,
                expected_symbols=args.expected_symbols,
                expected_providers=args.expected_providers,
                strict_non_monotonic=bool(getattr(args, "strict_non_monotonic", False)),
                mode=getattr(args, "mode", "auto"),
                process_filter=getattr(args, "process_filter", None),
                path_filter=getattr(args, "path_filter", None),
                max_buckets=getattr(args, "max_buckets", 64),
            )
        except SafetyGateError as exc:
            print(json.dumps(exc.to_dict(), indent=2, ensure_ascii=False))
            return 2
        except (OSError, ValueError, csv.Error) as exc:
            print(json.dumps({"ok": False, "status": "error", "error": str(exc), "message": str(exc), "reason": "verify_input_error", "rejected": True}, indent=2, ensure_ascii=False))
            return 2
        report_text = json.dumps(report, indent=2, ensure_ascii=False)
        if args.manifest_out:
            try:
                mout = Path(args.manifest_out)
                mout.parent.mkdir(parents=True, exist_ok=True)
                mout.write_text(report_text + "\n", encoding="utf-8")
            except OSError as exc:
                print(json.dumps({"ok": False, "status": "error", "reason": "manifest_out_write_failed", "message": f"failed to write --manifest-out {args.manifest_out}: {exc}"}, indent=2, ensure_ascii=False))
                return 2
        print(report_text)
        return 1 if report["status"] == "verification_failed" else 0

    # No subcommand supplied: print help to stdout if interactive and return clear usage exit code 2.
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
