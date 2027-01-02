#!/usr/bin/env python3
"""Offline reversible hypervisor lab planner and capability manifest generator (stdlib-only).

PURITY & SCOPE CONTRACT
- NEVER imports or calls ``subprocess`` and NEVER runs PowerShell, Hyper-V, bcdedit, msinfo32,
  driver loaders, or any VM tool. All subcommands produce JSON plans/manifests or refusals.
- Custom VT-x hypervisor (HyperDbg-style / research VMM) manifests carry explicit maturity tag:
  ``planning_only_requires_manual_lab_validation``. Mini Red supplies the reversible lease, checkpoint,
  preflight, hash-verified upload, bounded observation, unload-before-restore, and lease-release
  contract — NOT an out-of-the-box tested turnkey HyperDbg install/load stack.

SUBCOMMANDS (all print JSON; refusals exit 2 with structured JSON and write NO partial manifests)
  capabilities          Supported vs planning-only vs never-turnkey-supported capability matrix.
  plan-hyperv-config    Hyper-V VM configuration dry-run plan (Get-VM / Get-VMProcessor / Get-VMSecurity
                        pre-state capture, Checkpoint-VM, Set-VM* apply, rollback, state verification).
  plan-custom-vmm       Custom VT-x hypervisor nested guest manifest with strict 9-stage order,
                        lease-first, unload-before-checkpoint-restore, lease release last in `finally`.
  refuse-hvix64         Explicit structured refusal (exit 2) with hvix64/hvax64 closed-source explanation
                        and safe alternatives (root-partition WinDbg, hypervisor ETW, nested VT-x custom VMM).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
CUSTOM_VMM_MATURITY = "planning_only_requires_manual_lab_validation"
CUSTOM_VMM_CAPABILITY_KEY = "custom_vtx_hypervisor_planning_only_not_turnkey_tested"

SUPPORTED_CAPABILITY_KEYS = (
    "hyperv_vm_config_and_snapshot",
    "guest_kernel_debug_nt_symbols",
    "custom_vtx_hypervisor_planning_only_not_turnkey_tested",
    "vmware_windbg_ttd_frida_via_mcp_if_vmware_guest_configured",
    "hyperv_mcp_tools",
)

NOT_SUPPORTED_CAPABILITY_KEYS = (
    "microsoft_hvix64_source_modification",
    "in_guest_hooking_hvix64_directly",
    "automatic_hyperdbg_install_load_out_of_the_box",
)

VM_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_. -]{0,63}$")
CHECKPOINT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_. -]{0,127}$")
OWNER_RE = re.compile(r"^[A-Za-z0-9_.:@/\\-]{1,128}$")
CASE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
SAFE_GUEST_PATH_RE = re.compile(r"^[A-Za-z]:\\lab\\[A-Za-z0-9_.-]+(?:\\[A-Za-z0-9_.-]+)*$")
SAFE_ARTIFACT_BASENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,120}$")

ALLOWED_TEMPLATE_PLACEHOLDERS = frozenset({"artifact_guest_path", "guest_dir"})
FORBIDDEN_SUBSTRINGS_IN_TEMPLATES = (";", "&", "|", "`", "$(", "$", ">", "<", "\r", "\n", "\x00", "'", '"')

HVIX64_REFUSAL_TEXT = (
    "Microsoft Hyper-V hypervisor binaries (hvix64.exe on Intel VT-x / hvax64.exe on AMD-V) are closed-source, "
    "signed Microsoft system components. Mini Red has neither hvix64/hvax64 source code nor any supported way "
    "to rebuild Microsoft Hyper-V from source, and patching or breaking hvix64 binary integrity invalidates "
    "Microsoft signature checks, violates hypervisor trust boundaries, and cannot be cleanly performed from "
    "inside a Hyper-V guest OS."
)

SAFE_HVIX64_ALTERNATIVES: list[dict[str, str]] = [
    {
        "id": "root_partition_windbg_supported_hypervisor_debug",
        "description": (
            "Use WinDbg / kd from an elevated debug/development environment using Microsoft's supported hypervisor "
            "debugging topology (hvdebug / KDNET hypervisor debugging configuration where supported and permitted "
            "by Secure Boot/HVCI policy) plus Hyper-V debug extensions (`!hv*` when available) to observe hypervisor "
            "internals without editing or rebuilding closed-source hvix64/hvax64 code."
        ),
    },
    {
        "id": "documented_hypervisor_etw_trace_not_code_patch",
        "description": (
            "Record Microsoft's official hypervisor ETW providers (e.g. Microsoft-Windows-Hyper-V-Hypervisor and related "
            "Hyper-V root/partition tracing providers or WPR Hypervisor/Virtualization profiles) with bounded providers/filters "
            "and export via tracerpt. No hypervisor binary patch; clean reversible cleanup via logman/wpr stop and lease release."
        ),
    },
    {
        "id": "dedicated_nested_vtx_custom_research_vmm",
        "description": (
            "Run a research custom VMM that you control (a minimal VT-x hypervisor you write/build, or a research HyperDbg build) "
            "INSIDE a dedicated guest with nested virtualization (ExposeVirtualizationExtensions) on a dedicated hypervisor host "
            "or bare-metal test box. Use `ReHypervisorLab.py plan-custom-vmm` for the lease/checkpoint/preflight/hash/upload/stop/"
            "unload/restore/finally manifest scaffolding once you have your own build and tested load/unload commands."
        ),
    },
    {
        "id": "qemu_software_emulation_or_bare_metal_lab_board",
        "description": (
            "For below-ring-0 instrumentation without touching Microsoft Hyper-V: use QEMU (TCG or carefully documented "
            "KVM/VMX nested environments with CPUID/timing caveats recorded; QEMU monitor / trace plugins) on a non-Microsoft-hv "
            "stack, or use dedicated bare-metal hardware with a hardware/kernel debugger."
        ),
    },
]

HYPERV_CONFIG_CAVEATS = (
    "Commands above are dry-run strings only: ReHypervisorLab.py never executes PowerShell or Hyper-V cmdlets.",
    "Hyper-V VMSwitch/VMCX hardware settings across checkpoint restore can differ from pure disk restore; re-verify vCPUs, memory and ExposeVirtualizationExtensions via pre-change XML comparison after rollback.",
    "Changing vCPU count, Startup memory and nested VT-x exposure typically requires VM Off; pre-flight state capture and stop steps are separate explicit operator actions.",
)


class LabPlanError(ValueError):
    """Deterministic planning refusal carrying exit code 2 and structured JSON reason."""

    def __init__(self, reason: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.details = details or {}

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "ok": False,
            "status": "error",
            "tool": "ReHypervisorLab.py",
            "error": self.message,
            "message": self.message,
            "reason": self.reason,
            "rejected": True,
            "refused": True,
            "exit_code": 2,
            "details": self.details,
        }


def ps_literal(value: str) -> str:
    """Build safe PowerShell single-quoted string literal (PowerShell escapes apostrophe by doubling)."""
    if not isinstance(value, str) or "\x00" in value:
        raise LabPlanError("powershell_string_invalid", "PowerShell literal input must be a string without NUL")
    return "'" + value.replace("'", "''") + "'"


def sha256_file(path: Path) -> tuple[str, int]:
    """Compute SHA-256 and byte length via bounded 1 MiB reads on a local host file."""
    hasher = hashlib.sha256()
    total = 0
    with open(path, "rb", buffering=1024 * 1024) as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
    return hasher.hexdigest(), total


def validate_vm_name(vm_name: str) -> str:
    if not isinstance(vm_name, str) or not VM_NAME_RE.fullmatch(vm_name) or ".." in vm_name:
        raise LabPlanError("invalid_vm_name", f"vm_name must match {VM_NAME_RE.pattern} and contain no '..'")
    return vm_name


def validate_owner_id(owner: str, field_name: str = "lease_owner", pattern: re.Pattern[str] = OWNER_RE) -> str:
    if not isinstance(owner, str) or not pattern.fullmatch(owner):
        raise LabPlanError(f"missing_or_invalid_{field_name}", f"{field_name} is required and must match {pattern.pattern} (got {owner!r})")
    return owner


def validate_snapshot_name(name: str, field_name: str = "checkpoint_name") -> str:
    if not isinstance(name, str) or not CHECKPOINT_NAME_RE.fullmatch(name) or ".." in name:
        raise LabPlanError(f"invalid_{field_name}", f"{field_name} is required and must match {CHECKPOINT_NAME_RE.pattern} (no leading/trailing traversal, no quotes or metacharacters)")
    for ch in ("'", '"', "|", ";", "`", "$"):
        if ch in name:
            raise LabPlanError(f"invalid_{field_name}", f"{field_name} cannot contain {ch!r} (quote/metacharacter/property-enclosure hazard)")
    if name.endswith(" ") or name.endswith("."):
        raise LabPlanError(f"invalid_{field_name}", f"{field_name} cannot end with space or dot")
    return name


def validate_guest_lab_dir(path: str, field_name: str = "guest_dir") -> str:
    if not isinstance(path, str) or not SAFE_GUEST_PATH_RE.fullmatch(path):
        raise LabPlanError(f"invalid_{field_name}", f"{field_name} must live under <Drive>:\\lab\\ with [A-Za-z0-9_.-] per segment (no spaces, quotes, wildcards, or '..')")
    clean = path.rstrip("\\")
    rel = clean.split(":\\", 1)[1]
    if not rel.lower().startswith("lab\\") or len(rel.split("\\")) < 2:
        raise LabPlanError(f"invalid_{field_name}", f"{field_name} must be a subdirectory below <Drive>:\\lab (e.g. C:\\lab\\mred-vmm), got {path}")
    for seg in rel.split("\\"):
        if seg in (".", "..") or seg.endswith("."):
            raise LabPlanError(f"invalid_{field_name}", f"{field_name} contains traversal/reserved segment {seg!r}")
    return clean


def validate_stop_condition_text(text: str) -> str:
    if not isinstance(text, str) or not text.strip():
        raise LabPlanError("missing_stop_condition", "stop_condition is required and must be non-empty human-readable text describing the observation stop condition")
    if len(text) > 500 or any(ord(ch) < 32 for ch in text):
        raise LabPlanError("invalid_stop_condition", "stop_condition must be <=500 printable characters with no control characters (it is recorded as a label and NEVER executed as shell)")
    return text.strip()


# ---------------------------------------------------------------------------
# Command template validation and literal resolution
# ---------------------------------------------------------------------------


def validate_command_template(template: str, field_label: str) -> str:
    if template is None or not isinstance(template, str) or not template.strip():
        shown_label = "unload_command" if "unload" in field_label else field_label
        raise LabPlanError(f"missing_or_empty_{field_label}", f"{shown_label} (command template) is required and must be non-empty")
    if len(template) > 2048:
        raise LabPlanError(f"{field_label}_too_long", f"{field_label} exceeds 2048 character limit")

    for bad in FORBIDDEN_SUBSTRINGS_IN_TEMPLATES:
        if bad in template:
            raise LabPlanError(
                f"shell_metacharacter_in_{field_label}",
                f"{field_label} template contains forbidden shell chaining/substitution/escape/redirection/quote token {bad!r}. "
                "Rejected: ';', '&' or '&&', '|', backtick command substitution, '$' or '$(' substitution, '<'/'>' redirection, "
                "single/double quotes, newlines, and NUL. Allowed literal placeholders are only {artifact_guest_path} and {guest_dir}.",
                {"field": field_label, "forbidden": bad},
            )

    if template.count("{") != template.count("}"):
        raise LabPlanError(f"unbalanced_braces_in_{field_label}", f"{field_label} has unbalanced '{{' / '}}' braces")

    spans: list[tuple[int, int]] = []
    for m in re.finditer(r"\{([^{}]*)\}", template):
        inner = m.group(1)
        if inner not in ALLOWED_TEMPLATE_PLACEHOLDERS:
            raise LabPlanError(
                f"disallowed_placeholder_in_{field_label}",
                f"{field_label} contains disallowed placeholder {{{inner}}}; ONLY {{artifact_guest_path}} and {{guest_dir}} are permitted.",
            )
        spans.append((m.start(), m.end()))

    cursor = 0
    chunks: list[str] = []
    for s_pos, e_pos in spans:
        chunks.append(template[cursor:s_pos])
        cursor = e_pos
    chunks.append(template[cursor:])
    remainder = "".join(chunks)
    if "{" in remainder or "}" in remainder:
        raise LabPlanError(f"nested_or_malformed_braces_in_{field_label}", f"{field_label} contains malformed/nested braces outside placeholders")

    # Token-level visibility check: forbid tabs and multiline tokens even after placeholder substitution.
    for tok in template.split():
        for non_plain in ("\t", "\v", "\f"):
            if non_plain in tok:
                raise LabPlanError("control_blank_in_template_token", f"{field_label} token {tok!r} contains non-space whitespace control character")
    return template


def _assert_resolved_plain_tokens(resolved_str: str, label: str) -> None:
    for tok in resolved_str.split():
        for bad in FORBIDDEN_SUBSTRINGS_IN_TEMPLATES:
            if bad in tok:
                raise LabPlanError(f"resolved_template_metachar_edge", f"{label} token {tok!r} contains forbidden sequence {bad!r}")


def resolve_command_template(template: str, *, artifact_guest_path: str, guest_dir: str) -> str:
    return template.replace("{artifact_guest_path}", artifact_guest_path).replace("{guest_dir}", guest_dir)


# ---------------------------------------------------------------------------
# === BEGIN MRED ANTI-FINGERPRINT AND SOURCE CARD EXTENSION BLOCK ===
# Generated insertable library fragment — self-contained inside ReHypervisorLab namespace (pure stdlib/runtime).

# ==================== BEGIN SEGMENT 01_fp_plan_and_probe.py ====================
# Section 1: maturity constants, CPUID/TLFS helpers, fingerprint audit plan, PS & C source builders.

MATURITY_IMPLEMENTED_PLANNER = "implemented_offline_verified_planner"
MATURITY_LAB_CUSTOM_VMM = "requires_lab_validation_custom_vmm"
MATURITY_CLOSED_HVIX64 = "unsupported_closed_source_hvix64"

MATURITY_LABELS_ORDERED_VALUES = [
    MATURITY_IMPLEMENTED_PLANNER,
    MATURITY_LAB_CUSTOM_VMM,
    MATURITY_CLOSED_HVIX64,
]

MATURITY_LABELS = {
    "hypervisor_fingerprint_audit_planner": MATURITY_IMPLEMENTED_PLANNER,
    "vmware_vmx_config_planner": MATURITY_IMPLEMENTED_PLANNER,
    "custom_vmm_source_and_lifecycle_planner": MATURITY_IMPLEMENTED_PLANNER,
    "custom_vmm_hypervisor_execution_runtime": MATURITY_LAB_CUSTOM_VMM,
    "microsoft_hvix64_hvax64_source_modification_or_in_guest_hooking": MATURITY_CLOSED_HVIX64,
    "microsoft_hvix64_source_modification": MATURITY_CLOSED_HVIX64,
    "all_label_values": list(MATURITY_LABELS_ORDERED_VALUES),
}

_EXT_NEW_SUPPORTED_CAPABILITIES = {
    "hypervisor_fingerprint_audit_offline_planner": {
        "supported": True,
        "mode": "offline_dry_run_planner_and_fixture_verifier_only",
        "capability_maturity": MATURITY_IMPLEMENTED_PLANNER,
        "maturity_label": MATURITY_IMPLEMENTED_PLANNER,
        "details": (
            "Offline guest read-only CIM/registry/PNP script generator, kd rdmsr script strings, MSVC CPUID/TSC C source and compile/run "
            "wrapper generator, plus before/after JSON and kd transcript parsers. Tested offline against synthetic fixtures; never proves "
            "complete stealth and never executes probes on host or VM."
        ),
    },
    "vmware_vmx_fingerprint_config_planner": {
        "supported": True,
        "mode": "offline_dry_run_config_string_planner",
        "capability_maturity": MATURITY_IMPLEMENTED_PLANNER,
        "maturity_label": MATURITY_IMPLEMENTED_PLANNER,
        "details": "Pure string VMware .vmx config line planner with strict token validation, backup/SHA-256 rollback strings and vm:<vm> lease ordering. VMware backend only; does not modify Microsoft hvix64.",
    },
    "custom_vmm_source_patch_build_card_planner": {
        "supported": True,
        "mode": "offline_provenance_build_cmd_dry_run_lifecycle_planner_only",
        "capability_maturity": MATURITY_IMPLEMENTED_PLANNER,
        "planner_maturity_label": MATURITY_IMPLEMENTED_PLANNER,
        "runtime_maturity_label": MATURITY_LAB_CUSTOM_VMM,
        "maturity_label": MATURITY_LAB_CUSTOM_VMM,
        "details": "Hashes source patch and optional built artifacts, verifies git HEAD metadata via file reads only, emits toolchain build strings and strict lease->checkpoint->gated testsigning->upload->load->bounded observation->unload->evidence->checkpoint restore->release lifecycle cards.",
    },
}

FP_HYPERVISOR_ENV_CHOICES = ("hyperv", "vmware", "baremetal_custom_vmm", "unknown")
C_PROBE_KNOWN_LEAVES_TUPLE = (
    0x00000000, 0x00000001, 0x40000000, 0x40000001, 0x40000002, 0x40000003,
    0x40000004, 0x40000005, 0x40000006, 0x40000009, 0x4000000A,
)
EXTENDED_HV_LEAVESCAN_LOW = 0x40000002
EXTENDED_HV_LEAVESCAN_HIGH = 0x4000000A

MICROSOFT_HV_INTERFACE_EAX_HEX = "0x31237648"
KVM_KVM_INTERFACE_EAX_HEX = "0x4b4d564b"
KNOWN_FP_INTERFACE_SIGNATURES = {
    0x31237648: ("Hv#1", "microsoft_hyperv"),
    0x4B4D564B: ("KVMK", "kvm"),
}
KNOWN_FP_VENDOR_SUBSTRINGS = (
    ("microsoft hv", "microsoft_hyperv"),
    ("vmware", "vmware"),
    ("kvmkvmkvm", "kvm"),
    ("kvm", "kvm"),
    ("vboxvboxvbox", "virtualbox"),
    ("virtualbox", "virtualbox"),
    ("xen", "xen"),
    ("tcgtcgtcg", "qemu_tcg"),
    ("qemu", "qemu_tcg"),
)
KD_REQUESTED_MSR_HEX_KEYS = ("40000000", "40000001", "c0000082")

PFP_PNP_MATCH_REGEX = (
    r"(?i)(VMBUS|VMSP|MS_HV|VMWARE|VBOX|VIRTIO|QEMU|BOCHS|XEN|PCI\\VEN_15AD|PCI\\VEN_1AF4|PCI\\VEN_1414)"
)
PFP_DEVICE_CLASSES = ["Display", "Net", "System", "DiskDrive", "SCSIController", "HDC", "Monitor"]
PFP_MAX_PNP_ITEMS = 96

FP_PROBE_TOP_KEYS = (
    "probe_schema", "experiment_id", "generated_utc", "platform_identity", "bios_info",
    "bios_registry", "system_os_cim", "cpu_summary", "baseboard_info", "system_product_info",
    "disk_models", "nic_adapter_strings", "gpu_adapter_strings", "pnp_device_ids",
    "cpuid_c_probe", "probe_errors", "fingerprint_probe_meta", "telemetry_sources",
)
FP_SCHEMA_SIGNAL_KEYS = tuple(
    k for k in FP_PROBE_TOP_KEYS if k not in ("experiment_id", "generated_utc")
)

FP_REFERENCES_VERIFIED_HTTP200 = [
    "https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/feature-discovery",
    "https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/tlfs",
    "https://docs.hyperdbg.org/commands/extension-commands/hide",
    "https://docs.hyperdbg.org/commands/extension-commands/unhide",
    "https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option",
    "https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set",
]


def _build_maturity_labels_dict() -> dict[str, Any]:
    return {
        "planner_and_parser_component": MATURITY_IMPLEMENTED_PLANNER,
        "custom_vmm_runtime_component": MATURITY_LAB_CUSTOM_VMM,
        "closed_source_hvix64_component": MATURITY_CLOSED_HVIX64,
        "supported_keys_note": "Existing supported_by_mini_red and not_supported_as_turnkey keys are intact; new offline planners are additive.",
        "all_label_values": list(MATURITY_LABELS_ORDERED_VALUES),
    }


def _require_int_in_range(value: Any, field_label: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise LabPlanError(f"{field_label}_not_integer", f"{field_label} must be an integer (got {value!r})")
    if value < lo or value > hi:
        raise LabPlanError(f"{field_label}_out_of_range", f"{field_label} must be in [{lo}, {hi}] (got {value})")
    return value


def _validate_case_owner(case_name: str) -> str:
    return validate_owner_id(case_name, "case_name", CASE_NAME_RE)


def _validate_fp_experiment_id(experiment_id: str) -> str:
    if not isinstance(experiment_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", experiment_id) or ".." in experiment_id:
        raise LabPlanError(
            "invalid_experiment_id",
            f"experiment_id must match ^[A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}$ and contain no '..' (got {experiment_id!r})",
        )
    return experiment_id


def parse_u32_reg(value: Any, field_label: str = "uint32_reg") -> int:
    if isinstance(value, bool):
        raise LabPlanError("invalid_uint32_value", f"{field_label} must not be boolean (got {value!r})")
    if isinstance(value, int):
        iv = value
    elif isinstance(value, str):
        s = value.strip()
        if re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", s):
            iv = int(s[2:], 16)
        elif re.fullmatch(r"[0-9]{1,10}", s):
            iv = int(s, 10)
        else:
            raise LabPlanError("invalid_uint32_hex_or_decimal_string", f"{field_label} has invalid hex/decimal token {value!r}")
    else:
        raise LabPlanError("invalid_uint32_type", f"{field_label} has unsupported type {type(value).__name__}")
    if iv < 0 or iv > 0xFFFFFFFF:
        raise LabPlanError("uint32_value_out_of_range", f"{field_label} value {iv} outside 0..0xFFFFFFFF")
    return iv


def assemble_vendor_signature(ebx: int, ecx: int, edx: int) -> str:
    raw3 = int.to_bytes(int(ebx) & 0xFFFFFFFF, 4, "little") + int.to_bytes(int(ecx) & 0xFFFFFFFF, 4, "little") + int.to_bytes(int(edx) & 0xFFFFFFFF, 4, "little")
    return "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in raw3)


def _ascii4_from_u32(value: int | None) -> str | None:
    if value is None:
        return None
    raw = int.to_bytes(int(value) & 0xFFFFFFFF, 4, "little")
    return "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in raw)


def _build_base_lease_contract(vm_name: str, lease_owner: str, case_name: str, ttl_s: int) -> dict[str, Any]:
    resource = f"vm:{vm_name}"
    acq = f"python tools/re_memory.py --case {case_name} acquire --resource {resource} --owner {lease_owner} --ttl {int(ttl_s)}"
    rel_tok = f"python tools/re_memory.py --case {case_name} release --resource {resource} --owner {lease_owner} --token <ORIGINAL_LEASE_TOKEN>"
    rel_var = f"python tools/re_memory.py --case {case_name} release --resource {resource} --owner {lease_owner} --token $script:VmLeaseToken"
    status = f"python tools/re_memory.py --case {case_name} status"
    return {
        "resource": resource,
        "owner": lease_owner,
        "case": case_name,
        "ttl_s": int(ttl_s),
        "acquire_command": acq,
        "status_command": status,
        "release_command_finally": rel_tok,
        "release_command_token_marker_field": "<ORIGINAL_LEASE_TOKEN>",
        "release_command_variable_token_doc_form": rel_var,
        "release_last_in_finally": True,
        "re_vm_lock_context_note": (
            "Process-level pair: in an operator Python wrapper use `with re_vm_lock.ReVmLock(vm_name, lease_owner) as rec:` from tools/re_vm_lock.py "
            "(verified source: its __exit__ calls release(record) and only unlinks the lock file when UUID token matches). "
            "Pair ReVmLock with exclusive case_memory lease vm:<vm>; release lease explicitly LAST inside outer finally."
        ),
    }


_FP_PS_TEMPLATE = r"""
# READ-ONLY guest hypervisor fingerprint snapshot generator. Writes ONLY its own result JSON into $OutDir.
$ErrorActionPreference = 'Stop'
$OutDir = __OUTDIR_LITERAL__
$ExpId = __EXPID_LITERAL__
$DurationWindowLabelSec = __DURATION_INT__
$PnpFpRegex = __PNP_REGEX_LITERAL__

$probeErrors = @()
$platIdent = $null
$biosList = @()
$biosReg = [pscustomobject]@{}
$osCim = $null
$cpuList = @()
$baseList = @()
$prodInfo = $null
$diskList = @()
$nicList = @()
$gpuList = @()
$pnpOut = @()
$pnpCandidateTotal = 0
$cpuidProbe = $null

function Get-SafeObjProps {
    param($Obj, [string[]]$Names)
    $o = [ordered]@{}
    foreach ($n in @($Names)) {
        if ($null -eq $Obj) {
            $o[$n] = $null
        } else {
            $p = $Obj.PSObject.Properties[$n]
            if ($null -eq $p) {
                $o[$n] = $null
            } else {
                $v = $p.Value
                if ($null -eq $v) {
                    $o[$n] = $null
                } elseif ($v -is [string]) {
                    $o[$n] = $v
                } else {
                    $o[$n] = $v
                }
            }
        }
    }
    return ([pscustomobject]$o)
}

function ConvertTo-SafeShortText {
    param($Val, [int]$MaxLen = 240)
    if ($null -eq $Val) { return '' }
    $s = ([string]$Val) -replace '[\x00-\x1f\x7f]', ' '
    $s = $s.Trim()
    if ($s.Length -gt $MaxLen) { return $s.Substring(0, $MaxLen) }
    return $s
}

function Get-Sha256HexUtf8 {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
        return (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally {
        $sha.Dispose()
    }
}

try {
    $csRaw = @(Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop)
    if ($csRaw.Count -gt 0) {
        $platIdent = Get-SafeObjProps $csRaw[0] @('Manufacturer','Model','SystemFamily','SystemSKUNumber','HypervisorPresent','TotalPhysicalMemory')
    }
} catch { $probeErrors += ('wmi_computersystem: ' + $_.Exception.Message) }

try {
    $biosList = @(Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop | Select-Object -First 8 | ForEach-Object { Get-SafeObjProps $_ @('Manufacturer','Name','SMBIOSBIOSVersion','Version','SerialNumber') })
} catch { $probeErrors += ('wmi_bios: ' + $_.Exception.Message) }

try {
    $b1 = Get-ItemProperty -LiteralPath 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' -ErrorAction Stop
    $b2 = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SystemInformation' -ErrorAction SilentlyContinue
    $pObj1 = Get-SafeObjProps $b1 @('SystemManufacturer','SystemProductName','BIOSVendor','BIOSVersion')
    $pObj2 = Get-SafeObjProps $b2 @('SystemManufacturer','SystemProductName')
    $biosReg = [pscustomobject]@{
        SystemManufacturer = $pObj1.SystemManufacturer
        SystemProductName = $pObj1.SystemProductName
        BIOSVendor = $pObj1.BIOSVendor
        BIOSVersion = $pObj1.BIOSVersion
        SystemInfoSystemManufacturer = $pObj2.SystemManufacturer
        SystemInfoSystemProductName = $pObj2.SystemProductName
    }
} catch { $probeErrors += ('registry_bios_systeminfo: ' + $_.Exception.Message) }

try {
    $osRaw = @(Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop)
    if ($osRaw.Count -gt 0) {
        $osCim = Get-SafeObjProps $osRaw[0] @('Caption','Version','BuildNumber','Manufacturer')
    }
} catch { $probeErrors += ('wmi_os: ' + $_.Exception.Message) }

try {
    $cpuList = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | Select-Object -First 64 | ForEach-Object { Get-SafeObjProps $_ @('Name','Manufacturer','ProcessorId','NumberOfCores','NumberOfLogicalProcessors') })
} catch { $probeErrors += ('wmi_processor: ' + $_.Exception.Message) }

try {
    $baseList = @(Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction Stop | Select-Object -First 8 | ForEach-Object { Get-SafeObjProps $_ @('Manufacturer','Product','SerialNumber') })
} catch { $probeErrors += ('wmi_baseboard: ' + $_.Exception.Message) }

try {
    $prodRows = @(Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction Stop | Select-Object -First 4)
    if ($prodRows.Count -gt 0) {
        $pr = $prodRows[0]
        $pBase = Get-SafeObjProps $pr @('Vendor','Name','Version','IdentifyingNumber')
        $rawUuid = ConvertTo-SafeShortText $pr.UUID 128
        $uHash = Get-Sha256HexUtf8 $rawUuid
        $uPrefix = $rawUuid.Substring(0, [Math]::Min(8, $rawUuid.Length))
        $prodInfo = [pscustomobject]@{
            Vendor = $pBase.Vendor
            Name = $pBase.Name
            Version = $pBase.Version
            IdentifyingNumber = $pBase.IdentifyingNumber
            UUID_sha256 = $uHash
            UUID_prefix8 = $uPrefix
        }
    }
} catch { $probeErrors += ('wmi_computersystemproduct_uuid: ' + $_.Exception.Message) }

try {
    $diskList = @(Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction Stop | Select-Object -First 64 | ForEach-Object { Get-SafeObjProps $_ @('Model','Manufacturer','InterfaceType','PNPDeviceID','Size') })
} catch { $probeErrors += ('wmi_diskdrive: ' + $_.Exception.Message) }

try {
    $nicList = @(Get-CimInstance -ClassName Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' -ErrorAction Stop | Select-Object -First 64 | ForEach-Object { Get-SafeObjProps $_ @('Name','Manufacturer','DriverDescription','PNPDeviceID') })
} catch { $probeErrors += ('wmi_networkadapter_physical: ' + $_.Exception.Message) }

try {
    $gpuList = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop | Select-Object -First 16 | ForEach-Object { Get-SafeObjProps $_ @('Name','AdapterCompatibility','DriverVersion','PNPDeviceID') })
} catch { $probeErrors += ('wmi_videocontroller: ' + $_.Exception.Message) }

try {
    $pnpRaw = @(Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction Stop)
    $pnpClassesWanted = @(__PNP_CLASSES_EXPR__)
    foreach ($itemP in $pnpRaw) {
        if ($null -eq $itemP) { continue }
        $pidCandidate = ConvertTo-SafeShortText $itemP.PNPDeviceID 180
        if ([string]::IsNullOrWhiteSpace($pidCandidate)) { $pidCandidate = ConvertTo-SafeShortText $itemP.DeviceID 180 }
        if ([string]::IsNullOrWhiteSpace($pidCandidate)) { continue }
        $classMatch = $pnpClassesWanted -contains $itemP.PNPClass
        $regexMatch = ($pidCandidate -match $PnpFpRegex)
        $busPrefixMatch = $pidCandidate.StartsWith('PCI') -or ($pidCandidate.IndexOf('VMBUS', [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
        if (-not ($classMatch -or $regexMatch -or $busPrefixMatch)) { continue }
        $pnpCandidateTotal = $pnpCandidateTotal + 1
        if ($pnpOut.Count -lt __MAX_PNP_INT__) { $pnpOut = $pnpOut + @($pidCandidate) }
    }
} catch { $probeErrors += ('wmi_pnpentity_ids: ' + $_.Exception.Message) }

$cpuidCPath = Join-Path $OutDir 'cpuid_c_result.json'
if (Test-Path -LiteralPath $cpuidCPath -PathType Leaf) {
    try { $cpuidProbe = Get-Content -LiteralPath $cpuidCPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { $probeErrors += ('embedded_cpuid_c_json_parse: ' + $_.Exception.Message) }
}

$metaObj = [pscustomobject]@{
    requested_observation_window_s = $DurationWindowLabelSec
    pnp_candidate_match_total_seen = $pnpCandidateTotal
    pnp_ids_emitted_max = __MAX_PNP_INT__
    pnp_rows_truncated_at_cap = ($pnpCandidateTotal -gt __MAX_PNP_INT__)
    privacy_redaction_note = 'UUID emitted only as first-8-char prefix plus SHA-256 hash; MAC omitted entirely; strings live exclusively inside local experiment report files and must never be pasted into public web search queries.'
    read_only_guarantee = 'Uses Get-CimInstance, Get-ItemProperty and Test-Path/Get-Content only for inspection; creates only its own result directory and writes one result JSON file under chosen guest lab path. No registry, firmware, boot or service setter runs.'
}

$result = [ordered]@{
    probe_schema = 'mred-fp-probe-v1'
    experiment_id = $ExpId
    generated_utc = [DateTime]::UtcNow.ToString('o')
    platform_identity = $platIdent
    bios_info = $biosList
    bios_registry = $biosReg
    system_os_cim = $osCim
    cpu_summary = $cpuList
    baseboard_info = $baseList
    system_product_info = $prodInfo
    disk_models = $diskList
    nic_adapter_strings = $nicList
    gpu_adapter_strings = $gpuList
    pnp_device_ids = $pnpOut
    cpuid_c_probe = $cpuidProbe
    probe_errors = $probeErrors
    fingerprint_probe_meta = $metaObj
    telemetry_sources = @('guest_powershell_cim_registry_extended')
}
$resultObj = [pscustomobject]$result
$compactJson = ($resultObj | ConvertTo-Json -Compress -Depth 8)
Write-Output ('MRED_FP_JSON:' + $compactJson)
try {
    if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) { [System.IO.Directory]::CreateDirectory($OutDir) | Out-Null }
    $ResultFilePath = Join-Path $OutDir ('fingerprint_probe_result_' + $ExpId + '.json')
    Set-Content -LiteralPath $ResultFilePath -Value $compactJson -Encoding UTF8
} catch {
    $savedErr = $_.Exception.Message
    Write-Output ('MRED_FP_LOCAL_FALLBACK_NOTE result_json_file_write_failed: ' + $savedErr)
}
Write-Output 'MRED_FP_PROBE_COMPLETE'
"""

# ==================== END SEGMENT 01_fp_plan_and_probe.py ====================

# ==================== BEGIN SEGMENT 02a_kd_c_source_and_fp_plan.py ====================
# Section 2a: kd rdmsr text block, guest C CPUID+TSC probe source, C wrapper script and fingerprint plan.

_KD_RDMSR_CMD_LITERAL_LINES = (
    ".echo MRED_KD_MSR_PROBE_BEGIN",
    "rdmsr 40000000",
    "rdmsr 40000001",
    "rdmsr c0000082",
    ".echo MRED_KD_MSR_PROBE_END",
)

_FP_C_SOURCE_TEMPLATE = r'''#include <stdio.h>
#include <stdint.h>
#include <intrin.h>

#define MRED_LOOPS __MRED_LOOPS__
#define MRED_INNER __MRED_INNER__

static void print_hex8(unsigned __int32 v) {
    printf("\"0x%08x\"", (unsigned int)v);
}

static void print_leaf_obj(const char *key_hex, int leaf_ordinal) {
    static const int probe_leaves[11] = {
        0x00000000, 0x00000001, 0x40000000, 0x40000001, 0x40000002,
        0x40000003, 0x40000004, 0x40000005, 0x40000006, 0x40000009, 0x4000000A
    };
    int r[4] = {0, 0, 0, 0};
    int leaf = probe_leaves[leaf_ordinal];
    (void)key_hex;
    __cpuid(r, leaf);
    printf("\"0x%08x\":{\"eax\":", (unsigned int)(unsigned __int32)leaf);
    print_hex8((unsigned __int32)r[0]);
    printf(",\"ebx\":");
    print_hex8((unsigned __int32)r[1]);
    printf(",\"ecx\":");
    print_hex8((unsigned __int32)r[2]);
    printf(",\"edx\":");
    print_hex8((unsigned __int32)r[3]);
    printf("}");
}

int main(void) {
    const int probe_leaves[11] = {
        0x00000000, 0x00000001, 0x40000000, 0x40000001, 0x40000002,
        0x40000003, 0x40000004, 0x40000005, 0x40000006, 0x40000009, 0x4000000A
    };
    int c1[4] = {0, 0, 0, 0};
    int hv1[4] = {0, 0, 0, 0};
    int reg_tmp[4] = {0, 0, 0, 0};
    unsigned __int32 le0 = 0, le1 = 0, le2 = 0, le3 = 0;
    unsigned char vbytes[12];
    char vendor[13];
    size_t bi = 0;
    int hv_bit = 0;
    uint64_t t0 = 0, t1 = 0, sum_hy = 0, sum_std = 0, k = 0;
    size_t i = 0;
    double hy_mean = 0.0, std_mean = 0.0, ratio = 0.0;

    __cpuid(c1, 1);
    __cpuid(hv1, 0x40000001);
    __cpuid(reg_tmp, 0x40000000);
    le0 = (unsigned __int32)reg_tmp[1];
    le1 = (unsigned __int32)reg_tmp[2];
    le2 = (unsigned __int32)reg_tmp[3];
    hv_bit = (int)((((unsigned __int32)c1[2]) >> 31) & 1u);

    for (bi = 0; bi < 4; ++bi) vbytes[bi] = (unsigned char)((le0 >> (8 * bi)) & 0xffu);
    for (bi = 0; bi < 4; ++bi) vbytes[4 + bi] = (unsigned char)((le1 >> (8 * bi)) & 0xffu);
    for (bi = 0; bi < 4; ++bi) vbytes[8 + bi] = (unsigned char)((le2 >> (8 * bi)) & 0xffu);
    for (bi = 0; bi < 12; ++bi) {
        unsigned char bc = vbytes[bi];
        vendor[bi] = (char)((bc < 0x20u || bc > 0x7eu) ? (unsigned char)'.' : bc);
    }
    vendor[12] = '\0';

    for (i = 0; i < (size_t)MRED_LOOPS; ++i) {
        __cpuid(reg_tmp, 0); /* serialize pipeline before TSC start window */
        t0 = __rdtsc();
        for (k = 0; k < (uint64_t)MRED_INNER; ++k) {
            __cpuid(reg_tmp, 0x40000000);
        }
        t1 = __rdtsc();
        sum_hy += (uint64_t)(t1 - t0);
    }
    for (i = 0; i < (size_t)MRED_LOOPS; ++i) {
        __cpuid(reg_tmp, 0);
        t0 = __rdtsc();
        for (k = 0; k < (uint64_t)MRED_INNER; ++k) {
            __cpuid(reg_tmp, 0x00000000);
        }
        t1 = __rdtsc();
        sum_std += (uint64_t)(t1 - t0);
    }
    (void)le3; (void)probe_leaves;
    hy_mean = (double)sum_hy / ((double)MRED_LOOPS * (double)MRED_INNER);
    std_mean = (double)sum_std / ((double)MRED_LOOPS * (double)MRED_INNER);
    ratio = hy_mean / (std_mean > 0.0 ? std_mean : 1.0);

    printf("{\"schema\":\"mred.cpuid-timing-probe.v1\",\"leaves\":{");
    for (i = 0; i < 11u; ++i) {
        print_leaf_obj("leaf", (int)i);
        if (i < 10u) printf(",");
    }
    printf("},\"hypervisor_bit\":%d", hv_bit);
    printf(",\"vendor_12char_from_ebx_ecx_edx\":\"%.12s\"", vendor);
    printf(",\"interface_signature_eax_0x40000001\":");
    print_hex8((unsigned __int32)hv1[0]);
    printf(",\"timing_loops\":%d,\"timing_inner_iterations\":%d", (int)MRED_LOOPS, (int)MRED_INNER);
    printf(",\"tsc_cpuid_40000000_mean_cycles_per_call\":\"%.4f\"", hy_mean);
    printf(",\"tsc_cpuid_0_mean_cycles_per_call\":\"%.4f\"", std_mean);
    printf(",\"ratio_cpuid_hyper_leaf_vs_std_0\":\"%.6f\"}\n");
    return 0;
}
'''


def build_cpuid_timing_c_source_text(timing_loops: int = 128, timing_inner_iterations: int = 2000) -> str:
    loops = _require_int_in_range(timing_loops, "timing_loops", 8, 2048)
    inner = _require_int_in_range(timing_inner_iterations, "timing_inner_iterations", 64, 20000)
    specified = set(re.findall(r"__[A-Z][A-Z0-9_]+__", _FP_C_SOURCE_TEMPLATE))
    expected = {"__MRED_LOOPS__", "__MRED_INNER__"}
    if specified != expected:
        raise LabPlanError("internal_c_template_token_mismatch", f"C template tokens unexpected {sorted(specified)}")
    out = _FP_C_SOURCE_TEMPLATE.replace("__MRED_LOOPS__", str(loops)).replace("__MRED_INNER__", str(inner))
    if re.findall(r"__[A-Z][A-Z0-9_]+__", out):
        raise LabPlanError("unfilled_c_template_token", "C source template still contains an unfilled constant token")
    return out


def build_cpuid_c_wrapper_script_text(guest_output_dir: str, c_source_text: str) -> str:
    out_dir_ok = validate_guest_lab_dir(guest_output_dir, "guest_output_dir")
    body = r'''
$ErrorActionPreference = 'Stop'
$OutDir = __OUTDIR_LITERAL__
$RunCompile = $true
if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) { [System.IO.Directory]::CreateDirectory($OutDir) | Out-Null }
$SrcPath = Join-Path $OutDir 'cpuid_timing_probe.c'
$ExePath = Join-Path $OutDir 'cpuid_timing_probe.exe'
$CResultJsonPath = Join-Path $OutDir 'cpuid_c_result.json'
$StatusPath = Join-Path $OutDir 'cpuid_c_build_receipt.json'
$ClOutPath = Join-Path $OutDir 'cpuid_cl_stdout.txt'
$ClErrPath = Join-Path $OutDir 'cpuid_cl_stderr.txt'
$RunErrPath = Join-Path $OutDir 'cpuid_run_stderr.txt'
$CSourceBody = @'
__C_SOURCE_BODY__
'@
Set-Content -LiteralPath $SrcPath -Value $CSourceBody -Encoding ASCII
$compiledOk = $false
$ranOk = $false
$reportNotes = @()
$clCmd = Get-Command cl.exe -ErrorAction SilentlyContinue
if ($null -eq $clCmd) {
    $reportNotes += 'msvc_cl_exe_not_found_on_guest_path_run_this_script_from_x64_native_tools_prompt_or_invoke_vsdevcmd_first'
    $statusObj = [pscustomobject]@{ compiled = $compiledOk; ran = $ranOk; out_dir = $OutDir; c_source_path = $SrcPath; notes = $reportNotes }
    Set-Content -LiteralPath $StatusPath -Value ($statusObj | ConvertTo-Json -Compress -Depth 5) -Encoding UTF8
    Write-Output 'MRED_CPUID_C_BUILD_SKIPPED_CL_NOT_IN_PATH'
    exit 0
}
if (-not (Test-Path -LiteralPath $ExePath)) {
    $clArgs = @('/nologo', '/O2', '/W4', '/TC', $SrcPath, ('/Fe:' + $ExePath))
    $pCl = Start-Process -FilePath $clCmd.Source -ArgumentList $clArgs -WorkingDirectory $OutDir -RedirectStandardOutput $ClOutPath -RedirectStandardError $ClErrPath -PassThru
    $clExited = $pCl.WaitForExit(90000)
    if (-not $clExited) {
        try { $pCl.Kill() } catch { $reportNotes += ('compile_kill_note: ' + $_.Exception.Message) }
        $reportNotes += 'msvc_compile_exceeded_bounded_90000ms_timeout'
    } elseif ($pCl.ExitCode -eq 0 -and (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
        $compiledOk = $true
    } else {
        $reportNotes += ('msvc_compile_nonzero_exit_code: ' + $pCl.ExitCode)
    }
} else {
    $reportNotes += 'existing_compiled_exe_present_from_prior_local_guest_file_refusing_to_recompile_over_running_file'
    $compiledOk = $false
}
if ($compiledOk) {
    $pRun = Start-Process -FilePath $ExePath -WorkingDirectory $OutDir -RedirectStandardOutput $CResultJsonPath -RedirectStandardError $RunErrPath -PassThru
    $runExited = $pRun.WaitForExit(20000)
    if (-not $runExited) {
        try { $pRun.Kill() } catch { $reportNotes += ('run_child_kill_note: ' + $_.Exception.Message) }
        $reportNotes += 'cpuid_probe_exceeded_bounded_20000ms_timeout'
    } elseif ($pRun.ExitCode -eq 0) {
        try {
            $parsedObj = Get-Content -LiteralPath $CResultJsonPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            if ($null -ne $parsedObj -and $null -ne $parsedObj.PSObject.Properties['leaves']) {
                $ranOk = $true
            } else {
                $reportNotes += 'cpuid_probe_json_missing_leaves_property'
            }
        } catch { $reportNotes += ('cpuid_probe_output_json_invalid: ' + $_.Exception.Message) }
    } else {
        $reportNotes += ('cpuid_probe_nonzero_exit_code: ' + $pRun.ExitCode)
    }
}
$doneObj = [pscustomobject]@{ compiled = $compiledOk; ran_and_json_valid = $ranOk; out_dir = $OutDir; c_source_path = $SrcPath; c_binary_path = $ExePath; c_json_path = $CResultJsonPath; notes = $reportNotes }
Set-Content -LiteralPath $StatusPath -Value ($doneObj | ConvertTo-Json -Compress -Depth 5) -Encoding UTF8
Write-Output ('MRED_CPUID_C_WRAPPER_DONE compiled=' + $compiledOk + ' ran=' + $ranOk)
'''
    repl = {
        "__OUTDIR_LITERAL__": ps_literal(out_dir_ok),
        "__C_SOURCE_BODY__": c_source_text.rstrip("\r\n"),
    }
    expected_tokens = set(re.findall(r"__[A-Z][A-Z0-9_]+__", body))
    if expected_tokens != set(repl.keys()):
        raise LabPlanError("c_wrapper_template_tokens_invalid", f"unexpected wrapper tokens {sorted(expected_tokens)}")
    begin_mark = "$CSourceBody = @'\n"
    end_mark = "\n'@\n"
    if body.count(begin_mark) != 1 or body.count(end_mark) != 1:
        raise LabPlanError("c_wrapper_heredoc_markers_not_unique", "C wrapper template must contain exactly one clean begin/end here-string marker")
    hdr_part, after_begin = body.split(begin_mark, 1)
    discarded_template_c_segment, script_tail = after_begin.split(end_mark, 1)
    hdr_after_fill_probe = hdr_part.replace("__OUTDIR_LITERAL__", "")
    if re.findall(r"__[A-Z][A-Z0-9_]+__", hdr_after_fill_probe) or re.findall(r"__[A-Z][A-Z0-9_]+__", script_tail):
        raise LabPlanError("c_wrapper_unfilled_header_tokens", "Wrapper template contains unrecognized tokens outside the C here-string block")
    return hdr_part.replace("__OUTDIR_LITERAL__", ps_literal(out_dir_ok)) + begin_mark + c_source_text.strip("\r\n") + end_mark + script_tail


def build_fingerprint_audit_plan(
    *,
    experiment_id: str,
    vm_name: str = "LabVM-Generic",
    hypervisor_environment: str = "hyperv",
    guest_output_dir: str | None = None,
    lease_owner: str = "hv-fp-audit-op",
    case_name: str = "hypervisor-lab",
    duration_s: int = 10,
    include_rdtsc_timing_source: bool = True,
    include_msr_kd_probe: bool = True,
    include_hardware_ids: bool = False,
    timing_loops: int = 128,
    timing_inner_iterations: int = 2000,
) -> dict[str, Any]:
    exp_ok = _validate_fp_experiment_id(experiment_id)
    validate_vm_name(vm_name)
    validate_owner_id(lease_owner, "lease_owner")
    _validate_case_owner(case_name)
    if hypervisor_environment not in FP_HYPERVISOR_ENV_CHOICES:
        raise LabPlanError("invalid_hypervisor_environment", f"hypervisor_environment must be one of {list(FP_HYPERVISOR_ENV_CHOICES)} (got {hypervisor_environment!r})")
    dur = _require_int_in_range(duration_s, "duration_s", 1, 60)
    for flag_name, fv in (
        ("include_rdtsc_timing_source", include_rdtsc_timing_source),
        ("include_msr_kd_probe", include_msr_kd_probe),
        ("include_hardware_ids", include_hardware_ids),
    ):
        if not isinstance(fv, bool):
            raise LabPlanError("flag_must_be_bool", f"{flag_name} must be True or False (got {fv!r})")
    out_dir = validate_guest_lab_dir(guest_output_dir or f"C:\\lab\\fingerprints\\{exp_ok}", "guest_output_dir")

    repl_map = {
        "__OUTDIR_LITERAL__": ps_literal(out_dir),
        "__EXPID_LITERAL__": ps_literal(exp_ok),
        "__DURATION_INT__": str(dur),
        "__PNP_REGEX_LITERAL__": ps_literal(PFP_PNP_MATCH_REGEX),
        "__PNP_CLASSES_EXPR__": ", ".join("'" + c + "'" for c in PFP_DEVICE_CLASSES),
        "__MAX_PNP_INT__": str(PFP_MAX_PNP_ITEMS),
    }
    tpl_tokens = set(re.findall(r"__[A-Z][A-Z0-9_]+__", _FP_PS_TEMPLATE))
    if tpl_tokens != set(repl_map.keys()):
        raise LabPlanError("fp_ps_template_tokens_mismatch", f"PS template token set mismatch {sorted(tpl_tokens ^ set(repl_map.keys()))}")
    ps_text = _FP_PS_TEMPLATE.strip("\n") + "\n"
    for tk, tv in repl_map.items():
        ps_text = ps_text.replace(tk, tv)
    if re.findall(r"__[A-Z][A-Z0-9_]+__", ps_text):
        raise LabPlanError("fp_ps_unresolved_token_after_fill", "Fingerprint PowerShell script has unresolved template tokens")

    ps_low = ps_text.lower()
    for forbidden in (
        "set-itemproperty", "new-item", "set-item", "remove-item", "reg add", "reg delete",
        "bcdedit /set", "bcdedit.exe /set", "bcdedit /deletevalue", "sc.exe", "stop-process", "rdmsr",
    ):
        if forbidden in ps_low:
            raise LabPlanError("internal_fp_ps_readonly_selfcheck_failed", f"Generated probe script unexpectedly contains {forbidden!r}")
    write_command_lines = [ln for ln in ps_text.splitlines() if ln.strip().startswith("Set-Content")]
    if len(write_command_lines) != 1 or "$ResultFilePath" not in write_command_lines[0]:
        raise LabPlanError("internal_fp_ps_write_scope_failed", "Probe script must invoke Set-Content exactly once with explicit -LiteralPath $ResultFilePath")

    loops_checked = _require_int_in_range(timing_loops, "timing_loops", 8, 2048)
    inner_checked = _require_int_in_range(timing_inner_iterations, "timing_inner_iterations", 64, 20000)
    c_src = build_cpuid_timing_c_source_text(loops_checked, inner_checked) if include_rdtsc_timing_source else ""
    c_wrapper_ps = build_cpuid_c_wrapper_script_text(out_dir, c_src) if include_rdtsc_timing_source else ""
    kd_script = ("\n".join(_KD_RDMSR_CMD_LITERAL_LINES) + "\n") if include_msr_kd_probe else ""

    c_source_ps_fragment_ok_file = "cpuid_timing_probe.c"
    c_json_name = "cpuid_c_result.json"
    pull_list: list[dict[str, Any]] = [
        {
            "guest_path": f"{out_dir}\\fingerprint_probe_result_{exp_ok}.json",
            "local_name": f"fingerprint_probe_result_{exp_ok}.json",
            "kind": "fingerprint_probe_json",
            "required": True,
        }
    ]
    if include_rdtsc_timing_source:
        pull_list.append({
            "guest_path": f"{out_dir}\\{c_json_name}",
            "local_name": c_json_name,
            "kind": "optional_cpuid_c_json_if_local_msvc_compilation_succeeded",
            "required": False,
        })

    telemetry_sources = ["guest_powershell_cim_registry_extended"]
    if include_rdtsc_timing_source:
        telemetry_sources.append("guest_cl_cpuid_c_probe")
    if include_msr_kd_probe:
        telemetry_sources.append("kd_readonly_rdmsr_transcript")

    return {
        "ok": True,
        "status": "pass",
        "tool": "ReHypervisorLab.py",
        "schema_version": SCHEMA_VERSION,
        "subcommand_mode": "plan-fingerprint-audit",
        "mode": "fingerprint-audit",
        "plan_kind": "hypervisor_fingerprint_audit_plan",
        "dry_run_only": True,
        "module_executes_nothing": True,
        "maturity_label": MATURITY_IMPLEMENTED_PLANNER,
        "planner_maturity_label": MATURITY_IMPLEMENTED_PLANNER,
        "analysis_parser_maturity_label": MATURITY_IMPLEMENTED_PLANNER,
        "runtime_execution_maturity_scope": "Guest probe scripts are read-only CIM/registry queries plus optional local guest MSVC compile; they measure fingerprint cues and never hide hardware. Custom hypervisor hiding runtime changes carry sensitivity tag " + MATURITY_LAB_CUSTOM_VMM,
        "experiment_id": exp_ok,
        "vm_name": vm_name,
        "hypervisor_environment": hypervisor_environment,
        "lease_resource": f"vm:{vm_name}",
        "lease_owner": lease_owner,
        "case_name": case_name,
        "lease": _build_base_lease_contract(vm_name, lease_owner, case_name, max(1800, 2 * dur + 1800)),
        "guest_output_dir": out_dir,
        "duration_s": dur,
        "duration_s_usage_note": f"{dur}s is the operator's bounded post-change/manual observation window label (validator bounds 1..60). Read-only probe snapshots execute immediately once for clean reproducible timing.",
        "include_rdtsc_timing_source": include_rdtsc_timing_source,
        "include_msr_kd_probe": include_msr_kd_probe,
        "include_hardware_ids": include_hardware_ids,
        "timing_loops": loops_checked if include_rdtsc_timing_source else None,
        "timing_inner_iterations": inner_checked if include_rdtsc_timing_source else None,
        "guest_spoz_powershell_probe_text": ps_text,
        "guest_powershell_probe_script_text": ps_text,
        "guest_readonly_probe_script_text": ps_text,
        "ps_readonly_write_boundary_note": "Probe PowerShell uses Get-CimInstance, Get-ItemProperty and read-only Test-Path/Get-Content; creates only its own $OutDir directory and calls Set-Content strictly with $ResultFilePath inside $OutDir. Zero registry/firmware/process/service writes.",
        "kd_readonly_msr_probe_script_text": kd_script,
        "kd_rdmsr_probe_source_label": "kernel_debugger_rdmsr_probe_text_only",
        "kd_msr_requested_hex_list": list(KD_REQUESTED_MSR_HEX_KEYS) if include_msr_kd_probe else [],
        "kd_msr_channel_execution_note": (
            "Lines above are kernel-debugger commands for an operator-issued kd_execute / WinDbg kd session AFTER connecting to a kernel target — never run by Mini Red automatically. "
            "User-mode processes cannot execute rdmsr (CPL0 privileged instruction raises #GP(0)); never place rdmsr into user-mode PowerShell or C!"
        ),
        "rdtsc_and_msr_vmexit_warning": (
            "CPUID on hypervisor leaves and MSR accesses can cause VM-exits; measuring them perturbs timing. Timing ratios (rdtsc around serializing __cpuid loops) are review-only diagnostics — never tune or spoof rdtsc to chase numbers."
        ),
        "cpuid_timing_c_source_text": c_src,
        "cpuid_c_source_filename_suggested": c_source_ps_fragment_ok_file,
        "guest_cpuid_c_build_and_run_template_text": c_wrapper_ps,
        "guest_cpuid_c_compiler_prerequisite_text": (
            "Optional MSVC compile step MUST run inside guest with Visual Studio Build Tools / MSVC x64 toolchain already installed on guest PATH (run from 'x64 Native Tools Command Prompt for VS 2022' or after VsDevCmd.bat). "
            "Requires verifying MSVC is installed in guest first; planner NEVER compiles or runs C on host. Without cl.exe the wrapper exits cleanly recording skipped status and leaves optional cpuid_c_result.json optional."
        ),
        "compiler_cl_is_optional": True,
        "telemetry_sources_expected_when_generated": telemetry_sources,
        "pnp_fingerprint_match_regex": PFP_PNP_MATCH_REGEX,
        "pnp_scored_device_classes": list(PFP_DEVICE_CLASSES),
        "pnp_rows_cap_per_probe": PFP_MAX_PNP_ITEMS,
        "privacy_and_local_confidentiality_rules": [
            "Never put local hardware UUIDs, serial numbers, MAC addresses or captured host strings into public web_search / Firecrawl queries. Keep all pulled reports local.",
            "UUID is emitted as UUID_prefix8 plus SHA-256 hex for before/after equality comparisons; raw physical NIC MACAddress is omitted from the script entirely.",
        ],
        "host_pull_artifact_list": pull_list,
        "artifact_sha256_manifest_template": {
            "algorithm": "SHA-256",
            "files": [
                {
                    "path": item["local_name"],
                    "sha256": "<64-lowercase-hex-shasum-from-Get-FileHash>",
                    "size_bytes": None,
                    "required": item["required"],
                }
                for item in pull_list
            ],
        },
        "sha256_hash_pairing_for_offline_verify": (
            "Host verifier verify-fingerprint does not re-authenticate pulled probe SHA digests without an explicit manifest argument; verify the guest report's Get-FileHash digest against host streamed SHA-256 when chain-of-custody integrity is required."
        ),
        "rollback_steps": [
            "Read-only probe modifies zero registry keys, boot entries, firmware settings, drivers or services; nothing needs undo on the target.",
            "Pull probe result JSON and optional cpuid_c_result.json plus guest hashes into local scratch evidence directory.",
            "Verify host-computed SHA-256 digests match guest hashes before deleting any local copies.",
            "Confirm output includes MRED_FP_JSON and MRED_FP_PROBE_COMPLETE markers.",
            "Retain evidence files immutable on host under operator-controlled path for before/after comparison.",
            f"Do not run kd rdmsr commands after capture window except intentional bounded manual operator session; never run rdmsr in guest user-mode code.",
        ] + [
            f"Inside outer try...finally release single-owner lease vm:{vm_name} owner {lease_owner} LAST via re_memory.py release and verify lease absent in status."
        ],
        "stop_conditions": [
            f"Operator's manual observation window budget {dur}s elapsed without automatic background loop run by this script.",
            "MSR kd transcript capture stops as soon as the fixed rdmsr list for 3 addresses finishes.",
            "Guest cl.exe compile bounded to 90s and run bounded to 20s with child-only process timeout guard; never unbounded waiting.",
        ],
        "known_sig_caveat_labels": "Vendor strings and interface values matched against known signatures are documented known_signature_heuristic hints, never authoritative unhide proof.",
        "primary_source_urls_http200_verified": list(FP_REFERENCES_VERIFIED_HTTP200[:4]),
        "honesty_warning": (
            "Never claim '100% hidden' or complete invisibility from absent string markers. HyperDbg docs for !hide state transparent mode is not 100% transparency (especially nested virtualization) "
            "and cannot hide underlying VMware/VirtualBox/QEMU hypervisor traces. Microsoft TLFS software is expected to check leaf 0x40000001 interface signature and leaves 0x40000002.. "
            "rather than just 0x40000000 vendor string."
        ),
    }

# ==================== END SEGMENT 02a_kd_c_source_and_fp_plan.py ====================

# ==================== BEGIN SEGMENT 02b_fp_norm_and_msr.py ====================
# Section 2b: canonical input list helpers, kd rdmsr transcript parser, C CPUID payload normalizer, marker map.

VM_FP_MARKERS = {
    "hypervisor_model_virtual_machine": r"(?i)\bvirtual\s+machine\b",
    "hyperv_synthetic_strings": r"(?i)(microsoft\s+hv|virtual\s+machine.*microsoft|microsoft.*virtual\s+machine|\bhyper-v\b)",
    "vmware_strings": r"(?i)(\bvmware\b|pcivendorid.*15ad|vendor_15ad|pci\\ven_15ad)",
    "virtualbox_strings": r"(?i)(virtualbox|vboxbios|innotek|oracle\s+vm\s+virtualbox)",
    "kvm_virtio_strings": r"(?i)(\bkvm\b|\bqemu\b|\bvirtio\b|red\s+hat.*virtio|pci\\ven_1af4|\bseabios\b)",
    "xen_strings": r"(?i)(\bxen\b|xensource)",
}
_VM_FP_COMPILED = [(k, re.compile(v)) for k, v in VM_FP_MARKERS.items()]
_PNP_COMPILED = re.compile(PFP_PNP_MATCH_REGEX)

_MSR_CMD_RE = re.compile(r"(?i)\brdmsr\s+(?:0[xX])?([0-9a-fA-F]{1,8})(?![0-9a-fA-F])")
_MSR_BRACKET_VALUE_RE = re.compile(r"msr\[(?:0[xX])?([0-9a-fA-F]{1,8})\]\s*=\s*(?:0[xX])?([0-9a-fA-F]{1,16})(?![0-9a-fA-F])")
_MSR_COLON_VALUE_RE = re.compile(r"^\s*(?:0[xX])?([0-9a-fA-F]{1,8})\s*:\s*(?:0[xX])?([0-9a-fA-F]{1,16})(?![0-9a-fA-F])")
_MSR_STANDALONE_RE = re.compile(r"^\s*(?:0[xX])?([0-9a-fA-F]{16})\s*$")
_MSR_FAULT_RE = re.compile(
    r"(?i)(\bunable\s+to\s+read\b|\bcannot\s+read\b|\bread\s+failed\b|\boperation\s+failed\b|"
    r"\baccess\s+is\s+denied\b|\bfailed\b|\bexception\b|#gp\b|\bnot\s+available\b|\berror\b)"
)

KD_MSR_STATUSES = (
    "value_observed",
    "read_fault_or_refused_unproven_value",
    "unparsed_ambiguous_segment",
    "unobserved_not_in_trace",
)


def _clean_bounded_text(val: Any, max_len: int = 240) -> str:
    if val is None:
        return ""
    s = str(val)
    s = "".join((" " if (ord(ch) < 32 or ord(ch) == 127) else ch) for ch in s).strip()
    return s[:max_len]


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        c = _clean_bounded_text(value, 500)
        return [c] if c else []
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in list(value)[:512]:
            if isinstance(item, (dict, list, tuple)):
                continue
            c = _clean_bounded_text(item, 500)
            if c:
                out.append(c)
        return out
    if isinstance(value, (int, float, bool)):
        return [str(value)]
    return []


def _as_dict_list(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, dict):
        return [value]
    if isinstance(value, (list, tuple)):
        return [item for item in list(value)[:256] if isinstance(item, dict)]
    return []


def _parse_optional_u32_or_none(value: Any, field_label: str, warnings: list[str]) -> int | None:
    if value is None:
        return None
    try:
        return parse_u32_reg(value, field_label)
    except LabPlanError as exc:
        warnings.append(f"invalid_uint32_skipped:{field_label}:{exc.reason}")
        return None


def _coerce_float_optional(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        fv = float(value)
        if fv != fv or abs(fv) == float("inf"):
            return None
        return fv
    s = str(value).strip()
    if re.fullmatch(r"[0-9]{1,15}(?:\.[0-9]{1,10})?(?:[eE][+-]?[0-9]{1,3})?", s):
        return float(s)
    return None


def parse_kd_msr_observations(text: str) -> dict[str, Any]:
    if not isinstance(text, str):
        raise LabPlanError("kd_msr_text_must_be_string", f"kd rdmsr transcript must be a string (got {type(text).__name__})")
    if len(text) > 16 * 1024 * 1024:
        raise LabPlanError("kd_msr_log_text_too_large", "kd rdmsr transcript text exceeds 16 MiB cap")

    raw_lines = text.lstrip("\ufeff").splitlines()
    cmd_spans: list[tuple[int, str]] = []
    for idx, raw_line in enumerate(raw_lines):
        s = raw_line.strip()
        if not s or "MRED_KD_MSR_" in s:
            continue
        lower_s = s.lower()
        if "unable to" in lower_s and "msr" in lower_s and "kd>" not in lower_s and not lower_s.startswith("rdmsr"):
            continue
        m = _MSR_CMD_RE.search(s)
        if m is not None:
            mh = format(int(m.group(1), 16), "x")
            cmd_spans.append((idx, mh))

    segments_by_msr: dict[str, list[list[tuple[int, str]]]] = {k: [] for k in KD_REQUESTED_MSR_HEX_KEYS}
    echo_count_by_msr: dict[str, int] = {k: 0 for k in KD_REQUESTED_MSR_HEX_KEYS}

    for ci, (start_line, mhex) in enumerate(cmd_spans):
        end_exclusive = cmd_spans[ci + 1][0] if ci + 1 < len(cmd_spans) else len(raw_lines)
        seg_items: list[tuple[int, str]] = []
        for li in range(start_line + 1, end_exclusive):
            stripped = raw_lines[li].strip()
            if "MRED_KD_MSR_PROBE_" in stripped:
                break
            is_next_cmd_line = _MSR_CMD_RE.search(stripped) is not None and not _MSR_FAULT_RE.search(stripped)
            if is_next_cmd_line:
                break
            is_command_echo_like = stripped.startswith("kd>") or "> rdmsr " in stripped.lower() or stripped.lower().startswith("rdmsr ")
            if is_command_echo_like and "((" not in stripped:
                continue
            seg_items.append((li + 1, stripped))
        if mhex in segments_by_msr:
            segments_by_msr[mhex].append(seg_items)
            echo_count_by_msr[mhex] += 1

    per_msr: dict[str, dict[str, Any]] = {}
    for mhex in KD_REQUESTED_MSR_HEX_KEYS:
        segs = segments_by_msr[mhex]
        entry: dict[str, Any] = {
            "msr_hex_canonical": mhex,
            "msr_hex_0x": f"0x{mhex}",
            "request_echo_match_count": len(segs),
            "status": "unobserved_not_in_trace",
            "value_hex": None,
            "value_uint64": None,
            "line_number": None,
            "matched_pattern_kind": None,
            "evidence_lines_sample": [],
            "notes": "Command never echoed in supplied kd transcript (never inferred as success and never defaulted to value=0).",
        }
        if segs:
            seg0 = segs[0]
            fault_hits: list[dict[str, Any]] = []
            value_found: tuple[int, str, str, str] | None = None
            for line_no, ln in seg0:
                fm = _MSR_FAULT_RE.search(ln)
                if fm:
                    if len(fault_hits) < 3:
                        fault_hits.append({"line_number": line_no, "snippet": ln[:160], "fault_match": fm.group(0)})
                    continue
                bm = _MSR_BRACKET_VALUE_RE.search(ln)
                if bm is not None and format(int(bm.group(1), 16), "x") == mhex:
                    v = int(bm.group(2), 16)
                    if value_found is None:
                        value_found = (line_no, "msr_bracket_equals", f"0x{v:016x}", ln[:160])
                cm = None if value_found is not None else _MSR_COLON_VALUE_RE.search(ln)
                if cm is not None and format(int(cm.group(1), 16), "x") == mhex and value_found is None:
                    v = int(cm.group(2), 16)
                    value_found = (line_no, "msr_colon_label", f"0x{v:016x}", ln[:160])
                sm = None if value_found is not None else _MSR_STANDALONE_RE.match(ln)
                if sm is not None and value_found is None:
                    v = int(sm.group(1), 16)
                    value_found = (line_no, "standalone_16hex_qword", f"0x{v:016x}", ln[:160])
            if fault_hits:
                entry["status"] = "read_fault_or_refused_unproven_value"
                entry["evidence_lines_sample"] = fault_hits
                entry["notes"] = "Fault/refusal/read-failed token matched in requested MSR command block BEFORE hex parsing; value explicitly left null (never defaulted to zero)."
            elif value_found is not None:
                entry["status"] = "value_observed"
                entry["value_hex"] = value_found[2]
                entry["value_uint64"] = int(value_found[2], 16)
                entry["line_number"] = value_found[0]
                entry["matched_pattern_kind"] = value_found[1]
                entry["evidence_lines_sample"] = [{"line_number": value_found[0], "snippet": value_found[3]}]
                entry["notes"] = "Hex qword matched from explicit value pattern in this MSR block; intercept presence cannot be proven from value content alone."
            else:
                entry["status"] = "unparsed_ambiguous_segment"
                entry["evidence_lines_sample"] = [{"line_number": ln0, "snippet": txt[:160]} for ln0, txt in seg0[:3]]
                entry["notes"] = "Command echoed but neither fault marker nor configured numeric value pattern matched; kept explicitly ambiguous."
        per_msr[mhex] = entry

    counts_by_status = {s: sum(1 for e in per_msr.values() if e["status"] == s) for s in KD_MSR_STATUSES}
    hv_os_id_entry = per_msr["40000000"]
    return {
        "ok": True,
        "requested_msr_keys": list(KD_REQUESTED_MSR_HEX_KEYS),
        "per_msr": per_msr,
        "counts_by_status": counts_by_status,
        "saw_kd_msr_begin_marker": "MRED_KD_MSR_PROBE_BEGIN" in text,
        "saw_kd_msr_end_marker": "MRED_KD_MSR_PROBE_END" in text,
        "parse_method_label": "line_block_windowed_heuristic_between_rdmsr_command_echoes_with_fault_first_and_explicit_hex_patterns",
        "value_format_patterns_supported": [
            "msr[<hex>] = <hex> (optional 0x prefix)",
            "<msr_hex>: <hex> (label colon layout with matching MSR number)",
            "standalone 16-hex-digit qword line immediately inside MSR command block",
        ],
        "heuristic_caveat": "Regex window parser for offline fixtures and captured kd text — formats vary by WinDbg build/engine; unparseable segments stay labelled unparsed, missing commands stay unobserved_not_in_trace.",
        "guest_os_id_msr_40000000_interpretation_note": (
            "HV_X64_MSR_GUEST_OS_ID (0x40000000 in non-Windows or non-TLFS guests may differ; TLFS 0x40000000 is Guest OS ID MSR for Hyper-V guests) read-only value is local context only; "
            "observing a scalar value never proves MSR VM-exit interception absence."
        ),
        "observed_msr_count_for_context_hint": 1 if hv_os_id_entry["status"] == "value_observed" and hv_os_id_entry["value_uint64"] else 0,
        "grammar_verification_stage_for_synthetic_fixtures": "observed_parser_match_on_synthetic_fixture_grammar",
    }


def _normalize_cpuid_c_section(cobj: Any, warnings: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "measured": False,
        "hypervisor_bit": None,
        "hypervisor_bit_evidence_source": "not_measured_in_supplied_sources",
        "vendor_regs_ebx_ecx_edx": None,
        "vendor_signature_12_recomputed_from_regs": None,
        "vendor_signature_string_reported_by_c": None,
        "vendor_report_matches_recomputed_from_regs": None,
        "interface_eax_u32": None,
        "interface_eax_hex": None,
        "interface_ascii4": None,
        "extended_hypervisor_leaves": {},
        "extended_leaves_probed_count": 0,
        "nonzero_extended_leaves_count": 0,
        "nonzero_extended_register_slots_count": 0,
        "nonzero_extended_leaf_keys": [],
        "expected_core_extended_leaves": [],
        "expected_core_extended_leaves_missing_from_input": [],
        "vendor_hint_label": None,
        "interface_hint_label": None,
        "known_signature_heuristic_labels": [],
        "timing_summary": {
            "timing_loops": None,
            "timing_inner_iterations": None,
            "tsc_cpuid_40000000_mean_cycles_per_call": None,
            "tsc_cpuid_0_mean_cycles_per_call": None,
            "ratio_cpuid_hyper_leaf_vs_std_0": None,
            "timing_interpretation_label": "timing_ratio_speedup_or_skew_review_only_do_not_tune_tsc",
        },
    }
    expected_core_hex = [f"0x{k:x}" for k in (0x40000002, 0x40000003, 0x40000004, 0x40000005, 0x40000006, 0x40000009, 0x4000000A)]
    out["expected_core_extended_leaves"] = expected_core_hex
    if cobj is None:
        return out
    if not isinstance(cobj, dict):
        raise LabPlanError("cpuid_c_section_not_dict", "cpuid C probe payload must be a JSON object")

    raw_leaves = cobj.get("leaves")
    leaf_reg_map: dict[int, dict[str, int]] = {}
    if isinstance(raw_leaves, dict):
        if len(raw_leaves) > 4096:
            raise LabPlanError("cpuid_leaves_object_too_many_entries", "cpuid leaves map exceeds 4096-entry cap")
        for raw_key, entry in raw_leaves.items():
            leaf_num = parse_u32_reg(raw_key, "leaf_key")
            if not isinstance(entry, dict):
                raise LabPlanError("cpuid_leaf_value_not_object", f"cpuid leaf {raw_key!r} value not object")
            if not all(rk in entry for rk in ("eax", "ebx", "ecx", "edx")):
                raise LabPlanError("cpuid_leaf_entry_missing_register", f"cpuid leaf {raw_key!r} missing one of eax/ebx/ecx/edx")
            regs = {rk: parse_u32_reg(entry[rk], f"leaf_{raw_key}_{rk}") for rk in ("eax", "ebx", "ecx", "edx")}
            leaf_reg_map[leaf_num] = regs
    elif isinstance(raw_leaves, list):
        rows = _as_dict_list(raw_leaves)
        if len(rows) > 4096:
            raise LabPlanError("cpuid_leaves_list_too_long", "cpuid leaves list exceeds 4096-item cap")
        for row in rows:
            lk = row.get("leaf_hex", row.get("leaf"))
            leaf_num = parse_u32_reg(lk, "leaf_row_key")
            regs = {rk: parse_u32_reg(row[rk], f"leaf_{lk}_{rk}") for rk in ("eax", "ebx", "ecx", "edx") if rk in row}
            if len(regs) != 4:
                raise LabPlanError("cpuid_leaf_entry_missing_register", f"cpuid leaf row {lk!r} missing register fields")
            leaf_reg_map[leaf_num] = regs
    elif raw_leaves is not None:
        raise LabPlanError("cpuid_leaves_invalid_type", "cpuid leaves must be object or list")

    if not leaf_reg_map and not any(k in cobj for k in ("hypervisor_bit", "vendor_12char_from_ebx_ecx_edx")):
        out["measured"] = False
    else:
        out["measured"] = True

    reported_hv_bit: int | None = None
    if "hypervisor_bit" in cobj and cobj["hypervisor_bit"] is not None:
        hb_raw = cobj["hypervisor_bit"]
        if isinstance(hb_raw, bool):
            reported_hv_bit = 1 if hb_raw else 0
        else:
            hb_v = parse_u32_reg(hb_raw, "hypervisor_bit")
            if hb_v not in (0, 1):
                raise LabPlanError("hypervisor_bit_not_zero_or_one", f"hypervisor_bit must be 0 or 1 (got {hb_raw!r})")
            reported_hv_bit = hb_v

    if 1 in leaf_reg_map:
        bit_from_leaf = (leaf_reg_map[1]["ecx"] >> 31) & 1
        out["hypervisor_bit"] = bit_from_leaf
        out["hypervisor_bit_evidence_source"] = "cpuid_leaf1_ecx31"
        if reported_hv_bit is not None and reported_hv_bit != bit_from_leaf:
            warnings.append("cpuid_c_hv_bit_scalar_disagrees_with_leaf1_ecx31_using_leaf1")
    elif reported_hv_bit is not None:
        out["hypervisor_bit"] = reported_hv_bit
        out["hypervisor_bit_evidence_source"] = "cpuid_c_scalar_hypervisor_bit_field"
    else:
        out["hypervisor_bit"] = None
        out["hypervisor_bit_evidence_source"] = "not_measured_in_supplied_sources"

    c_rep_vendor: str | None = None
    rv = cobj.get("vendor_12char_from_ebx_ecx_edx")
    if rv is not None and isinstance(rv, str):
        c_rep_vendor = rv[:32]
        out["vendor_signature_string_reported_by_c"] = c_rep_vendor
    if 0x40000000 in leaf_reg_map:
        hv_regs = leaf_reg_map[0x40000000]
        vb, vc, vd = hv_regs["ebx"], hv_regs["ecx"], hv_regs["edx"]
        recomputed = assemble_vendor_signature(vb, vc, vd)
        out["vendor_regs_ebx_ecx_edx"] = {"ebx": vb, "ecx": vc, "edx": vd}
        out["vendor_signature_12_recomputed_from_regs"] = recomputed
        if c_rep_vendor is not None:
            out["vendor_report_matches_recomputed_from_regs"] = (c_rep_vendor == recomputed)
            if c_rep_vendor != recomputed:
                warnings.append("cpuid_c_vendortag_string_differs_from_recomputed_ebx_ecx_edx_using_recomputed")
    else:
        out["vendor_signature_12_recomputed_from_regs"] = c_rep_vendor or None

    interface_eax: int | None = None
    rep_iface = cobj.get("interface_signature_eax_0x40000001")
    rep_iface_i: int | None = None
    if rep_iface is not None:
        pv = parse_u32_reg(rep_iface, "interface_signature_eax_0x40000001")
        rep_iface_i = pv
    if 0x40000001 in leaf_reg_map:
        interface_eax = leaf_reg_map[0x40000001]["eax"]
        if rep_iface_i is not None and rep_iface_i != interface_eax:
            warnings.append("cpuid_interface_scalar_differs_from_leaf_0x40000001_eax_using_leaf_eax")
    elif rep_iface_i is not None:
        interface_eax = rep_iface_i
    if interface_eax is not None:
        out["interface_eax_u32"] = interface_eax
        out["interface_eax_hex"] = f"0x{interface_eax:08x}"
        out["interface_ascii4"] = _ascii4_from_u32(interface_eax)

    vendor_scan_str = (out["vendor_signature_12_recomputed_from_regs"] or "").lower()
    for sub_pat, hint in KNOWN_FP_VENDOR_SUBSTRINGS:
        if sub_pat in vendor_scan_str:
            out["vendor_hint_label"] = hint
            if hint not in out["known_signature_heuristic_labels"]:
                out["known_signature_heuristic_labels"].append(hint)
            break

    if interface_eax in KNOWN_FP_INTERFACE_SIGNATURES:
        _i_name, iface_hint = KNOWN_FP_INTERFACE_SIGNATURES[int(interface_eax)]
        out["interface_hint_label"] = f"{iface_hint}:" + _i_name
        if iface_hint not in out["known_signature_heuristic_labels"]:
            out["known_signature_heuristic_labels"].append(iface_hint)

    ext_map: dict[str, int] = {}
    nonzero_leaf_keys: list[str] = []
    nonzero_reg_slots = 0
    for leaf_k in sorted(k for k in leaf_reg_map if EXTENDED_HV_LEAVESCAN_LOW <= k <= EXTENDED_HV_LEAVESCAN_HIGH):
        regs = leaf_reg_map[leaf_k]
        nregs_here = sum(1 for rn in ("eax", "ebx", "ecx", "edx") if regs[rn] != 0)
        ext_map[f"0x{leaf_k:x}"] = nregs_here
        nonzero_reg_slots += nregs_here
        if nregs_here > 0:
            nonzero_leaf_keys.append(f"0x{leaf_k:x}")
    out["extended_hypervisor_leaves"] = ext_map
    out["extended_leaves_probed_count"] = len(ext_map)
    out["nonzero_extended_leaves_count"] = len(nonzero_leaf_keys)
    out["nonzero_extended_register_slots_count"] = nonzero_reg_slots
    out["nonzero_extended_leaf_keys"] = nonzero_leaf_keys
    out["expected_core_extended_leaves_missing_from_input"] = [
        hx for hx in expected_core_hex if hx not in ext_map
    ]

    ts = out["timing_summary"]
    ts["timing_loops"] = cobj.get("timing_loops")
    ts["timing_inner_iterations"] = cobj.get("timing_inner_iterations")
    ts["tsc_cpuid_40000000_mean_cycles_per_call"] = _coerce_float_optional(cobj.get("tsc_cpuid_40000000_mean_cycles_per_call"))
    ts["tsc_cpuid_0_mean_cycles_per_call"] = _coerce_float_optional(cobj.get("tsc_cpuid_0_mean_cycles_per_call"))
    ts["ratio_cpuid_hyper_leaf_vs_std_0"] = _coerce_float_optional(cobj.get("ratio_cpuid_hyper_leaf_vs_std_0"))
    if all(cobj.get(k) is None for k in ("timing_loops", "ratio_cpuid_hyper_leaf_vs_std_0")) and isinstance(cobj.get("timing_ratios_summary"), dict):
        trs = cobj["timing_ratios_summary"]
        for kk, raw_v in trs.items():
            kv = str(kk).lower()
            if "median" in kv:
                ts["ratio_cpuid_hyper_leaf_vs_std_0"] = _coerce_float_optional(raw_v)
            elif "min" in kv and isinstance(raw_v, (int, float, str)):
                ts["ratio_min_review_only"] = _coerce_float_optional(raw_v)
            elif "max" in kv and isinstance(raw_v, (int, float, str)):
                ts["ratio_max_review_only"] = _coerce_float_optional(raw_v)
    return out

# ==================== END SEGMENT 02b_fp_norm_and_msr.py ====================

# ==================== BEGIN SEGMENT 02c_fp_parse_and_verify.py ====================
# Section 2c: marker-delimited / JSON probe parser, input loader, and before/after verifier report.

_FP_KNOWN_TEST_MARKERS_NOTE = "Strings are matched only as local fingerprint indicator heuristics and are never proof of stealth or non-stealth."
HYPER_LOWER_CANONICAL_SOURCES = (
    "guest_powershell_cim_registry_extended",
    "guest_cl_cpuid_c_probe",
    "kd_readonly_rdmsr_transcript",
)


def _read_capped_text_file(path_like: str | os.PathLike[str], label: str, max_bytes: int = 16 * 1024 * 1024) -> str:
    p = Path(str(path_like)).expanduser()
    try:
        if not p.is_file():
            raise LabPlanError("fingerprint_input_file_missing", f"{label} file does not exist or is not a regular file: {p}")
        sz = p.stat().st_size
    except LabPlanError:
        raise
    except OSError as exc:
        raise LabPlanError("fingerprint_input_file_stat_error", f"Cannot stat {label} file: {exc}") from exc
    if sz <= 0:
        raise LabPlanError("fingerprint_input_file_zero_bytes", f"{label} file is empty (0 bytes): {p}")
    if sz > max_bytes:
        raise LabPlanError("fingerprint_input_file_too_large", f"{label} file is {sz} bytes exceeding {max_bytes} byte cap (16 MiB)")
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise LabPlanError("fingerprint_input_file_read_error", f"Failed to read {label} file: {exc}") from exc
    if len(raw) > max_bytes:
        raise LabPlanError("fingerprint_input_file_too_large", f"{label} file read size exceeded {max_bytes} bytes")
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise LabPlanError("fingerprint_input_text_decode_error", f"{label} invalid UTF-16 text: {exc}") from exc
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise LabPlanError("fingerprint_input_text_decode_error", f"{label} invalid UTF-8 text without UTF-8/UTF-16 BOM: {exc}") from exc


def _clean_json_object_text_to_dict(text: str, err_label: str) -> dict[str, Any]:
    try:
        obj = json.loads(text.lstrip("\ufeff"))
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        message = (str(exc) or "exceeds JSON nesting depth or malformed JSON")[:180]
        raise LabPlanError("fingerprint_json_parse_error", f"{err_label}: invalid JSON ({message})") from exc
    if not isinstance(obj, dict):
        raise LabPlanError("fingerprint_json_root_not_object", f"{err_label}: JSON root must be an object, got {type(obj).__name__}")
    return obj


def parse_fingerprint_probe_output(raw: str | dict) -> dict[str, Any]:
    warnings_list: list[str] = []
    source_kind = "dict"
    marker_count = 0

    if isinstance(raw, str):
        if len(raw) > 16 * 1024 * 1024:
            raise LabPlanError("fingerprint_text_too_large", "Input probe/marker text exceeds 16 MiB cap")
        s = raw.lstrip("\ufeff").strip()
        if not s:
            raise LabPlanError("fingerprint_raw_input_empty", "Input fingerprint text is empty")
        if s.startswith("{"):
            obj = _clean_json_object_text_to_dict(s, "probe JSON")
            source_kind = "raw_json_text"
        else:
            marker_parts = [
                (idx + 1, line.strip()[len("MRED_FP_JSON:"):].strip())
                for idx, line in enumerate(raw.splitlines())
                if line.strip().startswith("MRED_FP_JSON:")
            ]
            if not marker_parts:
                raise LabPlanError(
                    "fingerprint_marker_or_json_not_found",
                    "Input text neither starts with '{' JSON nor contains a line starting with MRED_FP_JSON:",
                )
            payloads: list[dict[str, Any]] = []
            canonical_texts: list[str] = []
            for _ln_num, mbody in marker_parts:
                try:
                    m_obj = json.loads(mbody.lstrip("\ufeff"))
                except (json.JSONDecodeError, RecursionError, ValueError):
                    raise LabPlanError("fingerprint_marker_json_parse_error", f"Invalid JSON on MRED_FP_JSON line {_ln_num}") from None
                if not isinstance(m_obj, dict):
                    raise LabPlanError("fingerprint_json_root_not_object", f"MRED_FP_JSON line {_ln_num} JSON value is not an object")
                payloads.append(m_obj)
                canonical_texts.append(json.dumps(m_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str))
            if any(ct != canonical_texts[0] for ct in canonical_texts[1:]):
                raise LabPlanError(
                    "ambiguous_multiple_distinct_probe_json_payloads",
                    f"Transcript contained {len(payloads)} different MRED_FP_JSON objects — refusing to silently pick one over concatenated runs",
                )
            obj = payloads[0]
            marker_count = len(payloads)
            source_kind = "marker_prefixed_transcript"
            if marker_count > 1:
                warnings_list.append(f"identical_duplicate_marker_payloads_observed:{marker_count}_using_one")
    elif isinstance(raw, dict):
        obj = raw
    else:
        raise LabPlanError("fingerprint_raw_input_unsupported_type", f"raw must be str or dict (got {type(raw).__name__})")

    signal_keys_seen = [k for k in FP_SCHEMA_SIGNAL_KEYS if k in obj]
    is_standalone_c = (
        "leaves" in obj
        and ("hypervisor_bit" in obj or "vendor_12char_from_ebx_ecx_edx" in obj)
        and isinstance(obj.get("leaves"), (dict, list))
    )
    if not is_standalone_c and len(signal_keys_seen) < 2:
        raise LabPlanError(
            "unrecognized_fingerprint_fixture_schema",
            "Input dict does not contain >=2 canonical fingerprint probe top keys and is not a standalone CPUID C probe JSON",
            {
                "supplied_keys_sample": sorted(str(k) for k in list(obj.keys())[:20]),
                "minimum_signal_key_count_required": 2,
                "canonical_top_keys_accepted": list(FP_PROBE_TOP_KEYS),
            },
        )

    if is_standalone_c:
        c_section_obj: Any = obj
        telemetry_declared = ["guest_cl_cpuid_c_probe"]
    else:
        c_section_obj = obj.get("cpuid_c_probe")
        telemetry_declared = [t for t in _as_str_list(obj.get("telemetry_sources")) if t == "guest_powershell_cim_registry_extended"]

    cpuid_norm = _normalize_cpuid_c_section(c_section_obj, warnings_list)

    group_values: dict[str, list[str]] = {
        "bios_registry_strings": [],
        "disk_models": [],
        "nic_adapter_strings": [],
        "gpu_adapter_strings": [],
        "pnp_device_ids": [],
    }

    def walk_collect(node: Any, prefix: str, bucket: set[str], depth: int) -> None:
        if depth > 8 or len(bucket) >= 384:
            return
        if isinstance(node, str):
            c = _clean_bounded_text(node, 240)
            if c:
                bucket.add(c)
            return
        if isinstance(node, dict):
            for kk in sorted(node.keys(), key=lambda x: str(x)):
                key_s = str(kk)
                if key_s.endswith("sha256") or key_s in ("probe_errors",):
                    continue
                walk_collect(node[kk], f"{prefix}.{key_s}", bucket, depth + 1)
            return
        if isinstance(node, (list, tuple)):
            for ii, item in enumerate(list(node)[:64]):
                walk_collect(item, f"{prefix}[{ii}]", bucket, depth + 1)

    bios_tops_map = (
        ("platform_identity", obj.get("platform_identity")),
        ("bios_registry", obj.get("bios_registry")),
        ("bios_info", obj.get("bios_info")),
        ("baseboard_info", obj.get("baseboard_info")),
        ("system_product_info", obj.get("system_product_info")),
        ("system_os_cim", obj.get("system_os_cim")),
    )
    bios_bucket: set[str] = set()
    for label_t, val_t in bios_tops_map:
        if val_t is not None and not is_standalone_c:
            walk_collect(val_t, label_t, bios_bucket, 0)
    group_values["bios_registry_strings"] = sorted(bios_bucket)
    for group_key in ("disk_models", "nic_adapter_strings", "gpu_adapter_strings"):
        b: set[str] = set()
        if not is_standalone_c:
            walk_collect(obj.get(group_key), group_key, b, 0)
        group_values[group_key] = sorted(b)
    pnp_direct = set(_as_str_list(obj.get("pnp_device_ids")) if not is_standalone_c else [])
    for row_d in (_as_dict_list(obj.get("pnp_device_ids")) if not is_standalone_c else []):
        for kk in ("PNPDeviceID", "DeviceID", "device_id"):
            if kk in row_d:
                s_c = _clean_bounded_text(row_d[kk], 240)
                if s_c:
                    pnp_direct.add(s_c)
    group_values["pnp_device_ids"] = sorted(pnp_direct)

    hits_by_cat: dict[str, int] = {}
    samples_by_cat: dict[str, list[str]] = {}
    all_flat_values: set[str] = set()
    for vals in group_values.values():
        all_flat_values.update(vals)
    for label, cpat in _VM_FP_COMPILED:
        matching = sorted(v for v in all_flat_values if cpat.search(v))
        hits_by_cat[label] = len(matching)
        samples_by_cat[label] = [v[:140] for v in matching[:8]]

    pnp_match_vals = sorted(v for v in group_values["pnp_device_ids"] if _PNP_COMPILED.search(v))
    cim_hyper: bool | None = None
    if not is_standalone_c:
        for row_p in _as_dict_list(obj.get("platform_identity")):
            if "HypervisorPresent" in row_p and row_p["HypervisorPresent"] is not None:
                rv = row_p["HypervisorPresent"]
                if isinstance(rv, bool):
                    cim_hyper = rv
                elif isinstance(rv, (int, str)):
                    s_rv = str(rv).strip().lower()
                    if s_rv in ("true", "1", "yes"):
                        cim_hyper = True
                    elif s_rv in ("false", "0", "no"):
                        cim_hyper = False
                break
        if cim_hyper is None and obj.get("HypervisorPresent") is not None:
            s_top = str(obj.get("HypervisorPresent")).strip().lower()
            if s_top in ("true", "1"):
                cim_hyper = True
            elif s_top in ("false", "0"):
                cim_hyper = False

    tele_set: set[str] = set(telemetry_declared)
    if not is_standalone_c and any(k in signal_keys_seen for k in ("bios_registry", "platform_identity", "disk_models")):
        tele_set.add("guest_powershell_cim_registry_extended")
    if cpuid_norm["measured"]:
        tele_set.add("guest_cl_cpuid_c_probe")
    tele_sources = [s for s in HYPER_LOWER_CANONICAL_SOURCES if s in tele_set]

    probe_errors_list = [] if is_standalone_c else _as_str_list(obj.get("probe_errors"))
    hit_total = sum(hits_by_cat.values())

    return {
        "ok": True,
        "probe_contract_version": "mred-fp-normalized-v1",
        "raw_probe_schema": "standalone_cpuid_c_json" if is_standalone_c else (str(obj.get("probe_schema") or "custom_probe_json")),
        "telemetry_sources_present": tele_sources,
        "win32_computersystem_hypervisor_present_bool": cim_hyper,
        "string_groups_values": group_values,
        "marker_hits_by_category": hits_by_cat,
        "marker_samples_by_category": samples_by_cat,
        "string_marker_distinct_value_hits_total": hit_total,
        "pnp_fingerprint_regex_matching_field_value_count": len(pnp_match_vals),
        "pnp_fingerprint_regex_matching_values_sample": [v[:140] for v in pnp_match_vals[:8]],
        "string_marker_counting_unit": "distinct string values (deduplicated set of strings within each marker category across configured string groups) intersected with category regex; sum over all 6 categories equals string_marker_distinct_value_hits_total",
        "marker_search_group_names": list(group_values.keys()),
        "marker_category_labels": list(VM_FP_MARKERS.keys()),
        "cpuid": cpuid_norm,
        "kd_msr_observation": None,
        "probe_errors": probe_errors_list,
        "parse_warnings": warnings_list,
        "source_meta": {
            "source_kind": source_kind,
            "marker_line_count": marker_count,
            "recognized_signal_keys_count": len(signal_keys_seen),
            "recognized_top_signal_keys": signal_keys_seen,
            "raw_probe_metadata_present": "fingerprint_probe_meta" in obj,
        },
    }


def _parse_ingest_probe_arg(arg: str | os.PathLike[str] | dict[str, Any], label: str) -> dict[str, Any]:
    if isinstance(arg, dict):
        return parse_fingerprint_probe_output(arg)
    if isinstance(arg, (str, os.PathLike)):
        if isinstance(arg, os.PathLike):
            return parse_fingerprint_probe_output(_read_capped_text_file(arg, label))
        s = str(arg)
        st = s.lstrip("\ufeff").strip()
        if st.startswith("{") or "\n" in s or "MRED_FP_JSON:" in st:
            return parse_fingerprint_probe_output(s)
        p = Path(s).expanduser()
        try:
            found_file = len(s) <= 4096 and p.is_file()
        except OSError as exc:
            raise LabPlanError("fingerprint_input_path_stat_error", f"Cannot stat {label} path: {exc}") from exc
        if found_file:
            return parse_fingerprint_probe_output(_read_capped_text_file(p, label))
        raise LabPlanError("fingerprint_input_file_missing", f"{label} path is not an existing file and not inline probe JSON/transcript: {s[:200]}")
    raise LabPlanError("fingerprint_arg_unsupported_type", f"{label} must be dict, file path or JSON/transcript text (got {type(arg).__name__})")


def _resolve_c_json_override_arg(arg: Any, label: str) -> dict[str, Any] | None:
    if arg is None:
        return None
    if isinstance(arg, dict):
        return arg
    if isinstance(arg, (str, os.PathLike)):
        if isinstance(arg, os.PathLike):
            return _clean_json_object_text_to_dict(_read_capped_text_file(arg, label), label)
        s = str(arg).strip()
        if s.startswith("{"):
            return _clean_json_object_text_to_dict(s, label)
        return _clean_json_object_text_to_dict(_read_capped_text_file(arg, label), label)
    raise LabPlanError("cpuid_c_arg_unsupported_type", f"{label} must be dict, file path or JSON text")


def _resolve_msr_log_text(arg: Any, label: str) -> str | None:
    if arg is None:
        return None
    if isinstance(arg, os.PathLike):
        return _read_capped_text_file(arg, label)
    if isinstance(arg, str):
        s = arg
        if "\n" in s or "rdmsr" in s.lower() or "KD_MSR" in s:
            if len(s) > 16 * 1024 * 1024:
                raise LabPlanError("kd_msr_log_text_too_large", f"{label} inline transcript exceeds 16 MiB")
            return s
        try:
            p = Path(s).expanduser()
            if len(s) <= 4096 and p.is_file():
                return _read_capped_text_file(p, label)
        except OSError as exc:
            raise LabPlanError("kd_msr_log_file_stat_error", f"Cannot stat {label} file: {exc}") from exc
        raise LabPlanError("kd_msr_log_file_missing", f"{label} file path does not exist and text is not a transcript: {s[:200]}")
    raise LabPlanError("kd_msr_log_arg_type_invalid", f"{label} must be path string, raw transcript text or None")


def _summary_for_one_source(norm: dict[str, Any]) -> dict[str, Any]:
    cpn = norm["cpuid"]
    cim_val = norm["win32_computersystem_hypervisor_present_bool"]
    if cpn["hypervisor_bit_evidence_source"] == "cpuid_leaf1_ecx31":
        effective_b = cpn["hypervisor_bit"]
        eb_source = "cpuid_leaf1_ecx31"
    elif cim_val is not None:
        effective_b = 1 if cim_val else 0
        eb_source = "cim_win32_computersystem_if_present"
    elif cpn["hypervisor_bit"] is not None:
        effective_b = cpn["hypervisor_bit"]
        eb_source = "not_measured_in_supplied_sources"
    else:
        effective_b = None
        eb_source = "not_measured_in_supplied_sources"

    msr_obs = norm.get("kd_msr_observation")
    msr_comp = (
        {k: {"status": v["status"], "value_hex": v["value_hex"]} for k, v in (msr_obs.get("per_msr") or {}).items()}
        if isinstance(msr_obs, dict)
        else None
    )
    return {
        "telemetry_sources_present": list(norm["telemetry_sources_present"]),
        "win32_computersystem_hypervisor_present_bool": cim_val,
        "cpuid_hypervisor_bit": cpn["hypervisor_bit"],
        "cpuid_hypervisor_bit_evidence_source_raw": cpn["hypervisor_bit_evidence_source"],
        "hypervisor_bit_selected": effective_b,
        "hypervisor_bit_evidence_source": eb_source,
        "cpuid_vendor_signature": cpn["vendor_signature_12_recomputed_from_regs"],
        "cpuid_vendor_regs_ebx_ecx_edx": cpn["vendor_regs_ebx_ecx_edx"],
        "cpuid_vendor_hint_label": cpn["vendor_hint_label"],
        "cpuid_interface_eax_hex": cpn["interface_eax_hex"],
        "cpuid_interface_ascii": cpn["interface_ascii4"],
        "cpuid_interface_hint_label": cpn["interface_hint_label"],
        "nonzero_extended_leaf_count": cpn["nonzero_extended_leaves_count"],
        "nonzero_extended_register_slots_count": cpn["nonzero_extended_register_slots_count"],
        "extended_hypervisor_leaves": cpn["extended_hypervisor_leaves"],
        "expected_core_extended_leaves_missing_from_input": cpn["expected_core_extended_leaves_missing_from_input"],
        "known_signature_hints": list(cpn["known_signature_heuristic_labels"]),
        "marker_hits_by_category": dict(norm["marker_hits_by_category"]),
        "marker_samples_by_category": {k: list(v) for k, v in norm["marker_samples_by_category"].items()},
        "marker_hit_total": int(norm["string_marker_distinct_value_hits_total"]),
        "pnp_fingerprint_regex_matching_field_value_count": int(norm["pnp_fingerprint_regex_matching_field_value_count"]),
        "timing_summary": dict(cpn["timing_summary"]),
        "synthetic_msr_summary_by_key": msr_comp,
        "synthetic_msr_observation_detail": msr_obs,
        "probe_errors_count": len(norm["probe_errors"]),
        "probe_errors": list(norm["probe_errors"]),
    }


def _verify_ingest_sources_for_compare(tag_label: str, input_obj: str | os.PathLike[str] | dict | None = None) -> dict[str, Any]:
    if input_obj is None:
        raise LabPlanError("missing_probe_side_input", f"{tag_label} input is required and must not be None")
    return _parse_ingest_probe_arg(input_obj, tag_label)


def verify_fingerprint_before_after(
    *,
    before: str | os.PathLike[str] | dict,
    after: str | os.PathLike[str] | dict,
    msr_kd_before: str | os.PathLike[str] | None = None,
    msr_kd_after: str | os.PathLike[str] | None = None,
    cpuid_c_before: str | os.PathLike[str] | dict | None = None,
    cpuid_c_after: str | os.PathLike[str] | dict | None = None,
) -> dict[str, Any]:
    nb = _verify_ingest_sources_for_compare("before", before)
    na = _verify_ingest_sources_for_compare("after", after)

    c_ob = _resolve_c_json_override_arg(cpuid_c_before, "cpuid_c_before")
    c_oa = _resolve_c_json_override_arg(cpuid_c_after, "cpuid_c_after")
    if c_ob is not None:
        nb["cpuid"] = _normalize_cpuid_c_section(c_ob, nb["parse_warnings"])
        if "guest_cl_cpuid_c_probe" not in nb["telemetry_sources_present"]:
            nb["telemetry_sources_present"].append("guest_cl_cpuid_c_probe")
    if c_oa is not None:
        na["cpuid"] = _normalize_cpuid_c_section(c_oa, na["parse_warnings"])
        if "guest_cl_cpuid_c_probe" not in na["telemetry_sources_present"]:
            na["telemetry_sources_present"].append("guest_cl_cpuid_c_probe")

    t_b = _resolve_msr_log_text(msr_kd_before, "msr_kd_before")
    t_a = _resolve_msr_log_text(msr_kd_after, "msr_kd_after")
    if t_b is not None:
        nb["kd_msr_observation"] = parse_kd_msr_observations(t_b)
        if "kd_readonly_rdmsr_transcript" not in nb["telemetry_sources_present"]:
            nb["telemetry_sources_present"].append("kd_readonly_rdmsr_transcript")
    if t_a is not None:
        na["kd_msr_observation"] = parse_kd_msr_observations(t_a)
        if "kd_readonly_rdmsr_transcript" not in na["telemetry_sources_present"]:
            na["telemetry_sources_present"].append("kd_readonly_rdmsr_transcript")

    nb["telemetry_sources_present"] = [s for s in HYPER_LOWER_CANONICAL_SOURCES if s in nb["telemetry_sources_present"]]
    na["telemetry_sources_present"] = [s for s in HYPER_LOWER_CANONICAL_SOURCES if s in na["telemetry_sources_present"]]

    sb = _summary_for_one_source(nb)
    sa = _summary_for_one_source(na)

    b_cat = sb["marker_hits_by_category"]
    a_cat = sa["marker_hits_by_category"]
    categories_cleared = [label for label in VM_FP_MARKERS if a_cat[label] == 0 and b_cat[label] > 0]
    categories_worsened = [label for label in VM_FP_MARKERS if a_cat[label] > b_cat[label]]

    vendor_changed = sb["cpuid_vendor_signature"] != sa["cpuid_vendor_signature"]
    iface_changed = sb["cpuid_interface_eax_hex"] != sa["cpuid_interface_eax_hex"]
    cim_changed = sb["win32_computersystem_hypervisor_present_bool"] != sa["win32_computersystem_hypervisor_present_bool"]
    p_bit_changed = sb["cpuid_hypervisor_bit"] != sa["cpuid_hypervisor_bit"]

    incomplete_after: list[str] = []
    after_vendor_hint = sa["cpuid_vendor_hint_label"]
    if sa["cpuid_interface_eax_hex"] == MICROSOFT_HV_INTERFACE_EAX_HEX and after_vendor_hint != "microsoft_hyperv":
        incomplete_after.append("hv_interface_signature_Hv1_0x40000001_still_present")
    if sa["cpuid_hypervisor_bit"] == 1 and after_vendor_hint is None:
        incomplete_after.append("cpuid_hypervisor_present_bit_still_1")
    if (vendor_changed or iface_changed) and sa["nonzero_extended_leaf_count"] > 0:
        incomplete_after.append("extended_hypervisor_leaves_0x40000002_to_0x4000000A_still_nonzero_after_vendor_or_interface_change")
    if sa["synthetic_msr_summary_by_key"] and sa["synthetic_msr_summary_by_key"].get("40000001", {}).get("status") == "value_observed" and vendor_changed:
        incomplete_after.append("hyperv_related_synthetic_msrs_still_return_values_alongside_mixed_vendor_state_review")

    vendor_ansible_string_change = vendor_changed or iface_changed or p_bit_changed
    if vendor_ansible_string_change and incomplete_after:
        env_label = "vendor_string_changed_but_interface_or_other_cues_remain"
    elif categories_cleared or sb["marker_hit_total"] > sa["marker_hit_total"] or cim_changed or p_bit_changed:
        env_label = "string_or_presence_cues_reduced_in_measured_sources_review_only_not_stealth_proof"
    else:
        env_label = "no_measured_change_in_common_sources"

    sb_sources = set(sb["telemetry_sources_present"])
    sa_sources = set(sa["telemetry_sources_present"])
    overlap_src = [s for s in HYPER_LOWER_CANONICAL_SOURCES if s in sb_sources and s in sa_sources]
    asymmetric = sb_sources != sa_sources
    comp_warning = None if not asymmetric else "asymmetric_telemetry_sources_different_in_before_vs_after — comparison limited to common sources (intersection: " + ", ".join(overlap_src) + ")"

    top_before = [
        f"{k}(distinct_values={b_cat[k]})" for k in VM_FP_MARKERS if b_cat[k] > 0
    ]
    top_before += [f"known_signature_hint:{h}" for h in sb["known_signature_hints"]]
    remaining_after = [f"{k}(distinct_values={a_cat[k]})" for k in VM_FP_MARKERS if a_cat[k] > 0]

    caveats = [
        "HyperDbg !hide documentation (https://docs.hyperdbg.org/commands/extension-commands/hide) states transparent mode is NOT 100% transparency — especially under nested virtualization — and does NOT hide underlying VMware/VirtualBox/QEMU hypervisor traces; hiding a debugger's own traces never removes hypervisor/firmware/CPU vendor strings.",
        "Microsoft TLFS (https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/feature-discovery) directs software to rely on hypervisor interface signature output at 0x40000001 (Microsoft 'Hv#1' = 0x31237648) and capabilities/feature leaves starting 0x40000002, NOT just 0x40000000 vendor string. Changing only 0x40000000 vendor bytes while Hv#1 or non-zero feature leaves remain is incomplete and detectably inconsistent. Matches against known signatures are known_signature_heuristic labels only.",
        "rdtsc timing / VM-exit latency checks cannot be solved by string or CPUID vendor edits. Do NOT tune, offset or fake rdtsc to chase opaque ratios; record measured review-only ratios against clean baseline.",
        "CIM Win32_ComputerSystem.HypervisorPresent is reported separately from raw CPUID leaf1 ECX bit31 and never conflated when raw CPUID is not measured. PNP/PNPDeviceID and SMBIOS strings depend on VM hardware/firmware configuration. Probe strings belong solely in local experiment files — never upload or paste them into public searches.",
    ]

    return {
        "ok": True,
        "status": "pass",
        "tool": "ReHypervisorLab.py",
        "schema_version": SCHEMA_VERSION,
        "analysis_mode": "verify-fingerprint",
        "analysis_maturity_label": MATURITY_IMPLEMENTED_PLANNER,
        "maturity_label": MATURITY_IMPLEMENTED_PLANNER,
        "before_summary": sb,
        "after_summary": sa,
        "marker_hit_total_before": int(sb["marker_hit_total"]),
        "marker_hit_total_after": int(sa["marker_hit_total"]),
        "before_normalized_meta": {
            "telemetry_sources_present": list(nb["telemetry_sources_present"]),
            "parse_warnings": list(nb["parse_warnings"]),
            "source_meta": dict(nb["source_meta"]),
            "probe_errors": list(nb["probe_errors"]),
        },
        "after_normalized_meta": {
            "telemetry_sources_present": list(na["telemetry_sources_present"]),
            "parse_warnings": list(na["parse_warnings"]),
            "source_meta": dict(na["source_meta"]),
            "probe_errors": list(na["probe_errors"]),
        },
        "delta": {
            "hypervisor_cim_present_changed": cim_changed,
            "cpuid_hypervisor_bit_before": sb["cpuid_hypervisor_bit"],
            "cpuid_hypervisor_bit_after": sa["cpuid_hypervisor_bit"],
            "cpuid_hypervisor_bit_raw_changed": p_bit_changed,
            "cpuid_vendor_before": sb["cpuid_vendor_signature"],
            "cpuid_vendor_after": sa["cpuid_vendor_signature"],
            "cpuid_vendor_changed": vendor_changed,
            "cpuid_interface_hex_before": sb["cpuid_interface_eax_hex"],
            "cpuid_interface_hex_after": sa["cpuid_interface_eax_hex"],
            "cpuid_interface_changed": iface_changed,
            "marker_hit_total_before": int(sb["marker_hit_total"]),
            "marker_hit_total_after": int(sa["marker_hit_total"]),
            "marker_hit_total_delta": int(sa["marker_hit_total"] - sb["marker_hit_total"]),
            "marker_hit_total_improvement_observed": bool(sa["marker_hit_total"] < sb["marker_hit_total"]),
            "categories_cleared": categories_cleared,
            "categories_introduced_or_worsened": categories_worsened,
            "incomplete_masking_indicators_after": incomplete_after,
        },
        "marker_hits_by_category_before": dict(b_cat),
        "marker_hits_by_category_after": dict(a_cat),
        "top_fingerprint_correlations_observed_before": top_before,
        "remaining_registered_fingerprint_flags_after": remaining_after,
        "before_after_evidence_reconciliation": {
            "before_telemetry_sources_seen": list(sb["telemetry_sources_present"]),
            "after_telemetry_sources_seen": list(sa["telemetry_sources_present"]),
            "comparable_sources_overlap": overlap_src,
            "unmeasured_sources_absent_in_both": [s for s in HYPER_LOWER_CANONICAL_SOURCES if s not in sb_sources and s not in sa_sources],
            "comparable_sources_asymmetric_flag": asymmetric,
            "comparability_warning": comp_warning,
        },
        "environment_fingerprint_assessment_label": env_label,
        "salience_and_provenance_warning": _FP_KNOWN_TEST_MARKERS_NOTE + " Strings observed in pulled reports stay local and must never be placed in public search queries.",
        "caveats": caveats,
        "references_primary_http200": list(FP_REFERENCES_VERIFIED_HTTP200[:4]),
    }


def derive_fingerprint_audit_report(
    *,
    before: str | os.PathLike[str] | dict,
    after: str | os.PathLike[str] | dict,
    msr_kd_before: str | os.PathLike[str] | None = None,
    msr_kd_after: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    return verify_fingerprint_before_after(
        before=before, after=after, msr_kd_before=msr_kd_before, msr_kd_after=msr_kd_after
    )

# ==================== END SEGMENT 02c_fp_parse_and_verify.py ====================

# ==================== BEGIN SEGMENT 03_vmx_plan.py ====================
# Section 3: VMware Workstation .vmx fingerprint configuration string planner (dry-run only, VMware only).

VMX_PROFILE_LINES = {
    "hide_vmx_cpuid_vendor": [
        ("hypervisor.cpuid.v0", "FALSE"),
    ],
    "reflect_host_smbios_plus_cpuid_vendor": [
        ("SMBIOS.reflectHost", "TRUE"),
        ("hypervisor.cpuid.v0", "FALSE"),
    ],
}

VMWARE_VMX_REFS = {
    "hypervisor_interface_tlfs": "https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/feature-discovery",
    "hyperdbg_hide_limits": "https://docs.hyperdbg.org/commands/extension-commands/hide",
    "smbios_reflect_host_secondary_report": "https://virtualizationreview.com/articles/2023/09/07/workstation-info.aspx",
}

VMWARE_VMX_SECONDARY_SOURCE_CAVEAT = (
    "hypervisor.cpuid.v0 and SMBIOS.reflectHost are widely used VMware Workstation advanced .vmx conventions. "
    "The cited SMBIOS.reflectHost article is a secondary technical report (author explicitly noted not finding official VMware key docs); "
    "treat exact leaf/bit behaviour as advanced .vmx convention to be verified by guest fingerprint before/after probes on the specific Workstation build — never as guaranteed stealth."
)


def _parse_one_vmx_custom_pair(raw_item: Any) -> tuple[str, str]:
    if not isinstance(raw_item, str):
        raise LabPlanError("vmx_option_not_string", "Each --vmx-option / vmx_options entry must be a KEY=VALUE string")
    if raw_item.count("=") < 1:
        raise LabPlanError("vmx_option_missing_equals", f"vmx option must be KEY=VALUE: {raw_item[:80]!r}")
    key_part, value_part = raw_item.split("=", 1)
    key_s = key_part.strip()
    val_s = value_part.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.]{1,64}", key_s):
        raise LabPlanError(
            "invalid_vmx_option_key",
            f"vmx option key {key_s!r} invalid: must match [A-Za-z0-9_.]{{1,64}} (no spaces, hyphens, quotes, backslashes or metachars)",
        )
    if not re.fullmatch(r"[A-Za-z0-9 ._-]{1,60}", val_s):
        raise LabPlanError(
            "invalid_vmx_option_value",
            f"vmx option value invalid: must match [A-Za-z0-9 ._-]{{1,60}} (no quotes, backslashes, newlines, $, &, ;, |, <> or metacharacter tokens)",
            {"key": key_s},
        )
    return key_s, val_s


def _build_vmx_auxiliary_reference_ps(vm_display: str, backup_display: str, lines_apply: list[str], expect_orig_sha: str | None) -> tuple[str, str]:
    apply_lines_ps = "\n".join(ps_literal(ln) for ln in lines_apply)
    apply_script = "\n".join([
        "$ErrorActionPreference = 'Stop'",
        f"$VmxPath = {ps_literal(vm_display)}",
        f"$BackupPath = {ps_literal(backup_display)}",
        "if (-not (Test-Path -LiteralPath $VmxPath -PathType Leaf)) { throw ('VMX target missing: ' + $VmxPath) }",
        "if (Test-Path -LiteralPath $BackupPath -PathType Leaf) { throw ('Refusing to overwrite existing backup without operator rename: ' + $BackupPath) }",
        "Copy-Item -LiteralPath $VmxPath -Destination $BackupPath -Force",
        "$origHash = (Get-FileHash -LiteralPath $VmxPath -Algorithm SHA256).Hash.ToLowerInvariant()",
        "$bakHash = (Get-FileHash -LiteralPath $BackupPath -Algorithm SHA256).Hash.ToLowerInvariant()",
        "if ($origHash -ne $bakHash) { throw 'Backup byte hash mismatch after copy — refusing to touch .vmx' }",
        "Write-Output ('VMX_BACKUP_VERIFIED_SHA256=' + $origHash)",
        "$addedLines = @(",
        apply_lines_ps,
        ")",
        "Add-Content -LiteralPath $VmxPath -Value $addedLines -Encoding ASCII",
        "$afterText = Get-Content -LiteralPath $VmxPath -Raw",
        "foreach ($l in $addedLines) { if (-not $afterText.Contains($l)) { throw ('Applied line missing from re-read .vmx: ' + $l) } }",
        "Write-Output 'VMX_BACKUP_AND_APPLY_STRING_TEMPLATE_STEPS_VERIFIED'",
        "",
    ])
    expected_line = (
        f"$ExpectedHash = {ps_literal(expect_orig_sha)}"
        if expect_orig_sha is not None
        else "$ExpectedHash = '' # fill pre-edit SHA recorded in step 3 manifest by operator"
    )
    rollback_script = "\n".join([
        "$ErrorActionPreference = 'Stop'",
        f"$VmxPath = {ps_literal(vm_display)}",
        f"$BackupPath = {ps_literal(backup_display)}",
        expected_line,
        "if (-not (Test-Path -LiteralPath $BackupPath -PathType Leaf)) { throw ('VMX backup missing: ' + $BackupPath) }",
        "if ([string]::IsNullOrWhiteSpace($ExpectedHash)) { $ExpectedHash = (Get-FileHash -LiteralPath $BackupPath -Algorithm SHA256).Hash.ToLowerInvariant() }",
        "$BackupHashCheck = (Get-FileHash -LiteralPath $BackupPath -Algorithm SHA256).Hash.ToLowerInvariant()",
        "if ($BackupHashCheck -ne $ExpectedHash.ToLowerInvariant()) { throw 'Backup file hash differs from expected original pre-edit SHA — improper rollback!' }",
        "Copy-Item -LiteralPath $BackupPath -Destination $VmxPath -Force",
        "$restoredHash = (Get-FileHash -LiteralPath $VmxPath -Algorithm SHA256).Hash.ToLowerInvariant()",
        "if ($restoredHash -ne $ExpectedHash.ToLowerInvariant()) { throw 'Rolled-back .vmx SHA does not match pre-edit expected SHA' }",
        "Write-Output ('VMX_ROLLBACK_VERIFIED_SHA256=' + $restoredHash)",
        "",
    ])
    return apply_script, rollback_script


def build_vmware_vmx_fp_plan(
    *,
    vm_name: str = "VMware-Lab-Generic",
    profile: str = "reflect_host_smbios_plus_cpuid_vendor",
    vmx_options: list[str] | None = None,
    vmx_file_host_path: str | None = None,
    original_checkpoint_name: str = "PreVmxFpCleanup",
    lease_owner: str = "vmx-fp-operator",
    case_name: str = "hypervisor-lab",
    lease_ttl_s: int = 3600,
    checkpoint_name: str | None = None,
) -> dict[str, Any]:
    validate_vm_name(vm_name)
    validate_owner_id(lease_owner, "lease_owner")
    _validate_case_owner(case_name)
    lesc = lease_ttl_s
    _require_int_in_range(lesc, "lease_ttl_s", 600, 86400)
    if profile not in VMX_PROFILE_LINES:
        raise LabPlanError("invalid_vmx_profile", f"profile must be one of {sorted(VMX_PROFILE_LINES.keys())} (got {profile!r})")
    chk_raw = checkpoint_name if checkpoint_name is not None else original_checkpoint_name
    validate_snapshot_name(chk_raw, "original_checkpoint_name")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", chk_raw) or ".." in chk_raw:
        raise LabPlanError("invalid_vmware_snapshot_name", "VMware snapshot/checkpoint label must match [A-Za-z0-9_.-]{1,80} with no '..'")
    if vmx_options is not None and (not isinstance(vmx_options, (list, tuple))):
        raise LabPlanError("vmx_options_must_be_list", "vmx_options must be a list/tuple of KEY=VALUE strings or None")

    ordered_kv: list[tuple[str, str, str]] = []
    seen_keys: dict[str, str] = {}
    notes: list[str] = []
    for pk, pv in VMX_PROFILE_LINES[profile]:
        seen_keys[pk.lower()] = pv
        ordered_kv.append((pk, pv, "preset"))

    for raw_it in (list(vmx_options or [])):
        k_c, v_c = _parse_one_vmx_custom_pair(raw_it)
        k_norm = k_c.lower()
        if k_norm in seen_keys:
            if seen_keys[k_norm] != v_c:
                raise LabPlanError(
                    "incompatible_vmx_override_conflict",
                    f"Custom .vmx option {k_c}={v_c!r} conflicts with already planned value {seen_keys[k_norm]!r} for the same key — refusing ambiguous duplicate lines",
                    {"key": k_c},
                )
            notes.append(f"deduplicated_identical_vmx_option:{k_c}")
            continue
        seen_keys[k_norm] = v_c
        ordered_kv.append((k_c, v_c, "custom_pair"))
        notes.append(f"custom_key_added_no_officialvmx_key_research_assumed:{k_c}")

    settings = [
        {
            "key": k,
            "value": v,
            "line": f'{k} = "{v}"',
            "origin": origin_kind,
            "origin_note": (
                "preset_advanced_vmx_convention_verify_in_guest"
                if origin_kind == "preset"
                else "user_supplied_vmx_key_flag_no_research_assumption"
            ),
        }
        for (k, v, origin_kind) in ordered_kv
    ]
    lines_apply = [s_d["line"] for s_d in settings]
    lines_block = "\n".join(lines_apply) + "\n"

    original_sha: str | None = None
    original_size: int | None = None
    vmx_path_str: str | None = None
    warnings: list[str] = []
    if vmx_file_host_path is not None:
        if not isinstance(vmx_file_host_path, str) or not vmx_file_host_path.strip():
            raise LabPlanError("vmx_file_host_path_invalid_type", "vmx_file_host_path must be a non-empty string path or None")
        p_vm = Path(vmx_file_host_path).expanduser()
        if not p_vm.is_file():
            raise LabPlanError("vmx_file_host_path_missing", f"vmx_file_host_path is not an existing host .vmx file: {p_vm}")
        if p_vm.suffix.lower() != ".vmx":
            raise LabPlanError("vmx_file_host_path_extension_invalid", f"vmx_file_host_path must end in .vmx (got {p_vm.name})")
        original_sha, original_size = sha256_file(p_vm)
        if original_sha == "" or not original_size:
            raise LabPlanError("vmx_file_host_path_empty", ".vmx input file is empty (0 bytes)")
        vmx_path_str = str(p_vm.resolve())
    else:
        warnings.append("Optional vmx_file_host_path argument was omitted, so original_vmx_sha256 is null; capture Get-FileHash of the .vmx backup and store it in the step-3 evidence manifest BEFORE editing.")

    vmx_display_for_doc = vmx_path_str if vmx_path_str is not None else "<absolute-host-path-to-vm.vmx>"
    backup_display_for_doc = f"{vmx_display_for_doc}.mred-bak"
    ps_apply_ref, ps_rollback_ref = _build_vmx_auxiliary_reference_ps(vmx_display_for_doc, backup_display_for_doc, lines_apply, original_sha)

    lease_c = _build_base_lease_contract(vm_name, lease_owner, case_name, lesc)

    workflow_ids = [
        "0.acquire_vm_lease",
        "1.vmware_checkpoint_or_host_snapshot_before_vmx_change",
        "2.power_off_guest_cleanly_before_vmx_edit",
        "3.backup_and_hash_vmconfig",
        "4.apply_vmx_lines_and_power_on",
        "5.bounded_probe_run_and_offline_verify",
        "6.rollback_restore_prior_vmx_contents_by_sha256",
        "7.release_lease_in_finally",
    ]
    ordered_workflow: list[dict[str, Any]] = [
        {
            "step": 0,
            "id": workflow_ids[0],
            "action_type": "lease_command_string_only_plus_re_vm_lock_instance",
            "dry_run_only": True,
            "command_or_note": lease_c["acquire_command"],
            "additional_lock_step_string": lease_c["re_vm_lock_context_note"],
            "rollback_note": "Only release with exact owner/token in stage 7; never force-steal another operator's lease.",
        },
        {
            "step": 1,
            "id": workflow_ids[1],
            "action_type": "vmware_snapshot_mcp_or_operator_string_only",
            "dry_run_only": True,
            "vmware_snapshot_name": chk_raw,
            "command_or_note": "Capture VMware snapshot before touching host .vmx (windbg-vmware VM snapshot helper or authorized VMware PowerCLI/Workstation GUI operator step) and confirm snapshot name exists in VM inventory.",
            "rollback_note": "Snapshot rollback returns guest disk/memory state chosen by operator to clean pre-edit snapshot; pair with file-based .mred-bak restore because host .vmx is NOT part of guest virtual disk.",
        },
        {
            "step": 2,
            "id": workflow_ids[2],
            "action_type": "manual_or_mcp_operator_step_string_only",
            "dry_run_only": True,
            "command_or_note": "Shut down VMware guest operating system cleanly and confirm VM is powered Off so VMware Workstation does not write cached VMX settings back from memory over your edits.",
            "verify_guest_stopped_or_snapshot_pinned_first": True,
            "rollback_note": "Keep VM powered Off until .mred-bak restore and SHA check finish.",
        },
        {
            "step": 3,
            "id": workflow_ids[3],
            "action_type": "backup_and_sha256_strings_only",
            "dry_run_only": True,
            "command_or_note": f"Copy original .vmx to {backup_display_for_doc}; record its byte size and SHA-256 BEFORE any append/merge; refuse overwrite of an existing backup file.",
            "backup_path_label": backup_display_for_doc,
            "captured_original_sha256_at_plan_time": original_sha,
            "expected_runner_save_manifest_json_content": {
                "original_vmx_sha256": "<record Get-FileHash result here BEFORE step 4>" if original_sha is None else original_sha,
                "original_vmx_size_bytes": "<record byte size before step 4>" if original_size is None else original_size,
                "backup_path_label": backup_display_for_doc,
            },
            "rollback_note": "This backup file is the authoritative byte source for step 6 restore.",
        },
        {
            "step": 4,
            "id": workflow_ids[4],
            "action_type": "apply_lines_string_and_reboot_vm_string",
            "dry_run_only": True,
            "lines_to_add": list(lines_apply),
            "command_or_note": "POSIX-free single-host operator append text block below into host VMX file AFTER verified backup while VM is Off; then re-read file verifying keys, review vmware.log settings lines, power VM on.",
            "power_shell_apply_reference_string_only": ps_apply_ref,
            "rollback_note": "Never leave partially overridden keys; step 6 restores exact prior bytes.",
        },
        {
            "step": 5,
            "id": workflow_ids[5],
            "action_type": "guest_fingerprint_probe_operator_strings",
            "dry_run_only": True,
            "command_or_note": f"Generate guest read-only probe scripts via dry-run builder `python tools/ReHypervisorLab.py plan-fingerprint-audit --experiment-id vmx_after --vm-name {vm_name}`; run them only inside the guest through operator-officiated execution channel, then run `ReHypervisorLab.py verify-fingerprint --before <path> --after <path>` locally.",
            "command_validation_note": "Guest probe scripts are separate fingerprint planner outputs; never executed by this tool.",
            "rollback_note": "Even if strings appear reduced, inspect interface signature and CPUID leaf consistency report before progressing.",
        },
        {
            "step": 6,
            "id": workflow_ids[6],
            "action_type": "restore_vmx_file_bytes_and_verify_sha256_strings",
            "dry_run_only": True,
            "command_or_note": f"With VM Off restore via PowerShell `Copy-Item -LiteralPath '<backup_vm_file>' -Destination '<target_vmx_file>' -Force` from {backup_display_for_doc} over {vmx_display_for_doc} and verify Get-FileHash -Algorithm SHA256 of restored .vmx equals pre-edit recorded SHA. Guest disk snapshot revert also is optional separately — NEVER assume guest disk checkpoint rollbacks host .vmx.",
            "power_shell_rollback_reference_string_only": ps_rollback_ref,
            "inverse_line_removal_by_key_alternative": list(s_d["key"] for s_d in settings),
            "rollback_note": "Confirm restored SHA equals pre-edit SHA before powering VM back to normal working load.",
        },
        {
            "step": 7,
            "id": workflow_ids[7],
            "action_type": "lease_and_re_vm_lock_release_in_finally_last",
            "dry_run_only": True,
            "in_finally": True,
            "is_last": True,
            "command_or_note": lease_c["release_command_finally"],
            "lock_release_pattern_note": "In outer try...finally exit ReVmLock context (re_vm_lock.release(record) runs inside __exit__) and execute re_memory.py release as final operation after verifying VM state/lease absence check via status.",
            "rollback_note": "Lease release is never skipped on exception; escalate incident if restore hash check failed rather than reporting clean.",
        },
    ]
    warnings.extend([
        'hypervisor.cpuid.v0 = "FALSE" targets VMware hypervisor CPUID configuration convention. Exact 0x40000000 vendor leaf and hypervisor-present/backend leaf behaviour varies by VMware Workstation build — verify with bundled plan-fingerprint-audit / verify-fingerprint before/after probes, never assume complete concealment from one flag.',
        "CPUID vendor masking alone does NOT remove VMware PCI PNP/device vendor identifiers (USB/SCSI NIC PCI VEN_15AD etc.), SMBIOS/firmware artifacts, synthetic MSR interface responses, or rdtsc VM-exit timing signatures.",
        "This plan is for VMware Workstation/Fusion .vmx configurations ONLY. It applies zero guidance to Microsoft closed-source Hyper-V hvix64/hvax64 (setting .vmx strings on a Hyper-V target does nothing to hvix64 and vice versa).",
        "SMBIOS.reflectHost = TRUE passes physical host SMBIOS vendor/model/BIOS info into guest (reduces default virtual vendor strings but exposes real host model/BIOS strings). Check host inventory/asset tags and software HWID/license binding impact before using that profile; restore .mred-bak after test.",
        VMWARE_VMX_SECONDARY_SOURCE_CAVEAT,
        "Do not paste captured SMBIOS strings, UUIDs, hashes of serials or host board identifiers into public web searches — all analysis runs locally.",
    ])
    if any(item_s["key"].lower() == "smbios.reflecthost" for item_s in settings):
        warnings.append("Explicit active setting SMBIOS.reflectHost = TRUE is enabled in this profile: host physical SMBIOS strings WILL replace virtual board strings (check host asset tags & licensing).")

    rollback_strings = [
        "Preserve original .vmx pre-edit SHA-256 and byte size before any edit; store backup manifest in host evidence folder.",
        "Run guest read-only fingerprint probe after boot and pull result JSON locally with SHA-256 check.",
        "Power off VMware guest cleanly before touching host .vmx config.",
        f"Restore exact original bytes from backup {backup_display_for_doc} to {vmx_display_for_doc} (verify SHA-256 equals pre-edit SHA).",
        "Optionally revert first-step VMware snapshot ONLY in coordination with VM admin after explicit check — snapshot revert alone does not guarantee host .vmx rollback.",
        "Verify VM power state and boot to normal baseline after rollback restore.",
        f"Last in outer finally: release vm:{vm_name} lease via re_memory.py ({lease_owner}) and let ReVmLock context exit, verifying lease absent in status.",
    ]

    return {
        "ok": True,
        "status": "pass",
        "tool": "ReHypervisorLab.py",
        "schema_version": SCHEMA_VERSION,
        "subcommand_mode": "plan-vmware-vmx-fp",
        "mode": "plan-vmware-vmx-fp",
        "plan_kind": "vmware_vmx_config_fingerprint_plan",
        "dry_run_only": True,
        "module_executes_nothing": True,
        "maturity_label": MATURITY_IMPLEMENTED_PLANNER,
        "planner_maturity_label": MATURITY_IMPLEMENTED_PLANNER,
        "vm_name": vm_name,
        "profile": profile,
        "lease_resource": f"vm:{vm_name}",
        "lease_owner": lease_owner,
        "case_name": case_name,
        "lease": lease_c,
        "vmware_snapshot_name": chk_raw,
        "original_checkpoint_name": chk_raw,
        "vmx_file_host_path": vmx_path_str,
        "original_vmx_sha256": original_sha,
        "original_vmx_size_bytes": original_size,
        "settings": settings,
        "vmx_lines_to_apply": lines_apply,
        "vmx_lines_text": lines_block,
        "lines_to_remove_by_key_on_rollback": [s_d["key"] for s_d in settings],
        "option_processing_notes": notes,
        "ordered_workflow": ordered_workflow,
        "rollback_steps": rollback_strings,
        "vmx_backup_apply_reference_ps_script_text": ps_apply_ref,
        "vmx_rollback_reference_ps_script_text": ps_rollback_ref,
        "warnings": warnings,
        "references_urls": list(VMWARE_VMX_REFS.values()),
        "smbios_reflect_host_note": VMWARE_VMX_SECONDARY_SOURCE_CAVEAT,
        "closed_source_hvix64_untouched": True,
        "host_joined_command_preview_string_only_review": (
            '# Windows PowerShell operator review (never auto-run): lines to apply deterministic order:\n' + lines_block
        ),
    }


def build_vmware_vmx_plan(**kwargs: Any) -> dict[str, Any]:
    return build_vmware_vmx_fp_plan(**kwargs)

# ==================== END SEGMENT 03_vmx_plan.py ====================

# ==================== BEGIN SEGMENT 04a_vmm_provenance.py ====================
# Section 4a: custom VMM source card provenance, git HEAD file reads, patch files hashing/line stats, toolchains.

VMM_SOURCE_FAMILIES = ("custom_vtx_vmm", "qemu_kvm_source", "custom_uefi_edk2_hv")
CLOSED_HVIX_SOURCE_FAMILY_TOKENS = ("hvix64", "hvax64", "microsoft_hvix64", "microsoft_hyperv", "hyperv_closed_source")
VMM_TOOLCHAINS = ("msvc_wdk", "cmake_msvc_vmm", "edk2_uefi_boot_flow", "qemu_kvm_source_stack")
MAX_PATCH_BYTES_FOR_SOURCE_CARD = 64 * 1024 * 1024
MAX_GIT_REF_FILE_BYTES = 8192
MAX_PACKED_REFS_BYTES = 20 * 1024 * 1024
PATCH_FORBIDDEN_SECRET_KEY_TOKENS = ("password", "secret", "token", "privatekey", "private_key", "credential", "apikey", "api_key")

TEST_SIGNING_APPLY_CMD_EXACT = 'bcdedit.exe /set "{current}" testsigning on'
TEST_SIGNING_OFF_CMD_EXACT = 'bcdedit.exe /set "{current}" testsigning off'
TEST_SIGNING_ENUM_READ_CMD = 'bcdedit.exe /enum "{current}"'

VMM_BASIC_HTTP200_URLS = [
    "https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option",
    "https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set",
    "https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/feature-discovery",
    "https://docs.hyperdbg.org/commands/extension-commands/hide",
]
QEMU_KVM_HTTP200_URLS = [
    "https://www.qemu.org/docs/master/devel/build-system.html",
    "https://docs.kernel.org/virt/kvm/index.html",
]
HYPERDBG_UNHIDE_HTTP200_URL = "https://docs.hyperdbg.org/commands/extension-commands/unhide"


def _validate_commit_sha40(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", value.strip()) or len(value.strip()) != 40:
        raise LabPlanError(
            "require_full_40_hex_commit_sha",
            f"source_commit_sha must be a full 40-character hexadecimal Git commit SHA (short hashes or other tokens are refused, got {value!r})",
        )
    return value.strip().lower()


def _validate_repo_uri(uri: Any) -> str:
    if uri is None:
        return ""
    if not isinstance(uri, str):
        raise LabPlanError("invalid_source_repo_uri", "source_repo_uri must be a string")
    if uri == "":
        return ""
    bad_tokens = (" ", "\t", "\r", "\n", "'", '"', ";", "|", "$", "`", "<", ">")
    if any(bt in uri for bt in bad_tokens):
        raise LabPlanError("invalid_source_repo_uri", f"source_repo_uri contains forbidden whitespace, quote or shell token characters: {uri[:60]!r}")
    https_ok = re.fullmatch(r"https://[A-Za-z0-9./_#@:+~-]{3,240}", uri) is not None
    plain_repo_style_ok = re.fullmatch(r"[A-Za-z0-9._:/+@-]{3,200}", uri) is not None and "/" in uri
    if not (https_ok or plain_repo_style_ok):
        raise LabPlanError("invalid_source_repo_uri", f"source_repo_uri failed strict URI grammar: {uri[:120]!r}")
    return uri


def _inspect_local_git_checkout(repo_root: Path, commit_sha40: str) -> dict[str, Any]:
    notes: list[str] = []
    dotgit = repo_root / ".git"
    git_dir: Path | None = None
    dotgit_kind = "no_dot_git_directory_or_pointer"
    if dotgit.is_dir():
        git_dir = dotgit
        dotgit_kind = "directory_dot_git"
    elif dotgit.is_file():
        try:
            raw_g = dotgit.read_bytes()[:MAX_GIT_REF_FILE_BYTES]
            txt_g = raw_g.decode("utf-8").strip()
            if txt_g.startswith("gitdir:"):
                gp_str = txt_g.split(":", 1)[1].strip()
                gp = Path(gp_str)
                candidate = (gp if gp.is_absolute() else (repo_root / gp)).resolve()
                if candidate.is_dir():
                    git_dir = candidate
                    dotgit_kind = "gitfile_worktree_pointer_resolved_to_directory"
                else:
                    notes.append("gitfile_pointer_target_directory_missing_safely_not_read_elsewhere")
        except (OSError, UnicodeDecodeError) as exc:
            notes.append(f"gitfile_pointer_read_failed:{type(exc).__name__}")

    head_kind = "no_git_metadata"
    ref_name: str | None = None
    resolved_hex: str | None = None
    evidence_source = "unavailable"
    packed_refs_scanned = False

    if git_dir is not None:
        head_path = git_dir / "HEAD"
        try:
            if head_path.is_file() and head_path.stat().st_size <= MAX_GIT_REF_FILE_BYTES:
                raw_h = head_path.read_bytes()[:MAX_GIT_REF_FILE_BYTES]
                head_txt = raw_h.decode("utf-8").strip()
                if head_txt.startswith("ref:"):
                    ref_candidate = head_txt.split(":", 1)[1].strip()
                    if (
                        ref_candidate.startswith("refs/")
                        and ".." not in ref_candidate
                        and re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", ref_candidate)
                    ):
                        ref_name = ref_candidate
                        head_kind = "branch_ref"
                        git_base_real = str(git_dir.resolve()) + os.sep
                        loose_path = (git_dir / ref_name).resolve()
                        if str(loose_path).startswith(git_base_real) and loose_path.is_file() and loose_path.stat().st_size <= MAX_GIT_REF_FILE_BYTES:
                            loose_txt = loose_path.read_bytes().decode("ascii", errors="strict").strip()
                            tok0 = loose_txt.split()[0] if loose_txt else ""
                            if re.fullmatch(r"[0-9a-fA-F]{40}", tok0):
                                resolved_hex = tok0.lower()
                                evidence_source = "loose_ref_file_hex_sha"
                        if resolved_hex is None:
                            packed_path = git_dir / "packed-refs"
                            if packed_path.is_file():
                                if packed_path.stat().st_size <= MAX_PACKED_REFS_BYTES:
                                    packed_refs_scanned = True
                                    with open(packed_path, "r", encoding="ascii", errors="ignore") as fh_p:
                                        for line_idx, ln in enumerate(fh_p):
                                            if line_idx >= 200000:
                                                notes.append("packed_refs_scan_stopped_at_line_cap_200000")
                                                break
                                            s_ln = ln.strip()
                                            if not s_ln or s_ln.startswith("#") or s_ln.startswith("^"):
                                                continue
                                            pieces = s_ln.split(" ", 1)
                                            if len(pieces) == 2 and pieces[1].strip() == ref_name and re.fullmatch(r"[0-9a-fA-F]{40}", pieces[0]):
                                                resolved_hex = pieces[0].lower()
                                                evidence_source = "packed_refs_matching_ref_line_hex_sha"
                                                break
                                else:
                                    notes.append("packed_refs_file_exceeds_20mib_cap_not_scanned")
                    else:
                        notes.append("HEAD_ref_name_failed_safe_branches_regex_validation")
                else:
                    tok_h = head_txt.split()[0] if head_txt else ""
                    if re.fullmatch(r"[0-9a-fA-F]{40}", tok_h):
                        head_kind = "detached_head_or_ref_file"
                        resolved_hex = tok_h.lower()
                        evidence_source = "HEAD_direct_40_hex_sha"
                    else:
                        head_kind = "unread_head"
                        notes.append("HEAD_file_content_was_neither_ref_name_nor_full_40_hex")
            elif not head_path.is_file():
                notes.append("no_HEAD_file_inside_resolved_git_directory")
            else:
                notes.append("HEAD_file_exceeds_8192_byte_cap_not_read")
        except (OSError, UnicodeDecodeError) as exc:
            notes.append(f"local_git_head_file_read_error:{type(exc).__name__}")

    if resolved_hex is not None:
        state = "match" if resolved_hex == commit_sha40 else "differs"
        prov_label = "observed_git_file_match" if state == "match" else "observed_git_head_differs_from_supplied_commit_record"
        consistent_flag: bool | None = True if state == "match" else False
        commit_status_str = "verified_against_git_refs_files" if state == "match" else "unverified_packed_or_unread_git_ref_file"
    else:
        state = "no_git_metadata"
        prov_label = "unproven_source_checkout_identity"
        consistent_flag = None
        commit_status_str = "unverified_packed_or_unread_git_ref_file"

    return {
        "resolved_repo_root_string": str(repo_root),
        "dotgit_kind": dotgit_kind,
        "head_kind": head_kind if head_kind in ("branch_ref", "detached_head_or_ref_file") else "unread_head",
        "head_kind_detailed_state": head_kind,
        "ref_name": ref_name,
        "head_resolved_commit_sha": resolved_hex,
        "supplied_commit_sha": commit_sha40,
        "head_resolved_evidence_source_label": evidence_source,
        "packed_refs_scanned_for_ref_line": packed_refs_scanned,
        "supplied_commit_matches_checked_local_head": consistent_flag,
        "head_vs_commit_state": state,
        "provenance_label": prov_label,
        "source_repo_commit_verification_status": commit_status_str,
        "can_claim_checkout_tree_matches_requested_commit_now": state == "match",
        "notes": notes,
        "file_reads_only_no_git_subprocess": True,
    }


def _summarize_unified_patch_streaming(patch_path_str: str) -> dict[str, Any]:
    p = Path(patch_path_str).expanduser()
    try:
        if not p.is_file():
            raise LabPlanError("patch_file_too_large_or_missing_or_empty", f"patch_file_host_path does not point to an existing regular file: {p}")
        st_size = p.stat().st_size
    except LabPlanError:
        raise
    except OSError as exc:
        raise LabPlanError("patch_file_stat_error", f"Could not stat patch file: {exc}") from exc
    if st_size <= 0 or st_size > MAX_PATCH_BYTES_FOR_SOURCE_CARD:
        raise LabPlanError(
            "patch_file_too_large_or_missing_or_empty",
            f"patch file size {st_size} must be in 1..{MAX_PATCH_BYTES_FOR_SOURCE_CARD} (64 MiB) bytes",
            {"size_bytes": st_size, "max_cap_bytes": MAX_PATCH_BYTES_FOR_SOURCE_CARD},
        )

    sha_hex, full_size = sha256_file(p)
    with open(p, "rb") as fb_head:
        first_64k = fb_head.read(65536)
    has_null_prefix = b"\x00" in first_64k

    max_lines = 4000000
    lines_total = 0
    git_diff_headers = 0
    hunk_headers = 0
    added_lines = 0
    removed_lines = 0
    touched_file_header_count = 0
    ordered_path_first32: list[str] = []
    seen_unique_paths: set[str] = set()
    paths_tracker_capped = False
    max_lines_cap_hit_flag = False

    try:
        with open(p, "rb") as fh:
            for raw_ln in fh:
                if lines_total >= max_lines:
                    max_lines_cap_hit_flag = True
                    break
                lines_total += 1
                line_s = raw_ln.decode("utf-8", errors="replace").rstrip("\r\n")
                if line_s.startswith("diff --git "):
                    git_diff_headers += 1
                if line_s.startswith("@@") and "@@" in line_s[2:200]:
                    hunk_headers += 1
                if line_s.startswith("+") and not line_s.startswith("+++"):
                    added_lines += 1
                elif line_s.startswith("-") and not line_s.startswith("---"):
                    removed_lines += 1
                if line_s.startswith("+++ ") and not line_s.startswith("+++ /dev/null"):
                    touched_file_header_count += 1
                    tail_p = line_s[4:].split("\t", 1)[0].strip()
                    if tail_p.startswith("b/"):
                        tail_p = tail_p[2:]
                    safe_preview = "".join(ch if (ch.isalnum() or ch in "._/\\-") else "_" for ch in tail_p)[:256]
                    if safe_preview and safe_preview not in ordered_path_first32 and len(ordered_path_first32) < 32:
                        ordered_path_first32.append(safe_preview)
                    if len(seen_unique_paths) < 4096:
                        seen_unique_paths.add(safe_preview)
                    else:
                        if safe_preview not in seen_unique_paths:
                            paths_tracker_capped = True
    except OSError as exc:
        raise LabPlanError("patch_file_stream_read_failed", f"Failed while streaming patch lines: {exc}") from exc

    has_hunks = hunk_headers > 0
    return {
        "host_path": str(p.resolve()),
        "patch_sha256": sha_hex,
        "patch_sha256_lowerhex": sha_hex,
        "patch_sha256_verified_at_plan_time": True,
        "patch_size_bytes": full_size,
        "patch_stream_summary": {
            "lines_total": lines_total,
            "git_diff_file_header_lines": git_diff_headers,
            "git_diff_file_headers": git_diff_headers,
            "unified_hunk_header_lines": hunk_headers,
            "hunk_headers": hunk_headers,
            "added_lines": added_lines,
            "removed_lines": removed_lines,
            "plus_plus_plus_file_path_lines_excluding_devnull": touched_file_header_count,
            "touched_target_paths_preview": list(ordered_path_first32),
            "touched_paths_unique_first32": list(ordered_path_first32),
            "distinct_normalized_touched_paths_count_min_seen": len(seen_unique_paths),
            "touched_paths_more_flagged": bool(len(ordered_path_first32) >= 32 or paths_tracker_capped or (touched_file_header_count > len(ordered_path_first32))),
            "streamed_lines_max_cap": max_lines,
            "stream_stopped_at_line_cap": max_lines_cap_hit_flag,
            "streamed_line_by_line_memory_bounded": True,
        },
        "contains_null_bytes_in_first_64kb": has_null_prefix,
        "contains_unified_hunk_headers": has_hunks,
        "looks_like_unified_diff_patch": has_hunks,
        "patch_format_notes": [] if has_hunks else ["No unified hunk headers matched — patch may be non-unified / meta-only / binary-format diff; verify manually before applying."],
        "warnings": (["patch_contains_null_bytes_check_unified_diff_text"] if has_null_prefix else []),
    }


def _validate_and_sanitize_build_metadata(metadata: dict[str, str] | None) -> dict[str, str]:
    result: dict[str, str] = {
        "planner_tool_name": "ReHypervisorLab.py",
        "planner_provenance_maturity_label": MATURITY_IMPLEMENTED_PLANNER,
    }
    if metadata is None:
        return result
    if not isinstance(metadata, dict):
        raise LabPlanError("toolchain_metadata_must_be_dict", "Toolchain metadata must be a dict of string keys -> string values")
    if len(metadata) > 128:
        raise LabPlanError("toolchain_metadata_too_many_entries", "Toolchain metadata exceeds 128-entry cap")
    for k, v in metadata.items():
        if not isinstance(k, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", k):
            raise LabPlanError("invalid_build_metadata_key", f"Invalid metadata key token: {k!r}")
        kl = k.lower()
        if any(tok in kl for tok in PATCH_FORBIDDEN_SECRET_KEY_TOKENS):
            raise LabPlanError("forbidden_secret_field_in_build_metadata", f"Metadata key {k!r} looks like a secret/credential/token key — refusing to export secrets into build cards")
        if not isinstance(v, str) or len(v) > 200 or any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
            raise LabPlanError("invalid_build_metadata_value", f"Metadata value for key {k!r} must be printable string <=200 chars without control chars")
        result[k] = v
    return result


def _build_toolchain_descriptor(toolchain: str, build_jobs: int, driver_service_name: str) -> dict[str, Any]:
    if toolchain not in VMM_TOOLCHAINS:
        raise LabPlanError("invalid_vmm_toolchain", f"vmm_toolchain must be one of {list(VMM_TOOLCHAINS)} (got {toolchain!r})")
    jobs = _require_int_in_range(build_jobs, "build_jobs", 1, 32)
    refs = list(VMM_BASIC_HTTP200_URLS)
    extra_meta: dict[str, Any] = {}

    if toolchain == "msvc_wdk":
        body = {
            "toolchain": toolchain,
            "language_environment_family": "MSVC + Windows Driver Kit (WDK / EWDK kernel-mode build on Windows x64)",
            "environment_setup_note": "Run on an authorized Windows build machine with WDK 10+ inside an x64 Native Tools Command Prompt or EWDK LaunchBuildEnv.cmd session. Strings only, never executed by planner.",
            "argv_token_templates_for_manual_shell": [
                ["msbuild.exe", "YourDriverProject.vcxproj", "/m", "/p:Configuration=Release", "/p:Platform=x64"],
            ],
            "expected_output_candidates": [
                f"x64\\Release\\{driver_service_name}.sys",
            ],
            "platform_caveats": [
                "Kernel driver builds require WDK headers/libraries; plain cl.exe alone is insufficient without WDK kit system environment variables.",
                "Unsigned .sys drivers require appropriate signing policy on test machine (see testsigning & Secure Boot & HVCI read-only preflight strings).",
            ],
            "strings_are_manual_dry_run_descriptors_only": True,
        }
    elif toolchain == "cmake_msvc_vmm":
        body = {
            "toolchain": toolchain,
            "language_environment_family": "CMake -> MSVC / Ninja generator build on Windows host (x64 environment)",
            "environment_setup_note": "CMake >=3.20 + MSVC toolchain installed in x64 Developer Prompt environment. Strings only, never executed.",
            "argv_token_templates_for_manual_shell": [
                ["cmake", "-S", ".", "-B", "build", "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release"],
                ["cmake", "--build", "build", "--config", "Release", "--parallel", str(jobs)],
            ],
            "generator_field_notes": "If Ninjabuild directory CMake version generator string needs specification on MSVC use CMakePresets.json with architecture x64 and toolset host=x64 — tokens contain no embedded quotes.",
            "expected_output_candidates": ["build\\Release output directory depending on CMake project targets"],
            "platform_caveats": ["CMake project naming/output target directory differs per driver project layout."],
            "strings_are_manual_dry_run_descriptors_only": True,
        }
    elif toolchain == "edk2_uefi_boot_flow":
        body = {
            "toolchain": toolchain,
            "language_environment_family": "EDK2 UEFI build system (cross compilation via GCC/CLANGPDB toolchain environments)",
            "environment_setup_note": "Run inside a deliberate EDK2 source tree build environment configured per edksetup setup flow (do not paste bash scripts directly into Windows PowerShell). Strings only.",
            "bash_shell_examples_never_run_on_vm_or_by_tool": [
                "source ./edksetup.sh",
                "build -a X64 -t CLANGPDB -b RELEASE -p OvmfPkg/OvmfPkgX64.dsc",
            ],
            "edk2_module_entry_params_note": "MSVC / CLANGPDB toolchain tag must match the EDK2 BaseTools tag configured in operator environment; -p path must match the target package DSC file.",
            "expected_output_candidates": ["ConfirmPkg/Build directory <TARGET>_RELEASE_<TOOLCHAIN_TAG>/X64 ... .efi or .dll/.lib module output according to INF build rules"],
            "platform_caveats": [
                "Bare-kernel/UEFI hypervisor flows execute before boot environment; Secure Boot policy blocks unsigned EFI modules unless signed chain or Secure Boot disabled on firmware by authorized operator.",
                "UEFI NVRAM boot options and variables may persist OUTSIDE guest virtual-disk checkpoint snapshots (especially across VM firmware state/config between Hyper-V/VMware/Firmware NVRAM implementations): re-query post-rollback and verify firmware settings rather than blindly assuming byte restore!",
                "UEFI firmware/module changes can hang VM before Windows loader -> baseline checkpoint restore is mandatory recovery barrier.",
            ],
            "strings_are_manual_dry_run_descriptors_only": True,
        }
    else:
        refs.extend(QEMU_KVM_HTTP200_URLS)
        extra_meta["source_url_notes"] = "QEMU build docs + Linux KVM documentation verified HTTP 200."
        body = {
            "toolchain": toolchain,
            "language_environment_family": "QEMU / KVM source stack on Linux (x86_64 guest target software emulation or KVM hardware acceleration)",
            "environment_setup_note": "Linux build host with QEMU build dependencies, Meson, Ninja, KVM headers and hardware/hypervisor support. Requires Linux KVM (/dev/kvm) for KVM backend; strings only never executed.",
            "argv_token_templates_for_manual_shell": [
                ["./configure", "--target-list=x86_64-softmmu", "--enable-kvm", "--prefix=/opt/mred-vmm-qemu"],
                ["ninja", "-C", "build", "-j", str(jobs)],
            ],
            "expected_output_candidates": ["<build_dir>/qemu-system-x86_64"],
            "platform_caveats": [
                "QEMU TCG (software CPU emulation) vs KVM (hardware VT-x/AMD-V acceleration) have vastly different fingerprint and timing profiles; document accelerator mode used.",
                "KVM module/kernel loading on Secure Boot Linux hosts still enforces kernel module signing policy; custom KVM kernel modules require matching kernel headers and policy; exporting as pure dry-run strings.",
                "Nested KVM inside VMware/Hyper-V guest requires outer VT-x/AMD-V exposure plus nested SVM/VT-x capability; bit-hiding leaves inside outer hypervisor still visible to nested KVM.",
            ],
            "strings_are_manual_dry_run_descriptors_only": True,
        }
    body["references_http200_verified"] = list(refs)
    body["source_reference_notes"] = extra_meta
    body["build_jobs_parameter"] = jobs
    return body

# ==================== END SEGMENT 04a_vmm_provenance.py ====================

# ==================== BEGIN SEGMENT 04b_vmm_lifecycle_helpers.py ====================
# Section 4b: clean custom VMM provenance, preflight strings and validated load/unload template helpers.

TESTSIGNING_APPLY_CMD_STR = 'bcdedit.exe /set "{current}" testsigning on'
TESTSIGNING_OFF_CMD_STR = 'bcdedit.exe /set "{current}" testsigning off'
TESTSIGNING_ENUM_READ_PS_STR = f"bcdedit.exe /enum {ps_literal('{current}')}"


def _vmm_artifact_and_patch_provenance(
    *,
    patch_file_host_path: str,
    commit_sha40: str,
    source_repo_host_path: str | os.PathLike[str] | None,
    expected_artifacts_host_paths: list[str | os.PathLike[str]] | None,
    guest_lab_dir_ok: str,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    if source_repo_host_path is None:
        repo_path_str: str | None = None
        git_info: dict[str, Any] = {
            "supplied_commit_sha": commit_sha40,
            "head_kind": "unread_head",
            "head_vs_commit_state": "no_git_metadata",
            "provenance_label": "unproven_source_checkout_identity",
            "source_repo_commit_verification_status": "unverified_packed_or_unread_git_ref_file",
            "head_resolved_commit_sha": None,
            "notes": ["source_repo_host_path not supplied — commit/tree provenance recorded as metadata only, never verified locally"],
        }
    else:
        if not isinstance(source_repo_host_path, (str, os.PathLike)) or not str(source_repo_host_path).strip():
            raise LabPlanError("source_repo_host_path_invalid", "source_repo_host_path must be a non-empty directory path string")
        try:
            repo_p = Path(str(source_repo_host_path)).expanduser().resolve()
            is_dir_ok = repo_p.is_dir()
        except OSError as exc:
            raise LabPlanError("source_repo_host_path_stat_error", f"Cannot stat source_repo_host_path: {exc}") from exc
        if not is_dir_ok:
            raise LabPlanError("source_repo_host_path_not_directory", f"source_repo_host_path directory missing: {repo_p}")
        repo_path_str = str(repo_p)
        git_info = _inspect_local_git_checkout(repo_p, commit_sha40)

    patch_info = _summarize_unified_patch_streaming(patch_file_host_path)

    art_entries: list[dict[str, Any]] = []
    used_names: set[str] = set()
    for raw_artifact in (expected_artifacts_host_paths or []):
        try:
            p_a = Path(str(raw_artifact)).expanduser()
            found_a = p_a.is_file()
        except OSError as exc:
            raise LabPlanError("expected_artifact_stat_error", f"Cannot stat expected artifact: {exc}") from exc
        if not found_a:
            raise LabPlanError("expected_artifact_missing_or_empty", f"Expected artifact does not exist as regular file: {p_a}")
        sha_a, sz_a = sha256_file(p_a)
        if sz_a <= 0:
            raise LabPlanError("expected_artifact_empty_zero_bytes", f"Expected artifact has 0 bytes: {p_a}")
        bname = p_a.name
        if not SAFE_ARTIFACT_BASENAME_RE.fullmatch(bname) or ".." in bname:
            raise LabPlanError("artifact_basename_unsafe_for_guest_lab_path", f"Unsafe artifact filename {bname!r}")
        lk_b = bname.lower()
        if lk_b in used_names:
            raise LabPlanError("duplicate_artifact_basename", f"Two input paths share basename {bname!r}; guest destination would collide")
        used_names.add(lk_b)
        guest_path_full = f"{guest_lab_dir_ok}\\{bname}"
        art_entries.append({
            "host_artifact_path": str(p_a.resolve()),
            "basename": bname,
            "sha256": sha_a.lower(),
            "size_bytes": int(sz_a),
            "intended_guest_destination": guest_path_full,
            "guest_destination_path": guest_path_full,
        })

    guest_hash_checks = [
        {
            "guest_path": it["intended_guest_destination"],
            "sha256": it["sha256"],
            "size_bytes": it["size_bytes"],
            "guest_pwsh_compare_string": (
                f"if ((Get-FileHash -Algorithm SHA256 -LiteralPath {ps_literal(it['intended_guest_destination'])} -ErrorAction Stop).Hash.ToLowerInvariant() -ne {ps_literal(it['sha256'])}) "
                "{ throw 'VMM artifact guest SHA-256 mismatch — abort before loading VMM' }"
            ),
            "guest_size_check_note": f"also verify (Get-Item -LiteralPath {ps_literal(it['intended_guest_destination'])}).Length equals {it['size_bytes']} bytes",
            "on_mismatch_policy": "Abort immediately into rollback + lease release in finally; never load a hash-mismatched binary.",
        }
        for it in art_entries
    ]
    upload_block = {
        "upload_hash_manifest_status": (
            "host_artifact_hashes_pinned_verify_in_guest_before_load_required"
            if art_entries
            else "not_applicable_no_built_artifacts_pinned_in_this_plan_provide_after_build_before_live_test"
        ),
        "expected_guest_artifact_verification": guest_hash_checks,
        "source_repo_host_path_pinned": repo_path_str,
    }
    return git_info, patch_info, art_entries, upload_block


def _vmm_preflight_and_readiness(
    *,
    vm_name: str,
    driver_service_name: str,
    ack_flags: dict[str, bool],
    templates_supplied_valid: bool,
    artifacts_pinned_count: int,
    git_info_state_for_display: str | None,
) -> dict[str, Any]:
    host_outer_check_cmd = f"Get-VMProcessor -VMName {ps_literal(vm_name)} | Format-List VMName, Count, ExposeVirtualizationExtensions"
    guest_vbs_cim = (
        "Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\\Microsoft\\Windows\\DeviceGuard' -ErrorAction Stop | "
        "Select-Object VirtualizationBasedSecurityStatus,SecurityServicesRunning,SecurityServicesConfigured | ConvertTo-Json -Compress"
    )
    guest_sb_cmd = (
        "$sbProbeVal = $null; try { $sbProbeVal = Confirm-SecureBootUEFI } catch { $sbProbeVal = $null }; "
        "[pscustomobject]@{ SecureBootUEFI_NullableValue = $sbProbeVal } | ConvertTo-Json -Compress"
    )
    guest_hvci_reg = (
        "Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity' -ErrorAction SilentlyContinue | "
        "Select-Object Enabled | ConvertTo-Json -Compress"
    )
    guest_bcd_read = TESTSIGNING_ENUM_READ_PS_STR
    guest_svc_q = (
        f"Get-Service -Name {ps_literal(driver_service_name)} -ErrorAction SilentlyContinue | "
        "Select-Object Name,Status,StartType | ConvertTo-Json -Compress"
    )

    preflight_checks = [
        {
            "name": "host_hyperv_vm_processor_expose_virtualization_extensions_readonly",
            "runtime_target": "host_windows_powershell",
            "command_text": host_outer_check_cmd,
            "read_only_only": True,
            "interpretation_note": "Expect ExposeVirtualizationExtensions == True on host for nested VT-x custom VMM guest on Hyper-V host. On VMware outer host use config string vhv.enable (TRUE) instead — Hyper-V cmdlet not applicable there.",
        },
        {
            "name": "guest_win32_deviceguard_vbs_hvci_cim_readonly",
            "runtime_target": "guest_windows_powershell",
            "command_text": guest_vbs_cim,
            "read_only_only": True,
            "interpretation_note": "VirtualizationBasedSecurityStatus integer meanings: 0=NotEnabled, 1=EnabledButNotRunning, 2=EnabledAndRunning; SecurityServicesRunning code 2 = HVCI running. Custom VMX root hypervisors generally need VBS off or explicit operator-proven compatibility — planner only queries via Get-CimInstance read-only.",
        },
        {
            "name": "guest_secure_boot_confirm_uefi_nullable_readonly",
            "runtime_target": "guest_windows_powershell",
            "command_text": guest_sb_cmd,
            "read_only_only": True,
            "interpretation_note": "Confirm-SecureBootUEFI True -> Secure Boot on; False -> Secure Boot off; Null (from catch on AccessDenied/non-UEFI system) -> UNPROVEN. Secure Boot cannot be disabled by guest registry edits: requires firmware/VM UEFI setting change on powered-off VM. Test signing boot policy is blocked by Secure Boot.",
        },
        {
            "name": "guest_hvci_deviceguard_registry_enabled_readonly",
            "runtime_target": "guest_windows_powershell",
            "command_text": guest_hvci_reg,
            "read_only_only": True,
            "interpretation_note": "Read-only Get-ItemProperty of HVCI Enabled policy integer. Never writes DeviceGuard policy values.",
        },
        {
            "name": "guest_bcdedit_enum_current_boot_entry_readonly",
            "runtime_target": "guest_windows_powershell",
            "command_text": guest_bcd_read,
            "read_only_only": True,
            "interpretation_note": "Pure /enum {current} query (curly token single-quoted for PowerShell literal preservation) to read current boot option state without changing any BCD entry.",
        },
        {
            "name": "guest_custom_driver_service_status_readonly",
            "runtime_target": "guest_windows_powershell",
            "command_text": guest_svc_q,
            "read_only_only": True,
            "interpretation_note": f"Read-only service state query scoped to validated driver_service_name {driver_service_name} before load and after Stage 7 unload.",
        },
        {
            "name": "guest_service_query_sc_reference_string_readonly",
            "runtime_target": "native_cli_string_reference_not_script_ps",
            "command_text": f"sc.exe query {driver_service_name}",
            "read_only_only": True,
            "interpretation_note": "Windows native read-only service controller query string — never run by planner.",
        },
    ]

    guest_lines = [e["command_text"] for e in preflight_checks if e["runtime_target"] == "guest_windows_powershell"]
    guest_ps_text = "$ErrorActionPreference = 'Continue'\n" + "\n".join(guest_lines) + "\n"
    host_ps_text = "$ErrorActionPreference = 'Continue'\n" + host_outer_check_cmd + "\n"

    gate_records = [
        {"gate": "caller_validated_load_and_unload_templates_pair_present", "ready_in_plan_input": bool(templates_supplied_valid)},
        {"gate": "built_artifacts_hashes_pinned_for_upload_verification", "ready_in_plan_input": artifacts_pinned_count > 0},
        {"gate": "vbs_hvci_acknowledgement_supplied_by_operator", "ready_in_plan_input": bool(ack_flags["ack_vbs_hvci_disabled_guest"])},
    ]
    unmet = [g["gate"] for g in gate_records if not g["ready_in_plan_input"]]
    ready_status = "ready_only_if_offline_preflight_readonly_checks_pass_and_acks_true" if not unmet else "live_execution_blocked_missing_operator_acknowledgement"
    return {
        "readonly_preflight_checks": preflight_checks,
        "guest_preflight_readonly_script_text": guest_ps_text,
        "outer_host_preflight_script_text": host_ps_text,
        "post_unload_service_verify_strings": [guest_svc_q, f"sc.exe query {driver_service_name}"],
        "prerequisite_acknowledgements_and_live_readiness_gates": {
            "enable_testsigning": ack_flags["enable_testsigning"],
            "acknowledge_reversible_bcdedit": ack_flags["acknowledge_reversible_bcdedit"],
            "acknowledge_secureboot_disabled_at_firmware": ack_flags["acknowledge_secureboot_disabled_at_firmware"],
            "ack_vbs_hvci_disabled_guest": ack_flags["ack_vbs_hvci_disabled_guest"],
            "readiness_gates_list": gate_records,
            "unmet_gates_blocking_live_claim": unmet,
            "live_execution_readiness_status": ready_status,
            "runtime_maturity_label": MATURITY_LAB_CUSTOM_VMM,
            "boot_policy_truthful_mechanics_notes": [
                "testsigning BCD setting only affects Windows kernel driver loader trust AFTER a reboot into that boot configuration — never immediately in running kernel from bcdedit exit 0 alone.",
                "Secure Boot prevents test-signed driver trust acceptance; bcdedit strings never disable Secure Boot — firmware/VM UEFI settings or authorized host VM-Firmware procedure (on VM OFF) is a separate reversible firmware-level operation verified by Confirm-SecureBootUEFI.",
                "Baseline checkpoint captured BEFORE the BCD edit restores on-disk BCD file bytes; UEFI NVRAM storage separate from virtual disk can persist outside disk checkpoints on some configurations — re-verify boot policy after checkpoint restore via read-only queries.",
            ],
        },
    }


def _templates_block_for_vmm_card(
    *,
    artifact_entries: list[dict[str, Any]],
    load_command_template: str | None,
    unload_command_template: str | None,
    driver_service_name: str,
    guest_lab_dir_ok: str,
) -> dict[str, Any]:
    has_load = load_command_template is not None
    has_unload = unload_command_template is not None
    if has_load != has_unload:
        raise LabPlanError(
            "incomplete_load_unload_template_pair",
            "Must supply BOTH load_command_template and unload_command_template together or neither; partial load/unload pairs are refused.",
        )
    if has_load and load_command_template is not None and unload_command_template is not None:
        load_ok = validate_command_template(load_command_template, "load_command_template")
        unload_ok = validate_command_template(unload_command_template, "unload_command_template")
        if "{artifact_guest_path}" not in load_ok:
            raise LabPlanError(
                "load_template_missing_artifact_substitution_token",
                "load_command_template must include {artifact_guest_path} so loads bind to the uploaded guest SHA-256-verified path.",
            )
        resolved_l: list[str] = []
        resolved_u: list[str] = []
        for art_item in artifact_entries:
            gp_cur = art_item["intended_guest_destination"]
            cl_l = resolve_command_template(load_ok, artifact_guest_path=gp_cur, guest_dir=guest_lab_dir_ok)
            cu_l = resolve_command_template(unload_ok, artifact_guest_path=gp_cur, guest_dir=guest_lab_dir_ok)
            _assert_resolved_plain_tokens(cl_l, "resolved_load_command")
            _assert_resolved_plain_tokens(cu_l, "resolved_unload_command")
            resolved_l.append(cl_l)
            resolved_u.append(cu_l)
        return {
            "load_command_template": load_ok,
            "unload_command_template": unload_ok,
            "load_command_template_requested_and_validated": load_ok,
            "unload_command_template_requested_and_validated": unload_ok,
            "pair_of_template_strings_validated_ok": True,
            "resolved_load_command": resolved_l[0] if resolved_l else None,
            "resolved_unload_command": resolved_u[0] if resolved_u else None,
            "load_resolved_commands_for_all_pinned_artifacts": resolved_l,
            "unload_resolved_commands_for_all_pinned_artifacts": resolved_u,
            "templates_proven_turnkey": False,
            "load_command_template_provenance_label": "caller_supplied_metachar_free_text_validated_by_validate_command_template_not_live_run_tested",
            "manual_service_examples_per_artifact": [],
        }
    manual_examples_per = []
    for art_item in artifact_entries:
        gp_cur = art_item["intended_guest_destination"]
        manual_examples_per.append({
            "artifact_basename": art_item["basename"],
            "intended_guest_artifact_path": gp_cur,
            "scope_label": "manual_service_examples_reference_only_no_vmx_assumption_never_auto_executed",
            "reference_lines_for_manual_driver_test": [
                f"sc.exe create {driver_service_name} type= kernel binPath= {gp_cur}",
                f"sc.exe start {driver_service_name}",
                f"sc.exe stop {driver_service_name}",
                f"sc.exe delete {driver_service_name}",
            ],
        })
    return {
        "load_command_template": None,
        "unload_command_template": None,
        "load_command_template_requested_and_validated": None,
        "unload_command_template_requested_and_validated": None,
        "pair_of_template_strings_validated_ok": False,
        "resolved_load_command": None,
        "resolved_unload_command": None,
        "load_resolved_commands_for_all_pinned_artifacts": [],
        "unload_resolved_commands_for_all_pinned_artifacts": [],
        "templates_proven_turnkey": False,
        "load_command_template_provenance_label": "omitted_templates_cards_contain_service_examples_only_until_operator_supplies_validated_templates",
        "manual_service_examples_per_artifact": manual_examples_per,
    }

# ==================== END SEGMENT 04b_vmm_lifecycle_helpers.py ====================

# ==================== BEGIN SEGMENT 04b_vmm_lifecycle_card.py ====================
# Section 4c_stages_helper: custom VMM reversible lifecycle stage sequence, BCD loops verification, build_main volume.

VMM_CARD_STAGE_KINDS = [
    "lease", "checkpoint", "baseline_probe", "gated_prerequisite", "upload", "load",
    "observe", "unload", "evidence_preserve", "checkpoint_restore", "verify_receipt", "lease_release",
]

VMM_CARD_STAGE_IDS = [
    "acquire_vm_lease_and_single_owner_lock",
    "confirm_clean_checkpoint_and_record_prestate",
    "run_before_fingerprint_and_state_audit_probes",
    "apply_unique_acknowledged_reversible_boot_prerequisite_steps",
    "upload_expected_artifacts_and_verify_sha256_on_guest_before_load",
    "load_custom_hypervisor_via_operator_validated_template_or_manual_procedure",
    "bounded_observation_and_fingerprint_after_probes",
    "unload_custom_hypervisor_and_verify_driver_or_vmm_unloaded",
    "preserve_exports_and_host_sha256_verify_all_evidence_before_rollback",
    "reverse_acknowledged_config_and_restore_clean_baseline_checkpoint",
    "write_final_rollback_and_restore_verification_receipt",
    "release_vm_lease_and_revm_lock_in_outermost_finally",
]


def _make_vmm_card_stages_and_rollback(
    *,
    vm_name: str,
    checkpoint_name: str,
    case_name: str,
    lease_owner: str,
    lease_c: dict[str, Any],
    experiment_id: str,
    bounded_duration_s: int,
    stop_cond_text: str,
    before_probe_out_dir: str,
    after_probe_out_dir: str,
    guest_hash_verify_strings: list[str],
    tpl_block_f: dict[str, Any],
    enable_ts: bool,
    unload_post_cmds: list[str],
    transparent_mode: bool,
    guest_verify_idem_paths: dict[str, str],
) -> tuple[list[dict[str, Any]], list[str], str, list[str]]:
    vm_q = ps_literal(vm_name)
    ck_q = ps_literal(checkpoint_name)
    verify_before_ckpt_ps_str = f"Get-VMSnapshot -VMName {vm_q} -Name {ck_q} -ErrorAction Stop | Format-List Name, Id, CreationTime"
    restore_ckpt_ps_str = f"Restore-VMSnapshot -VMSnapshot (Get-VMSnapshot -VMName {vm_q} -Name {ck_q} -ErrorAction Stop) -Confirm:$false"
    vm_state_verify_ps_str = f"Get-VM -VMName {vm_q} | Format-List Name, State, ProcessorCount, MemoryStartup"
    host_vt_snap_ps_str = f"Get-VMProcessor -VMName {vm_q} | Format-List Name, Count, ExposeVirtualizationExtensions"

    bf_plan_before_str_cmd = f"python tools/ReHypervisorLab.py plan-fingerprint-audit --experiment-id {experiment_id}_before --vm-name {vm_name} --guest-output-dir {before_probe_out_dir}"
    af_plan_after_str_cmd = f"python tools/ReHypervisorLab.py plan-fingerprint-audit --experiment-id {experiment_id}_after --vm-name {vm_name} --guest-output-dir {after_probe_out_dir}"

    load_valid_arr = tpl_block_f["load_resolved_commands_for_all_pinned_artifacts"]
    unload_valid_arr = tpl_block_f["unload_resolved_commands_for_all_pinned_artifacts"]
    pair_ok = bool(tpl_block_f["pair_of_template_strings_validated_ok"])

    stage5_cmd_labels = list(load_valid_arr) if load_valid_arr else [
        "PROCEDURE_LABEL_ONLY (not shell command): execute only operator-fill-carded tested load procedure bound to verified-guest-hash artifact (no template bound in offline plan)."
    ]
    unload_commands_list: list[str] = []
    if transparent_mode:
        unload_commands_list.append("!unhide")
    stage8_cmd_labels_for_unload = unload_valid_arr if unload_valid_arr else [
        "PROCEDURE_LABEL_ONLY (not shell command): execute verified operator unload command/uninstall procedure AND check service stopped/unloaded via read-only queries below."
    ]
    unload_stage_all_strings = unload_commands_list + stage8_cmd_labels_for_unload + list(unload_post_cmds)

    stage4_cmds = list(guest_hash_verify_strings) if guest_hash_verify_strings else [
        "PLAN_CONFIGURATION_STATUS: no pre-built artifact hashes pinned yet (re-generate build card with built artifacts after compilation, before any live load)."
    ]

    ts_stage3_strings = [TESTSIGNING_APPLY_CMD_STR] if enable_ts else []
    stage3_note_text = (
        f"Gated BCD boot configuration string supplied ONLY because enable_testsigning=True with both ack flags: {TESTSIGNING_APPLY_CMD_STR}. "
        "Takes kernel driver policy effect ONLY AFTER Windows reboots. Secure Boot still blocks test-signed drivers until disabled at VM firmware/UEFI level (reversible operator firmware step on VM Off, never via BCD). "
        "Baseline checkpoint in previous stage was captured BEFORE this command (disk BCD revertible by checkpoint reset); zero VBS/HVCI registry setters are emitted."
        if enable_ts
        else "No boot configuration changes were requested; no BCD config setter commands exist in this stage or anywhere in this card."
    )

    ts_inverse_list = [TESTSIGNING_OFF_CMD_STR] if enable_ts else []
    stage10_ordered_strings = ts_inverse_list + [restore_ckpt_ps_str] + [vm_state_verify_ps_str, TESTSIGNING_ENUM_READ_PS_STR]

    plan_rows = [
        (1, "lease", "lease_coordinator", "mandatory",
         f"Acquire exclusive lease {lease_c['resource']} via re_memory.py (requires exit code 0 and non-empty token; 3 = conflicting active lease -> STOP immediately) paired with ReVmLock from tools/re_vm_lock.py. Obtain token into outer variable.",
         [lease_c["acquire_command"]],
         {"lease_resource": lease_c["resource"], "case": case_name, "lease_owner": lease_owner, "re_vm_lock_note_string": lease_c["re_vm_lock_context_note"]}),
        (2, "checkpoint", "host_hypervisor_owner", "mandatory",
         f"Verify clean baseline checkpoint {checkpoint_name} exists BEFORE any test-signing change. Confirm stage-2 status via Get-VMSnapshot and store VM prestate hashes.",
         [verify_before_ckpt_ps_str, host_vt_snap_ps_str],
         {"baseline_checkpoint_before_any_testsigning_change_required": True, "baseline_checkpoint_name": checkpoint_name,
          "snapshot_create_manual_operator_string_review_before_step_4_if_missing": f"Checkpoint-VM -Name {vm_q} -SnapshotName {ck_q}"}),
        (3, "baseline_probe", "guest_probe_runner_from_operator", "mandatory",
         "Run read-only fingerprint audit scripts on clean baseline guest, pull result JSON and record digest as pre-change pointer.",
         [bf_plan_before_str_cmd],
         {"guest_output_dir": before_probe_out_dir, "probe_script_sha256": guest_verify_idem_paths["before_sha256"],
          "paired_after_probe_guest_output_dir": after_probe_out_dir}),
        (4, "gated_prerequisite", "guest_boot_admin_operator_only", "conditional_on_enable_testsigning_and_ack_flags",
         stage3_note_text, ts_stage3_strings,
         {"enable_testsigning": enable_ts, "apply_command_string_included": TESTSIGNING_APPLY_CMD_STR if enable_ts else None,
          "requires_reboot_for_bcd_policy_load": True, "requires_secure_boot_disabled_at_firmware_when_secure_boot_currently_on": True}),
        (5, "upload", "file_transfer_hash_gate", "mandatory_after_artifacts_built_and_pinned",
         "Upload artifacts listed in card and compare guest SHA-256 (and file byte size) to recorded SHA before allowing Stage 5 load. On mismatch abort without loading.",
         stage4_cmds, {"guest_upload_hash_records_for_comparison": guest_verify_idem_paths["host_artifact_checks"]}),
        (6, "load", "load_operator_under_exclusive_lease", "mandatory_given_validated_templates",
         "Execute load using validated caller templates or operator-verified custom VMM driver procedure AFTER Stage 4 hash compare succeeded. Plans do not prove VMM runtime compatibility.",
         stage5_cmd_labels,
         {"templates_supplied_and_validated_pair": pair_ok, "templates_proven_turnkey": False,
          "load_block_recommended_before_live_gain": not bool(load_valid_arr), "unique_inner_group_commands_missing_templates_labelled_review_only": not bool(load_valid_arr)}),
        (7, "observe", "bounded_observation_controller", "mandatory",
         f"Bounded observation window of {bounded_duration_s}s max plus host hard watchdog protection; human stop condition kept ONLY in label metadata never interpolated into command strings. Re-run matched after-probe in this stage.",
         [af_plan_after_str_cmd],
         {"bounded_test_duration_s": bounded_duration_s, "stop_condition_label_only_never_executed": stop_cond_text,
          "host_outer_runner_timeout_minimum_s": max(1800, 4 * bounded_duration_s), "never_terminate_host_runner_mid_restore": True,
          "guest_output_dir": after_probe_out_dir, "probe_script_sha256": guest_verify_idem_paths["after_sha256"]}),
        (8, "unload", "unload_and_recovery_runner", "mandatory",
         "Unload custom hypervisor and verify unloaded driver/service state BEFORE any checkpoint restore. If transparent mode plan flag enabled !unhide runs BEFORE unload/stop sequences in HyperDbg console lines.",
         unload_stage_all_strings,
         {"unload_before_checkpoint_restore": True, "unhide_included_first_when_enabled": transparent_mode,
          "unhide_source_url_http200": HYPERDBG_UNHIDE_HTTP200_URL if transparent_mode else None}),
        (9, "evidence_preserve", "evidence_preservation_worker", "mandatory_before_restore",
         f"Preserve all before/after probe JSONs, load/unload transcripts and state receipts to local host evidence folder and verify host SHA-256 hashes BEFORE triggering Restore-VMSnapshot at stage {10}. Missing power-loss logs labelled unproven_partial explicitly.",
         ["OPERATOR_EVIDENCE_PROTOCOL_LABEL (human action + offline hash steps, not shell injection): transfer chosen evidence files and stream-hash on host prior to checkpoint restore."],
         {"evidence_pulled_and_sha256_verified_before_checkpoint_restore_required": True}),
        (10, "checkpoint_restore", "host_checkpoint_recovery_owner", "mandatory_recovery_barrier",
         "Perform inverse BCD boot flag cleaning (command append review before checkpoint restore when testsigning enabled) and restore verified pre-change checkpoint, then query VM state and read-only bcdedit boot state after reboot.",
         stage10_ordered_strings,
         {"inverse_testsigning_off_before_restore_reboot_ordering_note": "Rebooting required before BCD byte edit affects kernel; checkpoint restore replaces disk BCD hive with pre-change checkpoint bytes — verify post-boot state via query.",
          "unload_before_checkpoint_restore_enforced_between_stages": True}),
        (11, "verify_receipt", "post_restore_audit_recorder", "mandatory",
         "Record compact local rollback verification JSON containing: checkpoint_restore_exit_rc, protected guest baseline hashes verified (true/false), external BCD/testsigning readback passed or unproven enum, exact failed checks.",
         ["OPERATOR_RECEIPT_WRITE_LABEL (offline local JSON write after evidence checks, never on guest):" + " card_rollback_verification_receipt.json"], {}),
        (12, "lease_release", "outermost_finally_runner", "unconditional_finally_last",
         f"Release exclusive lease {lease_c['resource']} with matching owner and exact token in outermost finally even on errors, and close ReVmLock context to release process lock. Confirm absent using status.",
         [lease_c["release_command_finally"]],
         {"in_finally": True, "is_last": True, "re_vm_lock_context_exit_last_pair": True}),
    ]

    stages_out: list[dict[str, Any]] = []
    for (seq_num, kind_label, actor_label, req_label, note_label, c_list, d_extra) in plan_rows:
        cur_idx = len(stages_out)
        stages_out.append({
            "stage_index": cur_idx,
            "order": seq_num,
            "id": VMM_CARD_STAGE_IDS[cur_idx],
            "kind": kind_label,
            "actor": actor_label,
            "requirement_level": req_label,
            "dry_run_only": True,
            "action_note": note_label,
            "command_strings": list(c_list),
            "details": dict(d_extra),
            "in_finally": kind_label == "lease_release",
            "is_last": kind_label == "lease_release",
        })

    kinds_res = [s["kind"] for s in stages_out]
    clean_order_checks = {
        "lease_is_first": kinds_res[0] == "lease",
        "checkpoint_before_boot_gate": kinds_res.index("checkpoint") < kinds_res.index("gated_prerequisite"),
        "upload_before_load": kinds_res.index("upload") < kinds_res.index("load"),
        "observe_before_unload": kinds_res.index("observe") < kinds_res.index("unload"),
        "unload_before_checkpoint_restore": kinds_res.index("unload") < kinds_res.index("checkpoint_restore"),
        "evidence_preserve_before_checkpoint_restore": kinds_res.index("evidence_preserve") < kinds_res.index("checkpoint_restore"),
        "checkpoint_restore_before_verify_receipt_before_lease_release": (
            kinds_res.index("checkpoint_restore") < kinds_res.index("verify_receipt") < kinds_res.index("lease_release")
        ),
        "lease_release_is_last_in_finally": (
            stages_out[-1]["kind"] == "lease_release" and stages_out[-1]["in_finally"] and stages_out[-1]["is_last"]
        ),
        "stages_twelve_indices_0_to_11": ([s["stage_index"] for s in stages_out] == list(range(12))),
    }
    if not all(clean_order_checks.values()):
        raise LabPlanError("internal_vmm_lifecycle_order_selfcheck_failed", "Lifecycle ordering invariant failed internal pre-emit check")
    if stop_cond_text and any(stop_cond_text in cs for s_st in stages_out for cs in s_st["command_strings"]):
        raise LabPlanError("internal_stop_condition_leaked_into_shell", "stop_condition label text leaked into command_strings")

    fin_list = [
        "Best-effort bounded (under 60s) unload retry only if guest is responsive and prior unload stage remains unverified.",
    ]
    if enable_ts:
        fin_list.append("Inverse BCD testsigning off review strings prior to restore barrier where operator chooses explicit reboot path: " + TESTSIGNING_OFF_CMD_STR)
    fin_list.append("Clean checkpoint restore recovery reference: " + restore_ckpt_ps_str + " — verify power state and boot query after restore.")
    fin_list.append(
        f"Release exclusive vm lease LAST unconditionally in outer finally: python tools/re_memory.py --case {case_name} release --resource vm:{vm_name} --owner {lease_owner} --token <ORIGINAL_LEASE_TOKEN> (plus ReVmLock context exit via re_vm_lock.release)."
    )

    orch_ps_lines = [
        "$ErrorActionPreference = 'Stop'",
        "# DRY-RUN reference PowerShell structure string ONLY. Tool NEVER executes any of these commands.",
        "$script:LeaseTokenForReleaseAfterOperatorFillsRealValue = ''",
        "try {",
        "    Write-Output 'OPERATOR_REVIEWED_STAGES_1_TO_10_RUN_IN_SINGLE_OWNER_FLOW'",
        "} finally {",
        "    try {",
    ]
    if enable_ts:
        orch_ps_lines.append(f"        # Inverse BCD operator reference string: {TESTSIGNING_OFF_CMD_STR}")
    orch_ps_lines.extend([
        f"        # Baseline checkpoint recovery string reference: {restore_ckpt_ps_str}",
        "        Write-Output 'VERIFY_POST_RESTORE_POWER_STATE_AND_HASHES_ARE_CONFIRMED_STRINGS_ONLY'",
        "    } finally {",
        "        Write-Output 'final stage note string: lease release executed after inner rollback steps complete (dry-run template only)'",
        "    }",
        "}",
        "",
    ])
    return stages_out, fin_list, "\n".join(orch_ps_lines), load_valid_arr + unload_valid_arr

# ==================== END SEGMENT 04b_vmm_lifecycle_card.py ====================

# ==================== BEGIN SEGMENT 04c_vmm_source_card_public.py ====================
# Section 4c_public: complete public custom VMM source patch, build provenance and reversible lifecycle card builder.


def build_vmm_source_card_plan(
    *,
    experiment_id: str,
    vm_name: str,
    source_commit_sha: str,
    patch_file_host_path: str,
    source_family: str = "custom_vtx_vmm",
    source_repo_uri: str = "",
    source_repo_host_path: str | os.PathLike[str] | None = None,
    vmm_toolchain: str = "msvc_wdk",
    vmm_build_metadata: dict[str, str] | None = None,
    expected_artifacts_host_paths: list[str | os.PathLike[str]] | None = None,
    driver_service_name: str = "MredResearchVmm",
    guest_lab_dir: str | None = None,
    load_command_template: str | None = None,
    unload_command_template: str | None = None,
    bounded_test_duration_s: int = 60,
    stop_condition: str = "bounded observation window reached or critical guest signal observed",
    checkpoint_name: str = "PreCustomVmmClean",
    enable_testsigning: bool = False,
    acknowledge_reversible_bcdedit: bool = False,
    acknowledge_secureboot_disabled_at_firmware: bool = False,
    ack_vbs_hvci_disabled_guest: bool = False,
    include_hyperdbg_transparent_mode_plan: bool = False,
    lease_owner: str = "custom-vmm-operator",
    case_name: str = "hypervisor-lab",
    lease_ttl_s: int = 3600,
    build_jobs: int = 4,
) -> dict[str, Any]:
    exp_clean = _validate_fp_experiment_id(experiment_id)
    validate_vm_name(vm_name)
    validate_owner_id(lease_owner, "lease_owner")
    _validate_case_owner(case_name)
    commit40_clean = _validate_commit_sha40(source_commit_sha)
    repo_uri_clean = _validate_repo_uri(source_repo_uri)
    validate_snapshot_name(checkpoint_name, "checkpoint_name")
    duration_checked = _require_int_in_range(bounded_test_duration_s, "bounded_test_duration_s", 1, 3600)
    ttl_checked = _require_int_in_range(lease_ttl_s, "lease_ttl_s", 600, 86400)
    build_jobs_checked = _require_int_in_range(build_jobs, "build_jobs", 1, 32)
    stop_text_clean = validate_stop_condition_text(stop_condition)

    bool_flags_checked = {
        "enable_testsigning": enable_testsigning,
        "acknowledge_reversible_bcdedit": acknowledge_reversible_bcdedit,
        "acknowledge_secureboot_disabled_at_firmware": acknowledge_secureboot_disabled_at_firmware,
        "ack_vbs_hvci_disabled_guest": ack_vbs_hvci_disabled_guest,
        "include_hyperdbg_transparent_mode_plan": include_hyperdbg_transparent_mode_plan,
    }
    for bf_k, bf_v in bool_flags_checked.items():
        if not isinstance(bf_v, bool):
            raise LabPlanError("flag_must_be_boolean", f"{bf_k} must be boolean True or False (got {bf_v!r})")
    if not isinstance(driver_service_name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,31}", driver_service_name):
        raise LabPlanError("invalid_driver_service_name", f"driver_service_name must match [A-Za-z][A-Za-z0-9_]{{0,31}} (got {driver_service_name!r})")

    source_family_s = str(source_family).strip()
    sf_low = source_family_s.lower()
    if sf_low in CLOSED_HVIX_SOURCE_FAMILY_TOKENS or "hvix64" in sf_low or "hvax64" in sf_low:
        raise LabPlanError(
            "unsupported_closed_source_hvix64_source_modification",
            f"Source family {source_family_s!r} targets closed-source Microsoft Hyper-V hypervisor binaries (hvix64/hvax64) — forbidden and unsupported ({MATURITY_CLOSED_HVIX64}). " + HVIX64_REFUSAL_TEXT,
            {
                "maturity_label": MATURITY_CLOSED_HVIX64,
                "unsupported_closed_source_hvix64": True,
                "cannot_rebuild_microsoft_hyperv_from_source": True,
                "capability_hive_refusal_semantics": HVIX64_REFUSAL_TEXT,
                "safe_alternatives": [dict(x) for x in SAFE_HVIX64_ALTERNATIVES],
            },
        )
    if source_family_s not in VMM_SOURCE_FAMILIES:
        raise LabPlanError(
            "invalid_source_family",
            f"source_family must be one of {list(VMM_SOURCE_FAMILIES)} (closed hvix64/hvax64 modification raises explicit unsupported refusal; got {source_family_s!r})",
        )

    if enable_testsigning and not (
        acknowledge_reversible_bcdedit and acknowledge_secureboot_disabled_at_firmware
    ):
        raise LabPlanError(
            "enable_testsigning_requires_secureboot_and_bcdedit_acknowledgement",
            (
                "enable_testsigning=True requires BOTH acknowledge_reversible_bcdedit=True AND acknowledge_secureboot_disabled_at_firmware=True "
                "(and a pre-change checkpoint name). The testsigning boot entry policy requires Secure Boot state checked read-only via Confirm-SecureBootUEFI before relying on test-signed driver loading."
            ),
            {
                "acknowledge_reversible_bcdedit": acknowledge_reversible_bcdedit,
                "acknowledge_secureboot_disabled_at_firmware": acknowledge_secureboot_disabled_at_firmware,
            },
        )

    guest_dir_clean = validate_guest_lab_dir(guest_lab_dir or f"C:\\lab\\mred-vmm\\{exp_clean}", "guest_lab_dir")

    git_info, patch_info, art_entries, upload_block = _vmm_artifact_and_patch_provenance(
        patch_file_host_path=patch_file_host_path,
        commit_sha40=commit40_clean,
        source_repo_host_path=source_repo_host_path,
        expected_artifacts_host_paths=expected_artifacts_host_paths,
        guest_lab_dir_ok=guest_dir_clean,
    )
    tpl_block = _templates_block_for_vmm_card(
        artifact_entries=art_entries,
        load_command_template=load_command_template,
        unload_command_template=unload_command_template,
        driver_service_name=driver_service_name,
        guest_lab_dir_ok=guest_dir_clean,
    )
    tool_desc = _build_toolchain_descriptor(vmm_toolchain, build_jobs_checked, driver_service_name)
    clean_build_meta = _validate_and_sanitize_build_metadata(vmm_build_metadata)
    clean_build_meta["toolchain_family"] = vmm_toolchain
    clean_build_meta["driver_service_name"] = driver_service_name
    clean_build_meta["experiment_id"] = exp_clean

    ack_flags_dict = dict(bool_flags_checked)
    preflight_pack = _vmm_preflight_and_readiness(
        vm_name=vm_name,
        driver_service_name=driver_service_name,
        ack_flags=ack_flags_dict,
        templates_supplied_valid=tpl_block["pair_of_template_strings_validated_ok"],
        artifacts_pinned_count=len(art_entries),
        git_info_state_for_display=git_info["head_vs_commit_state"],
    )

    fp_before = build_fingerprint_audit_plan(
        experiment_id=f"{exp_clean}-before",
        vm_name=vm_name,
        hypervisor_environment="hyperv" if vmm_toolchain in ("msvc_wdk", "cmake_msvc_vmm") else "baremetal_custom_vmm",
        guest_output_dir=f"{guest_dir_clean}\\before_fp",
        lease_owner=lease_owner,
        case_name=case_name,
        duration_s=10,
    )
    fp_after = build_fingerprint_audit_plan(
        experiment_id=f"{exp_clean}-after",
        vm_name=vm_name,
        hypervisor_environment=fp_before["hypervisor_environment"],
        guest_output_dir=f"{guest_dir_clean}\\after_fp",
        lease_owner=lease_owner,
        case_name=case_name,
        duration_s=10,
    )
    ps_pre_text = fp_before["guest_powershell_probe_script_text"]
    ps_after_text = fp_after["guest_powershell_probe_script_text"]

    guest_dir_spec_plain_paths = (
        fp_before["guest_output_dir"],
        fp_after["guest_output_dir"],
    )
    hashes_for_stage = {
        "before_sha256": hashlib.sha256(ps_pre_text.encode("utf-8")).hexdigest(),
        "after_sha256": hashlib.sha256(ps_after_text.encode("utf-8")).hexdigest(),
        "host_artifact_checks": upload_block["expected_guest_artifact_verification"],
    }
    # Adapt stage probe commands directly to the embedded identical fingerprint probe scripts.
    lease_c = _build_base_lease_contract(vm_name, lease_owner, case_name, max(ttl_checked, max(3600, 2 * duration_checked + 3600)))

    # Transform guest PS hash compare lines into clean single-line PowerShell verification strings for Stage 5 command_strings.
    guest_hash_one_line_strings = [it["guest_pwsh_compare_string"] for it in upload_block["expected_guest_artifact_verification"]]

    stages_built, fin_list, orch_ps, _combined_resolved_ok_list = _make_vmm_card_stages_and_rollback(
        vm_name=vm_name,
        checkpoint_name=checkpoint_name,
        case_name=case_name,
        lease_owner=lease_owner,
        lease_c=lease_c,
        experiment_id=exp_clean,
        bounded_duration_s=duration_checked,
        stop_cond_text=stop_text_clean,
        before_probe_out_dir=guest_dir_spec_plain_paths[0],
        after_probe_out_dir=guest_dir_spec_plain_paths[1],
        guest_hash_verify_strings=guest_hash_one_line_strings,
        tpl_block_f=tpl_block,
        enable_ts=enable_testsigning,
        unload_post_cmds=preflight_pack["post_unload_service_verify_strings"],
        transparent_mode=include_hyperdbg_transparent_mode_plan,
        guest_verify_idem_paths=hashes_for_stage,
    )
    stages_serial_kinds = [s["kind"] for s in stages_built]

    # Force exact same guest command strings to point to embedded probe script versions via script hashes receipt,
    # while keeping stage command_strings human-understandable zero-injection labels explicitly explained.
    for row_ls in stages_built:
        if row_ls["kind"] in ("baseline_probe", "observe"):
            row_ls["command_strings"] = [
                "Run embedded readonly guest enumeration script in this card (field fingerprint_before_after_scripts -> guest_powershell_probe_script_text); pull result JSON and verify guest Get-FileHash before host compare."
            ]
            row_ls["details"]["exact_embedded_fingerprint_script_sha256"] = (
                hashes_for_stage["before_sha256"] if row_ls["kind"] == "baseline_probe" else hashes_for_stage["after_sha256"]
            )

    ts_bool_effective = enable_testsigning
    card_out: dict[str, Any] = {
        "ok": True,
        "status": "pass",
        "refused": False,
        "tool": "ReHypervisorLab.py",
        "schema_version": SCHEMA_VERSION,
        "subcommand_mode": "plan-vmm-source-card",
        "mode": "plan-vmm-source-card",
        "plan_kind": "custom_vmm_source_patch_and_build_card",
        "dry_run_only": True,
        "module_executes_nothing": True,
        "turnkey_tested": False,
        "templates_proven_turnkey": False,
        "maturity_label": MATURITY_IMPLEMENTED_PLANNER,
        "planner_maturity_label": MATURITY_IMPLEMENTED_PLANNER,
        "custom_vmm_runtime_maturity_label": MATURITY_LAB_CUSTOM_VMM,
        "runtime_maturity_label": MATURITY_LAB_CUSTOM_VMM,
        "legacy_compatible_custom_vmm_planning_tag": CUSTOM_VMM_MATURITY,
        "module_execution_note": (
            "Pure offline generator: never runs subprocess, never invokes PowerShell, msbuild, cl, cmake, ninja, git, bcdedit, or Hyper-V cmdlets. "
            "Only hashes local files with 1MiB streaming and reads tiny .git HEAD/ref metadata files within caller specified repository directory."
        ),
        "experiment_id": exp_clean,
        "vm_name": vm_name,
        "checkpoint_name": checkpoint_name,
        "lease_resource": f"vm:{vm_name}",
        "lease_owner": lease_owner,
        "case_name": case_name,
        "lease": lease_c,
        "stop_condition": stop_text_clean,
        "stop_condition_is_human_label_only_never_shell": True,
        "bounded_test_duration_s": duration_checked,
        "driver_service_name": driver_service_name,
        "source_family": source_family_s,
        "source_provenance": {
            "source_family": source_family_s,
            "source_repo_uri": repo_uri_clean,
            "source_repo_host_path": upload_block.get("source_repo_host_path_pinned"),
            "source_commit_sha_40_normalized": commit40_clean,
            "git_head_check": git_info,
            "head_vs_commit_state": git_info["head_vs_commit_state"],
            "source_repo_commit_verification_status": git_info["source_repo_commit_verification_status"],
            "verification_method": "filesystem_read_of_dotgit_HEAD_loose_ref_and_packed_refs_no_subprocess_no_git_cli",
            "manual_prerequisite_shell_strings_only_checkout_and_cleanliness": [
                f"git -C \"<repo_path>\" checkout --detach {commit40_clean}".replace('<repo_path>', upload_block.get("source_repo_host_path_pinned") or "<source_repo_path>"),
                "git status --porcelain (must emit empty output after verifier confirms clean working tree is expected)",
            ],
        },
        "source_repo_commit_verification_status": git_info["source_repo_commit_verification_status"],
        "patch_provenance": patch_info,
        "patch_sha256": patch_info["patch_sha256"],
        "patch_size_bytes": patch_info["patch_size_bytes"],
        "patch_stream_summary": patch_info["patch_stream_summary"],
        "toolchain": vmm_toolchain,
        "vmm_toolchain": vmm_toolchain,
        "build_jobs": build_jobs_checked,
        "build_toolchain_metadata": clean_build_meta,
        "toolchain_metadata": dict(clean_build_meta),
        "build_command_plan": tool_desc,
        "build_command_templates_for_manual_toolchain_env": tool_desc,
        "toolchain_references_http200_verified_public_urls": list(tool_desc["references_http200_verified"]),
        "guest_stage_dir": guest_dir_clean,
        "guest_lab_dir": guest_dir_clean,
        "expected_artifacts_host_paths": [str(x) for x in (expected_artifacts_host_paths or [])],
        "artifacts_expected_and_hashed": art_entries,
        "upload_hash_manifest_status": upload_block["upload_hash_manifest_status"],
        "expected_guest_artifact_verification": upload_block["expected_guest_artifact_verification"],
        "readonly_preflight_checks": preflight_pack["readonly_preflight_checks"],
        "preflight_readonly_checks": preflight_pack["readonly_preflight_checks"],
        "guest_preflight_script_text": preflight_pack["guest_preflight_readonly_script_text"],
        "outer_host_preflight_script_text": preflight_pack["outer_host_preflight_script_text"],
        "prerequisite_acknowledgements_and_live_readiness_gates": preflight_pack["prerequisite_acknowledgements_and_live_readiness_gates"],
        "testsigning_change": {
            "enable_testsigning_requested": ts_bool_effective,
            "enabled_with_both_acks": ts_bool_effective,
            "cli_ack_flag_name_1": "--acknowledge-reversible-bcdedit",
            "cli_ack_flag_name_2": "--acknowledge-secureboot-disabled-at-firmware",
            "apply_commands": [TESTSIGNING_APPLY_CMD_STR] if ts_bool_effective else [],
            "inverse_rollback_commands": [TESTSIGNING_OFF_CMD_STR] if ts_bool_effective else [],
            "read_only_query_repo_command": TESTSIGNING_ENUM_READ_PS_STR,
            "takes_effect_only_after_reboot_for_kernel": True,
            "does_not_disable_secure_boot_by_itself": True,
            "conditional_secure_boot_prerequisite_text_label_line": (
                "requires_secure_boot_disabled_at_firmware_if_secure_boot_currently_enabled"
            ),
            "not_passed_through_caller_load_template_validator_because_fixed_validated_internal_boot_policy_strings": True,
            "sources_http200": [
                "https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option",
                "https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set",
            ],
        },
        "command_templates_pair_present_both_supplied_and_validated": tpl_block["pair_of_template_strings_validated_ok"],
        "stages": stages_built,
        "reversible_lifecycle_manifest": stages_built,
        "lifecycle_sequence": [
            {"series_position": s["stage_index"], "1_based_order": s["order"], "stage_id": s["id"], "operation_kind": s["kind"]}
            for s in stages_built
        ],
        "stage_kinds_ordered": stages_serial_kinds,
        "stage_ids_ordered": [s["id"] for s in stages_built],
        "finally_list": fin_list,
        "host_orchestration_powershell_finally_template": orch_ps,
        "fingerprint_before_after_scripts": {
            "before_guest_output_dir": fp_before["guest_output_dir"],
            "after_guest_output_dir": fp_after["guest_output_dir"],
            "identical_readonly_ps_script_text": ps_pre_text,
            "after_ps_equalto_before_text_byte_identical": (ps_pre_text == ps_after_text),
            "before_script_sha256": hashlib.sha256(ps_pre_text.encode("utf-8")).hexdigest(),
            "after_script_sha256": hashlib.sha256(ps_after_text.encode("utf-8")).hexdigest(),
            "kd_readonly_msr_script_text": fp_before["kd_readonly_msr_probe_script_text"],
            "cpuid_timing_c_source_text": fp_before["cpuid_timing_c_source_text"],
            "offline_verify_cli_example": "python tools/ReHypervisorLab.py verify-fingerprint --before <before.json> --after <after.json>",
        },
        "hyperdbg_transparent_mode_plan": {
            "enabled_by_explicit_flag": include_hyperdbg_transparent_mode_plan,
            "post_baseline_enable_debugger_command_line": "!hide" if include_hyperdbg_transparent_mode_plan else None,
            "pre_unload_inverse_unhide_debugger_command_line": "!unhide" if include_hyperdbg_transparent_mode_plan else None,
            "unhide_order_verified_before_unload_in_lifecycle": bool(include_hyperdbg_transparent_mode_plan),
            "hide_role_and_scope_limits_from_docs": (
                "HyperDbg docs for !hide (https://docs.hyperdbg.org/commands/extension-commands/hide) warn transparent mode is NOT 100% transparent "
                "(notably under nested virtualization) and hides debugger traces rather than underlying VMware/VirtualBox/QEMU hypervisor vendor/firmware traces. "
                "Also transparent mode can change behaviour of other HyperDbg commands. Paired !unhide is always placed before unload in script lifecycle; unhide itself can disengage current guest contexts."
            ),
        },
        "rollback_steps_human_ordered": fin_list,
        "warnings": [
            f"Custom hypervisor runtime behaviour is labelled {MATURITY_LAB_CUSTOM_VMM}; this card's planner scripts are labelled {MATURITY_IMPLEMENTED_PLANNER} only because they were verified offline.",
            "Closed-source Microsoft hvix64/hvax64 is never an editable target — use only source-controlled hypervisor stacks you own or QEMU/KVM/EDK2 custom stacks.",
            "Load/unload sc.exe lines under manual_service_example_commands_per_artifact are strictly illustrative SCM templates and often incorrect for VMX-root hypervisor loaders; fill both explicit custom templates validated by planner before generating an executable operator workflow.",
            "Filesystem checkpoint rollback of guest VHD cannot be assumed to revert separate virtual firmware UEFI NVRAM stores or host hypervisor external configuration: verify rather than assume.",
        ],
    }
    card_out.update({
        k: tpl_block[k]
        for k in (
            "load_command_template", "unload_command_template",
            "load_command_template_requested_and_validated", "unload_command_template_requested_and_validated",
            "resolved_load_command", "resolved_unload_command",
            "load_resolved_commands_for_all_pinned_artifacts", "unload_resolved_commands_for_all_pinned_artifacts",
            "manual_service_examples_per_artifact", "load_command_template_provenance_label",
        )
    })
    card_out["templates_safety_contract_note"] = tpl_block["load_command_template_provenance_label"]

    # Stage deterministic order proof fields evaluated from actual stage indices:
    idx_by_kind = {kn: stages_serial_kinds.index(kn) for kn in set(stages_serial_kinds)}
    card_out["unload_before_checkpoint_restore"] = idx_by_kind["unload"] < idx_by_kind["checkpoint_restore"]
    card_out["evidence_before_checkpoint_restore"] = idx_by_kind["evidence_preserve"] < idx_by_kind["checkpoint_restore"]
    card_out["lease_release_is_last_in_finally"] = (stages_serial_kinds[-1] == "lease_release")
    card_out["ordered_lifecycle_invariants_all_satisfied"] = all([
        stages_serial_kinds[0] == "lease",
        stages_serial_kinds.index("checkpoint") < stages_serial_kinds.index("gated_prerequisite"),
        card_out["unload_before_checkpoint_restore"],
        card_out["evidence_before_checkpoint_restore"],
        idx_by_kind["checkpoint_restore"] < stages_serial_kinds.index("lease_release"),
        card_out["lease_release_is_last_in_finally"],
    ])
    if not card_out["ordered_lifecycle_invariants_all_satisfied"]:
        raise LabPlanError("internal_card_order_invariant_failed", "Top-level lifecycle invariant failed self-audit")

    if not ts_bool_effective:
        blob_no_ts = json.dumps(card_out, ensure_ascii=False)
        if "bcdedit.exe /set" in blob_no_ts or "bcdedit /set" in blob_no_ts:
            raise LabPlanError("internal_disabled_testsigning_leak", "bcdedit setter string appeared in card when testsigning disabled")
    return card_out

# ==================== END SEGMENT 04c_vmm_source_card_public.py ====================

# ==================== BEGIN SEGMENT 05_extensions_selftest_and_cli.py ====================
# Section 5: additive offline self-test checks, new subparsers and clean JSON-exit-2 dispatcher.


def _self_raw_fixture_dict(extra_cpuid_leaves: dict[str, dict[str, str]] | None = None, system_model: str = "Virtual Machine", bios_vendor: str = "VMware") -> dict[str, Any]:
    base_leaves: dict[str, dict[str, str]] = {
        "0x00000000": {"eax": "0x0000000d", "ebx": "0x756e6547", "ecx": "0x6c65746e", "edx": "0x49656e69"},
        "0x00000001": {"eax": "0x000a0653", "ebx": "0x10200800", "ecx": "0x80000080", "edx": "0x178bfbff"},
        "0x40000000": {"eax": "0x40000001", "ebx": "0x7263694d", "ecx": "0x666f736f", "edx": "0x76482074"},
        "0x40000001": {"eax": "0x31237648", "ebx": "0x00000000", "ecx": "0x00000000", "edx": "0x00000000"},
        "0x40000002": {"eax": "0x00000001", "ebx": "0x00000001", "ecx": "0x0", "edx": "0x0"},
        "0x40000003": {"eax": "0x00000001", "ebx": "0x0", "ecx": "0x0", "edx": "0x0"},
    }
    for k_raw, d_reg in (extra_cpuid_leaves or {}).items():
        base_leaves[k_raw] = dict(d_reg)
    c_part = {
        "schema": "mred.cpuid-timing-probe.v1",
        "leaves": base_leaves,
        "hypervisor_bit": 1,
        "vendor_12char_from_ebx_ecx_edx": "Microsoft Hv",
        "interface_signature_eax_0x40000001": "0x31237648",
        "ratio_cpuid_hyper_leaf_vs_std_0": "4.123",
        "timing_loops": 32,
        "timing_inner_iterations": 2000,
    }
    return {
        "probe_schema": "mred-fp-probe-v1",
        "experiment_id": "selftestfixture",
        "platform_identity": {"Manufacturer": "Microsoft Corporation", "Model": system_model, "HypervisorPresent": True},
        "bios_registry": {"BIOSVendor": bios_vendor, "SystemProductName": system_model},
        "bios_info": [{"Manufacturer": bios_vendor, "Version": "6.00"}],
        "disk_models": [{"Model": "VMware Virtual Disk"}],
        "nic_adapter_strings": [{"Name": "Red Hat VirtIO Ethernet Adapter"}],
        "gpu_adapter_strings": [{"Name": "VMware SVGA 3D"}],
        "pnp_device_ids": ["ACPI\\VMBUS\\1", "PCI\\VEN_15AD&DEV_0405"],
        "cpuid_c_probe": c_part,
        "probe_errors": [],
    }


def _append_anti_fp_selftest_checks(expect: Any) -> None:
    expect("fp_maturity_labels_all_three_exact_values_present", set(MATURITY_LABELS_ORDERED_VALUES) == {
        "implemented_offline_verified_planner", "requires_lab_validation_custom_vmm", "unsupported_closed_source_hvix64"
    })
    expect("fp_tlf_s_microsoft_hv_ebx_ecx_edx_little_endian_exact", assemble_vendor_signature(0x7263694D, 0x666F736F, 0x76482074) == "Microsoft Hv")
    expect("fp_interface_dword_0x31237648_le_bytes_spelled_Hv1", _ascii4_from_u32(0x31237648) == "Hv#1")

    f_plan = build_fingerprint_audit_plan(experiment_id="self_fp_a", vm_name="LabVM-Alpha")
    f_plan2 = build_fingerprint_audit_plan(experiment_id="self_fp_a", vm_name="LabVM-Alpha")
    expect("fp_plan_deterministic_full_json_equal", json.dumps(f_plan, sort_keys=True) == json.dumps(f_plan2, sort_keys=True))
    expect("fp_plan_default_output_dir_under_guest_lab", f_plan["guest_output_dir"] == r"C:\lab\fingerprints\self_fp_a")
    expect("fp_ps_alias_exact_and_kd_text_has_fixed_three_msr_lines", f_plan["guest_spoz_powershell_probe_text"] == f_plan["guest_powershell_probe_script_text"] and f_plan["kd_readonly_msr_probe_script_text"].count("rdmsr ") == 3)
    expect("fp_ps_script_no_usermode_rdmsr_privilege_command", "rdmsr" not in f_plan["guest_powershell_probe_script_text"].lower())
    expect("fp_ps_readonly_write_only_one_set_content_into_ResultFilePath", f_plan["guest_powershell_probe_script_text"].count("Set-Content") == 1 and "sentinel" not in f_plan["guest_powershell_probe_script_text"])
    expect("fp_c_source_offline_text_contains_cpuid_rdtsc_and_bounded_defines", "__cpuid(" in f_plan["cpuid_timing_c_source_text"] and "__rdtsc()" in f_plan["cpuid_timing_c_source_text"] and "#define MRED_LOOPS 128" in f_plan["cpuid_timing_c_source_text"])
    expect("fp_parser_required_known_cannot_mean_all_hidden_note_honesty", "100% transparency" in json.dumps(build_fingerprint_audit_plan(experiment_id="self_note")))

    for exp_bad in ("", "bad id", "../hack", "x" * 65, "abc;calc"):
        refused_x = False
        try:
            build_fingerprint_audit_plan(experiment_id=exp_bad)
        except LabPlanError:
            refused_x = True
        expect(f"fp_experiment_id_bad_refused_{hashlib.sha256(exp_bad.encode()).hexdigest()[:8]}", refused_x)

    raw_base = _self_raw_fixture_dict()
    n_from_dict = parse_fingerprint_probe_output(raw_base)
    n_from_json_text = parse_fingerprint_probe_output(json.dumps(raw_base))
    noisy_console_text = "remote-banner line\nnoise: process started ok\nMRED_FP_JSON:" + json.dumps(raw_base, separators=(",", ":")) + "\nMRED_FP_PROBE_COMPLETE\n"
    n_from_noisy = parse_fingerprint_probe_output(noisy_console_text)
    expect("fp_parse_dict_json_text_and_noisy_marker_identical_normalized_core", (
        n_from_dict["marker_hits_by_category"] == n_from_json_text["marker_hits_by_category"] == n_from_noisy["marker_hits_by_category"]
        and n_from_dict["cpuid"]["vendor_signature_12_recomputed_from_regs"] == "Microsoft Hv"
        and n_from_dict["cpuid"]["interface_ascii4"] == "Hv#1"
    ))

    scalar_variant = json.loads(json.dumps(raw_base))
    scalar_variant["bios_info"] = raw_base["bios_info"][0]
    scalar_variant["disk_models"] = raw_base["disk_models"][0]
    n_unwrapped = parse_fingerprint_probe_output(scalar_variant)
    expect("fp_parser_handles_ps_single_object_unwrapped_array_gotcha", n_unwrapped["marker_hits_by_category"] == n_from_dict["marker_hits_by_category"])

    vs_conflict_text = "MRED_FP_JSON:" + json.dumps(raw_base) + "\nMRED_FP_JSON:" + json.dumps(_self_raw_fixture_dict(system_model="ObviousOtherModel")) + "\n"
    amb_refused = False
    try:
        parse_fingerprint_probe_output(vs_conflict_text)
    except LabPlanError as exc:
        amb_refused = exc.reason == "ambiguous_multiple_distinct_probe_json_payloads"
    expect("fp_two_distinct_json_markers_refused_never_silent_pick", amb_refused)

    not_probe_refused = False
    try:
        parse_fingerprint_probe_output({"hello": "world"})
    except LabPlanError as exc:
        not_probe_refused = exc.reason == "unrecognized_fingerprint_fixture_schema"
    expect("fp_random_nonprobe_object_refused_by_known_top_keys_rule", not_probe_refused)

    kd_three_fmts = "\n".join([
        "0: kd> .echo MRED_KD_MSR_PROBE_BEGIN",
        "kd> rdmsr 40000000",
        "msr[40000000] = 000000007372656c",
        "kd> rdmsr 40000001",
        "#GP exception: Unable to read MSR 40000001",
        "kd> rdmsr c0000082",
        "c0000082: 00007fff80001400",
        ".echo MRED_KD_MSR_PROBE_END",
    ])
    ka = parse_kd_msr_observations(kd_three_fmts)
    expect("fp_kd_msr_three_grammars_value_fault_value_exact", (
        ka["per_msr"]["40000000"]["status"] == "value_observed"
        and ka["per_msr"]["40000000"]["value_hex"] == "0x000000007372656c"
        and ka["per_msr"]["40000001"]["status"] == "read_fault_or_refused_unproven_value"
        and ka["per_msr"]["40000001"]["value_hex"] is None
        and ka["per_msr"]["c0000082"]["status"] == "value_observed"
        and ka["per_msr"]["c0000082"]["value_uint64"] == int("00007fff80001400", 16)
    ))
    kn = parse_kd_msr_observations("editted text with no rdmsr command echoed at all\njust prose about msrs\n")
    expect("fp_kd_msr_absent_command_marked_unobserved_not_zero", all(kn["per_msr"][m]["status"] == "unobserved_not_in_trace" and kn["per_msr"][m]["value_uint64"] is None for m in KD_REQUESTED_MSR_HEX_KEYS))

    vendor_only_changed = _self_raw_fixture_dict({"0x40000000": {
        "eax": "0x40000001",
        "ebx": f"0x{int.from_bytes(b'Genu', 'little'):08x}",
        "ecx": f"0x{int.from_bytes(b'ineI', 'little'):08x}",
        "edx": f"0x{int.from_bytes(b'ntel', 'little'):08x}",
    }})
    ver_rep = verify_fingerprint_before_after(before=raw_base, after=vendor_only_changed)
    expect("fp_vendor_only_spoof_exposes_Hv1_interface_still_present_label", ver_rep["environment_fingerprint_assessment_label"] == "vendor_string_changed_but_interface_or_other_cues_remain" and ver_rep["delta"]["cpuid_vendor_after"] == "GenuineIntel")

    clean_after = _self_raw_fixture_dict(system_model="PowerEdge R340", bios_vendor="Dell Inc.")
    clean_after["platform_identity"] = {"Manufacturer": "Dell Inc.", "Model": "PowerEdge R340", "HypervisorPresent": False}
    clean_after["bios_info"] = [{"Manufacturer": "American Megatrends", "Version": "1.4.0"}]
    clean_after["disk_models"] = [{"Model": "Samsung SSD 970 EVO Plus"}]
    clean_after["nic_adapter_strings"] = [{"Name": "Intel(R) Ethernet Connection"}]
    clean_after["gpu_adapter_strings"] = [{"Name": "NVIDIA GeForce RTX"}]
    clean_after["pnp_device_ids"] = ["PCI\\VEN_8086&DEV_1911"]
    v_impr = verify_fingerprint_before_after(before=raw_base, after=clean_after)
    expect("fp_clean_labeled_marker_reduction_counts_summed_consistently", (
        v_impr["marker_hit_total_after"] < v_impr["marker_hit_total_before"]
        and v_impr["marker_hit_total_before"] == sum(v_impr["marker_hits_by_category_before"].values())
        and len(v_impr["delta"]["categories_cleared"]) >= 3
        and "undetectable" not in json.dumps(v_impr).lower()
    ))

    vmx_p1 = build_vmware_vmx_fp_plan(profile="hide_vmx_cpuid_vendor")
    vmx_p2 = build_vmware_vmx_fp_plan(profile="reflect_host_smbios_plus_cpuid_vendor", vmx_options=["bios.vendor=MyVendor Bios"])
    expect("vmware_vmx_minimal_profile_exact_line_quoted_value", vmx_p1["vmx_lines_to_apply"] == ['hypervisor.cpuid.v0 = "FALSE"'])
    expect("vmware_vmx_custom_pair_and_workflow_8_steps_order", vmx_p2["vmx_lines_text"].endswith("\n") and [s["step"] for s in vmx_p2["ordered_workflow"]] == list(range(8)) and vmx_p2["ordered_workflow"][-1]["in_finally"])
    for bad_opt in ('bios.vendor=Bad"quote', "bios.vendor=evil\nline", "hypervisor.cpuid.v0=TRUE", "vmx.bad;key=x"):
        vmx_refused_q = False
        try:
            build_vmware_vmx_fp_plan(vmx_options=[bad_opt])
        except LabPlanError:
            vmx_refused_q = True
        expect(f"vmware_vmx_bad_option_refused_{hashlib.sha256(bad_opt.encode()).hexdigest()[:8]}", vmx_refused_q)

    with tempfile.TemporaryDirectory(prefix="rhl_extst_") as tdir:
        t_root = Path(tdir)
        p_patch = t_root / "p.patch"
        p_patch.write_text("diff --git a/hv.c b/hv.c\n--- a/hv.c\n+++ b/hv.c\n@@ -1,2 +1,3 @@\n-aa\n+bb\n+cc\n", encoding="utf-8")
        art_a = t_root / "test_vmm.sys"
        art_a.write_bytes(b"MZ" + b"\x99" * 2048)
        card_base_args: dict[str, Any] = {
            "experiment_id": "st_cc1", "vm_name": "VM-Card-ST", "source_commit_sha": "f" * 40,
            "patch_file_host_path": str(p_patch), "expected_artifacts_host_paths": [str(art_a)],
            "load_command_template": r"{guest_dir}\loadctl.exe --load {artifact_guest_path}",
            "unload_command_template": r"{guest_dir}\loadctl.exe --unload", "stop_condition": "bounded 30s observation",
        }
        mc_no = build_vmm_source_card_plan(**card_base_args)
        mc_ts = build_vmm_source_card_plan(**card_base_args, enable_testsigning=True, acknowledge_reversible_bcdedit=True, acknowledge_secureboot_disabled_at_firmware=True)
        expect("vmm_card_no_testsigning_serialized_never_contains_bcd_setter", "bcdedit.exe /set" not in json.dumps(mc_no) and "bcdedit /set" not in json.dumps(mc_no))
        d_blob_g = json.dumps(mc_ts)
        on_idx_st3 = next(i for i, st_r in enumerate(mc_ts["stages"]) if st_r["kind"] == "gated_prerequisite")
        cp_idx_st2 = next(i for i, st_r in enumerate(mc_ts["stages"]) if st_r["kind"] == "checkpoint")
        expect("vmm_card_testsigning_on_only_stage3_and_checkpoint_prior", on_idx_st3 > cp_idx_st2 and any("testsigning on" in s for s in mc_ts["stages"][on_idx_st3]["command_strings"]))
        r_stage_idx = next(i for i, st_r in enumerate(mc_ts["stages"]) if st_r["kind"] == "checkpoint_restore")
        u_idx_st8 = next(i for i, st_r in enumerate(mc_ts["stages"]) if st_r["kind"] == "unload")
        e_idx_st9 = next(i for i, st_r in enumerate(mc_ts["stages"]) if st_r["kind"] == "evidence_preserve")
        expect("vmm_card_unload_AND_evidence_before_restore_lease_release_last", u_idx_st8 < r_stage_idx and e_idx_st9 < r_stage_idx and mc_ts["finally_list"][-1].find("<ORIGINAL_LEASE_TOKEN>") >= 0)
        expect("vmm_card_ts_inverse_off_in_rollback_stage_and_release_last_lexeme", any("testsigning off" in s for s in mc_ts["stages"][r_stage_idx]["command_strings"]) and mc_ts["stages"][-1]["is_last"] and mc_ts["stages"][-1]["in_finally"])

        expect("vmm_patch_provenance_exact_sha_and_streamed_line_stats", mc_no["patch_sha256"] == hashlib.sha256(p_patch.read_bytes()).hexdigest() and mc_no["patch_stream_summary"]["added_lines"] == 2 and mc_no["patch_stream_summary"]["removed_lines"] == 1)
        kinds_idx_map_st = {s_kind_key["kind"]: s_kind_key["stage_index"] for s_kind_key in mc_no["stages"]}
        expect("vmm_card_patch_order_artifact_hashes_before_load", kinds_idx_map_st["upload"] < kinds_idx_map_st["load"])
        expect("preflight_readonly_ps_lines_have_zero_bcdedit_or_setitemproperty_tokens", all("/set" not in e["command_text"].lower() and "set-itemproperty" not in e["command_text"].lower() for e in mc_no["readonly_preflight_checks"]))

        negs_source_card: list[tuple[str, str, dict[str, Any]]] = [
            ("short_sha", "require_full_40_hex_commit_sha", dict(card_base_args, source_commit_sha="abc1234")),
            ("enable_ts_missing_both_acks", "enable_testsigning_requires_secureboot_and_bcdedit_acknowledgement", dict(card_base_args, enable_testsigning=True, acknowledge_reversible_bcdedit=True)),
            ("enable_ts_missing_sb_ack", "enable_testsigning_requires_secureboot_and_bcdedit_acknowledgement", dict(card_base_args, enable_testsigning=True, acknowledge_secureboot_disabled_at_firmware=True)),
            ("partial_load_template_only", "incomplete_load_unload_template_pair", dict(card_base_args, unload_command_template=None)),
            ("only_unload_template_without_load", "incomplete_load_unload_template_pair", dict(card_base_args, load_command_template=None)),
            ("load_template_shell_chaining_ampersand", "shell_metacharacter_in_load_command_template", dict(card_base_args, load_command_template="{artifact_guest_path} && calc.exe")),
            ("load_template_pipe_metachar", "shell_metacharacter_in_load_command_template", dict(card_base_args, load_command_template="{artifact_guest_path} | findstr x")),
            ("secret_key_in_build_metadata", "forbidden_secret_field_in_build_metadata", dict(card_base_args, vmm_build_metadata={"api_password": "do-not-record"})),
        ]
        for nm_tag, expected_reason_s, kw_bad in negs_source_card:
            got_expected = False
            try:
                build_vmm_source_card_plan(**kw_bad)
            except LabPlanError as exc:
                got_expected = (exc.reason == expected_reason_s)
            expect(f"vmm_card_negative_reason_{nm_tag}", got_expected)

        hvix_closed_err = None
        try:
            build_vmm_source_card_plan(**dict(card_base_args, source_family="hvix64"))
        except LabPlanError as st_herr:
            hvix_closed_err = st_herr
        expect("vmm_card_closed_hvix_source_family_explicit_unsupported_label_refusal", hvix_closed_err is not None and hvix_closed_err.to_json_dict().get("exit_code") == 2 and "unsupported_closed_source_hvix64" in json.dumps(hvix_closed_err.to_json_dict()) and HVIX64_REFUSAL_TEXT in hvix_closed_err.message)


_EXT_SUBCOMMAND_CANONICAL = {
    "plan-fingerprint-audit": "plan-fingerprint-audit",
    "fingerprint-audit": "plan-fingerprint-audit",
    "verify-fingerprint": "verify-fingerprint",
    "plan-vmware-vmx-fp": "plan-vmware-vmx-fp",
    "plan-vmware-vmx": "plan-vmware-vmx-fp",
    "vmware-vmx": "plan-vmware-vmx-fp",
    "vmware-vmx-fp": "plan-vmware-vmx-fp",
    "plan-vmm-source-card": "plan-vmm-source-card",
    "vmm-source-card": "plan-vmm-source-card",
}
_EXT_DISPATCH_SUBCOMMAND_NAMES = tuple(sorted(_EXT_SUBCOMMAND_CANONICAL.keys()))


def _add_extended_anti_fp_subparsers(sub: Any) -> None:
    p_fa = sub.add_parser("plan-fingerprint-audit", aliases=["fingerprint-audit"], help="Offline dry-run guest hypervisor fingerprint audit planner (read-only CIM/registry PS script, kd rdmsr strings, optional MSVC CPUID C source + wrapper).")
    p_fa.add_argument("--experiment-id", dest="experiment_id", default="fpaudit01", help="Safe experiment ID [A-Za-z0-9][A-Za-z0-9_.-]{0,63} without '..' (default fpaudit01).")
    p_fa.add_argument("--vm-name", dest="vm_name", default="LabVM-Generic", help="Target guest VM name label for vm:<vm_name> lease resource (no VM is touched).")
    p_fa.add_argument("--hypervisor-environment", dest="hypervisor_environment", choices=list(FP_HYPERVISOR_ENV_CHOICES), default="hyperv", help="Hypervisor environment label: hyperv, vmware, baremetal_custom_vmm or unknown.")
    p_fa.add_argument("--guest-output-dir", dest="guest_output_dir", default=None, help="Guest output folder under <Drive>:\\lab\\... (default C:\\lab\\fingerprints\\<experiment_id>).")
    p_fa.add_argument("--lease-owner", dest="lease_owner", default="hv-fp-audit-op", help="Lease owner string for generated lease strings (no lease acquired by tool).")
    p_fa.add_argument("--case", dest="case_name", default="hypervisor-lab", help="Coordination case name command label (default hypervisor-lab).")
    p_fa.add_argument("--duration-s", dest="duration_s", type=int, default=10, help="Observation duration window label integer in 1..60 seconds.")
    p_fa.add_argument("--no-rdtsc-source", dest="no_rdtsc_source", action="store_true", help="Omit optional CPUID + rdtsc C source and guest cl.exe compile/run wrapper from returned plan.")
    p_fa.add_argument("--no-kd-msr-probe", dest="no_kd_msr_probe", action="store_true", help="Omit kd read-only rdmsr text block from returned plan.")
    p_fa.add_argument("--include-hardware-ids", dest="include_hardware_ids", action="store_true", help="Explicit audit option flag recorded in plan (identifier fields remain hashed/redacted per privacy policy).")
    p_fa.add_argument("--timing-loops", dest="timing_loops", type=int, default=128, help="Compile-time C timing outer loop constant 8..2048 (default 128).")
    p_fa.add_argument("--timing-inner-iterations", dest="timing_inner_iterations", type=int, default=2000, help="Compile-time inner cycles count constant 64..20000 (default 2000).")
    p_fa.add_argument("--write-scripts", dest="write_scripts", default=None, help="Optional explicit host directory where planner writes pure .ps1/.c/.kd TEXT files only (never runs them or PowerShell).")
    p_fa.add_argument("--out", dest="out", default=None, help="Optional host path for atomic JSON plan write AFTER validation passes (refusals write nothing).")
    p_fa.add_argument("--json", dest="emit_json_flag", action="store_true", help="JSON is always printed regardless (kept for CLI convention parity).")

    p_vf = sub.add_parser("verify-fingerprint", help="Offline normalize and compare two fingerprint probe JSONs (and optional kd rdmsr and C-math JSON files). Returns analysis JSON status=pass exit 0 when comparison succeeded; input refusal exit 2 JSON.")
    p_vf.add_argument("--before", dest="before", required=True, help="Path to probe JSON / transcript file (or raw JSON string starting with '{'). Refuses >16 MiB files.")
    p_vf.add_argument("--after", dest="after", required=True, help="Path to after-change probe JSON / transcript (or inline JSON string).")
    p_vf.add_argument("--kd-msr-log-before", "--kd-msr-before", dest="kd_msr_log_before", default=None, help="Optional kd rdmsr transcript file before (and/or --kd-msr-before).")
    p_vf.add_argument("--kd-msr-log-after", "--kd-msr-after", dest="kd_msr_log_after", default=None, help="Optional kd rdmsr transcript file after.")
    p_vf.add_argument("--cpuid-before", "--cpuid-c-json-before", dest="cpuid_before", default=None, help="Optional standalone CPUID C probe JSON file for before side (use instead of or overriding embedded cpuid_c_probe).")
    p_vf.add_argument("--cpuid-after", "--cpuid-c-json-after", dest="cpuid_after", default=None, help="Optional standalone CPUID C probe JSON file for after side.")
    p_vf.add_argument("--out", dest="out", default=None, help="Optional host report output JSON path written atomically only on success.")
    p_vf.add_argument("--json", dest="emit_json_flag", action="store_true", help="Always prints JSON (flag accepted for parity).")

    p_vx = sub.add_parser("plan-vmware-vmx-fp", aliases=["plan-vmware-vmx", "vmware-vmx", "vmware-vmx-fp"], help="Offline dry-run VMware .vmx config strings planner (options lines, strict tokens, backup/sha rollback strings, vm:<vm> lease). VMware only, not Hyper-V.")
    p_vx.add_argument("--vm-name", dest="vm_name", default="VMware-Lab-Generic", help="VM name label used in vm:<vm> lease language (no real VM touched).")
    p_vx.add_argument("--profile", dest="profile", default="reflect_host_smbios_plus_cpuid_vendor", help="Preset profile: hide_vmx_cpuid_vendor or reflect_host_smbios_plus_cpuid_vendor (custom profile names refused).")
    p_vx.add_argument("--vmx-option", dest="vmx_options_list", action="append", default=None, help="Repeatable KEY=VALUE custom line. KEY [A-Za-z0-9_.]{1,64}, VALUE [A-Za-z0-9 ._-]{1,60}; conflict overrides refused.")
    p_vx.add_argument("--vmx-file-host-path", dest="vmx_file_host_path", default=None, help="Optional existing local .vmx file on host for read-only SHA-256 and byte size hashing before backup plan.")
    p_vx.add_argument("--original-checkpoint-name", dest="original_checkpoint_name", default="PreVmxFpCleanup", help="VMware snapshot name string validated [A-Za-z0-9_.-]{1,80} (default PreVmxFpCleanup).")
    p_vx.add_argument("--checkpoint-name", dest="checkpoint_name", default=None, help="Alias override for original-checkpoint-name (takes precedence when supplied).")
    p_vx.add_argument("--lease-owner", dest="lease_owner", default="vmx-fp-operator", help="Single operator lease owner string label.")
    p_vx.add_argument("--case", dest="case_name", default="hypervisor-lab", help="Case name label used in re_memory command strings.")
    p_vx.add_argument("--lease-ttl-s", dest="lease_ttl_s", type=int, default=3600, help="Lease TTL integer seconds 600..86400.")
    p_vx.add_argument("--out", dest="out", default=None, help="Optional host JSON output path, written atomically ONLY after valid plan built.")
    p_vx.add_argument("--json", dest="emit_json_flag", action="store_true", help="Prints JSON (default output already JSON).")

    p_vc = sub.add_parser("plan-vmm-source-card", aliases=["vmm-source-card"], help="Custom VMM source patch and build card plus reversible lease->checkpoint->gated testsigning->upload-sha->load->bounded test->unload->evidence->checkpoint restore->lease release planner.")
    p_vc.add_argument("--experiment-id", dest="experiment_id", required=True, help="Experiment label matching [A-Za-z0-9][A-Za-z0-9_.-]{0,63}.")
    p_vc.add_argument("--vm-name", dest="vm_name", required=True, help="Target VM name for vm:<vm> lease resource. Never operated by this CLI.")
    p_vc.add_argument("--source-commit-sha", dest="source_commit_sha", required=True, help="Full 40-character hex Git commit SHA (short hashes refused with require_full_40_hex_commit_sha).")
    p_vc.add_argument("--patch-file-host-path", "--patch-file", dest="patch_file_host_path", required=True, help="Existing host patch/diff file (non-empty, <=64 MiB), hashed streaming and counted line-by-line.")
    p_vc.add_argument("--source-family", dest="source_family", default="custom_vtx_vmm", help="custom_vtx_vmm (default), qemu_kvm_source, custom_uefi_edk2_hv. Any hvix64/hvax64 source family is explicitly refused as unsupported_closed_source_hvix64.")
    p_vc.add_argument("--source-repo-uri", dest="source_repo_uri", default="", help="Optional provenance repository URL/URI string (strict chars, no spaces/quotes/shell metachars).")
    p_vc.add_argument("--source-repo-host-path", dest="source_repo_host_path", default=None, help="Optional existing host source checkout directory for read-only .git/HEAD, loose ref and packed-refs metadata checking (never runs git).")
    p_vc.add_argument("--vmm-toolchain", dest="vmm_toolchain", default="msvc_wdk", help="Build plan toolchain family: msvc_wdk, cmake_msvc_vmm, edk2_uefi_boot_flow or qemu_kvm_source_stack (build strings only, never executed).")
    p_vc.add_argument("--build-jobs", dest="build_jobs", type=int, default=4, help="Parallel build jobs integer 1..32 for string command tokens.")
    p_vc.add_argument("--toolchain-meta", dest="toolchain_meta_list", action="append", default=None, help="Repeatable safe KEY=VALUE metadata string pair (secret-like tags like password/secret/token refused).")
    p_vc.add_argument("--driver-service-name", dest="driver_service_name", default="MredResearchVmm", help="Alpha-numeric underscore driver service token identifier [A-Za-z][A-Za-z0-9_]{0,31}.")
    p_vc.add_argument("--guest-lab-dir", dest="guest_lab_dir", default=None, help="Guest staging folder under <Drive>:\\lab\\... (default C:\\lab\\mred-vmm\\<experiment_id>).")
    p_vc.add_argument("--expected-artifact", dest="expected_artifacts_list", action="append", default=None, help="Repeatable local built file path to SHA-256 hash and pin for guest-before-load verification. Duplicate basenames refused.")
    p_vc.add_argument("--load-command-template", dest="load_command_template", default=None, help="Custom load command template through validate_command_template with {artifact_guest_path}. Must be paired with --unload-command-template.")
    p_vc.add_argument("--unload-command-template", dest="unload_command_template", default=None, help="Custom unload command template via strict validate_command_template (paired requirement enforced).")
    p_vc.add_argument("--bounded-test-duration-s", "--duration-s", dest="bounded_test_duration_s", type=int, default=60, help="Bounded observation duration integer seconds 1..3600 (default 60).")
    p_vc.add_argument("--stop-condition", dest="stop_condition", default="bounded observation window reached or critical guest signal observed", help="Stop condition human-readable label text ONLY; stored in metadata and never put inside shell command strings.")
    p_vc.add_argument("--checkpoint-name", dest="checkpoint_name", default="PreCustomVmmClean", help="Pre-change baseline checkpoint name (captured/verified BEFORE test-signing step).")
    p_vc.add_argument("--lease-owner", dest="lease_owner", default="custom-vmm-operator", help="Single-owner lease owner string.")
    p_vc.add_argument("--case", dest="case_name", default="hypervisor-lab", help="Coordination case label in generated re_memory command strings.")
    p_vc.add_argument("--lease-ttl-s", dest="lease_ttl_s", type=int, default=3600, help="Lease TTL seconds 600..86400.")
    p_vc.add_argument("--enable-testsigning", dest="enable_testsigning", action="store_true", help="Enable reversible test-signing gated step (REQUIRES both explicit ack flags below and checkpoint).")
    p_vc.add_argument("--acknowledge-reversible-bcdedit", dest="acknowledge_reversible_bcdedit", action="store_true", help="Acknowledge bcdedit test signing transition AND inverse rollback, plus kernel reboot requirement.")
    p_vc.add_argument("--acknowledge-secureboot-disabled-at-firmware", dest="acknowledge_secureboot_disabled_at_firmware", action="store_true", help="Acknowledge Secure Boot is disabled/verified at VM firmware UEFI level (Confirm-SecureBootUEFI read first).")
    p_vc.add_argument("--ack-vbs-hvci-disabled-guest", dest="ack_vbs_hvci_disabled_guest", action="store_true", help="Record operator VBS/HVCI policy check/acknowledgement for custom VMX root hypervisor prerequisites.")
    p_vc.add_argument("--include-hyperdbg-transparent-mode-plan", "--include-hyperdbg-transparent-mode", dest="include_hyperdbg_transparent_mode_plan", action="store_true", help="Include optional HyperDbg !hide plan note with paired !unhide BEFORE unload (docs explicitly state transparent mode is not fully transparent especially under nested virtualization).")
    p_vc.add_argument("--out", dest="out", default=None, help="Optional host path for atomic JSON manifest write — never created on refusals.")
    p_vc.add_argument("--json", dest="emit_json_flag", action="store_true", help="Always prints JSON (default behaviour).")


def _write_plan_text_scripts_safely(target_host_dir_str: str, files_map: dict[str, str]) -> dict[str, Any]:
    for rel_fn in files_map.keys():
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{1,80}", rel_fn) or ".." in rel_fn:
            raise LabPlanError("unsafe_script_output_basename", f"Internal script output basename invalid: {rel_fn!r}")
    d_target = Path(target_host_dir_str).expanduser().resolve()
    try:
        d_target.mkdir(parents=True, exist_ok=True)
        rows_written = []
        for rel_fn, content_str in sorted(files_map.items()):
            dest_file = d_target / rel_fn
            raw_b = content_str.encode("utf-8")
            dest_file.write_bytes(raw_b)
            rows_written.append({"filename": rel_fn, "path": str(dest_file), "size_bytes": len(raw_b), "sha256": hashlib.sha256(raw_b).hexdigest()})
        manifest_path = d_target / "scripts_text_sha256_manifest.json"
        manifest_path.write_text(json.dumps({"algorithm": "SHA-256", "files": rows_written}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    except OSError as exc:
        raise LabPlanError("host_write_scripts_destination_failed", f"Failed writing requested host script text files in {d_target}: {exc}") from exc
    return {"written_to_host_dir": str(d_target), "execution_performed_on_scripts": False, "files_written_receipt_list": rows_written, "sha256_manifest_file": str(manifest_path)}


def _parse_meta_key_value_list(raw_list: list[str] | None) -> dict[str, str]:
    result_meta: dict[str, str] = {}
    for item_raw in (raw_list or []):
        if not isinstance(item_raw, str) or "=" not in item_raw:
            raise LabPlanError("toolchain_meta_option_missing_equals", f"--toolchain-meta requires KEY=VALUE string (got {str(item_raw)[:80]!r})")
        km, vm = item_raw.split("=", 1)
        if km in result_meta:
            raise LabPlanError("duplicate_toolchain_meta_key", f"--toolchain-meta specified duplicate key {km!r} — refusing ambiguous metadata overwrite")
        result_meta[km] = vm
    return result_meta


def _emit_ext_success_payload(payload: dict[str, Any], out_path_opt: str | None) -> int:
    if out_path_opt:
        _atomic_write_manifest(out_path_opt, payload)
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0 if payload.get("status") == "pass" and payload.get("ok") is True else 1


def _dispatch_extended_anti_fp_command(args: Any) -> int:
    canon_name = _EXT_SUBCOMMAND_CANONICAL.get(str(args.subcommand))
    try:
        if canon_name == "plan-fingerprint-audit":
            out_plan = build_fingerprint_audit_plan(
                experiment_id=args.experiment_id,
                vm_name=args.vm_name,
                hypervisor_environment=args.hypervisor_environment,
                guest_output_dir=args.guest_output_dir,
                lease_owner=args.lease_owner,
                case_name=args.case_name,
                duration_s=args.duration_s,
                include_rdtsc_timing_source=not args.no_rdtsc_source,
                include_msr_kd_probe=not args.no_kd_msr_probe,
                include_hardware_ids=args.include_hardware_ids,
                timing_loops=args.timing_loops,
                timing_inner_iterations=args.timing_inner_iterations,
            )
            if args.write_scripts:
                canonical_files_map = {
                    "guest_fingerprint_probe.ps1": out_plan["guest_powershell_probe_script_text"],
                    "cpuid_timing_probe.c": out_plan["cpuid_timing_c_source_text"] or "/* timing probe source omitted by explicit caller flag */\n",
                    "guest_cpuid_compile_run.ps1": out_plan["guest_cpuid_c_build_and_run_template_text"] or "# compile wrapper omitted by explicit caller flag\n",
                    "kd_readonly_msr_probe.kd": out_plan["kd_readonly_msr_probe_script_text"] or ".echo kd probe omitted by explicit caller flag\n",
                }
                out_plan["host_script_write_receipt"] = _write_plan_text_scripts_safely(args.write_scripts, canonical_files_map)
            return _emit_ext_success_payload(out_plan, args.out)

        if canon_name == "verify-fingerprint":
            report = verify_fingerprint_before_after(
                before=args.before,
                after=args.after,
                msr_kd_before=args.kd_msr_log_before,
                msr_kd_after=args.kd_msr_log_after,
                cpuid_c_before=args.cpuid_before,
                cpuid_c_after=args.cpuid_after,
            )
            return _emit_ext_success_payload(report, args.out)

        if canon_name == "plan-vmware-vmx-fp":
            vmx_res = build_vmware_vmx_fp_plan(
                vm_name=args.vm_name,
                profile=args.profile,
                vmx_options=args.vmx_options_list,
                vmx_file_host_path=args.vmx_file_host_path,
                original_checkpoint_name=(args.checkpoint_name or args.original_checkpoint_name),
                lease_owner=args.lease_owner,
                case_name=args.case_name,
                lease_ttl_s=args.lease_ttl_s,
            )
            return _emit_ext_success_payload(vmx_res, args.out)

        if canon_name == "plan-vmm-source-card":
            meta_d = _parse_meta_key_value_list(args.toolchain_meta_list)
            card_res = build_vmm_source_card_plan(
                experiment_id=args.experiment_id,
                vm_name=args.vm_name,
                source_commit_sha=args.source_commit_sha,
                patch_file_host_path=args.patch_file_host_path,
                source_family=args.source_family,
                source_repo_uri=args.source_repo_uri,
                source_repo_host_path=args.source_repo_host_path,
                vmm_toolchain=args.vmm_toolchain,
                vmm_build_metadata=meta_d,
                expected_artifacts_host_paths=args.expected_artifacts_list,
                driver_service_name=args.driver_service_name,
                guest_lab_dir=args.guest_lab_dir,
                load_command_template=args.load_command_template,
                unload_command_template=args.unload_command_template,
                bounded_test_duration_s=args.bounded_test_duration_s,
                stop_condition=args.stop_condition,
                checkpoint_name=args.checkpoint_name,
                enable_testsigning=args.enable_testsigning,
                acknowledge_reversible_bcdedit=args.acknowledge_reversible_bcdedit,
                acknowledge_secureboot_disabled_at_firmware=args.acknowledge_secureboot_disabled_at_firmware,
                ack_vbs_hvci_disabled_guest=args.ack_vbs_hvci_disabled_guest,
                include_hyperdbg_transparent_mode_plan=args.include_hyperdbg_transparent_mode_plan,
                lease_owner=args.lease_owner,
                case_name=args.case_name,
                lease_ttl_s=args.lease_ttl_s,
            )
            return _emit_ext_success_payload(card_res, args.out)

        raise LabPlanError("unknown_extended_subcommand_dispatch", f"Unhandled extended subcommand label: {args.subcommand!r}")
    except LabPlanError as exc:
        print(json.dumps(exc.to_json_dict(), indent=2, ensure_ascii=False))
        return 2

# ==================== END SEGMENT 05_extensions_selftest_and_cli.py ====================
# === END MRED ANTI-FINGERPRINT AND SOURCE CARD EXTENSION BLOCK ===

# ---------------------------------------------------------------------------
# Capability matrix and hvix64 source/hook refusal
# ---------------------------------------------------------------------------


def describe_capabilities() -> dict[str, Any]:
    supported = {
        "hyperv_vm_config_and_snapshot": {
            "supported": True,
            "mode": "turnkey_operational_workflow_with_offline_plan_support",
            "details": "Hyper-V VM config and checkpoint workflows via `hyperv-console` MCP and elevated PowerShell (Get-VM, Get-VMProcessor, Get-VMSecurity, Checkpoint-VM, Restore-VMSnapshot), with hash-lease single-operator ownership; prestate/rollback dry-run builder in `ReHypervisorLab.py plan-hyperv-config`.",
        },
        "guest_kernel_debug_nt_symbols": {
            "supported": True,
            "mode": "turnkey_kernel_debug_on_configured_kd_transport_plus_etw_planning",
            "details": "Guest `nt!` kernel debugging with WinDbg/kd over configured KDNET or MCP debugger channel (`kd_connect`, `kd_execute`, ...); offline selective `nt!Nt*` kd script planner and `etw-wpr`/`etw-logman` trace planner & artifact verifier in `tools/ReSyscallTrace.py`.",
        },
        "custom_vtx_hypervisor_planning_only_not_turnkey_tested": {
            "supported": True,
            "mode": "supported_as_planning_only_manifest_generator_not_turnkey_runtime",
            "capability_maturity": CUSTOM_VMM_MATURITY,
            "details": "Reversible preflight/manifest planner for nested VT-x research VMMs (HyperDbg-style). Mini Red provides lease/checkpoint/preflight/upload-hash/load-observe/unload-restore/finally contract structure, NOT a tested turnkey HyperDbg package; manual lab validation required by one lease holder.",
        },
        "vmware_windbg_ttd_frida_via_mcp_if_vmware_guest_configured": {
            "supported": True,
            "mode": "supported_via_windbg_vmware_mcp_only_when_vmware_vm_and_guest_configured",
            "details": "`windbg-vmware` MCP (30 tools: vm_*, snapshot, guest_*, kd_*, umd_dbgsrv_*, umd_frida_*, umd_ttd_*) operates where the encrypted VMware VM and guest credentials/OS profile are configured via Configure-ReVmware.ps1; tool registration alone does not prove a usable VM/guest.",
        },
        "hyperv_mcp_tools": {
            "supported": True,
            "mode": "installed_and_tested_lifecycle_interfaces_verify_live_schema_alpha_lab_context",
            "details": "`hyperv-console` MCP (47 tools: checkpoints, guest PowerShell, file transfer hash-verified, console, KDNET/kd helpers; upstream marks server alpha — verify live tool list policy and endpoint setup) plus `windbg-hyperv` MCP tools for kernel debugging.",
        },
    }
    not_supported = {
        "microsoft_hvix64_source_modification": {
            "supported_as_turnkey": False,
            "refused": True,
            "reason": HVIX64_REFUSAL_TEXT,
            "why_not": "hvix64.exe (Intel) and hvax64.exe (AMD) are closed-source Microsoft hypervisor kernel binaries with no accessible source code in this environment — Microsoft Hyper-V source code cannot be rebuilt, and binary patching invalidates signing/security guarantees.",
            "safe_alternatives": SAFE_HVIX64_ALTERNATIVES,
        },
        "in_guest_hooking_hvix64_directly": {
            "supported_as_turnkey": False,
            "refused": True,
            "reason": "Hyper-V guests run in VMX non-root (ring 0 guest) under a bare-metal hypervisor; in-guest kernel code runs BELOW hvix64 and lacks privilege/trust isolation to hook hvix64 cleanly. Hyper-V SLAT, VBS/HVCI and PatchGuard enforce the boundary.",
            "safe_alternatives": SAFE_HVIX64_ALTERNATIVES,
        },
        "automatic_hyperdbg_install_load_out_of_the_box": {
            "supported_as_turnkey": False,
            "refused_for_turnkey_claim": True,
            "reason": "Mini Red does not offer automatic out-of-the-box HyperDbg installation or driver loading. HyperDbg and custom VT-x VMMs depend on OS build-specific offsets, guest Windows version/hypervisor flags, VBS/HVCI/Secure Boot/test-signing configuration, and manual load/unload semantics. Use planning manifests only and validate manually.",
            "safe_alternatives": SAFE_HVIX64_ALTERNATIVES,
        },
    }
    supported.update({k: dict(v) for k, v in _EXT_NEW_SUPPORTED_CAPABILITIES.items()})
    not_supported["microsoft_hvix64_source_modification"]["maturity_label"] = MATURITY_CLOSED_HVIX64
    not_supported["in_guest_hooking_hvix64_directly"]["maturity_label"] = MATURITY_CLOSED_HVIX64
    return {
        "ok": True,
        "tool": "ReHypervisorLab.py",
        "schema_version": SCHEMA_VERSION,
        "maturity_labels": _build_maturity_labels_dict(),
        "supported_by_mini_red": supported,
        "not_supported_as_turnkey": not_supported,
        "summary_supported_keys": list(SUPPORTED_CAPABILITY_KEYS),
        "summary_not_supported_as_turnkey_keys": list(NOT_SUPPORTED_CAPABILITY_KEYS),
        "single_operator_rule": "All live VM mutating experiments (Hyper-V config, guest kd, custom VMM) require ONE operator and exclusive `vm:<vm_name>` lease via `tools/re_memory.py` (plus `re_vm_lock` process lock) and a `finally` release even on failure.",
    }


def build_hvix64_refusal(target: str = "microsoft_hvix64_source_modification", binary: str = "both") -> dict[str, Any]:
    """Pure refusal record for any request to modify Microsoft Hyper-V source or patch hvix64 from guest."""
    alias_map = {
        "source": "microsoft_hvix64_source_modification",
        "hvix64": "microsoft_hvix64_source_modification",
        "hvax64": "microsoft_hvix64_source_modification",
        "in_guest": "in_guest_hooking_hvix64_directly",
        "hook": "in_guest_hooking_hvix64_directly",
    }
    norm_target = alias_map.get(target, target)
    if norm_target not in ("microsoft_hvix64_source_modification", "in_guest_hooking_hvix64_directly"):
        raise LabPlanError("unknown_refusal_target", f"refusal target must be microsoft_hvix64_source_modification or in_guest_hooking_hvix64_directly (got {target!r})")
    if binary not in ("hvix64", "hvax64", "both"):
        raise LabPlanError("invalid_hvix64_binary_option", f"binary must be hvix64, hvax64, or both (got {binary!r})")
    entry = describe_capabilities()["not_supported_as_turnkey"][norm_target]
    code = "HVIX64_SOURCE_CLOSED_SOURCE_UNSUPPORTED" if norm_target == "microsoft_hvix64_source_modification" else "IN_GUEST_HVIX64_HOOK_UNSUPPORTED_PRIVILEGE_MODEL"
    return {
        "ok": False,
        "status": "refused",
        "refused": True,
        "rejected": True,
        "exit_code": 2,
        "error_code": code,
        "capability": norm_target,
        "reason": entry["reason"],
        "microsoft_hypervisor_binary_label": binary,
        "binary_scope_label": binary,
        "explanation": HVIX64_REFUSAL_TEXT + f" Requested capability '{norm_target}' (binary label {binary}; covers hvix64 and hvax64 closed-source hypervisor partitions) is explicitly refused (exit code 2); use one of the documented alternatives instead.",
        "safe_alternatives": list(SAFE_HVIX64_ALTERNATIVES),
        "cannot_rebuild_microsoft_hyperv_from_source": True,
        "can_safely_patch_hvix64_in_guest": False,
        "manifest_created": False,
    }


# ---------------------------------------------------------------------------
# plan-hyperv-config dry-run builder
# ---------------------------------------------------------------------------


def build_hyperv_config_plan(
    *,
    vm_name: str = "RE-Win11-Lab",
    vcpus: int | None = None,
    memory_mb: int | None = None,
    nested_virt: bool | None = None,
    checkpoint_name: str | None = None,
    state_output_dir_host: str = r"C:\ProgramData\MiniRedHyperVState",
    lease_owner: str = "hyperv-config-operator",
) -> dict[str, Any]:
    """Dry-run PowerShell state capture + checkpoint + Set-VM* apply + inverse rollback text only."""
    validate_vm_name(vm_name)
    validate_owner_id(lease_owner, "lease_owner")
    if vcpus is not None and (isinstance(vcpus, bool) or not isinstance(vcpus, int) or not (1 <= vcpus <= 256)):
        raise LabPlanError("vcpus_out_of_range", f"--vcpus must be an integer in [1, 256] (got {vcpus!r})")
    if memory_mb is not None and (isinstance(memory_mb, bool) or not isinstance(memory_mb, int) or not (256 <= memory_mb <= 2097152)):
        raise LabPlanError("memory_mb_out_of_range", f"--memory-mb must be an integer MB in [256, 2097152] (got {memory_mb!r})")
    if nested_virt is not None and not isinstance(nested_virt, bool):
        raise LabPlanError("nested_virt_not_bool", f"--nested-virt must be boolean True or False (got {nested_virt!r})")
    cp_name = checkpoint_name if checkpoint_name is not None else f"MiniRed-PreConfig-{vm_name}"
    validate_snapshot_name(cp_name, "checkpoint_name")
    if not isinstance(state_output_dir_host, str) or len(state_output_dir_host) < 6 or "\x00" in state_output_dir_host:
        raise LabPlanError("invalid_state_output_dir_host", "state_output_dir_host must be a non-empty host folder path string")

    vm_q = ps_literal(vm_name)
    cp_q = ps_literal(cp_name)
    dir_q = ps_literal(state_output_dir_host)

    pre_commands = [
        f"Get-VM -Name {vm_q} | Format-List Name, State, ProcessorCount, MemoryStartup, DynamicMemoryEnabled",
        f"Get-VMProcessor -VMName {vm_q} | Format-List VMName, Count, ExposeVirtualizationExtensions",
        f"Get-VMSecurity -VMName {vm_q} | Format-List",
    ]
    pre_script_lines = [
        "$ErrorActionPreference = 'Stop'",
        f"$StateDir = {dir_q}",
        "New-Item -ItemType Directory -Path $StateDir -Force | Out-Null",
        f"$VmObj = Get-VM -Name {vm_q} -ErrorAction Stop",
        f"$ProcObj = Get-VMProcessor -VMName {vm_q} -ErrorAction Stop",
        f"$SecObj = Get-VMSecurity -VMName {vm_q} -ErrorAction Stop",
        "$VmObj | Export-Clixml -LiteralPath (Join-Path $StateDir 'Get-VM.xml') -Depth 5",
        "$ProcObj | Export-Clixml -LiteralPath (Join-Path $StateDir 'Get-VMProcessor.xml') -Depth 5",
        "$SecObj | Export-Clixml -LiteralPath (Join-Path $StateDir 'Get-VMSecurity.xml') -Depth 5",
        f"Get-VM -Name {vm_q} | Format-List Name, State, ProcessorCount, MemoryStartup, DynamicMemoryEnabled",
        f"Get-VMProcessor -VMName {vm_q} | Format-List VMName, Count, ExposeVirtualizationExtensions",
        f"Get-VMSecurity -VMName {vm_q} | Format-List",
        "$hashes = Get-ChildItem -LiteralPath $StateDir -Filter '*.xml' | Sort-Object Name | ForEach-Object {",
        "    $h = Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256",
        "    [pscustomobject]@{ path = $_.Name; sha256 = $h.Hash.ToLowerInvariant(); size_bytes = [int64]$_.Length }",
        "}",
        "$preManifest = [pscustomobject]@{ algorithm = 'SHA-256'; files = $hashes }",
        "($preManifest | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath (Join-Path $StateDir 'pre_state_sha256_manifest.json') -Encoding UTF8",
        "Get-Content -LiteralPath (Join-Path $StateDir 'pre_state_sha256_manifest.json')",
    ]

    apply_lines: list[str] = []
    inverse_lines: list[str] = [
        "$ErrorActionPreference = 'Stop'",
        f"$StateDir = {dir_q}",
        "$OldVm = Import-Clixml -LiteralPath (Join-Path $StateDir 'Get-VM.xml')",
        "$OldProc = Import-Clixml -LiteralPath (Join-Path $StateDir 'Get-VMProcessor.xml')",
    ]
    if vcpus is not None:
        apply_lines.append(f"Set-VMProcessor -VMName {vm_q} -Count {int(vcpus)}")
        inverse_lines.append(f"Set-VMProcessor -VMName {vm_q} -Count ([int]$OldProc.Count)")
    if memory_mb is not None:
        mem_bytes = int(memory_mb) * 1024 * 1024
        apply_lines.append(f"Set-VMMemory -VMName {vm_q} -StartupBytes {mem_bytes}")
        inverse_lines.append(f"Set-VMMemory -VMName {vm_q} -StartupBytes ([int64]$OldVm.MemoryStartup)")
    if nested_virt is not None:
        bstr = "$true" if nested_virt else "$false"
        apply_lines.append(f"Set-VMProcessor -VMName {vm_q} -ExposeVirtualizationExtensions {bstr}")
        inverse_lines.append(f"Set-VMProcessor -VMName {vm_q} -ExposeVirtualizationExtensions ([bool]$OldProc.ExposeVirtualizationExtensions)")

    inverse_lines = inverse_lines + [
        f"Get-VM -Name {vm_q} | Select-Object Name, State, ProcessorCount, MemoryStartup | Format-List",
        f"Get-VMProcessor -VMName {vm_q} | Select-Object VMName, Count, ExposeVirtualizationExtensions | Format-List",
    ]

    restore_cmd = f"Restore-VMSnapshot -VMSnapshot (Get-VMSnapshot -VMName {vm_q} -Name {cp_q} -ErrorAction Stop) -Confirm:$false"
    verify_lines = [
        f"$StateDir = {dir_q}",
        f"$VmNow = Get-VM -Name {vm_q} -ErrorAction Stop",
        f"$ProcNow = Get-VMProcessor -VMName {vm_q} -ErrorAction Stop",
        "$OldVm = Import-Clixml -LiteralPath (Join-Path $StateDir 'Get-VM.xml')",
        "$OldProc = Import-Clixml -LiteralPath (Join-Path $StateDir 'Get-VMProcessor.xml')",
        "if ([int]$ProcNow.Count -ne [int]$OldProc.Count) { throw ('Rollback CPU mismatch: ' + $ProcNow.Count + ' != ' + $OldProc.Count) }",
        "if ([bool]$ProcNow.ExposeVirtualizationExtensions -ne [bool]$OldProc.ExposeVirtualizationExtensions) { throw 'Rollback ExposeVirtualizationExtensions mismatch' }",
        "if ([int64]$VmNow.MemoryStartup -ne [int64]$OldVm.MemoryStartup) { throw 'Rollback Startup Memory mismatch' }",
        "$vmHash = (Get-FileHash -LiteralPath (Join-Path " + ps_literal(state_output_dir_host) + " 'Get-VM.xml') -Algorithm SHA256).Hash",
        "Write-Output ('CAPTURED_STATE_REF_HASH=' + $vmHash)",
        "Write-Output 'HYPERV_ROLLBACK_STATE_VERIFIED_OK'",
    ]

    lease_acquire = f"python tools/re_memory.py --case <case> acquire --resource vm:{vm_name} --owner {lease_owner} --ttl 1800"
    lease_release = f"python tools/re_memory.py --case <case> release --resource vm:{vm_name} --owner {lease_owner} --token <LEASE_TOKEN_FROM_ACQUIRE_JSON>"

    return {
        "ok": True,
        "status": "pass",
        "dry_run_only": True,
        "module_executes_nothing": True,
        "tool": "ReHypervisorLab.py",
        "plan_kind": "hyperv_vm_config_plan",
        "capability": "hyperv_vm_config_and_snapshot",
        "vm_name": vm_name,
        "lease_resource": f"vm:{vm_name}",
        "lease": {
            "resource": f"vm:{vm_name}",
            "owner": lease_owner,
            "acquire_command": lease_acquire,
            "release_command_finally": lease_release,
        },
        "checkpoint_name": cp_name,
        "state_output_dir_host": state_output_dir_host,
        "requested_changes": {
            "vcpus": vcpus,
            "memory_mb": memory_mb,
            "nested_virt": nested_virt,
        },
        "pre_state_capture_commands": pre_commands,
        "pre_change_state_capture_commands": pre_commands,
        "pre_state_capture_script_text": "\n".join(pre_script_lines) + "\n",
        "pre_change_state_capture_script_text": "\n".join(pre_script_lines) + "\n",
        "required_pre_change_checklist": [
            f"Acquire single-operator lease on `{f'vm:{vm_name}'}` before any state change and verify sole VM writer.",
            f"Run pre_change_state_capture_script_text on an elevated host PowerShell session and verify `{state_output_dir_host}\\pre_state_sha256_manifest.json` lists SHA-256 hashes of Get-VM.xml and Get-VMProcessor.xml.",

        ] + [
            f"Create checkpoint `{cp_name}` on VM `{vm_name}` and verify it exists via Get-VMSnapshot before Set-VM* apply.",
        ],
        "checkpoint_create_command": f"Checkpoint-VM -Name {vm_q} -SnapshotName {cp_q}",
        "checkpoint_verify_command": f"Get-VMSnapshot -VMName {vm_q} -Name {cp_q} -ErrorAction Stop | Format-List Name, Id, CreationTime",
        "apply_commands": apply_lines,
        "pre_apply_vm_off_note": f"Hyper-V Set-VMProcessor (Count / ExposeVirtualizationExtensions) and memory settings changes require VM Off. Capture state first, then execute operator-approved `Stop-VM -Name {vm_q} -Confirm:$false` if VM is Running before apply.",
        "post_apply_verify_commands": [
            f"Get-VMProcessor -VMName {vm_q} | Format-List",
            f"Get-VM -Name {vm_q} | Format-List Name, State, ProcessorCount, MemoryStartup",
        ],
        "rollback_commands": inverse_lines + ["# Alternative rollback path INSTEAD of (never sequentially after) the inverse parameter commands above: " + restore_cmd],
        "rollback_inverse_parameter_commands": inverse_lines,
        "rollback_checkpoint_restore_commands": [restore_cmd],
        "rollback_inverse_parameter_script_text": "# Runs on elevated host PowerShell while VM is Off (stop via documented owner step first):\n" + "\n".join(inverse_lines) + "\n",
        "post_rollback_verify_script_text": "\n".join(verify_lines) + "\n",
        "caveats": list(HYPERV_CONFIG_CAVEATS),
    }


# ---------------------------------------------------------------------------
# plan-custom-vmm manifest builder
# ---------------------------------------------------------------------------


def _resolve_guest_artifact_name(host_filename: str, sha_hex: str) -> str:
    if SAFE_ARTIFACT_BASENAME_RE.fullmatch(host_filename) and ".." not in host_filename and host_filename.rsplit(".", 1)[-1].isalnum():
        return host_filename
    suffix = Path(host_filename).suffix
    clean_sfx = suffix if re.fullmatch(r"\.[A-Za-z0-9]{1,8}", suffix or "") else ".bin"
    return f"vmm_{sha_hex[:12]}{clean_sfx}"


def build_custom_vmm_manifest(
    *,
    vm_name: str,
    checkpoint_name: str,
    vmm_artifact: str | os.PathLike[str] | None,
    load_command_template: str,
    unload_command_template: str,
    lease_owner: str,
    stop_condition: str,
    base_snapshot_name: str = "CleanBaseline",
    guest_dir: str = r"C:\lab\mred-vmm",
    case_name: str = "vm-lab",
    lease_ttl_s: int = 3600,
    ack_testsigning_change: bool = False,
    observation_timeout_s: int = 60,
) -> dict[str, Any]:
    """Compose a pure planning-only manifest for a custom VT-x VMM lab run. Never runs anything on any host or VM."""
    validate_vm_name(vm_name)
    validate_snapshot_name(checkpoint_name, "checkpoint_name")
    validate_snapshot_name(base_snapshot_name, "base_snapshot_name")
    validate_owner_id(lease_owner, "lease_owner")
    validate_owner_id(case_name, "case_name", CASE_NAME_RE)
    stop_condition_clean = validate_stop_condition_text(stop_condition)

    if not isinstance(vmm_artifact, (str, os.PathLike)) or not str(vmm_artifact).strip():
        raise LabPlanError("missing_vmm_artifact", "vmm_artifact host path is required")
    load_tmpl = validate_command_template(load_command_template, "load_command_template")
    unload_tmpl = validate_command_template(unload_command_template, "unload_command_template")
    if "{artifact_guest_path}" not in load_tmpl:
        raise LabPlanError(
            "artifact_placeholder_missing_in_load_template",
            "load_command_template must include {artifact_guest_path} explicitly so the loaded command is bound to the hashed guest payload",
        )

    guest_dir_ok = validate_guest_lab_dir(guest_dir, "guest_dir")
    if isinstance(lease_ttl_s, bool) or not isinstance(lease_ttl_s, int) or not (600 <= lease_ttl_s <= 86400):
        raise LabPlanError("lease_ttl_out_of_range", f"lease_ttl_s must be integer in [600, 86400], got {lease_ttl_s!r}")
    if isinstance(observation_timeout_s, bool) or not isinstance(observation_timeout_s, int) or not (5 <= observation_timeout_s <= 3600):
        raise LabPlanError("observation_timeout_out_of_range", f"observation_timeout_s must be integer in [5, 3600], got {observation_timeout_s!r}")
    if not isinstance(ack_testsigning_change, bool):
        raise LabPlanError("ack_flag_not_bool", "ack_testsigning_change must be a bool")

    artifact_host_path = Path(vmm_artifact).resolve()
    if not artifact_host_path.is_file():
        raise LabPlanError("vmm_artifact_file_missing", f"vmm_artifact must be an existing regular file on host (checked resolved path: {artifact_host_path})")

    # Compute real SHA-256 and byte length from file content via streaming reader.
    art_sha256, art_size_bytes = sha256_file(artifact_host_path)
    if art_size_bytes <= 0:
        raise LabPlanError("vmm_artifact_empty_zero_bytes", "vmm_artifact is empty (0 bytes); custom hypervisor binary must be non-empty")

    guest_file_name = _resolve_guest_artifact_name(artifact_host_path.name, art_sha256)
    guest_artifact_path = f"{guest_dir_ok}\\{guest_file_name}"

    resolved_load_cmd = resolve_command_template(load_tmpl, artifact_guest_path=guest_artifact_path, guest_dir=guest_dir_ok)
    resolved_unload_cmd = resolve_command_template(unload_tmpl, artifact_guest_path=guest_artifact_path, guest_dir=guest_dir_ok)
    _assert_resolved_plain_tokens(resolved_load_cmd, "resolved_load_command")
    _assert_resolved_plain_tokens(resolved_unload_cmd, "resolved_unload_command")

    ts_ack = ack_testsigning_change
    ts_on_cmd_str = "bcdedit /set '{current}' testsigning on"
    ts_off_cmd_str = "bcdedit /set '{current}' testsigning off"
    ts_apply_cmds_list = [ts_on_cmd_str] if ts_ack else []
    ts_inverse_cmds_list = [ts_off_cmd_str] if ts_ack else []

    vm_q = ps_literal(vm_name)
    ckpt_q = ps_literal(checkpoint_name)
    base_q = ps_literal(base_snapshot_name)
    proof_folder = f"C:\\lab\\mred-vmm-logs-{hashlib.sha256((lease_owner + '|' + checkpoint_name).encode('utf-8')).hexdigest()[:10]}"

    lease_resource = f"vm:{vm_name}"
    lease_acquire_argv = [
        "python", "tools/re_memory.py", "--case", case_name,
        "acquire", "--resource", lease_resource, "--owner", lease_owner, "--ttl", str(lease_ttl_s),
    ]
    lease_acquire_cmd_str = " ".join(lease_acquire_argv) + "   # capture JSON field .token into $script:VmLeaseToken"
    lease_release_with_token_var = f"python tools/re_memory.py --case {case_name} release --resource {lease_resource} --owner {lease_owner} --token $script:VmLeaseToken"
    lease_release_doc_syntax = f"python tools/re_memory.py --case {case_name} release --resource {lease_resource} --owner {lease_owner} --token <LEASE_TOKEN_FROM_STAGE_1_JSON>"

    # Stage 3 READ-ONLY scripts (strictly zero /set; bcdedit /enum only for testsigning label read).
    host_preflight_script_lines = [
        "$ErrorActionPreference = 'Stop'",
        f"$vmH = Get-VM -Name {vm_q} -ErrorAction Stop",
        f"$procH = Get-VMProcessor -VMName {vm_q} -ErrorAction Stop",
        "$extExpose = [bool]$procH.ExposeVirtualizationExtensions",
        "$outH = [pscustomobject]@{ VMName = $vmH.Name; PowerState = $vmH.State.ToString(); ExposeVirtualizationExtensions = $extExpose; ProcessorCount = [int]$procH.Count }",
        "$outH | ConvertTo-Json -Depth 4",
        "if (-not $extExpose) { throw 'Host VM ExposeVirtualizationExtensions = False. Nested VT-x is not exposed. Refusing downstream custom VMM stages until host-level user explicitly enables nested virtualization or moves to a host/nested setup where it is supported.' }",
    ]

    guest_preflight_script_lines = [
        "# Guest preflight: READ ONLY — only Get-ItemProperty, Get-CimInstance, bcdedit /enum and Confirm-SecureBootUEFI queries.",
        "$prefLightOpt = @{ ErrorAction = 'SilentlyContinue' }",
        "$sbUefiValue = $null",
        "$sbUefiErr = ''",
        "try { $sbUefiValue = [bool](Confirm-SecureBootUEFI) } catch { $sbUefiErr = $_.Exception.Message }",
        "$sbKey = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State' -Name 'UEFISecureBootEnabled' @prefLightOpt",
        "$dgCim = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard @prefLightOpt",
        "$dgKey = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard' -Name 'EnableVirtualizationBasedSecurity' @prefLightOpt",
        "$hvciKey = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity' -Name 'Enabled' @prefLightOpt",
        "$bcdEnumText = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)",
        "$bmTestSigningYes = ($bcdEnumText -match 'testsigning\\s+Yes')",
        "$bmDebugModeYes = ($bcdEnumText -match 'debug\\s+Yes')",
        f"$ProofDir = {ps_literal(proof_folder)}",
        "New-Item -ItemType Directory -Path $ProofDir -Force | Out-Null",
        "$msReportTarget = Join-Path $ProofDir 'msinfo32_report.txt'",
        "if (Get-Command msinfo32.exe -ErrorAction SilentlyContinue) { & msinfo32.exe /report $msReportTarget }",
        "$secServices = @()",
        "if ($null -ne $dgCim) { $secServices = @($dgCim.SecurityServicesRunning | ForEach-Object { [int]$_ }) }",
        "$vbsStatusInt = $null",
        "if ($null -ne $dgCim) { $vbsStatusInt = [int]$dgCim.VirtualizationBasedSecurityStatus }",
        "$csCim = Get-CimInstance Win32_ComputerSystem @prefLightOpt",
        "$hvPresentVal = $false",
        "if ($null -ne $csCim) { $hvPresentVal = [bool]$csCim.HypervisorPresent }",
        "$pfRecord = [pscustomobject]@{",
        "    timestamp_utc = [DateTime]::UtcNow.ToString('o')",
        "    hypervisor_present_cim = $hvPresentVal",
        "    secure_boot_confirm_uefi_value = $sbUefiValue",
        "    secure_boot_confirm_uefi_error = $sbUefiErr",
        "    secure_boot_registry_uefisecurebootenabled = $sbKey.UEFISecureBootEnabled",
        "    vbs_virtualization_based_security_status_int = $vbsStatusInt",
        "    vbs_status_decoded_meaning_hint = '0=NotEnabled, 1=EnabledNotRunning, 2=Running'",
        "    security_services_running_raw_codes = $secServices",
        "    hvci_running_code_2_present = ($secServices -contains 2)",
        "    vbs_registry_enable_virtualization_based_security = $dgKey.EnableVirtualizationBasedSecurity",
        "    hvci_registry_enabled_dword = $hvciKey.Enabled",
        "    bcdedit_enum_testsigning_present_yes = $bmTestSigningYes",
        "    bcdedit_enum_debug_mode_yes = $bmDebugModeYes",
        "    guest_artifact_sha256_expected_manifest = " + ps_literal(art_sha256),
        "}",
        "Set-Content -LiteralPath (Join-Path $ProofDir 'bcdedit_enum_before.txt') -Value $bcdEnumText -Encoding UTF8",
        "$pfRecPath = Join-Path $ProofDir 'guest_preflight_report.json'",
        "($pfRecord | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath $pfRecPath -Encoding UTF8",
        "Write-Output 'MRED_GUEST_PREFLIGHT_READONLY_DONE'",
    ]
    guest_preflight_script_text = "\n".join(guest_preflight_script_lines) + "\n"

    guest_upload_hash_script_lines = [
        "$ErrorActionPreference = 'Stop'",
        f"$UpPath = {ps_literal(guest_artifact_path)}",
        f"$ExpHash = {ps_literal(art_sha256)}",
        f"$ExpSize = {int(art_size_bytes)}",
        "if (-not (Test-Path -LiteralPath $UpPath -PathType Leaf)) { throw ('Uploaded file missing in guest: ' + $UpPath) }",
        "$realSizeNow = (Get-Item -LiteralPath $UpPath).Length",
        "$realHashNow = (Get-FileHash -LiteralPath $UpPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()",
        "if ($realSizeNow -ne $ExpSize -or $realHashNow -ne $ExpHash) { throw ('Guest SHA-256 verification FAILED: got ' + $realHashNow + ' size=' + $realSizeNow + ' expected ' + $ExpHash + ' size=' + $ExpSize) }",
        f"$ProofDirUp = {ps_literal(proof_folder)}",
        "New-Item -ItemType Directory -Path $ProofDirUp -Force | Out-Null",
        "$proofObj = [pscustomobject]@{ verified_sha256 = $true; sha256_hex = $realHashNow; size_bytes = $realSizeNow; file = $UpPath }",
        "$proofJsonPath = Join-Path $ProofDirUp 'guest_upload_sha256_verified.json'",
        "($proofObj | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $proofJsonPath -Encoding UTF8",
        "Write-Output ('GUEST_SHA256_VERIFIED_OK hash=' + $realHashNow + ' bytes=' + $realSizeNow)",
    ]
    guest_upload_hash_script_text = "\n".join(guest_upload_hash_script_lines) + "\n"

    guest_obs_lines = [
        "$ErrorActionPreference = 'Continue'",
        f"$StopCondText = {ps_literal(stop_condition_clean)}",
        f"$MaxObsSec = {int(observation_timeout_s)}",
        f"$ProofDirObs = {ps_literal(proof_folder)}",
        "New-Item -ItemType Directory -Path $ProofDirObs -Force | Out-Null",
        "$obsStart = Get-Date",
        "$obsEnd = $obsStart.AddSeconds($MaxObsSec)",
        "$tickCount = 0",
        "while ((Get-Date) -lt $obsEnd) {",
        "    $tickCount = $tickCount + 1",
        "    $leftSec = ($obsEnd - (Get-Date)).TotalSeconds",
        "    $sleepSec = [Math]::Max(1, [int][Math]::Min(5, [int][Math]::Ceiling($leftSec)))",
        "    Start-Sleep -Seconds $sleepSec",
        "}",
        "$elapsedTotal = [int]((Get-Date) - $obsStart).TotalSeconds",
        "$outRec = [pscustomobject]@{ timeout_budget_s = $MaxObsSec; elapsed_s = $elapsedTotal; bounded_loop_completed = ($elapsedTotal -le ($MaxObsSec + 10)); sample_ticks = $tickCount; stop_condition_label = $StopCondText }",
        "($outRec | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath (Join-Path $ProofDirObs 'stage6_observation_receipt.json') -Encoding UTF8",
        "Write-Output ('MRED_OBSERVATION_LOOP_FINISHED elapsed_s=' + $elapsedTotal + ' budget_s=' + $MaxObsSec)",
    ]
    obs_script_text = "\n".join(guest_obs_lines) + "\n"

    host_unload_ps_lines = [
        "# Host PowerShell runner template executing ONE guest unload command and verifying non-zero exit gate",
        "$ExitGateOk = $false",
        f"$UnlPyArgs = @( 'tools/Invoke-ReGuest.py', '--vm', {ps_literal(vm_name)}, '--exec', {ps_literal(resolved_unload_cmd)}, '--timeout', '120' )",
        "foreach ($arg in $UnlPyArgs) { Write-Output ('ARG: ' + $arg) }",
        "$PyOutText = & python @UnlPyArgs 2>&1",
        "$UnlExit = $LASTEXITCODE",
        "$PyOutText | Set-Content -LiteralPath 'unload_exec_receipt_local.txt' -Encoding UTF8",
        "if ($UnlExit -ne 0) { Write-Warning ('Unload exit non-zero: ' + $UnlExit + '; proceed to Stage 8 checkpoint recovery and record failure') }",
        "else { $ExitGateOk = $true; Write-Output 'MRED_UNLOAD_EXIT_ZERO_VERIFIED' }",
        "if (-not $ExitGateOk) { exit 3 }",
        "exit 0",
    ]
    unload_verify_ps_text = "\n".join(host_unload_ps_lines) + "\n"

    restore_ckpt_ps = f"Restore-VMSnapshot -VMSnapshot (Get-VMSnapshot -VMName {vm_q} -Name {ckpt_q} -ErrorAction Stop) -Confirm:$false"
    stage8_commands: list[str] = []
    if ts_ack:
        stage8_commands.append(ts_off_cmd_str)
    stage8_commands.extend([
        f"# Stage 8a verify temp checkpoint exists BEFORE restore on host VM `{vm_name}`: Get-VMSnapshot -VMName {vm_q} -Name {ckpt_q} -ErrorAction Stop",
        restore_ckpt_ps,
        f"Get-VM -Name {vm_q} | Format-List Name, State, ProcessorCount",
        f"Get-VMSnapshot -VMName {vm_q} | Format-Table Name, CreationTime",
        f"# Operator compares post-restore guest preflight states (re-run stage 3 only AFTER VM Started alongside guest HTTP/guest_exec proof) for testsigning/pre-change flags back at baseline.",
    ])

    stages: list[dict[str, Any]] = [
        {
            "order": 1,
            "id": "acquire_lease",
            "title": "Acquire exclusive vm lease via re_memory.py",
            "kind": "lease",
            "lease_resource": lease_resource,
            "lease_owner": lease_owner,
            "acquire_argv": lease_acquire_argv,
            "acquire_command_text": lease_acquire_cmd_str,
            "verify": f"re_memory.py acquire exits 0 (exit 3 means active conflicting lease -> STOP, create nothing). Record returned token and confirm `vm:{vm_name}` shows up in `re_memory.py --case {case_name} status` active_leases with owner `{lease_owner}`.",
            "note": "Lease must be acquired BEFORE touching any Hyper-V checkpoint, VM setting, or guest command. Release token-bound lease only at the very end inside finally.",
        },
        {
            "order": 2,
            "id": "checkpoint_temporary_and_verify_base",
            "title": "Create/verify temporary experiment checkpoint and confirm known baseline snapshot",
            "kind": "checkpoint",
            "checkpoint_name": checkpoint_name,
            "expected_known_base_snapshot": base_snapshot_name,
            "base_snapshot_policy": "Baseline must be a known pre-verified clean lab base checkpoint (for example 'CleanBaseline' or the case's pinned clean snapshot). Refuse if `Get-VMSnapshot` cannot locate baseline.",
            "commands": [
                f"Get-VMSnapshot -VMName {vm_q} -Name {base_q} -ErrorAction Stop | Format-List Name, Id, CreationTime",
                f"Checkpoint-VM -Name {vm_q} -SnapshotName {ckpt_q}",
                f"Get-VMSnapshot -VMName {vm_q} -Name {ckpt_q} -ErrorAction Stop | Format-List Name, Id, CreationTime",
                "# Capture pre-change VM power state and hardware receipt to proof folder for operator post-restore verification.",
            ],
        },
        {
            "order": 3,
            "id": "guest_preflight_readonly_checks",
            "title": "Guest and host preflight READ-ONLY security / nested-virt checks",
            "kind": "preflight",
            "read_only_only": True,
            "mutates_nothing": True,
            "host_preflight_script_text": "\n".join(host_preflight_script_lines) + "\n",
            "guest_preflight_script_text": guest_preflight_script_text,
            "required_evidence_to_inspect": [
                f"Host `(Get-VMProcessor -VMName {vm_name}).ExposeVirtualizationExtensions` = True (hard prerequisite for guest VT-x hypervisor; stage 3 never changes it).",
                "Guest Secure Boot state (`UEFISecureBootEnabled` and `Confirm-SecureBootUEFI` / error reason) — never assume off from missing property.",
                "Guest VBS state (`VirtualizationBasedSecurityStatus` 0/1/2) and HVCI state (`SecurityServicesRunning` code 2 and HVCI Enabled registry value); log as explicit unverified if CIM unavailable.",
                "Guest test-signing state from read-only `bcdedit /enum {current}`; NEVER use bcdedit setters inside Stage 3.",
                "msinfo32 /report snapshot saved into proof dir for × build-conflict analysis.",
            ],
            "manual_load_prereq_rule": (
                "Before Stage 5, operator MUST manually confirm: guest OS build matches VMM binary build-offset assumptions, nested VT-x is exposed and functional from guest CPUID, "
                "HVCI not blocking unsigned payload (or test-signing/admin VT-x path properly resolved with separate operator consent). Mini Red never auto-flips Secure Boot, VBS, or test-signing."
            ),
        },
        {
            "order": 4,
            "id": "upload_artifact_and_verify_sha256",
            "title": "Upload artifact + verify SHA-256 and byte length inside guest",
            "kind": "upload",
            "host_put_argv": ["python", "tools/Invoke-ReGuest.py", "--vm", vm_name, "--put", str(artifact_host_path), guest_artifact_path],
            "guest_target_path": guest_artifact_path,
            "sha256_expected_lower_hex": art_sha256,
            "size_bytes_expected_int": art_size_bytes,
            "guest_verify_sha256_script_text": guest_upload_hash_script_text,
            "on_mismatch_or_failure": "Halt experiment immediately; skip load and observation; run rollback recovery (checkpoint restore stage 8 path + release lease in finally). Never load an unverified-hash binary.",
        },
        {
            "order": 5,
            "id": "execute_load_command",
            "title": "Execute guest VMM load command",
            "kind": "load",
            "template": load_tmpl,
            "resolved_command": resolved_load_cmd,
            "host_exec_argv": ["python", "tools/Invoke-ReGuest.py", "--vm", vm_name, "--exec", resolved_load_cmd, "--timeout", "120"],
            "expected_guest_exit_code": 0,
            "verify": "Require Invoke-ReGuest outer exit == 0 (helper requires guest command exitCode == 0) and capture stdout/stderr/exit JSON into stage receipts; if exit != 0, skip observation and jump to failure rollback.",
            "manual_review_gate": f"Maturity gate `{CUSTOM_VMM_MATURITY}`: operator must have manually validated command flags, driver signing/HCi exemptions or explicit test-signing acknowledgement BEFORE running.",
        },
        {
            "order": 6,
            "id": "bounded_stop_condition_observation",
            "title": "Bounded stop-condition observation",
            "kind": "observe",
            "stop_condition_label_text": stop_condition_clean,
            "executes_stop_condition_as_shell": False,
            "guest_observation_loop_timeout_s": observation_timeout_s,
            "hard_host_watchdog_safety_cap_s": observation_timeout_s + 60,
            "guest_observation_script_text": obs_script_text,
            "stop_conditions": [
                f"Elapsed observation loop budget reaches observation_timeout_s={observation_timeout_s}s (script loop bound enforced).",
                f"Independent host watchdog timer reaches {observation_timeout_s + 60}s if guest does not answer guest_exec (emergency checkpoint restore handling).",
                f"Operator records specific stop condition reached: {stop_condition_clean}.",
                "Any target/anti-tamper detection of timing or hypervisor side effects, guest watchdog timeout, host physical system pressure, or lease expiry -> stop immediately.",
            ],
        },
        {
            "order": 7,
            "id": "execute_unload_command_and_verify_exit_status",
            "title": "Execute guest VMM unload command and verify exit status",
            "kind": "unload",
            "template": unload_tmpl,
            "unload_command_template": unload_tmpl,
            "resolved_unload_command": resolved_unload_cmd,
            "host_exec_argv": ["python", "tools/Invoke-ReGuest.py", "--vm", vm_name, "--exec", resolved_unload_cmd, "--timeout", "120"],
            "host_verification_script_text": unload_verify_ps_text,
            "expected_exit_status": 0,
            "unload_success_requires": [
                "Outer Invoke-ReGuest exit code == 0 and inner guest command JSON exitCode == 0 (both checked; helper's outer non-zero already covers inner failure).",
                "Guest stage6/observation and unload stdout/stderr saved and hashed locally where guest is responsive.",
            ],
            "unload_order_invariant": "Unload stage MUST execute and verify status BEFORE any `Restore-VMSnapshot` checkpoint restore in Stage 8. If unload itself fails, Stage 8 checkpoint restore is the mandatory safety clean-up barrier.",
        },
        {
            "order": 8,
            "id": "restore_checkpoint_and_verify_guest_clean_state",
            "title": "Restore checkpoint and verify guest clean state",
            "kind": "checkpoint_restore",
            "checkpoint_name": checkpoint_name,
            "restore_command": restore_ckpt_ps,
            "commands": stage8_commands,
            "rollback_inverse_if_ack": list(ts_inverse_cmds_list),
            "verify_clean_state": [
                "Restore command exit success confirmed; VM state checked via `Get-VM -Name ...`.",
                "Restart VM ONLY with operator choice if VM was Running pre-change; after boot verify guest test-signing / VBS / HVCI / Secure Boot values match baseline snapshot via fresh Stage-3 script run saved under post_rollback filename.",
                "Confirm artifact guest path uploaded in Stage 4 is reverted by rollback (`Restore-VMSnapshot` undoes post-checkpoint VHD writes / volatile state).",
            ],
        },
        {
            "order": 9,
            "id": "release_vm_lease_in_finally",
            "title": "Release exclusive VM lease in finally",
            "kind": "lease_release",
            "in_finally": True,
            "is_last": True,
            "lease_resource": lease_resource,
            "owner": lease_owner,
            "release_command_template_with_variable_token": lease_release_with_token_var,
            "release_command_documentation_form": lease_release_doc_syntax,
            "verify": "After release command returns exit 0, call `re_memory.py --case ... status` and confirm `vm` lease no longer listed under this owner/token. Never proceed to next guest owner until confirmed absent.",
        },
    ]

    host_orch_block: list[str] = [
        "# Host runner template (operator-reviewed; planner never executes this text)",
        "$ErrorActionPreference = 'Stop'",
        "$script:VmLeaseToken = $null",
        "try {",
        f"    # Stage 1: invoke re_memory acquire command: {lease_acquire_cmd_str}",
        "    # Stages 2..8 execute sequentially here; any failure or exception transfers immediately to finally.",
        "} finally {",
        "    # All inner undo actions run BEFORE lease release.",
    ]
    if ts_ack:
        host_orch_block.append(
            f"    & python tools/Invoke-ReGuest.py --vm {vm_q} --exec {ps_literal(ts_off_cmd_str)} --timeout 60 2>&1 | Out-Null"
        )
    host_orch_block.extend([
        f"    # Protection order: best-effort unload first, then verified snapshot restore `{restore_ckpt_ps}` on failure, last:",
        f"    & python tools/re_memory.py --case {ps_literal(case_name)} release --resource {ps_literal(lease_resource)} --owner {ps_literal(lease_owner)} --token $script:VmLeaseToken 2>&1 | Out-Null",
        "    if ($script:VmLeaseToken) { Write-Output 'LEASE_RELEASE_COMPLETED_LAST_IN_FINALLY' }",
        "}",
        "",
    ])
    host_orchestration_ps_template = "\n".join(host_orch_block)

    finally_list: list[str] = []
    if resolved_unload_cmd:
        finally_list.append(
            f"best_effort_unload_retry_if_stage7_unverified ONLY while guest responsive (bounded timeout 60s): resolved command text = {resolved_unload_cmd}"
        )
    if ts_ack:
        finally_list.append(f"inverse_testsigning_bcdedit_off_after_exception_if_ack_used: {ts_off_cmd_str}")
    finally_list.append(
        f"restore_checkpoint_recovery_and_clean_verification: checkpoint_name={checkpoint_name} via {restore_ckpt_ps} plus post-checkpoint VM state verification"
    )
    finally_list.append(
        f"release_exclusive_vm_lease_last_unconditionally in finally via owner={lease_owner}: {lease_release_with_token_var} (target lease {lease_resource}; must be LAST entry in finally_list and verified absent in status)"
    )

    required_checks_asserted = {
        "acquire_lease_before_checkpoint": stages[0]["kind"] == "lease" and stages[1]["kind"] == "checkpoint",
        "unload_before_checkpoint_restore": next(s["order"] for s in stages if s["kind"] == "unload") < next(s["order"] for s in stages if s["kind"] == "checkpoint_restore"),
        "checkpoint_restore_before_last_lease_release": next(s["order"] for s in stages if s["kind"] == "checkpoint_restore") < stages[-1]["order"],
        "lease_release_is_last_in_finally_list": ("release_exclusive_vm_lease" in finally_list[-1]),
        "staging_order_total_9": ([s["order"] for s in stages] == list(range(1, 10))),
    }

    artifact_entry = {
        "host_path": str(artifact_host_path),
        "basename": artifact_host_path.name,
        "size_bytes": art_size_bytes,
        "sha256": art_sha256,
        "sha256_lowerhex": art_sha256,
        "sha256_algorithm": "SHA-256",
        "guest_dir": guest_dir_ok,
        "guest_path": guest_artifact_path,
    }

    manifest = {
        "ok": True,
        "refused": False,
        "dry_run_only": True,
        "module_executes_nothing": True,
        "tool": "ReHypervisorLab.py",
        "schema_version": SCHEMA_VERSION,
        "plan_kind": "custom_vtx_hypervisor_manifest",
        "capability": CUSTOM_VMM_CAPABILITY_KEY,
        "capability_maturity": CUSTOM_VMM_MATURITY,
        "turnkey_tested": False,
        "honest_capability_statement": "Offline reversible VMM experiment manifest generator ONLY — NOT a tested turnkey custom-hypervisor or automatic HyperDbg install/load solution. Validate artifact offsets, signing policy, and unload behavior manually on a dedicated lab VM.",
        "vm_name": vm_name,
        "checkpoint_name": checkpoint_name,
        "base_snapshot_name": base_snapshot_name,
        "lease_resource": lease_resource,
        "lease": {
            "resource": lease_resource,
            "owner": lease_owner,
            "case": case_name,
            "ttl_s": lease_ttl_s,
            "acquire_argv": lease_acquire_argv,
            "acquire_command_text": lease_acquire_cmd_str,
            "release_command_template": lease_release_doc_syntax,
            "release_last_in_finally": True,
        },
        "lease_owner": lease_owner,
        "stop_condition": stop_condition_clean,
        "stop_condition_is_label_never_code_executed": True,
        "observation_timeout_s": observation_timeout_s,
        "load_command_template": load_tmpl,
        "unload_command_template": unload_tmpl,
        "resolved_load_command": resolved_load_cmd,
        "resolved_unload_command": resolved_unload_cmd,
        "guest_dir": guest_dir_ok,
        "guest_artifact_path": guest_artifact_path,
        "artifact_guest_path": guest_artifact_path,
        "vmm_artifact": artifact_entry,
        "artifact_host_path": str(artifact_host_path),
        "artifact_sha256": art_sha256,
        "artifact_size_bytes": art_size_bytes,
        "command_template_safety_contract": {
            "allowed_literal_placeholders_only": sorted(ALLOWED_TEMPLATE_PLACEHOLDERS),
            "rejected_sequences_summary": (
                "Rejected in templates: semicolon, ampersand and double-ampersand, pipe, backtick, dollar / dollar-parenthesis "
                "command substitution, redirection, single/double quotes, carriage-return/line-feed newlines, and NUL."
            ),
        },
        "testsigning_change": {
            "enabled_only_with_explicit_ack": ts_ack,
            "ack_flag_cli_name": "--ack-testsigning-change",
            "apply_commands": list(ts_apply_cmds_list),
            "inverse_rollback_commands": list(ts_inverse_cmds_list),
            "inverse_rollback_commands_in_both_stage8_and_finally": True,
            "automatic_secure_boot_disable": False,
            "secure_boot_never_auto_disabled_note": "Secure Boot changes are out of scope of VMM automation and never performed in this manifest.",
        },
        "testsigning_inverse_rollback_commands": list(ts_inverse_cmds_list),
        "guest_preflight_readonly_script": guest_preflight_script_text,
        "guest_preflight_script_text": guest_preflight_script_text,
        "preflight_declared_command_window": {
            "host_preflight_script_text": "\n".join(host_preflight_script_lines) + "\n",
            "guest_preflight_script_text": guest_preflight_script_text,
        },
        "guest_isolation_and_proof_directory": proof_folder,
        "stages": stages,
        "finally_list": finally_list,
        "required_order_invariants_satisfied": required_checks_asserted,
        "host_orchestration_powershell_finally_template": host_orchestration_ps_template,
        "rollback_summary_steps": [
            "PRESERVE: Save non-secret command exit receipts, guest observation receipts, and stage preflight/upload SHA-256 proofs into host evidence folder BEFORE destructive checkpoint restore (unless guest frozen — then record missing logs explicitly under `unproven_partial` and restore immediately for safety).",
            f"UNLOAD: (Stage 7) Execute `{resolved_unload_cmd}` and verify exit status == 0 before checkpoint restore; if non-zero exit or guest unresponsive, record unload failure explicitly and still proceed to checkpoint restore rather than leaving unknown VMM state running.",
            f"RESTORE: Execute `{restore_ckpt_ps}` to roll VM back to checkpoint `{checkpoint_name}` and restore original power state; verify OS/grub/boot flags and Secure Boot/VBS/testsigning indicators returns to pre-change baseline.",
            f"RELEASE: Inside `finally` as the FINAL action, release the exact single-owner token lease `{lease_resource}` owner `{lease_owner}` via `re_memory.py release` and verify lease list is clear.",
        ],
    }
    return manifest


# ---------------------------------------------------------------------------
# Self-test suite (pure fresh fixtures)
# ---------------------------------------------------------------------------


def run_self_test() -> dict[str, Any]:
    checks: list[tuple[str, bool]] = []

    def expect(tag: str, condition: bool) -> None:
        checks.append((tag, bool(condition)))

    caps = describe_capabilities()
    expect("capabilities_have_supported_keys_exact", all(k in caps["supported_by_mini_red"] for k in SUPPORTED_CAPABILITY_KEYS) and not any(k in caps["supported_by_mini_red"] for k in NOT_SUPPORTED_CAPABILITY_KEYS))
    expect("capabilities_have_not_supported_turnkey", all((k in caps["not_supported_as_turnkey"] and caps["not_supported_as_turnkey"][k].get("supported_as_turnkey") is False) for k in NOT_SUPPORTED_CAPABILITY_KEYS))
    hvix_ref = build_hvix64_refusal("microsoft_hvix64_source_modification")
    expect("hvix64_refusal_flag_and_alts", hvix_ref["refused"] is True and len(hvix_ref["safe_alternatives"]) >= 3 and "closed-source" in hvix_ref["reason"])

    cfg_plan = build_hyperv_config_plan(vm_name="TestVM-01", vcpus=4, memory_mb=8192, nested_virt=True, checkpoint_name="Pre-Cfg-CK")
    joined_apply = " | ".join(cfg_plan["apply_commands"])
    expect("hv_cfg_apply_all_three", "-Count 4" in joined_apply and "-StartupBytes" in joined_apply and "-ExposeVirtualizationExtensions $true" in joined_apply)
    expect("hv_cfg_prestate_and_hash", "Get-VMSecurity" in cfg_plan["pre_state_capture_script_text"] and "pre_state_sha256_manifest.json" in cfg_plan["pre_state_capture_script_text"])
    expect("hv_cfg_restore_and_verify", "Restore-VMSnapshot" in cfg_plan["rollback_commands"][-1] and "-Exchange" not in " ".join(cfg_plan["rollback_inverse_parameter_commands"]))

    with tempfile.TemporaryDirectory(prefix="rhl_selftest_") as td:
        art_path = Path(td) / "tiny_test_vmm.sys"
        blob = (b"\x4d\x5aTEST_CUSTOM_VMM_HEADER\n" + b"\x41" * 4096)
        art_path.write_bytes(blob)
        expected_sha = hashlib.sha256(blob).hexdigest()
        m_vmm = build_custom_vmm_manifest(
            vm_name="RE-Vmm-Lab",
            checkpoint_name="Vmm-Lab-Pre-CK",
            vmm_artifact=str(art_path),
            load_command_template=r"{guest_dir}\loader.exe --load-driver {artifact_guest_path}",
            unload_command_template=r"{guest_dir}\loader.exe --unload-driver",
            lease_owner="custom-vmm-researcher-77",
            stop_condition="Stop immediately on observation deadline or non-baseline bugcheck signal.",
            case_name="vmm-selftest",
        )
        expect("vmm_maturity_tag_exact", m_vmm["capability_maturity"] == "planning_only_requires_manual_lab_validation")
        expect("vmm_real_hash_and_size_recorded", m_vmm["vmm_artifact"]["sha256"] == expected_sha and m_vmm["vmm_artifact"]["size_bytes"] == len(blob))
        ids_list = [s["id"] for s in m_vmm["stages"]]
        kinds_order = [s["kind"] for s in m_vmm["stages"]]
        want_kinds = ["lease", "checkpoint", "preflight", "upload", "load", "observe", "unload", "checkpoint_restore", "lease_release"]
        expect("vmm_exact_9_kinds_order", kinds_order == want_kinds)
        expect("vmm_stage_ids_unique_order1_9", len(ids_list) == 9 and [s["order"] for s in m_vmm["stages"]] == list(range(1, 10)))
        expect("vmm_finally_last_is_lease", "release" in m_vmm["finally_list"][-1].lower() and "lease" in m_vmm["finally_list"][-1].lower())
        expect("vmm_no_testsigning_delta_default", "bcdedit /set" not in json.dumps(m_vmm))

        m_ack_ok = build_custom_vmm_manifest(
            vm_name="RE-Vmm-Lab", checkpoint_name="Vmm-Lab-Pre-CK", vmm_artifact=str(art_path),
            load_command_template="loader.exe {artifact_guest_path}", unload_command_template="loader.exe unload",
            lease_owner="dev-op-a", stop_condition="stop after timer",
            ack_testsigning_change=True,
        )
        expect("testsigning_ack_emits_apply_and_inverse_off", any("testsigning on" in c for c in m_ack_ok["testsigning_change"]["apply_commands"]) and any("testsigning off" in c for c in m_ack_ok["testsigning_change"]["inverse_rollback_commands"]))
        expect("testsigning_inverse_in_finally_and_stage8", any("testsigning off" in c for c in m_ack_ok["finally_list"]) and any("testsigning off" in c for c in m_ack_ok["stages"][-2]["commands"]))

        base_kwargs = dict(
            vm_name="RE-Vmm-Lab", checkpoint_name="Vmm-Lab-Pre-CK", vmm_artifact=str(art_path),
            load_command_template=r"{guest_dir}\ld.exe {artifact_guest_path}",
            unload_command_template=r"{guest_dir}\ld.exe unload",
            lease_owner="op-test", stop_condition="bounded observation",
        )
        neg_variations = [
            dict(unload_command_template=""),
            dict(stop_condition=""),
            dict(lease_owner=""),
            dict(load_command_template="l.exe {artifact_guest_path}; calc"),
            dict(load_command_template="l.exe {artifact_guest_path} && calc"),
            dict(load_command_template="l.exe {artifact_guest_path} | calc"),
            dict(load_command_template="l.exe `whoami` {artifact_guest_path}"),
            dict(load_command_template="l.exe {artifact_guest_path} $(calc)"),
            dict(load_command_template="l.exe {last_arm}"),
            dict(unload_command_template="powershell -c 'evil'"),
            dict(vmm_artifact=str(Path(str(td) + "/nonexist.sys"))),
        ]
        for index_n, override in enumerate(neg_variations):
            kw = dict(base_kwargs)
            kw.update(override)
            was_refused = False
            try:
                build_custom_vmm_manifest(**kw)
            except LabPlanError:
                was_refused = True
            expect(f"custom_negative_refusal_{index_n}", was_refused)

    _append_anti_fp_selftest_checks(expect)
    passed_num = sum(1 for _, c in checks if c)
    return {
        "status": "pass" if passed_num == len(checks) else "fail",
        "tool": "ReHypervisorLab.py",
        "count": len(checks),
        "passed": passed_num,
        "failed": len(checks) - passed_num,
        "failed_checks": [n for n, c in checks if not c],
        "tests": [n for n, _ in checks],
    }


# ---------------------------------------------------------------------------
# CLI parser wrapper yielding structured JSON on all argument errors
# ---------------------------------------------------------------------------


class JsonArgParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        print(json.dumps({"ok": False, "status": "error", "tool": "ReHypervisorLab.py", "error": message, "reason": "invalid_cli_arguments", "rejected": True}, indent=2, ensure_ascii=False))
        raise SystemExit(2)


def _str_bool_strict(raw: str) -> bool:
    low = str(raw).strip().lower()
    if low in ("true", "1", "yes", "enable"):
        return True
    if low in ("false", "0", "no", "disable"):
        return False
    raise argparse.ArgumentTypeError(f"nested-virt requires true or false (got {raw!r})")


def build_arg_parser() -> argparse.ArgumentParser:
    ap = JsonArgParser(prog="ReHypervisorLab.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true", help="Run pure offline self-tests in memory and TemporaryDirectory; print JSON and exit 0 on pass.")
    ap.add_argument("--capabilities", action="store_true", help="Shorthand for `capabilities` subcommand: print capability matrix JSON and exit 0.")
    sub = ap.add_subparsers(dest="subcommand", required=False)

    csub = sub.add_parser("capabilities", help="Print capability matrix JSON (Mini Red supported vs planning-only vs never-turnkey hvix64/HyperDbg).")

    hv = sub.add_parser("plan-hyperv-config", help="Dry-run Hyper-V VM configuration plan: read-only pre-state capture + checkpoint + apply + rollback (exit codes & JSON only).")
    hv.add_argument("--vm-name", default="RE-Win11-Lab", help="Target Hyper-V VM name (default RE-Win11-Lab).")
    hv.add_argument("--vcpus", type=int, default=None, help="Requested vCPU count (1..256). Omit to keep unchanged.")
    hv.add_argument("--memory-mb", type=int, default=None, help="Requested startup memory in MB (256..2097152). Omit to keep unchanged.")
    hv.add_argument("--nested-virt", type=_str_bool_strict, default=None, help="ExposeVirtualizationExtensions true/false (accepts true/false/1/0/yes/no/enable/disable).")
    hv.add_argument("--checkpoint-name", default=None, help="Pre-change snapshot/checkpoint name (default MiniRed-PreConfig-<vm_name>).")
    hv.add_argument("--lease-owner", default="hyperv-config-operator", help="Unique single-operator owner string for generated lease command strings.")
    hv.add_argument("--state-output-dir", default=r"C:\ProgramData\MiniRedHyperVState", help="Host state export directory path used inside generated operator scripts.")

    cv = sub.add_parser("plan-custom-vmm", help="Planning-only reversible custom VMM manifest generator (capability_maturity=planning_only_requires_manual_lab_validation).")
    cv.add_argument("--vm-name", required=True, help="Guest VM name; single-operator lease resource becomes vm:<vm_name>.")
    cv.add_argument("--checkpoint-name", required=True, help="Temporary experiment snapshot/checkpoint name to create (stage 2) and restore (stage 8).")
    cv.add_argument("--base-snapshot-name", default="CleanBaseline", help="Known clean baseline snapshot name verified before creating temporary checkpoint (default CleanBaseline).")
    cv.add_argument("--vmm-artifact", required=True, help="Existing host file path of VMM/loader/driver artifact. Planner hashes and sizes it into manifest (real data).")
    cv.add_argument("--load-command-template", required=True, help="Guest load command template with only {artifact_guest_path} and {guest_dir} placeholders; automatic refusal on ;, &&, &, |, backtick, $, quotes, or newlines.")
    cv.add_argument("--unload-command-template", required=True, help="Non-empty guest unload command template (same strict grammar). Omitting/empty -> exit 2 JSON refusal.")
    cv.add_argument("--lease-owner", required=True, help="Required non-empty unique VM lease owner string.")
    cv.add_argument("--stop-condition", required=True, help="Required non-empty stop-condition text label (recorded and checked by operator; NEVER interpreted as shell code).")
    cv.add_argument("--guest-dir", default=r"C:\lab\mred-vmm", help="Guest upload/staging folder under <Drive>:\\lab\\... using safe segments only (default C:\\lab\\mred-vmm).")
    cv.add_argument("--case", dest="case_name", default="vm-lab", help="Case identifier used in generated `re_memory.py --case` command strings (default vm-lab).")
    cv.add_argument("--lease-ttl-s", type=int, default=3600, help="Lease TTL seconds 600..86400 recorded into stage-1 acquire command (default 3600).")
    cv.add_argument("--observation-timeout-s", type=int, default=60, help="Bounded observation timeout seconds (5..3600; default 60); stage 6 guest loop + host watchdog stop bound.")
    cv.add_argument("--ack-testsigning-change", action="store_true", help="Explicitly acknowledge guest test-signing change transition; generator then records testsigning-on and explicit inverse testsigning-off bcdedit rollback commands in manifest. Without this flag no bcdedit setters are emitted.")
    cv.add_argument("--out", default=None, help="Optional host destination path for reversible manifest JSON. Written atomically ONLY after all validation & hashing succeed (refusals write NO file).")

    rh = sub.add_parser("refuse-hvix64", help="Explicit refusal (exit code 2 with structured JSON) for Microsoft Hyper-V hvix64/hvax64 source modification or in-guest hooking requests.")
    rh.add_argument("--target", choices=["microsoft_hvix64_source_modification", "in_guest_hooking_hvix64_directly"], default="microsoft_hvix64_source_modification", help="Refusal scope to emit (default microsoft_hvix64_source_modification).")
    rh.add_argument("--binary", choices=["hvix64", "hvax64", "both"], default="both", help="Label of closed-source Microsoft hypervisor binary covered by refusal (default both).")

    _ = (csub, hv, cv, rh)
    _add_extended_anti_fp_subparsers(sub)
    return ap


def _atomic_write_manifest(path_str: str, obj: dict[str, Any]) -> str:
    dest = Path(path_str)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_file = dest.parent / (dest.name + f".tmp.{os.getpid()}.partial")
    try:
        tmp_file.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp_file, dest)
    finally:
        if tmp_file.exists():
            try:
                tmp_file.unlink()
            except OSError:
                print(json.dumps({"warning": f"Could not remove temporary manifest scratch file {tmp_file}"}, ensure_ascii=False))
    return str(dest.resolve())


def main(argv: list[str] | None = None) -> int:
    p = build_arg_parser()
    args = p.parse_args(sys.argv[1:] if argv is None else argv)
    if args.self_test:
        res = run_self_test()
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["status"] == "pass" else 1
    if args.capabilities or args.subcommand == "capabilities":
        print(json.dumps(describe_capabilities(), indent=2, ensure_ascii=False))
        return 0
    if args.subcommand in _EXT_DISPATCH_SUBCOMMAND_NAMES:
        return _dispatch_extended_anti_fp_command(args)
    try:
        if args.subcommand == "plan-hyperv-config":
            plan = build_hyperv_config_plan(
                vm_name=args.vm_name,
                vcpus=args.vcpus,
                memory_mb=args.memory_mb,
                nested_virt=args.nested_virt,
                checkpoint_name=args.checkpoint_name,
                state_output_dir_host=args.state_output_dir,
                lease_owner=args.lease_owner,
            )
            print(json.dumps(plan, indent=2, ensure_ascii=False))
            return 0
        if args.subcommand == "plan-custom-vmm":
            man = build_custom_vmm_manifest(
                vm_name=args.vm_name,
                checkpoint_name=args.checkpoint_name,
                vmm_artifact=args.vmm_artifact,
                load_command_template=args.load_command_template,
                unload_command_template=args.unload_command_template,
                lease_owner=args.lease_owner,
                stop_condition=args.stop_condition,
                base_snapshot_name=args.base_snapshot_name,
                guest_dir=args.guest_dir,
                case_name=args.case_name,
                lease_ttl_s=args.lease_ttl_s,
                ack_testsigning_change=args.ack_testsigning_change,
                observation_timeout_s=args.observation_timeout_s,
            )
            if args.out:
                _atomic_write_manifest(args.out, man)
            print(json.dumps(man, indent=2, ensure_ascii=False))
            return 0
        if args.subcommand == "refuse-hvix64":
            refusal = build_hvix64_refusal(args.target, args.binary)
            print(json.dumps(refusal, indent=2, ensure_ascii=False))
            return 2
    except LabPlanError as exc:
        print(json.dumps(exc.to_json_dict(), indent=2, ensure_ascii=False))
        return 2

    p.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
