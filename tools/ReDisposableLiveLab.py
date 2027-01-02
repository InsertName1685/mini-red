#!/usr/bin/env python3
"""ReDisposableLiveLab.py — Isolated disposable VM lifecycle, recovery and planner orchestration.

Safety and scope contract:
- Owns EXCLUSIVELY newly created disposable VMs whose names strictly match `^(?:MredDisp|ReMredDisp)-...`.
  Hard-forbids `RE-Win11-Lab` and protected locations (`C:\lab`, workbench `lab/`, configured protected projects).
- Mutations on Hyper-V are performed via a generated PowerShell controller that scopes every Get-VM lookup to
  `-Name $vmName` AND verifies immutable VM GUID (`state.vm_guid`) and/or ownership `Notes` marker plus attached
  drive paths inside the owned private directory before acting. `Get-VM` global enumeration is never used.
- Never touches host drivers, host `bcdedit`, host test-signing, host ring-0 loading, or `RE-Win11-Lab` leases.
- Case-memory leases run only in coordination case directory named `mini-red-coordination` (never another project's case),
  on resource `vm:<own_disposable_vm_name>`, released in `finally` with exact token. Secret credential material
  (PS Direct `Export-Clixml` DPAPI files) is never written into state or command line (only file path passed).
- Default `run` without `--execute-live` runs an explicit OFFLINE SIMULATION (simulated host VM state + real
  local file-ledger cleanup verification) and labels itself clearly as simulation, never as live Hyper-V proof.
- Live mode (`--execute-live` + `--allow-create-and-delete-disposable-vm` + admin) runs a host capacity preflight
  BEFORE creating anything. If physical memory or commit headroom is too low to coexist safely with existing host
  workloads, returns `status=blocked_preflight` (exit 1, structured JSON) without touching any VM.

Primary references (public Microsoft / HyperDbg docs; no proprietary target strings):
- Hyper-V nested virtualization: https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/user-guide/nested-virtualization
- Hyper-V PowerShell reference: https://learn.microsoft.com/en-us/powershell/module/hyper-v/
- PowerShell Direct Invoke-Command -VMName: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/invoke-command
- HyperDbg installation / secure boot / test signing & PatchGuard caveats: https://docs.hyperdbg.org/getting-started/installation
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable

sys.dont_write_bytecode = True

TOOL_VERSION = "1.0.0"
VM_NAME_RE = re.compile(r"^(?:MredDisp|ReMredDisp)-[A-Za-z0-9_-]{4,36}$")
FORBIDDEN_VM_NAMES = frozenset({"re-win11-lab", "default switch"})
OWNER_FILE = ".mini_red_disposable_owner.json"
STATE_FILE = "disposable_state.json"
HOST_CONTROLLER_PS1 = "_mred_disposable_stage_controller.ps1"
HOST_LOG_DIR = "host_stage_logs"
GUEST_SCRIPT_DIR = "guest_stage_scripts"

VALID_PROFILES = ("lifecycle_only", "guest_fingerprint_probe", "custom_vmm", "hyperdbg")

PROTECTED_PATH_PREFIXES = (
    "C:/Windows", "C:/Program Files", "C:/Program Files (x86)", "C:/lab",
    str(Path(__file__).resolve().parents[1]),
)


class ToolInputError(ValueError):
    def __init__(self, message: str, error_code: str = "invalid_input") -> None:
        super().__init__(str(message)[:600])
        self.error_code = str(error_code)[:80]


class StrictParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        raise ToolInputError(message, "cli_parse_error")


class StageExecutionError(RuntimeError):
    def __init__(self, message: str, action: str = "", timed_out: bool = False, details: Any = None) -> None:
        super().__init__(str(message)[:800])
        self.action = str(action)
        self.timed_out = bool(timed_out)
        self.details = details


class InjectedFault(RuntimeError):
    """Test-only fault injected after partial stage side effects to verify recovery/cleanup invariants."""


def is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except (ValueError, OSError):
        return False


def stream_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def atomic_write_bytes(path: Path, raw: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.part"
    try:
        with open(tmp, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def write_json_lf(path: Path, obj: dict[str, Any]) -> None:
    raw = (json.dumps(obj, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("utf-8")
    atomic_write_bytes(path, raw)


def receipt_with_hash(obj: dict[str, Any]) -> dict[str, Any]:
    clean = dict(obj)
    clean.pop("receipt_sha256", None)
    canonical = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    out = dict(clean)
    out["receipt_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return out


def default_vm_name() -> str:
    return "MredDisp-" + uuid.uuid4().hex[:8]


def validate_vm_name(name: str) -> str:
    if not isinstance(name, str) or not VM_NAME_RE.match(name) or name.lower() in FORBIDDEN_VM_NAMES:
        raise ToolInputError(
            f"VM name {name!r} not permitted: disposable VM names must match {VM_NAME_RE.pattern} and never target RE-Win11-Lab.",
            "forbidden_or_invalid_vm_name",
        )
    return name


def _resolved_prefixes() -> list[Path]:
    out: list[Path] = []
    for p in PROTECTED_PATH_PREFIXES:
        try:
            out.append(Path(p).resolve())
        except OSError:
            pass
    return out


def validate_work_root_path(raw_path: str | Path) -> Path:
    p = Path(raw_path).expanduser().resolve()
    if p == Path(p.anchor).resolve():
        raise ToolInputError("work_root cannot be a filesystem drive root", "work_root_is_drive_root")
    for bp in _resolved_prefixes():
        if is_within(p, bp):
            raise ToolInputError(f"work_root is under protected/system/shared folder: {p}", "protected_work_root")
    parts_lower = [s.lower() for s in p.parts]
    if ".git" in parts_lower:
        raise ToolInputError(f"work_root cannot be inside .git: {p}", "protected_work_root_lab_or_git")
    return p


def _has_case_part_forbidden(case_dir: Path) -> bool:
    return case_dir.resolve().name.lower() != "mini-red-coordination"


def validate_parent_vhdx(raw_path: str | Path) -> Path:
    p = Path(raw_path).expanduser().resolve()
    if not p.is_file():
        raise ToolInputError(f"parent_vhdx source file does not exist: {p}", "parent_vhdx_missing")
    if p.suffix.lower() != ".vhdx":
        raise ToolInputError("parent_vhdx must be a closed .vhdx file (live .avhdx checkpoint chains are refused as source)", "parent_not_vhdx_or_avhdx")
    for bp in _resolved_prefixes():
        if is_within(p, bp):
            raise ToolInputError(f"Refusing parent_vhdx from protected/shared folder: {p}", "protected_parent_vhdx_path")
    return p


def default_base_config(work_root: str, vm_name: str | None = None) -> dict[str, Any]:
    vm_n = validate_vm_name(vm_name or default_vm_name())
    wr = validate_work_root_path(work_root)
    return {
        "vm_name": vm_n,
        "work_root": str(wr),
        "profile": "lifecycle_only",
        "memory_mb": 1024,
        "cpu_count": 1,
        "vhd_mode": "empty_vhd",
        "parent_vhdx": "",
        "parent_vhdx_sha256": "",
        "vhd_size_gb": 2,
        "switch_name": "",
        "isolated_no_network": True,
        "expose_virtualization_extensions": True,
        "disable_secure_boot": True,
        "enable_guest_services": True,
        "credential_clixml": "",
        "vmm_driver_artifact": "",
        "ping_client_artifact": "",
        "test_sign_cert_cer_artifact": "",
        "service_name": "MredHvLabSvc",
        "hyperdbg_zip_artifact": "",
        "hyperdbg_expected_zip_sha256": "",
        "allow_guest_driver_load": False,
        "ack_guest_code_integrity_prepared": False,
        "allow_guest_testsigning_change": False,
        "boot_wait_s": 45,
        "stage_timeout_s": 240,
        "min_avail_phys_gb": 2.5,
        "min_avail_commit_gb": 2.5,
        "min_free_disk_gb": 12.0,
        "post_start_min_avail_commit_gb": 1.2,
        "lease_owner": "mini-red-disposable-owner",
        "lease_ttl_s": 3600,
    }


def collect_config_errors(cfg: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    try:
        validate_vm_name(str(cfg.get("vm_name") or ""))
    except ToolInputError as exc:
        errors.append(str(exc))
    try:
        validate_work_root_path(str(cfg.get("work_root") or ""))
    except ToolInputError as exc:
        errors.append(str(exc))

    prof = str(cfg.get("profile") or "")
    if prof not in VALID_PROFILES:
        errors.append(f"profile must be one of {list(VALID_PROFILES)}, got {prof!r}")

    int_rules = {
        "memory_mb": (1024, 16384), "cpu_count": (1, 16), "vhd_size_gb": (1, 256),
        "boot_wait_s": (10, 600), "stage_timeout_s": (30, 900), "lease_ttl_s": (300, 28800),
    }
    for key, (lo, hi) in int_rules.items():
        val = cfg.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or val < lo or val > hi:
            errors.append(f"{key} must be an int in [{lo}..{hi}] (booleans rejected), got {val!r}")

    for fkey in ("isolated_no_network", "expose_virtualization_extensions", "disable_secure_boot", "enable_guest_services", "allow_guest_driver_load", "ack_guest_code_integrity_prepared", "allow_guest_testsigning_change"):
        if fkey in cfg and not isinstance(cfg[fkey], bool):
            errors.append(f"{fkey} must be boolean")

    cer_art = str(cfg.get("test_sign_cert_cer_artifact") or "")
    if cer_art:
        cp_cer = Path(cer_art).expanduser()
        if cp_cer.suffix.lower() != ".cer" or not cp_cer.is_file():
            errors.append(f"test_sign_cert_cer_artifact must be an existing .cer file when supplied: {cp_cer}")
        elif prof != "custom_vmm":
            errors.append("test_sign_cert_cer_artifact is only supported with --profile custom_vmm")
        elif not cfg.get("allow_guest_driver_load") or not cfg.get("ack_guest_code_integrity_prepared"):
            errors.append("test_sign_cert_cer_artifact requires explicit allow_guest_driver_load and ack_guest_code_integrity_prepared")

    for fkey in ("min_avail_phys_gb", "min_avail_commit_gb"):
        val = cfg.get(fkey)
        if isinstance(val, bool) or not isinstance(val, (int, float)) or float(val) < 0.5 or float(val) > 128.0:
            errors.append(f"{fkey} must be numeric in [0.5..128]")

    vhd_mode = str(cfg.get("vhd_mode") or "")
    if vhd_mode not in ("empty_vhd", "parent_vhdx_copy", "differencing_child"):
        errors.append("vhd_mode must be 'empty_vhd', 'parent_vhdx_copy' or 'differencing_child'")
    parent_raw = str(cfg.get("parent_vhdx") or "")
    if vhd_mode in ("parent_vhdx_copy", "differencing_child") or prof != "lifecycle_only":
        if not parent_raw:
            errors.append(f"{prof} / {vhd_mode} requires --parent-vhdx pointing to a closed static .vhdx source file")
        else:
            try:
                validate_parent_vhdx(parent_raw)
            except ToolInputError as exc:
                errors.append(str(exc))
    pv_sha = str(cfg.get("parent_vhdx_sha256") or "").strip()
    if pv_sha and not re.fullmatch(r"[0-9a-fA-F]{64}", pv_sha):
        errors.append("parent_vhdx_sha256 must be 64 hex characters when supplied")

    cred_raw = str(cfg.get("credential_clixml") or "")
    if prof != "lifecycle_only":
        if not cred_raw:
            errors.append(f"{prof} requires --credential-clixml (DPAPI Export-Clixml file) for PS Direct guest control")
        else:
            cp = Path(cred_raw).expanduser().resolve()
            if not cp.is_file() or cp.suffix.lower() != ".clixml":
                errors.append(f"credential_clixml must be an existing .clixml file: {cp}")

    if prof == "custom_vmm":
        if not cfg.get("allow_guest_driver_load") or not cfg.get("ack_guest_code_integrity_prepared"):
            errors.append(
                "custom_vmm profile (which runs SCM service start in guest) requires explicit allow_guest_driver_load=True AND "
                "ack_guest_code_integrity_prepared=True (never implicit). HyperDbg staging-audit profile does not load drivers and never asks for them."
            )

    if prof == "custom_vmm":
        art = str(cfg.get("vmm_driver_artifact") or "")
        if not art or not Path(art).is_file() or Path(art).suffix.lower() != ".sys":
            errors.append("custom_vmm profile requires vmm_driver_artifact pointing to existing .sys driver file")
        pexe = str(cfg.get("ping_client_artifact") or "")
        if not pexe or not Path(pexe).is_file() or Path(pexe).suffix.lower() != ".exe":
            errors.append("custom_vmm profile requires ping_client_artifact pointing to existing headless ping client .exe built via ReCustomVmmLab.py")
    svc_name = str(cfg.get("service_name") or "")
    if not re.match(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$", svc_name) or ".." in svc_name:
        errors.append(f"service_name must match [A-Za-z][A-Za-z0-9_-]{{1,39}}, got {svc_name!r}")
    if prof == "hyperdbg":
        art = str(cfg.get("hyperdbg_zip_artifact") or "")
        if not art or not Path(art).is_file() or Path(art).suffix.lower() != ".zip":
            errors.append("hyperdbg profile requires hyperdbg_zip_artifact pointing to existing .zip archive")
        expected = str(cfg.get("hyperdbg_expected_zip_sha256") or "")
        if expected:
            if not re.match(r"^[0-9a-fA-F]{64}$", expected):
                errors.append("hyperdbg_expected_zip_sha256 must be 64 hex characters when supplied")
            elif Path(art).is_file() and stream_sha256(Path(art)) != expected.lower():
                errors.append("hyperdbg zip artifact sha256 does not match hyperdbg_expected_zip_sha256")
    return errors


def host_memory_gb() -> dict[str, float]:
    if os.name != "nt":
        return {"available_physical_gb": 0.0, "available_commit_gb": 0.0}

    class MemStat(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    m = MemStat()
    m.dwLength = ctypes.sizeof(MemStat)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    return {
        "available_physical_gb": round(m.ullAvailPhys / (1024 ** 3), 3),
        "available_commit_gb": round(m.ullAvailPageFile / (1024 ** 3), 3),
    }


def _existing_ancestor(path: Path) -> Path:
    cur = path
    while not cur.exists() and cur.parent != cur:
        cur = cur.parent
    return cur if cur.exists() else Path(cur.anchor)


def capacity_preflight(cfg: dict[str, Any]) -> dict[str, Any]:
    errors = collect_config_errors(cfg)
    mem = host_memory_gb()
    try:
        wr = Path(cfg["work_root"]).expanduser().resolve()
        usage = shutil.disk_usage(_existing_ancestor(wr))
        disk_free_gb = round(usage.free / (1024 ** 3), 3)
    except Exception as exc:
        disk_free_gb = 0.0
        errors.append(f"disk_usage_probe_failed:{type(exc).__name__}")

    guest_ram_gb = float(cfg.get("memory_mb", 1024)) / 1024.0 if isinstance(cfg.get("memory_mb"), (int, float)) and not isinstance(cfg.get("memory_mb"), bool) else 2.0
    min_phys_cfg = float(cfg.get("min_avail_phys_gb", 2.5)) if isinstance(cfg.get("min_avail_phys_gb"), (int, float)) else 2.5
    min_com_cfg = float(cfg.get("min_avail_commit_gb", 2.5)) if isinstance(cfg.get("min_avail_commit_gb"), (int, float)) else 2.5
    min_free_disk = float(cfg.get("min_free_disk_gb", 12.0)) if isinstance(cfg.get("min_free_disk_gb"), (int, float)) else 12.0

    required_commit_start = round(max(min_com_cfg, guest_ram_gb + 1.5), 3)
    required_phys_start = round(max(min_phys_cfg, guest_ram_gb + 1.5), 3)
    if mem["available_commit_gb"] < required_commit_start:
        errors.append(f"available_commit_gb {mem['available_commit_gb']} < required {required_commit_start} (refuse starving host/other VMs)")
    if mem["available_physical_gb"] < required_phys_start:
        errors.append(f"available_physical_gb {mem['available_physical_gb']} < required {required_phys_start}")
    if disk_free_gb < min_free_disk:
        errors.append(f"disk_free_gb {disk_free_gb} < min_free_disk_gb {min_free_disk}")

    return {
        "status": "pass" if not errors else "blocked_preflight",
        "vm_name": cfg.get("vm_name"),
        "profile": cfg.get("profile"),
        "measurements": {"memory": mem, "disk_free_gb": disk_free_gb, "guest_ram_gb": guest_ram_gb},
        "thresholds": {
            "required_avail_commit_gb_before_create": required_commit_start,
            "required_avail_phys_gb_before_create": required_phys_start,
            "post_start_min_avail_commit_gb": float(cfg.get("post_start_min_avail_commit_gb", 1.2)) if isinstance(cfg.get("post_start_min_avail_commit_gb"), (int, float)) else 1.2,
            "min_free_disk_gb": min_free_disk,
        },
        "errors": errors,
        "touching_any_vm_performed": False,
        "guest_vm_runt_or_driver_executed": False,
    }


def assert_private_child(path: Path, private_dir: Path) -> None:
    rp = path.resolve()
    rd = private_dir.resolve()
    if rp == rd or not is_within(rp, rd):
        raise ToolInputError(f"Ledger path escapes or equals owned private directory: {rp} not inside {rd}", "ledger_path_escape")


def create_private_state(work_root: Path, vm_name: str, extra_state: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    validate_vm_name(vm_name)
    wr = validate_work_root_path(work_root)
    private_dir = (wr / vm_name).resolve()
    if private_dir.parent != wr:
        raise ToolInputError("Owned private directory must be an immediate child of work_root", "private_dir_not_direct_child")
    if private_dir.exists():
        raise ToolInputError(f"Owned private VM directory already exists; refusing reuse: {private_dir}", "private_dir_already_exists")
    wr.mkdir(parents=True, exist_ok=True)
    private_dir.mkdir(parents=False, exist_ok=False)
    token = uuid.uuid4().hex
    owner_doc = {
        "schema_version": 1, "vm_name": vm_name, "ownership_token": token,
        "work_root": str(wr), "private_dir": str(private_dir), "created_epoch": time.time(),
    }
    write_json_lf(private_dir / OWNER_FILE, owner_doc)
    state = {
        "vm_name": vm_name,
        "ownership_token": token,
        "expected_notes": "MRED_OWNED_DISPOSABLE:" + token,
        "work_root": str(wr),
        "private_dir": str(private_dir),
        "vm_guid": "",
        "base_snapshot": "MredDispBase_" + token[:8],
        "pre_load_snapshot": "MredDispPreLoad_" + token[:8],
        "restore_snapshot_name": "",
        "current_guest_script_path": "",
        "upload_source_host_path": "",
        "upload_destination_guest_path": "",
        "download_guest_path": "",
        "download_host_path": "",
        "evidence_host_dir": "",
        "intended_created_paths": [],
        "extra_observed_disk_paths": [],
        **extra_state,
    }
    save_private_state(private_dir, state)
    return private_dir, state


def save_private_state(private_dir: Path, state: dict[str, Any]) -> None:
    owner_file = private_dir / OWNER_FILE
    if not owner_file.is_file():
        raise ToolInputError("Cannot save state: ownership marker missing", "missing_owner_marker_on_save")
    owner = json.loads(owner_file.read_text(encoding="utf-8"))
    if owner.get("ownership_token") != state.get("ownership_token"):
        raise ToolInputError("Cannot save state: ownership token mismatch", "state_owner_token_mismatch")
    if owner.get("vm_name") != state.get("vm_name"):
        raise ToolInputError("Cannot save state: vm_name mismatch with owner marker", "state_vm_name_mismatch")
    g = str(state.get("vm_guid") or "")
    if g:
        try:
            uuid.UUID(g)
        except ValueError:
            raise ToolInputError(f"Invalid vm_guid UUID string in state: {g!r}", "invalid_vm_guid_in_state")
    for p in list(state.get("intended_created_paths") or []) + list(state.get("extra_observed_disk_paths") or []):
        assert_private_child(Path(str(p)), private_dir)
    write_json_lf(private_dir / STATE_FILE, state)


def load_private_state(private_dir: Path) -> dict[str, Any]:
    return json.loads((private_dir / STATE_FILE).read_text(encoding="utf-8"))


def _is_reparse_or_symlink(st: os.stat_result, is_link: bool) -> bool:
    return bool(is_link or (getattr(st, "st_file_attributes", 0) & 0x400))


def clean_private_owned_dir(private_dir: Path, expected_owner_token: str, extra_disk_paths: list[str] | None = None) -> dict[str, Any]:
    """Non-recursive-force deletion confined to one owned leaf directory.

    Never uses shutil.rmtree or shell rm. Traverses without descending reparse/symlink directories,
    unlinks files one by one (only after verifying containment inside private_dir), and removes
    directories deepest-first via os.rmdir() (non-empty non-empty foreign items block removal safely).
    """
    private_root = Path(private_dir).resolve()
    reasons: list[str] = []
    removed_files = 0
    removed_dirs = 0
    skipped_external_ledger_paths: list[str] = []

    owner_file = private_root / OWNER_FILE
    if not private_root.is_dir() or not owner_file.is_file():
        return {"ok": True, "already_absent": True, "removed_files": 0, "removed_dirs": 0, "reasons": []}

    owner = json.loads(owner_file.read_text(encoding="utf-8"))
    if str(owner.get("ownership_token")) != str(expected_owner_token):
        return {"ok": False, "already_absent": False, "removed_files": 0, "removed_dirs": 0, "reasons": ["ownership_token_mismatch_refused_cleanup"]}
    work_root_claim = Path(str(owner.get("work_root") or "")).resolve()
    if private_root.parent != work_root_claim:
        return {"ok": False, "already_absent": False, "removed_files": 0, "removed_dirs": 0, "reasons": ["private_dir_parent_does_not_match_work_root_marker"]}

    state_file = private_root / STATE_FILE
    if state_file.is_file():
        try:
            st_doc = json.loads(state_file.read_text(encoding="utf-8"))
            for item in list(st_doc.get("intended_created_paths") or []) + list(st_doc.get("extra_observed_disk_paths") or []):
                p = Path(str(item))
                if is_within(p, private_root):
                    pass  # traversal below already discovers these within private root
                else:
                    skipped_external_ledger_paths.append(str(item))
        except Exception as exc:
            reasons.append(f"state_read_for_ledger_note:{type(exc).__name__}")

    parent_src_resolved: Path | None = None
    if state_file.is_file():
        try:
            _psv = json.loads(state_file.read_text(encoding="utf-8")).get("parent_vhdx_source")
            if _psv:
                parent_src_resolved = Path(str(_psv)).resolve()
        except Exception:
            parent_src_resolved = None
    for ext_p in list(extra_disk_paths or []):
        p = Path(str(ext_p))
        if parent_src_resolved is not None and p.resolve() == parent_src_resolved:
            skipped_external_ledger_paths.append(str(p))
            continue
        if is_within(p, private_root) and p.suffix.lower() in (".vhdx", ".avhdx", ".vhd"):
            if p.is_file() and not p.is_symlink():
                try:
                    p.unlink()
                    removed_files += 1
                except OSError as exc:
                    reasons.append(f"unlink_extra_private_disk_failed:{type(exc).__name__}")
        else:
            skipped_external_ledger_paths.append(str(ext_p))

    # Collect regular files and non-reparse subdirectories without ever descending links/junctions.
    files_found: list[Path] = []
    dirs_found: list[Path] = []
    reparse_points: list[Path] = []
    stack: list[Path] = [private_root]
    while stack:
        d = stack.pop()
        with os.scandir(d) as entries:
            for entry in entries:
                p = Path(entry.path)
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    reasons.append(f"stat_failed:{type(exc).__name__}")
                    continue
                is_link = entry.is_symlink()
                if _is_reparse_or_symlink(st, is_link):
                    reparse_points.append(p)
                    continue
                if entry.is_dir(follow_symlinks=False):
                    dirs_found.append(p)
                    stack.append(p)
                else:
                    files_found.append(p)

    for fp in files_found:
        try:
            assert_private_child(fp, private_root)
            fp.unlink()
            removed_files += 1
        except Exception as exc:
            reasons.append(f"unlink_failed:{fp.name}:{type(exc).__name__}")

    # Reparse links themselves can be safely removed without following their target.
    for rp in reparse_points:
        try:
            assert_private_child(rp, private_root)
            if rp.is_symlink():
                rp.unlink()
            else:
                os.rmdir(rp)
            removed_dirs += 1
        except OSError as exc:
            reasons.append(f"reparse_removal_failed:{type(exc).__name__}")

    # Deepest directories first; parent directories come after all children and fail closed if not empty.
    dirs_found.sort(key=lambda p: len(p.parts), reverse=True)
    for dp in dirs_found:
        try:
            assert_private_child(dp, private_root)
            if not dp.is_symlink():
                dp.rmdir()
                removed_dirs += 1
        except OSError as exc:
            reasons.append(f"rmdir_failed_nonempty_or_locked:{dp.name}:{exc.errno}")

    leftover_names: list[str] = []
    try:
        leftover_names = sorted(os.listdir(private_root))[:50]
        if not leftover_names:
            private_root.rmdir()
        else:
            reasons.append(f"private_dir_not_empty_after_clean:{leftover_names}")
    except FileNotFoundError:
        pass
    except OSError as exc:
        reasons.append(f"private_root_rmdir_failed:{type(exc).__name__}")

    gone = not private_root.exists()
    return {
        "ok": bool(gone and not reasons), "already_absent": False, "private_dir_removed": gone,
        "leftover_names": leftover_names, "removed_files": removed_files, "removed_dirs": removed_dirs,
        "skipped_external_ledger_paths_never_touched": skipped_external_ledger_paths[:50],
        "work_root_parent_deleted": (not work_root_claim.exists()),
        "reasons": reasons[:30],
    }


class LocalVmDirLock:
    """Atomic per-VM directory lock inside work_root (never touches shared host lock names)."""

    def __init__(self, work_root: Path, vm_name: str) -> None:
        self.lock_dir = Path(work_root) / f".mred_local_vm_lock_{vm_name}"
        self.token = uuid.uuid4().hex
        self.acquired = False

    def __enter__(self) -> "LocalVmDirLock":
        self.lock_dir.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.lock_dir.mkdir()
        except FileExistsError:
            raise ToolInputError(f"Local per-VM run lock already exists (refusing concurrent operator): {self.lock_dir}", "local_vm_lock_busy")
        try:
            write_json_lf(self.lock_dir / "owner.json", {"pid": os.getpid(), "token": self.token})
        except Exception:
            try:
                self.lock_dir.rmdir()
            except OSError:
                pass
            raise
        self.acquired = True
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if not self.acquired:
            return
        try:
            of = self.lock_dir / "owner.json"
            if of.is_file():
                doc = json.loads(of.read_text(encoding="utf-8"))
                if doc.get("token") == self.token:
                    of.unlink()
            self.lock_dir.rmdir()
        except OSError:
            pass


class FakeLeaseManager:
    """Deterministic in-memory coordination lease table for unit tests and offline simulation."""

    def __init__(self) -> None:
        self.leases: dict[str, dict[str, str]] = {}
        self.events: list[tuple[str, str, str, str]] = []

    def acquire(self, vm_name: str, owner_id: str, ttl_s: int) -> str:
        resource = f"vm:{vm_name}"
        if resource in self.leases:
            raise ToolInputError(f"Lease already held for {resource} by {self.leases[resource]['owner']}", "vm_lease_already_held")
        token = uuid.uuid4().hex
        self.leases[resource] = {"owner": owner_id, "token": token}
        self.events.append(("acquire", resource, owner_id, token[:8]))
        return token

    def release(self, vm_name: str, owner_id: str, token: str) -> bool:
        resource = f"vm:{vm_name}"
        self.events.append(("release", resource, owner_id, token[:8]))
        cur = self.leases.get(resource)
        if cur and cur["token"] == token and cur["owner"] == owner_id:
            del self.leases[resource]
            return True
        return False


class ReMemoryLeaseManager:
    """Real case-memory lease adapter restricted strictly to `mini-red-coordination` case."""

    def __init__(self, case_dir: Path, python_exe: str | None = None, re_memory_script: Path | None = None, allowed_case_root: str | Path | None = None) -> None:
        cd = Path(case_dir).resolve()
        if _has_case_part_forbidden(cd):
            raise ToolInputError(
                f"Coordination case directory must be named 'mini-red-coordination': {cd}",
                "protected_or_wrong_coordination_case",
            )
        script = Path(re_memory_script) if re_memory_script is not None else (Path(__file__).resolve().parent / "re_memory.py")
        self.case_dir = cd
        self.script = script.resolve()
        self.python_exe = python_exe or sys.executable
        self.allowed_case_root = str(Path(allowed_case_root).resolve()) if allowed_case_root is not None else None

    def _run(self, args: list[str], timeout_s: float = 45.0) -> dict[str, Any]:
        argv = [self.python_exe, "-B", str(self.script), "--case", str(self.case_dir)] + [str(x) for x in args]
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
        if self.allowed_case_root is not None:
            env["RE_CASE_ROOT"] = self.allowed_case_root
        r = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s, env=env)
        try:
            data = json.loads((r.stdout or "").strip())
        except Exception as exc:
            raise StageExecutionError(f"re_memory returned unparseable output rc={r.returncode}: {r.stdout[-200:]} {r.stderr[-200:]}", action="re_memory") from exc
        if r.returncode != 0:
            raise StageExecutionError(f"re_memory failed rc={r.returncode}: {data}", action="re_memory")
        return data

    def acquire(self, vm_name: str, owner_id: str, ttl_s: int) -> str:
        doc = self._run(["acquire", "--resource", f"vm:{vm_name}", "--owner", owner_id, "--ttl", str(int(ttl_s))])
        token = doc.get("token") or (doc.get("lease") or {}).get("token")
        if not token or (doc.get("acquired") is False):
            raise StageExecutionError(f"Lease acquisition refused for vm:{vm_name}: {doc}", action="lease_acquire")
        return str(token)

    def release(self, vm_name: str, owner_id: str, token: str) -> bool:
        doc = self._run(["release", "--resource", f"vm:{vm_name}", "--owner", owner_id, "--token", token])
        return bool(doc.get("released", doc.get("status", True)))


def render_host_controller_ps1() -> str:
    """Static ASCII PowerShell script. Reads all parameters from StatePath JSON and -Action name only."""
    script = r'''param(
    [Parameter(Mandatory=$true)][string]$StatePath,
    [Parameter(Mandatory=$true)][string]$Action
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'

$st = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
$vmName = [string]$st.vm_name
$ownerToken = [string]$st.ownership_token
$notesExpected = [string]$st.expected_notes
$expectedGuid = [string]$st.vm_guid
$privDirRaw = [string]$st.private_dir
$privNorm = $privDirRaw.TrimEnd('\').ToLowerInvariant() + '\'

function Emit-Json($obj) {
    $json = ConvertTo-Json -InputObject $obj -Depth 6 -Compress
    Write-Output $json
}

function Assert-OwnerMarker {
    if ($vmName -notmatch '^(?:MredDisp|ReMredDisp)-[A-Za-z0-9_-]{4,36}$') {
        throw "VM_NAME_PREFIX_FORBIDDEN:$vmName"
    }
    $ownerPath = Join-Path $privDirRaw '.mini_red_disposable_owner.json'
    if (-not (Test-Path -LiteralPath $ownerPath)) {
        throw 'OWNER_MARKER_MISSING'
    }
    $own = Get-Content -LiteralPath $ownerPath -Raw | ConvertFrom-Json
    if ([string]$own.ownership_token -ne $ownerToken) {
        throw 'OWNER_MARKER_TOKEN_MISMATCH'
    }
}

function Resolve-OwnVm {
    Assert-OwnerMarker
    $arr = @(Get-VM -Name $vmName -ErrorAction SilentlyContinue)
    if ($arr.Count -eq 0) { return $null }
    $v = $arr[0]
    $curGuid = ([string]$v.Id).ToLowerInvariant()
    $curNotes = [string]$v.Notes
    if ($expectedGuid -ne '') {
        if ($curGuid -ne $expectedGuid.ToLowerInvariant()) {
            throw "IMMUTABLE_VM_GUID_MISMATCH: expected $expectedGuid got $curGuid"
        }
        return $v
    }
    # Only before New-VM GUID has been returned to host state (timeout/crash window):
    # adopt only if notes match our unique token OR every attached hard drive lives inside our private dir.
    $notesOk = ($curNotes -eq $notesExpected)
    $allInsidePriv = $false
    $hdList = @(Get-VMHardDiskDrive -VM $v -ErrorAction SilentlyContinue)
    if ($hdList.Count -gt 0) {
        $allInsidePriv = $true
        foreach ($d in $hdList) {
            $p = ([string]$d.Path).ToLowerInvariant()
            if (-not $p.StartsWith($privNorm)) { $allInsidePriv = $false }
        }
    }
    if (-not ($notesOk -or $allInsidePriv)) {
        throw 'OWNERSHIP_PROOF_REFUSED_NO_GUID_NOTES_OR_PRIVATE_DRIVE_MATCH'
    }
    return $v
}

function Require-OwnVm {
    $v = Resolve-OwnVm
    if ($null -eq $v) { throw "EXPECTED_OWN_VM_ABSENT:$vmName" }
    return $v
}

function Get-OwnSnap($vmObj, [string]$snapName) {
    $all = @(Get-VMSnapshot -VM $vmObj -ErrorAction SilentlyContinue)
    $items = @($all | Where-Object { [string]$_.Name -eq $snapName })
    if ($items.Count -gt 1) { throw "AMBIGUOUS_SNAPSHOT_ON_OWN_VM:$snapName" }
    if ($items.Count -eq 1) { return $items[0] }
    return $null
}

function Wait-OwnSnap($vmObj, [string]$snapName, [int]$maxSeconds = 30) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $maxSeconds) {
        $s = Get-OwnSnap $vmObj $snapName
        if ($null -ne $s) { return $s }
        Start-Sleep -Milliseconds 500
    }
    return $null
}

if ($Action -eq 'precheck_isolated_vm_absent') {
    $v = Resolve-OwnVm
    if ($null -ne $v) {
        Emit-Json @{ ok = $false; vm_exists = $true; note = 'vm_name_already_exists_refusing_touch' }
        exit 1
    }
    Emit-Json @{ ok = $true; vm_exists = $false }
    exit 0
}

if ($Action -eq 'create_vm') {
    $already = Resolve-OwnVm
    if ($null -ne $already) { throw 'VM_NAME_COLLISION_REFUSING_CREATE' }
    $childVhd = [string]$st.child_vhd_path
    $vhdMode = [string]$st.vhd_mode
    if ($vhdMode -eq 'empty_vhd') {
        New-VHD -Path $childVhd -SizeBytes ([int64]$st.vhd_size_bytes) -Dynamic -ErrorAction Stop | Out-Null
    } elseif ($vhdMode -eq 'parent_vhdx_copy') {
        $copyP = [string]$st.parent_copy_vhd_path
        Copy-Item -LiteralPath ([string]$st.parent_vhdx_source) -Destination $copyP -Force:$false -ErrorAction Stop
        New-VHD -Path $childVhd -ParentPath $copyP -Differencing -ErrorAction Stop | Out-Null
    } elseif ($vhdMode -eq 'differencing_child') {
        # Immutable shared parent: never Copy-Item parent, never attach parent directly; only create differencing child in private_dir.
        $parentSrc = [string]$st.parent_vhdx_source
        if ([IO.Path]::GetFullPath($childVhd).ToLowerInvariant() -eq [IO.Path]::GetFullPath($parentSrc).ToLowerInvariant()) { throw 'DIFF_CHILD_EQUALS_PARENT_REFUSED' }
        $gSrc = Get-VHD -Path $parentSrc -ErrorAction Stop
        if ([bool]$gSrc.Attached) { throw 'DIFF_PARENT_VHD_CURRENTLY_ATTACHED_REFUSED' }
        if (Test-Path -LiteralPath $childVhd) { throw 'DIFF_CHILD_VHD_ALREADY_EXISTS' }
        New-VHD -Path $childVhd -ParentPath $parentSrc -Differencing -ErrorAction Stop | Out-Null
        $gChk = Get-VHD -Path $childVhd -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace([string]$gChk.ParentPath) -or [IO.Path]::GetFullPath([string]$gChk.ParentPath).ToLowerInvariant() -ne [IO.Path]::GetFullPath($parentSrc).ToLowerInvariant()) { throw 'DIFF_CHILD_PARENT_PATH_MISMATCH' }
    } else {
        throw "VHD_MODE_UNKNOWN:$vhdMode"
    }
    if ($vhdMode -ne 'empty_vhd') {
        # Enable LocalAccountTokenFilterPolicy=1 offline in child VHD SOFTWARE hive before VM creation so local admin
        # accounts (like mredlab, non-RID-500) receive a full (non-UAC-filtered) token over PS Direct Invoke-Command.
        # VHD is mounted and dismounted completely BEFORE New-VM/Start-VM; writes go only to child differencing VHD.
        $preDisks = @((Get-Disk).Number)
        $hiveT = 'MRED_LATP_' + ([Guid]::NewGuid().ToString('N').Substring(0,8))
        $latpLoaded = $false
        try {
            $mL = Mount-VHD -Path $childVhd -PassThru -ErrorAction Stop
            Start-Sleep -Seconds 2
            $dL = $mL | Get-Disk -ErrorAction Stop
            $dnL = [int]$dL.Number
            if ($preDisks -contains $dnL -or [bool]$dL.IsSystem -or [bool]$dL.IsBoot) { throw 'LATPOL_MOUNTED_DISK_IDENTITY_REFUSED' }
            $wpL = @(Get-Partition -DiskNumber $dnL -ErrorAction Stop | Where-Object { [string]$_.Type -eq 'Basic' -and [int64]$_.Size -gt 20GB } | Sort-Object Size -Descending)[0]
            if ($null -eq $wpL) { throw 'LATPOL_WINDOWS_PARTITION_NOT_FOUND' }
            $apL = @($wpL.AccessPaths | Where-Object { [string]$_ -like '\\?\Volume*' })[0]
            if (-not $apL) { throw 'LATPOL_VOLUME_ACCESS_PATH_MISSING' }
            $swL = ([string]$apL).TrimEnd('\') + '\Windows\System32\config\SOFTWARE'
            & reg.exe load ("HKLM\" + $hiveT) $swL 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'LATPOL_REG_LOAD_FAILED' }
            $latpLoaded = $true
            $polKey = ("HKLM\" + $hiveT + '\Microsoft\Windows\CurrentVersion\Policies\System')
            & reg.exe add $polKey /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'LATPOL_REG_ADD_FAILED' }
        } finally {
            if ($latpLoaded) {
                for ($ri = 0; $ri -lt 6; $ri++) {
                    [gc]::Collect()
                    & reg.exe unload ("HKLM\" + $hiveT) 2>$null | Out-Null
                    if ($LASTEXITCODE -eq 0) { $latpLoaded = $false; break }
                    Start-Sleep -Seconds 1
                }
            }
            $gL = Get-VHD -Path $childVhd -ErrorAction SilentlyContinue
            if ($null -ne $gL -and [bool]$gL.Attached) {
                Dismount-VHD -Path $childVhd -Confirm:$false -ErrorAction Stop
                for ($di = 0; $di -lt 20; $di++) {
                    $gD = Get-VHD -Path $childVhd -ErrorAction SilentlyContinue
                    if ($null -eq $gD -or -not [bool]$gD.Attached) { break }
                    Start-Sleep -Milliseconds 500
                }
            }
        }
        $gFinal = Get-VHD -Path $childVhd -ErrorAction Stop
        if ($latpLoaded -or [bool]$gFinal.Attached) { throw 'LATPOL_VHD_NOT_CLEANLY_DISMOUNTED' }
    }
    $nvArgs = @{
        Name = $vmName
        Generation = 2
        MemoryStartupBytes = ([int64]$st.memory_mb * 1048576)
        VHDPath = $childVhd
        Path = ([string]$st.vm_storage_dir)
        ErrorAction = 'Stop'
    }
    if ([string]$st.switch_name -ne '') { $nvArgs['SwitchName'] = [string]$st.switch_name }
    $vm = New-VM @nvArgs
    Set-VM -VM $vm -Notes ([string]$st.expected_notes) -AutomaticCheckpointsEnabled $false -ErrorAction Stop | Out-Null
    $childFullChk = [IO.Path]::GetFullPath($childVhd).ToLowerInvariant()
    $hdListChk = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if ($hdListChk.Count -lt 1) { throw 'VM_HAS_NO_HARD_DISK_AFTER_CREATE' }
    foreach ($hdChk in $hdListChk) {
        if ([IO.Path]::GetFullPath([string]$hdChk.Path).ToLowerInvariant() -ne $childFullChk) { throw "VM_DISK_NOT_PRIVATE_CHILD_REFUSED:$($hdChk.Path)" }
    }
    if ([bool]$st.isolated_no_network) {
        $nics = @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
        foreach ($nic in $nics) {
            Remove-VMNetworkAdapter -VMNetworkAdapter $nic -Confirm:$false -ErrorAction Stop | Out-Null
        }
    }
    Set-VMProcessor -VM $vm -Count ([int]$st.cpu_count) -ExposeVirtualizationExtensions ([bool]$st.expose_virtualization_extensions) -ErrorAction Stop | Out-Null
    Set-VMMemory -VM $vm -DynamicMemoryEnabled $false -StartupBytes ([int64]$st.memory_mb * 1048576) -ErrorAction Stop | Out-Null
    if ([bool]$st.disable_secure_boot) {
        Set-VMFirmware -VM $vm -EnableSecureBoot Off -ErrorAction Stop | Out-Null
    }
    if ([bool]$st.enable_guest_services) {
        $gs = @(Get-VMIntegrationService -VM $vm -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Guest Service Interface' })
        if ($gs.Count -eq 1) { Enable-VMIntegrationService -VMIntegrationService $gs[0] -ErrorAction Stop | Out-Null }
    }
    $leftNics = @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count
    $fresh = Get-VM -Name $vmName -ErrorAction Stop
    Emit-Json @{ ok = $true; vm_guid = ([string]$fresh.Id); nics_remaining = [int]$leftNics; notes_ok = ([string]$fresh.Notes -eq $notesExpected); child_vhd_size_bytes = [int64](Get-Item -LiteralPath $childVhd -ErrorAction Stop).Length }
    exit 0
}

if ($Action -eq 'verify_nested_config') {
    $v = Require-OwnVm
    $p = Get-VMProcessor -VM $v -ErrorAction Stop
    $nics = @(Get-VMNetworkAdapter -VM $v -ErrorAction Stop)
    Emit-Json @{
        ok = $true
        vm_guid = ([string]$v.Id)
        cpu_count = [int]$p.Count
        expose_virtualization_extensions = [bool]$p.ExposeVirtualizationExtensions
        nics_remaining = [int]$nics.Count
        notes_ok = ([string]$v.Notes -eq $notesExpected)
    }
    exit 0
}

if ($Action -eq 'checkpoint_base') {
    $v = Require-OwnVm
    $snapName = [string]$st.base_snapshot
    $existing = Get-OwnSnap $v $snapName
    if ($null -eq $existing) { Checkpoint-VM -VM $v -SnapshotName $snapName -ErrorAction Stop | Out-Null }
    $snap = Wait-OwnSnap $v $snapName 30
    $allNames = @((Get-VMSnapshot -VM $v -ErrorAction SilentlyContinue) | ForEach-Object { [string]$_.Name })
    Emit-Json @{ ok = ($null -ne $snap); snapshot_name = $snapName; snapshot_id = $(if ($snap) { [string]$snap.Id } else { '' }); observed_snapshot_names_on_own_vm = $allNames }
    if ($null -ne $snap) { exit 0 } else { exit 1 }
}

if ($Action -eq 'start_vm') {
    $v = Require-OwnVm
    Start-VM -VM $v -ErrorAction Stop | Out-Null
    $vNow = Require-OwnVm
    Emit-Json @{ ok = $true; vm_state = ([string]$vNow.State) }
    exit 0
}

if ($Action -eq 'boot_probe_no_creds') {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $limitS = [int]$st.boot_wait_s
    $runningSeen = $false
    while ($sw.Elapsed.TotalSeconds -lt $limitS) {
        $vNow = Resolve-OwnVm
        if ($null -ne $vNow -and [string]$vNow.State -eq 'Running') { $runningSeen = $true; break }
        Start-Sleep -Seconds 2
    }
    $hbs = @()
    $vLast = Resolve-OwnVm
    if ($null -ne $vLast) {
        foreach ($isvc in @(Get-VMIntegrationService -VM $vLast -ErrorAction SilentlyContinue)) {
            if ([string]$isvc.Name -match 'Heartbeat' -and $null -ne $isvc.PrimaryOperationalStatus) {
                $hbs += [string]$isvc.PrimaryOperationalStatus
            }
        }
    }
    Emit-Json @{
        ok = $true
        vm_running = $runningSeen
        elapsed_s = [math]::Round($sw.Elapsed.TotalSeconds, 2)
        heartbeat_statuses = $hbs
        guest_windows_logon_verified = $false
    }
    exit 0
}

if ($Action -eq 'guest_ps_direct_ready_probe') {
    $cred = Import-Clixml -LiteralPath ([string]$st.credential_clixml_path)
    $un = [string]$cred.UserName
    $credsToTry = @($cred)
    if ($un -notmatch '^\.\\' -and $un -notmatch '\\') {
        $credsToTry += (New-Object System.Management.Automation.PSCredential(('.\' + $un), $cred.Password))
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $limitS = [int]$st.boot_wait_s
    $okHost = $false
    $lastErr = ''
    $whichCred = ''
    while ($sw.Elapsed.TotalSeconds -lt $limitS) {
        foreach ($cTry in $credsToTry) {
            if ($sw.Elapsed.TotalSeconds -ge $limitS) { break }
            try {
                $probeVal = Invoke-Command -VMName $vmName -Credential $cTry -ScriptBlock { 'MRED_PSDIRECT_OK' } -ErrorAction Stop
                if ([string]$probeVal -eq 'MRED_PSDIRECT_OK') { $okHost = $true; $whichCred = [string]$cTry.UserName; break }
            } catch {
                $lastErr = [string]$_.Exception.Message
                if ($_.Exception -is [System.Management.Automation.ParameterBindingException] -or $lastErr -match 'Parameter set cannot be resolved|A parameter cannot be found') {
                    $leNow = if ($lastErr.Length -gt 280) { $lastErr.Substring(0, 280) } else { $lastErr }
                    Emit-Json @{ ok = $false; guest_ps_direct_authenticated = $false; parameter_error = $true; last_error = $leNow; elapsed_s = [math]::Round($sw.Elapsed.TotalSeconds, 2) }
                    exit 1
                }
            }
        }
        if ($okHost) { break }
        Start-Sleep -Seconds 3
    }
    $leTrim = if ($lastErr.Length -gt 280) { $lastErr.Substring(0, 280) } else { $lastErr }
    Emit-Json @{ ok = $okHost; guest_ps_direct_authenticated = $okHost; authenticated_as = $whichCred; last_error = $leTrim; elapsed_s = [math]::Round($sw.Elapsed.TotalSeconds, 2) }
    if ($okHost) { exit 0 } else { exit 1 }
}

if ($Action -eq 'run_guest_script') {
    $gPath = [string]$st.current_guest_script_path
    $gFull = [IO.Path]::GetFullPath($gPath)
    $privFull = [IO.Path]::GetFullPath($privDirRaw)
    if (-not $gFull.StartsWith($privFull + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'GUEST_SCRIPT_PATH_OUTSIDE_PRIVATE_DIR'
    }
    $code = Get-Content -LiteralPath $gFull -Raw
    # Run in guest child powershell.exe so guest `exit N` or unhandled terminating errors return stdout/stderr + exit code
    # without aborting outer PS Direct remoting transport (matches SimulatedHostOps contract: ok=true on transport success).
    $codeForChild = '$ProgressPreference = ''SilentlyContinue''; $WarningPreference = ''SilentlyContinue'';' + [Environment]::NewLine + $code
    $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($codeForChild))
    $cred = Import-Clixml -LiteralPath ([string]$st.credential_clixml_path)
    $res = Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock {
        param($enc)
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand ' + $enc
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $ot = $p.StandardOutput.ReadToEndAsync()
        $et = $p.StandardError.ReadToEndAsync()
        [void]$p.WaitForExit(105000)
        if (-not $p.HasExited) { try { $p.Kill() } catch {}; try { $p.WaitForExit(5000) } catch {} }
        $so = ''
        $se = ''
        try { $so = [string]$ot.Result } catch {}
        try { $se = [string]$et.Result } catch {}
        $ec = 0
        try { if ($p.HasExited) { $ec = [int]$p.ExitCode } else { $ec = -98 } } catch { $ec = -97 }
        return @{ exit_code = $ec; stdout = $so; stderr = $se }
    } -ArgumentList $b64 -ErrorAction Stop
    $oArr = @()
    foreach ($l in ([string]$res.stdout -split "`r?`n")) { if ($l.Trim().Length -gt 0) { $oArr += $l.TrimEnd() } }
    if ($oArr.Count -gt 240) { $oArr = @($oArr[0..239]) }
    $eArr = @()
    foreach ($l in ([string]$res.stderr -split "`r?`n")) { if ($l.Trim().Length -gt 0) { $eArr += $l.TrimEnd() } }
    if ($eArr.Count -gt 40) { $eArr = @($eArr[($eArr.Count - 40)..($eArr.Count - 1)]) }
    $outStrings = @($oArr + $eArr)
    $ecVal = 0
    try { $ecVal = [int]$res.exit_code } catch { $ecVal = -97 }
    $outStrings += ('mred_guest_child_exit_code=' + $ecVal)
    Emit-Json @{ ok = $true; guest_output = $outStrings; guest_output_count = [int]$outStrings.Count; guest_child_exit_code = $ecVal }
    exit 0
}

if ($Action -eq 'upload_host_file_to_guest') {
    $v = Require-OwnVm
    Copy-VMFile -VM $v -SourcePath ([string]$st.upload_source_host_path) -DestinationPath ([string]$st.upload_destination_guest_path) -FileSource Host -CreateFullPath -Force -ErrorAction Stop | Out-Null
    Emit-Json @{ ok = $true; uploaded_path = ([string]$st.upload_destination_guest_path) }
    exit 0
}

if ($Action -eq 'download_guest_file_to_host') {
    $v = Require-OwnVm
    $gp = [string]$st.download_guest_path
    $hp = [string]$st.download_host_path
    $evDir = [string]$st.evidence_host_dir
    $workParent = Split-Path -Parent $privDirRaw
    if ([string]::IsNullOrWhiteSpace($evDir) -or (Split-Path -Parent $evDir) -ne $workParent -or -not (Split-Path -Leaf $evDir).StartsWith('mred_evidence_')) { throw 'EVIDENCE_DIR_CONTAINMENT_REFUSED' }
    if (-not (Test-Path -LiteralPath $evDir)) { [void][IO.Directory]::CreateDirectory($evDir) }
    if ((Split-Path -Parent $hp) -ne $evDir) { throw 'DOWNLOAD_HOST_PATH_OUTSIDE_EVIDENCE_DIR' }
    if (-not $gp.StartsWith('C:\Windows\Minidump\') -or -not $gp.ToLowerInvariant().EndsWith('.dmp')) { throw 'DOWNLOAD_GUEST_PATH_NOT_MINIDUMP' }
    $cred = Import-Clixml -LiteralPath ([string]$st.credential_clixml_path)
    $rG = Invoke-Command -VMName $vmName -Credential $cred -ErrorAction Stop -ScriptBlock {
        param($p)
        $fi = Get-Item -LiteralPath $p -ErrorAction Stop
        if ($fi.Length -gt 33554432) { throw 'MINIDUMP_EXCEEDS_32MB_CAP' }
        $b = [IO.File]::ReadAllBytes($p)
        @{ sha = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant(); b64 = [Convert]::ToBase64String($b); len = [int64]$b.Length }
    } -ArgumentList $gp -ErrorAction Stop
    $bytes = [Convert]::FromBase64String([string]$rG.b64)
    $tmp = $hp + '.part_' + ([Guid]::NewGuid().ToString('N'))
    try {
        [IO.File]::WriteAllBytes($tmp, $bytes)
        $hSha = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($hSha -ne ([string]$rG.sha).ToLowerInvariant()) { throw 'DOWNLOAD_SHA_MISMATCH' }
        Move-Item -LiteralPath $tmp -Destination $hp -Force
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
    Emit-Json @{ ok = $true; sha256 = [string]$rG.sha; bytes = [int64]$rG.len; host_path = $hp; guest_path = $gp }
    exit 0
}

if ($Action -eq 'collect_offline_crash_dumps') {
    $v = Require-OwnVm
    if (@('Off', 'Stopped') -notcontains [string]$v.State) { throw "VM_NOT_OFF_FOR_OFFLINE_CRASH_HARVEST:$($v.State)" }
    $childVhdC = [string]$st.child_vhd_path
    $evDirC = [string]$st.evidence_host_dir
    $workParentC = Split-Path -Parent $privDirRaw
    if ([string]::IsNullOrWhiteSpace($evDirC) -or (Split-Path -Parent $evDirC) -ne $workParentC -or -not (Split-Path -Leaf $evDirC).StartsWith('mred_evidence_')) { throw 'EVIDENCE_DIR_CONTAINMENT_REFUSED' }
    if (-not (Test-Path -LiteralPath $evDirC)) { [void][IO.Directory]::CreateDirectory($evDirC) }
    $preNumsC = @((Get-Disk).Number)
    $outC = @{ ok = $false; vhd_dismounted = $false; offline_minidumps = @(); offline_bugcheck_events = @(); errors = @() }
    try {
        $mC = Mount-VHD -Path $childVhdC -ReadOnly -PassThru -ErrorAction Stop
        Start-Sleep -Seconds 2
        $dC = $mC | Get-Disk -ErrorAction Stop
        $dnC = [int]$dC.Number
        if ($preNumsC -contains $dnC -or [bool]$dC.IsSystem -or [bool]$dC.IsBoot) { throw 'CRASH_MOUNT_DISK_IDENTITY_REFUSED' }
        $wpC = @(Get-Partition -DiskNumber $dnC -ErrorAction Stop | Where-Object { [string]$_.Type -eq 'Basic' -and [int64]$_.Size -gt 20GB } | Sort-Object Size -Descending)[0]
        if ($null -eq $wpC) { throw 'CRASH_WINDOWS_PARTITION_NOT_FOUND' }
        $apC = @($wpC.AccessPaths | Where-Object { [string]$_ -like '\\?\Volume*' })[0]
        if (-not $apC) { throw 'CRASH_VOLUME_ACCESS_PATH_MISSING' }
        $rootC = ([string]$apC).TrimEnd('\') + '\'
        $mdDirC = $rootC + 'Windows\Minidump'
        if (Test-Path -LiteralPath $mdDirC) {
            $ds = @(Get-ChildItem -LiteralPath $mdDirC -Filter '*.dmp' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 3)
            foreach ($d in $ds) {
                $destF = Join-Path $evDirC $d.Name
                try {
                    Copy-Item -LiteralPath $d.FullName -Destination $destF -Force -ErrorAction Stop
                    $shF = (Get-FileHash -LiteralPath $destF -Algorithm SHA256).Hash.ToLowerInvariant()
                    $outC.offline_minidumps += @{ guest_path = ('C:\Windows\Minidump\' + $d.Name); host_path = $destF; sha256 = $shF; bytes = [int64]$d.Length }
                } catch { $outC.errors += ('copy_dmp:' + $d.Name + ':' + [string]$_.Exception.Message) }
            }
        }
        $evtxP = $rootC + 'Windows\System32\winevt\Logs\System.evtx'
        if (Test-Path -LiteralPath $evtxP -PathType Leaf) {
            try {
                $evs = @(Get-WinEvent -Path $evtxP -MaxEvents 400 -ErrorAction SilentlyContinue | Where-Object { $_.Id -in @(41,1001,6008) -or [string]$_.ProviderName -match 'BugCheck' } | Select-Object -First 8)
                foreach ($e in $evs) {
                    $em = ([string]$e.Message) -replace '[\r\n]+', ' '
                    if ($em.Length -gt 400) { $em = $em.Substring(0, 400) }
                    $outC.offline_bugcheck_events += ($e.Id.ToString() + '|' + [string]$e.ProviderName + '|' + [string]$e.TimeCreated.ToString('o') + '|' + $em)
                }
            } catch { $outC.errors += ('evtx:' + [string]$_.Exception.Message) }
        }
        $outC.ok = $true
    } catch { $outC.errors += [string]$_.Exception.Message } finally {
        try {
            $gC = Get-VHD -Path $childVhdC -ErrorAction SilentlyContinue
            if ($null -ne $gC -and [bool]$gC.Attached) {
                Dismount-VHD -Path $childVhdC -Confirm:$false -ErrorAction Stop
                for ($k = 0; $k -lt 20; $k++) {
                    $gcC = Get-VHD -Path $childVhdC -ErrorAction SilentlyContinue
                    if ($null -eq $gcC -or -not [bool]$gcC.Attached) { break }
                    Start-Sleep -Milliseconds 500
                }
            }
        } catch { $outC.errors += ('dismount:' + [string]$_.Exception.Message) }
        $gEndC = Get-VHD -Path $childVhdC -ErrorAction SilentlyContinue
        $outC.vhd_dismounted = ($null -ne $gEndC -and -not [bool]$gEndC.Attached)
        if (-not $outC.vhd_dismounted) { $outC.ok = $false }
    }
    Emit-Json $outC
    if ($outC.ok) { exit 0 } else { exit 1 }
}

if ($Action -eq 'checkpoint_preload') {
    $v = Require-OwnVm
    $snapName = [string]$st.pre_load_snapshot
    $existing = Get-OwnSnap $v $snapName
    if ($null -eq $existing) { Checkpoint-VM -VM $v -SnapshotName $snapName -ErrorAction Stop | Out-Null }
    $snap = Wait-OwnSnap $v $snapName 30
    Emit-Json @{ ok = ($null -ne $snap); snapshot_name = $snapName; snapshot_id = $(if ($snap) { [string]$snap.Id } else { '' }) }
    if ($null -ne $snap) { exit 0 } else { exit 1 }
}

if ($Action -eq 'collect_own_guest_offline_logs') {
    $vOwn = Require-OwnVm
    $offSetD = @('Off', 'Stopped')
    if ($offSetD -notcontains [string]$vOwn.State) {
        Emit-Json @{ ok = $false; error = 'own_vm_not_off_refusing_offline_log_mount'; vm_state = [string]$vOwn.State }
        exit 1
    }
    $childVhd = [string]$st.child_vhd_path
    if (-not $childVhd.ToLowerInvariant().StartsWith($privNorm)) {
        Emit-Json @{ ok = $false; error = 'child_vhd_outside_private_dir' }
        exit 1
    }
    function Read-MredTailText([string]$path, [int]$maxBytes) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return '' }
        $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $ln = [int64]$fs.Length
            $stOff = [Math]::Max(0L, $ln - [int64]$maxBytes)
            [void]$fs.Seek($stOff, [IO.SeekOrigin]::Begin)
            $nb = [int]($ln - $stOff)
            $buf = New-Object byte[] $nb
            $rd = $fs.Read($buf, 0, $nb)
            $txt = [Text.Encoding]::UTF8.GetString($buf, 0, $rd)
            $txt = [regex]::Replace($txt, '(?is)<Value>.*?</Value>', '<Value>[REDACTED]</Value>')
            $txt = [regex]::Replace($txt, '(?is)<Password>.*?</Password>', '<Password>[REDACTED]</Password>')
            return $txt
        } finally { $fs.Dispose() }
    }
    $outL = @{ ok = $false; vhd_dismounted = $false; users_dirs = @(); setuperr_tail = ''; sysprep_setuperr_tail = ''; setupact_filtered_tail = ''; current_version_reg = ''; oobe_reg = ''; errors = @() }
    $existingNumsD = @((Get-Disk).Number)
    $swHiveD = 'MRED_DLOG_SW_' + ([Guid]::NewGuid().ToString('N').Substring(0,8))
    $hiveLoadedD = $false
    try {
        $mVhdD = Mount-VHD -Path $childVhd -ReadOnly -PassThru -ErrorAction Stop
        Start-Sleep -Seconds 2
        $dD = $mVhdD | Get-Disk -ErrorAction Stop
        $dnD = [int]$dD.Number
        if ($existingNumsD -contains $dnD) { throw "DISK_NUMBER_PREEXISTED:$dnD" }
        if ([bool]$dD.IsSystem -or [bool]$dD.IsBoot) { throw 'MOUNTED_DISK_IS_SYSTEM_OR_BOOT' }
        $winPD = @(Get-Partition -DiskNumber $dnD -ErrorAction Stop | Where-Object { [string]$_.Type -eq 'Basic' -and [int64]$_.Size -gt 20GB } | Sort-Object Size -Descending)[0]
        if ($null -eq $winPD) { throw 'WINDOWS_PARTITION_NOT_FOUND_ON_CHILD_VHD' }
        $apD = @($winPD.AccessPaths | Where-Object { [string]$_ -like '\\?\Volume*' })[0]
        if (-not $apD) { throw 'VOLUME_GUID_ACCESS_PATH_MISSING' }
        $rootD = ([string]$apD).TrimEnd('\') + '\'
        $usersDir = $rootD + 'Users'
        if (Test-Path -LiteralPath $usersDir) {
            $outL.users_dirs = @((Get-ChildItem -LiteralPath $usersDir -Directory -ErrorAction SilentlyContinue | Select-Object -First 20).Name)
        }
        $outL.setuperr_tail = Read-MredTailText ($rootD + 'Windows\Panther\setuperr.log') 32768
        $outL.sysprep_setuperr_tail = Read-MredTailText ($rootD + 'Windows\System32\Sysprep\Panther\setuperr.log') 32768
        $actAll = Read-MredTailText ($rootD + 'Windows\Panther\setupact.log') 262144
        if ($actAll) {
            $filt = @($actAll -split "`r?`n" | Where-Object { $_ -match '(?i)unattend|oobe|autologon|localaccount|user account|error|fail' } | Select-Object -Last 50)
            $outL.setupact_filtered_tail = ($filt -join "`n")
        }
        $swFileD = $rootD + 'Windows\System32\config\SOFTWARE'
        if (Test-Path -LiteralPath $swFileD -PathType Leaf) {
            & reg.exe load ("HKLM\" + $swHiveD) $swFileD 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { $hiveLoadedD = $true }
            if ($hiveLoadedD) {
                $q1 = (& reg.exe query ("HKLM\" + $swHiveD + '\Microsoft\Windows NT\CurrentVersion') 2>$null | Out-String)
                $outL.current_version_reg = $q1.Substring(0, [Math]::Min(1800, $q1.Length))
                $q2 = (& reg.exe query ("HKLM\" + $swHiveD + '\Microsoft\Windows\CurrentVersion\OOBE') /v BypassNRO 2>$null | Out-String)
                $outL.oobe_reg = $q2.Substring(0, [Math]::Min(600, $q2.Length))
            }
        }
        $outL.ok = $true
    } catch {
        $outL.errors += [string]$_.Exception.Message
    } finally {
        if ($hiveLoadedD) {
            & reg.exe unload ("HKLM\" + $swHiveD) 2>$null | Out-Null
            $outL.hive_unload_rc = $LASTEXITCODE
        }
        try {
            $gdD = Get-VHD -Path $childVhd -ErrorAction SilentlyContinue
            if ($null -ne $gdD -and [bool]$gdD.Attached) {
                Dismount-VHD -Path $childVhd -Confirm:$false -ErrorAction Stop
                for ($k = 0; $k -lt 20; $k++) {
                    $gcD = Get-VHD -Path $childVhd -ErrorAction SilentlyContinue
                    if ($null -eq $gcD -or -not [bool]$gcD.Attached) { break }
                    Start-Sleep -Milliseconds 500
                }
            }
        } catch { $outL.errors += ('dismount:' + [string]$_.Exception.Message) }
        $gEnd = Get-VHD -Path $childVhd -ErrorAction SilentlyContinue
        $outL.vhd_dismounted = ($null -eq $gEnd -or -not [bool]$gEnd.Attached)
        if (-not $outL.vhd_dismounted) { $outL.ok = $false }
    }
    Emit-Json $outL
    if ($outL.ok) { exit 0 } else { exit 1 }
}

if ($Action -eq 'restart_own_vm_graceful') {
    $v = Require-OwnVm
    $offStatesR = @('Off', 'Stopped')
    if ($offStatesR -notcontains [string]$v.State) {
        Stop-VM -VM $v -Force -ErrorAction Stop | Out-Null
    }
    $deadlineR = [DateTime]::UtcNow.AddSeconds(90)
    $offOkR = $false
    while ([DateTime]::UtcNow -lt $deadlineR) {
        $vn = Require-OwnVm
        if ($offStatesR -contains [string]$vn.State) { $offOkR = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $offOkR) {
        $vo = Require-OwnVm
        if ($offStatesR -notcontains [string]$vo.State) { Stop-VM -VM $vo -TurnOff -Force -ErrorAction Stop | Out-Null }
        Start-Sleep -Seconds 2
    }
    $vs = Require-OwnVm
    if ($offStatesR -notcontains [string]$vs.State) {
        Emit-Json @{ ok = $false; reason = 'own_vm_did_not_reach_off_for_restart' }
        exit 1
    }
    Start-VM -VM $vs -ErrorAction Stop | Out-Null
    Emit-Json @{ ok = $true; vm_state = ([string](Require-OwnVm).State); graceful_off_reached = $offOkR }
    exit 0
}

if ($Action -eq 'stop_own_vm_for_restore') {
    $offStates = @('Off', 'Stopped')
    $v = Require-OwnVm
    if ($offStates -notcontains [string]$v.State) { Stop-VM -VM $v -TurnOff -Force -ErrorAction Stop | Out-Null }
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    $stopped = $false
    $lastState = ''
    while ([DateTime]::UtcNow -lt $deadline) {
        $vn = Require-OwnVm
        $lastState = [string]$vn.State
        if ($offStates -contains $lastState) { $stopped = $true; break }
        Start-Sleep -Milliseconds 500
    }
    Emit-Json @{ ok = $stopped; vm_state = $lastState }
    if ($stopped) { exit 0 } else { exit 1 }
}

if ($Action -eq 'restore_named_snapshot') {
    $v = Require-OwnVm
    $snapName = [string]$st.restore_snapshot_name
    $snap = Get-OwnSnap $v $snapName
    if ($null -eq $snap) { throw "RESTORE_SNAPSHOT_NOT_FOUND_ON_OWN_VM:$snapName" }
    Restore-VMSnapshot -VMSnapshot $snap -Confirm:$false -ErrorAction Stop | Out-Null
    $va = Require-OwnVm
    Emit-Json @{ ok = $true; restored_snapshot = ([string]$snap.Name); vm_state = ([string]$va.State) }
    exit 0
}

if ($Action -eq 'cleanup_stop_snapshots_and_remove_vm') {
    $v = $null
    try { $v = Resolve-OwnVm } catch {
        Emit-Json @{ ok = $true; vm_present_after_cleanup = $false; foreign_or_mismatched_vm_left_untouched = $true; skipped_reason = [string]$_.Exception.Message; drive_paths = @(); cleanup_errors = @() }
        exit 0
    }
    if ($null -eq $v) {
        Emit-Json @{ ok = $true; vm_present_after_cleanup = $false; snapshot_count_remaining = 0; drive_paths = @(); cleanup_errors = @() }
        exit 0
    }
    $drivePaths = @()
    foreach ($d in @(Get-VMHardDiskDrive -VM $v -ErrorAction SilentlyContinue)) { $drivePaths += [string]$d.Path }
    $errList = @()
    try {
        if (@('Off', 'Stopped') -notcontains [string]$v.State) { Stop-VM -VM $v -TurnOff -Force -ErrorAction SilentlyContinue | Out-Null }
    } catch { $errList += [string]$_.Exception.Message }
    $snaps = @(Get-VMSnapshot -VM $v -ErrorAction SilentlyContinue)
    foreach ($s in $snaps) {
        try { Remove-VMSnapshot -VMSnapshot $s -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch { $errList += [string]$_.Exception.Message }
    }
    for ($i = 0; $i -lt 20; $i++) {
        $remS = @(Get-VMSnapshot -VM $v -ErrorAction SilentlyContinue).Count
        if ($remS -eq 0) { break }
        Start-Sleep -Milliseconds 500
    }
    try {
        $vNow = Resolve-OwnVm
        if ($null -ne $vNow) { Remove-VM -VM $vNow -Force -ErrorAction Stop | Out-Null }
    } catch { $errList += [string]$_.Exception.Message }
    $after = $null
    try { $after = Resolve-OwnVm } catch { $errList += [string]$_.Exception.Message; $after = $v }
    $afterAbsent = ($null -eq $after)
    Emit-Json @{
        ok = $afterAbsent
        vm_present_after_cleanup = (-not $afterAbsent)
        drive_paths = $drivePaths
        cleanup_errors = $errList
    }
    if ($afterAbsent) { exit 0 } else { exit 1 }
}

throw "UNKNOWN_CONTROLLER_ACTION:$Action"
'''
    assert all(ord(ch) < 128 for ch in script), "PowerShell controller must be pure ASCII for Windows PS 5.1 file loading"
    return script


def should_treat_vm_as_ours(candidate: dict[str, Any], state: dict[str, Any], private_dir: Path) -> tuple[bool, str]:
    """Pure ownership predicate matching the PowerShell controller's hard admission rules."""
    try:
        validate_vm_name(str(candidate.get("name") or ""))
    except ToolInputError:
        return False, "candidate_vm_name_not_disposable_prefix_or_reserved"
    if str(candidate.get("name") or "") != str(state.get("vm_name") or ""):
        return False, "vm_name_mismatch"
    expected_guid = str(state.get("vm_guid") or "").strip()
    cand_guid = str(candidate.get("guid") or "").strip()
    if expected_guid:
        if not cand_guid or cand_guid.lower() != expected_guid.lower():
            return False, "immutable_vm_guid_mismatch"
        return True, "immutable_guid_match"
    expected_notes = str(state.get("expected_notes") or "")
    if expected_notes and str(candidate.get("notes") or "") == expected_notes:
        return True, "owner_notes_match"
    drives = list(candidate.get("drives") or [])
    if drives:
        all_inside = True
        for d in drives:
            p = Path(str(d))
            if not is_within(p, private_dir) or p.suffix.lower() not in (".vhdx", ".avhdx", ".vhd"):
                all_inside = False
                break
        if all_inside:
            return True, "all_attached_drives_inside_private_dir"
    return False, "no_guid_notes_or_private_drive_proof"


def _extract_last_json_object(raw_stdout_bytes: bytes) -> dict[str, Any]:
    text = raw_stdout_bytes.decode("utf-8", errors="replace")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("{")]
    for ln in reversed(lines):
        try:
            obj = json.loads(ln)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            continue
    raise StageExecutionError(f"Controller output contained no parseable JSON object line; tail={text[-300:]!r}", action="parse_controller_json")


class RealPowerShellHostOps:
    """Executes the static host controller script via PowerShell with bounded timeouts.

    Runs ONLY on an explicitly live-authorized caller. Never sets `--no-lock` anywhere, never uses
    Hyper-V inventory-wide `Get-VM`, never executes driver files on host, and kills ONLY the exact spawned
    powershell.exe PID tree on timeout.
    """

    def __init__(self, private_dir: Path) -> None:
        self.private_dir = Path(private_dir)
        self.controller_path = self.private_dir / HOST_CONTROLLER_PS1
        self.log_dir = self.private_dir / HOST_LOG_DIR
        self.log_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(self.controller_path, render_host_controller_ps1().encode("ascii"))
        self.seq = 0
        self.kind = "live_hyperv_powershell_host_controller"

    def run_action(self, action: str, private_dir: Path, timeout_s: float) -> dict[str, Any]:
        # Reload state from disk so controller and simulator observe exact persisted immutable state.
        _ = load_private_state(private_dir)
        state_file = Path(private_dir) / STATE_FILE
        self.seq += 1
        tag = f"{self.seq:03d}_{re.sub(r'[^A-Za-z0-9_]', '_', action)[:40]}"
        out_p = self.log_dir / f"{tag}.stdout.bin"
        err_p = self.log_dir / f"{tag}.stderr.bin"
        ps_exe = shutil.which("powershell.exe") or "powershell.exe"
        argv = [
            str(ps_exe), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", str(self.controller_path.resolve()),
            "-StatePath", str(state_file.resolve()), "-Action", str(action),
        ]
        flags = 0x08000000 if os.name == "nt" else 0
        t0 = time.time()
        timed_out = False
        with open(out_p, "wb") as of, open(err_p, "wb") as ef:
            proc = subprocess.Popen(
                argv, cwd=str(private_dir), stdout=of, stderr=ef, stdin=subprocess.DEVNULL,
                env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), creationflags=flags,
            )
            try:
                rc = proc.wait(timeout=max(5.0, min(float(timeout_s), 1800.0)))
            except subprocess.TimeoutExpired:
                timed_out = True
                if os.name == "nt":
                    try:
                        subprocess.run(["taskkill", "/PID", str(int(proc.pid)), "/T", "/F"], capture_output=True, timeout=15)
                    except Exception:
                        pass
                try:
                    proc.kill()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=20.0)
                except Exception:
                    pass
                rc = -98
        raw_out = out_p.read_bytes() if out_p.is_file() else b""
        elapsed = round(time.time() - t0, 3)
        base_extra = {
            "returncode": int(rc), "timed_out": timed_out, "elapsed_s": elapsed,
            "stdout_log_file": str(out_p), "stdout_sha256": hashlib.sha256(raw_out).hexdigest(),
            "stderr_sha256": stream_sha256(err_p) if err_p.is_file() else None,
        }
        if timed_out:
            raise StageExecutionError(f"PowerShell host action timed out after {timeout_s}s: {action}", action=action, timed_out=True, details=base_extra)
        try:
            doc = _extract_last_json_object(raw_out)
        except StageExecutionError as exc:
            raise StageExecutionError(f"{exc}; rc={rc} action={action} err_tail={err_p.read_bytes()[-240:]!r}", action=action, details=base_extra) from exc
        merged = dict(doc)
        merged.update(base_extra)
        if action == "cleanup_stop_snapshots_and_remove_vm":
            return merged
        if int(rc) != 0 or merged.get("ok") is not True:
            raise StageExecutionError(f"Host action {action} failed (rc={rc}): {str(merged)[:400]}", action=action, timed_out=False, details=merged)
        return merged


class SimulatedHostOps:
    """In-memory simulated Hyper-V inventory with REAL file creation on private temp disk for ledger testing."""

    def __init__(self, *, inject_create_timeout_before_guid: bool = False, guest_direct_ready: bool = True, foreign_seed: dict[str, Any] | None = None) -> None:
        self.vms: dict[str, dict[str, Any]] = {}
        if foreign_seed:
            for k, v in foreign_seed.items():
                self.vms[k] = dict(v)
        self.inject_create_timeout_before_guid = bool(inject_create_timeout_before_guid)
        self.guest_direct_ready = bool(guest_direct_ready)
        self.transport_fail_once_tags: set[str] = set()
        self.transport_fail_persistent_tags: set[str] = set()
        self.ps_direct_offline_after_transport_fault = False
        self.calls: list[str] = []
        self.guest_runs: list[dict[str, Any]] = []
        self.uploads: list[dict[str, Any]] = []
        self.simulated_guest_overrides: dict[str, list[str]] = {}
        self.kind = "offline_simulated_host_ops_not_live_hyperv"

    def _find_owned(self, state: dict[str, Any], private_dir: Path) -> dict[str, Any] | None:
        vm_name = state["vm_name"]
        cand = self.vms.get(vm_name)
        if cand is None:
            return None
        ok, why = should_treat_vm_as_ours(cand, state, private_dir)
        if not ok:
            return None
        return cand

    def run_action(self, action: str, private_dir: Path, timeout_s: float) -> dict[str, Any]:
        self.calls.append(str(action))
        state = load_private_state(private_dir)
        vm_name = state["vm_name"]

        if action == "precheck_isolated_vm_absent":
            if vm_name in self.vms:
                raise StageExecutionError("Simulated VM name already exists", action=action, details={"ok": False, "vm_exists": True})
            return {"ok": True, "vm_exists": False}

        if action == "create_vm":
            if vm_name in self.vms:
                raise StageExecutionError("VM name collision on create", action=action)
            child_vhd = Path(state["child_vhd_path"])
            child_vhd.parent.mkdir(parents=True, exist_ok=True)
            extra_disks: list[str] = [str(child_vhd)]
            if state.get("vhd_mode") == "parent_vhdx_copy":
                src = Path(state["parent_vhdx_source"])
                copy_p = Path(state["parent_copy_vhd_path"])
                copy_p.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, copy_p)
                shutil.copyfile(copy_p, child_vhd)
                extra_disks.append(str(copy_p))
            elif state.get("vhd_mode") == "differencing_child":
                # Simulated direct differencing child: never copy parent, never list parent in created/observed disk paths.
                src = Path(state["parent_vhdx_source"]).resolve()
                child_vhd.write_bytes(b"SIMULATED_DIFF_CHILD_ON_PARENT:" + str(src).encode("utf-8"))
            else:
                child_vhd.write_bytes(b"SIMULATED_DYNAMIC_VHD_PAYLOAD_" + uuid.uuid4().bytes + b"\n" * 100)
            guid_val = str(uuid.uuid4())
            nics_n = 0 if state.get("isolated_no_network") else 1
            self.vms[vm_name] = {
                "name": vm_name, "guid": guid_val, "notes": state["expected_notes"],
                "state": "Off", "cpu_count": int(state["cpu_count"]),
                "expose_vt": bool(state["expose_virtualization_extensions"]), "nics": nics_n,
                "drives": [str(child_vhd)], "snapshots": {}, "restored_snapshots": [],
            }
            st_disk = load_private_state(private_dir)
            st_disk["extra_observed_disk_paths"] = sorted(set(list(st_disk.get("extra_observed_disk_paths") or []) + extra_disks))
            save_private_state(private_dir, st_disk)
            if self.inject_create_timeout_before_guid:
                raise StageExecutionError("Simulated PowerShell timeout after New-VM before GUID returned", action=action, timed_out=True)
            return {"ok": True, "vm_guid": guid_val, "nics_remaining": nics_n, "notes_ok": True}

        if action == "cleanup_stop_snapshots_and_remove_vm":
            cand = self._find_owned(state, private_dir)
            if cand is None:
                return {"ok": True, "vm_present_after_cleanup": False, "skipped_unowned_vm": True, "drive_paths": []}
            drives = list(cand.get("drives") or [])
            del self.vms[vm_name]
            return {"ok": True, "vm_present_after_cleanup": False, "drive_paths": drives, "cleanup_errors": []}

        # Every non-create/non-cleanup action refuses to touch an absent or unowned VM.
        cand = self.vms.get(vm_name)
        if cand is None:
            raise StageExecutionError(f"Own VM absent for action {action}", action=action)
        ok_owner, why = should_treat_vm_as_ours(cand, state, private_dir)
        if not ok_owner:
            raise StageExecutionError(f"Ownership predicate refused action {action}: {why}", action=action)

        if action == "verify_nested_config":
            return {
                "ok": True, "vm_guid": cand["guid"], "cpu_count": cand["cpu_count"],
                "expose_virtualization_extensions": cand["expose_vt"], "nics_remaining": cand["nics"], "notes_ok": True,
            }
        if action in ("checkpoint_base", "checkpoint_preload"):
            snap_name = state["base_snapshot"] if action == "checkpoint_base" else state["pre_load_snapshot"]
            cand["snapshots"].setdefault(snap_name, str(uuid.uuid4()))
            return {"ok": True, "snapshot_name": snap_name, "snapshot_id": cand["snapshots"][snap_name]}
        if action == "start_vm":
            cand["state"] = "Running"
            return {"ok": True, "vm_state": "Running"}
        if action == "boot_probe_no_creds":
            running = cand["state"] == "Running"
            return {"ok": True, "vm_running": running, "heartbeat_statuses": ["NoContact"], "guest_windows_logon_verified": False}
        if action == "guest_ps_direct_ready_probe":
            g_ok = bool(self.guest_direct_ready and not self.ps_direct_offline_after_transport_fault)
            return {"ok": g_ok, "guest_ps_direct_authenticated": g_ok}
        if action == "upload_host_file_to_guest":
            src_h = Path(state["upload_source_host_path"])
            self.uploads.append({"host_source": str(src_h), "host_sha256": stream_sha256(src_h), "guest_destination": state["upload_destination_guest_path"]})
            return {"ok": True, "uploaded_path": state["upload_destination_guest_path"]}
        if action == "download_guest_file_to_host":
            return {"ok": True, "simulated": True, "sha256": "0" * 64, "bytes": 0, "host_path": str(state.get("download_host_path") or ""), "guest_path": str(state.get("download_guest_path") or "")}
        if action == "collect_offline_crash_dumps":
            return {"ok": True, "simulated": True, "vhd_dismounted": True, "offline_minidumps": [], "offline_bugcheck_events": ["1001|BugCheck|simulated|0x0000001A simulated post-driver-start crash"]}
        if action == "run_guest_script":
            g_path = Path(state["current_guest_script_path"])
            body = g_path.read_text(encoding="utf-8")
            tag = str(state.get("current_guest_step_tag") or "")
            if tag in self.transport_fail_persistent_tags or tag in self.transport_fail_once_tags:
                self.transport_fail_once_tags.discard(tag)
                self.calls.append("simulated_transport_broken_" + tag)
                raise StageExecutionError("Simulated PSRemotingTransportException PSSessionStateBroken during guest stage", action="run_guest_script", details={"simulated_transport_fault": True, "tag": tag})
            if tag in self.simulated_guest_overrides:
                out_lines = list(self.simulated_guest_overrides[tag])
            elif "hash" in tag and self.uploads:
                drv_rec = next((u for u in reversed(self.uploads) if str(u["guest_destination"]).lower().endswith(".sys")), self.uploads[-1])
                out_lines = [f"mred_driver_sha256={drv_rec['host_sha256']}"]
            else:
                out_lines = self._default_guest_output_for_tag(tag)
            self.guest_runs.append({"tag": tag, "script_sha256": sha256_text(body), "script_bytes": len(body.encode("utf-8")), "simulated_output": out_lines})
            return {"ok": True, "guest_output": out_lines, "guest_output_count": len(out_lines)}
        if action == "stop_own_vm_for_restore":
            cand["state"] = "Stopped"
            return {"ok": True, "vm_state": "Stopped"}
        if action == "collect_own_guest_offline_logs":
            return {"ok": True, "simulated": True, "vhd_dismounted": True, "users_dirs": ["Public"], "setuperr_tail": ""}
        if action == "restart_own_vm_graceful":
            cand["state"] = "Running"
            cand["restart_count"] = int(cand.get("restart_count", 0)) + 1
            return {"ok": True, "vm_state": "Running", "graceful_off_reached": True}
        if action == "restore_named_snapshot":
            sname = state.get("restore_snapshot_name") or ""
            if sname not in cand["snapshots"]:
                raise StageExecutionError(f"Snapshot absent on own simulated VM: {sname}", action=action)
            cand["restored_snapshots"].append(sname)
            cand["state"] = "Off"
            return {"ok": True, "restored_snapshot": sname, "vm_state": "Off"}
        raise StageExecutionError(f"SimulatedHostOps unknown action {action}", action=action)

    @staticmethod
    def _default_guest_output_for_tag(tag: str) -> list[str]:
        if "hash" in tag:
            return ["mred_stage=hash_ok"]
        if "create" in tag and "dir" not in tag:
            return ["mred_sc_create_rc=0"]
        if "start" in tag:
            return ["mred_sc_start_rc=0", "mred_service_status_int=4"]
        if "ping" in tag or "probe" in tag:
            return ["mred_ping_client_exit=0"]
        if "stop" in tag:
            return ["mred_sc_stop_rc=0"]
        if "delete" in tag:
            return ["mred_sc_delete_rc=0"]
        return ["mred_generic_guest_ok=1"]


def normalize_run_config(raw_cfg: dict[str, Any]) -> dict[str, Any]:
    raw_wr = str(raw_cfg.get("work_root") or "")
    try:
        base = default_base_config(raw_wr, raw_cfg.get("vm_name") if raw_cfg.get("vm_name") else None)
    except ToolInputError as exc:
        base = dict(raw_cfg)
        base["_pre_normalization_error"] = str(exc)
        return base
    for k in list(base.keys()):
        if k in raw_cfg:
            base[k] = raw_cfg[k]
    return base


def build_initial_extra_state(cfg: dict[str, Any], private_dir: Path) -> dict[str, Any]:
    child_vhd = (private_dir / "child_os.vhdx").resolve()
    parent_copy = (private_dir / "parent_static_copy.vhdx").resolve()
    intended = [str(child_vhd)]
    if cfg.get("vhd_mode") == "parent_vhdx_copy":
        intended.append(str(parent_copy))
    parent_src = str(Path(cfg["parent_vhdx"]).resolve()) if cfg.get("parent_vhdx") else ""
    cred_p = str(Path(cfg["credential_clixml"]).resolve()) if cfg.get("credential_clixml") else ""
    return {
        "vhd_mode": str(cfg["vhd_mode"]),
        "child_vhd_path": str(child_vhd),
        "parent_copy_vhd_path": str(parent_copy),
        "parent_vhdx_source": parent_src,
        "vhd_size_bytes": int(cfg["vhd_size_gb"]) * 1073741824,
        "vm_storage_dir": str((private_dir / "vm_storage").resolve()),
        "memory_mb": int(cfg["memory_mb"]),
        "cpu_count": int(cfg["cpu_count"]),
        "switch_name": str(cfg.get("switch_name") or ""),
        "isolated_no_network": bool(cfg.get("isolated_no_network", True)),
        "expose_virtualization_extensions": bool(cfg.get("expose_virtualization_extensions", True)),
        "disable_secure_boot": bool(cfg.get("disable_secure_boot", True)),
        "enable_guest_services": bool(cfg.get("enable_guest_services", True)),
        "credential_clixml_path": cred_p,
        "boot_wait_s": int(cfg["boot_wait_s"]),
        "current_guest_script_path": "",
        "upload_source_host_path": "",
        "upload_destination_guest_path": "",
        "download_guest_path": "",
        "download_host_path": "",
        "evidence_host_dir": "",
        "current_guest_step_tag": "",
        "restore_snapshot_name": "",
        "intended_created_paths": intended,
        "extra_observed_disk_paths": [],
        "precheck_name_was_free": False,
        "base_snapshot_created": False,
        "preload_snapshot_created": False,
        "checkpoint_restore_completed": False,
    }


LIFECYCLE_STEP_ORDER = [
    "prepare_private_owned_workspace",
    "precheck_isolated_vm_absent",
    "create_vm",
    "verify_nested_config",
    "create_base_checkpoint",
    "start_disposable_vm",
    "guest_profile_stages",
    "explicit_checkpoint_recovery",
]


def _last_int_marker(text: str, marker: str) -> int | None:
    hits = re.findall(rf"{re.escape(marker)}=(-?\d+)", text)
    return int(hits[-1]) if hits else None


def verify_scm_guest_stage_output(stage_id: str, lines: list[str], expected_driver_sha: str) -> tuple[bool, dict[str, Any]]:
    """Interpret guest stdout markers (transport success alone never proves driver success)."""
    text = "\n".join(str(x) for x in lines)
    if stage_id == "preupload_hash_and_config_check":
        m = re.findall(r"mred_driver_sha256=([0-9a-fA-F]{64})", text)
        got_sha = m[-1].lower() if m else ""
        ok = bool(got_sha) and got_sha == expected_driver_sha.lower() and "mred_stage=hash_mismatch" not in text
        return ok, {"guest_driver_sha256": got_sha, "expected_sha256": expected_driver_sha.lower()}
    rules: dict[str, tuple[str, set[int]]] = {
        "scm_create_driver_service": ("mred_sc_create_rc", {0}),
        "scm_start_driver_service_bounded": ("mred_sc_start_rc", {0}),
        "headless_bounded_hypercall_ping_no_keyboard_loop": ("mred_ping_client_exit", {0, 10}),
        "scm_stop_driver_calls_driver_unload_stop": ("mred_sc_stop_rc", {0, 1062}),
        "scm_delete_driver_service": ("mred_sc_delete_rc", {0, 1060}),
    }
    if stage_id not in rules:
        return False, {"reason": f"unknown scm stage id {stage_id}"}
    marker, allowed = rules[stage_id]
    rc = _last_int_marker(text, marker)
    info: dict[str, Any] = {"marker": marker, "value": rc, "allowed_values": sorted(allowed)}
    if stage_id == "headless_bounded_hypercall_ping_no_keyboard_loop" and rc is not None:
        info["ping_signature_match_all"] = (rc == 0)
        info["inconclusive_no_pong"] = (rc == 10)
    if rc is None:
        info["reason"] = f"missing numeric marker {marker}"
        info["output_tail"] = text[-300:]
        return False, info
    if rc not in allowed:
        info["reason"] = f"guest {marker}={rc} outside allowed {sorted(allowed)} (common 577/0x241 = driver signature rejected; 1275 = driver blocked)"
    return (rc in allowed), info


def der_cert_sha1_thumbprint(cer_path: str | Path) -> str:
    """Pure stdlib Windows X509 cert Thumbprint (= SHA-1 over DER-encoded certificate) from DER or PEM .cer."""
    raw = Path(cer_path).read_bytes()
    if b"-----BEGIN CERTIFICATE-----" in raw:
        import base64 as _b64
        body = raw.split(b"-----BEGIN CERTIFICATE-----", 1)[1].split(b"-----END CERTIFICATE-----", 1)[0]
        der = _b64.b64decode(b"".join(body.split()))
    else:
        der = raw
    if len(der) < 64:
        raise ToolInputError(f".cer DER content too short ({len(der)} bytes)", "invalid_cer_der_length")
    return hashlib.sha1(der).hexdigest().upper()


def build_guest_cert_prep_ps1(guest_cer_path: str, allow_bcd_change: bool) -> list[str]:
    if not re.match(r"^C:\\mreddisp\\lab\\[A-Za-z0-9_.-]{1,80}\.cer$", str(guest_cer_path)):
        raise ToolInputError(f"Unsafe guest cert path {guest_cer_path!r}", "invalid_guest_cer_path")
    lines = [
        "$ErrorActionPreference = 'Stop'",
        f"$cerPath = '{guest_cer_path}'",
        "if (-not (Test-Path -LiteralPath $cerPath)) { Write-Output 'mred_cert_error=missing_cer_file'; exit 71 }",
        "Write-Output ('mred_is_admin_role=' + $(if ((New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { 1 } else { 0 }))",
        # Root store import is MANDATORY for kernel-mode test-signing CI trust (MS docs: CA in LocalMachine\\Root).
        # TrustedPublisher is best-effort for PnP driver-package publisher prompts; fallback certutil if cmdlet store write denied.
        "$c1 = Import-Certificate -FilePath $cerPath -CertStoreLocation 'Cert:\\LocalMachine\\Root' -ErrorAction Stop",
        "$pubNote = ''",
        "try { $null = Import-Certificate -FilePath $cerPath -CertStoreLocation 'Cert:\\LocalMachine\\TrustedPublisher' -ErrorAction Stop } catch { $pubNote = ([string]$_.Exception.Message) -replace '[\\r\\n]+', ' '; & (Join-Path $env:SystemRoot 'System32\\certutil.exe') -addstore -f TrustedPublisher $cerPath 2>&1 | Out-Null }",
        "if ($pubNote.Length -gt 140) { $pubNote = $pubNote.Substring(0, 140) }",
        "if ($pubNote -ne '') { Write-Output ('mred_publisher_note=' + $pubNote) }",
        "$tp = [string]$c1.Thumbprint",
        "Write-Output ('mred_cert_thumbprint=' + $tp.ToUpperInvariant())",
        "$rootMatch = @(Get-ChildItem -Path ('Cert:\\LocalMachine\\Root\\' + $tp.ToUpperInvariant()) -ErrorAction SilentlyContinue).Count -ge 1",
        "$pubMatch = @(Get-ChildItem -Path ('Cert:\\LocalMachine\\TrustedPublisher\\' + $tp.ToUpperInvariant()) -ErrorAction SilentlyContinue).Count -ge 1",
        "Write-Output ('mred_root_import_ok=' + $(if ($rootMatch) { 1 } else { 0 }))",
        "Write-Output ('mred_publisher_import_ok=' + $(if ($pubMatch) { 1 } else { 0 }))",
    ]
    if allow_bcd_change:
        lines += [
            "$Sc = Join-Path $env:SystemRoot 'System32\\bcdedit.exe'",
            "& $Sc /set '{current}' testsigning on | Out-Null",
            "Write-Output ('mred_bcdedit_set_rc=' + $LASTEXITCODE)",
            "& $Sc /set '{current}' hypervisorlaunchtype off | Out-Null",
            "Write-Output ('mred_bcdedit_hv_set_rc=' + $LASTEXITCODE)",
        ]
    lines += [
        "$bcd = (& (Join-Path $env:SystemRoot 'System32\\bcdedit.exe') /enum '{current}' | Out-String)",
        "$tsOn = [bool]($bcd -match '(?im)testsigning\\s+Yes\\b')",
        "$hvOff = [bool]($bcd -match '(?im)hypervisorlaunchtype\\s+Off\\b')",
        "$sbVal = 0",
        "try { $sbk = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State' -Name 'UEFISecureBootEnabled' -ErrorAction SilentlyContinue; if ($null -ne $sbk) { $sbVal = [int]$sbk.UEFISecureBootEnabled } } catch { $sbVal = 0 }",
        "Write-Output ('mred_testsigning_on=' + $(if ($tsOn) { 1 } else { 0 }))",
        "Write-Output ('mred_hypervisorlaunchtype_off=' + $(if ($hvOff) { 1 } else { 0 }))",
        "Write-Output ('mred_secure_boot_off=' + $(if ($sbVal -eq 0) { 1 } else { 0 }))",
    ]
    return lines


def compute_live_maturity_labels(
    is_live: bool, lifecycle_ok: bool, scientific_outcome: str, cleanup_clean: bool,
    state_mem: dict[str, Any], facts: dict[str, Any],
) -> dict[str, str]:
    """Compute honest per-milestone labels from verified facts (sub-milestones proven before later crash stay proven)."""
    live_labels_proven = bool(is_live and lifecycle_ok)
    cvp = facts.get("cert_prep_verification") if isinstance(facts.get("cert_prep_verification"), dict) else {}
    ci_prep_ok = bool(
        is_live and cleanup_clean and facts.get("cert_prep_reboot_completed") is True
        and all(cvp.get(k) is True for k in ("root_import_ok", "thumbprint_match", "testsigning_on", "hypervisorlaunchtype_off", "secure_boot_off"))
    )
    ckpt_ok = bool(is_live and cleanup_clean and state_mem.get("checkpoint_restore_completed"))
    return {
        "disposable_vm_hyperv_lifecycle_live": "proven" if live_labels_proven else "untested",
        "nested_vtx_expose_configuration_readback_live": ("proven" if live_labels_proven and facts.get("nested_vt_processor_expose_observed") else "untested"),
        "checkpoint_restore_on_owned_disposable_vm_live": "proven" if ckpt_ok else "untested",
        "guest_custom_vmm_driver_loaded_and_hypercall_ping_live": ("proven" if live_labels_proven and scientific_outcome == "hypervisor_ping_signature_verified" else "untested"),
        "guest_test_sign_root_import_and_code_integrity_prep_live": ("proven" if ci_prep_ok else "untested"),
        "hyperdbg_kernel_driver_loaded_and_syscall_traced_live": "untested",
        "disposable_lifecycle_orchestrator_ledger_and_lease_order_verified": "proven" if cleanup_clean else "unproven_partial",
    }


def _clean_guest_output_lines(raw_out: Any) -> list[str]:
    """Turn guest stdout/stderr strings into readable bounded lines, unwrapping PS 5.1 CLIXML error records."""
    import html as _html
    out: list[str] = []
    for item in list(raw_out or [])[:400]:
        s = str(item)
        if not s.strip():
            continue
        if "<Objs" in s or s.strip().startswith("#< CLIXML"):
            # Extract Error stream blocks first, fallback to non-progress AV messages if none:
            blocks = re.findall(r'<S S="Error">(.*?)</S>', s, flags=re.S)
            if not blocks:
                # Strip progress RefId objects (they contain <PC>Completed</PC> or AV 'Preparing modules') and find remaining AV text:
                cleaned = re.sub(r'<Obj S="progress".*?</Obj>', '', s, flags=re.S)
                cleaned = re.sub(r'<Obj S="progress".*?</Obj>', '', cleaned, flags=re.S)
                blocks = re.findall(r'<AV>(.*?)</AV>', cleaned, flags=re.S)
            for b in blocks:
                txt = b.replace("_x000D_", " ").replace("_x000A_", " ")
                txt = _html.unescape(txt)
                txt = re.sub(r"\s+", " ", txt).strip()
                if txt and txt not in (" ", "Preparing modules for first use."):
                    out.append(txt[:450])
            continue
        out.append(s[:450])
    return out[-300:]


def verify_guest_cert_prep_output(lines: list[str], expected_thumbprint: str) -> tuple[bool, dict[str, Any]]:
    text = "\n".join(str(x) for x in lines)
    tps = re.findall(r"mred_cert_thumbprint=([0-9A-Fa-f]{40})", text)
    got_tp = tps[-1].upper() if tps else ""
    exp_tp = str(expected_thumbprint).upper()
    root_ok = _last_int_marker(text, "mred_root_import_ok") == 1
    pub_ok = _last_int_marker(text, "mred_publisher_import_ok") == 1
    ts_on = _last_int_marker(text, "mred_testsigning_on") == 1
    hv_off = _last_int_marker(text, "mred_hypervisorlaunchtype_off") == 1
    sb_off = _last_int_marker(text, "mred_secure_boot_off") == 1
    done = "__MRED_GUEST_SCRIPT_DONE__" in text
    # Root CA store import (not TrustedPublisher) is the kernel test-signing CI trust requirement; pub_ok reported honestly.
    ok = bool(re.match(r"^[0-9A-F]{40}$", exp_tp)) and got_tp == exp_tp and root_ok and ts_on and hv_off and sb_off and done
    info = {
        "expected_thumbprint": exp_tp, "got_thumbprint": got_tp, "thumbprint_match": got_tp == exp_tp and bool(got_tp),
        "root_import_ok": root_ok, "publisher_import_ok": pub_ok, "testsigning_on": ts_on,
        "hypervisorlaunchtype_off": hv_off, "secure_boot_off": sb_off, "done_marker_present": done,
        "reason": "" if ok else "guest cert LocalMachine Root import, thumbprint match, testsigning, hypervisorlaunchtype=off, Secure Boot off, or completion marker verification failed",
    }
    return ok, info


def build_guest_readonly_fingerprint_ps1() -> str:
    lines = [
        "$cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue",
        "$hvPresent = if ($cs) { [bool]$cs.HypervisorPresent } else { $null }",
        "$bcd = (& (Join-Path $env:SystemRoot 'System32\\bcdedit.exe') /enum '{current}' 2>&1 | Out-String)",
        "$tsOn = [bool]($bcd -match '(?im)testsigning\\s+Yes')",
        "$sbVal = $null",
        "try { $sbVal = [bool](Confirm-SecureBootUEFI) } catch { $sbVal = $null }",
        "$o = @{ hypervisor_present_wmi = $hvPresent; testsigning_enabled = $tsOn; secure_boot_enabled = $sbVal; computer_name = [string]$env:COMPUTERNAME }",
        "Write-Output ('__MRED_FP_JSON__' + ($o | ConvertTo-Json -Compress))",
    ]
    return "\n".join(lines) + "\n"


def _compact_summary(d: dict[str, Any], max_keys: int = 10) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in list(d.items())[:max_keys * 2]:
        if len(out) >= max_keys:
            break
        if isinstance(v, (str, int, float, bool)) or v is None:
            out[k] = str(v)[:160] if isinstance(v, str) else v
    return out


def load_sibling_module(filename: str) -> Any:
    import importlib.util
    p = (Path(__file__).resolve().parent / filename).resolve()
    if not p.is_file():
        raise ToolInputError(f"Required sibling Mini Red tool missing: {p}", "sibling_tool_missing")
    spec = importlib.util.spec_from_file_location(f"_mred_sibling_{p.stem}", str(p))
    if not spec or not spec.loader:
        raise ToolInputError(f"Cannot load sibling module {p}", "sibling_import_failed")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _require_guid_text(value: Any) -> str:
    s = str(value or "").strip()
    try:
        uuid.UUID(s)
    except ValueError:
        raise StageExecutionError(f"Controller returned invalid vm_guid string: {s!r}", action="validate_vm_guid")
    return s


def verify_receipt_doc(doc: dict[str, Any]) -> dict[str, Any]:
    reasons: list[str] = []
    if not isinstance(doc, dict):
        return {"status": "fail", "reasons": ["receipt root is not a JSON object"]}
    expected_hash = str(doc.get("receipt_sha256") or "")
    recomputed = receipt_with_hash(doc)["receipt_sha256"]
    if not expected_hash or expected_hash != recomputed:
        reasons.append("receipt_sha256 self-hash mismatch")
    status = doc.get("status")
    cleanup_clean = bool(doc.get("cleanup_clean"))
    private_left = bool(doc.get("owned_private_dir_still_present", False))
    live_exec = bool(doc.get("live_executed"))
    if status in ("pass", "observed_inconclusive") and (not cleanup_clean or private_left):
        reasons.append("status success-like but cleanup_clean False or private dir still present")
    labels = doc.get("maturity_labels") or {}
    if isinstance(labels, dict):
        for k, v in labels.items():
            if v == "proven" and "live" in str(k).lower() and not live_exec:
                reasons.append(f"maturity label {k} marked 'proven' live while live_executed is False (simulation overclaim refused)")
    if live_exec and doc.get("status") == "pass" and labels.get("disposable_vm_hyperv_lifecycle_live") != "proven":
        reasons.append("live_executed True and status pass but disposable_vm_hyperv_lifecycle_live not proven")
    return {"status": "pass" if not reasons else "fail", "reasons": reasons, "receipt_sha256": recomputed}


def run_lifecycle(
    raw_cfg: dict[str, Any], host_ops: Any, lease_mgr: Any,
    *, write_receipt: bool = True, fault_hook: Callable[[str, str], None] | None = None,
    receipt_out_path: str | Path | None = None,
    external_guest_workload: Callable[[str, Path, dict[str, Any]], dict[str, Any]] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run disposable lifecycle or fail closed at preflight with zero side effects.

    Ordering on every exit after lease acquisition:
      VM recovery (stop/restore own checkpoint if created) -> remove own snapshots and VM -> ledger-only non-recursive
      private dir cleanup -> release exact VM lease -> (outer `with`) release local filesystem lock LAST.
    """
    cfg = normalize_run_config(raw_cfg)
    is_live = str(getattr(host_ops, "kind", "")).startswith("live_hyperv")

    cfg_errors = list(collect_config_errors(cfg))
    if cfg.get("_pre_normalization_error"):
        cfg_errors.append(str(cfg["_pre_normalization_error"]))
    if is_live and lease_mgr is None:
        cfg_errors.append("live execution requires explicit non-null coordination lease manager")

    if cfg_errors:
        doc = receipt_with_hash({
            "schema_version": 1, "tool": "ReDisposableLiveLab.py", "status": "blocked_preflight",
            "live_executed": is_live, "validation_scope": "preflight_refused_before_any_vm_or_file_mutation",
            "config_errors": cfg_errors, "cleanup_clean": True, "owned_private_dir_still_present": False,
            "maturity_labels": {"disposable_vm_hyperv_lifecycle_live": "untested"},
        })
        return 1, doc

    if is_live:
        cap = capacity_preflight(cfg)
        if cap["status"] != "pass":
            doc = receipt_with_hash({
                "schema_version": 1, "tool": "ReDisposableLiveLab.py", "status": "blocked_preflight",
                "live_executed": False, "validation_scope": "capacity_preflight_refused_before_creating_any_vm",
                "capacity_preflight": cap, "cleanup_clean": True, "owned_private_dir_still_present": False,
                "maturity_labels": {
                    "disposable_vm_hyperv_lifecycle_live": "untested",
                    "guest_custom_vmm_driver_loaded_and_hypercall_ping_live": "untested",
                    "hyperdbg_kernel_driver_loaded_and_syscall_traced_live": "untested",
                },
            })
            return 1, doc

    wr = validate_work_root_path(str(cfg["work_root"]))
    vm_name = validate_vm_name(str(cfg["vm_name"]))
    t0_epoch = time.time()
    t0_mono = time.monotonic()

    parent_source_info: dict[str, Any] = {}
    if cfg.get("parent_vhdx"):
        pp = Path(cfg["parent_vhdx"]).resolve()
        psz = pp.stat().st_size
        vhd_m = str(cfg.get("vhd_mode") or "")
        want_sha_pin = str(cfg.get("parent_vhdx_sha256") or "").strip().lower()
        use_full_hash = psz <= 64 * 1024 * 1024 or vhd_m == "differencing_child" or bool(want_sha_pin)
        th0 = time.monotonic()
        b_sha = stream_sha256(pp) if use_full_hash else None
        sha_compute_s = round(time.monotonic() - th0, 3) if use_full_hash else None
        if want_sha_pin and b_sha != want_sha_pin:
            raise ToolInputError(
                f"parent_vhdx SHA-256 mismatch before use: expected {want_sha_pin} got {b_sha}",
                "parent_vhdx_sha256_mismatch",
            )
        parent_source_info = {
            "path": str(pp), "bytes": psz, "mtime_ns": pp.stat().st_mtime_ns,
            "hash_method": "full_sha256" if use_full_hash else "stat_size_and_mtime_ns_only_large_file",
            "before_sha256": b_sha, "sha256_compute_s": sha_compute_s,
        }

    steps: list[dict[str, Any]] = []
    facts: dict[str, Any] = {}
    if parent_source_info.get("before_sha256"):
        facts["parent_vhdx_sha256_before"] = parent_source_info["before_sha256"]
        facts["parent_vhdx_sha256_verify_s"] = parent_source_info.get("sha256_compute_s")
    guest_records: list[dict[str, Any]] = []
    primary_error: dict[str, Any] | None = None
    operation_completed = False
    scientific_outcome = "lifecycle_completed"
    private_dir: Path | None = None
    state_mem: dict[str, Any] = {}
    cleanup_report: dict[str, Any] = {}
    lease_release_ok = True
    lease_error_msg = ""
    disk_ever_created = False

    def save_mem(**updates: Any) -> None:
        nonlocal state_mem
        if not state_mem:
            return
        state_mem.update(updates)
        if private_dir is not None:
            save_private_state(private_dir, state_mem)

    def action_run(action: str, timeout_s: float | None = None) -> dict[str, Any]:
        if private_dir is None:
            raise StageExecutionError(f"Private owned workspace not initialized before host action {action}", action=action)
        res = host_ops.run_action(action, private_dir, float(timeout_s or cfg["stage_timeout_s"]))
        if isinstance(res, dict):
            timing = facts.setdefault("action_elapsed_s", {})
            if isinstance(timing, dict) and action in ("create_vm", "start_vm", "guest_ps_direct_ready_probe", "checkpoint_preload", "cleanup_stop_snapshots_and_remove_vm"):
                timing[action] = res.get("elapsed_s")
            if action == "create_vm" and res.get("child_vhd_size_bytes") is not None:
                facts["child_vhd_size_bytes"] = int(res["child_vhd_size_bytes"])
            if action == "guest_ps_direct_ready_probe" and res.get("elapsed_s") is not None:
                facts["last_ps_direct_probe_elapsed_s"] = float(res["elapsed_s"])
        return res

    def do_step(label: str, fn: Callable[[], Any]) -> Any:
        st_row = {"step": label, "status": "running", "t_start": time.monotonic()}
        steps.append(st_row)
        try:
            if fault_hook is not None:
                fault_hook(label, "before")
            res = fn()
            if fault_hook is not None:
                fault_hook(label, "after")
            st_row["status"] = "pass"
            st_row["elapsed_s"] = round(time.monotonic() - st_row.pop("t_start"), 3)
            if isinstance(res, dict):
                st_row["summary"] = _compact_summary(res, 6)
            return res
        except Exception as exc:
            st_row["status"] = "fail"
            st_row["error"] = f"{type(exc).__name__}: {str(exc)[:360]}"
            st_row["elapsed_s"] = round(time.monotonic() - st_row.pop("t_start"), 3)
            raise

    def run_guest_stage(tag: str, body_lines: list[str], *, require_done: bool) -> tuple[list[str], dict[str, Any]]:
        gdir = private_dir / GUEST_SCRIPT_DIR  # type: ignore[union-attr]
        gdir.mkdir(parents=True, exist_ok=True)
        safe_tag = re.sub(r"[^A-Za-z0-9_-]", "_", tag)[:64]
        gp = gdir / f"{safe_tag}.ps1"
        body = "\n".join(str(x) for x in body_lines)
        if require_done:
            body += "\nWrite-Output '__MRED_GUEST_SCRIPT_DONE__'\n"
        atomic_write_bytes(gp, body.encode("utf-8"))
        save_mem(current_guest_script_path=str(gp.resolve()), current_guest_step_tag=tag)
        try:
            res = action_run("run_guest_script", min(120.0, float(cfg["stage_timeout_s"])))
        finally:
            save_mem(current_guest_script_path="")
        raw_out = res.get("guest_output") or []
        lines = _clean_guest_output_lines(raw_out)
        joined = "\n".join(lines)
        guest_records.append({"tag": tag, "script_sha256": sha256_text(body), "output_lines_preview": lines[:30], "output_lines_tail": lines[-15:], "output_line_count": len(lines)})
        if require_done and "__MRED_GUEST_SCRIPT_DONE__" not in joined:
            tail_summary = " | ".join(lines[-4:])[:450]
            raise StageExecutionError(
                f"Guest script {tag} missing completion marker (child_exit={res.get('guest_child_exit_code')}): {tail_summary}",
                action="run_guest_script", details={"guest_lines_tail": lines[-20:], "guest_child_exit_code": res.get("guest_child_exit_code")},
            )
        return lines, res

    def run_custom_vmm_scm_flow() -> None:
        nonlocal scientific_outcome
        rc_mod = load_sibling_module("ReCustomVmmLab.py")
        drv_host = Path(str(cfg["vmm_driver_artifact"])).resolve()
        ping_host = Path(str(cfg["ping_client_artifact"])).resolve()
        drv_sha = stream_sha256(drv_host)
        ping_sha = stream_sha256(ping_host)
        facts["driver_artifact_sha256"] = drv_sha
        facts["ping_client_artifact_sha256"] = ping_sha

        guest_dir = r"C:\mreddisp\lab"
        guest_drv = guest_dir + r"\hv.sys"
        guest_ping = guest_dir + r"\mred_hv_ping_client.exe"

        # Stop VM for consistent pre-load checkpoint then restore/start? For Hyper-V reliability take pre-load while Off, then Start and login.
        _ = action_run("stop_own_vm_for_restore", 90)
        pl_res = action_run("checkpoint_preload", float(cfg["stage_timeout_s"]))
        save_mem(preload_snapshot_created=True)
        facts["preload_snapshot"] = pl_res.get("snapshot_name")
        # Boot back to Running and authenticate before upload.
        _ = action_run("start_vm", 90)
        _ = action_run("guest_ps_direct_ready_probe", min(660.0, float(cfg["boot_wait_s"]) + 60.0))

        cert_art = str(cfg.get("test_sign_cert_cer_artifact") or "")
        if cert_art:
            cert_p = Path(cert_art).resolve()
            expected_tp = der_cert_sha1_thumbprint(cert_p)
            facts["test_cert_thumbprint_sha1"] = expected_tp
            facts["test_cert_cer_sha256"] = stream_sha256(cert_p)
            guest_cer = guest_dir + r"\mred_test_root.cer"
            save_mem(upload_source_host_path=str(cert_p), upload_destination_guest_path=guest_cer)
            try:
                action_run("upload_host_file_to_guest", 120)
            finally:
                save_mem(upload_source_host_path="", upload_destination_guest_path="")
            lines_cert, _ = run_guest_stage(
                "import_test_cert_and_prepare_ci",
                build_guest_cert_prep_ps1(guest_cer, bool(cfg.get("allow_guest_testsigning_change"))),
                require_done=True,
            )
            ok_cert, info_cert = verify_guest_cert_prep_output(lines_cert, expected_tp)
            facts["cert_prep_verification"] = info_cert
            if not ok_cert:
                raise StageExecutionError("Guest test root import / code integrity prep verification failed", action="import_test_cert_and_prepare_ci", details=info_cert)
            # Reboot own guest cleanly via ACPI shutdown so Code Integrity reloads trusted Root certs and BCD testsigning before SCM start.
            _ = action_run("restart_own_vm_graceful", min(200.0, float(cfg["stage_timeout_s"])))
            _ = action_run("guest_ps_direct_ready_probe", min(660.0, float(cfg["boot_wait_s"]) + 60.0))
            facts["cert_prep_reboot_completed"] = True

        # Upload driver + headless ping client via Hyper-V Copy-VMFile and verify guest driver hash inside flow.
        for src_p, dst_p in ((drv_host, guest_drv), (ping_host, guest_ping)):
            save_mem(upload_source_host_path=str(src_p), upload_destination_guest_path=dst_p)
            try:
                action_run("upload_host_file_to_guest", 120)
            finally:
                save_mem(upload_source_host_path="", upload_destination_guest_path="")

        flow = rc_mod.plan_guest_scm_hypervisor_flow(
            vm_name, str(cfg.get("service_name") or "MredHvLabSvc"), guest_drv, guest_ping,
            drv_sha, ping_count=2, operation_timeout_s=45,
        )
        facts["scm_flow_plan_stage_count"] = len(flow["stages"])
        flow_failed = False
        evidence_host_dir = (Path(str(cfg["work_root"])).resolve() / f"mred_evidence_{vm_name}")
        evidence_host_dir.mkdir(parents=True, exist_ok=True)
        save_mem(evidence_host_dir=str(evidence_host_dir))
        facts["evidence_host_dir"] = str(evidence_host_dir)
        flow_by_id = {str(s["stage_id"]): s for s in flow["stages"]}

        def harvest_transport_incident(stage_tag: str, cause_msg: str) -> dict[str, Any]:
            inc: dict[str, Any] = {"stage_tag": stage_tag, "cause": cause_msg[:500], "evidence_host_dir": str(evidence_host_dir), "minidumps": []}
            try:
                bprobe = action_run("boot_probe_no_creds", 30)
                inc["vm_running_probe"] = bool(bprobe.get("vm_running"))
            except Exception as exc:
                inc["vm_running_probe_error"] = str(exc)[:200]
            ps_recovered = False
            try:
                pr = action_run("guest_ps_direct_ready_probe", 150.0)
                ps_recovered = bool(pr.get("guest_ps_direct_authenticated"))
            except Exception as exc:
                inc["ps_direct_reprobe_error"] = str(exc)[:220]
            inc["ps_direct_recovered"] = ps_recovered
            facts["last_transport_incident_recovery"] = dict(inc)

            if ps_recovered:
                diag_lines = [
                    "$ErrorActionPreference = 'Continue'",
                    f"$Svc = '{str(cfg.get('service_name') or 'MredHvLabSvc')}'",
                    "& (Join-Path $env:SystemRoot 'System32\\sc.exe') query $Svc 2>&1 | ForEach-Object { Write-Output ('mred_scq=' + [string]$_) }",
                    "$os = Get-CimInstance Win32_OperatingSystem; Write-Output ('mred_last_boot=' + ([string]$os.LastBootUpTime))",
                    "$evs = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=41,1001,6008} -MaxEvents 6 -ErrorAction SilentlyContinue)",
                    "foreach ($e in $evs) { $m = ([string]$e.Message) -replace '[\\r\\n]+',' '; if ($m.Length -gt 350) { $m = $m.Substring(0,350) }; Write-Output ('mred_evt=' + $e.Id + '|' + $e.ProviderName + '|' + $m) }",
                    "$dumps = @(Get-ChildItem -Path (Join-Path $env:SystemRoot 'Minidump') -Filter '*.dmp' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 3)",
                    "foreach ($d in $dumps) { Write-Output ('mred_dump_file=' + $d.FullName + '|' + [int64]$d.Length) }",
                ]
                try:
                    dl, _ = run_guest_stage("post_transport_diag", diag_lines, require_done=False)
                    inc["diag_lines"] = dl[-40:]
                except Exception as exc:
                    inc["diag_error"] = str(exc)[:300]
                for ln in list(inc.get("diag_lines") or []):
                    m_d = re.search(r"mred_dump_file=([^|]+)\|(\d+)", ln)
                    if m_d and len(inc["minidumps"]) < 3:
                        gp = m_d.group(1).strip()
                        hp = str(evidence_host_dir / Path(gp).name)
                        save_mem(download_guest_path=gp, download_host_path=hp)
                        try:
                            dr = action_run("download_guest_file_to_host", 120)
                            inc["minidumps"].append({"guest_path": gp, "host_path": hp, "sha256": dr.get("sha256"), "bytes": dr.get("bytes")})
                        except Exception as exc:
                            inc["minidumps"].append({"guest_path": gp, "error": str(exc)[:200]})
                        finally:
                            save_mem(download_guest_path="", download_host_path="")
            else:
                try:
                    _ = action_run("stop_own_vm_for_restore", 90)
                    ors = action_run("collect_offline_crash_dumps", 150)
                    inc["offline_crash_evidence"] = ors
                    inc["minidumps"] = list(ors.get("offline_minidumps") or [])
                    inc["offline_bugcheck_events"] = list(ors.get("offline_bugcheck_events") or [])
                except Exception as exc:
                    inc["offline_crash_error"] = str(exc)[:300]
            try:
                (evidence_host_dir / f"incident_{int(time.time())}.json").write_text(json.dumps(inc, indent=2, default=str) + "\n", encoding="utf-8")
            except Exception:
                pass
            facts["last_transport_incident_recovery"] = inc
            return inc

        for st in flow["stages"]:
            tag_s = str(st["stage_id"])
            transport_incident: dict[str, Any] | None = None
            try:
                lines_out, _ = run_guest_stage(tag_s, st["powershell_lines"], require_done=False)
            except Exception as st_exc:
                if tag_s not in ("scm_start_driver_service_bounded", "headless_bounded_hypercall_ping_no_keyboard_loop"):
                    raise
                transport_incident = harvest_transport_incident(tag_s, str(st_exc))
                lines_out = []
            if transport_incident is not None:
                scientific_outcome = "scm_start_transport_broken_crash_evidence_harvested"
                if not transport_incident.get("ps_direct_recovered"):
                    raise StageExecutionError(
                        f"Guest transport broke at {tag_s} and PS Direct did not recover; offline crash evidence harvested to {evidence_host_dir}",
                        action=tag_s, details={"transport_incident": transport_incident},
                    )
                # Guest still reachable: verify VMCALL ping once to test whether custom HV actually virtualized before session break.
                ping_st = flow_by_id["headless_bounded_hypercall_ping_no_keyboard_loop"]
                p_lines, _ = run_guest_stage("headless_bounded_hypercall_ping_no_keyboard_loop", ping_st["powershell_lines"], require_done=False)
                p_ok, p_info = verify_scm_guest_stage_output("headless_bounded_hypercall_ping_no_keyboard_loop", p_lines, drv_sha)
                facts.setdefault("scm_stage_verifications", []).append({"stage_id": "headless_bounded_hypercall_ping_no_keyboard_loop", "ok": p_ok, "detail": p_info, "after_transport_recovery": True})
                if p_info.get("ping_signature_match_all"):
                    scientific_outcome = "hypervisor_ping_signature_verified"
                    facts["scm_start_transport_recovered_ping_proven"] = True
                    break
                raise StageExecutionError(
                    f"Guest transport broke at {tag_s}; guest reachable after recovery but hypercall ping did not verify",
                    action=tag_s, details={"transport_incident": transport_incident, "ping_verification": p_info},
                )
            ok_v, info_v = verify_scm_guest_stage_output(tag_s, lines_out, drv_sha)
            facts.setdefault("scm_stage_verifications", []).append({"stage_id": tag_s, "ok": ok_v, "detail": info_v})
            if not ok_v:
                flow_failed = True
                raise StageExecutionError(f"Guest SCM flow stage {tag_s} failed verification: {info_v}", action=tag_s, details=info_v)
            if tag_s == "headless_bounded_hypercall_ping_no_keyboard_loop" and info_v.get("inconclusive_no_pong"):
                scientific_outcome = "ping_no_match_inconclusive_absent_or_wrong_key"
            if tag_s == "headless_bounded_hypercall_ping_no_keyboard_loop" and info_v.get("ping_signature_match_all"):
                scientific_outcome = "hypervisor_ping_signature_verified"

    def run_hyperdbg_guest_archive_audit() -> None:
        nonlocal scientific_outcome
        zpath = Path(str(cfg["hyperdbg_zip_artifact"])).resolve()
        zsha = stream_sha256(zpath)
        facts["hyperdbg_zip_sha256_verified_on_host"] = zsha
        guest_zip = r"C:\mreddisp\hd\hyperdbg_package.zip"
        _ = action_run("stop_own_vm_for_restore", 90)
        _ = action_run("checkpoint_preload", float(cfg["stage_timeout_s"]))
        save_mem(preload_snapshot_created=True)
        _ = action_run("start_vm", 90)
        _ = action_run("guest_ps_direct_ready_probe", min(660.0, float(cfg["boot_wait_s"]) + 60.0))
        save_mem(upload_source_host_path=str(zpath), upload_destination_guest_path=guest_zip)
        try:
            action_run("upload_host_file_to_guest", 180)
        finally:
            save_mem(upload_source_host_path="", upload_destination_guest_path="")
        body = [
            f"$z='{guest_zip}'; $dest='C:\\mreddisp\\hd\\extracted'",
            "New-Item -ItemType Directory -Force -Path $dest | Out-Null",
            "Expand-Archive -LiteralPath $z -DestinationPath $dest -Force",
            "$sysFiles = @(Get-ChildItem -LiteralPath $dest -Recurse -Filter '*.sys' -ErrorAction SilentlyContinue)",
            "$sigs = @(); foreach ($sf in $sysFiles) { $sg = Get-AuthenticodeSignature -LiteralPath $sf.FullName; $subj = if ($sg.SignerCertificate) { [string]$sg.SignerCertificate.Subject } else { '' }; $sigs += @{ file = $sf.Name; sha256 = (Get-FileHash -LiteralPath $sf.FullName -Algorithm SHA256).Hash.ToLowerInvariant(); status = [string]$sg.Status; signer = $subj } }",
            "$o = @{ sys_count = $sysFiles.Count; signatures = $sigs; hyperdbg_cli_present = [bool](@(Get-ChildItem -LiteralPath $dest -Recurse -Filter 'hyperdbg-cli.exe').Count -ge 1) }",
            "Write-Output ('__MRED_FP_JSON__' + ($o | ConvertTo-Json -Depth 5 -Compress))",
        ]
        lines_out, _ = run_guest_stage("hyperdbg_archive_and_signature_audit_guest", body, require_done=True)
        parsed_obj = None
        for ln in lines_out:
            if "__MRED_FP_JSON__" in ln:
                try:
                    parsed_obj = json.loads(ln.split("__MRED_FP_JSON__", 1)[1])
                except json.JSONDecodeError:
                    pass
        facts["guest_hyperdbg_archive_audit"] = parsed_obj
        if isinstance(parsed_obj, dict) and int(parsed_obj.get("sys_count", 0)) >= 1 and parsed_obj.get("hyperdbg_cli_present"):
            scientific_outcome = "hyperdbg_archive_staged_and_signature_audited_driver_load_not_performed_by_default"
        else:
            raise StageExecutionError("Guest HyperDbg archive staging audit did not find expected hyperkd.sys and hyperdbg-cli.exe", action="hyperdbg_audit")

    def run_one_step(label: str, fn: Callable[[], Any]) -> Any:
        return do_step(label, fn)

    with LocalVmDirLock(wr, vm_name):
        try:
            lease_token = lease_mgr.acquire(vm_name, str(cfg["lease_owner"]), int(cfg["lease_ttl_s"])) if lease_mgr is not None else None
        except Exception as exc:
            doc = receipt_with_hash({
                "schema_version": 1, "tool": "ReDisposableLiveLab.py", "status": "blocked_lease",
                "live_executed": False, "validation_scope": "lease_acquire_refused_no_vm_touched",
                "lease_error": str(exc)[:400], "cleanup_clean": True, "owned_private_dir_still_present": False,
                "maturity_labels": {"disposable_vm_hyperv_lifecycle_live": "untested"},
            })
            return 1, doc

        try:
            def _create_private_and_intended() -> dict[str, Any]:
                nonlocal private_dir, state_mem, disk_ever_created
                extra = build_initial_extra_state(cfg, wr / vm_name)
                private_dir, state_mem = create_private_state(wr, vm_name, extra)
                disk_ever_created = True
                Path(state_mem["vm_storage_dir"]).mkdir(parents=True, exist_ok=True)
                return {"private_dir": str(private_dir), "intended_count": len(state_mem["intended_created_paths"])}
            do_step("prepare_private_owned_workspace", _create_private_and_intended)

            def _step_precheck() -> dict[str, Any]:
                r = action_run("precheck_isolated_vm_absent", 60)
                save_mem(precheck_name_was_free=True, vm_operations_permitted=True)
                return r
            run_one_step("precheck_isolated_vm_absent", _step_precheck)

            def _create_vm() -> dict[str, Any]:
                r = action_run("create_vm")
                guid_s = _require_guid_text(r.get("vm_guid"))
                # Persist immutable GUID to disk BEFORE fault_hook or later steps can run/throw.
                save_mem(vm_guid=guid_s)
                if bool(cfg.get("isolated_no_network")) and int(r.get("nics_remaining", 0)) != 0:
                    raise StageExecutionError("isolated_no_network=True but VM still has attached network adapters after cleanup pass", action="create_vm")
                return r
            run_one_step("create_vm", _create_vm)

            def _verify_nested() -> dict[str, Any]:
                r = action_run("verify_nested_config", 60)
                if r.get("expose_virtualization_extensions") is not bool(cfg.get("expose_virtualization_extensions", True)):
                    raise StageExecutionError(f"Get-VMProcessor ExposeVirtualizationExtensions mismatch: {r}", action="verify_nested_config")
                if bool(cfg.get("isolated_no_network")) and int(r.get("nics_remaining", -1)) != 0:
                    raise StageExecutionError("verify_nested_config found nonzero network adapters on isolated VM", action="verify_nested_config")
                facts["nested_vt_processor_expose_observed"] = bool(r.get("expose_virtualization_extensions"))
                facts["network_adapters_confirmed_zero"] = (int(r.get("nics_remaining", -1)) == 0)
                return r
            run_one_step("verify_nested_config", _verify_nested)

            def _base_ckpt() -> dict[str, Any]:
                r = action_run("checkpoint_base")
                save_mem(base_snapshot_created=True)
                facts["base_checkpoint_name"] = r.get("snapshot_name")
                return r
            run_one_step("create_base_checkpoint", _base_ckpt)

            def _start_and_boot() -> dict[str, Any]:
                r1 = action_run("start_vm", 120)
                if is_live:
                    mem_after_start = host_memory_gb()
                    facts["post_start_host_memory_gb"] = mem_after_start
                    if mem_after_start["available_commit_gb"] < float(cfg.get("post_start_min_avail_commit_gb", 1.2)):
                        raise StageExecutionError(f"Post-start available commit {mem_after_start['available_commit_gb']} below floor, stopping disposable VM immediately", action="post_start_memory_guard")
                r2 = action_run("boot_probe_no_creds", max(30.0, float(cfg["boot_wait_s"]) + 30.0))
                facts["boot_probe"] = _compact_summary(r2, 8)
                if not r2.get("vm_running"):
                    raise StageExecutionError("Own VM did not report Running during boot probe window", action="boot_probe_no_creds")
                return r2
            run_one_step("start_disposable_vm", _start_and_boot)

            def _guest_profile() -> dict[str, Any]:
                nonlocal scientific_outcome
                prof = str(cfg.get("profile"))
                if prof == "lifecycle_only":
                    return {"profile_skipped_guest_stages": True}
                _ = action_run("guest_ps_direct_ready_probe", min(660.0, float(cfg["boot_wait_s"]) + 60.0))
                facts["guest_ps_direct_authenticated"] = True
                if prof == "guest_fingerprint_probe":
                    lines_out, _ = run_guest_stage("guest_fingerprint_probe", build_guest_readonly_fingerprint_ps1().splitlines(), require_done=True)
                    parsed_obj = None
                    for ln in lines_out:
                        if "__MRED_FP_JSON__" in ln:
                            try:
                                parsed_obj = json.loads(ln.split("__MRED_FP_JSON__", 1)[1])
                            except json.JSONDecodeError:
                                pass
                    facts["guest_fingerprint_observed"] = parsed_obj
                    scientific_outcome = "guest_fingerprint_probed_observed" if isinstance(parsed_obj, dict) else "guest_fingerprint_output_unparsed"
                elif prof == "custom_vmm":
                    run_custom_vmm_scm_flow()
                elif prof == "hyperdbg":
                    run_hyperdbg_guest_archive_audit()
                return {"profile": prof, "scientific_outcome": scientific_outcome}
            run_one_step("guest_profile_stages", _guest_profile)

            if external_guest_workload is not None:
                def _run_external_guest_workload() -> dict[str, Any]:
                    if not facts.get("guest_ps_direct_authenticated"):
                        _ = action_run("guest_ps_direct_ready_probe", min(660.0, float(cfg["boot_wait_s"]) + 60.0))
                        facts["guest_ps_direct_authenticated"] = True
                    if private_dir is None:
                        raise StageExecutionError("Private workspace missing before external_guest_workload", action="external_guest_workload")
                    cb_out = external_guest_workload(vm_name, Path(private_dir), dict(cfg))
                    if not isinstance(cb_out, dict):
                        raise StageExecutionError("external_guest_workload must return a dict summary", action="external_guest_workload")
                    facts["external_guest_workload_summary"] = _compact_summary(cb_out, 14)
                    return cb_out
                run_one_step("external_guest_workload", _run_external_guest_workload)

            def _explicit_recovery() -> dict[str, Any]:
                prof = str(cfg.get("profile"))
                if prof == "lifecycle_only":
                    # Restore own base snapshot too so checkpoint restore is genuinely live-exercised in every profile.
                    _ = action_run("stop_own_vm_for_restore", 90)
                    save_mem(restore_snapshot_name=str(state_mem.get("base_snapshot") or ""))
                    r = action_run("restore_named_snapshot", 120)
                    save_mem(checkpoint_restore_completed=True)
                    facts["checkpoint_recovery"] = _compact_summary(r, 6)
                    return r
                # custom_vmm / hyperdbg restore pre-load checkpoint (falls back to base if preload never created).
                _ = action_run("stop_own_vm_for_restore", 90)
                target_snap = str(state_mem.get("pre_load_snapshot") or "") if state_mem.get("preload_snapshot_created") else str(state_mem.get("base_snapshot") or "")
                save_mem(restore_snapshot_name=target_snap)
                r = action_run("restore_named_snapshot", 150)
                save_mem(checkpoint_restore_completed=True)
                facts["checkpoint_recovery"] = _compact_summary(r, 6)
                return r
            run_one_step("explicit_checkpoint_recovery", _explicit_recovery)
            operation_completed = True
        except Exception as exc:
            try:
                det_safe = json.loads(json.dumps(getattr(exc, "details", None), default=str)) if getattr(exc, "details", None) is not None else None
            except Exception:
                det_safe = str(getattr(exc, "details", ""))[:600]
            primary_error = {
                "type": type(exc).__name__, "message": str(exc)[:700],
                "action": str(getattr(exc, "action", ""))[:80],
                "timed_out": bool(getattr(exc, "timed_out", False)),
                "details": det_safe,
            }
        finally:
            # Step A: best-effort guest SCM stop/delete (if guest auth reached and custom_vmm stage ran) then host-side recovery.
            recovery_errs: list[str] = []
            workspace_present = bool(private_dir is not None and private_dir.exists())
            vm_ops_permitted = bool(workspace_present and state_mem.get("vm_operations_permitted"))
            ps_clean_ok = True
            own_still_present = False
            observed_drives: list[str] = []
            if vm_ops_permitted:
                if str(cfg.get("profile")) == "custom_vmm" and facts.get("scm_flow_plan_stage_count"):
                    try:
                        rc_mod = load_sibling_module("ReCustomVmmLab.py")
                        drv_host = Path(str(cfg["vmm_driver_artifact"])).resolve()
                        fl = rc_mod.plan_guest_scm_hypervisor_flow(
                            vm_name, str(cfg.get("service_name") or "MredHvLabSvc"),
                            r"C:\mreddisp\lab\hv.sys", r"C:\mreddisp\lab\mred_hv_ping_client.exe",
                            stream_sha256(drv_host), ping_count=1, operation_timeout_s=30,
                        )
                        for st_idx in (4, 5):
                            st_item = fl["stages"][st_idx]
                            try:
                                run_guest_stage(f"cleanup_{st_item['stage_id']}", st_item["powershell_lines"], require_done=False)
                            except Exception as ce:
                                recovery_errs.append(f"guest_scm_cleanup_step_failed:{type(ce).__name__}")
                    except Exception as ce2:
                        recovery_errs.append(f"guest_scm_cleanup_plan_failed:{type(ce2).__name__}")
                # Before any snapshot restore wipes failed-boot disk writes on own child differencing VHD, collect bounded redacted offline logs.
                if primary_error is not None and is_live and (state_mem.get("base_snapshot_created") or state_mem.get("preload_snapshot_created")):
                    try:
                        _ = action_run("stop_own_vm_for_restore", 90)
                    except Exception as stop_exc:
                        facts["guest_offline_evidence_pre_stop_error"] = f"{type(stop_exc).__name__}:{str(stop_exc)[:200]}"
                    try:
                        facts["guest_offline_failure_evidence"] = action_run("collect_own_guest_offline_logs", 150)
                    except Exception as dexc:
                        facts["guest_offline_failure_evidence_error"] = f"{type(dexc).__name__}:{str(dexc)[:240]}"
                if not state_mem.get("checkpoint_restore_completed") and (state_mem.get("base_snapshot_created") or state_mem.get("preload_snapshot_created")):
                    try:
                        _ = action_run("stop_own_vm_for_restore", 90)
                        target_s = str(state_mem.get("pre_load_snapshot") or "") if state_mem.get("preload_snapshot_created") else str(state_mem.get("base_snapshot") or "")
                        save_mem(restore_snapshot_name=target_s)
                        rr = action_run("restore_named_snapshot", 120)
                        save_mem(checkpoint_restore_completed=True)
                        facts["fallback_recovery_restore"] = _compact_summary(rr, 5)
                    except Exception as re_exc:
                        recovery_errs.append(f"host_fallback_checkpoint_restore_failed:{type(re_exc).__name__}:{str(re_exc)[:160]}")

                # Step B: idempotent stop/turnoff/remove snapshots/remove VM on own VM ONLY.
                ps_clean_ok = False
                own_still_present = True
                observed_drives = []
                for attempt in (1, 2):
                    try:
                        cr = host_ops.run_action("cleanup_stop_snapshots_and_remove_vm", private_dir, min(120.0, float(cfg["stage_timeout_s"])))
                        ps_clean_ok = bool(cr.get("ok")) and not bool(cr.get("vm_present_after_cleanup", True))
                        own_still_present = bool(cr.get("vm_present_after_cleanup", True))
                        observed_drives = [str(x) for x in (cr.get("drive_paths") or [])]
                        if ps_clean_ok:
                            break
                    except Exception as ce_vm:
                        recovery_errs.append(f"vm_cleanup_attempt_{attempt}_error:{type(ce_vm).__name__}:{str(ce_vm)[:160]}")
            # Local private ledger cleanup ALWAYS runs whenever our owned workspace exists, even on name-collision precheck failure.
            ledger_clean: dict[str, Any] = {"ok": True, "already_absent": True}
            if workspace_present and private_dir is not None:
                try:
                    ledger_clean = clean_private_owned_dir(private_dir, str(state_mem.get("ownership_token") or ""), observed_drives)
                except Exception as le:
                    recovery_errs.append(f"private_ledger_clean_exception:{type(le).__name__}:{str(le)[:160]}")
                    ledger_clean = {"ok": False}

            # Step C: verify original parent VHD source was never modified.
            parent_src_untouched = True
            if parent_source_info:
                pp_after = Path(parent_source_info["path"])
                if not pp_after.is_file():
                    parent_src_untouched = False
                else:
                    if pp_after.stat().st_size != parent_source_info["bytes"] or pp_after.stat().st_mtime_ns != parent_source_info["mtime_ns"]:
                        parent_src_untouched = False
                    if parent_source_info.get("before_sha256"):
                        after_sha = stream_sha256(pp_after)
                        facts["parent_vhdx_sha256_after"] = after_sha
                        facts["parent_vhdx_sha256_unchanged"] = bool(after_sha == parent_source_info["before_sha256"] and parent_src_untouched)
                        if after_sha != parent_source_info["before_sha256"]:
                            parent_src_untouched = False
                    else:
                        facts["parent_vhdx_sha256_unchanged"] = parent_src_untouched

            # Step D: release coordination lease LAST before outer local lock __exit__.
            try:
                if lease_token is not None and lease_mgr is not None:
                    lease_release_ok = bool(lease_mgr.release(vm_name, str(cfg["lease_owner"]), lease_token))
                    if not lease_release_ok:
                        lease_error_msg = "lease manager returned False on release (possible token mismatch)"
            except Exception as lrel_exc:
                lease_release_ok = False
                lease_error_msg = f"{type(lrel_exc).__name__}: {str(lrel_exc)[:300]}"

            cleanup_report = {
                "ps_cleanup_ok": ps_clean_ok, "own_vm_still_present": own_still_present,
                "private_ledger_clean_ok": bool(ledger_clean.get("ok")),
                "private_dir_removed": not bool(private_dir and private_dir.exists()),
                "ledger_details": _compact_summary(ledger_clean, 8),
                "parent_vhd_source_untouched": parent_src_untouched,
                "recovery_errors": recovery_errs, "lease_released": lease_release_ok, "lease_error": lease_error_msg,
            }

    own_private_still = bool(private_dir is not None and private_dir.exists())
    cleanup_clean = bool(
        cleanup_report.get("ps_cleanup_ok") and not cleanup_report.get("own_vm_still_present")
        and not own_private_still and lease_release_ok and cleanup_report.get("parent_vhd_source_untouched", True)
    )
    lifecycle_ok = operation_completed and not (cleanup_report.get("recovery_errors") or []) and cleanup_clean

    labels = compute_live_maturity_labels(is_live, lifecycle_ok, scientific_outcome, cleanup_clean, state_mem, facts)

    if cleanup_clean and lifecycle_ok and scientific_outcome in ("ping_no_match_inconclusive_absent_or_wrong_key", "guest_fingerprint_output_unparsed"):
        status = "observed_inconclusive"
        rc_out = 1
    elif cleanup_clean and lifecycle_ok:
        status = "pass"
        rc_out = 0
    else:
        status = "fail"
        rc_out = 1

    receipt_obj: dict[str, Any] = {
        "schema_version": 1, "tool": "ReDisposableLiveLab.py", "tool_version": TOOL_VERSION,
        "status": status, "live_executed": bool(is_live),
        "validation_scope": "live_hyperv_disposable_vm" if is_live else "offline_simulation_real_local_ledger_no_hyperv_calls",
        "vm_name": vm_name, "profile": str(cfg.get("profile")), "elapsed_s": round(time.monotonic() - t0_mono, 3),
        "operation_completed": operation_completed, "primary_error": primary_error,
        "scientific_outcome": scientific_outcome, "cleanup_clean": cleanup_clean,
        "owned_private_dir_still_present": own_private_still, "cleanup_report": cleanup_report,
        "steps": steps, "facts": facts, "guest_stage_records": guest_records[:40],
        "maturity_labels": labels,
    }
    final_receipt = receipt_with_hash(receipt_obj)

    if receipt_out_path is not None:
        rp = Path(receipt_out_path).expanduser().resolve()
        for bp in _resolved_prefixes():
            if is_within(rp, bp):
                raise ToolInputError(f"refusing receipt path under protected root {bp}: {rp}", "receipt_path_protected")
        if private_dir is not None and is_within(rp, private_dir):
            raise ToolInputError("receipt_out_path must be outside owned private dir (survives private cleanup)", "receipt_inside_deleted_private_dir")
        write_json_lf(rp, final_receipt)
        final_receipt["receipt_file_path"] = str(rp)
    elif write_receipt and disk_ever_created:
        rp = wr / f"{vm_name}_run_receipt.json"
        write_json_lf(rp, final_receipt)
        final_receipt["receipt_file_path"] = str(rp)

    # Re-seal hash after receipt_file_path addition so verify-receipt self-hash matches on disk.
    if "receipt_file_path" in final_receipt:
        final_receipt = receipt_with_hash(final_receipt)
        write_json_lf(Path(final_receipt["receipt_file_path"]), final_receipt)
    return rc_out, final_receipt


def _merge_cli_config(ns: argparse.Namespace) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "work_root": ns.work_root,
        "profile": ns.profile,
        "memory_mb": int(ns.memory_mb),
        "cpu_count": int(ns.cpu_count),
        "vhd_mode": ns.vhd_mode,
        "parent_vhdx": ns.parent_vhdx or "",
        "parent_vhdx_sha256": ns.parent_vhdx_sha256 or "",
        "credential_clixml": ns.credential_clixml or "",
        "vmm_driver_artifact": ns.vmm_driver_artifact or "",
        "ping_client_artifact": ns.ping_client_artifact or "",
        "test_sign_cert_cer_artifact": ns.test_sign_cert_cer_artifact or "",
        "allow_guest_testsigning_change": bool(ns.allow_guest_testsigning_change),
        "hyperdbg_zip_artifact": ns.hyperdbg_zip_artifact or "",
        "hyperdbg_expected_zip_sha256": ns.hyperdbg_expected_sha256 or "",
        "service_name": ns.service_name,
        "switch_name": ns.switch_name or "",
        "isolated_no_network": not bool(ns.connect_network),
        "expose_virtualization_extensions": not bool(ns.no_expose_vt),
        "disable_secure_boot": not bool(ns.keep_secure_boot),
        "enable_guest_services": True,
        "allow_guest_driver_load": bool(ns.allow_guest_driver_load),
        "ack_guest_code_integrity_prepared": bool(ns.ack_guest_code_integrity_prepared),
        "min_avail_phys_gb": float(ns.min_avail_phys_gb),
        "min_avail_commit_gb": float(ns.min_avail_commit_gb),
        "min_free_disk_gb": float(ns.min_free_disk_gb),
        "boot_wait_s": int(ns.boot_wait_s),
        "stage_timeout_s": int(ns.stage_timeout_s),
        "lease_ttl_s": int(ns.lease_ttl_s),
        "lease_owner": ns.lease_owner,
    }
    if ns.vm_name:
        raw["vm_name"] = ns.vm_name
    return normalize_run_config(raw)


def _add_run_or_preflight_flags(p: StrictParser, require_work_root: bool = True) -> None:
    p.add_argument("--work-root", required=require_work_root)
    p.add_argument("--vm-name", default=None)
    p.add_argument("--profile", choices=list(VALID_PROFILES), default="lifecycle_only")
    p.add_argument("--vhd-mode", choices=("empty_vhd", "parent_vhdx_copy", "differencing_child"), default="empty_vhd")
    p.add_argument("--parent-vhdx", default=None)
    p.add_argument("--parent-vhdx-sha256", default=None)
    p.add_argument("--credential-clixml", default=None)
    p.add_argument("--vmm-driver-artifact", default=None)
    p.add_argument("--ping-client-artifact", default=None)
    p.add_argument("--test-sign-cert-cer-artifact", default=None)
    p.add_argument("--allow-guest-testsigning-change", action="store_true")
    p.add_argument("--hyperdbg-zip-artifact", default=None)
    p.add_argument("--hyperdbg-expected-sha256", default=None)
    p.add_argument("--service-name", default="MredHvLabSvc")
    p.add_argument("--memory-mb", type=int, default=1024)
    p.add_argument("--cpu-count", type=int, default=1)
    p.add_argument("--switch-name", default=None)
    p.add_argument("--connect-network", action="store_true")
    p.add_argument("--no-expose-vt", action="store_true")
    p.add_argument("--keep-secure-boot", action="store_true")
    p.add_argument("--allow-guest-driver-load", action="store_true")
    p.add_argument("--ack-guest-code-integrity-prepared", action="store_true")
    p.add_argument("--min-avail-phys-gb", type=float, default=2.5)
    p.add_argument("--min-avail-commit-gb", type=float, default=2.5)
    p.add_argument("--min-free-disk-gb", type=float, default=12.0)
    p.add_argument("--boot-wait-s", type=int, default=45)
    p.add_argument("--stage-timeout-s", type=int, default=240)
    p.add_argument("--lease-ttl-s", type=int, default=3600)
    p.add_argument("--lease-owner", default="mini-red-disposable-owner")


def emit_line(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def cmd_capabilities(args: list[str]) -> tuple[int, dict[str, Any]]:
    p = StrictParser(prog="ReDisposableLiveLab.py capabilities")
    p.add_argument("--live-receipt", default=None)
    ns = p.parse_args(args)
    doc: dict[str, Any] = {
        "status": "pass", "tool_version": TOOL_VERSION,
        "capabilities": {
            "offline_simulation_fault_injection_and_ledger_cleanup": "implemented_with_offline_unit_tests",
            "live_isolated_vm_lifecycle_nested_vt_config_and_checkpoint_restore": "supported_live_requires_capacity_preflight_and_explicit_allow_flag",
            "guest_custom_vmm_scm_load_and_headless_ping_profile": "planner_and_orchestration_implemented_live_untested_until_executed_on_disposable_vm_with_os_credentials",
            "hyperdbg_interactive_kernel_debugger_load_and_syscall_trace_profile": "hyperdbg_archive_signature_audit_implemented_full_driver_load_and_syscall_session_remains_untested",
            "source_vhd_live_avhdx_parent_use": "refused_by_policy",
            "immutable_shared_postoobe_parent_differencing_child": "supported_via_vhd_mode_differencing_child_no_parent_copy_child_inside_private_dir_parent_never_attached_full_sha256_verified_before_and_after",
            "protected_coordination_case_or_protected_vm_targeting": "hard_forbidden",
        },
        "profile_prerequisites": {
            "lifecycle_only": "Creates fresh empty .vhdx (or configured parent copy), runs Gen2 VM without OS login requirement for lifecycle/ExposeVT/checkpoint-restore/cleanup proof. Does NOT claim guest Windows OS logon unless heartbeat/boot proves it.",
            "guest_fingerprint_probe": "Requires parent_vhdx static .vhdx + credential_clixml (DPAPI) + PS Direct Guest Service Interface.",
            "custom_vmm": "Requires static parent_vhdx, credential_clixml, built hv.sys artifact, headless ping client .exe built via ReCustomVmmLab, explicit guest code-integrity acknowledgments.",
            "hyperdbg": "Requires static parent_vhdx, credential_clixml, hyperdbg zip archive; default performs verified archive staging + guest signature audit and rollback (kernel debugger session load kept untested without interactive/session setup).",
        },
    }
    if ns.live_receipt:
        lp = Path(ns.live_receipt).expanduser().resolve()
        if not lp.is_file():
            raise ToolInputError(f"--live-receipt not found: {lp}", "live_receipt_missing")
        doc["referenced_live_receipt"] = json.loads(lp.read_text(encoding="utf-8"))
    return 0, doc


def cmd_plan(args: list[str]) -> tuple[int, dict[str, Any]]:
    p = StrictParser(prog="ReDisposableLiveLab.py plan")
    p.add_argument("--vm-name", default=None)
    p.add_argument("--work-root", required=True)
    p.add_argument("--compose-custom-vmm-driver-sha256", default=None)
    ns = p.parse_args(args)
    vn = validate_vm_name(ns.vm_name or default_vm_name())
    wr = validate_work_root_path(ns.work_root)
    cfg = normalize_run_config({"vm_name": vn, "work_root": str(wr)})
    errs = collect_config_errors(cfg)
    plan_doc: dict[str, Any] = {
        "status": "pass" if not errs else "blocked_preflight",
        "maturity_label": "pure_offline_lifecycle_and_guest_command_plan_zero_vm_or_fs_side_effects",
        "vm_name": vn, "lease_resource": f"vm:{vn}", "lease_case_directory_rule": "name must be exactly mini-red-coordination",
        "lifecycle_step_order": LIFECYCLE_STEP_ORDER,
        "host_controller_action_names": [
            "precheck_isolated_vm_absent", "create_vm", "verify_nested_config", "checkpoint_base", "start_vm",
            "boot_probe_no_creds", "guest_ps_direct_ready_probe", "run_guest_script", "upload_host_file_to_guest",
            "download_guest_file_to_host", "collect_offline_crash_dumps",
            "checkpoint_preload", "stop_own_vm_for_restore", "restore_named_snapshot", "cleanup_stop_snapshots_and_remove_vm", "restart_own_vm_graceful", "collect_own_guest_offline_logs",
        ],
        "hard_safety_invariants": [
            "Every Get-VM call is scoped -Name $vmName and object verified by immutable GUID (once known), Notes token or all HDDs inside private dir.",
            "VM network adapters removed before first boot when isolated_no_network=True (New-VM lacks -NoNetworkAdapter).",
            "intended_created_paths persisted before creating/copying large VHD files so partial writes on timeout are cleaned.",
            "If PowerShell times out during New-VM before GUID returns, cleanup adopts ONLY if exact notes or all drives inside private dir match.",
            "Guest exit/marker codes are verified from guest stdout markers (not merely Invoke-Command transport rc=0).",
            "Lease is released in inner finally AFTER VM and private file cleanup, before local work_root VM lock releases.",
        ],
        "config_preflight_errors_for_base_lifecycle": errs,
    }
    if ns.compose_custom_vmm_driver_sha256:
        rc_mod = load_sibling_module("ReCustomVmmLab.py")
        plan_doc["custom_vmm_scm_guest_plan_example"] = rc_mod.plan_guest_scm_hypervisor_flow(
            vn, "MredHvLabSvc", r"C:\mreddisp\lab\hv.sys", r"C:\mreddisp\lab\mred_hv_ping_client.exe",
            str(ns.compose_custom_vmm_driver_sha256),
        )
    return (0 if plan_doc["status"] == "pass" else 1), plan_doc


def cmd_preflight(args: list[str]) -> tuple[int, dict[str, Any]]:
    p = StrictParser(prog="ReDisposableLiveLab.py preflight")
    _add_run_or_preflight_flags(p, require_work_root=True)
    p.add_argument("--check-provider-metadata", action="store_true")
    ns = p.parse_args(args)
    cfg = _merge_cli_config(ns)
    cap = capacity_preflight(cfg)
    provider_info: dict[str, Any] | None = None
    if ns.check_provider_metadata:
        # Static cmdlet module presence only; NO Get-VM or any VM object enumeration.
        code = (
            "$m = Get-Module -ListAvailable -Name Hyper-V | Select-Object -First 1; "
            "$cmdOk = $false; try { $cmdOk = [bool](Get-Command -Name New-VM,Checkpoint-VM,Remove-VM -ErrorAction Stop) } catch { $cmdOk = $false }; "
            "ConvertTo-Json -Compress @{hyperv_module_present=[bool]$m; module_version=$(if($m){[string]$m.Version}else{''}); required_cmdlets_resolvable=$cmdOk}"
        )
        import base64
        enc = base64.b64encode(code.encode("utf-16le")).decode("ascii")
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
            capture_output=True, text=True, timeout=25,
        )
        try:
            provider_info = json.loads(r.stdout.strip().splitlines()[-1])
        except Exception:
            provider_info = {"parse_error": True, "rc": r.returncode}
        if not (provider_info.get("hyperv_module_present") and provider_info.get("required_cmdlets_resolvable")):
            cap["status"] = "blocked_preflight"
            cap["errors"].append("hyperv_powershell_provider_or_cmdlets_not_resolvable")
    cap["provider_metadata_check"] = provider_info
    return (0 if cap["status"] == "pass" else 1), cap


def cmd_run(args: list[str]) -> tuple[int, dict[str, Any]]:
    p = StrictParser(prog="ReDisposableLiveLab.py run")
    _add_run_or_preflight_flags(p, require_work_root=True)
    p.add_argument("--execute-live", action="store_true")
    p.add_argument("--allow-create-and-delete-disposable-vm", action="store_true")
    p.add_argument("--coord-case-dir", default=None)
    p.add_argument("--receipt-out", default=None)
    p.add_argument("--no-write-receipt", action="store_true")
    ns = p.parse_args(args)
    cfg = _merge_cli_config(ns)
    if not ns.execute_live:
        sim = SimulatedHostOps()
        lm = FakeLeaseManager()
        rc, doc = run_lifecycle(cfg, sim, lm, write_receipt=not ns.no_write_receipt, receipt_out_path=ns.receipt_out)
        doc["simulator_summary"] = {"final_simulated_vm_inventory": dict(sim.vms), "lease_table_after_run": dict(lm.leases), "host_actions_count": len(sim.calls)}
        # Reseal hash with appended summary and persist updated receipt if written on disk.
        doc = receipt_with_hash(doc)
        if ns.receipt_out:
            write_json_lf(Path(ns.receipt_out), doc)
        elif not ns.no_write_receipt and doc.get("receipt_file_path"):
            write_json_lf(Path(doc["receipt_file_path"]), doc)
        return rc, doc

    if not ns.allow_create_and_delete_disposable_vm:
        raise ToolInputError("--execute-live also requires explicit --allow-create-and-delete-disposable-vm acknowledgement", "live_ack_flag_required")
    if os.name == "nt" and not ctypes.windll.shell32.IsUserAnAdmin():
        raise ToolInputError("Live Hyper-V VM creation requires elevated Administrator token", "admin_required_for_live_hyperv")

    default_case = Path(__file__).resolve().parent.parent / "cases" / "mini-red-coordination"
    case_dir = Path(ns.coord_case_dir).expanduser().resolve() if ns.coord_case_dir else default_case.resolve()
    lm = ReMemoryLeaseManager(case_dir, allowed_case_root=str(case_dir.parent))
    # Live host ops instance is constructed once private dir exists via factory wrapper:
    private_host_holder: dict[str, RealPowerShellHostOps] = {}

    class _LiveFactory:
        kind = "live_hyperv_powershell_host_controller"

        def run_action(self, action: str, private_dir: Path, timeout_s: float) -> dict[str, Any]:
            inst = private_host_holder.get("h")
            if inst is None:
                inst = RealPowerShellHostOps(private_dir)
                private_host_holder["h"] = inst
            elif inst.private_dir.resolve() != private_dir.resolve():
                raise StageExecutionError("Live host factory bound to a different private directory", action=action)
            return inst.run_action(action, private_dir, timeout_s)

    return run_lifecycle(cfg, _LiveFactory(), lm, write_receipt=not ns.no_write_receipt, receipt_out_path=ns.receipt_out)


def cmd_verify_receipt(args: list[str]) -> tuple[int, dict[str, Any]]:
    p = StrictParser(prog="ReDisposableLiveLab.py verify-receipt")
    p.add_argument("receipt_path")
    ns = p.parse_args(args)
    rp = Path(ns.receipt_path).expanduser().resolve()
    if not rp.is_file():
        raise ToolInputError(f"Receipt file missing: {rp}", "receipt_file_missing")
    doc = json.loads(rp.read_text(encoding="utf-8"))
    res = verify_receipt_doc(doc)
    return (0 if res["status"] == "pass" else 1), res


SUBCOMMANDS: dict[str, tuple[str, Callable[[list[str]], tuple[int, dict[str, Any]]]]] = {
    "capabilities": ("Show supported profiles, preconditions and optional live receipt reference.", cmd_capabilities),
    "plan": ("Emit pure offline lifecycle and host-controller plan (zero filesystem/VM side effects).", cmd_plan),
    "preflight": ("Read-only host memory/commit/disk/config capacity preflight; optional Hyper-V module metadata check (no VM queries).", cmd_preflight),
    "run": ("Run offline simulation by default; live isolated Hyper-V VM only with --execute-live + --allow-create-and-delete-disposable-vm.", cmd_run),
    "verify-receipt": ("Verify receipt self-hash and anti-overclaim semantic invariants.", cmd_verify_receipt),
}


def _self_tests_pure() -> dict[str, Any]:
    checks: list[tuple[str, bool]] = []

    def expect_inp(name: str, fn: Callable[[], Any]) -> None:
        raised = False
        try:
            fn()
        except ToolInputError:
            raised = True
        checks.append((name, raised))

    good_name = "MredDisp-Abcd1234"
    checks.append(("valid_vm_name_accepted", validate_vm_name(good_name) == good_name))
    expect_inp("re_win11_lab_forbidden", lambda: validate_vm_name("RE-Win11-Lab"))
    expect_inp("other_random_vm_prefix_forbidden", lambda: validate_vm_name("SomeOtherVM1"))
    expect_inp("workbench_lab_path_forbidden", lambda: validate_work_root_path(str(Path(__file__).resolve().parents[1] / "lab" / "disposable")))

    base = default_base_config(str(Path(tempfile.gettempdir()) / "mred_uncreated_sim_test_root_9f"), good_name)
    checks.append(("base_lifecycle_cfg_has_no_validation_errors", collect_config_errors(base) == []))
    bad_load = dict(base, profile="custom_vmm")
    checks.append(("custom_vmm_without_ack_flags_and_artifacts_has_config_errors", len(collect_config_errors(bad_load)) >= 3))

    cand_guid = {"name": good_name, "guid": "11111111-1111-1111-1111-111111111111", "notes": "wrong", "drives": []}
    st_guid = {"vm_name": good_name, "vm_guid": cand_guid["guid"], "expected_notes": "MRED_OWNED_DISPOSABLE:x"}
    ok_g, why_g = should_treat_vm_as_ours(cand_guid, st_guid, Path("F:/owned_private"))
    checks.append(("exact_guid_match_accepts", ok_g and why_g == "immutable_guid_match"))
    wrong_g = dict(cand_guid, guid="22222222-2222-2222-2222-222222222222", notes=st_guid["expected_notes"])
    ok_w, _ = should_treat_vm_as_ours(wrong_g, st_guid, Path("F:/owned_private"))
    checks.append(("mismatched_guid_never_bypassed_even_with_matching_notes", not ok_w))

    st_noguid = {"vm_name": good_name, "vm_guid": "", "expected_notes": st_guid["expected_notes"]}
    priv = Path("F:/owned_private")
    ok_n, _ = should_treat_vm_as_ours(dict(cand_guid, guid="abcd", notes=st_noguid["expected_notes"]), st_noguid, priv)
    ok_d, _ = should_treat_vm_as_ours({"name": good_name, "guid": "", "notes": "x", "drives": [str(priv / "child_os.vhdx")]}, st_noguid, priv)
    ok_mix, _ = should_treat_vm_as_ours({"name": good_name, "guid": "", "notes": "x", "drives": [str(priv / "child_os.vhdx"), "F:/outside/other.vhdx"]}, st_noguid, priv)
    checks.append(("preguid_adoption_requires_notes_or_all_private_drives", ok_n and ok_d and not ok_mix))

    ps = render_host_controller_ps1()
    get_vm_lines = [ln for ln in ps.splitlines() if re.search(r"(?<![A-Za-z0-9-])Get-VM(?![A-Za-z-])", ln)]
    checks.append(("all_ps_get_vm_calls_scoped_exact_name", bool(get_vm_lines) and all("-Name $vmName" in ln for ln in get_vm_lines)))
    fields_used = set(re.findall(r"\$st\.([A-Za-z_][A-Za-z0-9_]*)", ps))
    cfg_sample = base
    init_st = build_initial_extra_state(cfg_sample, priv)
    fields_supplied = set(init_st.keys()) | {"vm_name", "ownership_token", "expected_notes", "vm_guid", "private_dir", "base_snapshot", "pre_load_snapshot"}
    checks.append(("ps_referenced_state_fields_all_supplied_by_builder", fields_used.issubset(fields_supplied)))

    lm = FakeLeaseManager()
    tok = lm.acquire(good_name, "tester", 300)
    same_rejected = False
    try:
        lm.acquire(good_name, "other", 300)
    except ToolInputError:
        same_rejected = True
    rel_wrong = lm.release(good_name, "tester", "wrong-token")
    rel_right = lm.release(good_name, "tester", tok)
    checks.append(("fake_lease_conflict_and_token_guard", same_rejected and (not rel_wrong) and rel_right and not lm.leases))

    good_rc, good_doc = run_lifecycle_pure_small_receipt(good_name)
    vg = verify_receipt_doc(good_doc)
    forged = dict(good_doc, live_executed=False)
    forged["maturity_labels"] = dict(forged["maturity_labels"], disposable_vm_hyperv_lifecycle_live="proven")
    forged = receipt_with_hash(forged)
    vf = verify_receipt_doc(forged)
    checks.append(("receipt_self_hash_and_anti_simulation_live_overclaim", good_rc == 0 and vg["status"] == "pass" and vf["status"] == "fail"))

    total = len(checks)
    passed = sum(1 for _, v in checks if v)
    return {
        "status": "pass" if passed == total else "fail", "ok": passed == total,
        "count": total, "passed": passed, "failed": total - passed,
        "checks": [n for n, v in checks if v], "failed_checks": [n for n, v in checks if not v],
    }


def run_lifecycle_pure_small_receipt(vm_name: str) -> tuple[int, dict[str, Any]]:
    """Constructs a purely in-memory synthetic receipt dict to unit-test verifier semantics (no run executed)."""
    doc = receipt_with_hash({
        "schema_version": 1, "status": "pass", "live_executed": False,
        "cleanup_clean": True, "owned_private_dir_still_present": False,
        "maturity_labels": {"disposable_vm_hyperv_lifecycle_live": "untested", "disposable_lifecycle_orchestrator_ledger_and_lease_order_verified": "proven"},
    })
    _ = vm_name
    return 0, doc


def _root_help() -> int:
    lines = [
        f"ReDisposableLiveLab.py {TOOL_VERSION} — isolated disposable VM lifecycle, checkpoint recovery and guest staging orchestrator",
        "",
        "Usage: python -B tools/ReDisposableLiveLab.py [--help | --self-test | <subcommand> ...]",
        "",
    ]
    for k in sorted(SUBCOMMANDS):
        lines.append(f"  {k:<20} {SUBCOMMANDS[k][0]}")
    lines += [
        "",
        "Default `run` is an explicit OFFLINE SIMULATION (no Hyper-V calls). Live Hyper-V execution requires ALL of:",
        "  --execute-live --allow-create-and-delete-disposable-vm  plus Administrator elevation, passing capacity preflight,",
        "  and the coordination case directory `mini-red-coordination` (never a protected project case or protected VM).",
        "Guest ring0 custom VMM / HyperDbg execution is NEVER performed on the host.",
    ]
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ("-h", "--help"):
        return _root_help()
    if args and args[0] == "--self-test":
        d = _self_tests_pure()
        emit_line(d)
        return 0 if d["status"] == "pass" else 1
    if not args:
        emit_line({"status": "error", "ok": False, "error_code": "command_required", "subcommands": sorted(SUBCOMMANDS)})
        return 2
    cmd = args[0]
    if cmd not in SUBCOMMANDS:
        emit_line({"status": "error", "ok": False, "error_code": "unknown_subcommand", "command": cmd, "subcommands": sorted(SUBCOMMANDS)})
        return 2
    try:
        rc, doc = SUBCOMMANDS[cmd][1](args[1:])
    except ToolInputError as exc:
        emit_line({"status": "error", "ok": False, "error_code": exc.error_code, "error_type": type(exc).__name__, "message": str(exc)})
        return 2
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        emit_line({"status": "error", "ok": False, "error_code": "input_or_io_error", "error_type": type(exc).__name__, "message": str(exc)[:500]})
        return 2
    emit_line(doc)
    return int(rc)


if __name__ == "__main__":
    raise SystemExit(main())
