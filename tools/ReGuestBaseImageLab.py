#!/usr/bin/env python3
"""Offline Windows guest base VHDX builder from a Windows ISO (stdlib only).

Builds a clean, unattended, test-signing-configured Windows base VHDX on a host using
Windows-native DISM /Apply-Image, bcdboot (/s <efi>: /nofirmwaresync /offline) and explicit
offline bcdedit /store edits. NEVER touches any Hyper-V VM, NEVER touches host UEFI NVRAM,
NEVER edits the host system BCD store, NEVER attaches to an existing disk.

Safety invariants:
  - `plan` and `capabilities` and `--self-test` never write files, mount images or touch disks.
  - `inspect-iso` mounts ONLY the given ISO read-only and always dismounts it in `finally`.
  - `build` requires explicit `--execute-build`, a FRESH non-existing `--work-dir` that this tool
    creates and stamps with an ownership token, and admin rights.
  - Only a VHDX created by this run is ever mounted/partitioned/formatted. Every partition or
    format step re-verifies the target drive letter belongs to our newly mounted DiskNumber
    and that this DiskNumber was absent before Mount-VHD, IsSystem=False, IsBoot=False.
  - bcdboot always uses `/s <efi>: /f UEFI /nofirmwaresync`; bcdedit ALWAYS uses `/store <efiBcd>`.
  - Registry hives are loaded with `reg.exe load HKLM\\<fixed>` and unloaded in `finally` via
    `reg.exe unload` (only `reg.exe` child processes touch hive keys, so no lingering handles).
  - ISO and VHDX mounts are released in `finally` (VHD first, ISO second) and verified detached.
  - Guest password is random per run, passed to Export-Clixml PowerShell ONLY via a child-local
    environment variable (never command line, never stdout/stderr, never PS script files).
    DPAPI-encrypted credential saved as <work_dir>/credential.clixml.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import json
import os
import re
import secrets
import shutil
import string
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable

TOOL_VERSION = "1.0.0"
SCHEMA_VERSION = 1
OWNER_MARKER_NAME = ".mini_red_baseimage_owner.json"
STATE_HIVE_PREFIX = "MRED_BI_SYS_"
SOFTWARE_HIVE_PREFIX = "MRED_BI_SW_"
MAX_OUT_BYTES = 4 * 1024 * 1024

# Explicit non-collision protected prefixes: never place base images/work dirs here.
PROTECTED_PATH_PARTS = [
    "c:\\windows", "c:\\lab", "c:\\program files", "c:\\program files (x86)",
    "c:\\programdata\\microsoft\\windows\\hyper-v",
    str(Path(__file__).resolve().parents[1]).replace("/", "\\").lower(),
]
FORBIDDEN_PATH_CHARS_RE = re.compile(r'["\'&|;`<>%^\x00-\x1f\x7f]')
SAFE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,19}$")
SERVICE_ACCOUNT_FORBIDDEN = {"administrator", "system", "guest", "localsystem", "networkservice"}

Runner = Callable[[list[str], int, dict[str, str] | None], dict[str, Any]]


class ToolInputError(ValueError):
    def __init__(self, message: str, error_code: str = "invalid_input") -> None:
        super().__init__(message)
        self.error_code = error_code


class StageFailure(RuntimeError):
    def __init__(self, message: str, stage: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.stage = stage
        self.details = details or {}


def emit_line(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def stream_sha256(path: Path, chunk_bytes: int = 4 * 1024 * 1024) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_bytes)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def atomic_write_bytes(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + f".tmp_{uuid.uuid4().hex[:8]}")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def write_json_lf(path: Path, obj: dict[str, Any]) -> None:
    raw = (json.dumps(obj, indent=2, ensure_ascii=True, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes(path, raw)


def ps_single_quoted(value: str) -> str:
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ToolInputError("Control characters forbidden in PowerShell literal", "ps_control_char")
    return "'" + value.replace("'", "''") + "'"


def validate_safe_path(raw: str | Path, label: str, must_exist_file: bool = False, must_not_exist: bool = False) -> Path:
    text = str(raw)
    if not text or not text.strip() or text != text.strip():
        raise ToolInputError(f"{label} path empty or leading/trailing whitespace", "invalid_path")
    if FORBIDDEN_PATH_CHARS_RE.search(text):
        raise ToolInputError(f"{label} path contains forbidden metacharacters/quotes/control chars", "path_metachar_forbidden")
    p = Path(text).expanduser()
    if not p.is_absolute():
        raise ToolInputError(f"{label} path must be absolute: {p}", "path_not_absolute")
    rp = p.resolve()
    norm_low = str(rp).replace("/", "\\").lower()
    for bad in PROTECTED_PATH_PARTS:
        if norm_low == bad or norm_low.startswith(bad.rstrip("\\") + "\\"):
            raise ToolInputError(f"{label} path under protected/system prefix {bad}: {rp}", "protected_path_prefix")
    if len(norm_low) > 215:
        raise ToolInputError(f"{label} path too long (>{215} chars): {rp}", "path_too_long")
    if must_exist_file and not rp.is_file():
        raise ToolInputError(f"{label} existing file required: {rp}", "missing_input_file")
    if must_not_exist and (rp.exists() or rp.is_symlink()):
        raise ToolInputError(f"{label} path must not already exist: {rp}", "path_already_exists")
    return rp


def default_runner(argv: list[str], timeout_s: int, env_extra: dict[str, str] | None = None) -> dict[str, Any]:
    t0 = time.monotonic()
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env_extra:
        for k, v in env_extra.items():
            env[k] = v
    try:
        proc = subprocess.run(
            argv, capture_output=True, timeout=float(timeout_s), env=env,
            creationflags=(subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0),
        )
        return {
            "returncode": int(proc.returncode), "timed_out": False,
            "stdout": proc.stdout.decode("utf-8", errors="replace"),
            "stderr": proc.stderr.decode("utf-8", errors="replace"),
            "elapsed_s": round(time.monotonic() - t0, 3),
        }
    except subprocess.TimeoutExpired as exc:
        out_b = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or "").encode("utf-8", errors="replace")
        err_b = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or "").encode("utf-8", errors="replace")
        return {
            "returncode": -1, "timed_out": True,
            "stdout": out_b.decode("utf-8", errors="replace"),
            "stderr": err_b.decode("utf-8", errors="replace"),
            "elapsed_s": round(time.monotonic() - t0, 3),
        }


def run_powershell(runner: Runner, ps_script: str, timeout_s: int, env_extra: dict[str, str] | None = None, stage: str = "powershell") -> dict[str, Any]:
    b64 = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
    res = runner(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", b64], timeout_s, env_extra)
    if res.get("timed_out"):
        raise StageFailure(f"{stage} timed out after {timeout_s}s", stage, {"timed_out": True})
    return res


def host_is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def host_memory_gb() -> dict[str, float]:
    if os.name != "nt":
        return {"available_physical_gb": 0.0, "available_commit_gb": 0.0}
    class MEMSTAT(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
    m = MEMSTAT()
    m.dwLength = ctypes.sizeof(MEMSTAT)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
        return {"available_physical_gb": 0.0, "available_commit_gb": 0.0}
    return {
        "available_physical_gb": round(m.ullAvailPhys / float(1 << 30), 3),
        "available_commit_gb": round(m.ullAvailPageFile / float(1 << 30), 3),
    }


def find_wim_name_in_iso(iso_drive_root: str) -> str:
    root = Path(iso_drive_root)
    for name in ("install.wim", "install.esd"):
        cand = root / "sources" / name
        if cand.is_file():
            return str(cand)
    raise ToolInputError(f"Neither sources\\install.wim nor install.esd found on ISO mount {iso_drive_root}", "wim_not_found")


# ----------------------------- Pure builders -----------------------------

def build_unattend_xml(username: str, password: str, computer_name: str = "MredBaseLab") -> bytes:
    if not SAFE_NAME_RE.match(username) or username.lower() in SERVICE_ACCOUNT_FORBIDDEN:
        raise ToolInputError(f"username must match {SAFE_NAME_RE.pattern} and not be a built-in account", "invalid_username")
    if not password or not (20 <= len(password) <= 64) or any(c not in string.ascii_letters + string.digits for c in password):
        raise ToolInputError("password must be 20..64 ASCII alphanumeric characters", "invalid_password")
    if not re.match(r"^[A-Za-z0-9-]{1,15}$", computer_name):
        raise ToolInputError("computer_name must be 1..15 DNS-safe chars", "invalid_computer_name")
    W = "urn:schemas-microsoft-com:unattend"
    WCM = "http://schemas.microsoft.com/WMIConfig/2002/State"
    ET.register_namespace("", W)
    ET.register_namespace("wcm", WCM)
    root = ET.Element(f"{{{W}}}unattend")

    def sub(parent: ET.Element, tag: str, text: str | None = None, **attrs: str) -> ET.Element:
        e = ET.SubElement(parent, f"{{{W}}}{tag}", {k: v for k, v in attrs.items()})
        if text is not None:
            e.text = text
        return e

    sp = sub(root, "settings", **{"pass": "specialize"})
    cs = sub(sp, "component", name="Microsoft-Windows-Shell-Setup", processorArchitecture="amd64", publicKeyToken="31bf3856ad364e35", language="neutral", versionScope="nonSxS")
    sub(cs, "ComputerName", computer_name)
    sub(cs, "TimeZone", "UTC")

    oo = sub(root, "settings", **{"pass": "oobeSystem"})
    os_comp = sub(oo, "component", name="Microsoft-Windows-Shell-Setup", processorArchitecture="amd64", publicKeyToken="31bf3856ad364e35", language="neutral", versionScope="nonSxS")

    # XSD sequence in Shell-Setup oobeSystem (verified via Microsoft Learn child table + examples):
    # 1) AutoLogon: Password, Enabled, LogonCount, Username
    auto = sub(os_comp, "AutoLogon")
    apw = sub(auto, "Password")
    sub(apw, "Value", password)
    sub(apw, "PlainText", "true")
    sub(auto, "Enabled", "true")
    sub(auto, "LogonCount", "5")
    sub(auto, "Username", username)

    # 2) FirstLogonCommands: SynchronousCommand(CommandLine, Description, Order)
    fl = sub(os_comp, "FirstLogonCommands")
    cmds_clean = [
        ("powercfg.exe -x -standby-timeout-ac 0", "disable_standby_timeout"),
        ("powercfg.exe -x -hibernate-timeout-ac 0", "disable_hibernate_timeout"),
        ("powercfg.exe -x -monitor-timeout-ac 0", "disable_monitor_timeout"),
        ("powershell.exe -NoProfile -ExecutionPolicy Bypass -Command Remove-Item -LiteralPath 'C:\\Windows\\Panther\\unattend.xml','C:\\unattend.xml','C:\\Windows\\Panther\\Unattend\\Unattend.xml' -Force -ErrorAction SilentlyContinue", "delete_cached_unattend"),
    ]
    for order, (line, desc) in enumerate(cmds_clean, start=1):
        sc = ET.SubElement(fl, f"{{{W}}}SynchronousCommand", {f"{{{WCM}}}action": "add"})
        sub(sc, "CommandLine", line)
        sub(sc, "Description", desc)
        sub(sc, "Order", str(order))

    # 3) OOBE: only settings valid in Windows 11 schema (SkipMachineOOBE/SkipUserOOBE removed -> 404 docs).
    oobe = sub(os_comp, "OOBE")
    sub(oobe, "HideEULAPage", "true")
    sub(oobe, "HideOnlineAccountScreens", "true")
    sub(oobe, "HideWirelessSetupInOOBE", "true")
    sub(oobe, "NetworkLocation", "Work")
    sub(oobe, "ProtectYourPC", "3")

    # 4) UserAccounts: LocalAccount(Password, Group, Name)
    ua = sub(os_comp, "UserAccounts")
    lacs = sub(ua, "LocalAccounts")
    lac = ET.SubElement(lacs, f"{{{W}}}LocalAccount", {f"{{{WCM}}}action": "add"})
    pw = sub(lac, "Password")
    sub(pw, "Value", password)
    sub(pw, "PlainText", "true")
    sub(lac, "Group", "Administrators")
    sub(lac, "Name", username)

    raw = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return raw


def parse_unattend_verify(xml_bytes: bytes, expect_username: str) -> dict[str, Any]:
    root = ET.fromstring(xml_bytes)
    ns = {"u": "urn:schemas-microsoft-com:unattend"}
    names = [e.text for e in root.findall(".//u:LocalAccounts/u:LocalAccount/u:Name", ns)]
    autologon_users = [e.text for e in root.findall(".//u:AutoLogon/u:Username", ns)]
    passes = [s.attrib.get("pass") for s in root.findall("u:settings", ns)]
    oobe_vals = {}
    for tag in ("HideEULAPage", "HideOnlineAccountScreens", "HideWirelessSetupInOOBE"):
        vals = [e.text for e in root.findall(f".//u:OOBE/u:{tag}", ns)]
        oobe_vals[tag] = vals
    def _child_names(el: ET.Element | None) -> list[str]:
        return [c.tag.split("}")[-1] for c in list(el)] if el is not None else []
    oo_children = _child_names(root.find("u:settings[@pass='oobeSystem']/u:component", ns))
    auto_order = _child_names(root.find("u:settings[@pass='oobeSystem']/u:component/u:AutoLogon", ns))
    lac_order = _child_names(root.find("u:settings[@pass='oobeSystem']/u:component/u:UserAccounts/u:LocalAccounts/u:LocalAccount", ns))
    sc_order = _child_names(root.find("u:settings[@pass='oobeSystem']/u:component/u:FirstLogonCommands/u:SynchronousCommand", ns))
    forbidden_legacy = bool(root.findall(".//u:SkipMachineOOBE", ns) or root.findall(".//u:SkipUserOOBE", ns))
    wcm_key = "{http://schemas.microsoft.com/WMIConfig/2002/State}action"
    wcm_actions = [el.attrib[wcm_key] for el in root.iter() if wcm_key in el.attrib]
    ok = (
        names == [expect_username]
        and autologon_users == [expect_username]
        and passes == ["specialize", "oobeSystem"]
        and oo_children == ["AutoLogon", "FirstLogonCommands", "OOBE", "UserAccounts"]
        and auto_order == ["Password", "Enabled", "LogonCount", "Username"]
        and lac_order == ["Password", "Group", "Name"]
        and sc_order == ["CommandLine", "Description", "Order"]
        and not forbidden_legacy
        and all(oobe_vals[k] == ["true"] for k in ("HideEULAPage", "HideOnlineAccountScreens", "HideWirelessSetupInOOBE"))
    )
    ok = bool(ok) and len(wcm_actions) >= 2 and all(a == "add" for a in wcm_actions)
    return {"ok": bool(ok), "local_account_names": names, "autologon_usernames": autologon_users, "passes": passes, "oobe_flags": oobe_vals}


def offline_registry_plan() -> list[tuple[str, str, str, str, str, str]]:
    """Tuples of (hive_kind, subkey_suffix, value_name, reg_type, data, description).

    Uses explicit loaded hive roots HKLM\\<hive_name>\\... never real HKLM on host.
    """
    rows = [
        ("sys", r"ControlSet001\Control\DeviceGuard", "EnableVirtualizationBasedSecurity", "REG_DWORD", "0", "Disable guest VBS so guest never claims VMX"),
        ("sys", r"ControlSet001\Control\DeviceGuard", "HypervisorEnforcedCodeIntegrity", "REG_DWORD", "0", "Disable guest HVCI / Memory Integrity"),
        ("sys", r"ControlSet001\Services\WinDefend", "Start", "REG_DWORD", "4", "Disable WinDefend service startup in isolated no-NIC disposable base"),
        ("sys", r"ControlSet001\Services\WdNisSvc", "Start", "REG_DWORD", "4", "Disable WdNisSvc startup"),
        ("sys", r"ControlSet001\Services\WdFilter", "Start", "REG_DWORD", "4", "Disable Defender minifilter boot driver"),
        ("sys", r"ControlSet001\Services\WdNisDrv", "Start", "REG_DWORD", "4", "Disable Defender NIS driver"),
        ("sys", r"ControlSet001\Services\Sense", "Start", "REG_DWORD", "4", "Disable Defender ATP Sense service"),
        ("sys", r"ControlSet001\Services\SecurityHealthService", "Start", "REG_DWORD", "4", "Disable SecurityHealthService startup"),
        ("sys", r"ControlSet001\Services\wuauserv", "Start", "REG_DWORD", "4", "Disable Windows Update auto start in offline guest"),
        ("sys", r"ControlSet001\Control\Session Manager\Power", "HiberbootEnabled", "REG_DWORD", "0", "Disable Fast Startup (hybrid hibernation) so clean cold boots"),
        ("sw", r"Microsoft\Windows\CurrentVersion\OOBE", "BypassNRO", "REG_DWORD", "1", "Bypass network-required OOBE on Windows 11 24H2"),
        ("sw", r"Policies\Microsoft\Windows\DeviceGuard", "EnableVirtualizationBasedSecurity", "REG_DWORD", "0", "Policy VBS off"),
        ("sw", r"Policies\Microsoft\Windows\DeviceGuard", "HypervisorEnforcedCodeIntegrity", "REG_DWORD", "0", "Policy HVCI off"),
        ("sw", r"Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell", "ExecutionPolicy", "REG_SZ", "Bypass", "Unrestricted script execution for PS Direct lab scripts"),
        ("sw", r"Microsoft\Windows\CurrentVersion\Policies\System", "LocalAccountTokenFilterPolicy", "REG_DWORD", "1", "Allow non-RID-500 local admins (mredlab) full admin token over PS Direct without remote UAC filtering"),
    ]
    return rows


def build_offline_bcd_argv(bcd_store_path: str, key: str, value: str) -> list[str]:
    if key not in ("testsigning", "hypervisorlaunchtype"):
        raise ToolInputError(f"bcd key {key} not allowed", "bcd_key_forbidden")
    if key == "testsigning" and value not in ("on", "off"):
        raise ToolInputError("testsigning value must be on or off", "bcd_value_forbidden")
    if key == "hypervisorlaunchtype" and value not in ("off", "auto"):
        raise ToolInputError("hypervisorlaunchtype value must be off or auto", "bcd_value_forbidden")
    if not bcd_store_path.lower().endswith(r"\efi\microsoft\boot\bcd"):
        raise ToolInputError(f"bcd store must point to EFI partition BCD, got {bcd_store_path}", "bcd_store_not_efi")
    return ["bcdedit.exe", "/store", bcd_store_path, "/set", "{default}", key, value]


def build_offline_bcdboot_argv(win_root_with_colon: str, efi_letter: str) -> list[str]:
    if not re.match(r"^[A-Za-z]:$", win_root_with_colon) or not re.match(r"^[A-Za-z]$", efi_letter):
        raise ToolInputError("Invalid drive letter arguments to bcdboot", "bad_drive_letter")
    return ["bcdboot.exe", f"{win_root_with_colon.upper()}\\Windows", "/s", f"{efi_letter.upper()}:", "/f", "UEFI", "/nofirmwaresync", "/l", "en-US"]


# PowerShell templates: NO interpolated user strings; read paths via child env vars only.

PS_INSPECT_ISO = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$iso = $env:MRED_BI_ISO
$attachedBefore = [bool](Get-DiskImage -ImagePath $iso).Attached
$out = @{ ok = $false; iso_was_already_attached = $attachedBefore; images = @(); wim_rel = $null; dismounted = $false; error = $null }
$m = $null
try {
  $m = Mount-DiskImage -ImagePath $iso -PassThru -Access ReadOnly -ErrorAction Stop
  $dl = [string](($m | Get-Volume).DriveLetter)
  if (-not $dl) { throw 'ISO_MOUNT_NO_DRIVE_LETTER' }
  $root = $dl + ':\'
  $wim = Join-Path $root 'sources\install.wim'
  $esd = Join-Path $root 'sources\install.esd'
  if (Test-Path -LiteralPath $wim) { $rel = 'sources\install.wim'; $imgFile = $wim }
  elseif (Test-Path -LiteralPath $esd) { $rel = 'sources\install.esd'; $imgFile = $esd }
  else { throw 'INSTALL_WIM_OR_ESD_MISSING' }
  $out.wim_rel = $rel
  $arr = @()
  foreach ($im in @(Get-WindowsImage -ImagePath $imgFile -ErrorAction Stop)) {
    $arr += @{ index = [int]$im.ImageIndex; name = [string]$im.ImageName; size_gb = [math]::Round($im.ImageSize / 1GB, 2) }
  }
  $out.images = $arr
  $out.ok = $true
} catch {
  $out.error = [string]$_.Exception.Message
} finally {
  if (-not $attachedBefore) {
    try { Dismount-DiskImage -ImagePath $iso -ErrorAction Stop | Out-Null } catch { $out.error = 'DISMOUNT_FAILED:' + [string]$_.Exception.Message; $out.ok = $false }
  }
  $out.dismounted = (-not [bool](Get-DiskImage -ImagePath $iso).Attached)
}
$out | ConvertTo-Json -Depth 5 -Compress
"""

PS_PREPARE_VHD_AND_MOUNT_ISO = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$vhd = $env:MRED_BI_VHD
$iso = $env:MRED_BI_ISO
$sizeBytes = [int64]$env:MRED_BI_VHD_BYTES
$existingNums = @((Get-Disk).Number)
$sysPartArr = @(Get-Partition -DriveLetter ($env:SystemDrive.TrimEnd(':')) -ErrorAction Stop)
$sysDiskNum = [int]$sysPartArr[0].DiskNumber
$out = @{ ok = $false; error = $null; iso_drive = $null; iso_was_already_attached = $false; disk_num = $null; efi_letter = $null; win_letter = $null; sys_disk_num = $sysDiskNum }
$mIso = $null
$mVhd = $null
try {
  if (Test-Path -LiteralPath $vhd) { throw 'VHD_ALREADY_EXISTS_BEFORE_CREATE' }
  $out.iso_was_already_attached = [bool](Get-DiskImage -ImagePath $iso -ErrorAction Stop).Attached
  $mIso = Mount-DiskImage -ImagePath $iso -PassThru -Access ReadOnly -ErrorAction Stop
  $idl = [string](($mIso | Get-Volume).DriveLetter)
  if (-not $idl) { throw 'ISO_NO_DRIVE_LETTER' }
  $out.iso_drive = $idl
  New-VHD -Path $vhd -SizeBytes $sizeBytes -Dynamic -BlockSizeBytes 1MB -ErrorAction Stop | Out-Null
  $mVhd = Mount-VHD -Path $vhd -PassThru -ErrorAction Stop
  Start-Sleep -Seconds 2
  $d = $mVhd | Get-Disk -ErrorAction Stop
  $dn = [int]$d.Number
  if ($existingNums -contains $dn) { throw "DISK_NUMBER_PREEXISTED_MOUNT:$dn" }
  if ($dn -eq $sysDiskNum -or [bool]$d.IsSystem -or [bool]$d.IsBoot) { throw "DISK_NUMBER_SYSTEM_OR_BOOT:$dn" }
  $szDiff = [math]::Abs([int64]$d.Size - $sizeBytes)
  if ($szDiff -gt ($sizeBytes * 0.02)) { throw "DISK_SIZE_MISMATCH:$($d.Size)" }
  Initialize-Disk -Number $dn -PartitionStyle GPT -ErrorAction Stop
  $usedLetters = @{}
  foreach ($v in @(Get-Volume -ErrorAction SilentlyContinue)) { if ($v.DriveLetter) { $usedLetters[([string]$v.DriveLetter).ToUpperInvariant()] = $true } }
  foreach ($pd in @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) { if ($pd.Name) { $usedLetters[([string]$pd.Name).ToUpperInvariant()] = $true } }
  $cands = @('R','S','T','U','V','W','X','Y','Z','P','N','M','L','K')
  $free = @($cands | Where-Object { -not $usedLetters.ContainsKey($_) })
  if ($free.Count -lt 2) { throw 'INSUFFICIENT_FREE_DRIVE_LETTERS' }
  $efiL = $free[0]
  $winL = $free[1]
  $efiSizeBytes = [int64]$env:MRED_BI_EFI_BYTES
  $pEfi = New-Partition -DiskNumber $dn -Size $efiSizeBytes -GptType '{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}' -DriveLetter $efiL -ErrorAction Stop
  $pMsr = New-Partition -DiskNumber $dn -Size 16777216 -GptType '{E3C9E316-0B5C-4DB8-817D-F92DF00215AE}' -ErrorAction Stop
  $pWin = New-Partition -DiskNumber $dn -UseMaximumSize -DriveLetter $winL -ErrorAction Stop
  Start-Sleep -Seconds 1
  $vEfi = Get-Partition -DriveLetter $efiL -ErrorAction Stop
  $vWin = Get-Partition -DriveLetter $winL -ErrorAction Stop
  if ([int]$vEfi.DiskNumber -ne $dn -or [int]$vWin.DiskNumber -ne $dn) { throw 'PARTITION_DISKNUMBER_MISMATCH' }
  $dAfter = Get-Disk -Number $dn -ErrorAction Stop
  if ([bool]$dAfter.IsSystem -or [bool]$dAfter.IsBoot) { throw 'DISK_BECAME_SYSTEM_OR_BOOT' }
  Format-Volume -DriveLetter $efiL -FileSystem FAT32 -NewFileSystemLabel 'EFI' -AllocationUnitSize 4096 -Confirm:$false -Force -ErrorAction Stop | Out-Null
  Format-Volume -DriveLetter $winL -FileSystem NTFS -NewFileSystemLabel 'Windows' -AllocationUnitSize 4096 -Confirm:$false -Force -ErrorAction Stop | Out-Null
  $out.disk_num = $dn
  $out.efi_letter = $efiL
  $out.win_letter = $winL
  $out.ok = $true
} catch {
  $out.error = [string]$_.Exception.Message
}
$out | ConvertTo-Json -Depth 5 -Compress
"""

PS_VERIFY_LETTERS_AND_CHECK_WIM = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$dn = [int]$env:MRED_BI_DISK_NUM
$efiL = $env:MRED_BI_EFI_LETTER
$winL = $env:MRED_BI_WIN_LETTER
$isoRoot = $env:MRED_BI_ISO_ROOT
$idx = [int]$env:MRED_BI_INDEX
$out = @{ ok = $false; error = $null; wim_path = $null; image_name = $null }
try {
  $d = Get-Disk -Number $dn -ErrorAction Stop
  if ([bool]$d.IsSystem -or [bool]$d.IsBoot) { throw 'DISK_IS_SYSTEM_OR_BOOT' }
  foreach ($L in @($efiL, $winL)) {
    $ps = @(Get-Partition -DriveLetter $L -ErrorAction Stop)
    if ($ps.Count -ne 1 -or [int]$ps[0].DiskNumber -ne $dn) { throw "LETTER_NOT_ON_EXPECTED_DISK:$L" }
  }
  $rel = $env:MRED_BI_WIM_REL
  $wimPath = Join-Path ($isoRoot.TrimEnd('\') + '\') $rel
  if (-not (Test-Path -LiteralPath $wimPath)) { throw 'WIM_FILE_NOT_ON_MOUNTED_ISO' }
  $imgs = @(Get-WindowsImage -ImagePath $wimPath -ErrorAction Stop)
  $chosen = @($imgs | Where-Object { [int]$_.ImageIndex -eq $idx })
  if ($chosen.Count -ne 1) { throw "IMAGE_INDEX_NOT_UNIQUE:$idx" }
  $expName = $env:MRED_BI_EXPECT_NAME
  if ($expName -and [string]$chosen[0].ImageName -cne $expName) { throw ('IMAGE_NAME_MISMATCH:' + [string]$chosen[0].ImageName) }
  $out.wim_path = $wimPath
  $out.image_name = [string]$chosen[0].ImageName
  $out.ok = $true
} catch {
  $out.error = [string]$_.Exception.Message
}
$out | ConvertTo-Json -Depth 5 -Compress
"""

PS_POST_APPLY_CHECK_AND_UNATTEND = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$dn = [int]$env:MRED_BI_DISK_NUM
$efiL = $env:MRED_BI_EFI_LETTER
$winL = $env:MRED_BI_WIN_LETTER
$unattendText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:MRED_BI_UNATTEND_B64))
$out = @{ ok = $false; error = $null; unattend_paths = @() }
try {
  $d = Get-Disk -Number $dn -ErrorAction Stop
  if ([bool]$d.IsSystem -or [bool]$d.IsBoot) { throw 'DISK_IS_SYSTEM_OR_BOOT' }
  foreach ($L in @($efiL, $winL)) {
    $ps = @(Get-Partition -DriveLetter $L -ErrorAction Stop)
    if ($ps.Count -ne 1 -or [int]$ps[0].DiskNumber -ne $dn) { throw "LETTER_NOT_ON_EXPECTED_DISK:$L" }
  }
  $winRoot = $winL + ':\'
  $ntos = Join-Path $winRoot 'Windows\System32\ntoskrnl.exe'
  if (-not (Test-Path -LiteralPath $ntos)) { throw 'APPLY_DID_NOT_PRODUCE_NTOSKRNL' }
  $ntSize = (Get-Item -LiteralPath $ntos).Length
  if ($ntSize -lt 5MB) { throw 'NTOSKRNL_SUSPICIOUS_SIZE' }
  $panther = Join-Path $winRoot 'Windows\Panther'
  [void][IO.Directory]::CreateDirectory($panther)
  $p1 = Join-Path $panther 'unattend.xml'
  [IO.File]::WriteAllText($p1, $unattendText, (New-Object System.Text.UTF8Encoding($false)))
  $p2 = Join-Path $winRoot 'unattend.xml'
  [IO.File]::WriteAllText($p2, $unattendText, (New-Object System.Text.UTF8Encoding($false)))
  $out.unattend_paths = @($p1, $p2)
  $out.ntoskrnl_bytes = $ntSize
  $out.ok = $true
} catch {
  $out.error = [string]$_.Exception.Message
}
$out | ConvertTo-Json -Depth 5 -Compress
"""

PS_EXPORT_DPAPI_CLIXML = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$u = $env:MRED_BI_USERNAME
$pwPlain = $env:MRED_BI_PLAIN_PW
$outPath = $env:MRED_BI_CRED_OUT
$out = @{ ok = $false; error = $null; bytes = 0 }
try {
  $ss = ConvertTo-SecureString -String $pwPlain -AsPlainText -Force
  $cred = New-Object System.Management.Automation.PSCredential($u, $ss)
  Export-Clixml -InputObject $cred -LiteralPath $outPath -Force -ErrorAction Stop
  $b = (Get-Item -LiteralPath $outPath -ErrorAction Stop).Length
  if ($b -lt 100) { throw 'CLIXML_TOO_SMALL' }
  $out.ok = $true
  $out.bytes = $b
} catch {
  $out.error = [string]$_.Exception.Message
} finally {
  Remove-Variable pwPlain -ErrorAction SilentlyContinue
}
$out | ConvertTo-Json -Depth 3 -Compress
"""

PS_CLEANUP_DISMOUNT = r"""
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$vhd = $env:MRED_BI_VHD
$iso = $env:MRED_BI_ISO
$sysHive = $env:MRED_BI_SYS_HIVE
$swHive = $env:MRED_BI_SW_HIVE
$out = @{ sys_unload_rc = $null; sw_unload_rc = $null; vhd_dismounted = $true; iso_dismounted = $true; errors = @() }
if ($swHive) {
  & reg.exe unload ("HKLM\" + $swHive) | Out-Null
  $out.sw_unload_rc = $LASTEXITCODE
}
if ($sysHive) {
  & reg.exe unload ("HKLM\" + $sysHive) | Out-Null
  $out.sys_unload_rc = $LASTEXITCODE
}
try {
  $gv = Get-VHD -Path $vhd -ErrorAction SilentlyContinue
  if ($null -ne $gv -and [bool]$gv.Attached) {
    Dismount-VHD -Path $vhd -Confirm:$false -ErrorAction Stop
    for ($i = 0; $i -lt 20; $i++) {
      $gc = Get-VHD -Path $vhd -ErrorAction SilentlyContinue
      if ($null -eq $gc -or -not [bool]$gc.Attached) { break }
      Start-Sleep -Milliseconds 500
    }
  }
} catch { $out.errors += ('vhd_dismount:' + [string]$_.Exception.Message) }
try {
  $gi = Get-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue
  if ($null -ne $gi -and [bool]$gi.Attached -and -not ([Environment]::GetEnvironmentVariable('MRED_BI_ISO_PREATTACHED') -eq '1')) {
    Dismount-DiskImage -ImagePath $iso -ErrorAction Stop | Out-Null
    for ($j = 0; $j -lt 10; $j++) {
      $giPoll = Get-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue
      if ($null -eq $giPoll -or -not [bool]$giPoll.Attached) { break }
      Start-Sleep -Milliseconds 500
    }
  }
} catch { $out.errors += ('iso_dismount:' + [string]$_.Exception.Message) }
$gv2 = Get-VHD -Path $vhd -ErrorAction SilentlyContinue
$out.vhd_dismounted = ($null -eq $gv2 -or -not [bool]$gv2.Attached)
$gi2 = Get-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue
$out.iso_dismounted = ($null -eq $gi2 -or -not [bool]$gi2.Attached) -or [bool]([Environment]::GetEnvironmentVariable('MRED_BI_ISO_PREATTACHED') -eq '1')
$out.ok = ([bool]$out.vhd_dismounted -and [bool]$out.iso_dismounted)
$out | ConvertTo-Json -Depth 4 -Compress
"""


def parse_ps_json(stdout_text: str, stderr_text: str = "") -> dict[str, Any]:
    whole = (stdout_text or "").strip()
    if whole.startswith("{") and whole.endswith("}"):
        try:
            obj = json.loads(whole)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    lines = [ln.strip() for ln in (stdout_text or "").splitlines() if ln.strip()]
    for ln in reversed(lines):
        if ln.startswith("{") and ln.endswith("}"):
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                continue
    raise StageFailure("PowerShell stage did not emit one JSON object on stdout", "ps_json_parse", {
        "stdout_tail": (stdout_text or "")[-600:], "stderr_tail": (stderr_text or "")[-600:],
    })


def gen_random_password(length: int) -> str:
    if isinstance(length, bool) or not (20 <= int(length) <= 64):
        raise ToolInputError("password_length must be int in [20..64]", "password_length_bounds")
    alphabet = string.ascii_letters + string.digits
    # Guarantee mix of upper, lower, digit without symbolic characters:
    while True:
        s = "".join(secrets.choice(alphabet) for _ in range(int(length)))
        if any(c.islower() for c in s) and any(c.isupper() for c in s) and any(c.isdigit() for c in s):
            return s


def apply_offline_registry_to_windows_volume(runner: Runner, win_letter: str) -> dict[str, Any]:
    """Load offline SYSTEM/SOFTWARE hives via reg.exe children, apply hardening rows, unload hives in finally.

    Accepts either 'S' or 'S:' and always normalizes to 'S:\\Windows\\...' with an explicit drive colon.
    """
    letter = str(win_letter).strip().upper().rstrip(":")
    if not re.fullmatch(r"[A-Z]", letter):
        raise ToolInputError(f"win_letter must be a single drive letter A-Z: {win_letter!r}", "bad_drive_letter")
    sys_path = f"{letter}:\\Windows\\System32\\config\\SYSTEM"
    sw_path = f"{letter}:\\Windows\\System32\\config\\SOFTWARE"
    sys_hive = STATE_HIVE_PREFIX + uuid.uuid4().hex[:10]
    sw_hive = SOFTWARE_HIVE_PREFIX + uuid.uuid4().hex[:10]
    loaded: list[str] = []
    unload_notes: list[dict[str, Any]] = []
    body_error: Exception | None = None
    applied = 0
    try:
        for hive, file_path in ((sys_hive, sys_path), (sw_hive, sw_path)):
            lres = runner(["reg.exe", "load", f"HKLM\\{hive}", file_path], 90, None)
            if lres.get("timed_out") or int(lres.get("returncode", -1)) != 0:
                raise StageFailure(f"reg load failed for {file_path}", "reg_load_offline_hive", {
                    "hive": hive, "path": file_path, "returncode": lres.get("returncode"),
                    "stderr": (lres.get("stderr") or "")[-400:],
                })
            loaded.append(hive)
        for kind, subkey, vname, rtype, data, desc in offline_registry_plan():
            root_h = sys_hive if kind == "sys" else sw_hive
            key_path = f"HKLM\\{root_h}\\{subkey}"
            ra = runner(["reg.exe", "add", key_path, "/v", vname, "/t", rtype, "/d", data, "/f"], 60, None)
            if ra.get("timed_out") or int(ra.get("returncode", -1)) != 0:
                raise StageFailure(f"reg add failed for {subkey}\\{vname}", "reg_add_offline", {
                    "key_path": key_path, "returncode": ra.get("returncode"),
                })
            applied += 1
    except Exception as exc:
        body_error = exc
    finally:
        for hive in reversed(loaded):
            ur = runner(["reg.exe", "unload", f"HKLM\\{hive}"], 60, None)
            unload_notes.append({"hive": hive, "returncode": ur.get("returncode"), "stderr_tail": (ur.get("stderr") or "")[-200:]})
    failed_unloads = [u for u in unload_notes if int(u.get("returncode", -1)) != 0]
    if body_error is not None:
        raise StageFailure(
            f"Offline registry edit failed: {body_error}; hives_unload_failures={len(failed_unloads)}",
            str(getattr(body_error, "stage", "offline_registry")),
            {"cause": str(body_error)[:400], "unload_notes": unload_notes},
        )
    if failed_unloads:
        raise StageFailure("One or more offline registry hives failed clean unload", "reg_unload_offline", {"unload_notes": unload_notes})
    return {"applied_values": applied, "hives_loaded": len(loaded), "hives_unloaded_cleanly": True, "sys_image_path": sys_path, "unload_notes": unload_notes}


def build_plan(cfg: dict[str, Any]) -> dict[str, Any]:
    iso = validate_safe_path(cfg["iso"], "iso", must_exist_file=True)
    if iso.suffix.lower() != ".iso":
        raise ToolInputError("iso path must end in .iso", "iso_suffix")
    work = validate_safe_path(cfg["work_dir"], "work_dir", must_not_exist=True)
    if not work.parent.is_dir():
        raise ToolInputError(f"work_dir parent directory must already exist: {work.parent}", "work_dir_parent_missing")
    vhd = validate_safe_path(cfg.get("out_vhdx") or str(work / "mred_base.vhdx"), "out_vhdx", must_not_exist=True)
    if vhd == work or not str(vhd).lower().startswith(str(work).lower().rstrip("\\") + "\\"):
        raise ToolInputError("out_vhdx must be inside --work-dir so ownership cleanup can track it", "vhd_not_under_work_dir")
    idx = cfg.get("index")
    if isinstance(idx, bool) or not isinstance(idx, int) or not (1 <= idx <= 99):
        raise ToolInputError("index must be int in [1..99]", "index_bounds")
    vhd_size_gb = cfg.get("vhd_size_gb", 64)
    if isinstance(vhd_size_gb, bool) or not isinstance(vhd_size_gb, int) or not (32 <= vhd_size_gb <= 256):
        raise ToolInputError("vhd_size_gb must be int in [32..256]", "vhd_size_bounds")
    min_free_gb = float(cfg.get("min_free_disk_gb", 45.0))
    if min_free_gb < 20.0 or min_free_gb > 512.0:
        raise ToolInputError("min_free_disk_gb must be in [20..512]", "min_free_bounds")
    username = str(cfg.get("username") or "mredlab")
    if not SAFE_NAME_RE.match(username) or username.lower() in SERVICE_ACCOUNT_FORBIDDEN:
        raise ToolInputError(f"username must match {SAFE_NAME_RE.pattern} and not be a reserved name", "invalid_username")
    cname = str(cfg.get("computer_name") or "MredBaseLab")
    if not re.match(r"^[A-Za-z0-9-]{1,15}$", cname):
        raise ToolInputError("computer_name must be 1..15 DNS chars", "invalid_computer_name")
    testsigning = bool(cfg.get("testsigning", True))
    return {
        "iso": str(iso), "work_dir": str(work), "out_vhdx": str(vhd), "index": idx,
        "expect_image_name": cfg.get("expect_image_name") or None,
        "vhd_size_gb": vhd_size_gb, "vhd_size_bytes": int(vhd_size_gb) * (1 << 30),
        "efi_size_mb": int(cfg.get("efi_size_mb", 512)), "username": username,
        "computer_name": cname, "testsigning": testsigning,
        "hypervisorlaunchtype": "off",
        "credential_clixml_path": str(work / "credential.clixml"),
        "manifest_path": str(work / "base_image_manifest.json"),
        "min_free_disk_gb": min_free_gb,
        "bcdboot_policy": "bcdboot.exe <win>:\\Windows /s <efi>: /f UEFI /nofirmwaresync /l en-US (host UEFI NVRAM untouched)",
        "bcdedit_policy": f"bcdedit.exe /store <efi>:\\EFI\\Microsoft\\Boot\\BCD /set {{default}} ... (host system BCD untouched; testsigning={'on' if testsigning else 'off'}, hypervisorlaunchtype=off)",
        "non_collision_policy": "Never touches Hyper-V VMs, never opens pre-existing disks/VHDXs; mounts only new VHDX created in this run; IsSystem/IsBoot/known-pre-mount DiskNumber guards before every disk op.",
    }


def run_inspect_iso(iso_raw: str, runner: Runner = default_runner) -> tuple[int, dict[str, Any]]:
    iso = validate_safe_path(iso_raw, "iso", must_exist_file=True)
    if iso.suffix.lower() != ".iso":
        raise ToolInputError("inspect-iso requires .iso file", "iso_suffix")
    res = run_powershell(runner, PS_INSPECT_ISO, 120, {"MRED_BI_ISO": str(iso)}, stage="inspect_iso_mount_query")
    obj = parse_ps_json(res.get("stdout", ""), res.get("stderr", ""))
    return (0 if obj.get("ok") and obj.get("dismounted") else 1), {
        "status": "pass" if obj.get("ok") and obj.get("dismounted") else "fail",
        "subcommand": "inspect-iso", "iso": str(iso), "live_host_iso_readonly_mount": True,
        "result": obj, "maturity_labels": {"iso_readonly_mount_and_wim_index_query": "proven" if obj.get("ok") and obj.get("dismounted") else "model_failure"},
    }


def execute_build(cfg: dict[str, Any], runner: Runner = default_runner) -> tuple[int, dict[str, Any]]:
    """Execute offline VHDX creation. Requires cfg['execute_build'] is True. Reversible, self-cleaning mounts."""
    if cfg.get("execute_build") is not True:
        raise ToolInputError("build requires explicit execute_build=True / --execute-build (refusing implicit mount/apply)", "execute_build_flag_required")
    plan = build_plan(cfg)
    errors: list[str] = []
    if not host_is_admin():
        errors.append("admin_required_for_mount_vhd_dism_apply")
    free_gb = 0.0
    try:
        usage = shutil.disk_usage(str(Path(plan["work_dir"]).anchor or "C:\\"))
        free_gb = round(usage.free / float(1 << 30), 3)
    except Exception as exc:
        errors.append(f"disk_usage_probe_failed:{exc}")
    if free_gb < float(plan["min_free_disk_gb"]):
        errors.append(f"free_disk_gb {free_gb} < required {plan['min_free_disk_gb']}")
    mem = host_memory_gb()
    if mem["available_commit_gb"] < 3.5 or mem["available_physical_gb"] < 3.0:
        errors.append(f"insufficient_host_memory availCommit={mem['available_commit_gb']}GB availPhys={mem['available_physical_gb']}GB (<3.5/3.0GB floors)")
    if errors:
        return 1, {
            "schema_version": SCHEMA_VERSION, "tool": "ReGuestBaseImageLab.py", "status": "blocked_preflight",
            "live_host_executed": False, "errors": errors, "memory_gb": mem, "disk_free_gb": free_gb,
            "maturity_labels": {"offline_vhdx_dism_build": "untested"},
        }

    work = Path(plan["work_dir"])
    vhd = Path(plan["out_vhdx"])
    owner_token = uuid.uuid4().hex
    steps: list[dict[str, Any]] = []
    primary_error: dict[str, Any] | None = None
    password = gen_random_password(28)
    pw_for_ps = password  # held only in process memory; passed to PS via child env dict copy only

    # Create fresh owned work_dir with exclusive mkdir (no exist_ok) + owner marker BEFORE any mounts:
    work.mkdir(parents=False, exist_ok=False)
    atomic_write_bytes(work / OWNER_MARKER_NAME, (json.dumps({"ownership_token": owner_token, "tool": "ReGuestBaseImageLab.py", "pid": os.getpid()}) + "\n").encode("utf-8"))

    st: dict[str, Any] = {
        "iso_drive": None, "efi_letter": None, "win_letter": None, "disk_num": None,
        "sys_hive": None, "sw_hive": None, "iso_preattached": False, "cleanup": None,
    }

    def run_step(name: str, fn: Callable[[], Any]) -> Any:
        t0 = time.monotonic()
        row: dict[str, Any] = {"step": name, "status": "running"}
        steps.append(row)
        try:
            out = fn()
            row["status"] = "pass"
            row["elapsed_s"] = round(time.monotonic() - t0, 3)
            if isinstance(out, dict):
                row["summary"] = {k: v for k, v in out.items() if k in ("returncode", "ok", "elapsed_s", "image_name", "bytes")}
            return out
        except Exception as exc:
            row["status"] = "fail"
            row["elapsed_s"] = round(time.monotonic() - t0, 3)
            row["error"] = f"{type(exc).__name__}: {str(exc)[:400]}"
            raise

    def step_mount_and_partition() -> dict[str, Any]:
        env = {
            "MRED_BI_VHD": str(vhd), "MRED_BI_ISO": str(plan["iso"]),
            "MRED_BI_VHD_BYTES": str(plan["vhd_size_bytes"]),
            "MRED_BI_EFI_BYTES": str(int(plan["efi_size_mb"]) * 1024 * 1024),
        }
        res = run_powershell(runner, PS_PREPARE_VHD_AND_MOUNT_ISO, 300, env, "create_mount_partition_format_vhd")
        obj = parse_ps_json(res.get("stdout", ""), res.get("stderr", ""))
        if not obj.get("ok") or not obj.get("efi_letter") or not obj.get("win_letter") or obj.get("disk_num") is None:
            raise StageFailure("VHD mount/partition/format failed", "create_mount_partition_format_vhd", {"detail": obj})
        st["iso_drive"] = str(obj["iso_drive"]).upper()
        st["efi_letter"] = str(obj["efi_letter"]).upper()
        st["win_letter"] = str(obj["win_letter"]).upper()
        st["disk_num"] = int(obj["disk_num"])
        st["iso_preattached"] = bool(obj.get("iso_was_already_attached"))
        return obj

    def step_verify_wim_and_apply() -> dict[str, Any]:
        wim_env = {
            "MRED_BI_DISK_NUM": str(st["disk_num"]), "MRED_BI_EFI_LETTER": str(st["efi_letter"]),
            "MRED_BI_WIN_LETTER": str(st["win_letter"]), "MRED_BI_ISO_ROOT": str(st["iso_drive"]) + ":\\",
            "MRED_BI_INDEX": str(plan["index"]), "MRED_BI_EXPECT_NAME": str(plan.get("expect_image_name") or ""),
        }
        res_pre = run_powershell(
            runner,
            PS_PREPARE_ISO_WIM_REL_ONLY,
            120,
            {"MRED_BI_ISO": str(plan["iso"]), "MRED_BI_DISK_NUM": str(st["disk_num"])},
            "resolve_iso_wim_rel",
        )
        rel_obj = parse_ps_json(res_pre.get("stdout", ""), res_pre.get("stderr", ""))
        if not rel_obj.get("ok"):
            raise StageFailure("Could not resolve install.wim/esd on mounted ISO", "resolve_iso_wim_rel", {"detail": rel_obj})
        wim_env["MRED_BI_WIM_REL"] = rel_obj["wim_rel"]
        wim_env["MRED_BI_ISO_ROOT"] = str(rel_obj["iso_drive"]) + ":\\"
        wim_res = run_powershell(runner, PS_VERIFY_LETTERS_AND_CHECK_WIM, 180, wim_env, "verify_letters_and_image_index")
        v_obj = parse_ps_json(wim_res.get("stdout", ""), wim_res.get("stderr", ""))
        if not v_obj.get("ok"):
            raise StageFailure("Letter-to-disk or image-index verification failed before Apply-Image", "verify_letters_and_image_index", {"detail": v_obj})
        win_root = str(st["win_letter"]) + ":"
        argv = ["dism.exe", "/English", "/Apply-Image", f"/ImageFile:{v_obj['wim_path']}", f"/Index:{plan['index']}", f"/ApplyDir:{win_root}\\", "/CheckIntegrity"]
        dres = runner(argv, 1500, None)
        if dres.get("timed_out") or int(dres.get("returncode", -1)) != 0:
            raise StageFailure("DISM Apply-Image failed", "dism_apply_image", {
                "returncode": dres.get("returncode"), "timed_out": dres.get("timed_out"),
                "stdout_tail": (dres.get("stdout") or "")[-800:], "stderr_tail": (dres.get("stderr") or "")[-800:],
            })
        return {"image_name": v_obj["image_name"], "wim_path": v_obj["wim_path"], "dism_elapsed_s": dres.get("elapsed_s"), "returncode": dres.get("returncode")}

    def step_post_apply_and_bcd() -> dict[str, Any]:
        unattend_bytes = build_unattend_xml(plan["username"], password, plan["computer_name"])
        uv = parse_unattend_verify(unattend_bytes, plan["username"])
        if not uv["ok"]:
            raise StageFailure("Generated unattend XML failed self-parse verification", "unattend_self_verify")
        import base64 as _b64
        env = {
            "MRED_BI_DISK_NUM": str(st["disk_num"]), "MRED_BI_EFI_LETTER": str(st["efi_letter"]),
            "MRED_BI_WIN_LETTER": str(st["win_letter"]), "MRED_BI_UNATTEND_B64": _b64.b64encode(unattend_bytes).decode("ascii"),
        }
        res = run_powershell(runner, PS_POST_APPLY_CHECK_AND_UNATTEND, 120, env, "post_apply_and_unattend_write")
        obj = parse_ps_json(res.get("stdout", ""), res.get("stderr", ""))
        if not obj.get("ok"):
            raise StageFailure("Post-apply ntoskrnl check or unattend write failed", "post_apply_and_unattend_write", {"detail": obj})

        bcd_argv = build_offline_bcdboot_argv(str(st["win_letter"]).upper() + ":", str(st["efi_letter"]).upper())
        bres = runner(bcd_argv, 120, None)
        if bres.get("timed_out") or int(bres.get("returncode", -1)) != 0:
            raise StageFailure("bcdboot failed", "bcdboot", {"returncode": bres.get("returncode"), "stderr_tail": (bres.get("stderr") or "")[-600:], "stdout_tail": (bres.get("stdout") or "")[-600:]})

        bcd_store = f"{str(st['efi_letter']).upper()}:\\EFI\\Microsoft\\Boot\\BCD"
        for key, val in (("testsigning", "on" if plan["testsigning"] else "off"), ("hypervisorlaunchtype", "off")):
            bav = build_offline_bcd_argv(bcd_store, key, val)
            br = runner(bav, 60, None)
            if br.get("timed_out") or int(br.get("returncode", -1)) != 0:
                raise StageFailure(f"bcdedit /store /set {key} {val} failed", "offline_bcd_set", {"returncode": br.get("returncode"), "stderr_tail": (br.get("stderr") or "")[-400:]})
        enum_r = runner(["bcdedit.exe", "/store", bcd_store, "/enum", "{default}"], 60, None)
        enum_txt = (enum_r.get("stdout") or "")
        ts_expected = "Yes" if plan["testsigning"] else "No"
        ts_ok = bool(re.search(rf"(?im)testsigning\s+{ts_expected}\b", enum_txt)) if plan["testsigning"] else (not re.search(r"(?im)testsigning\s+Yes\b", enum_txt))
        hvlaunch_ok = bool(re.search(r"(?im)hypervisorlaunchtype\s+Off\b", enum_txt))
        if int(enum_r.get("returncode", -1)) != 0 or not ts_ok or not hvlaunch_ok:
            raise StageFailure("Offline BCD verification failed", "offline_bcd_verify", {"ts_ok": ts_ok, "hvlaunch_ok": hvlaunch_ok, "enum_tail": enum_txt[-800:]})
        return {"bcd_store": bcd_store, "testsigning_verified": ts_ok, "hypervisorlaunchtype_off_verified": hvlaunch_ok, "bcdboot_argv": bcd_argv, "ntoskrnl_bytes": obj.get("ntoskrnl_bytes")}

    def step_offline_registry() -> dict[str, Any]:
        out = apply_offline_registry_to_windows_volume(runner, str(st["win_letter"]))
        st["sys_hive"] = None
        st["sw_hive"] = None
        return out

    def step_clixml_and_dismount() -> dict[str, Any]:
        cred_path = str(work / "credential.clixml")
        # Ensure cleanup runs dismount FIRST before writing manifest? Credential export independent of mounts:
        res = run_powershell(runner, PS_EXPORT_DPAPI_CLIXML, 60, {
            "MRED_BI_USERNAME": plan["username"], "MRED_BI_PLAIN_PW": pw_for_ps, "MRED_BI_CRED_OUT": cred_path,
        }, "export_dpapi_credential_clixml")
        obj = parse_ps_json(res.get("stdout", ""), res.get("stderr", ""))
        if not obj.get("ok"):
            raise StageFailure("DPAPI credential Export-Clixml failed", "export_dpapi_clixml", {"detail": obj})
        return {"credential_clixml_path": cred_path, "clixml_bytes": obj["bytes"]}

    def cleanup_mounts_and_hives() -> dict[str, Any]:
        env = {
            "MRED_BI_VHD": str(vhd), "MRED_BI_ISO": str(plan["iso"]),
            "MRED_BI_SYS_HIVE": str(st.get("sys_hive") or ""), "MRED_BI_SW_HIVE": str(st.get("sw_hive") or ""),
            "MRED_BI_ISO_PREATTACHED": "1" if st.get("iso_preattached") else "0",
        }
        res = run_powershell(runner, PS_CLEANUP_DISMOUNT, 180, env, "finally_dismount_vhd_iso_and_unload_hives")
        obj = parse_ps_json(res.get("stdout", ""), res.get("stderr", ""))
        st["sys_hive"] = None
        st["sw_hive"] = None
        st["cleanup"] = obj
        return obj

    res_rc = 1
    res_doc: dict[str, Any] = {}
    cleanup_ran_pre_hash = False
    manifest_written = False
    try:
        run_step("mount_iso_create_and_partition_vhdx", step_mount_and_partition)
        run_step("verify_image_index_and_dism_apply_image", step_verify_wim_and_apply)
        run_step("post_apply_verify_unattend_bcdboot_offline_bcd", step_post_apply_and_bcd)
        run_step("offline_registry_hives_and_unload", step_offline_registry)
        run_step("export_dpapi_credential_clixml", step_clixml_and_dismount)
        # Clean unmount before hashing so manifest hash reflects final cleanly-dismounted VHDX bytes.
        run_step("dismount_before_final_hash", cleanup_mounts_and_hives)
        cleanup_ran_pre_hash = True
        c_pre = st.get("cleanup") or {}
        if not c_pre.get("vhd_dismounted") or not c_pre.get("iso_dismounted"):
            raise StageFailure("VHDX or ISO still attached after pre-hash dismount", "dismount_before_final_hash", {"cleanup": c_pre})

        def _final_vhd_hash() -> dict[str, Any]:
            sha = stream_sha256(vhd)
            return {"vhdx_bytes": vhd.stat().st_size, "vhdx_sha256": sha, "image_name": next((str(s.get("summary", {}).get("image_name")) for s in steps if s.get("step") == "verify_image_index_and_dism_apply_image" and s.get("summary", {}).get("image_name")), plan["expect_image_name"] or f"index:{plan['index']}")}
        fsum = run_step("stream_sha256_dismounted_vhdx", _final_vhd_hash)
        cred_p = Path(plan["credential_clixml_path"])
        manifest = {
            "schema_version": SCHEMA_VERSION, "tool": "ReGuestBaseImageLab.py", "tool_version": TOOL_VERSION,
            "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "iso_path": plan["iso"], "iso_sha256": stream_sha256(Path(plan["iso"])) if plan.get("hash_iso") else None,
            "image_index": plan["index"], "image_name": fsum.get("image_name"),
            "vhdx_path": str(vhd), "vhdx_bytes": fsum["vhdx_bytes"], "vhdx_sha256": fsum["vhdx_sha256"],
            "username": plan["username"], "computer_name": plan["computer_name"],
            "credential_clixml_path": str(cred_p), "credential_clixml_sha256": stream_sha256(cred_p) if cred_p.is_file() else None,
            "testsigning_on": plan["testsigning"], "hypervisorlaunchtype_off": True,
            "owner_token": owner_token,
            "usage": "Pass --parent-vhdx <vhdx_path> --credential-clixml <credential_clixml_path> --vhd-mode parent_vhdx_copy to ReDisposableLiveLab.py with --memory-mb 4096 --cpu-count 2 --boot-wait-s 300",
        }
        write_json_lf(Path(plan["manifest_path"]), manifest)
        manifest_written = True
        steps.append({"step": "write_base_image_manifest", "status": "pass"})
        res_rc = 0
        res_doc = {
            "schema_version": SCHEMA_VERSION, "tool": "ReGuestBaseImageLab.py", "status": "pass",
            "live_host_executed": True, "work_dir": str(work), "manifest_path": plan["manifest_path"],
            "vhdx_path": str(vhd), "vhdx_sha256": manifest["vhdx_sha256"], "vhdx_bytes": manifest["vhdx_bytes"],
            "credential_clixml_path": manifest["credential_clixml_path"], "username": plan["username"],
            "steps": steps,
            "maturity_labels": {
                "offline_vhdx_dism_apply_bcdboot_testsigning_build": "proven",
                "credential_dpapi_clixml_created": "proven",
                "guest_first_boot_autologon_and_ps_direct_login": "untested_by_this_tool",
            },
        }
    except Exception as exc:
        primary_error = {"type": type(exc).__name__, "message": str(exc)[:900], "stage": getattr(exc, "stage", "build"), "details": getattr(exc, "details", {})}
        res_rc = 1
        res_doc = {
            "schema_version": SCHEMA_VERSION, "tool": "ReGuestBaseImageLab.py", "status": "fail",
            "live_host_executed": True, "work_dir": str(work), "primary_error": primary_error, "steps": steps,
            "maturity_labels": {"offline_vhdx_dism_apply_bcdboot_testsigning_build": "model_failure"},
        }
    finally:
        password = ""
        pw_for_ps = ""
        if not cleanup_ran_pre_hash:
            try:
                st["cleanup"] = cleanup_mounts_and_hives()
            except Exception as cexc:
                st["cleanup"] = {"ok": False, "vhd_dismounted": False, "iso_dismounted": False, "error": f"{type(cexc).__name__}: {str(cexc)[:200]}"}
        cfin = st.get("cleanup") or {}
        mounts_ok = bool(cfin.get("vhd_dismounted")) and bool(cfin.get("iso_dismounted"))
        res_doc["cleanup"] = cfin
        res_doc["cleanup_clean"] = bool(mounts_ok and (not manifest_written or cfin.get("ok", True)))
        res_doc["mounts_detached"] = mounts_ok
        res_doc["host_uefi_nvram_untouched"] = True
        res_doc["host_system_bcd_untouched"] = True
        if res_rc == 0 and not res_doc["cleanup_clean"]:
            res_rc = 1
            res_doc["status"] = "fail"
            res_doc["primary_error"] = {"type": "CleanupVerificationError", "message": "Final mount dismount verification failed"}
    return res_rc, res_doc


PS_PREPARE_ISO_WIM_REL_ONLY = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$iso = $env:MRED_BI_ISO
$out = @{ ok = $false; wim_rel = $null; iso_drive = $null; error = $null }
try {
  $gi = Get-DiskImage -ImagePath $iso -ErrorAction Stop
  if (-not [bool]$gi.Attached) { throw 'ISO_NOT_CURRENTLY_MOUNTED_FOR_VHD_BUILD' }
  $vol = $gi | Get-Volume -ErrorAction Stop
  $dl = [string](@($vol)[0].DriveLetter)
  if (-not $dl) { throw 'ISO_DRIVE_LETTER_MISSING' }
  $out.iso_drive = $dl
  $root = $dl + ':\'
  if (Test-Path -LiteralPath (Join-Path $root 'sources\install.wim')) { $out.wim_rel = 'sources\install.wim' }
  elseif (Test-Path -LiteralPath (Join-Path $root 'sources\install.esd')) { $out.wim_rel = 'sources\install.esd' }
  else { throw 'NEITHER_INSTALL_WIM_NOR_ESD_FOUND' }
  $out.ok = $true
} catch { $out.error = [string]$_.Exception.Message }
$out | ConvertTo-Json -Depth 4 -Compress
"""


class StrictParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ToolInputError(message, "argparse_error")


SUBCOMMANDS = ("capabilities", "inspect-iso", "plan", "build")


def capabilities_doc() -> dict[str, Any]:
    return {
        "tool": "ReGuestBaseImageLab.py", "version": TOOL_VERSION, "subcommands": list(SUBCOMMANDS),
        "maturity_labels": {
            "planner_and_bcd_offline_argv_generators": "implemented_offline_verified_planner",
            "iso_readonly_mount_wim_index_query_with_finally_dismount": "implemented_offline_verified_and_host_runnable",
            "offline_dism_apply_image_bcdboot_nofirmwaresync_testsigning_vhdx_build": "implemented_requires_explicit_execute_build_host_runnable",
            "guest_boot_oobe_local_admin_ps_direct_login": "validated_via_disposable_vm_integration_receipt_when_run",
        },
        "non_capabilities": ["Does NOT modify or snapshot any existing Hyper-V VM", "Does NOT load kernel drivers", "Does NOT modify host BCD or UEFI NVRAM"],
    }


def run_self_tests() -> dict[str, Any]:
    xml_b = build_unattend_xml("mredlab", "AbcDef1234567890XyzQ")
    v = parse_unattend_verify(xml_b, "mredlab")
    bcd_a = build_offline_bcd_argv("S:\\EFI\\Microsoft\\Boot\\BCD", "testsigning", "on")
    bcd_b = build_offline_bcdboot_argv("W:", "R")
    checks = {
        "unattend_roundtrip_ok": bool(v["ok"]),
        "bcd_uses_explicit_store": bcd_a[0] == "bcdedit.exe" and bcd_a[1] == "/store" and bcd_a[3] == "/set",
        "bcdboot_nofirmwaresync": "/nofirmwaresync" in bcd_b and "/s" in bcd_b,
        "dangerous_path_char_refused": False,
        "existing_dir_refused_as_fresh_workdir": False,
        "no_execute_build_refused": False,
        "system_bcd_store_refused": False,
    }
    called: list[list[str]] = []
    def _forbid_runner(argv: list[str], timeout_s: int, env_extra: dict[str, str] | None) -> dict[str, Any]:
        called.append(list(argv))
        return {"returncode": 99, "timed_out": False, "stdout": "", "stderr": ""}
    try:
        execute_build({"execute_build": False, "iso": "C:\\nope.iso", "work_dir": "C:\\nope_work", "index": 1}, runner=_forbid_runner)
    except ToolInputError as exc:
        checks["no_execute_build_refused"] = (exc.error_code == "execute_build_flag_required" and called == [])
    try:
        validate_safe_path(r"C:\bad'quote\x.vhdx", "test")
    except ToolInputError:
        checks["dangerous_path_char_refused"] = True
    try:
        validate_safe_path(str(Path(__file__).resolve().parent), "existing_dir", must_not_exist=True)
    except ToolInputError:
        checks["existing_dir_refused_as_fresh_workdir"] = True
    try:
        build_offline_bcd_argv("C:\\Boot\\BCD", "testsigning", "on")
    except ToolInputError:
        checks["system_bcd_store_refused"] = True
    ok = all(bool(v) for v in checks.values())
    return {"status": "pass" if ok else "fail", "ok": ok, "count": len(checks), "passed": sum(1 for x in checks.values() if x), "failed": sum(1 for x in checks.values() if not x), "filesystem_writes": 0, "mounts_performed": 0, "checks": checks}


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        if not raw or "--help" in raw or "-h" in raw:
            print(__doc__)
            print("Subcommands:\n  capabilities [--json-only]\n  inspect-iso --iso <path.iso>\n  plan --iso <path.iso> --work-dir <fresh-dir> --index <n> [--expect-image-name <exact>] [--vhd-size-gb 64]\n  build --iso <path.iso> --work-dir <fresh-dir> --index <n> --execute-build [--expect-image-name <exact>]")
            return 0
        if raw == ["--self-test"]:
            s = run_self_tests()
            emit_line(s)
            return 0 if s["ok"] else 1
        sub = raw[0]
        rest = raw[1:]
        if sub not in SUBCOMMANDS:
            raise ToolInputError(f"Unknown subcommand {sub!r}; expected one of {list(SUBCOMMANDS)}", "unknown_subcommand")
        if sub == "capabilities":
            if rest and rest != ["--json-only"]:
                raise ToolInputError("capabilities accepts no flags other than --json-only", "unexpected_flag")
            emit_line(capabilities_doc())
            return 0
        flag_map = {
            "--iso": "iso", "--work-dir": "work_dir", "--index": "index",
            "--expect-image-name": "expect_image_name", "--vhd-size-gb": "vhd_size_gb",
            "--efi-size-mb": "efi_size_mb", "--username": "username",
            "--computer-name": "computer_name", "--min-free-disk-gb": "min_free_disk_gb",
            "--out-vhdx": "out_vhdx", "--testsigning": "testsigning",
        }
        opts: dict[str, Any] = {}
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok == "--execute-build":
                opts["execute_build"] = True
                i += 1
                continue
            if tok not in flag_map:
                raise ToolInputError(f"Unknown flag or positional argument {tok!r}", "unknown_flag")
            if i + 1 >= len(rest):
                raise ToolInputError(f"Flag {tok} requires a value", "missing_flag_value")
            opts[flag_map[tok]] = rest[i + 1]
            i += 2
        for k in ("index", "vhd_size_gb", "efi_size_mb"):
            if k in opts:
                try:
                    opts[k] = int(opts[k])
                except ValueError:
                    raise ToolInputError(f"--{k} must be integer", "int_flag_parse")
        if "min_free_disk_gb" in opts:
            try:
                opts["min_free_disk_gb"] = float(opts["min_free_disk_gb"])
            except ValueError:
                raise ToolInputError("--min-free-disk-gb must be float", "float_flag_parse")
        if "testsigning" in opts and isinstance(opts["testsigning"], str):
            v = str(opts["testsigning"]).lower()
            if v in ("on", "true", "1", "yes"):
                opts["testsigning"] = True
            elif v in ("off", "false", "0", "no"):
                opts["testsigning"] = False
            else:
                raise ToolInputError("--testsigning must be on or off", "bool_flag_parse")
        if sub == "inspect-iso":
            if not opts.get("iso"):
                raise ToolInputError("--iso required", "iso_required")
            rc, doc = run_inspect_iso(str(opts["iso"]))
            emit_line(doc)
            return rc
        if not opts.get("iso") or not opts.get("work_dir") or opts.get("index") is None:
            raise ToolInputError("--iso, --work-dir and --index are required", "missing_required_flags")
        if sub == "plan":
            plan = build_plan(opts)
            emit_line({"status": "pass", "subcommand": "plan", "filesystem_writes": 0, "mounts_performed": 0, "plan": plan})
            return 0
        if opts.get("execute_build") is not True:
            raise ToolInputError("build requires --execute-build", "execute_build_flag_required")
        rc, doc = execute_build(opts)
        emit_line(doc)
        return rc
    except ToolInputError as exc:
        emit_line({"status": "error", "error_code": exc.error_code, "message": str(exc)})
        return 2
    except StageFailure as exc:
        emit_line({"status": "fail", "error_type": "StageFailure", "message": str(exc)[:600], "stage": exc.stage, "details": exc.details})
        return 1
    except Exception as exc:
        emit_line({"status": "fail", "error_type": type(exc).__name__, "message": str(exc)[:600]})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
