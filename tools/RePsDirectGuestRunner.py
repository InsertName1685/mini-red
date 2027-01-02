#!/usr/bin/env python3
"""RePsDirectGuestRunner.py — drop-in Invoke-ReGuest.py-compatible runner over native Hyper-V PS Direct.

Use cases:
  - Direct non-interactive guest exec / put / get on Hyper-V guests using a per-user DPAPI
    Export-Clixml credential file (password is only ever opened by PowerShell Import-Clixml).
  - Pass as `--invoke-script` to ReGuestTtdBridge.py (`run-guest --invoke-script tools/RePsDirectGuestRunner.py`)
    when guest credentials differ from the MCP wrapper's saved credential (e.g. fresh disposable base VHDX).

CLI contract compatible with ReGuestTtdBridge:
  python -B RePsDirectGuestRunner.py --vm <vm> (--exec <text> | --exec-file <file.ps1> |
      --put <local> <guest> | --get <guest> <local>) [--timeout <s>]
      [--credential-clixml <file.clixml>] [--allowed-vm-exact <exact_vm_name>]

Credential resolution order:
  1) --credential-clixml
  2) env MRED_PSDIRECT_CRED_MAP -> JSON file mapping { "<vm_name_lowercase>": "<clixml_path>" }
  3) env MRED_PSDIRECT_CRED_CLIXML -> single .clixml path

Output contract: ONE pretty JSON object on stdout, rc 0 iff status='pass' (exit 2 single-line JSON on input/CLI refusal).
Safety invariants:
  - `--no-lock` is rejected before argument parsing with exit 2 (never disables local per-VM lock).
  - Cross-process local per-VM lock directory (token + live-PID ownership check, non-recursive release of own dir only).
  - RE-Win11-Lab is always refused inside the PowerShell controller. Default allowed VM names must match
    ^(MredDisp|ReMredDisp)-[A-Za-z0-9_-]{4,36}$ unless exact name matches --allowed-vm-exact / MRED_PSDIRECT_ALLOWED_VM_EXACT.
  - In-guest user scripts run as child `powershell.exe -NoProfile -ExecutionPolicy Bypass -File` via System.Diagnostics.Process
    with ReadToEndAsync stdout/stderr capture and bounded WaitForExit -> exact $LASTEXITCODE even when guest script calls `exit N`.
  - `--put` uses Copy-VMFile -FileSource Host then compares guest SHA-256 == host SHA-256 inside guest.
  - `--get` reads guest bytes + SHA-256 inside guest, transfers base64 over PS Direct, writes atomically to host and
    verifies host SHA-256 equals guest SHA-256 (never reports pass on hash mismatch).
  - Never touches network, never starts VMs, never mounts disks, never touches Hyper-V VM settings.
"""
from __future__ import annotations

import argparse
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

TOOL_VERSION = "1.0.0"
MAX_CLIXML_PATH_LEN = 260
MAX_PARAM_VALUE_LEN = 4096
ALLOWED_DISP_VM_RE = re.compile(r"^(MredDisp|ReMredDisp)-[A-Za-z0-9_-]{4,36}$")
FORBIDDEN_VM_NAMES = {"re-win11-lab"}
LOCK_OWNER_FILE = "owner.json"
MAX_GET_BYTES = 512 * 1024 * 1024

CONTROLLER_PS1 = r"""param(
    [Parameter(Mandatory=$true)][string]$Op,
    [Parameter(Mandatory=$true)][string]$VmName,
    [Parameter(Mandatory=$true)][string]$CredPath,
    [string]$GuestPath = '',
    [string]$HostPath = '',
    [string]$ScriptTextPath = '',
    [string]$AllowedVmExact = '',
    [int]$TimeoutSec = 120
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Emit-Json($obj, [int]$rc) {
    $json = ConvertTo-Json -InputObject $obj -Depth 5 -Compress
    [Console]::Out.WriteLine($json)
    exit $rc
}

$isProtected = ($VmName -ieq 'RE-Win11-Lab')
$isDisp = [bool]($VmName -match '^(MredDisp|ReMredDisp)-[A-Za-z0-9_-]{4,36}$')
$isExact = ($AllowedVmExact -ne '' -and $VmName -ieq $AllowedVmExact)
if ($isProtected -or (-not $isDisp -and -not $isExact)) {
    Emit-Json @{ status = 'fail'; exitCode = 2; hadErrors = $false; error_code = 'vm_name_not_allowed'; vm = $VmName } 2
}
if (-not (Test-Path -LiteralPath $CredPath -PathType Leaf)) {
    Emit-Json @{ status = 'fail'; exitCode = 2; hadErrors = $false; error_code = 'cred_file_missing' } 2
}

$v = Get-VM -Name $VmName -ErrorAction Stop
$vmGuid = ([string]$v.Id).ToLowerInvariant()
$vmStateBefore = [string]$v.State
$cred = Import-Clixml -LiteralPath $CredPath -ErrorAction Stop
# NOTE: Invoke-Command -VMName parameter set supports only Credential/ConfigurationName (no SessionOption parameter).
# Outer host timeout (timeout_s + 40 with taskkill /T /F) and inner guest child WaitForExit bound execution.

try {
    if ($Op -eq 'exec') {
        $srcText = [IO.File]::ReadAllText($ScriptTextPath, [Text.Encoding]::UTF8)
        $vCheck = Get-VM -Id ([guid]$vmGuid) -ErrorAction Stop
        if (([string]$vCheck.Id).ToLowerInvariant() -ne $vmGuid) { throw 'VM_GUID_CHANGED_BEFORE_EXEC' }
        $res = Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock {
            param($txt, [int]$toSec)
            $ErrorActionPreference = 'Continue'
            $tmpDir = Join-Path $env:TEMP 'mred_psdirect_runner'
            [void][IO.Directory]::CreateDirectory($tmpDir)
            $id = [Guid]::NewGuid().ToString('N')
            $ps1 = Join-Path $tmpDir ($id + '.ps1')
            [IO.File]::WriteAllText($ps1, $txt, (New-Object System.Text.UTF8Encoding($true)))
            try {
                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
                $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $ps1 + '"'
                $psi.UseShellExecute = $false
                $psi.RedirectStandardOutput = $true
                $psi.RedirectStandardError = $true
                $psi.CreateNoWindow = $true
                $p = [System.Diagnostics.Process]::Start($psi)
                $outTask = $p.StandardOutput.ReadToEndAsync()
                $errTask = $p.StandardError.ReadToEndAsync()
                $done = $p.WaitForExit([int]($toSec * 1000))
                if (-not $done) {
                    try { $p.Kill() } catch {}
                    try { $p.WaitForExit(10000) } catch {}
                    [pscustomobject]@{ StdOut = $outTask.Result; StdErr = ('guest_child_timeout_after_s=' + $toSec + "`n" + $errTask.Result); ExitCode = -98; GuestTimedOut = $true }
                } else {
                    [pscustomobject]@{ StdOut = $outTask.Result; StdErr = $errTask.Result; ExitCode = [int]$p.ExitCode; GuestTimedOut = $false }
                }
            } finally {
                Remove-Item -LiteralPath $ps1 -Force -ErrorAction SilentlyContinue
            }
        } -ArgumentList $srcText, $TimeoutSec -ErrorAction Stop

        $exCode = [int]$res.ExitCode
        $obj = @{
            status = $(if ($exCode -eq 0 -and -not [bool]$res.GuestTimedOut) { 'pass' } else { 'fail' })
            exitCode = $exCode
            hadErrors = ($exCode -ne 0)
            output = [string]$res.StdOut
            stderr = [string]$res.StdErr
            timed_out = [bool]$res.GuestTimedOut
            vm = $VmName
            vm_id = $vmGuid
            vm_state_before = $vmStateBefore
            transport = 'hyperv_ps_direct_child_process'
        }
        Emit-Json $obj $(if ($obj.status -eq 'pass') { 0 } else { 1 })
    }

    if ($Op -eq 'put') {
        if (-not (Test-Path -LiteralPath $HostPath -PathType Leaf)) { throw "PUT_HOST_FILE_MISSING:$HostPath" }
        $hostSha = (Get-FileHash -LiteralPath $HostPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        $vCheck = Get-VM -Id ([guid]$vmGuid) -ErrorAction Stop
        Copy-VMFile -VM $vCheck -SourcePath $HostPath -DestinationPath $GuestPath -FileSource Host -CreateFullPath -Force -ErrorAction Stop | Out-Null
        $guestSha = (Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock {
            (Get-FileHash -LiteralPath $args[0] -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        } -ArgumentList $GuestPath -ErrorAction Stop)
        $gShaStr = [string]$guestSha
        $ok = ($gShaStr -eq $hostSha)
        Emit-Json @{
            status = $(if ($ok) { 'pass' } else { 'fail' })
            exitCode = $(if ($ok) { 0 } else { 1 })
            hadErrors = (-not $ok)
            error_code = $(if ($ok) { $null } else { 'put_guest_sha256_mismatch' })
            sha256 = $gShaStr
            host_sha256 = $hostSha
            putLocalPath = $HostPath
            putGuestPath = $GuestPath
            vm = $VmName
            vm_id = $vmGuid
        } $(if ($ok) { 0 } else { 1 })
    }

    if ($Op -eq 'get') {
        $gInfo = Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock {
            $p = $args[0]
            if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
                return [pscustomobject]@{ Found = $false; Sha = ''; Len = [int64]0; B64 = '' }
            }
            $len = [int64](Get-Item -LiteralPath $p -ErrorAction Stop).Length
            if ($len -gt 536870912) { throw "GUEST_GET_FILE_EXCEEDS_512MB_CAP:$len" }
            $b = [IO.File]::ReadAllBytes($p)
            $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
            [pscustomobject]@{ Found = $true; Sha = $h; Len = [int64]$b.Length; B64 = [Convert]::ToBase64String($b) }
        } -ArgumentList $GuestPath -ErrorAction Stop
        if (-not [bool]$gInfo.Found) {
            Emit-Json @{ status = 'fail'; exitCode = 1; hadErrors = $true; error_code = 'get_guest_file_missing'; guest_path = $GuestPath } 1
        }
        $bytes = [Convert]::FromBase64String([string]$gInfo.B64)
        $parent = Split-Path -Parent $HostPath
        if ($parent) { [void][IO.Directory]::CreateDirectory($parent) }
        $tmpOut = $HostPath + '.part_' + ([Guid]::NewGuid().ToString('N'))
        try {
            [IO.File]::WriteAllBytes($tmpOut, $bytes)
            $hostSha = (Get-FileHash -LiteralPath $tmpOut -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
            $expectedSha = [string]$gInfo.Sha
            if ($hostSha -ne $expectedSha) { throw "GET_HOST_SHA_MISMATCH:$hostSha!=$expectedSha" }
            Move-Item -LiteralPath $tmpOut -Destination $HostPath -Force -ErrorAction Stop
        } finally {
            if (Test-Path -LiteralPath $tmpOut) { Remove-Item -LiteralPath $tmpOut -Force -ErrorAction SilentlyContinue }
        }
        Emit-Json @{
            status = 'pass'; exitCode = 0; hadErrors = $false; sha256 = $hostSha
            getLocalPath = $HostPath; getLocalBytes = [int64]$bytes.Length; getGuestPath = $GuestPath
            vm = $VmName; vm_id = $vmGuid
        } 0
    }

    Emit-Json @{ status = 'fail'; exitCode = 2; hadErrors = $false; error_code = 'unknown_op'; op = $Op } 2
} catch {
    Emit-Json @{ status = 'fail'; exitCode = 1; hadErrors = $false; error_code = 'controller_exception'; error = [string]$_.Exception.Message; vm = $VmName; vm_id = $vmGuid } 1
}
"""


def emit_json(obj: dict[str, Any], pretty: bool = True) -> None:
    if pretty:
        sys.stdout.write(json.dumps(obj, indent=2, ensure_ascii=True, sort_keys=True) + "\n")
    else:
        sys.stdout.write(json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def stream_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_exec_script_text(path: Path) -> str:
    """Read a PowerShell script file tolerating Windows PowerShell 5.1 `Set-Content -Encoding UTF8` BOM."""
    return Path(path).read_text(encoding="utf-8-sig")


def validate_no_control_or_long(value: str, label: str, max_len: int = MAX_PARAM_VALUE_LEN) -> str:
    s = str(value)
    if len(s) > max_len or any(ord(c) < 32 or ord(c) == 127 for c in s):
        raise ValueError(f"{label} contains control chars or exceeds {max_len} chars")
    return s


def validate_vm_name_python(vm: str, allowed_exact: str = "") -> str:
    v = validate_no_control_or_long(vm, "vm", 80)
    if v.lower() in FORBIDDEN_VM_NAMES:
        raise ValueError("VM name is protected/shared and never allowed here")
    if ALLOWED_DISP_VM_RE.match(v):
        return v
    if allowed_exact and v.lower() == str(allowed_exact).strip().lower() and str(allowed_exact).strip().lower() not in FORBIDDEN_VM_NAMES:
        return v
    raise ValueError("VM name must match MredDisp-*/ReMredDisp-* or explicit allowed-vm-exact (never RE-Win11-Lab)")


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    import ctypes
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    k32.WaitForSingleObject.restype = ctypes.c_ulong
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    h = k32.OpenProcess(0x00100000, False, int(pid))  # SYNCHRONIZE only
    if not h:
        return False
    try:
        return int(k32.WaitForSingleObject(h, 0)) == 0x102  # WAIT_TIMEOUT (258) means process still running
    finally:
        k32.CloseHandle(h)


class LocalVmRunLock:
    """Atomic cross-process lock directory in temp dir with token and PID liveness safety."""

    def __init__(self, vm: str, lock_root: Path | None = None) -> None:
        base = Path(lock_root) if lock_root else Path(tempfile.gettempdir())
        tag = hashlib.sha256(vm.lower().encode("utf-8")).hexdigest()[:16]
        self.path = base / f"mred_psdirect_{tag}.lock"
        self.token = uuid.uuid4().hex
        self.acquired = False

    def acquire(self, timeout_s: float = 60.0) -> None:
        deadline = time.monotonic() + max(1.0, min(timeout_s, 600.0))
        while True:
            try:
                os.mkdir(self.path)
                (self.path / LOCK_OWNER_FILE).write_text(
                    json.dumps({"token": self.token, "pid": os.getpid(), "created": time.time()}),
                    encoding="utf-8",
                )
                self.acquired = True
                return
            except FileExistsError:
                pass
            # Inspect existing lock safely; remove only if owner.json parses, token matches its own file and PID dead.
            own_file = self.path / LOCK_OWNER_FILE
            try:
                meta = json.loads(own_file.read_text(encoding="utf-8"))
                mpid = int(meta.get("pid") or 0)
                if mpid > 0 and not _pid_alive(mpid):
                    try:
                        (self.path / LOCK_OWNER_FILE).unlink(missing_ok=True)
                        os.rmdir(self.path)
                        continue
                    except OSError:
                        pass
            except (OSError, ValueError, json.JSONDecodeError):
                # Corrupt lock older than 120s: remove file and dir non-recursively only.
                try:
                    if time.time() - own_file.stat().st_mtime > 120.0:
                        own_file.unlink(missing_ok=True)
                        os.rmdir(self.path)
                        continue
                except OSError:
                    pass
            if time.monotonic() >= deadline:
                raise RuntimeError(f"VM runner local lock busy after timeout: {self.path.name}")
            time.sleep(0.25)

    def release(self) -> bool:
        if not self.acquired:
            return True
        try:
            own_file = self.path / LOCK_OWNER_FILE
            meta = json.loads(own_file.read_text(encoding="utf-8"))
            if str(meta.get("token")) != self.token:
                return False
            own_file.unlink()
            os.rmdir(self.path)  # non-recursive only — never touches anything else
            self.acquired = False
            return True
        except FileNotFoundError:
            self.acquired = False
            return True
        except Exception:
            return False

    def __enter__(self) -> "LocalVmRunLock":
        self.acquire()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.release()


def resolve_credential_clixml(vm: str, cli_val: str | None, env: dict[str, str] | None = None) -> Path:
    e = dict(os.environ if env is None else env)
    chosen = str(cli_val or "").strip()
    if not chosen and e.get("MRED_PSDIRECT_CRED_MAP"):
        mp = Path(e["MRED_PSDIRECT_CRED_MAP"])
        if mp.is_file():
            try:
                mapping = json.loads(mp.read_text(encoding="utf-8"))
                if isinstance(mapping, dict):
                    chosen = str(mapping.get(vm.lower()) or mapping.get(vm) or "")
            except (OSError, ValueError):
                chosen = ""
    if not chosen and e.get("MRED_PSDIRECT_CRED_CLIXML"):
        chosen = str(e["MRED_PSDIRECT_CRED_CLIXML"]).strip()
    if not chosen:
        raise ValueError("Credential .clixml missing: pass --credential-clixml or set MRED_PSDIRECT_CRED_CLIXML / MRED_PSDIRECT_CRED_MAP")
    cp = Path(chosen).expanduser().resolve()
    if cp.suffix.lower() != ".clixml" or not cp.is_file() or cp.stat().st_size < 50:
        raise ValueError(f"Credential .clixml invalid or too small: {cp}")
    return cp


def render_controller_ps1() -> str:
    return CONTROLLER_PS1


def build_parser() -> "StrictParser":
    p = StrictParser(prog="RePsDirectGuestRunner.py")
    p.add_argument("--vm", required=True)
    p.add_argument("--exec", dest="exec_text", default=None)
    p.add_argument("--exec-file", default=None)
    p.add_argument("--put", nargs=2, default=None, metavar=("LOCAL", "GUEST"))
    p.add_argument("--get", nargs=2, default=None, metavar=("GUEST", "LOCAL"))
    p.add_argument("--timeout", type=int, default=60)
    p.add_argument("--credential-clixml", default=None)
    p.add_argument("--allowed-vm-exact", default=None)
    p.add_argument("--lock-wait-s", type=int, default=60)
    p.add_argument("--self-test", action="store_true")
    return p


class StrictParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        raise ValueError(message)


def resolve_op_from_ns(ns: Any) -> tuple[str, list[str]]:
    provided = [x for x in (ns.exec_text is not None, ns.exec_file is not None, ns.put is not None, ns.get is not None) if x]
    if len(provided) != 1:
        raise ValueError("Exactly one of --exec, --exec-file, --put, --get is required")
    if ns.exec_text is not None:
        return "exec_text", [str(ns.exec_text)]
    if ns.exec_file is not None:
        p = Path(ns.exec_file).expanduser().resolve()
        if not p.is_file():
            raise ValueError(f"--exec-file not found: {p}")
        return "exec_file", [str(p)]
    if ns.put is not None:
        lp = Path(ns.put[0]).expanduser().resolve()
        if not lp.is_file():
            raise ValueError(f"--put local file missing: {lp}")
        return "put", [str(lp), str(ns.put[1])]
    return "get", [str(ns.get[0]), str(ns.get[1])]


def build_runner_plan(ns: Any, env: dict[str, str] | None = None) -> dict[str, Any]:
    allowed_exact = str(ns.allowed_vm_exact or (env or {}).get("MRED_PSDIRECT_ALLOWED_VM_EXACT") or "").strip()
    vm = validate_vm_name_python(ns.vm, allowed_exact)
    if isinstance(ns.timeout, bool) or not (5 <= int(ns.timeout) <= 1200):
        raise ValueError("--timeout must be int in [5..1200]")
    cred = resolve_credential_clixml(vm, ns.credential_clixml, env)
    kind, vals = resolve_op_from_ns(ns)
    # Validate script/guest/host strings for control chars before handing to PowerShell controller params.
    for v in vals:
        if kind == "exec_text" and v is vals[0]:
            if len(v) > 4 * 1024 * 1024:
                raise ValueError("--exec text exceeds 4MB")
            continue
        validate_no_control_or_long(v, kind)
    return {
        "vm": vm, "allowed_exact": allowed_exact, "credential_clixml": str(cred),
        "kind": kind, "values": vals, "timeout_s": int(ns.timeout),
        "lock_wait_s": max(1, min(int(ns.lock_wait_s), 600)),
    }


def run_psdirect(plan: dict[str, Any], runner: Callable[..., dict[str, Any]] | None = None, lock_root: Path | None = None) -> tuple[int, dict[str, Any]]:
    """Execute one guest operation via controller .ps1 under LocalVmRunLock; emit clean JSON dict."""
    timeout_s = int(plan["timeout_s"])
    # Total guest wrapper budget is TimeoutSec; host Invoke-Command adds remoting margin; outer Popen adds host margin.
    host_timeout = timeout_s + 40

    def _default_runner(ctrl_path: Path, args_dict: dict[str, str], t_s: float) -> dict[str, Any]:
        argv = [
            shutil.which("powershell.exe") or "powershell.exe",
            "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", str(ctrl_path),
        ]
        for k, v in args_dict.items():
            argv.extend([f"-{k}", str(v)])
        t0 = time.monotonic()
        flags = 0x08000000 if os.name == "nt" else 0
        with tempfile.TemporaryDirectory(prefix="mred_psdirect_host_") as td:
            op = Path(td) / "stdout.bin"
            ep = Path(td) / "stderr.bin"
            timed_out = False
            with open(op, "wb") as of, open(ep, "wb") as ef:
                proc = subprocess.Popen(argv, stdout=of, stderr=ef, stdin=subprocess.DEVNULL, creationflags=flags)
                try:
                    rc = proc.wait(timeout=t_s)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    if os.name == "nt":
                        try:
                            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=15)
                        except Exception:
                            pass
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    try:
                        proc.wait(timeout=15.0)
                    except Exception:
                        pass
                    rc = -98
            out_b = op.read_bytes()[:64 * 1024 * 1024]
            err_b = ep.read_bytes()[:8 * 1024 * 1024]
            return {
                "returncode": int(rc), "timed_out": timed_out,
                "stdout": out_b.decode("utf-8", errors="replace"),
                "stderr": err_b.decode("utf-8", errors="replace"),
                "elapsed_s": round(time.monotonic() - t0, 3),
            }

    call_run = runner or _default_runner
    lock = LocalVmRunLock(str(plan["vm"]), lock_root=lock_root)
    ctrl_tmp = Path(tempfile.gettempdir()) / f"mred_psdirect_ctrl_{uuid.uuid4().hex}.ps1"
    ctrl_tmp.write_text(render_controller_ps1(), encoding="ascii")
    try:
        try:
            lock.acquire(float(plan.get("lock_wait_s", 60)))
        except Exception as exc:
            return 1, {"status": "fail", "exitCode": -1, "hadErrors": False, "error_code": "local_vm_lock_busy", "message": str(exc)[:300]}

        kind = str(plan["kind"])
        vals = plan["values"]
        args_dict: dict[str, str] = {
            "VmName": str(plan["vm"]), "CredPath": str(plan["credential_clixml"]),
            "AllowedVmExact": str(plan.get("allowed_exact") or ""), "TimeoutSec": str(timeout_s),
        }
        script_tmp: Path | None = None
        if kind in ("exec_text", "exec_file"):
            args_dict["Op"] = "exec"
            if kind == "exec_file":
                script_text = read_exec_script_text(Path(vals[0]))
            else:
                script_text = str(vals[0])
            script_tmp = Path(tempfile.gettempdir()) / f"mred_psdirect_script_{uuid.uuid4().hex}.ps1"
            script_tmp.write_text(script_text, encoding="utf-8")
            args_dict["ScriptTextPath"] = str(script_tmp)
        elif kind == "put":
            args_dict["Op"] = "put"
            args_dict["HostPath"] = str(vals[0])
            args_dict["GuestPath"] = str(vals[1])
        elif kind == "get":
            args_dict["Op"] = "get"
            args_dict["GuestPath"] = str(vals[0])
            args_dict["HostPath"] = str(vals[1])
        else:
            return 2, {"status": "fail", "error_code": "unknown_kind"}

        res = call_run(ctrl_tmp, args_dict, host_timeout)
        if res.get("timed_out"):
            return 1, {"status": "fail", "exitCode": -98, "hadErrors": False, "timed_out": True, "error_code": "host_controller_timeout", "vm": plan["vm"]}
        obj: dict[str, Any] | None = None
        raw_txt = str(res.get("stdout") or "").strip()
        if raw_txt.startswith("{") and raw_txt.endswith("}"):
            try:
                cand = json.loads(raw_txt)
                if isinstance(cand, dict):
                    obj = cand
            except json.JSONDecodeError:
                obj = None
        lines = [ln for ln in str(res.get("stdout") or "").splitlines() if ln.strip()]
        for ln in reversed(lines):
            s = ln.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    cand = json.loads(s)
                    if isinstance(cand, dict):
                        obj = cand
                        break
                except json.JSONDecodeError:
                    continue
        if obj is None:
            return 1, {
                "status": "fail", "exitCode": int(res.get("returncode") or 1), "hadErrors": False,
                "error_code": "controller_non_json_output", "stdout_tail": str(res.get("stdout") or "")[-400:],
                "stderr_tail": str(res.get("stderr") or "")[-400:],
            }
        return (0 if (obj.get("status") == "pass" and int(res.get("returncode") or 0) == 0) else 1), obj
    finally:
        lock.release()
        for p in (ctrl_tmp,):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        # Remove script_tmp if created (bound outside inner scope safely):
        if "script_tmp" in locals() and script_tmp is not None:
            try:
                Path(script_tmp).unlink(missing_ok=True)
            except OSError:
                pass


def run_self_tests() -> dict[str, Any]:
    checks: dict[str, bool] = {}
    try:
        validate_vm_name_python("RE-Win11-Lab")
        checks["re_win11_lab_refused"] = False
    except ValueError:
        checks["re_win11_lab_refused"] = True
    checks["disposable_vm_accepted"] = (validate_vm_name_python("MredDisp-Abcd1234") == "MredDisp-Abcd1234")
    try:
        validate_vm_name_python("OtherVm")
        checks["non_disposable_without_explicit_exact_refused"] = False
    except ValueError:
        checks["non_disposable_without_explicit_exact_refused"] = True
    checks["exact_allow_match"] = (validate_vm_name_python("MredLabOwn01", "MredLabOwn01") == "MredLabOwn01")
    checks["controller_ascii_only"] = all(ord(c) < 128 for c in render_controller_ps1())
    checks["controller_has_no_force_dismount_or_turnoff"] = ("Dismount-VHD" not in render_controller_ps1() and "TurnOff" not in render_controller_ps1())
    checks["controller_uses_sha256_put_and_get"] = (render_controller_ps1().count("SHA256") >= 3 and "Copy-VMFile" in render_controller_ps1())
    with tempfile.TemporaryDirectory(prefix="mred_psdir_st_") as td:
        lk = LocalVmRunLock("MredDisp-SelfTest1", lock_root=Path(td))
        lk.acquire()
        ok_rel = lk.release()
        checks["local_lock_acquire_release_clean"] = ok_rel and list(Path(td).iterdir()) == []
    ok = all(checks.values())
    return {"status": "pass" if ok else "fail", "ok": ok, "count": len(checks), "passed": sum(1 for v in checks.values() if v), "failed": sum(1 for v in checks.values() if not v), "checks": checks}


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if "--no-lock" in raw:
        emit_json({"status": "error", "error_code": "no_lock_forbidden", "message": "RePsDirectGuestRunner never bypasses single-owner local VM lock"}, pretty=False)
        return 2
    if raw and raw[0] == "--self-test":
        st = run_self_tests()
        emit_json(st, pretty=False)
        return 0 if st["ok"] else 1
    if not raw or "--help" in raw or "-h" in raw:
        sys.stdout.write(
            "RePsDirectGuestRunner.py — drop-in Invoke-ReGuest-compatible PowerShell Direct runner (stdlib)\n\n"
            "Usage: python -B RePsDirectGuestRunner.py --vm <vm> (--exec <text> | --exec-file <ps1> | --put <local> <guest> | --get <guest> <local>)\n"
            "       [--timeout <s>] [--credential-clixml <file.clixml>] [--allowed-vm-exact <exact>]\n\n"
            "Credential from --credential-clixml, or env MRED_PSDIRECT_CRED_MAP (JSON {vm_lower: clixml_path}), or env MRED_PSDIRECT_CRED_CLIXML.\n"
            "Default allowed VMs: MredDisp-* / ReMredDisp-* (or exact allowed-vm-exact). RE-Win11-Lab is ALWAYS refused.\n"
            "Use with ReGuestTtdBridge: --invoke-script tools/RePsDirectGuestRunner.py plus env MRED_PSDIRECT_CRED_CLIXML.\n"
        )
        return 0
    try:
        ns = build_parser().parse_args(raw)
        plan = build_runner_plan(ns)
    except Exception as exc:
        emit_json({"status": "error", "error_code": "invalid_input", "message": str(exc)[:400]}, pretty=False)
        return 2
    rc, obj = run_psdirect(plan)
    emit_json(obj, pretty=True)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
