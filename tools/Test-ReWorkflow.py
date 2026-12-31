#!/usr/bin/env python3
"""Run bounded, real workflow smoke tests on a harmless Windows PE.

Default tests are local and non-GUI. --network enables a Firecrawl scrape;
--gui enables the ReClass.NET startup/close test. VM guest execution is always
reported separately as blocked until a real guest is configured.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = Path(os.environ.get("RE_TEST_FIXTURE", r"C:\Windows\System32\where.exe"))
IDA_DIR = Path(os.environ.get("IDADIR", r"C:\Program Files\IDA Professional 9.1"))
IDA = Path(os.environ.get("RE_IDA_PATH", str(IDA_DIR / "idat.exe")))
VMWARE_MCP = Path(os.environ.get("RE_VMWARE_MCP", str(ROOT / "third_party" / "windbg-mcp" / "publish" / "WinDbgMCP.Server.dll")))


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _tree_kill(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=15)
    else:
        proc.kill()


def run(command: list[str], timeout: int = 90, cwd: Path | None = None, env: dict[str, str] | None = None) -> dict:
    proc = None
    try:
        proc = subprocess.Popen(
            [str(x) for x in command], cwd=str(cwd) if cwd else None,
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
        )
        stdout, stderr = proc.communicate(timeout=timeout)
        return {"command": [str(x) for x in command], "exitCode": proc.returncode,
                "stdout": stdout or "", "stderr": stderr or ""}
    except subprocess.TimeoutExpired:
        _tree_kill(proc)
        try:
            stdout, stderr = proc.communicate(timeout=10)
        except Exception:
            stdout, stderr = "", ""
        return {"command": [str(x) for x in command], "exitCode": None,
                "stdout": stdout or "", "stderr": stderr or "",
                "error": f"timeout after {timeout}s (process tree killed)"}
    except OSError as exc:
        if proc is not None:
            _tree_kill(proc)
        return {"command": [str(x) for x in command], "exitCode": None,
                "stdout": "", "stderr": "", "error": str(exc)}


def result(name: str, status: str, evidence: dict | None = None, message: str = "") -> dict:
    return {"name": name, "status": status, "message": message, "evidence": evidence or {}}


class Mcp:
    def __init__(self, command: list[str], env: dict[str, str] | None = None):
        self.process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors="replace", bufsize=1, env=env,
        )
        self.messages: queue.Queue = queue.Queue()
        self.errors: list[str] = []
        self.next_id = 1
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        for line in self.process.stdout:
            try:
                self.messages.put(json.loads(line))
            except json.JSONDecodeError:
                pass

    def _read_stderr(self) -> None:
        for line in self.process.stderr:
            self.errors.append(line.rstrip())

    def request(self, method: str, params: dict, timeout: int = 90) -> dict:
        request_id = self.next_id
        self.next_id += 1
        payload = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        self.process.stdin.write(json.dumps(payload) + "\n")
        self.process.stdin.flush()
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"MCP exited {self.process.returncode}: {self.errors[-8:]}")
            try:
                message = self.messages.get(timeout=max(0.1, deadline - time.time()))
            except queue.Empty:
                break
            if message.get("id") == request_id:
                if "error" in message:
                    raise RuntimeError(message["error"])
                return message.get("result", {})
        raise TimeoutError(f"MCP {method} timed out: {self.errors[-8:]}")

    def initialize(self) -> dict:
        result = self.request("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "re-workflow-smoke", "version": "1.0"},
        })
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n")
        self.process.stdin.flush()
        return result

    def tool(self, name: str, arguments: dict, timeout: int = 120) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments}, timeout)

    def close(self) -> None:
        _tree_kill(self.process)
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass


def test_ida_headless(output: Path) -> dict:
    if not IDA.is_file():
        return result("ida_headless", "skip", message=f"IDA not found: {IDA}; set RE_IDA_PATH")
    destination = output / "ida-headless"
    command = [sys.executable, str(ROOT / "tools" / "Invoke-ReIdaHeadless.py"), str(FIXTURE),
               "--ida", str(IDA), "--output", str(destination), "--timeout", "180"]
    completed = run(command, timeout=210)
    manifest_path = destination / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.is_file() else {}
    function_count = manifest.get("functionCount") or 0
    ok = completed["exitCode"] == 0 and manifest.get("error") is None and function_count > 0
    return result("ida_headless", "pass" if ok else "fail", {"manifest": manifest, "runner": completed},
                  "batch idat analysis produced a function export" if ok else "IDA batch analysis failed")


def test_ida_mcp(output: Path) -> dict:
    if not IDA_DIR.is_dir() or not shutil.which("idalib-mcp"):
        return result("ida_mcp", "skip", message="IDADIR or idalib-mcp not found; configure the IDA runtime")
    env = os.environ.copy()
    env["IDADIR"] = str(IDA_DIR)
    env["PYTHONPATH"] = str(IDA_DIR / "idalib" / "python")
    work = output / "ida-mcp"
    work.mkdir(parents=True, exist_ok=True)
    target = work / FIXTURE.name
    shutil.copy2(FIXTURE, target)
    session = f"workflow-smoke-{os.getpid()}"
    client = Mcp(["idalib-mcp", "--stdio"], env=env)
    evidence: dict = {"session": session}
    try:
        evidence["initialize"] = client.initialize()
        opened = client.tool("idalib_open", {"input_path": str(target), "run_auto_analysis": True, "session_id": session})
        evidence["open"] = opened
        functions = client.tool("list_funcs", {"queries": {"offset": 0, "count": 1}, "database": session})
        evidence["list_funcs"] = functions
        rows = functions.get("structuredContent", {}).get("result", [])
        address = rows[0]["data"][0]["addr"] if rows and rows[0].get("data") else None
        if not address:
            raise RuntimeError("IDA returned no function address")
        analysis = client.tool("analyze_function", {"addr": address, "include_asm": False, "database": session})
        evidence["analyze_function"] = analysis
        closed = client.tool("idalib_close", {"session_id": session})
        evidence["close"] = closed
        ok = bool(opened.get("structuredContent", {}).get("success")) and not analysis.get("isError", False) and bool(closed.get("structuredContent", {}).get("success"))
        return result("ida_mcp", "pass" if ok else "fail", evidence,
                      f"open/list/analyze/close succeeded for {address}" if ok else "IDA MCP operation failed")
    except Exception as exc:
        evidence["error"] = str(exc)
        return result("ida_mcp", "fail", evidence, str(exc))
    finally:
        (output / "ida-mcp-result.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
        client.close()


def test_rizin(output: Path) -> dict:
    candidates = list((ROOT / "third_party" / "rizin").glob("**/rizin.exe"))
    configured = os.environ.get("RE_RIZIN_PATH")
    executable = Path(configured) if configured else candidates[0] if candidates else shutil.which("rizin")
    if not executable or not Path(executable).is_file():
        return result("rizin", "skip", message="rizin.exe not found; set RE_RIZIN_PATH or add it to PATH")
    completed = run([str(executable), "-2", "-q", "-c", "iI; q", str(FIXTURE)], timeout=90)
    (output / "rizin.txt").write_text(completed["stdout"] + completed["stderr"], encoding="utf-8")
    ok = completed["exitCode"] == 0 and "PE32+" in completed["stdout"]
    return result("rizin", "pass" if ok else "fail", {"executable": str(executable), "run": completed},
                  "headless PE information returned PE32+" if ok else "Rizin analysis failed")


def test_pe_triage(output: Path) -> dict:
    script = ROOT / "tools" / "RePeTriage.py"
    if not script.is_file():
        return result("pe_triage", "skip", message="RePeTriage.py not found")
    triage_dir = output / "pe-triage"
    completed = run([sys.executable, str(script), str(FIXTURE), "--output", str(triage_dir)], timeout=90)
    try:
        payload = json.loads(completed["stdout"])
    except Exception:
        payload = {"error": "RePeTriage did not emit JSON"}
    ok = completed["exitCode"] == 0 and payload.get("sha256") == digest(FIXTURE) and payload.get("pe32_plus") is True
    return result("pe_triage", "pass" if ok else "fail", {"run": completed, "payload": payload, "output": str(triage_dir)},
                  "bounded PE triage matched fixture hash and PE32+ metadata" if ok else "PE triage failed or returned unexpected metadata")


def test_static_tool(name: str, output: Path) -> dict:
    executable = shutil.which(name)
    if not executable:
        return result(name, "skip", message=f"{name} not found on PATH")
    completed = run([executable, "-j", str(FIXTURE)], timeout=150)
    path = output / f"{name}.json"
    path.write_text(completed["stdout"], encoding="utf-8")
    try:
        parsed = json.loads(completed["stdout"])
        valid = isinstance(parsed, dict) and bool(parsed)
    except json.JSONDecodeError:
        valid = False
    ok = completed["exitCode"] == 0 and valid
    return result(name, "pass" if ok else "fail", {"executable": executable, "exitCode": completed["exitCode"], "output": str(path)},
                  "valid JSON analysis emitted" if ok else "static analysis failed or returned invalid JSON")


def test_firecrawl_mcp(output: Path) -> dict:
    npx = shutil.which("npx.cmd" if os.name == "nt" else "npx")
    if not npx:
        return result("firecrawl_mcp", "skip", message="npx not found; install Node.js")
    client = Mcp([npx, "-y", "firecrawl-mcp@3.47.0"])
    try:
        initialized = client.initialize()
        listing = client.request("tools/list", {})
        names = {tool.get("name") for tool in listing.get("tools", [])}
        required = {"firecrawl_search", "firecrawl_scrape"}
        missing = sorted(required - names)
        evidence = {"server": initialized, "toolCount": len(names), "missing": missing}
        (output / "firecrawl-mcp.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
        return result("firecrawl_mcp", "pass" if not missing else "fail", evidence,
                      "Firecrawl search/scrape MCP tools registered" if not missing else "required Firecrawl MCP tools missing")
    except Exception as exc:
        return result("firecrawl_mcp", "fail", {"error": str(exc)}, str(exc))
    finally:
        client.close()


def test_x64dbg(output: Path) -> dict:
    executable = Path(os.environ.get("RE_X64DBG_HEADLESS", str(ROOT / "third_party" / "x64dbg" / "release" / "x64" / "headless.exe")))
    if not executable.is_file():
        return result("x64dbg_headless", "skip", message="headless.exe not found; set RE_X64DBG_HEADLESS")
    work = output / "x64dbg"
    userdir = work / "userdir"
    userdir.mkdir(parents=True, exist_ok=True)
    (userdir / "headless.ini").write_text("[Engine]\nNoConsoleWindow=1\n", encoding="utf-8")
    script = ROOT / "tools" / "x64dbg-smoke.txt"
    completed = run([str(executable), "-testing", "-userdir", str(userdir), "-cf", str(script)], timeout=75, cwd=executable.parent)
    log = completed["stdout"] + completed["stderr"]
    (work / "output.log").write_text(log, encoding="utf-8")
    functional = "FINAL status=pass" in log and "Detached!" in log and "Process Started:" in log
    warning = completed["exitCode"] != 0 and functional
    status = "pass" if functional and completed["exitCode"] == 0 else "warning" if warning else "fail"
    message = "real start/assert/detach passed" if functional else "headless debug test failed"
    if warning:
        message += "; upstream returned nonzero while saving settings"
    return result("x64dbg_headless", status, {"exitCode": completed["exitCode"], "log": str(work / "output.log"), "functionalPass": functional}, message)


def test_vmware_mcp(output: Path) -> dict:
    if not VMWARE_MCP.is_file():
        return result("vmware_mcp", "skip", message=f"VMware MCP not found: {VMWARE_MCP}; set RE_VMWARE_MCP")
    client = Mcp(["dotnet", str(VMWARE_MCP)])
    try:
        initialized = client.initialize()
        tools = client.request("tools/list", {})
        names = [tool["name"] for tool in tools.get("tools", [])]
        required = {"vm_start", "guest_run_command", "guest_transfer_to_vm", "guest_list_processes", "kd_connect", "umd_frida_attach"}
        missing = sorted(required - set(names))
        evidence = {"server": initialized, "toolCount": len(names), "missing": missing}
        (output / "vmware-mcp.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
        return result("vmware_mcp", "pass" if not missing else "fail", evidence,
                      "VM/guest/debugger tools registered; no guest was started" if not missing else "required VM tools missing")
    except Exception as exc:
        return result("vmware_mcp", "fail", {"error": str(exc)}, str(exc))
    finally:
        client.close()


def test_hyperv(output: Path) -> dict:
    completed = run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ROOT / "tools" / "Test-ReHyperV.ps1")], timeout=60)
    try:
        inventory = json.loads(completed["stdout"])
    except json.JSONDecodeError:
        inventory = {"raw": completed["stdout"], "stderr": completed["stderr"]}
    available = inventory.get("hyperV", {}).get("available") is True
    return result("hyperv", "pass" if available else "blocked", {"inventory": inventory},
                  "Hyper-V is available for guest tests" if available else "Hyper-V is not currently available; staged enablement requires reboot/revalidation")


def test_hyperv_mcp(output: Path) -> dict:
    wrapper = ROOT / "tools" / "Start-ReHyperVMcp.ps1"
    server = ROOT / ".venv" / "Scripts" / "hyperv-console-mcp.exe"
    if not wrapper.is_file() or not server.is_file():
        return result("hyperv_mcp", "skip", message="Hyper-V MCP wrapper or installed server not found")
    command = [sys.executable, str(ROOT / "tools" / "Test-ReMcp.py"),
               "--timeout", "120",
               "--require", "vm_list", "--require", "guest_exec", "--require", "checkpoint",
               "--require", "console_input", "--require", "kd_attach", "--",
               "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(wrapper)]
    completed = run(command, timeout=180)
    ok = completed["exitCode"] == 0
    return result("hyperv_mcp", "pass" if ok else "fail", {"run": completed},
                  "Hyper-V MCP exposes VM, guest, console, checkpoint, and KD tools; no guest was started" if ok else "Hyper-V MCP protocol test failed")


def test_hyperv_guest(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReHyperVGuest.py"
    if not script.is_file():
        return result("hyperv_guest_execution", "skip", message="Test-ReHyperVGuest.py not found")
    result_path = ROOT / "cases" / ".scratch" / "hyperv-guest-acceptance" / "result.json"
    if result_path.exists():
        result_path.unlink()  # Never read stale result.json from a previous run.
    completed = run([sys.executable, str(script)], timeout=600)
    try:
        payload = json.loads(result_path.read_text(encoding="utf-8"))
    except Exception:
        payload = {"status": "fail", "error": "guest acceptance did not produce valid JSON"}
    ok = completed["exitCode"] == 0 and payload.get("status") == "pass"
    return result("hyperv_guest_execution", "pass" if ok else "fail", {"run": completed, "result": str(result_path), "acceptance": payload},
                  "live Hyper-V execute/interact/CDB-debug/checkpoint-restore passed" if ok else payload.get("error", "Hyper-V guest acceptance failed"))


def test_firecrawl(output: Path) -> dict:
    if not shutil.which("npx.cmd" if os.name == "nt" else "npx"):
        return result("firecrawl", "skip", message="npx not found; install Node.js")
    command = ["npx.cmd" if os.name == "nt" else "npx", "-y", "firecrawl-cli@latest", "scrape",
               "https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/windbg-mcp-overview",
               "--only-main-content"]
    completed = run(command, timeout=150)
    text = completed["stdout"] + completed["stderr"]
    (output / "firecrawl.md").write_text(text, encoding="utf-8")
    ok = completed["exitCode"] == 0 and "WinDbg MCP" in text
    return result("firecrawl", "pass" if ok else "fail", {"exitCode": completed["exitCode"], "output": str(output / "firecrawl.md")},
                  "live Microsoft documentation scraped" if ok else "Firecrawl scrape failed")


def test_reclass(output: Path) -> dict:
    executable = Path(os.environ.get("RE_RECLASS", str(ROOT / "third_party" / "reclass" / "extracted" / "x64" / "ReClass.NET.exe")))
    if not executable.is_file():
        return result("reclass_gui", "skip", message="ReClass.NET.exe not found; set RE_RECLASS")
    quoted = str(executable).replace("'", "''")
    ps = f"$p=Start-Process -FilePath '{quoted}' -PassThru; Start-Sleep -Seconds 5; $p.Refresh(); $r=[pscustomobject]@{{Pid=$p.Id;HasExited=$p.HasExited;ExitCode=if($p.HasExited){{$p.ExitCode}}else{{$null}};Responding=if(-not $p.HasExited){{$p.Responding}}else{{$null}}}}; if(-not $p.HasExited){{$null=$p.CloseMainWindow(); Start-Sleep -Seconds 2; if(-not $p.HasExited){{Stop-Process -Id $p.Id -Force}}}}; $r|ConvertTo-Json -Compress"
    attempts = []
    ok = False
    for _ in range(2):
        completed = run(["powershell.exe", "-NoProfile", "-Command", ps], timeout=30)
        try:
            state = json.loads(completed["stdout"].strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            state = {"raw": completed["stdout"], "stderr": completed["stderr"]}
        attempts.append({"exitCode": completed["exitCode"], "state": state})
        ok = completed["exitCode"] == 0 and state.get("Responding") is True and state.get("HasExited") is False
        if ok:
            break
    return result("reclass_gui", "pass" if ok else "fail", {"attempts": attempts},
                  "GUI started, responded, and closed; ReClass is not headless" if ok else "ReClass GUI test failed after two attempts")


def test_memory(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReMemory.py"
    if not script.is_file():
        return result("case_memory", "skip", message="Test-ReMemory.py not found")
    result_path = ROOT / "cases" / ".scratch" / "memory-smoke" / "memory-smoke-result.json"
    completed = run([sys.executable, str(script)], timeout=240)
    try:
        payload = json.loads(result_path.read_text(encoding="utf-8"))
    except Exception:
        payload = {"status": "fail", "error": "memory test did not produce valid JSON"}
    ok = completed["exitCode"] == 0 and payload.get("status") == "pass"
    return result("case_memory", "pass" if ok else "fail", {"run": completed, "result": str(result_path), "checks": payload.get("assertions", payload.get("checks", []))},
                  "concurrent writes, handoffs, leases, checkpoints, and recovery passed" if ok else payload.get("error", "case memory test failed"))


def test_knowledge(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReKnowledge.py"
    if not script.is_file():
        return result("knowledge_catalog", "skip", message="Test-ReKnowledge.py not found")
    completed = run([sys.executable, str(script)], timeout=90)
    try:
        payload = json.loads(completed["stdout"])
    except Exception:
        payload = {"status": "fail", "error": "knowledge test did not produce JSON"}
    ok = completed["exitCode"] == 0 and payload.get("status") == "pass"
    return result("knowledge_catalog", "pass" if ok else "fail", {"run": completed, "checks": payload},
                  "catalog schema, FTS search, fallback, and deterministic rebuild passed" if ok else "knowledge catalog test failed")


def test_orchestration(output: Path) -> dict:
    # Policy under test: shipped config and agent definitions must leave model choice to the operator
    # (modelRoles role aliases or inherited defaults), while enforcing budgets and MCP scoping.
    config = (ROOT / ".omp" / "config.yml").read_text(encoding="utf-8")
    agents = list((ROOT / ".omp" / "agents").glob("*.md"))
    required = ["maxConcurrency: 4", "maxRecursionDepth: 1"]
    forbidden_in_config = ["modelRoles:", "modelRoleStorage:", "fireworks-nexus/", "openai/", "anthropic/", "kimi-", "deepseek-"]
    research = (ROOT / ".omp" / "agents" / "research-scout.md").read_text(encoding="utf-8")
    static = (ROOT / ".omp" / "agents" / "static-scout.md").read_text(encoding="utf-8")
    reviewer = (ROOT / ".omp" / "agents" / "evidence-reviewer.md").read_text(encoding="utf-8")
    scoped = "mcp: firecrawl" in research and "mcp: ida, case-memory" in static and "mcp: ida, case-memory" in reviewer
    model_pins = []
    for ap in agents:
        for line in ap.read_text(encoding="utf-8").splitlines()[:20]:
            s = line.strip()
            if s.startswith("model:"):
                val = s.split(":", 1)[1].strip().strip('"').strip("'")
                if not val.startswith("@"):
                    model_pins.append(f"{ap.name}:{val}")
    ok = (
        all(x in config for x in required)
        and not any(x.lower() in config.lower() for x in forbidden_in_config)
        and scoped and not model_pins and not (ROOT / ".omp" / "agents" / "report-writer.md").exists()
    )
    return result("orchestration_policy", "pass" if ok else "fail", {"agents": [x.stem for x in agents], "config": str(ROOT / ".omp" / "config.yml"), "nonRoleModelPins": model_pins},
                  "Model-neutral role routing (operator selects models via modelRoles), bounded concurrency, and no redundant report-writer" if ok else "orchestration policy mismatch")


def test_vm_reliability(output: Path) -> dict:
    scripts = ["Test-ReVmLock.py", "Test-ReMcpTimeout.py", "Test-ReHypervPatch.py", "Test-ReGuestCleanupPolicy.py", "Test-ReGuestHelper.py"]
    runs = {}
    ok = True
    for name in scripts:
        script = ROOT / "tools" / name
        if not script.is_file():
            runs[name] = {"status": "fail", "error": f"missing {name}"}
            ok = False
            continue
        completed = run([sys.executable, str(script)], timeout=60)
        try:
            payload = json.loads(completed["stdout"])
        except Exception:
            payload = {"raw": completed["stdout"][-500:], "stderr": completed["stderr"][-500:]}
        runs[name] = {"exitCode": completed["exitCode"], "payload": payload}
        if completed["exitCode"] != 0:
            ok = False
    return result("vm_lock_and_timeouts", "pass" if ok else "fail", runs,
                  "VM single-owner lock, process-tree shutdown, MCP timeouts, Hyper-V patch idempotency, and checkpoint cleanup policy tests passed" if ok else "VM lock, MCP timeout, Hyper-V patch, or checkpoint cleanup policy test failed")


def test_targeted_and_minidump(output: Path) -> dict:
    import struct
    import tempfile

    # 1) .pdata-guided targeted decompilation on where.exe copy
    target_dir = output / "targeted-test"
    target_dir.mkdir(parents=True, exist_ok=True)
    fixture_copy = target_dir / "where-copy.exe"
    shutil.copy2(FIXTURE, fixture_copy)
    sys.path.insert(0, str(ROOT / "tools"))
    from ReIdaTargeted import pdata_funcs_from_bytes
    funcs = pdata_funcs_from_bytes(fixture_copy.read_bytes())
    seed_rvas = ",".join(hex(f[0]) for f in funcs[:3])
    target_out = target_dir / "out"
    comp = run([sys.executable, str(ROOT / "tools" / "ReIdaTargeted.py"), str(fixture_copy),
                "--rvas", seed_rvas, "--depth", "0", "--max-funcs", "5", "--out", str(target_out)], timeout=120)
    ida_ok = False
    try:
        res = json.loads((target_out / "manifest.json").read_text(encoding="utf-8"))
        codes = [(target_out / f["file"]).read_text(encoding="utf-8") for f in res.get("files", []) if f.get("isSeed")]
        ida_ok = comp["exitCode"] == 0 and len(codes) >= 1 and all(len(c) > 20 for c in codes)
    except Exception:
        pass

    # 1b) .pdata-stripped copy exercises recursive-descent fallback via --mode auto
    stripped_copy = target_dir / "where-nopdata.exe"
    raw = bytearray(fixture_copy.read_bytes())
    import struct as _st
    pe_off = _st.unpack_from("<I", raw, 0x3C)[0]
    _st.pack_into("<II", raw, pe_off + 24 + 112 + 3 * 8, 0, 0)  # zero DataDirectory[3] Exception Table
    stripped_copy.write_bytes(bytes(raw))
    rec_out = target_dir / "out-recdesc"
    comp_rec = run([sys.executable, str(ROOT / "tools" / "ReIdaTargeted.py"), str(stripped_copy),
                    "--rvas", seed_rvas, "--depth", "1", "--max-funcs", "12", "--out", str(rec_out)], timeout=120)
    try:
        res_rec = json.loads((rec_out / "manifest.json").read_text(encoding="utf-8"))
        rec_codes = [(rec_out / f["file"]).read_text(encoding="utf-8") for f in res_rec.get("files", []) if f.get("isSeed")]
        ida_ok = ida_ok and comp_rec["exitCode"] == 0 and res_rec.get("mode") == "recdesc" and len(rec_codes) >= 1 and all(len(c) > 20 for c in rec_codes)
    except Exception:
        ida_ok = False

    # 2) Synthetic two-page minidump (discontinuous memory ranges) for ReMinidumpScan
    md_path = target_dir / "synthetic.dmp"
    module_name = "Synth.exe"
    name_raw = module_name.encode("utf-16-le")
    # Build directory (2 stream entries) + streams manually with consistent offsets
    header_size = 32 + 2 * 12
    module_stream_off = header_size
    name_off = module_stream_off + 4 + 108
    name_rec = struct.pack("<I", len(name_raw)) + name_raw
    page1 = bytearray(4096)
    page1[:2] = b"MZ"
    # Minimal PE header for carve_module (e_lfanew=0x80, PE sig at 0x80, 1 section)
    struct.pack_into("<I", page1, 0x3C, 0x80)
    page1[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", page1, 0x86, 1)
    struct.pack_into("<H", page1, 0x94, 0xF0)
    struct.pack_into("<II", page1, 0x80 + 24 + 8 + 8, 0x1000, 0x1000)  # vsize, vaddr
    struct.pack_into("<II", page1, 0x80 + 24 + 8 + 16, 0x1000, 0x200)  # rawsize, rawptr
    page2 = bytearray(4096)
    page2[:32] = b"SYNTH_MARKER_12345 normal text "[:32].ljust(32, b" ")
    page2[0:19] = b"SYNTH_MARKER_12345 "

    # Streams layout: place memory64 stream data after module+string
    mem_data_off = name_off + len(name_rec) + 8
    # align to 8
    mem_data_off = (mem_data_off + 7) & ~7
    base_rva = mem_data_off + 48
    mem_stream = struct.pack("<QQ", 2, base_rva) + struct.pack("<QQ", 0x140000000, 4096) + struct.pack("<QQ", 0x140002000, 4096) + bytes(page1) + bytes(page2)
    module_stream = struct.pack("<I", 1) + struct.pack("<QIIII", 0x140000000, 0x3000, 0, 0, name_off) + bytes(108 - 24)
    dir_entries = (
        struct.pack("<III", 4, len(module_stream), module_stream_off) +
        struct.pack("<III", 9, len(mem_stream), mem_data_off)
    )
    hdr = struct.pack("<IIIIIIQ", 0x504D444D, 0xA793, 2, 32, 0, 0, 0) + dir_entries
    blob = bytearray(hdr + module_stream + name_rec)
    if len(blob) < mem_data_off:
        blob.extend(b"\x00" * (mem_data_off - len(blob)))
    blob.extend(mem_stream)
    md_path.write_bytes(bytes(blob))

    info = run([sys.executable, str(ROOT / "tools" / "ReMinidumpScan.py"), str(md_path), "info"], timeout=30)
    srch = run([sys.executable, str(ROOT / "tools" / "ReMinidumpScan.py"), str(md_path), "search", "--pattern", "SYNTH_MARKER", "--max", "5"], timeout=30)
    carve_out = target_dir / "synth-carved.exe"
    carv = run([sys.executable, str(ROOT / "tools" / "ReMinidumpScan.py"), str(md_path), "carve-module", "--module", "Synth.exe", "--output", str(carve_out)], timeout=30)
    md_ok = False
    try:
        hits = json.loads(srch["stdout"])
        ci = json.loads(carv["stdout"])
        md_ok = ci["bytes"] == 0x3000 and any("SYNTH_MARKER" in h["text"] for h in hits)
    except Exception:
        pass

    opq = run([sys.executable, str(ROOT / "tools" / "Test-ReOpaqueCfg.py")], timeout=60)
    opq_ok = opq["exitCode"] == 0 and '"status": "pass"' in opq["stdout"]
    ok = ida_ok and md_ok and opq_ok
    return result("targeted_and_minidump", "pass" if ok else "fail",
                  {"targetedExit": comp["exitCode"], "minidumpOk": md_ok, "opaqueCfgOk": opq_ok},
                  ".pdata + recursive-descent targeted decompilation, discontinuous minidump carving, and opaque-predicate CFG soundness passed" if ok else "targeted decompile, minidump, or ReOpaqueCfg test failed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "cases" / ".scratch" / "workflow-smoke")
    parser.add_argument("--network", action="store_true", help="run the live Firecrawl scrape")
    parser.add_argument("--gui", action="store_true", help="run the ReClass GUI startup/close test")
    parser.add_argument("--live-vm", action="store_true", help="run the real Hyper-V guest acceptance test; may create/start/restore the lab VM")
    parser.add_argument("--require-all", action="store_true", help="return 2 unless every selected test passes")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if not FIXTURE.is_file():
        parser.error(f"harmless fixture not found: {FIXTURE}; set RE_TEST_FIXTURE")

    tests = [test_ida_headless, test_ida_mcp, test_rizin, test_pe_triage,
             lambda out: test_static_tool("capa", out),
             lambda out: test_static_tool("floss", out),
             test_firecrawl_mcp, test_x64dbg, test_vmware_mcp, test_hyperv, test_hyperv_mcp, test_memory,
             test_knowledge, test_orchestration, test_vm_reliability, test_targeted_and_minidump]
    if args.live_vm:
        tests.append(test_hyperv_guest)
    if args.network:
        tests.append(test_firecrawl)
    if args.gui:
        tests.append(test_reclass)

    results = []
    for test in tests:
        print(f"RUN {test.__name__ if hasattr(test, '__name__') else 'static_tool'}", flush=True)
        try:
            item = test(output)
        except Exception as exc:
            item = result(getattr(test, "__name__", "static_tool"), "fail", {"error": str(exc)}, str(exc))
        results.append(item)
        print(f"{item['status'].upper():7} {item['name']}: {item['message']}", flush=True)

    if not args.live_vm:
        results.append(result("vm_guest_execution", "blocked", {"runbook": "docs/VM-EXECUTION.md", "hyperv_acceptance": "python tools/Test-ReHyperVGuest.py"},
                              "live guest acceptance was not selected; use --live-vm after the lab is ready"))
    summary = {status: sum(item["status"] == status for item in results) for status in ["pass", "warning", "blocked", "skip", "fail"]}
    manifest = {"schema": 1, "createdUtc": datetime.now(timezone.utc).isoformat(),
                "fixture": str(FIXTURE), "fixtureSha256": digest(FIXTURE),
                "results": results, "summary": summary}
    manifest_path = output / "workflow-smoke.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(summary))
    print(f"Manifest: {manifest_path}")
    if summary["fail"]:
        return 1
    if args.require_all and any(item["status"] != "pass" for item in results):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
