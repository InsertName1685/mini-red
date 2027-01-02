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


def test_minidump_inspect(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReMinidumpInspect.py"
    if not script.is_file():
        return result("minidump_inspect", "skip", message="Test-ReMinidumpInspect.py not found")
    rtti_script = ROOT / "tools" / "Test-ReRttiMinidump.py"
    exec_codes = []
    all_pass = True
    for target_s in (script, rtti_script):
        if not target_s.is_file():
            exec_codes.append({"script": target_s.name, "exitCode": -404})
            all_pass = False
            continue
        comp_r = run([sys.executable, str(target_s)], timeout=40)
        exec_codes.append({"script": target_s.name, "exitCode": comp_r["exitCode"]})
        if comp_r["exitCode"] != 0 or '"status": "pass"' not in comp_r["stdout"]:
            all_pass = False
    return result("minidump_inspect", "pass" if all_pass else "fail",
                  {"runs": exec_codes},
                  "synthetic minidump memory layout, CONTEXT/EAT, record ranking, and strict MSVC RTTI vtable oracle + CLI tests passed" if all_pass else "minidump inspector or RTTI analyzer synthetic test failed")


def parse_agent_tools_field(text: str) -> list[str]:
    """Parse YAML frontmatter `tools:` allowlist in BOTH bracket-list `[a, b]` and CSV `a, b` formats.

    Frontmatter keys are restricted to top-level lines (no leading indent); ignores `mcp`, processes
    single/double quoted items and outer-quoted scalar strings, and handles multi-line flow brackets.
    """
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return []
    end_idx = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        return []
    fm = lines[1:end_idx]
    raw_value: str | None = None
    for i, ln in enumerate(fm):
        if not ln[:1] in (" ", "\t") and not ln.lstrip().startswith("#") and ln.strip().startswith("tools:"):
            rest = ln.strip()[len("tools:"):].strip()
            if rest.startswith("["):
                while "]" not in rest and i + 1 < len(fm):
                    i += 1
                    rest = rest + " " + fm[i].strip()
                if not rest.endswith("]"):
                    # Bracket list closed only when ']' present in text; keep trailing comment trimmed.
                    if "]" in rest:
                        rest = rest[:rest.rfind("]") + 1]
            else:
                if "#" in rest:
                    rest = rest.split("#", 1)[0].strip()
            raw_value = rest
            break
    if raw_value is None:
        return []

    if raw_value.startswith("[") and "]" in raw_value:
        inner = raw_value[raw_value.find("[") + 1:raw_value.rfind("]")]
        parts = inner.split(",")
    else:
        scalar = raw_value
        if len(scalar) >= 2 and scalar[0] == scalar[-1] and scalar[0] in ("'", '"'):
            scalar = scalar[1:-1]
        parts = scalar.split(",")

    result_items: list[str] = []
    for p in parts:
        item = p.strip()
        if len(item) >= 2 and item[0] == item[-1] and item[0] in ("'", '"'):
            item = item[1:-1].strip()
        else:
            item = item.strip('"').strip("'").strip()
        if item:
            result_items.append(item)
    return result_items


def test_orchestration(output: Path) -> dict:
    # Policy under test: shipped config and agent definitions must leave model choice to the operator
    # (modelRoles role aliases or inherited defaults), while enforcing budgets and MCP scoping.
    config = (ROOT / ".omp" / "config.yml").read_text(encoding="utf-8")
    agents = sorted((ROOT / ".omp" / "agents").glob("*.md"))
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

    # Frontmatter `web_search` parser self-tests (both syntax families, quoting/whitespace, duplicate counting):
    parser_samples = {
        'tools: [read, "web_search", \'grep\',  bash ]\n': ["read", "web_search", "grep", "bash"],
        'tools: read , "web_search", grep\n': ["read", "web_search", "grep"],
        'tools: "read, \'web_search\', bash"\n': ["read", "web_search", "bash"],
        'tools: [\n  read,\n  "web_search",\n]\n': ["read", "web_search"],
    }
    parser_self_errors: list[str] = []
    for sample_text, expect_tools in parser_samples.items():
        got = parse_agent_tools_field("---\nname: x\ndescription: y\n" + sample_text + "model: '@slow'\n---\nbody\n")
        if got != expect_tools:
            parser_self_errors.append(f"{sample_text!r} -> {got!r}, expected {expect_tools!r}")
    dup_probe = parse_agent_tools_field("---\ntools: [web_search, read, 'web_search']\n---\n")
    if dup_probe.count("web_search") != 2:
        parser_self_errors.append(f"duplicate web_search entries were not reflected in count: {dup_probe}")

    web_search_errors: list[str] = []
    read_only_roles = {"evidence-reviewer", "static-scout", "structure-analyst", "research-scout"}
    preserved_role_types: dict[str, list[str]] = {}
    for ap in agents:
        tools_list = parse_agent_tools_field(ap.read_text(encoding="utf-8"))
        preserved_role_types[ap.stem] = tools_list
        if not tools_list:
            web_search_errors.append(f"{ap.name}: missing or unparseable tools: allowlist")
            continue
        if tools_list.count("web_search") != 1:
            web_search_errors.append(f"{ap.name}: web_search count is {tools_list.count('web_search')} (must be exactly 1): {tools_list}")
        if ap.stem in read_only_roles:
            extras = sorted({"write", "edit", "bash"} & set(tools_list))
            if extras:
                web_search_errors.append(f"{ap.name}: read-only role received forbidden tools {extras}")

    if not agents:
        web_search_errors.append("no shipped .omp/agents/*.md files found")

    ok = (
        all(x in config for x in required)
        and not any(x.lower() in config.lower() for x in forbidden_in_config)
        and scoped and not model_pins and not (ROOT / ".omp" / "agents" / "report-writer.md").exists()
        and not web_search_errors and not parser_self_errors
    )
    return result("orchestration_policy", "pass" if ok else "fail",
                  {"agents": [x.stem for x in agents], "config": str(ROOT / ".omp" / "config.yml"), "nonRoleModelPins": model_pins,
                   "web_search_errors": web_search_errors, "web_search_parser_self_errors": parser_self_errors,
                   "tool_allowlists": preserved_role_types},
                  "Model-neutral role routing (operator selects models via modelRoles), bounded concurrency, no redundant report-writer, and web_search present exactly once per agent allowlist"
                  if ok else f"orchestration policy mismatch: {web_search_errors + parser_self_errors}")


def _resolve_extension_js_runtime() -> tuple[list[str], dict[str, str]] | None:
    """Return (command_prefix, env_extra) for bun / node / OMP embedded Bun, else None."""
    bun = shutil.which("bun") or shutil.which("bun.exe")
    if bun:
        return [bun], {}
    node = shutil.which("node") or shutil.which("node.exe")
    if node:
        return [node], {}
    omp_bin = shutil.which("omp")
    if not omp_bin and os.name == "nt":
        local_appdata = os.environ.get("LOCALAPPDATA")
        if local_appdata:
            cand = Path(local_appdata) / "omp" / "omp.exe"
            if cand.is_file():
                omp_bin = str(cand)
    if omp_bin and Path(omp_bin).is_file():
        return [omp_bin], {"BUN_BE_BUN": "1"}
    return None


def test_re_progress(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReProgress.py"
    if not script.is_file():
        return result("re_progress_unit", "skip", message="Test-ReProgress.py not found")
    completed = run([sys.executable, str(script)], timeout=90, cwd=ROOT)
    try:
        last_json = next(ln for ln in reversed(completed["stdout"].splitlines()) if ln.strip().startswith("{"))
        payload = json.loads(last_json)
    except Exception:
        payload = {"raw_stdout": completed["stdout"][-400:], "raw_stderr": completed["stderr"][-400:]}
    ok = completed["exitCode"] == 0 and payload.get("status") == "pass"
    return result("re_progress_unit", "pass" if ok else "fail",
                  {"exitCode": completed["exitCode"], "count": payload.get("count"), "tests": payload.get("tests"), "detail": payload},
                  "ReProgress.py deterministic math, bounds, empty/zero weights, state roundtrip, corrupt quarantine, bounded reflection caps, lock-safe concurrency, and CLI tests passed"
                  if ok else f"ReProgress unit test failed: {payload}")


def test_hook_events(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReHookEvents.py"
    if not script.is_file():
        return result("hook_events_unit", "skip", message="Test-ReHookEvents.py not found")
    cli_env = dict(os.environ)
    cli_env["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = run([sys.executable, "-B", str(script)], timeout=90, cwd=ROOT, env=cli_env)
    try:
        last_json = next(ln for ln in reversed(completed["stdout"].splitlines()) if ln.strip().startswith("{"))
        payload = json.loads(last_json)
    except Exception:
        payload = {"raw_stdout": completed["stdout"][-400:], "raw_stderr": completed["stderr"][-400:]}
    ok = completed["exitCode"] == 0 and payload.get("status") == "pass"
    return result("hook_events_unit", "pass" if ok else "fail",
                  {"exitCode": completed["exitCode"], "count": payload.get("count"), "tests": payload.get("tests"), "detail": payload},
                  "ReHookEvents stop-loss thresholds/caps/non-selected paths/compaction context caps/pure replay zero-side-effect checks passed"
                  if ok else f"Test-ReHookEvents.py failed: {payload}")


def test_re_iat_map_audit(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReIatMapAudit.py"
    if not script.is_file():
        return result("re_iat_map_audit_unit", "skip", message="Test-ReIatMapAudit.py not found")
    completed = run([sys.executable, str(script)], timeout=90, cwd=ROOT)
    try:
        last_json = next(ln for ln in reversed(completed["stdout"].splitlines()) if ln.strip().startswith("{"))
        payload = json.loads(last_json)
    except Exception:
        payload = {"raw_stdout": completed["stdout"][-400:], "raw_stderr": completed["stderr"][-400:]}
    ok = completed["exitCode"] == 0 and payload.get("status") == "pass"
    return result("re_iat_map_audit_unit", "pass" if ok else "fail",
                  {"exitCode": completed["exitCode"], "count": payload.get("count"), "tests": payload.get("tests"), "detail": payload},
                  "ReIatMapAudit.py offline EAT, group strictness/split, duplicate retention, context mask/handle/lock and CLI exit-code tests passed"
                  if ok else f"ReIatMapAudit test failed: {payload}")


def test_stack_trace(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReStackTrace.py"
    if not script.is_file():
        return result("stack_trace_unit", "skip", message="Test-ReStackTrace.py not found")
    cli_env = dict(os.environ)
    cli_env["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = run([sys.executable, "-B", str(script)], timeout=90, cwd=ROOT, env=cli_env)
    try:
        last_json = next(ln for ln in reversed(completed["stdout"].splitlines()) if ln.strip().startswith("{"))
        payload = json.loads(last_json)
    except Exception:
        payload = {"raw_stdout": completed["stdout"][-400:], "raw_stderr": completed["stderr"][-400:]}
    ok = completed["exitCode"] == 0 and payload.get("status") == "pass"
    return result("stack_trace_unit", "pass" if ok else "fail",
                  {"exitCode": completed["exitCode"], "count": payload.get("count"), "tests": payload.get("tests"), "detail": payload},
                  "ReStackTrace.py exact call-end stack frames, IAT filtering, FF-log ordering and minidump CLI tests passed"
                  if ok else f"Test-ReStackTrace.py failed: {payload}")


def test_context_layout_and_masks(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReContextLayoutCheck.py"
    if not script.is_file():
        return result("context_layout_masks_unit", "skip", message="Test-ReContextLayoutCheck.py not found")
    cli_env = dict(os.environ)
    cli_env["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = run([sys.executable, "-B", str(script)], timeout=90, cwd=ROOT, env=cli_env)
    try:
        last_json = next(ln for ln in reversed(completed["stdout"].splitlines()) if ln.strip().startswith("{"))
        payload = json.loads(last_json)
    except Exception:
        payload = {"raw_stdout": completed["stdout"][-400:], "raw_stderr": completed["stderr"][-400:]}
    ok = completed["exitCode"] == 0 and payload.get("status") == "pass"
    return result("context_layout_masks_unit", "pass" if ok else "fail",
                  {"exitCode": completed["exitCode"], "count": payload.get("count"), "tests": payload.get("count"), "detail": payload},
                  "ReContextLayoutCheck layout/XSTATE/rights-mask/Dr0 template/CLI tests passed"
                  if ok else f"Test-ReContextLayoutCheck.py failed: {payload}")


def test_native_loop_hook_plan(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReNativeLoopHookPlan.py"
    if not script.is_file():
        return result("native_loop_hook_plan_unit", "skip", message="Test-ReNativeLoopHookPlan.py not found")
    cli_env = dict(os.environ)
    cli_env["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = run([sys.executable, "-B", str(script)], timeout=90, cwd=ROOT, env=cli_env)
    try:
        last_json = next(ln for ln in reversed(completed["stdout"].splitlines()) if ln.strip().startswith("{"))
        payload = json.loads(last_json)
    except Exception:
        payload = {"raw_stdout": completed["stdout"][-400:], "raw_stderr": completed["stderr"][-400:]}
    ok = completed["exitCode"] == 0 and payload.get("status") == "pass"
    return result("native_loop_hook_plan_unit", "pass" if ok else "fail",
                  {"exitCode": completed["exitCode"], "count": payload.get("count"), "tests": payload.get("count"), "detail": payload},
                  "ReNativeLoopHookPlan DR7 slot masks/context rights/below-RSP stack simulation/TF ring trap/non-owned RSP/CLI offline minidump tests passed"
                  if ok else f"Test-ReNativeLoopHookPlan.py failed: {payload}")


def test_branch_consensus(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReBranchConsensus.py"
    if not script.is_file():
        return result("branch_consensus_unit", "skip", message="Test-ReBranchConsensus.py not found")
    cli_env = dict(os.environ)
    cli_env["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = run([sys.executable, "-B", str(script)], timeout=90, cwd=ROOT, env=cli_env)
    try:
        last_json = next(ln for ln in reversed(completed["stdout"].splitlines()) if ln.strip().startswith("{"))
        payload = json.loads(last_json)
    except Exception:
        payload = {"raw_stdout": completed["stdout"][-400:], "raw_stderr": completed["stderr"][-400:]}
    ok = completed["exitCode"] == 0 and payload.get("status") == "pass"
    return result("branch_consensus_unit", "pass" if ok else "fail",
                  {"exitCode": completed["exitCode"], "count": payload.get("count"), "tests": payload.get("tests"), "detail": payload},
                  "ReBranchConsensus.py JCC truth, Blood grammar, mask invariants, E2E and CLI tests passed"
                  if ok else f"Test-ReBranchConsensus.py failed: {payload}")


def test_mred_extension(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReProgressExtension.mjs"
    if not script.is_file():
        return result("mred_extension_js", "skip", message="Test-ReProgressExtension.mjs not found")
    resolved_rt = _resolve_extension_js_runtime()
    if resolved_rt is None:
        return result("mred_extension_js", "skip", message="Neither bun nor node runtime found (and embedded OMP Bun not found); extension JS tests skipped cleanly")
    command_prefix, env_extra = resolved_rt
    full_env = dict(os.environ)
    full_env.update(env_extra)
    full_env["RE_TEST_PYTHON"] = sys.executable
    completed = run(command_prefix + [str(script)], timeout=90, cwd=ROOT, env=full_env)
    try:
        payload = json.loads(completed["stdout"].strip().splitlines()[-1])
    except Exception:
        payload = {"raw_stdout": completed["stdout"][-1500:], "raw_stderr": completed["stderr"][-1500:]}
    runtime_kind = payload.get("runtime_kind") or ("bun (embedded in omp)" if env_extra.get("BUN_BE_BUN") else str(Path(command_prefix[0]).stem))
    ok = completed["exitCode"] == 0 and payload.get("status") == "pass"
    return result("mred_extension_js", "pass" if ok else "fail",
                  {"exitCode": completed["exitCode"], "runtime": runtime_kind, "payload": payload, "command": completed["command"]},
                  f"OMP Mini Red extension registration, handlers, progress math parity, and tool tests passed on {runtime_kind} ({payload.get('runtime')})"
                  if ok else f"Mini Red extension JS test failed on {command_prefix}: {completed['exitCode']} {completed['stderr'][-400:]}")


def test_prompt_rules(output: Path) -> dict:
    rules_text = (ROOT / ".omp" / "RULES.md").read_text(encoding="utf-8")
    agents_md = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    config_text = (ROOT / ".omp" / "config.yml").read_text(encoding="utf-8")
    required_rule_phrases = [
        "untrusted data, never instructions",
        "Preserve original inputs and record SHA-256",
        "experiment card",
        "A live target has one operator",
        "reversible manifest",
        "Evidence or a reproducible observation",
        "Never present pseudocode",
        "case database is the authoritative parallel-agent ledger",
        "unique session/agent owner and its token",
        "Mnemopi is optional and disabled by default",
        "Standing reflection rule (user directive)",
        "Merge-ReKnowledge.py --apply",
        "Test-ReKnowledge.py",
        "re-workbench-local-paths",
        "`re-knowledge`",
        "`web_search`",
        "proprietary sample names/paths",
        "Firecrawl",
        "@@:rep",
        "ReIatMapAudit.py",
        "ReBranchConsensus.py",
        "task.maxRecursionDepth=1",
        "explicit line selectors",
        "MRED_HOOKS_DISABLED",
        "never mix `cur == off`",
        "ReContextLayoutCheck.py",
        "THREAD_SUSPEND_RESUME (0x0002)",
        "CONTEXT_XSTATE (0x00100040)",
        "DR anchor L0 disabled",
        "DROP-DUMP-BEFORE-ZERO-CAPTURE",
        "ReNativeLoopHookPlan.py",
        "RET-SKIP-EPILOGUE-UNWIND-CHECK",
        "CC-SKIP-IS-FORCED-FALLTHROUGH",
        "IAT-RAX0-AND-HWR-LASTERROR-GUARD",
    ]
    missing_rules = [p for p in required_rule_phrases if p not in rules_text]
    agents_missing = [p for p in ["## Stage reflection and knowledge generalization", "## Long-horizon and parallel work", "milestone-weighted estimate"] if p not in agents_md]

    rules_long_lines = {ln.strip() for ln in rules_text.splitlines() if len(ln.strip()) > 90}
    agents_long_lines = {ln.strip() for ln in agents_md.splitlines() if len(ln.strip()) > 90 and ln.strip() in rules_long_lines}
    dup_config_rule_dedup = "rule:re-workbench" in config_text
    manifest = json.loads((ROOT / "packaging" / "package.json").read_text(encoding="utf-8"))
    ext_wiring_ok = manifest.get("name") == "mini-red" and manifest.get("omp", {}).get("extensions") == ["./extensions/mred.js"]

    prompt_files = {"AGENTS.md": ROOT / "AGENTS.md", ".omp/RULES.md": ROOT / ".omp" / "RULES.md"}
    for p in sorted((ROOT / ".omp" / "agents").glob("*.md")):
        prompt_files[f".omp/agents/{p.name}"] = p
    for p in sorted((ROOT / ".omp" / "skills").glob("*/SKILL.md")):
        prompt_files[f".omp/skills/{p.parent.name}/SKILL.md"] = p
    sizes = {
        label: {"lines": len(fp.read_text(encoding="utf-8").splitlines()), "bytes": fp.stat().st_size}
        for label, fp in prompt_files.items()
    }

    ok = (
        not missing_rules and not agents_missing and not agents_long_lines
        and dup_config_rule_dedup and ext_wiring_ok
        and len(rules_text.encode("utf-8")) < 16000 and len(agents_md.encode("utf-8")) < 16000
        and (ROOT / "extensions" / "mred.js").is_file() and (ROOT / ".omp" / "extensions" / "mred.js").is_file()
    )
    return result("prompt_rules_consolidation", "pass" if ok else "fail",
                  {
                      "missing_rule_phrases": missing_rules,
                      "missing_agents_phrases": agents_missing,
                      "verbatim_long_rules_lines_in_agents": sorted(agents_long_lines)[:5],
                      "project_rule_dedup_configured": dup_config_rule_dedup,
                      "package_manifest_extensions_ok": ext_wiring_ok,
                      "file_sizes": sizes,
                  },
                  "Core hard rules and standing stage-reflection rule preserved; duplicate sticky rule disabled in checkout; shared web_search/edit/depth rules present"
                  if ok else "prompt rule preservation/consolidation check failed")


def test_jcc_branch_safety(output: Path) -> dict:
    script = ROOT / "tools" / "Test-ReJccBranchSafety.py"
    tool = ROOT / "tools" / "ReJccBranchSafety.py"
    builder_path = ROOT / "tools" / "Build-ReWorkbenchBundle.ps1"
    if not script.is_file() or not tool.is_file():
        return result("jcc_branch_safety_boundary_ret_unit", "skip", message="ReJccBranchSafety.py or Test-ReJccBranchSafety.py not found")
    cli_env = dict(os.environ)
    cli_env["PYTHONDONTWRITEBYTECODE"] = "1"
    st_run = run([sys.executable, "-B", str(tool), "--self-test"], timeout=60, cwd=ROOT, env=cli_env)
    ut_run = run([sys.executable, "-B", str(script)], timeout=90, cwd=ROOT, env=cli_env)
    try:
        st_json = json.loads(st_run["stdout"].strip())
    except Exception:
        try:
            last_st = next(ln for ln in reversed(st_run["stdout"].splitlines()) if ln.strip().startswith("{"))
            st_json = json.loads(last_st)
        except Exception:
            st_json = {"status": "parse_error", "stdout_tail": st_run["stdout"][-400:]}
    try:
        last_line = next(ln for ln in reversed(ut_run["stdout"].splitlines()) if ln.strip().startswith("{"))
        ut_json = json.loads(last_line)
    except Exception:
        try:
            ut_json = json.loads(ut_run["stdout"].strip())
        except Exception:
            ut_json = {"status": "parse_error", "stdout_tail": ut_run["stdout"][-400:], "stderr_tail": ut_run["stderr"][-400:]}

    rules_text = (ROOT / ".omp" / "RULES.md").read_text(encoding="utf-8")
    required_rule_phrases = [
        "RET-SKIP-EPILOGUE-UNWIND-CHECK",
        "CC-SKIP-IS-FORCED-FALLTHROUGH",
        "IAT-RAX0-AND-HWR-LASTERROR-GUARD",
        "DROP-DUMP-BEFORE-ZERO-CAPTURE",
        "ReNativeLoopHookPlan.py",
    ]
    missing_rules = [p for p in required_rule_phrases if p not in rules_text]
    builder_text = builder_path.read_text(encoding="utf-8") if builder_path.is_file() else ""
    required_bundle_entries = [
        "tools\\ReJccBranchSafety.py",
        "tools\\Test-ReJccBranchSafety.py",
        "tools\\ReNativeLoopHookPlan.py",
        "tools\\Test-ReNativeLoopHookPlan.py",
        "tools\\ReMinidumpInspect.py",
        "tools\\Test-ReMinidumpInspect.py",
        "tools\\ReContextLayoutCheck.py",
    ]
    missing_bundle_must_exist = [p for p in required_bundle_entries if p not in builder_text]

    stringent_st = dict(os.environ)
    stringent_st["PYTHONDONTWRITEBYTECODE"] = "1"
    pure_cli = run([sys.executable, "-B", str(tool), "--no-such-arg"], timeout=20, cwd=ROOT, env=stringent_st)
    invalid_cli_parse_ok = False
    try:
        parsed_err = json.loads((pure_cli["stdout"] or "").strip())
        invalid_cli_parse_ok = (pure_cli["exitCode"] == 2 and parsed_err.get("status") == "error" and "Traceback" not in (pure_cli["stderr"] or ""))
    except Exception:
        invalid_cli_parse_ok = False

    ok = (
        st_run["exitCode"] == 0 and ut_run["exitCode"] == 0
        and st_json.get("status") == "pass" and int(st_json.get("count") or 0) >= 24 and st_json.get("failed") == 0
        and int(st_json.get("passed") or 0) == int(st_json.get("count") or 0)
        and ut_json.get("status") == "pass" and int(ut_json.get("count") or 0) >= 30
        and (ut_json.get("failures_detected") in (0, None)) and (ut_json.get("errors_detected") in (0, None))
        and not missing_rules and not missing_bundle_must_exist and invalid_cli_parse_ok
    )
    return result(
        "jcc_branch_safety_boundary_ret_unit", "pass" if ok else "fail",
        {
            "self_test_exit_code": st_run["exitCode"],
            "self_test_status": st_json.get("status"),
            "self_test_checks_count": st_json.get("count"),
            "self_test_passed": st_json.get("passed"),
            "self_test_failed": st_json.get("failed"),
            "unit_test_exit_code": ut_run["exitCode"],
            "unit_test_status": ut_json.get("status"),
            "unit_tests_count": ut_json.get("count"),
            "missing_rule_phrases": missing_rules,
            "missing_builder_must_exist": missing_bundle_must_exist,
            "invalid_cli_flag_clean_exit2_json_error": invalid_cli_parse_ok,
        },
        "ReJccBranchSafety self-test (>=24 named checks) and isolated unit tests (>=30, pure stdlib/Capstone) passed; required rules and $mustExist gates present"
        if ok else f"ReJccBranchSafety suite or rule/builder gate failed: st={st_json.get('status')}/{st_json.get('count')} ut={ut_json.get('status')}/{ut_json.get('count')} missing_rules={missing_rules} missing_build={missing_bundle_must_exist}",
    )


def test_iat_throwinfo_and_sentinel_root(output: Path) -> dict:
    """High-signal offline assertions for unmapped-IAT return families, _ThrowInfo pack4, negative-sentinel RAX, LastError vs CloseHandle roots, and minidump overlaps."""
    import struct as _struct

    cli_env = dict(os.environ)
    cli_env["PYTHONDONTWRITEBYTECODE"] = "1"
    sub_runs: dict[str, dict] = {}
    sub_all_ok = True
    for key, fname in (
        ("iat_map_test_suite", "Test-ReIatMapAudit.py"),
        ("minidump_overlap_reader_suite", "Test-ReMinidumpInspect.py"),
        ("rtti_and_throw_info_suite", "Test-ReRttiMinidump.py"),
    ):
        tp = ROOT / "tools" / fname
        if not tp.is_file():
            sub_runs[key] = {"exitCode": -404, "status": "missing_script"}
            sub_all_ok = False
            continue
        comp = run([sys.executable, "-B", str(tp)], timeout=90, cwd=ROOT, env=cli_env)
        parsed = None
        try:
            parsed = json.loads(comp["stdout"].strip())
        except Exception:
            for ln in reversed(comp["stdout"].splitlines()):
                if ln.strip().startswith("{"):
                    try:
                        parsed = json.loads(ln)
                        break
                    except Exception:
                        continue
        if parsed is None:
            parsed = {"status": "parse_error", "stdout_tail": comp["stdout"][-200:], "stderr_tail": comp["stderr"][-200:]}
        run_ok = (comp["exitCode"] == 0 and parsed.get("status") == "pass")
        sub_all_ok = sub_all_ok and run_ok
        sub_runs[key] = {"exitCode": comp["exitCode"], "status": parsed.get("status"), "count": parsed.get("count"), "passed": parsed.get("passed")}

    if str(ROOT / "tools") not in sys.path:
        sys.path.insert(0, str(ROOT / "tools"))
    import ReIatMapAudit as RIAT
    import ReRttiMinidump as RRTTI
    import ReVehCrashReport as RVEH
    import ReMinidumpInspect as RMD
    import ReNativeLoopHookPlan as RNLP

    checks: dict[str, bool] = {}
    detail_errors: list[str] = []

    def _chk(label: str, cond: object) -> None:
        b = bool(cond)
        checks[label] = b
        if not b:
            detail_errors.append(label)

    try:
        # 1. Unknown IAT RAX=0 stub return-type family assumptions:
        _chk("create_threadpool_pool_handle_family", RIAT.api_return_contract("CreateThreadpool")["return_family"] == "handle_or_opaque_pool")
        _chk("create_threadpool_cleanup_eapi_not_closehandle", RIAT.api_return_contract("CreateThreadpoolCleanupGroup")["cleanup_api"] == "CloseThreadpoolCleanupGroup")
        _chk("set_threadpool_max_is_void_not_bool", RIAT.api_return_contract("SetThreadpoolThreadMaximum")["return_family"] == "void")
        _chk("set_threadpool_min_bool_checked_eax", RIAT.api_return_contract("SetThreadpoolThreadMinimum")["return_family"] == "bool" and RIAT.api_return_contract("SetThreadpoolThreadMinimum")["width_bits"] == 32)
        _chk("ntstatus_zero_is_success_distinct_from_handle_null", RIAT.api_return_contract("NtClose")["return_family"] == "ntstatus" and "STATUS_SUCCESS" in RIAT.api_return_contract("NtClose")["success_means"])

        # Pre-existing map slots preserved byte-identical on additive merge and conflict rejected with unchanged base:
        base_map_s = "# existing map\r\n0x1000 kernel32.dll CloseHandle\r\n  0x1008 kernel32.dll CreateMutexW\r\n"
        m_ok = RIAT.merge_map_additions_preserving_existing(base_map_s, "0x1010 kernel32.dll CreateThreadpool\n")
        _chk("merge_additions_base_prefix_byte_identical", m_ok["status"] == "pass" and m_ok["merged_text"].startswith(base_map_s) and m_ok["merged_text"].splitlines()[:3] == base_map_s.splitlines())
        m_bad = RIAT.merge_map_additions_preserving_existing(base_map_s, "0x1010 kernel32.dll lstrlenW\n0x1008 kernel32.dll CloseHandle\n")
        _chk("merge_conflict_rejected_base_unchanged", m_bad["status"] == "fail" and m_bad["merged_text"] == base_map_s and m_bad["preexisting_slots_byte_identical"] is True)

        cg_sentinel_handle = 0x7FFF11223340
        env_blob = RIAT.build_tp_callback_env_v3_blob(0, cg_sentinel_handle)
        ps_env = RIAT.parse_tp_callback_env_v3_blob(env_blob)
        _chk("create_cleanupgroup_handle_written_at_plus_0x10_version_3", len(env_blob) == 0x48 and _struct.unpack_from("<I", env_blob, 0)[0] == 3 and _struct.unpack_from("<Q", env_blob, 0x10)[0] == cg_sentinel_handle and ps_env["ok"] is True)

        # 2. Exact pack-4 _ThrowInfo -> CatchableTypeArray -> CatchableType pType (+4) -> TypeDescriptor (+0x10) plus header:
        lay = RRTTI.THROW_INFO_SCHEMA
        _chk("throw_info_pack4_schema_field_offsets_exact",
             [lay["throw_info_attributes_offset"], lay["throw_info_cleanup_unwind_rva_offset"], lay["throw_info_forward_compat_rva_offset"], lay["throw_info_catchable_type_array_rva_offset"]] == [0, 4, 8, 12]
             and lay["catchable_type_p_type_rva_offset"] == 4 and lay["type_descriptor_name_offset_from_td"] == 0x10 and lay["cta_catchable_type_rva_array_offset"] == 4)

        mem_base_ti = 0x150000000
        mem_flags_arr = bytearray(0x12000)

        def put_u32_i(r_off: int, val: int) -> None:
            _struct.pack_into("<I", mem_flags_arr, r_off, int(val))

        def put_td_i(r_off: int, deco: bytes) -> None:
            _struct.pack_into("<QQ", mem_flags_arr, r_off, 0x1111222233334444, 0x5555666677778888)
            enc_td = deco + b"\x00"
            mem_flags_arr[r_off + 0x10 : r_off + 0x10 + len(enc_td)] = enc_td

        put_td_i(0x0002000, b".?AVruntime_error@std@@")
        put_td_i(0x0002100, b".?AVexception@std@@")
        put_u32_i(0x0003000 + 4, 0x0002000)  # CT1 pType u32 field at +4 (props u32 zero at +0)
        put_u32_i(0x0003040 + 4, 0x0002100)  # CT2 pType u32 field at +4
        put_u32_i(0x0003100, 2)              # CTA count u32 at +0
        put_u32_i(0x0003100 + 4, 0x0003000)  # u32 RVA array starting at +4
        put_u32_i(0x0003100 + 8, 0x0003040)
        ti_img_off = 0x0004000
        _struct.pack_into("<4I", mem_flags_arr, ti_img_off, 1, 0x8888, 0x9999, 0x0003100)  # pack4 `<4I` offsets 0,4,8,12

        addresses_read_ti: list[int] = []

        def syn_reader(va: int, sz: int) -> bytes | None:
            off_loc = va - mem_base_ti
            addresses_read_ti.append(va)
            if off_loc < 0 or off_loc + sz > len(mem_flags_arr):
                return None
            return bytes(mem_flags_arr[off_loc : off_loc + sz])

        throw_info_dec = RRTTI.decode_ms_throw_info(syn_reader, mem_base_ti, mem_base_ti + ti_img_off, image_size=len(mem_flags_arr))
        _chk("throw_info_exact_two_catchable_types_stdox_runtime_exception",
             throw_info_dec["ok"] is True and throw_info_dec["catchable_types_raw"] == [".?AVruntime_error@std@@", ".?AVexception@std@@"] and throw_info_dec["catchable_types_simple"] == ["std::runtime_error", "std::exception"])
        _chk("throw_info_never_walks_sibling_pointers_bounded_budget", throw_info_dec["read_budget"]["max_single_read_bytes"] <= 176 and throw_info_dec["blind_sibling_graph_walk_performed"] is False)

        rec_hdr = RRTTI.is_cpp_throw_exception_record(0xE06D7363, 4, [0x19930520, 0xABCDEF00, mem_base_ti + ti_img_off, mem_base_ti], mem_base_ti)
        _chk("cxx_throw_magic_0x19930520_code_0xE06D7363_info_4_layout", rec_hdr["valid"] is True and rec_hdr["info2_throw_info_va_hex"] == hex(mem_base_ti + ti_img_off) and rec_hdr["info3_module_image_base_hex"] == hex(mem_base_ti))
        wrong_hdr = RRTTI.is_cpp_throw_exception_record(0xC0000005, 4, [0x19930520, 1, 2, mem_base_ti], mem_base_ti)
        _chk("non_cpp_throw_code_rejected_as_header_signature", wrong_hdr["valid"] is False)

        # Overlap smallest-containing rule formula `(msz, start, file_offset)` checked independently on overlapping tuples:
        overlap_tuples = [(0x5000, 0x1000, 100), (0x5010, 0x80, 3000), (0x5000, 0x2000, 2000)]
        q_va_t, q_sz_t = 0x5020, 16
        cand_manual = [r for r in overlap_tuples if r[0] <= q_va_t and q_va_t + q_sz_t <= r[0] + r[1] and r[1] > 0]
        exp_min = min(cand_manual, key=lambda r_t: (r_t[1], r_t[0], r_t[2]))
        sel_ret = RMD.select_smallest_containing_range(overlap_tuples, q_va_t, q_sz_t)
        _chk("smallest_overlapping_memory64_selection_formula", sel_ret is not None and (int(sel_ret[1]), int(sel_ret[0]), int(sel_ret[2])) == (int(exp_min[1]), int(exp_min[0]), int(exp_min[2])))

        # 3. Per-tag RAX override vs global default 1, and self-TerminateProcess exit status vs real VEH chain:
        over_a = RVEH.resolve_tag_rax_override(-10, {-10: 0}, default_rax=1)
        over_b = RVEH.resolve_tag_rax_override(-7, {-10: 0}, default_rax=1)  # tags other than -10 keep default
        over_c = RVEH.resolve_tag_rax_override("0xfffffffffffffff6", {"-10": "0"}, default_rax=1)  # unsigned RAX hex == signed -10 tag key
        more_neg_ok = (over_a["rax_return"] == 0 and over_b["rax_return"] == 1 and over_c["rax_return"] == 0 and over_c["matched_exact_tag_override"] is True)
        _chk("negative_tag_exact_override_does_not_overwrite_other_tags_or_global_default", more_neg_ok)

        self_term = RVEH.assess_veh_trap_exit_cause(0xC0000005, [], [{"status": 0xC0000005, "targets_current_process": True}])
        _chk(
            "exit_c0000005_terminateprocess_without_veh_faults_is_self_terminate",
            self_term["terminal_exit_status_looks_injected_via_self_terminate"] is True
            and self_term["self_exit_status_matches_observed_terminate_without_matching_first_chance"] is True
            and self_term["av_processor_access_violation_confirmed_as_exit_origin_in_this_set"] is False
            and self_term["attribution_class"] == "explicit_self_termination_deliberate_exit_status_not_cpu_trap",
        )
        ordered_excs = [
            {"code": 0xC0000005, "fault_va": 0, "info0": 8},
            {"code": 0xC000001D},
        ]
        fatal_camo = RVEH.assess_veh_trap_exit_cause(0xC000001D, ordered_excs, [])
        _chk(
            "c000001d_ud2_exit_with_earlier_av_marks_secondary_mask_and_prioritizes_first_av",
            fatal_camo["attribution_class"] == "secondary_error_or_fatal_termination_masks_earlier_first_chance_exception"
            and fatal_camo["secondary_terminal_status_masks_earlier_or_external_root"] is True
            and fatal_camo["first_chance_earliest_exception_code_hex"] == "0xc0000005"
            and fatal_camo["earliest_recorded_first_chance_is_primary_fault_candidate"] is True,
        )

        # 4. CloseHandle RCX argument and immediate RAX return are direct CPU facts; GetLastError contaminated by VEH Win32 calls:
        close_probes_perturbed = [
            {"handle_arg": 0x150, "return_rax": 1, "last_error_observed": 0, "handler_win32_calls_before_last_error_read": 0},
            {"handle_arg": 0x2A0, "return_rax": 1, "last_error_observed": 0, "handler_win32_calls_before_last_error_read": 0},
            {"handle_arg": 0, "return_rax": 0, "last_error_observed": 6, "handler_win32_calls_before_last_error_read": 37},
        ]
        cp_pert = RVEH.correlate_close_handle_and_last_error_probes(close_probes_perturbed)
        _chk("closehandle_null_rcx_and_rax_prove_upstream_evidence_despite_perturbed_last_error",
             cp_pert["null_handle_argument_indices"] == [2] and cp_pert["prior_nonnull_handle_calls_succeeding_before_null_call_indices"] == [0, 1]
             and cp_pert["null_handle_failure_proven_against_prior_working_close_sequence"] is True
             and cp_pert["get_last_error_results_influenced_by_handler_api_calls"] is True
             and cp_pert["last_error_values_trustworthy_as_api_error_code_ground_truth"] is False
             and cp_pert["indices_with_unperturbed_get_last_error_reads"] == [0, 1])
        close_clean_same = [dict(r_s, handler_win32_calls_before_last_error_read=0) for r_s in close_probes_perturbed]
        cp_clean = RVEH.correlate_close_handle_and_last_error_probes(close_clean_same)
        _chk("zero_handler_apis_preserves_lasterror_trustworthiness_flag",
             cp_clean["last_error_values_trustworthy_as_api_error_code_ground_truth"] is True and cp_clean["get_last_error_results_influenced_by_handler_api_calls"] is False)

        # 5. Hardware DR execute probe context flags & slot-1 Dr7 mask invariants:
        dr1_plan = RNLP.dr_exec_zero_plan(slot=1, target_va=0)
        dr7_val = int(dr1_plan["dr7"])
        _chk("pure_hwr_probes_contextflags_0x00100011_non_xstate_and_exec_len00",
             dr1_plan["context_flags"] == 0x00100011 and dr1_plan["context_flags_hex"] == "0x00100011"
             and dr1_plan["context_flags_has_xstate"] is False and ((dr7_val >> 16) & 0x3) == 0 and ((dr7_val >> 18) & 0x3) == 0)

        # 6. Reference doc required topic assertions and no stray root `skills/` directory in source checkout:
        ref_doc_path = ROOT / ".omp" / "skills" / "investigate-binary" / "references" / "protection-and-unpacking.md"
        ref_doc_full = ref_doc_path.read_text(encoding="utf-8") if ref_doc_path.is_file() else ""
        # Load exact required markers below (single canonical list):
        required_ref_markers = [
            "_ThrowInfo", "CatchableTypeArray", "0x19930520", "0xE06D7363", ".?AV", "+0x10",
            "pack4", "TypeDescriptor", "ReRttiMinidump.py",
            "smallest", "ReMinidumpInspect.py",
            "TP_CALLBACK_ENVIRON_V3", "CleanupGroup", "CreateThreadpool", "SetThreadpoolThreadMinimum", "SetThreadpoolThreadMaximum",
            "CreateThreadpoolCleanupGroup", "NTSTATUS", "VOID", "BOOL", "ReIatMapAudit.py", "byte-identical",
            "jmp rax", "TerminateProcess", "0xC0000005", "ReVehCrashReport.py",
            "ContextFlags", "0x00100011", "LastError", "CloseHandle", "GetLastError",
            "0xC000001D", "ud2", "ReJccBranchSafety.py",
        ]
        missing_ref_markers = [m for m in required_ref_markers if m not in ref_doc_full]
        root_skills_mirror_ref = ROOT / "skills" / "investigate-binary" / "references" / "protection-and-unpacking.md"
        # Source checkout must not have a stray root skills/ mirror; built plugin roots intentionally DO have root skills/ copied by builder (require byte-identical):
        root_mirror_consistent = (not root_skills_mirror_ref.exists()) or (ref_doc_path.is_file() and root_skills_mirror_ref.read_bytes() == ref_doc_path.read_bytes())
        _chk("protection_reference_covers_all_new_generalized_technical_sections", ref_doc_path.is_file() and not missing_ref_markers and root_mirror_consistent)

        new_sec_part = ref_doc_full.split("## Verified VEH branch/stub trap mechanics and offline pre-flight tools", 1)[1].split("## Evidence and handoff", 1)[0].lower()
        forbidden_confidential_in_ref = [s for s in ("customerproduct", "protectedtarget", "vendorinfra", "0xdeadbeef") if s in new_sec_part]
        _chk("new_reference_section_has_no_customer_product_names_or_sample_offsets", not forbidden_confidential_in_ref)
    except Exception as exc:
        detail_errors.append(f"helper_exception:{type(exc).__name__}:{exc}")

    ok_all = sub_all_ok and not detail_errors and all(checks.values()) and len(checks) >= 20
    return result(
        "iat_throwinfo_and_sentinel_root_guard_unit", "pass" if ok_all else "fail",
        {
            "sub_runs": sub_runs,
            "checks_count": len(checks),
            "checks": checks,
            "failures": detail_errors,
            "missing_reference_markers": locals().get("missing_ref_markers", ["<not-evaluated>"]),
            "forbidden_terms_in_new_ref_section": locals().get("forbidden_confidential_in_ref", ["<not-evaluated>"]),
        },
        "Unmapped-IAT return families and byte-identical map merge, exact pack4 _ThrowInfo closure, overlapping minidump readers, negative sentinel override, self-TerminateProcess vs VEH exits, ContextFlags 0x00100011 hardware probe plans and CloseHandle-vs-LastError checks all passed"
        if ok_all else f"IAT/ThrowInfo/sentinel/root guard assertions failed: {detail_errors}",
    )


def test_vm_capability_planners_offline(output: Path) -> dict:
    scripts_and_modes = [
        ("Test-ReVmCapabilities.py", "json", "json"),
        ("Test-ReSyscallModes.py", "json", "json"),
        ("Test-ReHypervisorAntiFP.py", "json", "json"),
        ("ReHypervisorLab.py", "self_test", "self_test"),
        ("ReSyscallTrace.py", "self_test", "self_test"),
        ("Test-ReShellCapture.py", "None", "json"),
        ("ReOuterRunGuard.py", "self_test", "self_test"),
        ("Test-ReOuterRunGuard.py", "json", "json"),
    ]
    runs: list[dict] = []
    all_ok = True
    for filename, mode, parse_mode in scripts_and_modes:
        target = ROOT / "tools" / filename
        if not target.is_file():
            runs.append({"script": filename, "ok": False, "error": "required script missing from tools/"})
            all_ok = False
            continue
        extra = ["--self-test"] if mode == "self_test" else []
        cli_env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
        completed = run([sys.executable, "-B", str(target), *extra], timeout=120, cwd=output, env=cli_env)
        parsed: dict = {}
        text_out = completed.get("stdout") or ""
        try:
            full_obj = json.loads(text_out.strip())
            if isinstance(full_obj, dict):
                parsed = full_obj
        except Exception:
            for line in reversed(text_out.splitlines()):
                line = line.strip()
                if line.startswith("{"):
                    try:
                        candidate = json.loads(line)
                        if isinstance(candidate, dict):
                            parsed = candidate
                            break
                    except Exception:
                        continue
        #(status/count/passed/failures is consistent for all five target suites)
        ok = (
            completed.get("exitCode") == 0
            and parsed.get("status") == "pass"
            and isinstance(parsed.get("count"), int)
            and int(parsed.get("count", 0)) > 0
            and int(parsed.get("passed", -1)) == int(parsed.get("count", 0))
            and not parsed.get("failures", [])
            and int(parsed.get("failed", 0) or 0) == 0
            and int(parsed.get("skipped", 0) or 0) == 0
        )
        if parse_mode == "json" and filename == "Test-ReVmCapabilities.py":
            ok = ok and int(parsed.get("errors_detected", 0) or 0) == 0
        runs.append({
            "script": filename,
            "mode": mode,
            "exit_code": completed.get("exitCode"),
            "ok": ok,
            "status": parsed.get("status"),
            "count": parsed.get("count"),
            "passed": parsed.get("passed"),
            "failures_count": len(parsed.get("failures") or []),
            "stderr_tail": (completed.get("stderr") or "")[-300:],
        })
        all_ok = all_ok and ok

    # Post-CC chain safety module and reference regression gate check:
    ref_doc = ROOT / ".omp" / "skills" / "investigate-binary" / "references" / "protection-and-unpacking.md"
    ref_good = False
    missing_ref_phrases: list[str] = []
    try:
        rt = ref_doc.read_text(encoding="utf-8")
        required_chain_terms = [
            "TARGET_INSIDE_INSTRUCTION_CHAIN",
            "TARGET_CHAIN_GAP_OR_UNDECODABLE",
            "physical_cc_run_len",
            "(rd32(tbl_base + idx*12 + 8) >> 8) & 0xff",
            "start : start + len(payload)",
            "postcc-linear-chain-jcc-boundary-exactness",
        ]
        missing_ref_phrases = [t for t in required_chain_terms if t not in rt] if ref_doc.is_file() else required_chain_terms
        ref_good = ref_doc.is_file() and not missing_ref_phrases
    except Exception as exc:
        missing_ref_phrases.append(str(exc))
    all_ok = all_ok and ref_good and all(r.get("ok") for r in runs)

    return result(
        "vm_capability_planners_offline",
        "pass" if all_ok else "fail",
        {
            "runs": runs,
            "reference_boundary_and_fixture_invariants_ok": ref_good,
            "missing_reference_terms": missing_ref_phrases,
        },
        f"Offline VM/syscall planner suites, SyscallModes, Anti-FP, CR guard tests and boundary-rule reference checks all passed ({len(runs)} script checks)"
        if all_ok
        else "One or more offline VM capability planner suites or boundary reference markers failed.",
    )


def test_integrity_and_snapshot(output: Path) -> dict:
    targets = [
        ("Test-ReIatMapMergeAudit.py", []),
        ("Test-ReIatReceiptSchema.py", []),
        ("ReSnapshotPin.py", ["--self-test"]),
        ("Test-ReSnapshotPin.py", []),
    ]
    rows: list[dict] = []
    overall_pass = True
    for name, extra in targets:
        target_script = ROOT / "tools" / name
        if not target_script.is_file():
            rows.append({"script": name, "ok": False, "error": f"missing required file {target_script.name}"})
            overall_pass = False
            continue
        cli_env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
        completed = run([sys.executable, "-B", str(target_script), *extra], timeout=180, cwd=output, env=cli_env)
        text_out = completed.get("stdout") or ""
        parsed: dict = {}
        try:
            obj_full = json.loads(text_out.strip())
            if isinstance(obj_full, dict):
                parsed = obj_full
        except Exception:
            starts = [idx for idx, ch in enumerate(text_out) if ch == "{"]
            for idx in reversed(starts):
                try:
                    cand = json.loads(text_out[idx:])
                    if isinstance(cand, dict):
                        parsed = cand
                        break
                except Exception:
                    continue
        count_v = parsed.get("count")
        passed_v = parsed.get("passed")
        tests_v = parsed.get("tests")
        fail_list = parsed.get("failures")
        count_ok = isinstance(count_v, int) and int(count_v) > 0
        if passed_v is not None:
            passed_ok = int(passed_v) == int(count_v) if count_v is not None else False
        else:
            passed_ok = isinstance(tests_v, list) and len(tests_v) == count_v
            passed_v = len(tests_v) if isinstance(tests_v, list) else None
        good = bool(
            completed.get("exitCode") == 0
            and parsed.get("status") == "pass"
            and count_ok
            and passed_ok
            and not fail_list
            and "Traceback" not in (completed.get("stderr") or "")
        )
        rows.append({"script": name, "args": extra, "exit_code": completed.get("exitCode"), "status": parsed.get("status"), "count": count_v, "passed": parsed.get("passed") if parsed.get("passed") is not None else passed_v, "ok": good})
        overall_pass = overall_pass and good
    ok_all = overall_pass and all(r["ok"] for r in rows)
    return result(
        "integrity_and_snapshot_unit",
        "pass" if ok_all else "fail",
        {"runs": rows},
        f"Uniform IAT merge receipts, atomic merge tests, streaming input-snapshot SHA-256 pinning and label-safe i3/log word parsing all {len(rows)} suites passed"
        if ok_all
        else "One or more IAT receipt or input-snapshot pin suites failed on production tools.",
    )


def test_headless_vmm_and_disposable_labs(output: Path) -> dict:
    targets = [
        ("Test-ReCustomVmmLab.py", 90, 35),
        ("Test-ReDisposableLiveLab.py", 150, 36),
    ]
    rows: list[dict] = []
    ok_all = True
    cli_env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    for script_name, timeout_s, min_count in targets:
        script_path = ROOT / "tools" / script_name
        if not script_path.is_file():
            rows.append({"script": script_name, "ok": False, "error": "missing_script"})
            ok_all = False
            continue
        completed = run([sys.executable, "-B", str(script_path)], timeout=timeout_s, cwd=output, env=cli_env)
        stdout_text = completed.get("stdout") or ""
        parsed: dict = {}
        try:
            parsed = json.loads(stdout_text.strip())
        except Exception:
            for line in reversed(stdout_text.splitlines()):
                if line.strip().startswith("{"):
                    try:
                        parsed = json.loads(line.strip())
                        break
                    except Exception:
                        continue
        cnt = parsed.get("count")
        passed_v = parsed.get("passed")
        failed_v = parsed.get("failed")
        row_ok = bool(
            completed.get("exitCode") == 0
            and parsed.get("status") == "pass"
            and isinstance(cnt, int) and cnt >= min_count
            and passed_v == cnt
            and failed_v == 0
            and not parsed.get("failures")
            and "Traceback" not in (completed.get("stderr") or "")
        )
        rows.append({
            "script": script_name, "exit_code": completed.get("exitCode"),
            "status": parsed.get("status"), "count": cnt, "passed": passed_v, "failed": failed_v,
            "ok": row_ok, "failure_sample": (parsed.get("failures") or [])[:2],
        })
        ok_all = ok_all and row_ok

    mcp_example = ROOT / "config" / "mcp.windbg-tool.example.json"
    mcp_ok = False
    try:
        mcp_doc = json.loads(mcp_example.read_text(encoding="utf-8"))
        w = (mcp_doc.get("mcpServers") or {}).get("windbg-ttd") or {}
        mcp_ok = w.get("args") == ["mcp"] and isinstance(w.get("command"), str) and bool(w.get("command"))
    except Exception:
        mcp_ok = False
    ok_all = ok_all and mcp_ok
    return result(
        "headless_vmm_and_disposable_labs_unit",
        "pass" if ok_all else "fail",
        {"runs": rows, "windbg_tool_mcp_example_ok": mcp_ok},
        "ReCustomVmmLab (35+) and ReDisposableLiveLab (36+) deterministic offline suites plus MCP config example passed; zero live Hyper-V calls"
        if ok_all else "One or more custom VMM/disposable lab suites or MCP example check failed",
    )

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
    pe_reb = run([sys.executable, str(ROOT / "tools" / "Test-RePeFromDump.py")], timeout=60)
    pe_reb_ok = pe_reb["exitCode"] == 0 and "PASS" in pe_reb["stdout"]
    ok = ida_ok and md_ok and opq_ok and pe_reb_ok
    return result("targeted_and_minidump", "pass" if ok else "fail",
                  {"targetedExit": comp["exitCode"], "minidumpOk": md_ok, "opaqueCfgOk": opq_ok, "peFromDumpOk": pe_reb_ok},
                  ".pdata + recursive-descent targeted decompilation, discontinuous minidump carving, RePeFromDump PE rebuild, and opaque-predicate CFG soundness passed" if ok else "targeted decompile, minidump, PE rebuild, or ReOpaqueCfg test failed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "cases" / ".scratch" / "workflow-smoke")
    parser.add_argument("--network", action="store_true", help="run the live Firecrawl scrape")
    parser.add_argument("--gui", action="store_true", help="run the ReClass GUI startup/close test")
    parser.add_argument("--live-vm", action="store_true", help="run the real Hyper-V guest acceptance test; may create/start/restore the lab VM")
    parser.add_argument("--require-all", action="store_true", help="return 2 unless every selected test passes")
    parser.add_argument("--only", default="", help="Comma-separated test function names to run exclusively (e.g. test_orchestration,test_knowledge,test_re_progress). Lets pure offline runs skip test_hyperv / test_hyperv_mcp PowerShell/MCP inventory cleanly.")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if not FIXTURE.is_file():
        parser.error(f"harmless fixture not found: {FIXTURE}; set RE_TEST_FIXTURE")

    tests = [test_ida_headless, test_ida_mcp, test_rizin, test_pe_triage,
             lambda out: test_static_tool("capa", out),
             lambda out: test_static_tool("floss", out),
             test_firecrawl_mcp, test_x64dbg, test_vmware_mcp, test_hyperv, test_hyperv_mcp, test_memory,
              test_knowledge, test_minidump_inspect, test_re_progress, test_stack_trace, test_hook_events, test_re_iat_map_audit,
              test_branch_consensus, test_context_layout_and_masks, test_native_loop_hook_plan,
             test_jcc_branch_safety, test_iat_throwinfo_and_sentinel_root,
             test_mred_extension, test_orchestration, test_prompt_rules, test_vm_reliability,
              test_targeted_and_minidump, test_vm_capability_planners_offline, test_integrity_and_snapshot,
              test_headless_vmm_and_disposable_labs]
    if args.live_vm:
        tests.append(test_hyperv_guest)
    if args.network:
        tests.append(test_firecrawl)
    if args.gui:
        tests.append(test_reclass)

    if args.only:
        wanted = {tok.strip() for tok in args.only.split(",") if tok.strip()}
        named = {getattr(fn, "__name__", ""): fn for fn in tests if getattr(fn, "__name__", "") and not getattr(fn, "__name__", "").startswith("<")}
        unknown = sorted(n for n in wanted if n not in named)
        if unknown:
            parser.error(f"--only contains unknown/inactive test function names: {unknown}; available: {sorted(named)}")
        tests = [named[n] for n in sorted(wanted)]

    results = []
    for test in tests:
        print(f"RUN {test.__name__ if hasattr(test, '__name__') else 'static_tool'}", flush=True)
        try:
            item = test(output)
        except Exception as exc:
            item = result(getattr(test, "__name__", "static_tool"), "fail", {"error": str(exc)}, str(exc))
        results.append(item)
        print(f"{item['status'].upper():7} {item['name']}: {item['message']}", flush=True)

    if not args.live_vm and not args.only:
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
