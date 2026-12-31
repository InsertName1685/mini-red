#!/usr/bin/env python3
"""End-to-end tests for durable case memory and parallel-agent coordination."""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASE = ROOT / "cases" / ".scratch" / "memory-smoke"
CLI = ROOT / "tools" / "re_memory.py"
MCP = ROOT / "tools" / "re_memory_mcp.py"


def cli(command: str, *args: str, expected: int = 0) -> dict:
    completed = subprocess.run([sys.executable, str(CLI), "--case", str(CASE), command, *args], capture_output=True, text=True, timeout=45)
    if completed.returncode != expected:
        raise AssertionError(f"memory CLI {command} returned {completed.returncode}: {completed.stderr}")
    return json.loads(completed.stdout) if completed.stdout.strip() else {}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Mcp:
    def __init__(self):
        env = os.environ.copy()
        env["RE_CASE_ROOT"] = str(ROOT / "cases")
        self.process = subprocess.Popen([sys.executable, str(MCP)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        self.counter = 0

    def request(self, method: str, params: dict | None = None) -> dict:
        self.counter += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.counter, "method": method, "params": params or {}}).encode()
        self.process.stdin.write(f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        self.process.stdin.flush()
        headers = {}
        while True:
            line = self.process.stdout.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            key, _, value = line.decode().partition(":")
            headers[key.lower()] = value.strip()
        response = json.loads(self.process.stdout.read(int(headers["content-length"])))
        if "error" in response:
            raise AssertionError(response["error"])
        return response["result"]

    def close(self):
        try:
            self.request("shutdown")
        except Exception:
            pass
        self.process.stdin.close()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        stderr = self.process.stderr.read().decode(errors="replace")
        if self.process.returncode != 0:
            raise AssertionError(f"memory MCP exited {self.process.returncode}: {stderr}")


def main() -> int:
    if CASE.exists():
        shutil.rmtree(CASE)
    CASE.mkdir(parents=True)
    (CASE / "manifest.json").write_text(json.dumps({"schema": 1, "case": "memory-smoke", "artifacts": []}), encoding="utf-8")
    assertions = []
    cli("init", "--question", "Persistent parallel analysis test")
    assertions.append("case initialization")
    observation = cli("append", "--kind", "observation", "--actor", "scout-a", "--text", "Observed module.dll!0x14001230 dispatch the checker.", "--evidence", "sha256:fixture")
    unknown = cli("append", "--kind", "unknown", "--actor", "scout-a", "--text", "The indirect handler target remains unresolved.")
    assert observation["id"] != unknown["id"]
    recalled = cli("recall", "--query", "0x14001230")
    assert recalled["events"][0]["id"] == observation["id"]
    cli("recall", "--query=---")
    assertions.append("FTS recall and punctuation-only query")
    handoff = cli("handoff", "--from-agent", "scout-a", "--to-agent", "agent-b", "--summary", "Static dispatch found; runtime target remains open.", "--next", "Trace the indirect handler.", "--open", "Which handler executes?", "--pin", observation["id"])
    correction = cli("append", "--kind", "finding", "--actor", "scout-c", "--text", "A second pass corrected the dispatch interpretation.", "--supersedes", observation["id"])
    resumed = cli("resume", "--to-agent", "agent-b")
    packet = resumed["handoff"]
    assert packet["id"] == handoff["id"]
    assert packet["stale_refs"] == [observation["id"]]
    stale = [item for item in packet["pinned"] if item["event_id"] == observation["id"]]
    assert len(stale) == 1
    assert stale[0]["stale"] is True and stale[0]["superseded_by"] == correction["id"]
    assert stale[0]["revision"] == correction["revision"] - 1
    assert "resolved_pins" not in packet and "stale_pins" not in packet
    assertions.append("durable handoff and stale pinned-reference detection")

    # Superseded events must be excluded from normal recall and marked when included
    assert cli("recall", "--query", "0x14001230")["count"] == 0
    hist = cli("recall", "--query", "0x14001230", "--include-superseded")
    assert hist["count"] == 1 and hist["events"][0]["stale"] is True and hist["events"][0]["superseded_by"] == correction["id"]
    correction2 = cli("append", "--kind", "finding", "--actor", "scout-c", "--text", "Third pass: corrected dispatch interpretation revised again.", "--supersedes", correction["id"])
    active_dispatch = cli("recall", "--query", "corrected dispatch")
    assert active_dispatch["count"] == 1 and active_dispatch["events"][0]["id"] == correction2["id"] and active_dispatch["events"][0]["stale"] is False
    hash_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
    hash_ev = cli("append", "--kind", "observation", "--actor", "scout-a", "--text", f"Fixture hash = {hash_hex}")
    prefix_hit = cli("recall", "--query", "a1b2c3d4e5")
    assert prefix_hit["count"] == 1 and prefix_hit["events"][0]["id"] == hash_ev["id"]
    assertions.append("superseded recall exclusion, include_superseded history flags, and hash prefix search")
    checkpoint = cli("checkpoint", "--label", "phase-01")
    backup = Path(checkpoint["database_backup"])
    assert backup.is_file() and digest(backup) == checkpoint["database_sha256"]
    assertions.append("consistent SQLite checkpoint and SHA-256 manifest")
    first = cli("acquire", "--resource", "idb:fixture", "--owner", "agent-a", "--ttl", "60")
    contention = cli("acquire", "--resource", "idb:fixture", "--owner", "agent-b", "--ttl", "60", expected=3)
    assert first["acquired"] and not contention["acquired"]
    wrong_release = cli("release", "--resource", "idb:fixture", "--owner", "agent-a", "--token", "wrong")
    assert not wrong_release["released"]
    assert cli("release", "--resource", "idb:fixture", "--owner", "agent-a", "--token", first["token"])["released"]
    second = cli("acquire", "--resource", "idb:fixture", "--owner", "agent-b", "--ttl", "60")
    assert second["acquired"]
    cli("release", "--resource", "idb:fixture", "--owner", "agent-b", "--token", second["token"])
    assertions.append("exclusive lease contention and token-checked release")

    before = cli("brief")["event_count"]
    def worker(index: int) -> None:
        for sequence in range(5):
            cli("append", "--kind", "observation", "--actor", f"worker-{index}", "--text", f"Parallel worker {index} event {sequence} with independent evidence.", "--evidence", f"worker:{index}:{sequence}")
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(worker, range(4)))
    after = cli("brief")["event_count"]
    assert after == before + 20, (before, after)
    persisted = cli("recall", "--query", "Parallel", "--limit", "100")
    assert persisted["count"] == 20
    assertions.append("20 concurrent process writers with no lost events")

    mcp = Mcp()
    try:
        initialized = mcp.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "memory-smoke", "version": "1"}})
        assert initialized["serverInfo"]["name"] == "re-case-memory"
        tools = mcp.request("tools/list")["tools"]
        assert len(tools) == 9
        status = mcp.request("tools/call", {"name": "case_status", "arguments": {"case": ".scratch/memory-smoke"}})
        assert status["structuredContent"]["events"] == after
        appended = mcp.request("tools/call", {"name": "case_append", "arguments": {"case": ".scratch/memory-smoke", "kind": "decision", "actor": "mcp-agent", "text": "MCP writers share the same durable case store.", "evidence": ["memory-smoke"]}})
        assert appended["structuredContent"]["kind"] == "decision"
        mcp_recall = mcp.request("tools/call", {"name": "case_recall", "arguments": {"case": ".scratch/memory-smoke", "query": "0x14001230"}})
        assert mcp_recall["structuredContent"]["count"] == 0
        mcp_hist = mcp.request("tools/call", {"name": "case_recall", "arguments": {"case": ".scratch/memory-smoke", "query": "0x14001230", "include_superseded": True}})
        assert mcp_hist["structuredContent"]["count"] == 1 and mcp_hist["structuredContent"]["events"][0]["stale"] is True
        mcp_prefix = mcp.request("tools/call", {"name": "case_recall", "arguments": {"case": ".scratch/memory-smoke", "query": "a1b2c3d4e5"}})
        assert mcp_prefix["structuredContent"]["count"] == 1 and mcp_prefix["structuredContent"]["events"][0]["id"] == hash_ev["id"]
        boundary = mcp.request("tools/call", {"name": "case_status", "arguments": {"case": "../outside"}})
        assert boundary.get("isError") is True
    finally:
        mcp.close()
    assertions.append("real MCP initialize/tools/list/calls and case-root boundary")
    bad = subprocess.run([sys.executable, str(CLI), "append", "--case", str(CASE), "--kind", "finding", "--actor", "bad", "--text", "invalid reference", "--supersedes", "ev_missing"], capture_output=True, text=True, timeout=30)
    assert bad.returncode == 2
    assertions.append("invalid supersession rejection")
    result = {"status": "pass", "case": str(CASE), "assertions": assertions, "eventCount": cli("brief")["event_count"], "checkpoint": str(backup), "mcpTools": len(tools)}
    output = CASE / "memory-smoke-result.json"
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
