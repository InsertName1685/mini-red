#!/usr/bin/env python3
import json, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "tools" / "ReKnowledge.py"

def run(*args):
    result = subprocess.run([sys.executable, str(CLI), *args], cwd=ROOT, text=True, capture_output=True, check=True)
    return json.loads(result.stdout)

def main():
    check = run("check")
    assert check["status"] == "pass" and check["entries"] >= 40
    first = run("build")
    second = run("build")
    assert first["entries"] == second["entries"]
    queries = {
        "ProcessDebugPort anti debug": "process-debug-port",
        "devirtualization symbolic execution": "symbolic-devirtualization-coverage",
        "NtQueryInformationProcess": "ntqueryinformationprocess-debug-classes",
        "DPAPI license token": "dpapi-secrets",
        "MinHook trampoline": "minhook-trampoline-repair",
    }
    observed = {}
    for query, expected in queries.items():
        rows = run("search", "--query", query, "--limit", "8")
        assert rows, query
        observed[query] = [row["id"] for row in rows]
        assert any(expected in row["id"] or expected.split("-")[0] in row["id"] for row in rows), (query, observed[query])
    item = run("get", "--id", "ntdoc-phnt-provenance")
    assert item["sources"] and item["caveats"] and item["probe"]
    assert run("search", "--query", "!!!", "--limit", "3") == []
    assert run("list", "--category", "kernel", "--limit", "2")
    print(json.dumps({"status": "pass", "entries": check["entries"], "queries": observed}, indent=2))

if __name__ == "__main__":
    main()
