#!/usr/bin/env python3
"""Run one bounded IDA MCP session over seed strings and their callers."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("re_mcp_invoker", ROOT / "tools" / "Invoke-ReMcp.py")
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
Client = module.Client


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def structured(result: dict) -> dict:
    value = result.get("structuredContent")
    if isinstance(value, dict):
        return value
    for item in result.get("content", []):
        if item.get("type") == "text":
            try:
                parsed = json.loads(item.get("text", ""))
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
    return {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--session", required=True)
    parser.add_argument("--pattern", action="append", default=[])
    parser.add_argument("--max-functions", type=int, default=24)
    args = parser.parse_args()
    patterns = args.pattern or ["AUTH", "LOGIN", "token", "workspace", "autoexec", "NtProtectVirtualMemory", "config", "POST", "WebSocket", "RSA", "NtProtect", "LOCALAPPDATA"]
    args.out.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.setdefault("IDADIR", r"C:\Program Files\IDA Professional 9.1")
    env["PYTHONPATH"] = str(Path(env["IDADIR"]) / "idalib" / "python")
    client = Client(["idalib-mcp", "--stdio"], 180, env=env)
    manifest = {"input": str(args.input), "sha256": sha256(args.input), "session": args.session, "patterns": patterns, "queries": [], "functions": []}
    try:
        client.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "re-focused-ida", "version": "1.0"}})
        client.notify("notifications/initialized")
        opened = structured(client.request("tools/call", {"name": "idalib_open", "arguments": {"input_path": str(args.input), "run_auto_analysis": True, "session_id": args.session}}))
        (args.out / "open.json").write_text(json.dumps(opened, indent=2), encoding="utf-8")
        if opened.get("error") or opened.get("success") is False:
            raise RuntimeError(f"idalib_open failed: {opened}")
        manifest["opened"] = opened
        matches = []
        for index, pattern in enumerate(patterns):
            result = structured(client.request("tools/call", {"name": "find_regex", "arguments": {"pattern": pattern, "limit": 100, "database": args.session}}))
            (args.out / f"pattern-{index:02d}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
            manifest["queries"].append({"pattern": pattern, "count": result.get("n"), "matches": result.get("matches", [])})
            matches.extend(result.get("matches", []))
        caller_addresses = []
        for index, match in enumerate(matches):
            address = match.get("addr")
            if not address:
                continue
            result = structured(client.request("tools/call", {"name": "xrefs_to", "arguments": {"addrs": address, "limit": 50, "database": args.session}}))
            (args.out / f"xref-{index:03d}-{address.replace('0x','')}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
            for group in result.get("result", []):
                for xref in group.get("xrefs") or []:
                    fn = xref.get("fn") or {}
                    if fn.get("addr"):
                        caller_addresses.append(fn["addr"])
        unique = list(dict.fromkeys(caller_addresses))[: args.max_functions]
        for index, address in enumerate(unique):
            result = structured(client.request("tools/call", {"name": "analyze_function", "arguments": {"addr": address, "include_asm": False, "database": args.session}}))
            (args.out / f"function-{index:02d}-{address.replace('0x','')}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
            manifest["functions"].append({"addr": address, "name": result.get("name"), "size": result.get("size"), "strings": result.get("strings", []), "callers": result.get("callers", []), "callees": result.get("callees", [])})
        if unique:
            graph = structured(client.request("tools/call", {"name": "callgraph", "arguments": {"roots": unique[:6], "max_depth": 2, "max_nodes": 100, "max_edges": 250, "database": args.session}}))
            (args.out / "callgraph.json").write_text(json.dumps(graph, indent=2), encoding="utf-8")
        closed = structured(client.request("tools/call", {"name": "idalib_close", "arguments": {"session_id": args.session}}))
        manifest["closed"] = closed
    finally:
        client.close()
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"input": str(args.input), "patterns": len(patterns), "matches": sum(len(q["matches"]) for q in manifest["queries"]), "functions": manifest["functions"], "output": str(args.out)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
