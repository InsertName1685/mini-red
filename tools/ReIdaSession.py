#!/usr/bin/env python3
"""Run a bounded IDA MCP query plan in one explicitly owned database session."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("re_mcp_invoker", ROOT / "tools" / "Invoke-ReMcp.py")
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
Client = module.Client


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--session", required=True)
    parser.add_argument("--plan", required=True, type=Path, help="JSON list of {tool, arguments} objects")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--auto-analysis", action="store_true")
    parser.add_argument("--keep-open", action="store_true")
    args = parser.parse_args()
    target = args.input.resolve()
    if not target.is_file():
        parser.error(f"target not found: {target}")
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    if not isinstance(plan, list) or len(plan) > 100:
        parser.error("plan must be a list of at most 100 operations")
    args.output.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.setdefault("IDADIR", r"C:\Program Files\IDA Professional 9.1")
    env.setdefault("PYTHONPATH", env["IDADIR"] + r"\idalib\python")
    os.environ.update(env)
    client = Client(["idalib-mcp", "--stdio"], 300)
    manifest = {"schema": 1, "target": str(target), "sha256": hashlib.sha256(target.read_bytes()).hexdigest(), "session": args.session, "startedUtc": datetime.now(timezone.utc).isoformat(), "operations": []}
    try:
        client.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "re-ida-session", "version": "1.0"}})
        client.notify("notifications/initialized")
        opened = client.request("tools/call", {"name": "idalib_open", "arguments": {"input_path": str(target), "session_id": args.session, "run_auto_analysis": args.auto_analysis}})
        (args.output / "open.json").write_text(json.dumps(opened, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        for index, operation in enumerate(plan):
            tool = operation["tool"]
            arguments = dict(operation.get("arguments", {}))
            arguments["database"] = args.session
            result = client.request("tools/call", {"name": tool, "arguments": arguments})
            filename = args.output / f"{index:03d}-{tool}.json"
            filename.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            manifest["operations"].append({"index": index, "tool": tool, "arguments": arguments, "output": filename.name})
        if not args.keep_open:
            closed = client.request("tools/call", {"name": "idalib_close", "arguments": {"session_id": args.session}})
            (args.output / "close.json").write_text(json.dumps(closed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        manifest["finishedUtc"] = datetime.now(timezone.utc).isoformat()
        (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps({"target": str(target), "session": args.session, "operations": len(plan), "output": str(args.output)}, indent=2))
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
