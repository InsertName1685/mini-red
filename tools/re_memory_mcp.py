#!/usr/bin/env python3
"""Stdio MCP adapter for the canonical re_memory.py case store."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from re_memory import MemoryStore, resolve_case

ROOT = Path(__file__).resolve().parent.parent
CASE_ROOT = Path(os.environ.get("RE_CASE_ROOT", str(ROOT / "cases"))).resolve()
STORES: dict[str, MemoryStore] = {}


def store_for(value: str) -> MemoryStore:
    case = resolve_case(CASE_ROOT, value)
    key = str(case)
    if key not in STORES:
        STORES[key] = MemoryStore(case)
    return STORES[key]


def schema(required: list[str], properties: dict[str, Any]) -> dict[str, Any]:
    return {"type": "object", "required": required, "properties": properties, "additionalProperties": False}


CASE = {"type": "string", "description": "Case name relative to the workbench cases directory, or an absolute path inside it."}
ACTOR = {"type": "string", "description": "Stable agent/session identity; do not impersonate another agent."}
EVIDENCE = {"type": "array", "items": {"type": "string"}, "description": "REA Evidence IDs, artifact hashes, trace IDs, or source paths."}
TOOLS = [
    {"name": "case_init", "description": "Initialize or inspect durable memory for a case.", "inputSchema": schema(["case"], {"case": CASE, "question": {"type": "string"}, "actor": ACTOR})},
    {"name": "case_append", "description": "Append an immutable observation, finding, unknown, decision, or experiment event with evidence references.", "inputSchema": schema(["case", "kind", "text", "actor"], {"case": CASE, "kind": {"type": "string"}, "text": {"type": "string"}, "actor": ACTOR, "evidence": EVIDENCE, "tags": {"type": "array", "items": {"type": "string"}}, "status": {"type": "string"}, "confidence": {"type": "number", "minimum": 0, "maximum": 1}, "target_sha256": {"type": "string"}, "supersedes": {"type": "string"}, "metadata": {"type": "object"}})},
    {"name": "case_recall", "description": "Search case events using SQLite FTS5 (prefix matching), with optional kind/status/actor filters. Excludes superseded events by default; set include_superseded=true to return them with stale and superseded_by fields.", "inputSchema": schema(["case"], {"case": CASE, "query": {"type": "string"}, "kind": {"type": "string"}, "status": {"type": "string"}, "actor": ACTOR, "limit": {"type": "integer", "minimum": 1, "maximum": 100}, "include_superseded": {"type": "boolean", "default": False}})},
    {"name": "case_handoff", "description": "Write a durable handoff with next steps, open questions, and pinned event IDs.", "inputSchema": schema(["case", "actor", "summary"], {"case": CASE, "actor": ACTOR, "recipient": {"type": "string"}, "summary": {"type": "string"}, "next_steps": {"type": "array", "items": {"type": "string"}}, "open_questions": {"type": "array", "items": {"type": "string"}}, "refs": {"type": "array", "items": {"type": "string"}}})},
    {"name": "case_resume", "description": "Resume a handoff and resolve pinned events, marking superseded references stale. Returns each pinned event once.", "inputSchema": schema(["case"], {"case": CASE, "recipient": {"type": "string"}, "handoff_id": {"type": "string"}})},
    {"name": "case_checkpoint", "description": "Create a consistent SQLite backup and SHA-256 manifest for resumable long-horizon work.", "inputSchema": schema(["case", "label"], {"case": CASE, "label": {"type": "string"}, "actor": ACTOR})},
    {"name": "case_acquire", "description": "Acquire or renew an expiring exclusive lease. Renewal of an active lease requires its owner token.", "inputSchema": schema(["case", "resource", "owner"], {"case": CASE, "resource": {"type": "string"}, "owner": ACTOR, "ttl": {"type": "integer", "minimum": 5, "maximum": 86400}, "token": {"type": "string"}})},
    {"name": "case_release", "description": "Release a resource lease using its owner and token.", "inputSchema": schema(["case", "resource", "owner", "token"], {"case": CASE, "resource": {"type": "string"}, "owner": ACTOR, "token": {"type": "string"}})},
    {"name": "case_status", "description": "Return compact event counts, active leases, latest handoff ID, and case metadata without duplicating handoff payloads.", "inputSchema": schema(["case"], {"case": CASE})},
]


def call(name: str, args: dict[str, Any]) -> Any:
    store = store_for(args["case"])
    if name == "case_init":
        return store.init(args.get("question", ""), args.get("actor", "case-initializer"))
    if name == "case_append":
        payload = dict(args.get("metadata", {}))
        if args.get("target_sha256"):
            payload["target_sha256"] = args["target_sha256"]
        return store.append(args["kind"], args["text"], args["actor"], evidence=args.get("evidence"), tags=args.get("tags"), status=args.get("status", "open"), confidence=args.get("confidence"), supersedes=args.get("supersedes"), payload=payload)
    if name == "case_recall":
        limit = args.get("limit", 20)
        result = store.recall(args.get("query", ""), kind=args.get("kind"), status=args.get("status"), limit=100 if args.get("actor") else limit, include_superseded=bool(args.get("include_superseded", False)))
        if args.get("actor"):
            result = [item for item in result if item["actor"] == args["actor"]][:limit]
        return {"events": result, "count": len(result)}
    if name == "case_handoff":
        return store.handoff(args["actor"], args["summary"], recipient=args.get("recipient"), next_steps=args.get("next_steps"), open_questions=args.get("open_questions"), refs=args.get("refs"), compact=True)
    if name == "case_resume":
        return store.resume(recipient=args.get("recipient"), handoff_id=args.get("handoff_id"), compact=True)
    if name == "case_checkpoint":
        return store.checkpoint(args["label"], args.get("actor", "case-coordinator"))
    if name == "case_acquire":
        return store.acquire(args["resource"], args["owner"], args.get("ttl", 300), token=args.get("token"))
    if name == "case_release":
        return store.release(args["resource"], args["owner"], args["token"])
    if name == "case_status":
        result = store.status()
        result["event_count"] = result["events"]
        return result
    raise ValueError(f"unknown tool: {name}")


def send(message: dict[str, Any], framing: str) -> None:
    body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "lsp":
        sys.stdout.buffer.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
    else:
        sys.stdout.buffer.write(body + b"\n")
    sys.stdout.buffer.flush()


def read_message() -> tuple[dict[str, Any] | None, str | None]:
    first = sys.stdin.buffer.readline()
    if not first:
        return None, None
    if first.lower().startswith(b"content-length:"):
        headers: dict[str, str] = {}
        line = first
        while line not in (b"\r\n", b"\n", b""):
            key, _, value = line.decode("ascii", "replace").partition(":")
            headers[key.lower().strip()] = value.strip()
            line = sys.stdin.buffer.readline()
        try:
            length = int(headers.get("content-length", "0"))
            if length <= 0 or length > 16 * 1024 * 1024:
                return {}, "lsp"
            return json.loads(sys.stdin.buffer.read(length)), "lsp"
        except (ValueError, json.JSONDecodeError):
            return {}, "lsp"
    try:
        return json.loads(first), "ndjson"
    except json.JSONDecodeError:
        return {}, "ndjson"


def main() -> int:
    while True:
        request, framing = read_message()
        if request is None:
            break
        if not request:
            continue
        method = request.get("method")
        request_id = request.get("id")
        if method == "notifications/initialized":
            continue
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": request_id, "result": {"protocolVersion": request.get("params", {}).get("protocolVersion", "2024-11-05"), "capabilities": {"tools": {"listChanged": False}}, "serverInfo": {"name": "re-case-memory", "version": "1.0.0"}}}, framing)
        elif method == "ping":
            send({"jsonrpc": "2.0", "id": request_id, "result": {}}, framing)
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}}, framing)
        elif method == "tools/call":
            params = request.get("params", {})
            try:
                value = call(params.get("name", ""), params.get("arguments", {}))
                send({"jsonrpc": "2.0", "id": request_id, "result": {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}], "structuredContent": value}}, framing)
            except Exception as exc:
                send({"jsonrpc": "2.0", "id": request_id, "result": {"content": [{"type": "text", "text": str(exc)}], "isError": True}}, framing)
        elif method == "shutdown":
            send({"jsonrpc": "2.0", "id": request_id, "result": None}, framing)
        elif request_id is not None:
            send({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "method not found"}}, framing)
    for store in STORES.values():
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
