#!/usr/bin/env python3
"""Durable, case-scoped evidence and coordination memory.

SQLite/WAL is the canonical store. Events are append-only; handoffs pin exact
IDs and resume reports references that have since been superseded. No network,
model calls, embeddings, or third-party packages are required.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
KIND_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    actor TEXT NOT NULL,
    text TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'open',
    confidence REAL,
    created_utc TEXT NOT NULL,
    supersedes TEXT
);
CREATE INDEX IF NOT EXISTS events_kind_idx ON events(kind, id DESC);
CREATE INDEX IF NOT EXISTS events_status_idx ON events(status, id DESC);
CREATE INDEX IF NOT EXISTS events_supersedes_idx ON events(supersedes);
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    text, payload, content='events', content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS events_fts_insert AFTER INSERT ON events BEGIN
    INSERT INTO events_fts(rowid, text, payload) VALUES (new.id, new.text, new.payload);
END;
CREATE TABLE IF NOT EXISTS handoffs (
    id INTEGER PRIMARY KEY,
    handoff_id TEXT NOT NULL UNIQUE,
    actor TEXT NOT NULL,
    recipient TEXT,
    summary TEXT NOT NULL,
    next_steps TEXT NOT NULL DEFAULT '[]',
    open_questions TEXT NOT NULL DEFAULT '[]',
    refs TEXT NOT NULL DEFAULT '[]',
    created_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS handoffs_recipient_idx ON handoffs(recipient, id DESC);
CREATE TABLE IF NOT EXISTS leases (
    resource TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    token TEXT NOT NULL,
    acquired_utc REAL NOT NULL,
    expires_utc REAL NOT NULL,
    metadata TEXT NOT NULL DEFAULT '{}'
);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def clean_name(value: str, field: str = "name") -> str:
    if not isinstance(value, str) or not NAME_RE.fullmatch(value):
        raise ValueError(f"{field} must match {NAME_RE.pattern}")
    return value


def clean_kind(value: str) -> str:
    if not isinstance(value, str) or not KIND_RE.fullmatch(value):
        raise ValueError("kind must be a lowercase identifier")
    return value


def json_text(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def row_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    result = dict(row)
    for key in ("payload", "next_steps", "open_questions", "refs", "metadata"):
        if key in result and isinstance(result[key], str):
            try:
                result[key] = json.loads(result[key])
            except json.JSONDecodeError:
                pass
    return result


class MemoryStore:
    def __init__(self, case: str | os.PathLike[str]):
        self.case = Path(case).resolve()
        self.memory = self.case / "memory"
        self.memory.mkdir(parents=True, exist_ok=True)
        self.db_path = self.memory / "case.db"
        self.conn = sqlite3.connect(self.db_path, timeout=15, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout=15000")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)
        self.conn.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('schema',?)", (str(SCHEMA_VERSION),))

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "MemoryStore":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def init(self, question: str = "", actor: str = "case-initializer") -> dict[str, Any]:
        self.conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('question',?)", (question,))
        self.conn.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('created_utc',?)", (now(),))
        if self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0:
            self.append("case_initialized", "Case memory initialized.", actor, status="closed")
        return self.status()

    def append(self, kind: str, text: str, actor: str, *, evidence: list[str] | None = None,
               confidence: float | None = None, status: str = "open", tags: list[str] | None = None,
               supersedes: str | None = None, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        clean_kind(kind)
        if not isinstance(text, str) or not text.strip() or len(text) > 200_000:
            raise ValueError("text must be non-empty and at most 200000 characters")
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 128:
            raise ValueError("actor must be non-empty and at most 128 characters")
        if confidence is not None and not 0 <= float(confidence) <= 1:
            raise ValueError("confidence must be between 0 and 1")
        if supersedes is not None and self.conn.execute("SELECT 1 FROM events WHERE event_id=?", (supersedes,)).fetchone() is None:
            raise ValueError(f"supersedes references an unknown event: {supersedes}")
        body = dict(payload or {})
        body["evidence_ids"] = list(evidence or [])
        body["tags"] = list(tags or [])
        event_id = "ev_" + uuid.uuid4().hex
        self.conn.execute(
            "INSERT INTO events(event_id,kind,actor,text,payload,status,confidence,created_utc,supersedes) VALUES(?,?,?,?,?,?,?,?,?)",
            (event_id, kind, actor.strip(), text.strip(), json_text(body), status, confidence, now(), supersedes),
        )
        return self._event_view(self.conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone())

    def _event_view(self, row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        item = row_dict(row) if isinstance(row, sqlite3.Row) else dict(row)
        item["id"] = item["event_id"]
        revision = 1
        previous = item.get("supersedes")
        seen = set()
        while previous and previous not in seen:
            seen.add(previous)
            revision += 1
            parent = self.conn.execute("SELECT supersedes FROM events WHERE event_id=?", (previous,)).fetchone()
            previous = parent[0] if parent else None
        item["revision"] = revision
        payload = item.get("payload") or {}
        if isinstance(payload, dict) and payload.get("target_sha256"):
            item["target_sha256"] = payload["target_sha256"]
        superseder = self.conn.execute("SELECT event_id FROM events WHERE supersedes=? ORDER BY id DESC LIMIT 1", (item["event_id"],)).fetchone()
        item["stale"] = superseder is not None
        item["superseded_by"] = superseder[0] if superseder else None
        return item

    def _events(self, rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
        return [self._event_view(row) for row in rows]

    def recall(self, query: str = "", *, kind: str | None = None, status: str | None = None, limit: int = 20, include_superseded: bool = False) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 100))
        clauses: list[str] = []
        params: list[Any] = []
        terms = re.findall(r"[\w]+", query, flags=re.UNICODE)[:16] if query.strip() else []
        if terms:
            match = " AND ".join('"' + term.replace('"', '""') + '"*' for term in terms)
            clauses.append("events_fts MATCH ?")
            params.append(match)
        if not include_superseded:
            clauses.append("e.event_id NOT IN (SELECT supersedes FROM events WHERE supersedes IS NOT NULL)")
        if kind:
            clauses.append("e.kind=?")
            params.append(clean_kind(kind))
        if status:
            clauses.append("e.status=?")
            params.append(status)
        where = "WHERE " + " AND ".join(clauses) if clauses else ""
        if terms:
            sql = f"SELECT e.* FROM events_fts JOIN events e ON e.id=events_fts.rowid {where} ORDER BY bm25(events_fts) LIMIT ?"
        else:
            sql = f"SELECT e.* FROM events e {where} ORDER BY e.id DESC LIMIT ?"
        params.append(limit)
        return self._events(list(self.conn.execute(sql, params)))

    def handoff(self, actor: str, summary: str, *, recipient: str | None = None,
                next_steps: list[str] | None = None, open_questions: list[str] | None = None,
        refs: list[str] | None = None,
        compact: bool = False,
    ) -> dict[str, Any]:
        refs = list(refs or [])
        for ref in refs:
            if self.conn.execute("SELECT 1 FROM events WHERE event_id=?", (ref,)).fetchone() is None:
                raise ValueError(f"handoff references an unknown event: {ref}")
        handoff_id = "ho_" + uuid.uuid4().hex
        created = now()
        next_steps = list(next_steps or [])
        open_questions = list(open_questions or [])
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute("INSERT INTO handoffs(handoff_id,actor,recipient,summary,next_steps,open_questions,refs,created_utc) VALUES(?,?,?,?,?,?,?,?)", (handoff_id, actor, recipient, summary, json_text(next_steps), json_text(open_questions), json_text(refs), created))
            event_id = "ev_" + uuid.uuid4().hex
            payload = json_text({"handoff_id": handoff_id, "recipient": recipient, "refs": refs, "next_steps": next_steps, "open_questions": open_questions})
            self.conn.execute("INSERT INTO events(event_id,kind,actor,text,payload,status,created_utc) VALUES(?,?,?,?,?,?,?)", (event_id, "handoff", actor, summary, payload, "open", created))
            self.conn.execute("COMMIT")
        except Exception:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
            raise
        return self.resume(recipient=recipient, handoff_id=handoff_id, compact=compact)  # type: ignore[return-value]

    def resume(self, *, recipient: str | None = None, handoff_id: str | None = None, compact: bool = False) -> dict[str, Any] | None:
        if handoff_id:
            handoff = self.conn.execute("SELECT * FROM handoffs WHERE handoff_id=?", (handoff_id,)).fetchone()
        elif recipient:
            handoff = self.conn.execute("SELECT * FROM handoffs WHERE recipient=? OR recipient IS NULL ORDER BY CASE WHEN recipient=? THEN 0 ELSE 1 END, id DESC LIMIT 1", (recipient, recipient)).fetchone()
        else:
            handoff = self.conn.execute("SELECT * FROM handoffs ORDER BY id DESC LIMIT 1").fetchone()
        result = row_dict(handoff)
        if result is None:
            return None
        pinned = []
        for ref in result["refs"]:
            event = self.conn.execute("SELECT * FROM events WHERE event_id=?", (ref,)).fetchone()
            if event is None:
                pinned.append({"event_id": ref, "missing": True, "stale": True})
                continue
            superseded = self.conn.execute("SELECT event_id FROM events WHERE supersedes=? ORDER BY id DESC LIMIT 1", (ref,)).fetchone()
            item = self._event_view(event)
            item["stale"] = superseded is not None
            item["superseded_by"] = superseded[0] if superseded else None
            pinned.append(item)
        result["pinned"] = pinned
        result["stale_refs"] = [item["event_id"] for item in pinned if item.get("stale")]
        result["id"] = result["handoff_id"]
        result["next"] = result["next_steps"]
        result["open"] = result["open_questions"]
        if compact:
            return {key: result[key] for key in ("handoff_id", "actor", "recipient", "summary", "next_steps", "open_questions", "refs", "created_utc", "pinned", "stale_refs")}
        return result

    def checkpoint(self, label: str, actor: str = "case-coordinator") -> dict[str, Any]:
        clean_name(label, "checkpoint label")
        directory = self.memory / "checkpoints"
        directory.mkdir(parents=True, exist_ok=True)
        destination = directory / f"{label}.db"
        manifest_path = directory / f"{label}.json"
        if destination.exists() or manifest_path.exists():
            raise ValueError(f"checkpoint already exists: {label}")
        event = self.append("checkpoint", f"Checkpoint {label} created.", actor, status="closed", payload={"label": label})
        backup = sqlite3.connect(destination)
        try:
            self.conn.backup(backup)
        finally:
            backup.close()
        backup_hash = digest(destination)
        manifest = {"schema": SCHEMA_VERSION, "label": label, "created_utc": now(), "event_id": event["event_id"], "database": destination.name, "database_backup": str(destination), "database_sha256": backup_hash, "sha256": backup_hash, "status": self.status()}
        manifest_path.write_text(json_text(manifest) + "\n", encoding="utf-8")
        return manifest

    def acquire(self, resource: str, owner: str, ttl: int = 300, metadata: dict[str, Any] | None = None, token: str | None = None) -> dict[str, Any]:
        if not resource.strip() or len(resource) > 256 or not owner.strip() or len(owner) > 128:
            raise ValueError("resource and owner are required and bounded")
        ttl = max(5, min(int(ttl), 86400))
        current = time.time()
        renewal_token = token
        token = uuid.uuid4().hex
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            existing = self.conn.execute("SELECT * FROM leases WHERE resource=?", (resource,)).fetchone()
            if existing and existing["expires_utc"] > current:
                if existing["owner"] != owner or not renewal_token or existing["token"] != renewal_token:
                    self.conn.execute("ROLLBACK")
                    return {"acquired": False, "resource": resource, "owner": existing["owner"], "expires_utc": existing["expires_utc"], "reason": "active lease requires its owner token"}
                token = existing["token"]
            self.conn.execute("INSERT OR REPLACE INTO leases(resource,owner,token,acquired_utc,expires_utc,metadata) VALUES(?,?,?,?,?,?)", (resource, owner, token, current, current + ttl, json_text(metadata or {})))
            self.conn.execute("COMMIT")
        except Exception:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
            raise
        return {"acquired": True, "resource": resource, "owner": owner, "token": token, "expires_utc": current + ttl}

    def release(self, resource: str, owner: str, token: str) -> dict[str, Any]:
        cursor = self.conn.execute("DELETE FROM leases WHERE resource=? AND owner=? AND token=?", (resource, owner, token))
        return {"released": cursor.rowcount == 1, "resource": resource, "owner": owner}

    def status(self) -> dict[str, Any]:
        kinds = {row[0]: row[1] for row in self.conn.execute("SELECT kind,COUNT(*) FROM events GROUP BY kind")}
        statuses = {row[0]: row[1] for row in self.conn.execute("SELECT status,COUNT(*) FROM events GROUP BY status")}
        leases = [row_dict(row) for row in self.conn.execute("SELECT * FROM leases WHERE expires_utc>? ORDER BY resource", (time.time(),))]
        latest = self.conn.execute("SELECT handoff_id FROM handoffs ORDER BY id DESC LIMIT 1").fetchone()
        return {"schema": SCHEMA_VERSION, "case": str(self.case), "database": str(self.db_path), "events": sum(kinds.values()), "event_count": sum(kinds.values()), "by_kind": kinds, "by_status": statuses, "active_leases": leases, "latest_handoff": latest[0] if latest else None, "question": (self.conn.execute("SELECT value FROM meta WHERE key='question'").fetchone() or [""])[0]}

    def export(self, output: str | os.PathLike[str] | None = None) -> dict[str, Any]:
        path = Path(output).resolve() if output else self.memory / "export.json"
        data = {"schema": SCHEMA_VERSION, "exported_utc": now(), "case": str(self.case), "events": self._events(list(self.conn.execute("SELECT * FROM events ORDER BY id"))), "handoffs": [row_dict(row) for row in self.conn.execute("SELECT * FROM handoffs ORDER BY id")], "status": self.status()}
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, path)
        return {"path": str(path), "sha256": digest(path), "events": len(data["events"]), "handoffs": len(data["handoffs"])}


def resolve_case(root: Path, value: str) -> Path:
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = root / candidate
    candidate = candidate.resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError("case must be inside the configured case root") from exc
    if candidate == root.resolve():
        raise ValueError("case must name a case directory")
    return candidate


def cli() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=False, help="case directory")
    sub = parser.add_subparsers(dest="command", required=True)
    def case_arg(p):
        p.add_argument("--case", dest="sub_case", required=False, help=argparse.SUPPRESS)
    p = sub.add_parser("init"); case_arg(p); p.add_argument("--question", default=""); p.add_argument("--actor", default="case-initializer")
    p = sub.add_parser("append"); case_arg(p); p.add_argument("--kind", required=True); p.add_argument("--text", required=True); p.add_argument("--actor", default=os.environ.get("RE_AGENT", "unknown-agent")); p.add_argument("--evidence", action="append", default=[]); p.add_argument("--tag", action="append", default=[]); p.add_argument("--status", default="open"); p.add_argument("--confidence", type=float); p.add_argument("--supersedes")
    for name in ("recall", "query"):
        p = sub.add_parser(name); case_arg(p); p.add_argument("--query", default=""); p.add_argument("--kind"); p.add_argument("--status"); p.add_argument("--limit", type=int, default=20); p.add_argument("--include-superseded", action="store_true")
    p = sub.add_parser("handoff"); case_arg(p); p.add_argument("--actor", "--from-agent", dest="actor", required=True); p.add_argument("--recipient", "--to-agent", dest="recipient"); p.add_argument("--summary", required=True); p.add_argument("--next", action="append", default=[]); p.add_argument("--open", action="append", default=[]); p.add_argument("--ref", "--pin", dest="ref", action="append", default=[])
    p = sub.add_parser("resume"); case_arg(p); p.add_argument("--recipient", "--to-agent", dest="recipient"); p.add_argument("--handoff-id")
    p = sub.add_parser("checkpoint"); case_arg(p); p.add_argument("--label", required=True); p.add_argument("--actor", default="case-coordinator")
    p = sub.add_parser("acquire"); case_arg(p); p.add_argument("--resource", required=True); p.add_argument("--owner", required=True); p.add_argument("--ttl", type=int, default=300); p.add_argument("--token")
    p = sub.add_parser("release"); case_arg(p); p.add_argument("--resource", required=True); p.add_argument("--owner", required=True); p.add_argument("--token", required=True)
    p = sub.add_parser("status"); case_arg(p)
    p = sub.add_parser("brief"); case_arg(p); p.add_argument("--recipient", "--to-agent", dest="recipient")
    p = sub.add_parser("export"); case_arg(p); p.add_argument("--output")
    args = parser.parse_args()
    case = args.sub_case or args.case
    if not case:
        parser.error("--case is required")
    try:
        case_root = Path(os.environ.get("RE_CASE_ROOT", Path(__file__).resolve().parent.parent / "cases"))
        case = resolve_case(case_root, case)
        with MemoryStore(case) as store:
            if args.command == "init": output = store.init(args.question, args.actor)
            elif args.command == "append": output = store.append(args.kind, args.text, args.actor, evidence=args.evidence, tags=args.tag, status=args.status, confidence=args.confidence, supersedes=args.supersedes)
            elif args.command in {"recall", "query"}:
                events = store.recall(args.query, kind=args.kind, status=args.status, limit=args.limit, include_superseded=args.include_superseded)
                output = {"events": events, "count": len(events)}
            elif args.command == "handoff": output = store.handoff(args.actor, args.summary, recipient=args.recipient, next_steps=args.next, open_questions=args.open, refs=args.ref)
            elif args.command == "resume": output = {"handoff": store.resume(recipient=args.recipient, handoff_id=args.handoff_id)}
            elif args.command == "checkpoint": output = store.checkpoint(args.label, args.actor)
            elif args.command == "acquire": output = store.acquire(args.resource, args.owner, args.ttl, token=args.token)
            elif args.command == "release": output = store.release(args.resource, args.owner, args.token)
            elif args.command == "brief":
                status = store.status()
                output = dict(status)
                output["status"] = status
                output["handoff"] = store.resume(recipient=args.recipient)
            elif args.command == "export": output = store.export(args.output)
            else: output = store.status()
        print(json.dumps(output, ensure_ascii=False, indent=2))
        if isinstance(output, dict) and output.get("acquired") is False:
            return 3
        return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc), "type": type(exc).__name__}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(cli())
