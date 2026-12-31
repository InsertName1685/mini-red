#!/usr/bin/env python3
"""Compact, local FTS discovery over the curated RE knowledge catalog."""
from __future__ import annotations
import argparse, json, re, sqlite3, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "knowledge" / "entries.jsonl"
DB = ROOT / "knowledge" / "index.sqlite"
CATEGORIES = {"ntapi", "pe", "obfuscation", "anti-analysis", "injection", "kernel", "auth", "game", "dynamic", "workflow"}
REQUIRED = {"id", "category", "title", "summary", "when_to_use", "keywords", "caveats", "probe", "sources", "evidence", "confidence", "last_reviewed"}

def load_entries():
    entries, ids = [], set()
    for line_no, line in enumerate(SOURCE.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"entries.jsonl:{line_no}: {exc}") from exc
        missing = REQUIRED - item.keys()
        if missing:
            raise ValueError(f"entries.jsonl:{line_no}: missing {sorted(missing)}")
        if item["id"] in ids:
            raise ValueError(f"duplicate catalog id: {item['id']}")
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", item["id"]):
            raise ValueError(f"invalid catalog id: {item['id']}")
        if item["category"] not in CATEGORIES:
            raise ValueError(f"invalid category: {item['category']}")
        if not isinstance(item["keywords"], list) or not item["keywords"]:
            raise ValueError(f"keywords must be a non-empty list: {item['id']}")
        if not isinstance(item["sources"], list) or not item["sources"]:
            raise ValueError(f"sources must be a non-empty list: {item['id']}")
        ids.add(item["id"])
        entries.append(item)
    if not entries:
        raise ValueError("knowledge catalog is empty")
    return entries

def build():
    entries = load_entries()
    DB.parent.mkdir(parents=True, exist_ok=True)
    temp = DB.with_suffix(".tmp")
    if temp.exists():
        temp.unlink()
    con = sqlite3.connect(temp)
    try:
        con.executescript("""
        CREATE TABLE entries(id TEXT PRIMARY KEY, category TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL);
        CREATE VIRTUAL TABLE search USING fts5(id UNINDEXED, title, body, tokenize='unicode61');
        """)
        for item in entries:
            body = "\n".join([item["summary"], item["when_to_use"], " ".join(item["keywords"]), item["caveats"], item["probe"], " ".join(item["sources"])])
            con.execute("INSERT INTO entries VALUES(?,?,?,?)", (item["id"], item["category"], item["title"], body))
            con.execute("INSERT INTO search VALUES(?,?,?)", (item["id"], item["title"], body))
        con.commit()
    finally:
        con.close()
    temp.replace(DB)
    return len(entries)

def connection():
    if not DB.exists() or DB.stat().st_mtime < SOURCE.stat().st_mtime:
        build()
    return sqlite3.connect(f"file:{DB.as_posix()}?mode=ro", uri=True)

def compact(item):
    return {key: item[key] for key in ("id", "category", "title", "summary", "keywords", "sources")}

def search(query, category=None, limit=8):
    terms = re.findall(r"[\w.+#-]+", query, re.UNICODE)
    con = connection()
    try:
        rows = []
        if terms:
            expression = " AND ".join('"' + term.replace('"', '""') + '"' for term in terms)
            sql = "SELECT e.id,e.title,e.category,e.body FROM search s JOIN entries e ON e.id=s.id WHERE search MATCH ?"
            params = [expression]
            if category:
                sql += " AND e.category=?"
                params.append(category)
            sql += " ORDER BY rank LIMIT ?"
            params.append(limit)
            rows = con.execute(sql, params).fetchall()
        if not rows:
            # Fallback is deliberately bounded and OR-based for punctuation/API variants.
            sql = "SELECT id,title,category,body FROM entries"
            params = []
            if category:
                sql += " WHERE category=?"
                params.append(category)
            candidates = con.execute(sql, params).fetchall()
            lowered = [term.lower() for term in terms]
            scored = []
            for row in candidates:
                haystack = (row[1] + " " + row[3]).lower()
                score = sum(haystack.count(term) for term in lowered)
                if score:
                    scored.append((score, row))
            rows = [row for _, row in sorted(scored, key=lambda pair: (-pair[0], pair[1][0]))[:limit]]
        by_id = {item["id"]: item for item in load_entries()}
        return [dict(compact(by_id[row[0]]), score=index) for index, row in enumerate(rows)]
    finally:
        con.close()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("build")
    sub.add_parser("check")
    sub.add_parser("stats")
    for name in ("search", "list"):
        p = sub.add_parser(name)
        if name == "search":
            p.add_argument("--query", required=True)
        p.add_argument("--category", choices=sorted(CATEGORIES))
        p.add_argument("--limit", type=int, default=8)
    p = sub.add_parser("get")
    p.add_argument("--id", required=True)
    args = parser.parse_args()
    if args.command == "build":
        print(json.dumps({"status": "built", "entries": build(), "database": str(DB)}))
    elif args.command == "check":
        entries = load_entries()
        print(json.dumps({"status": "pass", "entries": len(entries), "categories": sorted({x["category"] for x in entries})}))
    elif args.command == "stats":
        entries = load_entries()
        counts = {}
        for item in entries:
            counts[item["category"]] = counts.get(item["category"], 0) + 1
        print(json.dumps({"entries": len(entries), "categories": counts}, indent=2))
    elif args.command == "get":
        item = next((x for x in load_entries() if x["id"] == args.id), None)
        if item is None:
            raise SystemExit(f"unknown knowledge id: {args.id}")
        print(json.dumps(item, indent=2, ensure_ascii=False))
    elif args.command == "list":
        items = load_entries()
        if args.category:
            items = [x for x in items if x["category"] == args.category]
        print(json.dumps([compact(x) for x in items[:max(1, args.limit)]], indent=2, ensure_ascii=False))
    else:
        print(json.dumps(search(args.query, args.category, max(1, min(args.limit, 50))), indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
