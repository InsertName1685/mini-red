#!/usr/bin/env python3
"""Deterministic milestone progress and session-local milestone reflections for Mini Red.

State file: `<path>` (default `<cwd>/.mred/progress.json`, overridable with `--path` on any subcommand).
Writes are locked (OS advisory lock file) and atomic (same-directory temp file + fsync + os.replace).

Status values:
  done (alias: completed), active (aliases: in_progress, in-progress), pending, blocked.

Percentage rule (milestone-weighted estimate, NOT a probability of goal completion):
  Only milestones with finite weight > 0 participate in the weighted sum.
  percent = clamp(floor_half_up(100 * sum(done weights) / sum(all positive weights)), 0, 100).
  Zero milestones or sum(positive weights) == 0 -> percent 0 with note "no weighted milestones".

Corrupt state policy (identical in Python CLI and JS extension renderer):
  Missing file -> default empty state, exists=False (read never creates the file).
  Invalid JSON or non-object root -> with default recovery, rename to `<file>.corrupt` (or `.corrupt.2`,
  `.corrupt.3`, ... if already present — backups are never overwritten) and continue from a fresh
  empty state with an explicit warning naming the backup path. With `--strict-state` (or
  `load_state(..., quarantine=False)`), leave the file untouched and raise/exit 2 with a clean error.

Stage reflection linkage (Feature A):
  `complete <id> [--lesson ...] [--adjustment ...] [--worked ...] [--waste ...]` marks a milestone
  done on an explicit completion event and records a structured session-local reflection in
  `state["reflections"]` (history capped at 200 entries, text fields <=300 chars) and carried
  `state["lessons"]` (last 5 lessons, each lesson/adjustment <=300 chars). Rendered carried recap is
  hard-capped at MAX_CARRIED_SUMMARY_CHARS (2500 chars). `done` is a bare status transition without
  recording a reflection. Durable promotion to knowledge/entries.jsonl is NEVER automatic: promote
  only generalizable methods via `tools/Merge-ReKnowledge.py --apply` after dedup (`ReKnowledge.py
  search`) and HTTP 200 primary-source verification.

CLI examples:
  python tools/ReProgress.py init --goal "Reconstruct validator"
  python tools/ReProgress.py add m1 --title "Map IAT slots" --weight 3
  python tools/ReProgress.py set m2 --title "Verify lock usage" --weight 1 --status active
  python tools/ReProgress.py complete m1 --lesson "Audit EAT offline first" --adjustment "Run ReIatMapAudit before VM"
  python tools/ReProgress.py show --json --path F:/case/.mred/progress.json

Pure offline hook stop-loss event replay (never calls LLMs, never mutates state/progress files):
  python tools/ReProgress.py --hook-events-json path/to/events.json
  python tools/ReProgress.py hook-events path/to/events.json --path optional/progress.json
  Accepts JSON event arrays, JSONL lines, or `{"events": [...], "progress": {...}, "options": {...}}`.
  State files (if specified) are read strictly with quarantine disabled (zero moves/backups). Emits JSON
  with `status: "ok"`, `mode: "hook_events_replay"`, `verdicts` and counts; exit 2 on invalid input JSON/path.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import math
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

SCHEMA_VERSION = 1
STATUSES = ("done", "active", "pending", "blocked")
STATUS_ALIASES = {
    "done": "done",
    "completed": "done",
    "active": "active",
    "in_progress": "active",
    "in-progress": "active",
    "pending": "pending",
    "blocked": "blocked",
}
STATUS_MARKERS = {"done": "[x]", "active": "[>]", "blocked": "[!]", "pending": "[ ]"}
BAR_WIDTH = 20
BAR_FILL = "█"
BAR_EMPTY = "░"

MAX_LESSONS = 5
MAX_LESSON_CHARS = 300
MAX_ADJUSTMENT_CHARS = 300
MAX_REFLECTION_FIELD_CHARS = 300
MAX_REFLECTIONS_STORED = 200
MAX_CARRIED_SUMMARY_CHARS = 2500
MAX_MILESTONES_RENDERED = 50
MAX_MILESTONE_ID_CHARS = 64

LOCK_TIMEOUT_SECONDS = 5.0
DEFAULT_PROGRESS_SUBPATH = Path(".mred") / "progress.json"
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


class ProgressError(Exception):
    """Clean, user-readable progress error (CLI exit code 2)."""


class CorruptProgressError(ProgressError):
    """Raised when state JSON is invalid and quarantine recovery is disabled."""


# ---------------------------------------------------------------------------
# Time / scalar helpers
# ---------------------------------------------------------------------------

def _utc_now(now: dt.datetime | float | int | str | None = None) -> dt.datetime:
    if now is None:
        return dt.datetime.now(dt.timezone.utc)
    if isinstance(now, dt.datetime):
        if now.tzinfo is None:
            return now.replace(tzinfo=dt.timezone.utc)
        return now.astimezone(dt.timezone.utc)
    if isinstance(now, str):
        ep = parse_epoch(now)
        if ep is None:
            raise ValueError(f"Invalid ISO timestamp supplied for now: {now!r}")
        return dt.datetime.fromtimestamp(ep, tz=dt.timezone.utc)
    return dt.datetime.fromtimestamp(float(now), tz=dt.timezone.utc)


def format_iso(when: dt.datetime | float | int | None = None) -> str:
    return _utc_now(when).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_epoch(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if math.isfinite(float(value)):
            return float(value)
        return None
    if not isinstance(value, str) or not value.strip():
        return None
    s = value.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.timestamp()


def _one_line(text: Any, max_chars: int) -> str:
    s = "" if text is None else str(text)
    s = s.replace("\r\n", " ").replace("\n", " ").replace("\r", " ").strip()
    s = re.sub(r"\s+", " ", s)
    return s[:max_chars]


def normalize_status(value: Any, *, strict: bool = True) -> str:
    if value is None:
        return "pending"
    key = str(value).strip().lower()
    if key in STATUS_ALIASES:
        return STATUS_ALIASES[key]
    if strict:
        raise ValueError(f"Unsupported status {value!r}; expected one of {list(STATUSES)} (alias completed->done)")
    return "pending"


def parse_weight_strict(value: Any) -> int | float:
    if isinstance(value, bool):
        raise ValueError(f"Weight must be a finite number, got {value!r}")
    if isinstance(value, str):
        try:
            value = float(value.strip())
        except ValueError as exc:
            raise ValueError(f"Weight must be a finite number, got {value!r}") from exc
    if isinstance(value, (int, float)) and math.isfinite(float(value)):
        w = float(value)
        return int(w) if w.is_integer() else w
    raise ValueError(f"Weight must be a finite number, got {value!r}")


def _safe_weight(value: Any) -> int | float:
    try:
        return parse_weight_strict(value)
    except ValueError:
        return 0


def fmt_weight(value: float | int) -> str:
    w = float(value)
    if w.is_integer():
        return str(int(w))
    return str(round(w, 6))


def default_state(goal: str = "", now: Any = None) -> dict[str, Any]:
    stamp = format_iso(now)
    return {
        "schema": SCHEMA_VERSION,
        "goal": _one_line(goal, 300),
        "created_at": stamp,
        "updated_at": stamp,
        "milestones": [],
        "reflections": [],
        "lessons": [],
    }


def normalize_state(raw: dict[str, Any]) -> dict[str, Any]:
    """Return a canonical, schema-1 state dict from any dict-shaped stored JSON (defensive to edits)."""
    state = default_state("", now=None)
    if raw.get("created_at"):
        state["created_at"] = str(raw["created_at"])
    state["updated_at"] = str(raw.get("updated_at") or state["created_at"])
    state["goal"] = _one_line(raw.get("goal", ""), 300)

    milestones: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    raw_ms = raw.get("milestones")
    if isinstance(raw_ms, list):
        for item in raw_ms:
            if not isinstance(item, dict):
                continue
            mid = _one_line(item.get("id", ""), MAX_MILESTONE_ID_CHARS)
            if not mid or mid in seen_ids:
                dedup_id = f"{mid or 'm'}{len(milestones) + 1}"
                if dedup_id in seen_ids or not mid:
                    dedup_id = f"milestone-{len(milestones) + 1}"
                mid = dedup_id[:MAX_MILESTONE_ID_CHARS]
            seen_ids.add(mid)
            st = normalize_status(item.get("status", "pending"), strict=False)
            w = _safe_weight(item.get("weight", 1))
            ev = _one_line(item.get("evidence", ""), 500)
            m = {
                "id": mid,
                "title": _one_line(item.get("title") or mid, 200),
                "weight": w,
                "status": st,
                "evidence": ev,
            }
            if item.get("created_at"):
                m["created_at"] = str(item["created_at"])
            if item.get("updated_at"):
                m["updated_at"] = str(item["updated_at"])
            if item.get("completed_at"):
                m["completed_at"] = str(item["completed_at"])
            milestones.append(m)
    state["milestones"] = milestones

    refl: list[dict[str, Any]] = []
    raw_ref = raw.get("reflections")
    if isinstance(raw_ref, list):
        for item in raw_ref[-MAX_REFLECTIONS_STORED:]:
            if not isinstance(item, dict):
                continue
            refl.append({
                "at": str(item.get("at") or state["updated_at"]),
                "milestone_id": _one_line(item.get("milestone_id", ""), MAX_MILESTONE_ID_CHARS),
                "title": _one_line(item.get("title", ""), 200),
                "lesson": _one_line(item.get("lesson", ""), MAX_LESSON_CHARS),
                "adjustment": _one_line(item.get("adjustment", ""), MAX_ADJUSTMENT_CHARS),
                "worked": _one_line(item.get("worked", ""), MAX_REFLECTION_FIELD_CHARS),
                "wasted": _one_line(item.get("wasted", ""), MAX_REFLECTION_FIELD_CHARS),
            })
    state["reflections"] = refl

    lessons: list[dict[str, Any]] = []
    raw_lessons = raw.get("lessons")
    if isinstance(raw_lessons, list):
        for item in raw_lessons[-MAX_LESSONS:]:
            if not isinstance(item, dict):
                continue
            les = _one_line(item.get("lesson", ""), MAX_LESSON_CHARS)
            adj = _one_line(item.get("adjustment", ""), MAX_ADJUSTMENT_CHARS)
            if not les and not adj:
                continue
            lessons.append({
                "milestone_id": _one_line(item.get("milestone_id", ""), MAX_MILESTONE_ID_CHARS),
                "lesson": les,
                "adjustment": adj,
                "at": str(item.get("at") or state["updated_at"]),
            })
    state["lessons"] = lessons[-MAX_LESSONS:]
    return state


def record_reflection(
    state: dict[str, Any],
    *,
    milestone_id: str = "",
    title: str = "",
    lesson: str = "",
    adjustment: str = "",
    worked: str = "",
    wasted: str = "",
    stamp: str | None = None,
) -> dict[str, Any]:
    """Bounded session-local reflection append into state (mutates and returns record)."""
    clean_lesson = _one_line(lesson, MAX_LESSON_CHARS)
    clean_adj = _one_line(adjustment, MAX_ADJUSTMENT_CHARS)
    clean_worked = _one_line(worked, MAX_REFLECTION_FIELD_CHARS)
    clean_wasted = _one_line(wasted, MAX_REFLECTION_FIELD_CHARS)
    if clean_lesson or clean_adj or clean_worked or clean_wasted or milestone_id:
        state.setdefault("reflections", []).append({
            "at": stamp or format_iso(),
            "milestone_id": _one_line(milestone_id, MAX_MILESTONE_ID_CHARS),
            "title": _one_line(title, 200),
            "lesson": clean_lesson,
            "adjustment": clean_adj,
            "worked": clean_worked,
            "wasted": clean_wasted,
        })
        state["reflections"] = state["reflections"][-MAX_REFLECTIONS_STORED:]

    recap_lesson = clean_lesson
    if not recap_lesson and (clean_worked or clean_wasted):
        parts = []
        if clean_worked:
            parts.append(f"worked: {clean_worked}")
        if clean_wasted:
            parts.append(f"waste: {clean_wasted}")
        recap_lesson = _one_line("; ".join(parts), MAX_LESSON_CHARS)
    if recap_lesson or clean_adj:
        state.setdefault("lessons", []).append({
            "milestone_id": _one_line(milestone_id, MAX_MILESTONE_ID_CHARS),
            "lesson": recap_lesson,
            "adjustment": clean_adj,
            "at": stamp or format_iso(),
        })
        state["lessons"] = state["lessons"][-MAX_LESSONS:]
    return {"lesson": recap_lesson, "adjustment": clean_adj}


def carried_lessons_text(state: dict[str, Any]) -> str:
    """Last <=5 non-empty lessons, <=300 chars each, joined with hard total <=MAX_CARRIED_SUMMARY_CHARS."""
    raw = state.get("lessons")
    items = raw if isinstance(raw, list) else []
    lines: list[str] = []
    for item in items[-(MAX_LESSONS * 3):]:
        if not isinstance(item, dict):
            continue
        mid = _one_line(item.get("milestone_id", ""), MAX_MILESTONE_ID_CHARS)
        les = _one_line(item.get("lesson", ""), MAX_LESSON_CHARS)
        adj = _one_line(item.get("adjustment", ""), MAX_ADJUSTMENT_CHARS)
        if not les and not adj:
            continue
        tag = f"[{mid}] " if mid else ""
        line = f"- {tag}{les or '(adjustment only)'}"
        if adj:
            line += f" => next: {adj}"
        lines.append(line)
    lines = lines[-MAX_LESSONS:]
    while len(lines) > 1 and len("\n".join(lines)) > MAX_CARRIED_SUMMARY_CHARS:
        lines.pop(0)
    text = "\n".join(lines)
    if len(text) > MAX_CARRIED_SUMMARY_CHARS:
        text = text[:MAX_CARRIED_SUMMARY_CHARS]
    return text


# ---------------------------------------------------------------------------
# Deterministic progress math and rendering
# ---------------------------------------------------------------------------

def bar_for_percent(percent: int, width: int = BAR_WIDTH) -> str:
    p = min(100, max(0, int(percent)))
    filled = min(width, max(0, int(math.floor((p * width) / 100.0 + 0.5))))
    return BAR_FILL * filled + BAR_EMPTY * (width - filled)


def compute_percent(milestones: list[dict[str, Any]]) -> tuple[int, float, float, bool]:
    """Pure weighted estimate formula; returns (percent clamped 0..100, done_w, total_w, no_weighted)."""
    total_w = 0.0
    done_w = 0.0
    for m in milestones:
        w = float(_safe_weight(m.get("weight", 1)))
        if not math.isfinite(w) or w <= 0:
            continue
        total_w += w
        if normalize_status(m.get("status", "pending"), strict=False) == "done":
            done_w += w
    if not milestones or total_w <= 0:
        return 0, 0.0, 0.0, True
    pct = int(math.floor((100.0 * done_w) / total_w + 0.5))
    return min(100, max(0, pct)), done_w, total_w, False


def compute_stats(milestones: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"done": 0, "active": 0, "pending": 0, "blocked": 0, "total": len(milestones)}
    for m in milestones:
        st = normalize_status(m.get("status", "pending"), strict=False)
        counts[st] += 1
    return counts


def compute_remaining(milestones: list[dict[str, Any]]) -> list[dict[str, Any]]:
    indexed = list(enumerate(milestones))
    rem = [
        (idx, m) for idx, m in indexed
        if normalize_status(m.get("status", "pending"), strict=False) != "done"
    ]
    rem.sort(key=lambda pair: (-float(_safe_weight(pair[1].get("weight", 1))), pair[0]))
    return [m for _, m in rem]


def format_elapsed(seconds: float | int) -> str:
    s = max(0, int(seconds))
    days, rem = divmod(s, 86400)
    hrs, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    return f"{days}d {hrs:02d}h {mins:02d}m {secs:02d}s"


def render_progress(
    state: dict[str, Any],
    *,
    now: Any = None,
    exists: bool = True,
    warnings: list[str] | tuple[str, ...] = (),
    subagent_stats: list[str] | tuple[str, ...] = (),
) -> str:
    milestones = state.get("milestones") or []
    pct, done_w, total_w, no_weighted = compute_percent(milestones)
    counts = compute_stats(milestones)
    bar = f"[{bar_for_percent(pct)}]"

    lines = [
        f"Goal progress: {bar} {pct}% (milestone-weighted estimate)",
        f"Goal: {state.get('goal') or '(not set)'}",
    ]
    if not exists:
        lines.append("Note: no progress state file yet (use ReProgress.py init --goal ... to start)")
    if no_weighted:
        lines.append("Note: no weighted milestones")
    for w in warnings:
        lines.append(f"Warning: {_one_line(w, 300)}")

    created_ep = parse_epoch(state.get("created_at"))
    now_ep = _utc_now(now).timestamp()
    if created_ep is not None:
        elapsed_str = format_elapsed(now_ep - created_ep)
    else:
        elapsed_str = "n/a"
    lines.append(
        f"Statistics: done={counts['done']} active={counts['active']} pending={counts['pending']} "
        f"blocked={counts['blocked']} total={counts['total']} | "
        f"weight done={fmt_weight(done_w)} of {fmt_weight(total_w)} | elapsed={elapsed_str}"
    )
    if subagent_stats:
        safe_sub = [_one_line(s, 120) for s in subagent_stats if str(s).strip()]
        if safe_sub:
            lines.append(f"Subagent self-estimate: {'; '.join(safe_sub)}")

    if not milestones:
        lines.append("Milestones: (none)")
    else:
        lines.append("Milestones:")
        for m in milestones[:MAX_MILESTONES_RENDERED]:
            st = normalize_status(m.get("status", "pending"), strict=False)
            w = float(_safe_weight(m.get("weight", 1)))
            uw = " (unweighted)" if w <= 0 else ""
            lines.append(
                f"  {STATUS_MARKERS[st]} {m.get('id', '?')}: {m.get('title') or m.get('id', '?')} "
                f"[{st}, weight {fmt_weight(w)}{uw}]"
            )
        if len(milestones) > MAX_MILESTONES_RENDERED:
            lines.append(f"  ... and {len(milestones) - MAX_MILESTONES_RENDERED} more milestones")

    remaining = compute_remaining(milestones)
    lines.append("Remaining deliverables (by weight):")
    if not remaining:
        lines.append("  (no remaining deliverables)")
    else:
        for m in remaining[:MAX_MILESTONES_RENDERED]:
            st = normalize_status(m.get("status", "pending"), strict=False)
            w = float(_safe_weight(m.get("weight", 1)))
            lines.append(f"  - {m.get('id', '?')} [{st}, weight {fmt_weight(w)}] {m.get('title') or m.get('id', '?')}")
        if len(remaining) > MAX_MILESTONES_RENDERED:
            lines.append(f"  ... and {len(remaining) - MAX_MILESTONES_RENDERED} more remaining deliverables")

    lessons_block = carried_lessons_text(state)
    if lessons_block:
        lines.append("Session reflection lessons (session-local):")
        lines.extend(lessons_block.split("\n"))
    return "\n".join(lines)


def build_report(
    state: dict[str, Any],
    *,
    path: Path | str | None = None,
    now: Any = None,
    exists: bool = True,
    warnings: list[str] | tuple[str, ...] = (),
    subagent_stats: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    canonical = normalize_state(state)
    milestones = canonical["milestones"]
    pct, done_w, total_w, no_weighted = compute_percent(milestones)
    rendered = render_progress(
        canonical, now=now, exists=exists, warnings=warnings, subagent_stats=subagent_stats
    )
    counts = compute_stats(milestones)
    created_ep = parse_epoch(canonical.get("created_at"))
    elapsed_seconds = max(0, int(_utc_now(now).timestamp() - created_ep)) if created_ep is not None else None
    remaining_list = compute_remaining(milestones)
    return {
        "schema": SCHEMA_VERSION,
        "goal": canonical["goal"],
        "path": str(path) if path is not None else None,
        "percent": pct,
        "bar": f"[{bar_for_percent(pct)}]",
        "bar_plain": bar_for_percent(pct),
        "bar_width": BAR_WIDTH,
        "milestone_weighted_estimate": True,
        "note": "no weighted milestones" if no_weighted else "milestone-weighted estimate (not goal success probability)",
        "no_weighted_milestones": no_weighted,
        "counts": counts,
        "weight_done": done_w,
        "weight_total": total_w,
        "created_at": canonical["created_at"],
        "updated_at": canonical["updated_at"],
        "elapsed_seconds": elapsed_seconds,
        "elapsed": format_elapsed(elapsed_seconds) if elapsed_seconds is not None else "n/a",
        "milestones": milestones,
        "remaining": remaining_list,
        "lessons": canonical["lessons"],
        "carried_lessons": carried_lessons_text(canonical),
        "warnings": [str(w) for w in warnings],
        "exists": exists,
        "rendered": rendered,
    }


# ---------------------------------------------------------------------------
# Storage: atomic write, corruption quarantine backup, OS-locked transactions
# ---------------------------------------------------------------------------

def default_progress_path() -> Path:
    return Path.cwd() / DEFAULT_PROGRESS_SUBPATH


def resolve_path(raw: str | os.PathLike[str] | None) -> Path:
    return Path(raw).expanduser() if raw else default_progress_path()


_DISCOVERY_SKIP_NAMES = frozenset({
    ".git", ".venv", ".cache", "venv", "node_modules", "lab", "cases", "dist", "build",
    "target", "out", "third_party", "vendor", "__pycache__", "temp", "tmp", "subdelegates",
})
_DISCOVERY_MAX_SCAN_DIRS = 64


def resolve_display_progress_path(
    raw: str | os.PathLike[str] | None,
    *,
    base_dir: str | os.PathLike[str] | None = None,
    enabled: bool = True,
) -> tuple[Path, list[str]]:
    """Read-only display path resolution: explicit --path and local cwd tracker first.

    When `enabled` is True (called for display commands show/render/list), explicit --path and
    an existing local `<cwd>/.mred/progress.json` always win. Otherwise inspect at most 64 direct
    non-hidden non-symlink child workspace subdirectories (skipping lab/live VM storage, cases, dist, etc.)
    for `<child>/.mred/progress.json`, select the most recently modified regular file deterministically,
    and never touch or write anything during discovery. Write commands never call this with enabled=True.
    """
    local_default = (Path(base_dir) if base_dir is not None else Path.cwd()) / DEFAULT_PROGRESS_SUBPATH
    if raw is not None and str(raw).strip():
        return Path(raw).expanduser(), []
    try:
        if local_default.is_file():
            return local_default, []
    except OSError:
        pass
    if not enabled:
        return local_default, []

    root = Path(base_dir) if base_dir is not None else Path.cwd()
    matches: list[tuple[int, str, Path]] = []
    try:
        entries = sorted(os.scandir(str(root)), key=lambda e: e.name)
    except OSError:
        entries = []
    scanned = 0
    for entry in entries:
        if scanned >= _DISCOVERY_MAX_SCAN_DIRS or len(matches) >= 64:
            break
        name = entry.name
        lowered = name.lower()
        try:
            is_dir = entry.is_dir(follow_symlinks=False)
        except OSError:
            continue
        if not is_dir or name.startswith(".") or lowered in _DISCOVERY_SKIP_NAMES:
            continue
        scanned += 1
        cand = Path(entry.path) / DEFAULT_PROGRESS_SUBPATH
        try:
            st = cand.stat()
            if cand.is_file():
                matches.append((int(st.st_mtime_ns // 1_000_000), name, cand))
        except OSError:
            continue
    if matches:
        matches.sort(key=lambda row: (-row[0], row[1]))
        hit = matches[0][2]
        warn_lines = [f"Inferred workspace child progress file: {hit.as_posix()} (pass --path <file> to override)"]
        if len(matches) > 1:
            others = ", ".join(row[2].as_posix() for row in matches[1:])
            warn_lines.append(f"Multiple workspace child trackers exist ({len(matches)}); other candidates: {others} (use /showprogress --path to pin)")
        return hit, warn_lines
    return local_default, []


def _rename_to_first_available(source: Path, base_suffix: str) -> Path:
    for i in range(1, 10000):
        suffix = base_suffix if i == 1 else f"{base_suffix}.{i}"
        candidate = Path(str(source) + suffix)
        try:
            # Atomic hard-link + unlink in the same directory: link() fails atomically with EEXIST if
            # candidate already exists, so backups can NEVER be overwritten even across racing processes.
            os.link(str(source), str(candidate))
            os.unlink(str(source))
            return candidate
        except FileExistsError:
            continue
        except OSError as exc:
            if getattr(exc, "winerror", None) in (183, 80) or getattr(exc, "errno", None) == 17:
                continue
            # Classic fallback (e.g. filesystem without hardlink support): rename only to confirmed-new name.
            if os.path.exists(str(candidate)):
                continue
            os.rename(str(source), str(candidate))
            return candidate
    raise ProgressError(f"Could not choose a free quarantine filename next to {source}")


@contextlib.contextmanager
def _state_lock(path: Path, timeout: float = LOCK_TIMEOUT_SECONDS):
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR)
    try:
        if os.fstat(fd).st_size == 0:
            try:
                os.write(fd, b"\0")
                os.fsync(fd)
            except OSError:
                pass
        deadline = time.monotonic() + timeout
        if os.name == "nt":
            import msvcrt

            acquired = False
            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    acquired = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise ProgressError(f"Timed out after {timeout:.1f}s acquiring progress lock: {lock_path}")
                    time.sleep(0.04)
            try:
                yield
            finally:
                if acquired:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
        else:
            import fcntl

            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise ProgressError(f"Timed out after {timeout:.1f}s acquiring progress lock: {lock_path}")
                    time.sleep(0.04)
            try:
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
    finally:
        os.close(fd)


def save_state(state: dict[str, Any], path: Path | str, *, now: Any = None) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    clean = normalize_state(state)
    clean["updated_at"] = format_iso(now)
    payload = json.dumps(clean, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, str(target))
    except BaseException:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


def load_state(
    path: Path | str,
    *,
    quarantine: bool = True,
    now: Any = None,
) -> tuple[dict[str, Any], list[str], bool]:
    """Return (state, warnings, existed). Default policy quarantines corrupt JSON to `.corrupt` backup."""
    target = Path(path)
    if not target.exists() or not target.is_file():
        return default_state(now=now), [], False
    raw_text = target.read_text(encoding="utf-8", errors="replace")
    parsed: Any = None
    bad_desc = ""
    try:
        parsed = json.loads(raw_text)
    except Exception as exc:
        bad_desc = f"{type(exc).__name__}: {exc}"
    else:
        if not isinstance(parsed, dict):
            bad_desc = f"expected JSON object at top level, got {type(parsed).__name__}"
        elif not isinstance(parsed.get("milestones", []), list):
            bad_desc = "'milestones' is not a list"

    if bad_desc:
        if not quarantine:
            raise CorruptProgressError(f"Corrupt progress state at {target} ({bad_desc}); file left untouched")
        try:
            backup = _rename_to_first_available(target, ".corrupt")
        except OSError as exc:
            raise ProgressError(f"Corrupt progress state {target} and quarantine rename failed: {exc}") from exc
        warn = f"Corrupt progress state ({bad_desc}) moved to {backup.as_posix()}; started fresh default state"
        return default_state(now=now), [warn], True

    return normalize_state(parsed), [], True


@contextlib.contextmanager
def locked_update(path: Path | str, *, quarantine: bool = True, now: Any = None):
    """Yield (state, warnings) under an exclusive cross-process lock; atomically save on clean exit."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with _state_lock(target):
        state, warnings, _existed = load_state(target, quarantine=quarantine, now=now)
        yield state, warnings
        save_state(state, target, now=now)


# ---------------------------------------------------------------------------
# Domain operations on an in-memory state (mutators)
# ---------------------------------------------------------------------------

def validate_milestone_id(mid: str) -> str:
    clean = (mid or "").strip()
    if not ID_RE.fullmatch(clean):
        raise ProgressError(
            f"Invalid milestone id {mid!r}; use 1-63 chars matching [A-Za-z0-9][A-Za-z0-9._-] with no spaces"
        )
    return clean


def upsert_milestone(
    state: dict[str, Any],
    mid: str,
    *,
    title: str | None = None,
    weight: Any = None,
    status: str | None = None,
    evidence: str | None = None,
    stamp: str | None = None,
) -> dict[str, Any]:
    clean_id = validate_milestone_id(mid)
    st = normalize_status(status, strict=True) if status is not None else None
    w = parse_weight_strict(weight) if weight is not None else None
    now_stamp = stamp or format_iso()

    found = None
    for m in state["milestones"]:
        if m["id"] == clean_id:
            found = m
            break
    if found is None:
        found = {
            "id": clean_id,
            "title": _one_line(title if title is not None else clean_id, 200) or clean_id,
            "weight": 1 if w is None else w,
            "status": st or "pending",
            "evidence": _one_line(evidence or "", 500),
            "created_at": now_stamp,
            "updated_at": now_stamp,
        }
        if found["status"] == "done":
            found["completed_at"] = now_stamp
        state["milestones"].append(found)
        return found

    if title is not None:
        found["title"] = _one_line(title, 200) or clean_id
    if w is not None:
        found["weight"] = w
    if st is not None:
        found["status"] = st
        if st == "done" and not found.get("completed_at"):
            found["completed_at"] = now_stamp
        elif st != "done":
            found.pop("completed_at", None)
    if evidence is not None:
        found["evidence"] = _one_line(evidence, 500)
    found["updated_at"] = now_stamp
    return found


def set_milestone_status(
    state: dict[str, Any],
    mid: str,
    status: str,
    *,
    title: str | None = None,
    weight: Any = None,
    evidence: str | None = None,
    stamp: str | None = None,
) -> dict[str, Any]:
    clean_id = validate_milestone_id(mid)
    st = normalize_status(status, strict=True)
    existing = next((m for m in state["milestones"] if m["id"] == clean_id), None)
    has_title = title is not None and str(title).strip() != ""
    if existing is None and st in ("done", "active", "blocked") and not has_title:
        raise ProgressError(
            f"Milestone '{clean_id}' not found. Add it first with `ReProgress.py add {clean_id} ...` "
            "(or pass --title to complete to create it explicitly)."
        )
    return upsert_milestone(
        state, clean_id, title=title, weight=weight, status=st, evidence=evidence, stamp=stamp
    )


# ---------------------------------------------------------------------------
# Pure hook-event replay CLI (--hook-events-json / --hook-events / `hook-events`)
# ---------------------------------------------------------------------------

def replay_hook_events_file(
    events_path: str | Path,
    *,
    progress_path: str | Path | None = None,
    options_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Pure replay entry point: never writes, renames, quarantines or creates state files."""
    import ReHookEvents as rhe

    ev_file = Path(events_path).expanduser().resolve()
    try:
        events, spec_ps, spec_opts, load_warnings = rhe.load_events_specification(ev_file)
    except (ValueError, OSError) as exc:
        raise ProgressError(str(exc)) from exc

    progress_for_eval: dict[str, Any] = {}
    state_path_used: Path | None = None
    state_existed = False

    # Wrapper may specify `progressPath` (resolved relative to the events file directory when relative):
    effective_spec_opts = dict(spec_opts) if isinstance(spec_opts, dict) else {}
    from_spec_path = effective_spec_opts.pop("progressPathFromSpec", None)
    options_from_spec = effective_spec_opts.pop("rawOptions", None)
    base_opts = dict(options_from_spec) if isinstance(options_from_spec, dict) else {}
    if isinstance(spec_opts, dict):
        base_opts.update(spec_opts)

    if progress_path is not None:
        state_path_used = Path(progress_path).expanduser().resolve()
    elif isinstance(from_spec_path, str) and from_spec_path.strip():
        cand = Path(from_spec_path.strip()).expanduser()
        if not cand.is_absolute():
            cand = ev_file.parent / cand
        state_path_used = cand.resolve()

    if state_path_used is not None:
        loaded_state, state_warnings, state_existed = load_state(state_path_used, quarantine=False)
        progress_for_eval = loaded_state if state_existed else {}
        load_warnings.extend(state_warnings + [f"stateExisted={state_existed}"])
    elif isinstance(spec_ps, dict):
        progress_for_eval = normalize_state(spec_ps)

    merged_options = dict(base_opts)
    if isinstance(options_override, dict):
        merged_options.update(options_override)

    report = rhe.evaluate_events(events, progress_state=progress_for_eval, options=merged_options)
    report["events_file"] = ev_file.as_posix()
    report["state_path"] = state_path_used.as_posix() if state_path_used is not None else None
    report["state_existed"] = bool(state_existed)
    report["load_warnings"] = load_warnings
    # Expose the effective scalar thresholds used for auditability (no filesystem paths):
    eng_opts_sample = rhe.HookEngine(options=merged_options, progress_state=progress_for_eval)
    report["effective_thresholds"] = {
        "failure_threshold": eng_opts_sample.failure_threshold,
        "failure_window": eng_opts_sample.failure_window,
        "read_repeat_threshold": eng_opts_sample.read_repeat_threshold,
        "rate_limit_threshold": eng_opts_sample.rate_limit_threshold,
        "cooldown_tool_calls": eng_opts_sample.cooldown_tool_calls,
        "max_nudges_per_signature": eng_opts_sample.max_nudges_per_signature,
        "max_context_chars": eng_opts_sample.max_context_chars,
    }
    return report


def _run_hook_flag_cli(tokens: list[str]) -> int:
    hparser = argparse.ArgumentParser(prog="ReProgress.py --hook-events-json", description="Pure hook events replay")
    hparser.add_argument("positionals", nargs="*", default=[])
    hparser.add_argument("--hook-events-json", dest="events_flag_json", default=None)
    hparser.add_argument("--hook-events", dest="events_flag_plain", default=None)
    hparser.add_argument("--events-file", dest="events_file_extra", default=None)
    hparser.add_argument("--path", default=None)
    hparser.add_argument("--options-json", default=None)
    hparser.add_argument("--json", action="store_true", default=False)
    hparser.add_argument("--strict-state", action="store_true", default=False)
    try:
        hargs, unknown = hparser.parse_known_args(tokens)
        candid_names = [
            n for n in (hargs.events_flag_json, hargs.events_flag_plain, hargs.events_file_extra) if n
        ]
        for p in hargs.positionals:
            clean_p = str(p).strip()
            if clean_p and clean_p not in ("hook-events", "replay-hooks"):
                candid_names.append(clean_p)
        if len(candid_names) != 1:
            raise ProgressError(f"Expected exactly one hook events file via --hook-events-json FILE, got {candid_names}")
        if unknown:
            raise ProgressError(f"Unknown arguments for --hook-events-json replay: {unknown}")
        opts_override = json.loads(hargs.options_json) if hargs.options_json else None
        if opts_override is not None and not isinstance(opts_override, dict):
            raise ProgressError("--options-json must be a JSON object string")
        report = replay_hook_events_file(candid_names[0], progress_path=hargs.path, options_override=opts_override)
        report["status"] = "ok"
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    except (ProgressError, ValueError, OSError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False))
        return 2


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--path",
        default=argparse.SUPPRESS,
        help="Progress JSON path (default <cwd>/.mred/progress.json). Accepted before or after subcommand.",
    )
    common.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON with render text in 'rendered'.",
    )
    common.add_argument(
        "--strict-state",
        action="store_true",
        default=argparse.SUPPRESS,
        help="On corrupt JSON, fail cleanly (exit 2) without moving or modifying the file.",
    )

    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], parents=[common], formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", parents=[common], help="Create progress state or update goal (preservative unless --force).")
    p_init.add_argument("--goal", default=None, help="Overall goal title.")
    p_init.add_argument("--force", action="store_true", help="Replace milestones and lessons with a fresh state (old state backed up).")

    p_add = sub.add_parser("add", parents=[common], help="Add or update a milestone (idempotent upsert).")
    p_add.add_argument("id", help="Milestone id (e.g. m1, static-map).")
    p_add.add_argument("--title", default=None)
    p_add.add_argument("--weight", default=None, help="Numeric weight (positive weights contribute to %% bar; <=0 kept unweighted).")
    p_add.add_argument("--status", default=None, help="done|active|pending|blocked (alias completed->done).")
    p_add.add_argument("--evidence", default=None)

    p_set = sub.add_parser("set", parents=[common], help="Set milestone fields/status (upsert).")
    p_set.add_argument("id")
    p_set.add_argument("--title", default=None)
    p_set.add_argument("--weight", default=None)
    p_set.add_argument("--status", default=None)
    p_set.add_argument("--evidence", default=None)

    p_done = sub.add_parser("done", parents=[common], help="Transition an existing milestone to done without recording a reflection.")
    p_done.add_argument("id")
    p_done.add_argument("--evidence", default=None)

    p_block = sub.add_parser("block", parents=[common], help="Transition an existing milestone to blocked.")
    p_block.add_argument("id")
    p_block.add_argument("--reason", default=None, help="Optional short blocker reason/evidence.")
    p_block.add_argument("--evidence", default=None)

    p_list = sub.add_parser("list", parents=[common], help="List milestones and remaining deliverables.")

    p_complete = sub.add_parser(
        "complete", parents=[common],
        help="Mark milestone done and record a session-local milestone-completion reflection."
    )
    p_complete.add_argument("id")
    p_complete.add_argument("--title", default=None, help="Create using this title when id is new; overrides title.")
    p_complete.add_argument("--weight", default=None, help="Weight for new milestone (or update existing).")
    p_complete.add_argument("--lesson", default="", help="What worked / reusable lesson for remainder of this session (<=300 chars).")
    p_complete.add_argument("--adjustment", default="", help="Concrete strategy adjustment for remaining milestones (<=300 chars).")
    p_complete.add_argument("--worked", default="", help="What worked (recorded in reflection history).")
    p_complete.add_argument("--waste", default="", help="What wasted turns/time or hurt performance (recorded in reflection history).")
    p_complete.add_argument("--evidence", default=None)

    p_reflect = sub.add_parser("reflect", parents=[common], help="Record an explicit reflection without changing milestone status.")
    p_reflect.add_argument("--lesson", default="")
    p_reflect.add_argument("--adjustment", default="")
    p_reflect.add_argument("--worked", default="")
    p_reflect.add_argument("--waste", default="")
    p_reflect.add_argument("--milestone-id", default="")

    sub.add_parser("show", parents=[common], help="Render milestone progress bar, stats, remaining deliverables and lessons.")
    sub.add_parser("render", parents=[common], help="Alias of show.")

    p_hook_ev = sub.add_parser("hook-events", parents=[common], help="Pure deterministic replay of recorded hook events (never writes state).")
    p_hook_ev.add_argument("events", nargs="?", default=None, help="Path to JSON array/JSONL or wrapper JSON file of events.")
    p_hook_ev.add_argument("--events-file", dest="events_file_opt", default=None, help="Explicit events file path.")
    p_hook_ev.add_argument("--events-json", dest="events_json_opt", default=None, help="Alias of --events-file.")
    p_hook_ev.add_argument("--options-json", default=None, help="Inline JSON object of engine option overrides.")

    return parser


def main(argv: list[str] | None = None) -> int:
    tokens = list(sys.argv[1:] if argv is None else argv)
    # Support `--hook-events-json FILE` with or without subcommand and anywhere on the command line:
    has_hook_flag = any(
        t in ("--hook-events-json", "--hook-events") or t.startswith("--hook-events-json=") or t.startswith("--hook-events=")
        for t in tokens
        if isinstance(t, str)
    )
    if has_hook_flag:
        if tokens and tokens[0] in ("hook-events", "replay-hooks", "show"):
            tokens = tokens[1:]
        return _run_hook_flag_cli(tokens)

    parser = _build_parser()
    args = parser.parse_args(tokens)
    is_display_cmd = args.cmd in ("show", "render", "list")
    path, discovery_warnings = resolve_display_progress_path(
        getattr(args, "path", None), enabled=is_display_cmd
    )
    as_json = bool(getattr(args, "json", False))
    quarantine = not bool(getattr(args, "strict_state", False))

    try:
        extra_record = None
        if args.cmd == "hook-events":
            file_arg = args.events_json_opt or args.events_file_opt or args.events
            if not file_arg or not str(file_arg).strip():
                raise ProgressError("hook-events requires an events file (positional or --events-file/--events-json)")
            opts_override = json.loads(args.options_json) if getattr(args, "options_json", None) else None
            if opts_override is not None and not isinstance(opts_override, dict):
                raise ProgressError("--options-json must be a JSON object string")
            report = replay_hook_events_file(file_arg, progress_path=getattr(args, "path", None), options_override=opts_override)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0
        elif args.cmd == "init":
            target = path
            target.parent.mkdir(parents=True, exist_ok=True)
            warnings: list[str] = []
            with _state_lock(target):
                if path.exists() and args.force:
                    backup = _rename_to_first_available(path, ".bak")
                    warnings.append(f"Previous state backed up to {backup.as_posix()}")
                    save_state(default_state(args.goal or "", now=None), target)
                state, load_warnings, _existed = load_state(target, quarantine=quarantine)
                warnings.extend(load_warnings)
                if args.goal is not None:
                    state["goal"] = _one_line(args.goal, 300)
                save_state(state, target)
            state = normalize_state(state)
            report = build_report(state, path=target, warnings=warnings, exists=True)
        elif args.cmd in ("add", "set"):
            try:
                status_val = normalize_status(args.status, strict=True) if args.status is not None else None
                weight_val = parse_weight_strict(args.weight) if args.weight is not None else None
            except ValueError as exc:
                raise ProgressError(str(exc)) from exc
            target = path
            with locked_update(target, quarantine=quarantine) as (state, warnings):
                upsert_milestone(state, args.id, title=args.title, weight=weight_val, status=status_val, evidence=args.evidence)
            state = normalize_state(state)
            report = build_report(state, path=target, warnings=warnings, exists=True)
        elif args.cmd in ("done", "block"):
            target = path
            with locked_update(target, quarantine=quarantine) as (state, warnings):
                status = "done" if args.cmd == "done" else "blocked"
                ev = args.evidence if args.evidence is not None else getattr(args, "reason", None)
                set_milestone_status(state, args.id, status, evidence=ev)
            state = normalize_state(state)
            report = build_report(state, path=target, warnings=warnings, exists=True)
        elif args.cmd == "complete":
            target = path
            with locked_update(target, quarantine=quarantine) as (state, warnings):
                existing = next((m for m in state["milestones"] if m["id"] == args.id.strip()), None)
                if existing is None and not (args.title and args.title.strip()):
                    raise ProgressError(
                        f"Milestone '{args.id}' not found. Pass --title to create it on completion, or create via `add` first."
                    )
                m_obj = set_milestone_status(
                    state, args.id, "done", title=args.title, weight=args.weight, evidence=args.evidence
                )
                extra_record = record_reflection(
                    state,
                    milestone_id=m_obj["id"],
                    title=str(m_obj.get("title") or ""),
                    lesson=args.lesson or "",
                    adjustment=args.adjustment or "",
                    worked=args.worked or "",
                    wasted=args.waste or "",
                )
            state = normalize_state(state)
            report = build_report(state, path=target, warnings=warnings, exists=True)
            report["recorded_reflection"] = extra_record
        elif args.cmd == "reflect":
            target = path
            if not (args.lesson or args.adjustment or args.worked or args.waste):
                raise ProgressError("reflect requires at least one of --lesson/--adjustment/--worked/--waste")
            with locked_update(target, quarantine=quarantine) as (state, warnings):
                extra_record = record_reflection(
                    state,
                    milestone_id=args.milestone_id or "",
                    lesson=args.lesson or "",
                    adjustment=args.adjustment or "",
                    worked=args.worked or "",
                    wasted=args.waste or "",
                )
            state = normalize_state(state)
            report = build_report(state, path=target, warnings=warnings, exists=True)
            report["recorded_reflection"] = extra_record
        else:  # list / show / render
            state, warnings, existed = load_state(path, quarantine=quarantine)
            warnings = list(warnings) + list(discovery_warnings)
            report = build_report(state, path=path, warnings=warnings, exists=existed)

        if args.cmd == "list":
            payload = {
                "status": "ok",
                "percent": report["percent"],
                "milestone_weighted_estimate": True,
                "note": report["note"],
                "counts": report["counts"],
                "milestones": report["milestones"],
                "remaining": report["remaining"],
            }
            if as_json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                lines = [report["rendered"].splitlines()[0]]
                for m in report["milestones"]:
                    lines.append(f"{STATUS_MARKERS[m['status']]} {m['id']}: {m['title']} ({m['status']}, weight {fmt_weight(m['weight'])})")
                print("\n".join(lines))
        elif as_json:
            report["status"] = "ok"
            if extra_record is None and args.cmd in ("complete", "reflect"):
                report["recorded_reflection"] = None
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(report["rendered"])
        return 0
    except (ProgressError, ValueError) as exc:
        if as_json or getattr(args, "cmd", None) == "hook-events":
            print(json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
