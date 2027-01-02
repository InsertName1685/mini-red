#!/usr/bin/env python3
"""Offline Blood branch_hook conflict and target linter (pure stdlib, read-only).

Audits `if rva == <int>` rules inside a single Blood function (default `branch_hook`)
without executing Blood, touching a VM, or modifying target files.

Scope and conservatism notes (also surfaced via --help):
  * Function body discovery uses a character state machine that masks `//` and
    `/* ... */` comments and `"..."` string literals (with backslash escapes) while
    preserving exact character indices and newlines, then skips parameter `( ... )`
    and `needs { ... }` header blocks (`-> u64` etc. are skipped) to locate the body
    opening `{`, and brace-matches to its matching `}`.
  * Inside that body ONLY every `if` token (including `else if`'s `if`) whose
    condition begins `rva == <decimal|hex int>` is parsed. Rules with extra outer
    clauses (`||`, `&&`, helper calls) still parse their leading `rva` and get
    `if_cond_literal_only = False`. Multi-RVA OR chains are represented by their
    leading `rva` only (see --help for this boundary).
  * `unconditional_return` / `outer_single_return` mean the body stripped of
    comments is EXACTLY one `return <expr>` (optional `;`, non-pass-through expr so
    bare `return 0` is not treated as an exit).
  * `handles_unconditionally` is True when `outer_single_return` OR the body is
    ONLY one `if cond { return A } else { return B }` whose both branches each
    contain only a pure `return <non-zero target expr>`.
  * `SHADOWED_LATER_RULE` (error) and `unreachable_rules` require an EARLIER rule
    with the identical primary `rva` whose outer condition is literal-only
    (`if_cond_literal_only`) AND which returns unconditionally
    (`handles_unconditionally`). Partial inner branches without exhaustive return
    (like `if rva == X { if zf == 0 { return Y } }`) never trigger shadowing.

Summary JSON top-level keys (exact, stable):
  fn_name, fn_found, byte0_rva, rules_count, unique_rva_count,
  rules, duplicates, duplicate_groups, unreachable_rules,
  findings, error_count, warning_count, ok_pass, status
  (`duplicates` and `duplicate_groups` hold the same duplicate-group summary dicts.)

Exit codes:
  0: fn_found is True and status == "pass"
  1: fn_found is True and status == "fail" (audit findings failed; with
     --strict-warnings any warning also makes status "fail")
  2: target function not found (`fn_found` False), missing/invalid input file, or
     invalid CLI parameter.
"""
from __future__ import annotations

import argparse
import bisect
import json
import mmap
import os
import re
import sys
from typing import Any

DEFAULT_BYTE0_RVA = 0x1000
BODY_TEXT_LIMIT = 300
MAX_FALLTHROUGH_DELTA = 32

SUMMARY_JSON_KEYS = (
    "fn_name",
    "fn_found",
    "byte0_rva",
    "rules_count",
    "unique_rva_count",
    "rules",
    "duplicates",
    "duplicate_groups",
    "unreachable_rules",
    "findings",
    "error_count",
    "warning_count",
    "ok_pass",
    "status",
)

_IDENT_EXTRA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
_FN_NAME_RE_CACHE: dict[str, re.Pattern[str]] = {}
_IF_TOKEN_RE = re.compile(r"\bif\b")
_RVA_COND_HEAD_RE = re.compile(r'rva\s*==\s*(0[xX][0-9a-fA-F]+|[0-9]+)')
_LITERAL_ONLY_RE = re.compile(r'\s*rva\s*==\s*(?:0[xX][0-9a-fA-F]+|[0-9]+)\s*')
_COND_GAP_BAD_RE = re.compile(r'[;}]|(?<![A-Za-z0-9_])(?:if|fn|let)(?![A-Za-z0-9_])')
_NEEDS_RE = re.compile(r'needs(?![A-Za-z0-9_])')
_RETURN_RE = re.compile(r'\breturn\s+([^;{}\r\n]*)')
_HOST_RVA_EXPR_RE = re.compile(r'host\s*\+\s*(0[xX][0-9a-fA-F]+|[0-9]+)')
_RIP_ADD_EXPR_RE = re.compile(r'rip\s*\+\s*(0[xX][0-9a-fA-F]+|[0-9]+)')
_PURE_RETURN_BODY_RE = re.compile(r'return(?![A-Za-z0-9_])\s+([^;{}\r\n]+)')
_FORBIDDEN_RETURN_KEYWORDS_RE = re.compile(r'\b(?:if|else|let|fn|while|for|loop)\b')


class _LineIndex:
    """Maps character offsets to 1-based line numbers in O(log lines)."""

    __slots__ = ("starts",)

    def __init__(self, source: str) -> None:
        starts = [0]
        idx = source.find("\n")
        while idx != -1:
            starts.append(idx + 1)
            idx = source.find("\n", idx + 1)
        self.starts = starts

    def line_of(self, pos: int) -> int:
        return bisect.bisect_right(self.starts, pos)


def _mask_comments_strings(source: str) -> str:
    """Return a same-length string with comments and string literals blanked to spaces.

    Newline characters (`\\r` and `\\n`) are preserved so byte/character offsets and
    line numbers in the returned mask are identical to `source`.
    """
    n = len(source)
    out = list(source)
    i = 0
    state = "code"
    while i < n:
        ch = source[i]
        if state == "code":
            if ch == "/" and i + 1 < n:
                nxt = source[i + 1]
                if nxt == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    state = "line_comment"
                    continue
                if nxt == "*":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    state = "block_comment"
                    continue
            if ch == '"':
                out[i] = " "
                i += 1
                state = "string"
                continue
            i += 1
        elif state == "line_comment":
            if ch == "\n":
                state = "code"
            else:
                out[i] = " "
            i += 1
        elif state == "block_comment":
            if ch == "*" and i + 1 < n and source[i + 1] == "/":
                out[i] = " "
                out[i + 1] = " "
                i += 2
                state = "code"
            else:
                if ch != "\n" and ch != "\r":
                    out[i] = " "
                i += 1
        else:  # string
            if ch == "\\" and i + 1 < n:
                out[i] = " "
                nxt = source[i + 1]
                out[i + 1] = nxt if nxt in ("\n", "\r") else " "
                i += 2
            elif ch == '"':
                out[i] = " "
                i += 1
                state = "code"
            else:
                if ch != "\n" and ch != "\r":
                    out[i] = " "
                i += 1
    return "".join(out)


def _skip_ws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in " \t\r\n\f\v":
        pos += 1
    return pos


def _match_close(text: str, open_pos: int, open_ch: str = "{", close_ch: str = "}") -> int | None:
    """Find index of close delimiter matching `text[open_pos]` on a masked string."""
    depth = 0
    for i in range(open_pos, len(text)):
        c = text[i]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return None


def _is_ident_char(ch: str) -> bool:
    return bool(ch) and ch in _IDENT_EXTRA


def find_function_span(source: str, fn_name: str = "branch_hook") -> tuple[int, int] | None:
    """Return `(start, end)` character indices of `fn_name`'s inner body text.

    `source[start:end]` is the exact inner text strictly between the function body's
    opening `{` (`source[start - 1] == '{'`) and its matching closing `}`
    (`source[end] == '}'`), or `None` if the function cannot be found.

    `needs { ... }` attribute blocks before the body opening `{` (and `-> T` return
    types and `( ... )` parameter lists) are skipped as header tokens; comments and
    string literals never count toward braces or `fn` declarations.
    """
    if not source or not fn_name:
        return None
    mask = _mask_comments_strings(source)
    n = len(mask)
    pat = _FN_NAME_RE_CACHE.get(fn_name)
    if pat is None:
        pat = re.compile(r"(?<![A-Za-z0-9_])fn\s+" + re.escape(fn_name) + r"(?![A-Za-z0-9_])")
        if len(_FN_NAME_RE_CACHE) < 64:
            _FN_NAME_RE_CACHE[fn_name] = pat

    for m in pat.finditer(mask):
        p = _skip_ws(mask, m.end())
        if p >= n or mask[p] != "(":
            continue
        param_close = _match_close(mask, p, "(", ")")
        if param_close is None:
            continue
        p = param_close + 1
        body_open: int | None = None
        while p < n:
            p = _skip_ws(mask, p)
            if p >= n:
                break
            ch = mask[p]
            if ch == "{":
                body_open = p
                break
            if ch == "}" or ch == ";":
                break
            if _NEEDS_RE.match(mask, p):
                q = _skip_ws(mask, p + 5)
                if q < n and mask[q] == "{":
                    q_close = _match_close(mask, q, "{", "}")
                    if q_close is None:
                        body_open = None
                        break
                    p = q_close + 1
                    continue
            p += 1
        if body_open is None:
            continue
        body_close = _match_close(mask, body_open, "{", "}")
        if body_close is None:
            return None
        return (body_open + 1, body_close)
    return None


def _parse_lint_int(text: str) -> int:
    """Parse unsigned hexadecimal (0x...) or decimal integer literal (no base-8 trap)."""
    s = text.strip()
    if s.lower().startswith("0x"):
        if len(s) <= 2:
            raise ValueError(f"invalid hex integer literal: {text!r}")
        return int(s[2:], 16)
    return int(s, 10)


def _strip_outer_parens_for_check(s: str) -> str:
    """Strip only complete outer wrapping parentheses around the whole expression."""
    t = s.strip()
    while t.startswith("(") and len(t) >= 2:
        close_idx = _match_close(t, 0, "(", ")")
        if close_idx != len(t) - 1:
            break
        t = t[1:-1].strip()
    return t


def _is_pure_single_return(body_mask: str) -> bool:
    """True when comment-masked body is exactly `return <non-zero simple target expr> ;?`."""
    s = body_mask.strip()
    while s.endswith(";"):
        s = s[:-1].rstrip()
    m = _PURE_RETURN_BODY_RE.fullmatch(s)
    if not m:
        return False
    expr = m.group(1).strip()
    if not expr or expr == "0":
        return False
    if _FORBIDDEN_RETURN_KEYWORDS_RE.search(expr):
        return False
    return True


def _is_exhaustive_if_else_return(body_mask: str) -> bool:
    """True iff body is ONLY `if <cond> { return A } else { return B }` (both pure returns)."""
    i = _skip_ws(body_mask, 0)
    if body_mask[i : i + 2] != "if" or (i + 2 < len(body_mask) and _is_ident_char(body_mask[i + 2])):
        return False
    t_open = body_mask.find("{", i + 2)
    if t_open == -1 or _COND_GAP_BAD_RE.search(body_mask[i + 2 : t_open]):
        return False
    t_close = _match_close(body_mask, t_open, "{", "}")
    if t_close is None or not _is_pure_single_return(body_mask[t_open + 1 : t_close]):
        return False
    j = _skip_ws(body_mask, t_close + 1)
    if body_mask[j : j + 4] != "else" or (j + 4 < len(body_mask) and _is_ident_char(body_mask[j + 4])):
        return False
    k = _skip_ws(body_mask, j + 4)
    if k >= len(body_mask) or body_mask[k] != "{":
        return False
    f_close = _match_close(body_mask, k, "{", "}")
    if f_close is None or not _is_pure_single_return(body_mask[k + 1 : f_close]):
        return False
    tail = body_mask[f_close + 1 :].strip()
    while tail.endswith(";"):
        tail = tail[:-1].rstrip()
    return tail == ""


def _extract_returns(body_mask: str) -> list[dict[str, Any]]:
    """Extract every `return <expr>` in body_mask up to `}`, newline, or `;`."""
    out: list[dict[str, Any]] = []
    for m in _RETURN_RE.finditer(body_mask):
        expr = " ".join(m.group(1).split())
        if not expr:
            continue
        hm = _HOST_RVA_EXPR_RE.fullmatch(expr)
        if hm is not None:
            out.append({"kind": "host_rva", "target_rva": _parse_lint_int(hm.group(1))})
            continue
        rm = _RIP_ADD_EXPR_RE.fullmatch(expr)
        if rm is not None:
            out.append({"kind": "rip_add", "delta": _parse_lint_int(rm.group(1))})
            continue
        out.append({"kind": "other", "expr": expr})
    return out


def _behavior_signature(rule: dict[str, Any]) -> tuple[tuple[Any, ...], ...]:
    sig: list[tuple[Any, ...]] = []
    for item in rule["returns_values"]:
        if item["kind"] == "host_rva":
            sig.append(("host_rva", item["target_rva"]))
        elif item["kind"] == "rip_add":
            sig.append(("rip_add", item["delta"]))
        else:
            sig.append(("other", item["expr"]))
    return tuple(sig)


def _target_label(item: dict[str, Any]) -> str:
    if item["kind"] == "host_rva":
        return f"host_rva:0x{item['target_rva']:x}"
    if item["kind"] == "rip_add":
        return f"rip_add:{item['delta']}"
    return f"other:{item['expr']}"


def _trunc(s: str, limit: int = BODY_TEXT_LIMIT) -> str:
    t = s.strip()
    if len(t) <= limit:
        return t
    return t[: limit - 3] + "..."


def _byte0_view(clean_text: Any) -> memoryview | bytes:
    if isinstance(clean_text, bytes):
        return clean_text
    view = memoryview(clean_text)
    if view.format != "B":
        view = view.cast("B")
    return view


def _is_cc(view: Any, idx: int) -> bool:
    b = view[idx]
    return (b == 0xCC) if isinstance(b, int) else (b == b"\xcc")


def _scan_rule_at(
    source: str,
    mask: str,
    line_index: _LineIndex,
    body_start: int,
    body_end: int,
    if_match_start: int,
) -> tuple[int, dict[str, Any]] | None:
    """Parse one `if rva == <num>` starting at `if_match_start` inside function body bounds.

    Returns `(next_search_pos, rule_dict)` or `None` if condition/brace doesn't fit.
    """
    if_pos = if_match_start
    after_if = _skip_ws(mask, if_pos + 2)
    cond_start = after_if
    while cond_start < body_end and mask[cond_start] == "(":
        cond_start = _skip_ws(mask, cond_start + 1)
    open_brace = mask.find("{", after_if, body_end)
    if open_brace == -1:
        return None
    cond_region_mask = mask[after_if:open_brace]
    if _COND_GAP_BAD_RE.search(cond_region_mask):
        # Advance past if keyword so scanning continues cleanly at later tokens
        return (if_pos + 2, None)
    m_head = _RVA_COND_HEAD_RE.match(mask, cond_start)
    if m_head is None:
        # Condition doesn't begin `rva == <num>`: skip past the 'if' token only;
        # nested `if rva == ...` inside this block are still independently scanned.
        return (if_pos + 2, None)

    close_brace = _match_close(mask, open_brace, "{", "}")
    if close_brace is None or close_brace > body_end:
        return (if_pos + 2, None)

    cond_str = " ".join(cond_region_mask.split())
    literal_test = _strip_outer_parens_for_check(cond_str)
    if_cond_literal_only = bool(_LITERAL_ONLY_RE.fullmatch(literal_test))

    body_mask = mask[open_brace + 1 : close_brace]
    raw_body = source[open_brace + 1 : close_brace]
    returns_values = _extract_returns(body_mask)
    outer_single_return = _is_pure_single_return(body_mask)
    handles_unconditionally = outer_single_return or _is_exhaustive_if_else_return(body_mask)

    # Strip optional outer parens for clean text form of literal condition
    cond_display = literal_test if if_cond_literal_only else cond_str
    rva_val = _parse_lint_int(m_head.group(1))
    line = line_index.line_of(if_pos)
    line_end = line_index.line_of(close_brace)

    rule = {
        "rva": rva_val,
        "rva_hex": f"0x{rva_val:x}",
        "line": line,
        "line_end": line_end,
        "condition": _trunc(cond_display, 300),
        "if_cond_literal_only": if_cond_literal_only,
        "body_text": _trunc(raw_body, BODY_TEXT_LIMIT),
        "body_length": len(raw_body),
        "unconditional_return": outer_single_return,
        "outer_single_return": outer_single_return,
        "handles_unconditionally": handles_unconditionally,
        "returns_values": returns_values,
    }
    # Continue searching just after the opening brace of this rule so inner `if`s
    # (if any non-RVA condition wrapped an inner `if rva == ...`) are still visited.
    return (open_brace + 1, rule)


def audit_blood_hook(
    source: str,
    *,
    clean_text: Any | None = None,
    byte0_rva: int = DEFAULT_BYTE0_RVA,
    fn_name: str = "branch_hook",
    priority_max_line: int | None = None,
    strict_warnings: bool = False,
) -> dict[str, Any]:
    """Audit Blood `branch_hook` rules and return the deterministic summary dict.

    Parameters match the Mini Red tool contract; `strict_warnings` is an optional
    keyword extension mirroring the CLI `--strict-warnings` flag. `clean_text` may
    be `bytes`, `bytearray`, `memoryview`, or a read-only `mmap` (`len` = clean
    buffer size, mapping `byte0_rva` + offset -> clean byte). Only byte presence
    checks (`0xCC`) are read; the input buffer is never mutated.
    """
    if not isinstance(byte0_rva, int) or isinstance(byte0_rva, bool) or byte0_rva < 0:
        raise ValueError("byte0_rva must be a non-negative integer")
    if priority_max_line is not None and (
        not isinstance(priority_max_line, int) or isinstance(priority_max_line, bool) or priority_max_line < 0
    ):
        raise ValueError("priority_max_line must be None or a non-negative integer")

    findings: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []

    span = find_function_span(source, fn_name)
    fn_found = span is not None
    if not fn_found or span is None:
        status = "fail"
        results: dict[str, Any] = {
            "fn_name": fn_name,
            "fn_found": False,
            "byte0_rva": byte0_rva,
            "rules_count": 0,
            "unique_rva_count": 0,
            "rules": [],
            "duplicates": [],
            "duplicate_groups": [],
            "unreachable_rules": [],
            "findings": [
                {
                    "code": "FN_NOT_FOUND",
                    "severity": "error",
                    "rva": None,
                    "fn_name": fn_name,
                    "lines": [],
                    "message": f"function fn {fn_name} not found in Blood source",
                }
            ],
            "error_count": 1,
            "warning_count": 0,
            "ok_pass": False,
            "status": status,
        }
        return results

    body_start, body_end = span
    line_index = _LineIndex(source)
    mask = _mask_comments_strings(source)

    # Scan all `if` tokens inside `[body_start, body_end)` in ascending source order.
    pos = body_start
    seen_if: set[int] = set()
    while pos < body_end:
        m_if = _IF_TOKEN_RE.search(mask, pos, body_end)
        if m_if is None:
            break
        if_pos = m_if.start()
        if if_pos not in seen_if:
            seen_if.add(if_pos)
            parsed = _scan_rule_at(source, mask, line_index, body_start, body_end, if_pos)
            if parsed is not None:
                next_pos, rule = parsed
                if rule is not None:
                    # Keep strictly ascending `(offset)` deduplication by `line`/body span too
                    rules.append(rule)
                pos = max(next_pos, if_pos + 2)
                continue
        pos = if_pos + 2

    # Rules are generated in strictly ascending source order by construction.
    by_rva: dict[int, list[dict[str, Any]]] = {}
    for r in rules:
        by_rva.setdefault(r["rva"], []).append(r)

    duplicate_groups: list[dict[str, Any]] = []
    unreachable_rules: list[dict[str, Any]] = []

    # Duplicate groups + priority placement warnings
    for rva_val, grp in by_rva.items():
        if len(grp) < 2:
            continue
        sigs = [_behavior_signature(r) for r in grp]
        identical = all(s == sigs[0] for s in sigs[1:])
        dup_sev = "warning" if identical else "error"
        dup_kind = "identical_targets" if identical else "divergent_targets"
        lines = [r["line"] for r in grp]
        bodies = [r["body_text"] for r in grp]
        targets = [[_target_label(v) for v in r["returns_values"]] for r in grp]
        duplicate_groups.append(
            {
                "rva": rva_val,
                "rva_hex": f"0x{rva_val:x}",
                "count": len(grp),
                "lines": lines,
                "bodies": bodies,
                "targets": targets,
                "duplicate_kind": dup_kind,
                "severity": dup_sev,
            }
        )
        findings.append(
            {
                "code": "DUPLICATE_RVA_RULES",
                "severity": dup_sev,
                "rva": rva_val,
                "rva_hex": f"0x{rva_val:x}",
                "lines": lines,
                "bodies": bodies,
                "targets": targets,
                "duplicate_kind": dup_kind,
                "message": (
                    f"RVA 0x{rva_val:x} declared in {len(grp)} rules ({dup_kind}): lines "
                    + ", ".join(str(x) for x in lines)
                ),
            }
        )
        if priority_max_line is not None:
            for idx in range(1, len(grp)):
                later = grp[idx]
                if later["line"] > priority_max_line:
                    earlier_lines = [grp[k]["line"] for k in range(idx)]
                    findings.append(
                        {
                            "code": "PRIORITY_PLACEMENT_BELOW_LINE",
                            "severity": "warning",
                            "rva": rva_val,
                            "rva_hex": f"0x{rva_val:x}",
                            "line": later["line"],
                            "earlier_line": earlier_lines[0],
                            "earlier_lines": earlier_lines,
                            "priority_max_line": priority_max_line,
                            "message": (
                                f"duplicate RVA 0x{rva_val:x} at line {later['line']} is below "
                                f"priority_max_line {priority_max_line} (earlier line(s) "
                                f"{earlier_lines})"
                            ),
                        }
                    )

    # Universal-return earlier rules shadow later same-RVA rules (exact source order)
    exhaustive_prefix: dict[int, list[dict[str, Any]]] = {}
    for r in rules:
        rva_val = r["rva"]
        prior_exhaustive = exhaustive_prefix.get(rva_val, [])
        if prior_exhaustive:
            earlier_line = prior_exhaustive[0]["line"]
            earlier_lines = [e["line"] for e in prior_exhaustive]
            findings.append(
                {
                    "code": "SHADOWED_LATER_RULE",
                    "severity": "error",
                    "rva": rva_val,
                    "rva_hex": f"0x{rva_val:x}",
                    "line": r["line"],
                    "line_end": r["line_end"],
                    "shadowed_line": r["line"],
                    "shadowed_lines": [r["line"]],
                    "earlier_line": earlier_line,
                    "earlier_lines": earlier_lines,
                    "message": (
                        f"rule for 0x{rva_val:x} at line {r['line']} never runs: unconditional "
                        f"returning rule at line {earlier_line} already handles rva == 0x{rva_val:x}"
                    ),
                }
            )
            unreachable_rules.append(
                {
                    "rva": rva_val,
                    "rva_hex": f"0x{rva_val:x}",
                    "line": r["line"],
                    "line_end": r["line_end"],
                    "earlier_line": earlier_line,
                    "earlier_lines": earlier_lines,
                }
            )
        if r["if_cond_literal_only"] and r["handles_unconditionally"]:
            exhaustive_prefix.setdefault(rva_val, []).append(r)

    # Self-jump checks (host + N where N equals rule rva)
    for r in rules:
        seen_self: set[int] = set()
        for item in r["returns_values"]:
            if item["kind"] != "host_rva":
                continue
            target = item["target_rva"]
            if target == r["rva"] and target not in seen_self:
                seen_self.add(target)
                unconditional = bool(r["outer_single_return"])
                findings.append(
                    {
                        "code": "TARGET_SELF_JUMP",
                        "code_alias": "TARGET_JUMPS_TO_SAME_SITE",
                        "severity": "error" if unconditional else "warning",
                        "rva": r["rva"],
                        "rva_hex": f"0x{r['rva']:x}",
                        "line": r["line"],
                        "target_rva": target,
                        "target_rva_hex": f"0x{target:x}",
                        "target_kind": "host_target",
                        "unconditional_return": unconditional,
                        "message": (
                            f"rule at line {r['line']} redirects rva == 0x{r['rva']:x} to itself "
                            f"(host + 0x{target:x})"
                        ),
                    }
                )

    # 0xCC landing checks against optional clean .text image (read-only byte checks)
    if clean_text is not None:
        view = _byte0_view(clean_text)
        nbuf = len(view)
        for r in rules:
            r_rva = r["rva"]
            seen_targets: set[tuple[int, str]] = set()
            for item in r["returns_values"]:
                kind = item["kind"]
                if kind == "host_rva":
                    target_rva = item["target_rva"]
                    target_kind = "host_target"
                    delta_val: int | None = None
                elif kind == "rip_add":
                    d = item["delta"]
                    if not (1 <= d <= MAX_FALLTHROUGH_DELTA):
                        continue
                    target_rva = r_rva + d
                    target_kind = "branch_fallthrough"
                    delta_val = d
                else:
                    continue

                key = (target_rva, kind)
                if key in seen_targets:
                    continue
                seen_targets.add(key)

                off = target_rva - byte0_rva
                if off < 0 or off >= nbuf:
                    continue
                if not _is_cc(view, off):
                    continue

                s = off
                while s > 0 and _is_cc(view, s - 1):
                    s -= 1
                e = off + 1
                while e < nbuf and _is_cc(view, e):
                    e += 1
                run_start_rva = byte0_rva + s
                run_len = e - s

                fobj: dict[str, Any] = {
                    "code": "TARGET_INSIDE_CC_RUN",
                    "severity": "error",
                    "rva": r_rva,
                    "rva_hex": f"0x{r_rva:x}",
                    "line": r["line"],
                    "line_end": r["line_end"],
                    "target_rva": target_rva,
                    "target_rva_hex": f"0x{target_rva:x}",
                    "target_kind": target_kind,
                    "return_kind": kind,
                    "cc_run_start_rva": run_start_rva,
                    "cc_run_start_hex": f"0x{run_start_rva:x}",
                    "cc_run_length": run_len,
                    "byte0_rva": byte0_rva,
                    "message": (
                        f"rule for 0x{r_rva:x} at line {r['line']} "
                        f"{target_kind} target 0x{target_rva:x} lands inside 0xCC run "
                        f"0x{run_start_rva:x}..0x{run_start_rva + run_len:x} (len {run_len})"
                    ),
                }
                if delta_val is not None:
                    fobj["delta"] = delta_val
                findings.append(fobj)

    def _sort_key(f: dict[str, Any]) -> tuple[int, str, int, int]:
        if "line" in f and f["line"] is not None:
            line_key = int(f["line"])
        elif f.get("lines"):
            line_key = int(f["lines"][0])
        else:
            line_key = 0
        rva_key = int(f["rva"]) if isinstance(f.get("rva"), int) else 0
        target_key = int(f["target_rva"]) if isinstance(f.get("target_rva"), int) else 0
        return (line_key, str(f["code"]), rva_key, target_key)

    findings.sort(key=_sort_key)
    error_count = sum(1 for f in findings if f["severity"] == "error")
    warning_count = sum(1 for f in findings if f["severity"] == "warning")
    pass_ok = bool(fn_found and error_count == 0 and (warning_count == 0 if strict_warnings else True))
    status = "pass" if pass_ok else "fail"

    # `duplicates` and `duplicate_groups` intentionally reference equivalent content
    result: dict[str, Any] = {
        "fn_name": fn_name,
        "fn_found": fn_found,
        "byte0_rva": byte0_rva,
        "rules_count": len(rules),
        "unique_rva_count": len(by_rva),
        "rules": rules,
        "duplicates": duplicate_groups,
        "duplicate_groups": duplicate_groups,
        "unreachable_rules": unreachable_rules,
        "findings": findings,
        "error_count": error_count,
        "warning_count": warning_count,
        "ok_pass": pass_ok,
        "status": status,
    }
    return result


def read_blood_file(path: str) -> str:
    """Read a Blood source file as UTF-8 text (read-only)."""
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def _parse_cli_int(text: str) -> int:
    try:
        return _parse_lint_int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected hex (0x...) or decimal integer, got {text!r}")


class _CliParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:  # type: ignore[override]
        raise ValueError(message)


HELP_EPILOG = """\
Summary JSON keys (stable, always present):
  fn_name              function audited (string)
  fn_found             bool: whether `fn <fn_name>` was found and brace-matched
  byte0_rva            clean_text RVA at buffer byte 0 (int; default 0x1000)
  rules_count          number of matching `if rva == <int>` rules inside fn body
  unique_rva_count     number of distinct leading rule RVAs
  rules                list of rule records in source order, each with:
                       rva, rva_hex, line, line_end, condition, if_cond_literal_only,
                       body_text (trimmed, <=300 chars), body_length,
                       unconditional_return (strict single `return <non-0 expr>`),
                       outer_single_return (same strict single-return flag),
                       handles_unconditionally (strict single return OR body is ONLY
                         `if cond { return A } else { return B }` with pure returns),
                       returns_values (list of return-site dicts in return order:
                         host_rva -> {kind: "host_rva", target_rva: int};
                         rip_add -> {kind: "rip_add", delta: int};
                         else -> {kind: "other", expr: str})
  duplicates           duplicate-group summaries (`duplicate_groups` has same dicts):
                       {rva, rva_hex, count, lines, bodies, targets, duplicate_kind,
                        severity} (`severity` error=divergent_targets, warning=identical_targets)
  unreachable_rules    rules made unreachable by an earlier universal-return rule
                       whose outer condition is literal-only `rva == N`:
                       {rva, rva_hex, line, line_end, earlier_line, earlier_lines}
  findings             list of finding dicts (sorted by line/code/rva), each with
                       `code`, `severity` ("error" or "warning"), and details:
                       FN_NOT_FOUND (error; fn_name): function missing (exit code 2)
                       DUPLICATE_RVA_RULES (error=divergent_targets, warning=identical_targets):
                         rva, rva_hex, lines, bodies, targets, duplicate_kind
                       SHADOWED_LATER_RULE (error): earlier_line, earlier_lines,
                         line/shadowed_line: later same-literal-RVA rule preceded by an
                         exhaustive-return rule with literal-only outer condition
                       TARGET_INSIDE_CC_RUN (error, requires --clean-text): target_rva,
                         target_kind ("host_target" for host+N or "branch_fallthrough"
                         for rip+delta with 1<=delta<=32), return_kind, delta (when
                         rip_add), cc_run_start_rva, cc_run_length. Flags ONLY when
                         clean_text byte at target_rva == 0xCC.
                       TARGET_SELF_JUMP (error for pure unconditional host_rva self-jump,
                         warning for conditional host_rva self-target): rva==target_rva
                         (also carries code_alias "TARGET_JUMPS_TO_SAME_SITE").
                       PRIORITY_PLACEMENT_BELOW_LINE (warning; --priority-max-line set):
                         second/later occurrence of an already-seen RVA whose line >
                         priority_max_line: line, earlier_lines, priority_max_line.
  error_count          number of findings with severity == "error"
  warning_count        number of findings with severity == "warning"
  ok_pass              bool: True iff status == "pass"
  status               "pass" iff fn_found and error_count == 0 and (not
                       --strict-warnings or warning_count == 0); otherwise "fail".

Documented detection conservatism:
  - Multi-RVA OR/AND outer conditions (`if rva == X || rva == Y { ... }`) begin with
    `rva == X` so they are recorded with leading rva X and `if_cond_literal_only =
    False`; they never shadow X (`SHADOWED_LATER_RULE` off) or attach overlapping
    rule bodies wrongly. Shadowing applies to primary `rva` equality.
  - Fall-through targets check ALL returned `rip + delta` literal expressions with
    1 <= delta <= 32 (larger deltas and `other` expressions are not treated as CC
    fallthrough checks).

Exit codes: 0 = pass (even with warnings unless --strict-warnings); 1 = audit fail;
2 = `fn <fn_name>` not found (fn_found False), invalid parameters, or file I/O error.
"""


def build_arg_parser() -> argparse.ArgumentParser:
    parser = _CliParser(
        prog="ReBloodHookAudit.py",
        description="Offline conflict/target linter for Blood branch_hook rules (read-only, stdlib).",
        epilog=HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("blood_path", metavar="PATH_TO_BLOOD", help="Path to Blood source text file (e.g. replica.blood)")
    parser.add_argument(
        "--clean-text",
        metavar="PATH_TO_CLEAN_TEXT",
        default=None,
        help="Optional clean .text byte file mapped read-only via mmap (checks returned targets against 0xCC bytes)",
    )
    parser.add_argument(
        "--byte0-rva",
        type=_parse_cli_int,
        default=DEFAULT_BYTE0_RVA,
        help="RVA corresponding to byte 0 of --clean-text (hex like 0x1000 or decimal; default: 0x1000)",
    )
    parser.add_argument("--fn-name", default="branch_hook", help="Function name to audit (default: branch_hook)")
    parser.add_argument(
        "--priority-max-line",
        type=_parse_cli_int,
        default=None,
        help="Flag duplicate second/later same-RVA occurrences placed below this 1-based line number",
    )
    parser.add_argument("--json", action="store_true", help="Emit the complete summary JSON document on stdout")
    parser.add_argument("--strict-warnings", action="store_true", help="Treat warnings as making status=fail (exit code 1)")
    return parser


def _format_finding_line(f: dict[str, Any]) -> str:
    code = f.get("code", "UNKNOWN")
    sev = f.get("severity", "info")
    rva_val = f.get("rva")
    rva_str = f.get("rva_hex") if f.get("rva_hex") else (hex(rva_val) if isinstance(rva_val, int) else "-")
    parts = [str(code), str(sev), f"rva={rva_str}"]
    if f.get("lines"):
        parts.append("lines=" + ",".join(str(x) for x in f["lines"]))
    elif f.get("line") is not None:
        parts.append(f"line={f['line']}")

    extra_map = (
        ("earlier_line", "earlier_line"),
        ("shadowed_line", "shadowed_line"),
        ("priority_max_line", "priority_max_line"),
        ("target_rva_hex", "target_rva"),
        ("target_kind", "target_kind"),
        ("cc_run_start_hex", "cc_run_start"),
        ("cc_run_length", "cc_run_length"),
        ("duplicate_kind", "kind"),
        ("fn_name", "fn_name"),
    )
    for field, label in extra_map:
        if field in f and f[field] is not None:
            parts.append(f"{label}={f[field]}")
    return " ".join(parts)


def _audit_file_with_mmap(
    blood_path: str,
    clean_path: str | None,
    byte0_rva: int,
    fn_name: str,
    priority_max_line: int | None,
    strict_warnings: bool,
) -> dict[str, Any]:
    source = read_blood_file(blood_path)
    if clean_path is None:
        return audit_blood_hook(
            source,
            byte0_rva=byte0_rva,
            fn_name=fn_name,
            priority_max_line=priority_max_line,
            strict_warnings=strict_warnings,
        )

    clean_text: Any = b""
    f = open(clean_path, "rb")
    mm: mmap.mmap | None = None
    try:
        size = os.fstat(f.fileno()).st_size
        if size > 0:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            clean_text = mm
        res = audit_blood_hook(
            source,
            clean_text=clean_text,
            byte0_rva=byte0_rva,
            fn_name=fn_name,
            priority_max_line=priority_max_line,
            strict_warnings=strict_warnings,
        )
        return res
    finally:
        if mm is not None:
            mm.close()
        f.close()


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
        if args.byte0_rva < 0:
            raise ValueError("--byte0-rva must be non-negative")
        if args.priority_max_line is not None and args.priority_max_line < 0:
            raise ValueError("--priority-max-line must be non-negative")
        if not args.fn_name or not isinstance(args.fn_name, str):
            raise ValueError("--fn-name must be a non-empty function name")

        res = _audit_file_with_mmap(
            args.blood_path,
            args.clean_text,
            args.byte0_rva,
            args.fn_name,
            args.priority_max_line,
            args.strict_warnings,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (OSError, UnicodeError, MemoryError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(
            f"summary fn_name={res['fn_name']} fn_found={str(res['fn_found']).lower()} "
            f"rules={res['rules_count']} unique_rvas={res['unique_rva_count']} status={res['status']}"
        )
        for f in res["findings"]:
            print(_format_finding_line(f))
        print(f"issues errors={res['error_count']} warnings={res['warning_count']}")

    if not res["fn_found"]:
        return 2
    return 0 if res["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
