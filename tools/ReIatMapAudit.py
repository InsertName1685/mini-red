#!/usr/bin/env python3
"""Offline private-IAT map auditor (Mini Red).

Audits recovered private-IAT / private import slot maps BEFORE spending minutes on a live VM round trip.
No target execution, debugger, dump, or network access is performed. Core code is pure Python stdlib
(`struct`, `difflib`, `collections`, `json`, `argparse`). `pefile`, when installed and requested with
`--pefile`, is optional and falls back cleanly to the built-in `struct` PE export parser.

Input map format (one per line; blank lines and `#`/`;`/`//` comments ignored, trailing `#` comments ok):
    <hex_slot> <dll> <proc>
<hex_slot> is hex with or without `0x` (or `...h` suffix). `__imp_` prefix on <proc> is stripped.
`<dll>!<proc>` in column 2 is accepted too (2 tokens). Placeholder proc strings (`-`, `NULL`, `?`,
`<unmapped>`, `unmapped`, `missing`, `none`, `<none>`, `unknown`) mark slot unmapped. Rows are NEVER
deduplicated by proc name: every input row is audited independently, and distinct slots sharing one
`(dll, proc)` produce a `multi_slot_same_proc` warning with all slots preserved.

Checks summary (full details via --help text below):
  (a) EAT existence per DLL export table (overrides > --dll-dir > optional System32):
      - export name exists (including forwarded export names) -> pass
      - different-case name only -> hard error `eat_case_mismatch` (GetProcAddress is case-sensitive)
      - missing export -> hard error `eat_missing_proc` (close-match suggestions + confusion siblings)
      - no EAT data for a mapped DLL -> `eat_unavailable` warning once per DLL (never silently un-checked noise)
      - same hex slot mapped twice to different values -> hard error `duplicate_slot_conflict`; identical
        duplicate line -> `duplicate_map_line` warning.
  (b) Group consistency (`--groups` and/or `--group-slots`):
      - `--groups` reads JSON list or `{"groups": [...]}` (`id`, `start`, `end` exclusive or `end_inclusive` true
        or `size`, optional `dll`/`expected_dll`, optional explicit `slots` list) OR text ranges
        `<start_hex> <end_hex_exclusive> [expected_dll]`.
      - `--group-slots` reads zero-terminator slot lists: first token is a hex slot; first token `0` / `0x0` ends
        current group and starts a new group after a non-empty run. Membership uses exact listed slot addresses.
      - Slots in same group labelled for different DLLs, or disagreeing with explicit group DLL ->
        `group_cross_dll` warning by default, hard error with `--strict-groups` (legitimate splits exist).
      - Same DLL split across disjoint non-adjacent groups -> `dll_split_groups` warning ALWAYS (never hard).
      - Rows missing explicit DLL may borrow a unique consensus DLL from a containing group for EAT lookup only.
  (c) Optional static call-site instruction/context audit (`--callsites FILE_OR_JSON`; JSON list of event dicts or
      `{"window": N, "events": [...]}` with `"sequence"` / `"sites"` also accepted). Event fields:
        slot: hex string/int — looks up bound proc/dll in audited map (optional when `proc` is supplied)
        proc: explicit API name at this call site (overrides bound proc as event API; both are cross-flagged)
        expected_proc: caller/disasm expectation hint for a slot before IAT map fixup (e.g. `CreateMutexW`
                       when slot was dropped or mislabelled in map)
        immediates: int or hex-string array in argument setup window (`instructions`: list of assembly strings
                    also supported — `0x...` and `1F0003h` immediates are extracted)
        access_mask: explicit desired-access argument value (use instead of immediates for direct-param certainty)
        handle_reg / handle / handle_ref / handle_var: logical handle token tracked across producer and consumer
                    calls in sequence (default producer refs `rax`, default consumer refs `rcx`; `out_reg` or
                    `store_to` redirects producer output handle label)
        handle_type / object_type: optional known handle-kind hint (`mutex` / `semaphore` / `event`)
        size (alias `alloc_size` / `object_size`): object/allocation byte size for lock-init verification
        obj / lock_obj / lock_ref: optional logical lock object label (default `rcx`, Win64 1st arg for lock init)
        cv_adjacent: optional boolean flag when a CONDITION_VARIABLE is adjacent to the lock allocation
        acquire_lock: optional boolean flag set when lock acquisition on this handle succeeded (no timeout)
        window: optional per-root JSON override of window (default 16 events)

  Context rules emitted with stability-tested codes:
    - `access_mask_mismatch`: `0x1F0001` (MUTANT_ALL_ACCESS / MUTEX_ALL_ACCESS) vs `0x1F0003`
      (SEMAPHORE_ALL_ACCESS / EVENT_ALL_ACCESS) paired with Open*/Create* Mutex/Semaphore/Event proc names.
      Severity `error` on OpenMutex*/OpenSemaphore*/CreateMutexEx*/CreateSemaphoreEx* (or explicit `access_mask`),
      `warning` on plain 3-arg `CreateMutex*`/`CreateSemaphore*` without explicit `access_mask` (immediate may
      belong to an adjacent call setup).
    - `double_close_handle` (`error`): two `CloseHandle` calls on same tracked handle ref without intervening
      Open*/Create* producer (within `window`).
    - `use_after_close` (`error`): `ReleaseMutex`/`ReleaseSemaphore` on handle ref already closed by `CloseHandle`.
    - `release_semaphore_on_mutex` (`error`): `ReleaseSemaphore` consumer on handle produced for mutex API or
      hinted mutex (`ReleaseSemaphore` implies semaphore object, not mutex).
    - `handle_consumer_type_mismatch` (`error`): `ReleaseMutex` called on semaphore or event producer handle.
    - `close_vs_release_confusion` (`warning`): map slot bound to `CloseHandle` but event hint/target says
      `ReleaseMutex`/`ReleaseSemaphore`, or reverse (same 1-arg signature, different lock semantics).
    - `close_on_acquired_mutex` (`warning`): `CloseHandle` on mutex handle marked acquired & not ReleaseMutex'd.
    - `factory_unmapped_slot` (`error`): callsite expecting handle factory (`CreateMutexW` etc.) or lock-init
      (`InitializeCriticalSection`/`InitializeSRWLock`) through a slot that is unmapped/NULL or absent from map
      (prevents silent NULL-return skip cascades).
    - `srwlock_size_for_cs` (`error`): InitializeCriticalSection* object `size` < CRITICAL_SECTION bytes (40B x64 /
      24B x86) but >= SRWLOCK bytes (8B x64 / 4B x86) — size layout classic InitializeCriticalSection vs SRWLock.
    - `cs_size_for_srwlock` (`warning`): InitializeSRWLock given object `size` == CRITICAL_SECTION size.
    - `lock_consumer_mismatch` (`error`): CRITICAL_SECTION consumer (Enter/Leave/DeleteCriticalSection,
      SleepConditionVariableCS, ...) on `InitializeSRWLock` object, or SRWLOCK consumer on CS-initialized object.
    - `cv_adjacency_note` (`info`): CONDITION_VARIABLE adjacency explanation telling user to check the specific
      SleepConditionVariableCS vs SleepConditionVariableSRW consumer instead of inferring from CV alone.
    - `high_risk_api_note` (`info`): HIGH_RISK_APIS advisory metadata table of high-risk factory, lock, close,
      and free APIs whose failure/NULL-return skipping or wrong slot label cascades.

Exit codes:
  0 = audit ran with 0 `error` findings (clean, or warnings/info advisories only)
  1 = audit ran with >=1 `error` findings (hard map audit failures)
  2 = CLI/usage/file/JSON input error (all state untouched; with `--json`, stdout is {"status":"error",...})
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import math
import os
import re
import struct
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterable

MUTANT_QUERY_STATE = 0x0001
STANDARD_RIGHTS_REQUIRED = 0x000F0000
SYNCHRONIZE = 0x00100000
MUTANT_ALL_ACCESS = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | MUTANT_QUERY_STATE  # 0x1F0001
MUTEX_ALL_ACCESS = MUTANT_ALL_ACCESS
SEMAPHORE_ALL_ACCESS = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3              # 0x1F0003
EVENT_ALL_ACCESS = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3                  # 0x1F0003
ERROR_TOO_MANY_POSTS = 298                                                       # 0x12A

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_DECOMMIT = 0x4000
MEM_RELEASE = 0x8000

UNMAPPED_TOKENS = {
    "-", "null", "<null>", "none", "<none>", "unmapped", "<unmapped>",
    "missing", "<missing>", "?", "<none>", "unknown", "<unknown>", "absent",
}

HANDLE_FACTORY_EXACT = {
    "CreateMutexA", "CreateMutexW", "CreateMutexExA", "CreateMutexExW",
    "CreateSemaphoreA", "CreateSemaphoreW", "CreateSemaphoreExA", "CreateSemaphoreExW",
    "OpenSemaphoreA", "OpenSemaphoreW",
    "OpenMutexA", "OpenMutexW",
    "CreateEventA", "CreateEventW", "CreateEventExA", "CreateEventExW",
    "OpenEventA", "OpenEventW",
    "CreateFileA", "CreateFileW", "CreateFileMappingA", "CreateFileMappingW",
    "OpenFileMappingA", "OpenFileMappingW",
    "OpenProcess", "OpenThread", "CreateThread",
}

# Advisory metadata table of high-risk factory, lock, release, and close/free APIs.
HIGH_RISK_APIS: dict[str, dict[str, str]] = {
    "InitializeCriticalSection": {
        "risk_class": "lock_layout_confusion",
        "reason": "CRITICAL_SECTION needs 40B on x64 (24B on x86) vs 8B (4B x86) SRWLOCK; mapping InitializeCriticalSection onto an 8B SRWLOCK allocation overwrites adjacent fields.",
        "mitigation": "Verify allocation/object byte size and lock consumers (EnterCriticalSection / SleepConditionVariableCS vs AcquireSRWLock* / SleepConditionVariableSRW) before VM use.",
    },
    "InitializeSRWLock": {
        "risk_class": "lock_layout_confusion",
        "reason": "SRWLOCK is 8B on x64 and often sits directly next to an 8B CONDITION_VARIABLE; CV adjacency alone fits both SRWLOCK+CV and CS+CV layouts.",
        "mitigation": "Couple size with specific CV consumer (SleepConditionVariableSRW vs SleepConditionVariableCS).",
    },
    "CreateMutexW": {
        "risk_class": "factory_null_skip_cascade",
        "reason": "CreateMutexW takes 3 args (no desiredAccess param) and returns NULL on failure; if its IAT slot is unmapped or dropped by a 0-duplicate rule and call skipped/replaced with NULL, subsequent CreateMutex.acquire-unlocked logic or CloseHandle/ReleaseMutex on invalid handle cascades.",
        "mitigation": "Audit every slot for reachable CreateMutexW EAT target and verify called site not NULL-skipped (ReIatMapAudit factory_unmapped_slot).",
    },
    "CreateMutexExW": {
        "risk_class": "factory_null_access_and_null_return",
        "reason": "CreateMutexExW accepts dwDesiredAccess (MUTEX_ALL_ACCESS=0x1F0001 vs SEMAPHORE_ALL_ACCESS=0x1F0003) and returns NULL on failure.",
        "mitigation": "Match desiredAccess mask to object kind and check handle non-NULL branch before lock/release/close.",
    },
    "CreateSemaphoreW": {
        "risk_class": "factory_null_skip_cascade",
        "reason": "CreateSemaphoreW creates semaphores (released via ReleaseSemaphore) and returns NULL on failure; confusing with CreateMutexW masks semaphore semantics in cleanup.",
        "mitigation": "Trace produced handle consumers (ReleaseSemaphore vs ReleaseMutex) offline.",
    },
    "OpenMutexW": {
        "risk_class": "mutex_semaphore_open_confusion",
        "reason": "OpenMutexW shares (dwDesiredAccess, bInheritHandle, lpName) signature with OpenSemaphoreW/OpenEventW; MUTEX_ALL_ACCESS is 0x1F0001, SEMAPHORE_ALL_ACCESS / EVENT_ALL_ACCESS is 0x1F0003.",
        "mitigation": "Pair access mask immediate with ReleaseMutex vs ReleaseSemaphore consumers on the same handle.",
    },
    "OpenSemaphoreW": {
        "risk_class": "mutex_semaphore_open_confusion",
        "reason": "OpenSemaphoreW expects SEMAPHORE_ALL_ACCESS (0x1F0003) and semaphore consumers such as ReleaseSemaphore.",
        "mitigation": "Verify 0x1F0003 immediate and ReleaseSemaphore pairing; do not deduplicate with nearby OpenMutexW.",
    },
    "ReleaseMutex": {
        "risk_class": "single_arg_close_release_mixup",
        "reason": "ReleaseMutex shares 1-arg handle signature with CloseHandle, but releases lock ownership rather than closing handle reference; calling CloseHandle where ReleaseMutex belonged leaves mutex held on a live thread.",
        "mitigation": "Match release symbol against prior lock acquisition and thread lifetime.",
    },
    "ReleaseSemaphore": {
        "risk_class": "single_arg_consumer_type",
        "reason": f"ReleaseSemaphore proves consumer expects a semaphore. Beyond maximum count, ReleaseSemaphore fails with ERROR_TOO_MANY_POSTS ({ERROR_TOO_MANY_POSTS} = 0x{ERROR_TOO_MANY_POSTS:X}); ignoring BOOL return hides wrong-object or wrong-release mis-maps.",
        "mitigation": "Verify producer opens/creates semaphore and handle_ref correlations.",
    },
    "CloseHandle": {
        "risk_class": "close_handle_double_close_and_lock_retention",
        "reason": "CloseHandle closes a handle reference without releasing mutex ownership on a live thread; double-close on stale handle register can close a recycled handle used elsewhere.",
        "mitigation": "Enforce open/create -> at most one un-reproduced close per tracked handle register.",
    },
    "VirtualFree": {
        "risk_class": "free_release_skip_cascade",
        "reason": f"VirtualFree uses MEM_RELEASE (0x{MEM_RELEASE:X}) vs MEM_DECOMMIT (0x{MEM_DECOMMIT:X}); if VirtualAlloc (MEM_COMMIT=0x{MEM_COMMIT:X}, MEM_RESERVE=0x{MEM_RESERVE:X}) NULL return was skipped or base wrong, cleanup free/cascade leaves unmapped memory in use.",
        "mitigation": "Match VirtualAlloc producer with VirtualFree flags/base and check allocation failure branches.",
    },
    "VirtualAlloc": {
        "risk_class": "allocation_null_skip_cascade",
        "reason": "VirtualAlloc returns NULL on failure; unchecked NULL base cascades into writes, protections, and later VirtualFree/CloseHandle cleanup loops.",
        "mitigation": "Verify allocation size/type and non-NULL guards offline.",
    },
    "CreateThreadpool": {
        "risk_class": "threadpool_pool_nonnull_return_contract",
        "reason": "CreateThreadpool(PVOID reserved=NULL) takes exactly 1 reserved argument (must be NULL) and returns PTP_POOL opaque pointer (non-NULL success, NULL failure). Emulating unknown IAT slot with RAX=0 manufactures NULL pool and breaks callers that create pool for runtime/scheduler use.",
        "mitigation": "Verify DLL EAT export CreateThreadpool and pool consumer non-null branch offline with ReIatMapAudit before live run; close PTP_POOL via CloseThreadpool (VOID), never CloseHandle.",
    },
    "CreateThreadpoolWork": {
        "risk_class": "threadpool_work_nonnull_return_and_callback_argv",
        "reason": "CreateThreadpoolWork(PFN, PVOID Context, PTP_CALLBACK_ENVIRON) takes 3 args and returns PTP_WORK non-NULL opaque handle on success. Callback ABI takes 3 args (Instance, Context, Work), not single CreateThread worker arg. RAX=0 unknown-IAT stub makes work object null so submissions fail or abort.",
        "mitigation": "Confirm exact export CreateThreadpoolWork in expected DLL group and audit non-null PTP_WORK before CloseThreadpoolWork/SubmitThreadpoolWork.",
    },
    "SubmitThreadpoolWork": {
        "risk_class": "threadpool_work_submitter_void_return",
        "reason": "SubmitThreadpoolWork(PTP_WORK) returns VOID (not BOOL/HANDLE). Stub returning RAX=0 may look boolean-false or ignored while not actually submitting work if call is skipped rather than mapped.",
        "mitigation": "Map real native export when side effects matter; never inspect RAX after VOID call as an execution proof.",
    },
    "SetThreadpoolThreadMaximum": {
        "risk_class": "threadpool_maximum_void_return_contract",
        "reason": "SetThreadpoolThreadMaximum(PTP_POOL, DWORD cthrdMost) returns VOID and configures pool max thread cap. RAX is not a status value. Unknown-slot RAX=0 stub leaves caller which ignores RAX appearing normal while pool cap never updated.",
        "mitigation": "Verify native mapping of 2-argument SetThreadpoolThreadMaximum and check PTP_POOL non-null Pool argument, never validate RAX.",
    },
    "SetThreadpoolThreadMinimum": {
        "risk_class": "threadpool_minimum_bool_eax_return_contract",
        "reason": "SetThreadpoolThreadMinimum(PTP_POOL, DWORD cthrdMic) returns BOOL checked in EAX (TRUE=1 success, FALSE=0 failure). An unmapped IAT RAX=0 seam fabricates FALSE failure causing deliberate runtime_error throw loops when caller retries.",
        "mitigation": "Audit EAT slot and EAX-width boolean branch offline before adding map row; emulate only verified API contract with EAX=1 on success emulation.",
    },
    "CreateThreadpoolCleanupGroup": {
        "risk_class": "threadpool_cleanupgroup_handle_and_environ_v3_layout",
        "reason": "CreateThreadpoolCleanupGroup() is a zero-argument function returning PTP_CLEANUP_GROUP non-NULL handle on success (NOT CloseHandle resource). Returned handle is written into TP_CALLBACK_ENVIRON_V3.CleanupGroup at byte offset +0x10 with Version field = 3 at +0x00.",
        "mitigation": "Verify zero-param signature in EAT/C++ ABI and PTP_CALLBACK_ENVIRON_V3 offsets (Version+0=3, Pool+0x8, CleanupGroup+0x10) before mapping.",
    },
}

# Return value families that an `RAX=0` unknown-IAT emulator conflates. Keeping these distinctions explicit prevents
# treating fake RAX=0 as a universal benign value across VOID, BOOL, HANDLE/PTP_*, NTSTATUS, and ULONG families.
API_RETURN_FAMILY_SPECS: dict[str, dict[str, dict[str, Any]]] = {
    # VOID family: RAX has NO defined contract return value; callers must never branch on RAX after call.
    "SetThreadpoolThreadMaximum": {"family": "void", "width_bits": 0},   "CloseThreadpool": {"family": "void", "width_bits": 0},
    "SubmitThreadpoolWork": {"family": "void", "width_bits": 0},
    "CloseThreadpoolWork": {"family": "void", "width_bits": 0},
    "CloseThreadpoolCleanupGroup": {"family": "void", "width_bits": 0},
    "InitializeCriticalSection": {"family": "void", "width_bits": 0},
    "LeaveCriticalSection": {"family": "void", "width_bits": 0},
    "EnterCriticalSection": {"family": "void", "width_bits": 0},
    "DeleteCriticalSection": {"family": "void", "width_bits": 0},
    "Sleep": {"family": "void", "width_bits": 0},
    "ExitProcess": {"family": "void_noreturn", "width_bits": 0},
    # BOOL family: EAX 32-bit boolean, nonzero TRUE success, 0 FALSE failure (Full RAX return x >=1).
    "SetThreadpoolThreadMinimum": {"family": "bool", "width_bits": 32, "success_means": "EAX != 0 (TRUE=1)", "zero_stub_effect": "fabricates FALSE failure"},
    "CloseHandle": {"family": "bool", "width_bits": 32, "success_means": "EAX != 0 (TRUE!=0)", "zero_stub_effect": "fabricates close failure (e.g. CloseHandle(NULL) real returns FALSE, nonzero handle close expected TRUE)"},
    "VirtualProtect": {"family": "bool", "width_bits": 32, "success_means": "EAX != 0", "zero_stub_effect": "pretends memory protection change failed"},
    "SetEvent": {"family": "bool", "width_bits": 32, "success_means": "EAX != 0", "zero_stub_effect": "pretends event signal failed"},
    # Opaque OS handle / pool-pointer factories: non-zero NULL failure unless noted (CreateFile* returns INVALID_HANDLE_VALUE -1):
    "CreateThreadpool": {"family": "handle_or_opaque_pool", "handle_kind": "PTP_POOL", "width_bits": 64, "failure_value_hex": "0x0", "close_api": "CloseThreadpool", "zero_stub_effect": "returns NULL pool without OS object; next pool operation dereferences/calls on NULL or throws"},
    "CreateThreadpoolCleanupGroup": {"family": "handle_or_opaque_pool", "handle_kind": "PTP_CLEANUP_GROUP", "width_bits": 64, "failure_value_hex": "0x0", "close_api": "CloseThreadpoolCleanupGroup", "zero_stub_effect": "returns NULL cleanup group; assigning into TP_CALLBACK_ENVIRON_V3.CleanupGroup (+0x10) uses NULL without destructor/cancel tracking"},
    "CreateThreadpoolWork": {"family": "handle_or_opaque_pool", "handle_kind": "PTP_WORK", "width_bits": 64, "failure_value_hex": "0x0", "close_api": "CloseThreadpoolWork", "zero_stub_effect": "returns NULL work object so SubmitThreadpoolWork(NULL) fails/crashes"},
    "CreateMutexW": {"family": "handle_or_opaque_pool", "handle_kind": "HANDLE (mutex; CloseHandle)", "width_bits": 64, "failure_value_hex": "0x0", "close_api": "CloseHandle", "zero_stub_effect": "NULL kernel object handle; CloseHandle(NULL) or critical-section interop fails"},
    "CreateFileW": {"family": "handle_or_opaque_pool", "handle_kind": "HANDLE (file handle; CloseHandle)", "width_bits": 64, "failure_value_hex": "0xffffffffffffffff (INVALID_HANDLE_VALUE)", "close_api": "CloseHandle", "zero_stub_effect": "RAX=0 is a technically non--1 low handle value -> file open failure can masquerade as success returning RAX=0 and later ResetEvent/ReadFile fail or CloseHandle(NULL-?) logic diverges; mapper must preserve exact failure sentinel"},
    # NTSTATUS family: `NTSTATUS` signed 32-bit (in EAX with sign-extend semantics for <0):
    "NtClose": {"family": "ntstatus", "width_bits": 32, "success_means": "signed int32(status) >= 0 (STATUS_SUCCESS = 0)", "zero_stub_effect": "RAX=0 = STATUS_SUCCESS: EMULATES SUCCESS even on invalid handle, opposite of handle factory NULL failure!"},
    "NtAllocateVirtualMemory": {"family": "ntstatus", "width_bits": 32, "success_means": "signed int32(status) >= 0 (0 STATUS_SUCCESS)", "zero_stub_effect": "fakes STATUS_SUCCESS allocation without allocating -> caller reads unmapped BaseAddress"},
    "NtQueryVirtualMemory": {"family": "ntstatus", "width_bits": 32, "success_means": "signed int32(status) >= 0", "zero_stub_effect": "fakes STATUS_SUCCESS without populating output fields"},
    # ULONG/DWORD integer values: 0 is valid non-error input for size/width/count or status byte depending on function!
    "GetLastError": {"family": "ulong_dword_integer", "width_bits": 32, "success_means": "API-success entity: 0 = ERROR_SUCCESS when API just succeeded; meaning depends on preceding call"},
    "lstrlenW": {"family": "ulong_dword_integer", "width_bits": 32, "success_means": "character count (0 is legitimate empty-length integer)"},
}

# Verified WDK `threadpoolapiset.h` / `winnt.h` TP_CALLBACK_ENVIRON_V3 layout (x64 natural MS ABI alignment 8, size 0x48 = 72 bytes):
TP_CALLBACK_ENVIRON_V3_LAYOUT = {
    "expected_version": 3,
    "align_bytes": 8,
    "size_bytes": 72,
    "size_hex": "0x48",
    "field_offsets_and_widths": {
        "Version": [0, 4],          # TP_VERSION == typedef ULONG (4-byte enum/typedef, padded 4 bytes [+4..+7] to 8-align Pool)
        "Pool": [8, 8],             # PTP_POOL pointer at +0x8
        "CleanupGroup": [16, 8],    # PTP_CLEANUP_GROUP pointer at +0x10 (16 decimal)
        "CleanupGroupCancelCallback": [24, 8],  # +0x18
        "RaceDll": [32, 8],         # +0x20
        "ActivationContext": [40, 8],          # +0x28
        "FinalizationCallback": [48, 8],       # +0x30
        "u_Flags": [56, 4],         # +0x38 (DWORD Flags / bitfield DWORD)
        "CallbackPriority": [60, 4],           # +0x3C (TP_CALLBACK_PRIORITY_NORMAL = 1)
        "Size": [64, 4],            # +0x40 (DWORD sizeof(TP_CALLBACK_ENVIRON_V3) = sizeof(TP_CALLBACK_ENVIRON) = 72 = 0x48)
    },
    "default_callback_priority_normal_value": 1,  # enum TP_CALLBACK_PRIORITY: HIGH=0, NORMAL=1, LOW=2 from WDK winnt.h
}

MAP_TEXT_DYN_DLL_RE = re.compile(r"^[A-Za-z0-9_.\\-]{2,128}$")
MAP_TEXT_DYN_PROC_RE = re.compile(r"^[A-Za-z0-9_.$?@]{1,256}$")

CONFUSION_HINTS: dict[str, list[str]] = {
    "InitializeCriticalSection": ["InitializeSRWLock"],
    "InitializeCriticalSectionAndSpinCount": ["InitializeSRWLock"],
    "InitializeSRWLock": ["InitializeCriticalSection"],
    "CloseHandle": ["ReleaseMutex", "ReleaseSemaphore"],
    "ReleaseMutex": ["CloseHandle", "ReleaseSemaphore"],
    "ReleaseSemaphore": ["OpenSemaphoreW", "ReleaseMutex", "CloseHandle"],
    "OpenMutexW": ["OpenSemaphoreW", "OpenEventW"],
    "OpenMutexA": ["OpenSemaphoreA", "OpenEventA"],
    "OpenSemaphoreW": ["OpenMutexW", "OpenEventW"],
    "CreateMutexW": ["CreateSemaphoreW"],
    "VirtualAlloc": ["VirtualFree"],
}

CS_ONLY_CONSUMERS = {
    "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection",
    "TryEnterCriticalSection", "SleepConditionVariableCS",
}
SRW_ONLY_CONSUMERS = {
    "AcquireSRWLockExclusive", "AcquireSRWLockShared", "ReleaseSRWLockExclusive",
    "ReleaseSRWLockShared", "TryAcquireSRWLockExclusive", "SleepConditionVariableSRW",
}
LOCK_INIT_CS = {"InitializeCriticalSection", "InitializeCriticalSectionAndSpinCount"}
LOCK_INIT_ALL = LOCK_INIT_CS | {"InitializeSRWLock"}
SEVERITY_ORDER = {"error": 0, "warning": 1, "info": 2}


# ---------------------------------------------------------------------------
# PE EAT parsing (pure struct + optional pefile preference)
# ---------------------------------------------------------------------------

class PEFormatError(ValueError):
    pass


def _cstring(data: bytes, offset: int, max_len: int = 4096) -> str:
    if offset < 0 or offset >= len(data):
        raise PEFormatError(f"string offset {offset:#x} out of file bounds")
    limit = min(len(data), offset + max_len)
    end = offset
    while end < limit and data[end] != 0:
        end += 1
    if end >= limit:
        raise PEFormatError(f"unterminated export name at {offset:#x}")
    return data[offset:end].decode("ascii", errors="strict")


def parse_pe_exports_bytes(data: bytes) -> dict[str, Any]:
    """Parse IMAGE_EXPORT_DIRECTORY via pure struct for PE32 and PE32+ images."""
    if len(data) < 64 or data[:2] != b"MZ":
        raise PEFormatError("missing MZ DOS header")
    (lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if lfanew < 0 or lfanew + 24 > len(data):
        raise PEFormatError("e_lfanew out of bounds")
    if data[lfanew:lfanew + 4] != b"PE\0\0":
        raise PEFormatError("missing PE signature")
    coff = lfanew + 4
    machine, num_sections, _ts, _symp, _nsym, size_opt, _chars = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    if opt + size_opt > len(data):
        raise PEFormatError("optional header exceeds file size")
    (magic,) = struct.unpack_from("<H", data, opt)
    if magic == 0x20B:
        dd_base = opt + 0x70
    elif magic == 0x10B:
        dd_base = opt + 0x60
    else:
        raise PEFormatError(f"unsupported optional header magic {magic:#x}")
    if dd_base + 8 > opt + size_opt or dd_base + 8 > len(data):
        raise PEFormatError("export DataDirectory entry out of bounds")
    eat_rva, eat_size = struct.unpack_from("<II", data, dd_base)

    sections: list[tuple[int, int, int, int]] = []
    sec_off = opt + size_opt
    for i in range(num_sections):
        off = sec_off + i * 40
        if off + 24 > len(data):
            raise PEFormatError("section table out of bounds")
        _name, vsize, vaddr, rawsize, rawptr = struct.unpack_from("<8sIIII", data, off)
        sections.append((vaddr, vsize, rawsize, rawptr))

    lo_header_end = min((s[0] for s in sections), default=0x1000)

    def rva_to_off(rva: int) -> int:
        for vaddr, vsize, rawsize, rawptr in sections:
            delta = rva - vaddr
            if 0 <= delta < max(vsize, rawsize) and delta < rawsize:
                return rawptr + delta
        if 0 <= rva < lo_header_end and rva < len(data):
            return rva
        raise PEFormatError(f"RVA {rva:#x} does not map to raw file data")

    result: dict[str, Any] = {
        "exports": [],
        "forwarders": {},
        "machine": f"0x{machine:04x}",
        "pe_plus": magic == 0x20B,
        "source": "struct",
    }
    if eat_rva == 0 or eat_size == 0:
        return result

    exp_off = rva_to_off(eat_rva)
    if exp_off < 0 or exp_off + 40 > len(data):
        raise PEFormatError("export directory structure out of file bounds")
    (
        _chars, _tstamp, _maj, _min, _name_rva, _ord_base, n_funcs, n_names,
        addr_funcs, addr_names, addr_ord,
    ) = struct.unpack_from("<IIHHIIIIIII", data, exp_off)
    if n_names > 1_000_000 or n_funcs > 2_000_000:
        raise PEFormatError(f"unreasonably large export table counts ({n_names} names, {n_funcs} funcs)")

    names_off = rva_to_off(addr_names) if n_names else 0
    ord_off = rva_to_off(addr_ord) if n_names else 0
    funcs_off = rva_to_off(addr_funcs) if n_funcs else 0
    eat_lo, eat_hi = eat_rva, eat_rva + eat_size

    exports: set[str] = set()
    forwarders: dict[str, str] = {}
    for i in range(n_names):
        if names_off + i * 4 + 4 > len(data) or ord_off + i * 2 + 2 > len(data):
            break
        (name_rva,) = struct.unpack_from("<I", data, names_off + i * 4)
        (local_ord,) = struct.unpack_from("<H", data, ord_off + i * 2)
        if name_rva == 0 or local_ord >= n_funcs:
            continue
        try:
            nm = _cstring(data, rva_to_off(name_rva))
        except (PEFormatError, UnicodeDecodeError):
            continue
        exports.add(nm)
        if local_ord < n_funcs and funcs_off + local_ord * 4 + 4 <= len(data):
            (fn_rva,) = struct.unpack_from("<I", data, funcs_off + local_ord * 4)
            if eat_lo <= fn_rva < eat_hi:
                try:
                    forwarders[nm] = _cstring(data, rva_to_off(fn_rva), max_len=512)
                except (PEFormatError, UnicodeDecodeError):
                    pass
    result["exports"] = sorted(exports)
    result["forwarders"] = forwarders
    return result


def get_pe_exports(path: str | Path, *, prefer_pefile: bool = False) -> dict[str, Any]:
    """Extract DLL exports from PE file via pefile (only if prefer_pefile=True and works) else struct parser."""
    data = Path(path).read_bytes()
    if prefer_pefile:
        try:
            import pefile  # type: ignore[import-not-found]
        except ImportError:
            pefile = None  # type: ignore[assignment]
        if pefile is not None:
            try:
                pe = pefile.PE(data=data, fast_load=False)
                try:
                    directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
                    if directory is None:
                        raise PEFormatError("pefile reported no export directory")
                    names: set[str] = set()
                    fwds: dict[str, str] = {}
                    for sym in directory.symbols:
                        if sym.name:
                            nm = sym.name.decode("utf-8", errors="replace")
                            names.add(nm)
                            if sym.forwarder:
                                fwds[nm] = sym.forwarder.decode("utf-8", errors="replace")
                    return {"exports": sorted(names), "forwarders": fwds, "source": "pefile"}
                finally:
                    try:
                        pe.close()
                    except Exception:
                        pass
            except Exception:
                pass
    return parse_pe_exports_bytes(data)


# ---------------------------------------------------------------------------
# Token, numeric, and category helpers
# ---------------------------------------------------------------------------

def normalize_dll(dll: Any) -> str | None:
    if not isinstance(dll, str):
        return None
    s = dll.strip().strip('"').strip("'").replace("\\", "/").split("/")[-1].lower()
    return s or None


def api_return_contract(proc: Any) -> dict[str, Any]:
    """Return type-family interpretation for common Win32/NT/threadpool APIs when auditing RAX emulation.

    Pure stdlib metadata lookup returning a deterministic dictionary:
      `return_family` in (`"void"`, `"void_noreturn"`, `"bool"`, `"handle_or_opaque_pool"`, `"ntstatus"`,
      `"ulong_dword_integer"`, `"unknown"`), expected ABI width, caller check semantics, and exact consequence
      of an unknown-IAT `RAX=0` emulator return. Never guessed by name prefix for unknown exports (`unknown` honest).
    """
    s = strip_imp_prefix(str(proc)) if proc is not None and str(proc).strip() else ""
    base_info = API_RETURN_FAMILY_SPECS.get(s)
    if base_info is None:
        return {
            "proc": s or None,
            "known": False,
            "return_family": "unknown",
            "width_bits": 0,
            "success_means": None,
            "rax_zero_emulation_effect": "UNKNOWN: never assume RAX=0 is benign for an unverified export name",
        }
    row = dict(base_info)
    fam = row.pop("family")
    width_bits_val = int(row.pop("width_bits", 0))
    explicit_success_means = row.pop("success_means", None)
    failure_sentinel_hex = row.pop("failure_value_hex", None)
    if explicit_success_means is not None:
        success_means_txt = success_means_txt_final = str(explicit_success_means)
    elif fam == "void":
        success_means_txt_final = "VOID return: RAX has no defined return payload; caller must not branch on RAX"
    elif fam == "void_noreturn":
        success_means_txt_final = "noreturn VOID call (process/thread intended termination)"
    elif fam == "handle_or_opaque_pool":
        success_means_txt_final = f"non-null handle/pointer except documented failure sentinel [{failure_sentinel_hex or '0x0'}]"
    else:
        success_means_txt_final = "see API return-family documentation"
    out = {
        "proc": s,
        "known": True,
        "return_family": fam,
        "width_bits": width_bits_val,
        "success_means": success_means_txt_final,
    }
    if fam == "handle_or_opaque_pool":
        out["handle_kind"] = row.pop("handle_kind", None)
        out["failure_value_hex"] = failure_sentinel_hex or "0x0"
        out["cleanup_api"] = row.pop("close_api", None)
    out["rax_zero_emulation_effect"] = row.pop("zero_stub_effect", ("RAX=0 on VOID API is ignored by a correct caller, BUT only works if real side effects happened (an unmapped call that does nothing skips the side effects)" if fam in ("void", "void_noreturn") else "RAX=0 simulator must be applied subject to family-specific meaning above"))
    out.update(row)
    return out


def build_tp_callback_env_v3_blob(
    pool_va: int = 0,
    cleanup_group_va: int = 0,
    callback_priority: int | None = None,
) -> bytes:
    """Construct synthetic 72-byte (`0x48`) x64 `TP_CALLBACK_ENVIRON_V3` with exact verified field offsets.

    Defaults match WDK `TpInitializeCallbackEnviron`:
      `Version` (`+0x00` ULONG) = 3, `Pool` (`+0x08`) = pool_va, `CleanupGroup` (`+0x10`) = cleanup_group_va,
      `CleanupGroupCancelCallback` (`+0x18`)=0, `RaceDll` (`+0x20`)=0, `ActivationContext` (`+0x28`)=0,
      `FinalizationCallback` (`+0x30`)=0, `u.Flags` (`+0x38` ULONG)=0,
      `CallbackPriority` (`+0x3C` ULONG)=1 (`TP_CALLBACK_PRIORITY_NORMAL` enum value 1; `HIGH`=0),
      `Size` (`+0x40` ULONG)=72 (`sizeof(TP_CALLBACK_ENVIRON)` with `TP_VERSION_3` layout).
    Tests/analysts can verify where `CreateThreadpoolCleanupGroup` output handle sits (`+0x10`) without offsets mistakes.
    """
    prio = TP_CALLBACK_ENVIRON_V3_LAYOUT["default_callback_priority_normal_value"] if callback_priority is None else int(callback_priority)
    buf = bytearray(TP_CALLBACK_ENVIRON_V3_LAYOUT["size_bytes"])
    struct.pack_into("<I", buf, 0x00, 3)
    struct.pack_into("<Q", buf, 0x08, int(pool_va) & 0xFFFFFFFFFFFFFFFF)
    struct.pack_into("<Q", buf, 0x10, int(cleanup_group_va) & 0xFFFFFFFFFFFFFFFF)
    struct.pack_into("<I", buf, 0x38, 0)
    struct.pack_into("<I", buf, 0x3C, prio & 0xFFFFFFFF)
    struct.pack_into("<I", buf, 0x40, TP_CALLBACK_ENVIRON_V3_LAYOUT["size_bytes"])
    return bytes(buf)


def parse_tp_callback_env_v3_blob(raw_environ: bytes | bytearray | memoryview) -> dict[str, Any]:
    """Read `TP_CALLBACK_ENVIRON_V3` fields and verify size/version fields."""
    b = bytes(raw_environ)
    if len(b) < TP_CALLBACK_ENVIRON_V3_LAYOUT["size_bytes"]:  # TB: raw min size 0x40 for V1; parse declared Size below cleanly:
        raw_size_for_header = struct.unpack_from("<I", b, 64)[0] if len(b) >= 68 else 0
        return {"ok": False, "status": "too_short", "length": len(b), "reason": f"buffer length < {TP_CALLBACK_ENVIRON_V3_LAYOUT['size_bytes']} (expected 0x48 V3)", "declared_size_at_0x40": raw_size_for_header}
    version_v = struct.unpack_from("<I", b, 0x00)[0]
    pool_v = struct.unpack_from("<Q", b, 0x08)[0]
    cg_v = struct.unpack_from("<Q", b, 0x10)[0]
    cb_cg_v = struct.unpack_from("<Q", b, 0x18)[0]
    flags_v = struct.unpack_from("<I", b, 0x38)[0]
    prio_v = struct.unpack_from("<I", b, 0x3C)[0]
    size_v = struct.unpack_from("<I", b, 0x40)[0]
    version_ok = (version_v == 3)
    size_ok = (size_v == TP_CALLBACK_ENVIRON_V3_LAYOUT["size_bytes"])
    return {
        "ok": version_ok and size_ok,
        "Version": version_v,
        "version_is_3": version_ok,
        "Pool": pool_v, "Pool_hex": hex(pool_v),
        "CleanupGroup": cg_v, "CleanupGroup_hex": hex(cg_v), "CleanupGroup_offset_hex": hex(0x10),
        "CleanupGroupCancelCallback_at_0x18": cb_cg_v,
        "Flags_at_0x38": flags_v, "CallbackPriority_at_0x3C": prio_v, "Size_at_0x40": size_v,
        "size_is_72_hex_0x48": size_ok,
         "reason": None if (version_ok and size_ok) else "Version != 3 or Size != 0x48",
    }


def _merge_map_additions_impl(
    base_map_text: str,
    additions_text: str,
    *,
    eat_map: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build merged IAT map adding only verified NEW slot entries while keeping every pre-existing slot byte-identical.

    Rules:
      - Every raw character (and byte when UTF-8 encoded identically) of `base_map_text` is preserved as an exact prefix
        of `merged_text` (`merged_text[:len(base_map_text)] == base_map_text`).
      - Additions must have full valid `<slot> <dll> <proc>` mapped triplets (not unmapped `-` tokens or bare slot values).
      - Comment markers `#`/`;`/`//` parsed by `parse_map_text` same rules as official parser.
      - An addition for ANY slot number already present in `base_map_text` (even on an unmapped line) is REJECTED as definite conflict
        — never appends a second slot line or replaces the pre-existing line:
        status="fail", `merged_text` == `base_map_text` unchanged (`safe_merged_text`).
      - Exact internal duplicate additions in the new batch with identical `(slot, dll, proc)` are deduplicated once; different
        `(dll, proc)` for same new slot number in additions causes `MAP_ADDITION_INTERNAL_SLOT_CONFLICT` fail.
      - If `eat_map` (mock EAT dictionary `{dll_file_name_lower: [names]}` or exact case map via `EatResolver`) is supplied, official
        `audit_private_iat(..., eat_map=eat_map)` is run on the FULL MERGED CANDIDATE MAP and its result is required `status=="pass"`.
    """
    base_rows, base_errs = parse_map_text(base_map_text, source="<base-map>")
    add_rows, add_errs = parse_map_text(additions_text, source="<additions>")
    issues: list[dict[str, Any]] = []
    for e in base_errs:
        issues.append({**e, "code": "BASE_MAP_" + str(e["code"])})
    for e in add_errs:
        issues.append({**e, "code": "ADDITION_" + str(e["code"])})

    protected_slots = {int(r["slot"]) for r in base_rows}
    base_raw_by_slot: dict[int, str] = {}
    for r in base_rows:
        base_raw_by_slot.setdefault(int(r["slot"]), str(r.get("raw", "")))

    accepted_new_lines: list[str] = []
    seen_add_slot_mapping: dict[int, tuple[Any, Any]] = {}
    dedup_exact_repeats = 0

    if not issues:
        for r in add_rows:
            sl = int(r["slot"])
            dll_v = r.get("dll")
            proc_v = r.get("proc")
            unmapped_f = bool(r.get("unmapped", False))
            if sl < 0 or sl > 0xFFFFFFFFFFFFFFFF or unmapped_f or not dll_v or not proc_v:
                issues.append({
                    "code": "MAP_ADDITION_TARGET_UNVERIFIED_UNMAPPED_OR_SLOT_INVALID",
                    "severity": "error",
                    "slot_hex": hex(sl),
                    "raw": r.get("raw"),
                    "message": f"Addition line {r.get('line')} must be a verified `<slot> <dll> <proc>` pair, not an unmapped token",
                })
                continue
            d_clean = normalize_dll(dll_v) or ""
            p_clean = str(proc_v)
            if not (MAP_TEXT_DYN_DLL_RE.fullmatch(d_clean) and MAP_TEXT_DYN_PROC_RE.fullmatch(p_clean)):
                issues.append({
                    "code": "MAP_ADDITION_DLL_OR_PROC_CONTAINS_FORBIDDEN_CHARACTERS",
                    "severity": "error",
                    "slot_hex": hex(sl),
                    "dll": d_clean,
                    "proc": p_clean,
                    "message": "Normalized dll/proc must respect conservative literal token charset without whitespace or continuation syntax",
                })
                continue
            if sl in protected_slots:
                issues.append({
                    "code": "MAP_ADDITION_SLOT_ALREADY_EXISTS_IN_BASE_MAP",
                    "severity": "error",
                    "slot": sl,
                    "slot_hex": hex(sl),
                    "existing_base_line_raw": base_raw_by_slot.get(sl),
                    "proposed_addition_raw": r.get("raw"),
                    "message": f"Slot 0x{sl:x} already present in base map (`{base_raw_by_slot.get(sl)}`); refusing to alter pre-existing slot line (additions must map only new unused slots or pilot selectors be restructured upstream)",
                })
                continue
            if sl in seen_add_slot_mapping:
                if seen_add_slot_mapping[sl] == (d_clean, p_clean):
                    dedup_exact_repeats += 1
                    continue
                issues.append({
                    "code": "MAP_ADDITION_INTERNAL_DUPLICATE_SLOT_CONFLICT",
                    "severity": "error",
                    "slot_hex": hex(sl),
                    "proposed_1": list(seen_add_slot_mapping[sl]),
                    "proposed_2": [d_clean, p_clean],
                    "message": f"Two distinct non-identical additions in additions_text try to bind different DLL!Proc to new slot 0x{sl:x}",
                })
                continue
            seen_add_slot_mapping[sl] = (d_clean, p_clean)
            accepted_new_lines.append(f"0x{sl:x} {d_clean} {p_clean}")

    pre_existing_count = len(base_rows)
    if issues:
        return {
            "status": "fail",
            "ok": False,
            "merged_text": base_map_text,
            "safe_merged_text_is_base_unchanged": True,
            "candidate_merged_text": base_map_text,
            "candidate_on_conflict_passed_eat_audit": None,
            "preexisting_rows_count": pre_existing_count,
            "preexisting_slots_count": len(protected_slots),
            "preexisting_slots_byte_identical": True,
            "merged_text_prefix_contains_base_text_identically": True,
            "added_new_slot_count": 0,
            "deduplicated_identical_new_in_batch_count": dedup_exact_repeats,
            "applied_lines": [],
            "issues": issues,
            "reiat_map_audit_result": None,
            "official_audit_requested": eat_map is not None,
        }

    separator = "" if (not base_map_text or base_map_text.endswith("\n") or base_map_text.endswith("\r")) else "\n"
    tail = ("\n".join(accepted_new_lines) + "\n") if accepted_new_lines else ""
    cand_merged = base_map_text + separator + tail
    parsed_after, errs_after = parse_map_text(cand_merged, source="<merged-candidate>")
    structural_first_ok = (
        not errs_after and len(parsed_after) >= len(base_rows)
        and all(
            (p["slot"], p["dll"], p["proc"], p["unmapped"]) == (b["slot"], b["dll"], b["proc"], b["unmapped"])
            for p, b in zip(parsed_after[:len(base_rows)], base_rows)
        )
        and cand_merged.startswith(base_map_text)
    )
    if not structural_first_ok:
        return {
            "status": "fail", "ok": False, "merged_text": base_map_text, "safe_merged_text_is_base_unchanged": True,
            "candidate_merged_text": cand_merged, "preexisting_slots_byte_identical": False, "errors": errs_after,
            "message": "Post-merge parse verification failed structural identity with pre-existing base rows",
        }

    official_res = None
    if eat_map is not None:
        full_audit_res = audit_private_iat(map_text=cand_merged, eat_map=eat_map)
        official_res = {
            "status": full_audit_res["status"],
            "summary": full_audit_res["summary"],
            "summary_codes": sorted({str(f.get("code")) for f in full_audit_res["findings"] if f.get("severity") == "error"}),
            "scope_note": "Official ReIatMapAudit.audit_private_iat run on complete merged map including pre-existing base rows; group-layout flags depend on whether groups were passed",
        }
        if full_audit_res["status"] != "pass":
            return {
                "status": "fail",
                "ok": False,
                "merged_text": base_map_text,
                "safe_merged_text_is_base_unchanged": True,
                "candidate_merged_text": cand_merged,
                "preexisting_slots_byte_identical": True,
                "added_new_slot_count": 0,
                "applied_lines": [],
                "issues": [{
                    "code": "REIAT_OFFICIAL_AUDIT_REJECTED_MERGED_CANDIDATE",
                    "severity": "error",
                    "summary": full_audit_res["summary"],
                    "message": f"Official ReIatMapAudit flagged hard errors on merged candidate map (status={full_audit_res['status']}); keeping output merged_text equal to unchanged base",
                }],
                "reiat_map_audit_result": official_res,
                "official_audit_requested": True,
            }

    return {
        "status": "pass",
        "ok": True,
        "merged_text": cand_merged,
        "safe_merged_text_is_base_unchanged": False,
        "candidate_merged_text": cand_merged,
        "preexisting_rows_count": pre_existing_count,
        "preexisting_slots_count": len(protected_slots),
        "preexisting_slots_byte_identical": True,
        "merged_text_prefix_contains_base_text_identically": (cand_merged.startswith(base_map_text)),
        "added_new_slot_count": len(accepted_new_lines),
        "deduplicated_identical_new_in_batch_count": dedup_exact_repeats,
        "applied_lines": list(accepted_new_lines),
        "issues": [],
        "reiat_map_audit_result": official_res,
        "official_audit_requested": eat_map is not None,
    }


def strip_imp_prefix(proc: str) -> str:
    return proc[6:] if proc.startswith("__imp_") else proc


def parse_slot_token(token: Any) -> int:
    if isinstance(token, bool):
        raise ValueError("boolean is not a valid slot value")
    if isinstance(token, int):
        if token < 0 or token >= (1 << 64):
            raise ValueError(f"slot address {token:#x} outside uint64 range")
        return token
    s = str(token).strip().strip('"').strip("'").lower()
    if not (s.startswith("0x") or re.fullmatch(r"[0-9a-f]+h?", s)):
        raise ValueError(f"slot token {token!r} is not hexadecimal")
    if s.startswith("0x"):
        body = s[2:]
    elif s.endswith("h"):
        body = s[:-1]
    else:
        body = s
    if not re.fullmatch(r"[0-9a-f]+", body):
        raise ValueError(f"invalid hex digits in slot token {token!r}")
    val = int(body, 16)
    if val >= (1 << 64):
        raise ValueError(f"slot address {token!r} outside uint64 range")
    return val


def parse_quantity(value: Any, field_name: str = "value") -> int:
    """Non-negative integer or hex (`0x...` or `1234AB` in hex range context) quantity."""
    if value is None or isinstance(value, bool):
        raise ValueError(f"{field_name} must be non-negative integer or hex, got {value!r}")
    if isinstance(value, int):
        n = value
    elif isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            raise ValueError(f"{field_name} must be integer, got {value!r}")
        n = int(value)
    else:
        s = str(value).strip().lower()
        if s.startswith("-"):
            raise ValueError(f"{field_name} must be non-negative, got {value!r}")
        if s.startswith("0x"):
            n = int(s[2:], 16)
        elif s.endswith("h") and re.fullmatch(r"[0-9a-f]+h", s):
            n = int(s[:-1], 16)
        else:
            n = int(s, 10)
    if n < 0:
        raise ValueError(f"{field_name} must be non-negative, got {value!r}")
    return n


def parse_numeric(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val) if math.isfinite(val) and val.is_integer() else None
    s = str(val).strip().replace("_", "").strip('"').strip("'")
    if not s:
        return None
    try:
        neg = s.startswith("-")
        body = s[1:] if neg else s
        if body.lower().startswith("0x"):
            v = int(body[2:], 16)
        elif body.lower().endswith("h"):
            v = int(body[:-1], 16)
        else:
            v = int(body, 10)
        return -v if neg else v
    except ValueError:
        return None


IMMEDIATE_RE = re.compile(r"\b0[xX][0-9A-Fa-f]+\b|\b[0-9][0-9A-Fa-f]{2,}[hH]\b")


def event_immediates(ev: dict[str, Any]) -> list[int]:
    vals: list[int] = []
    raw_imms = ev.get("immediates")
    if isinstance(raw_imms, (list, tuple)):
        for item in raw_imms:
            n = parse_numeric(item)
            if n is not None:
                vals.append(n)
    elif raw_imms is not None:
        n = parse_numeric(raw_imms)
        if n is not None:
            vals.append(n)
    acc = parse_numeric(ev.get("access_mask")) if "access_mask" in ev else None
    if acc is not None and acc not in vals:
        vals.append(acc)
    ins = ev.get("instructions")
    if isinstance(ins, str):
        ins = [ins]
    if isinstance(ins, (list, tuple)):
        for line in ins:
            for m in IMMEDIATE_RE.findall(str(line)):
                n = parse_numeric(m)
                if n is not None:
                    vals.append(n)
    return vals


def is_handle_factory_name(proc: str | None) -> bool:
    if not proc:
        return False
    if proc in HANDLE_FACTORY_EXACT:
        return True
    if proc.startswith("Open") and len(proc) > 4:
        return True
    return False


def api_object_category(proc: str | None) -> str:
    if not proc:
        return "generic_handle"
    low = proc.lower()
    if "semaphore" in low:
        return "semaphore"
    if "mutex" in low or "mutant" in low:
        return "mutex"
    if "event" in low and low not in ("setevent", "resetevent", "pulseevent"):
        return "event"
    if "filemapping" in low:
        return "file_mapping"
    if low.startswith("openprocess"):
        return "process"
    if low.startswith("openthread") or low == "createthread":
        return "thread"
    if low.startswith("createfile") or low.startswith("openfile"):
        return "file"
    return "generic_handle"


def handle_type_hint(ev: dict[str, Any]) -> str | None:
    raw = ev.get("handle_type") or ev.get("object_type") or ev.get("object_category")
    if not isinstance(raw, str) or not raw.strip():
        return None
    low = raw.strip().lower()
    if "sem" in low:
        return "semaphore"
    if "mut" in low:
        return "mutex"
    if "event" in low:
        return "event"
    return low or None


def handle_refs_for_consumer(ev: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for key in ("handle_reg", "handle", "handle_ref", "handle_var"):
        v = ev.get(key)
        if isinstance(v, str) and v.strip():
            refs.append(v.strip())
    extra = ev.get("handle_refs")
    if isinstance(extra, (list, tuple)):
        for r in extra:
            if isinstance(r, str) and r.strip():
                refs.append(r.strip())
    return list(dict.fromkeys(refs)) if refs else ["_last_ret"]


def handle_refs_for_producer(ev: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for key in ("out_reg", "store_to", "handle_out", "handle_reg", "handle", "handle_ref", "handle_var"):
        v = ev.get(key)
        if isinstance(v, str) and v.strip():
            refs.append(v.strip())
    extra = ev.get("handle_refs")
    if isinstance(extra, (list, tuple)):
        for r in extra:
            if isinstance(r, str) and r.strip():
                refs.append(r.strip())
    out = list(dict.fromkeys(refs)) if refs else ["rax"]
    if "_last_ret" not in out:
        out.append("_last_ret")
    return out


def lock_object_key(ev: dict[str, Any]) -> str:
    for key in ("obj", "lock_ref", "lock_obj"):
        v = ev.get(key)
        if isinstance(v, str):
            s = v.strip()
            if s and s.lower() not in ("null", "0x0"):
                return s
        elif isinstance(v, int) and not isinstance(v, bool) and v != 0:
            return hex(v)
    return "rcx"


# ---------------------------------------------------------------------------
# Group loaders and matching
# ---------------------------------------------------------------------------

def row_belongs_to_group(slot: int, g: dict[str, Any]) -> bool:
    slots = g.get("slots")
    if slots is not None and len(slots) > 0:
        return slot in slots
    return int(g["start"]) <= slot < int(g["end"])


def _finish_group_records(records: list[dict[str, Any]], source_label: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for idx, g in enumerate(records):
        slots_raw = g.get("slots")
        slots_clean = sorted(set(slots_raw)) if isinstance(slots_raw, list) and slots_raw else None
        s = int(g["start"])
        e = int(g["end"])
        if slots_clean is not None:
            s, e = slots_clean[0], slots_clean[-1] + 8
        if e <= s:
            raise ValueError(f"{source_label}: group '{g.get('id', idx)}' has empty range [{s:#x}, {e:#x})")
        out.append({
            "id": str(g.get("id") or f"G{idx}"),
            "start": s,
            "end": e,
            "dll": normalize_dll(g.get("dll")),
            "slots": slots_clean,
        })
    return out


def load_groups(path: str | Path | None) -> list[dict[str, Any]]:
    if not path:
        return []
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    stripped = text.lstrip()
    raw_records: list[dict[str, Any]] = []
    if p.suffix.lower() == ".json" or stripped.startswith("{") or stripped.startswith("["):
        obj = json.loads(text)
        items = obj.get("groups", []) if isinstance(obj, dict) else obj
        if not isinstance(items, list):
            raise ValueError(f"{p}: groups JSON must be a list or contain a 'groups' list")
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                raise ValueError(f"{p}: group #{idx} must be an object")
            start_v = item.get("start", item.get("base"))
            if start_v is None:
                raise ValueError(f"{p}: group #{idx} missing 'start'")
            start = parse_quantity(start_v, f"groups[{idx}].start")
            if "end" in item or "end_rva" in item:
                end_raw = item.get("end", item.get("end_rva"))
                end = parse_quantity(end_raw, f"groups[{idx}].end")
                if item.get("end_inclusive"):
                    end += 1
            elif "size" in item or "length" in item:
                size_val = item.get("size", item.get("length"))
                end = start + parse_quantity(size_val, f"groups[{idx}].size")
            else:
                raise ValueError(f"{p}: group #{idx} needs 'end' or 'size'")
            raw_records.append({
                "id": str(item.get("id") or f"G{idx}"),
                "start": start,
                "end": end,
                "dll": item.get("dll") or item.get("expected_dll"),
                "slots": item.get("slots"),
            })
    else:
        for line_no, raw in enumerate(text.splitlines(), 1):
            line = raw.split("#", 1)[0].split(";", 1)[0].strip()
            if not line or line.startswith("//"):
                continue
            parts = line.split()
            if len(parts) < 2:
                raise ValueError(f"{p}:{line_no}: expected '<start_hex> <end_hex_exclusive> [dll]'")
            start = parse_slot_token(parts[0])
            try:
                end = parse_quantity(parts[1], "end")
            except ValueError:
                end = parse_slot_token(parts[1])
            raw_records.append({
                "id": f"G{len(raw_records)}",
                "start": start,
                "end": end,
                "dll": parts[2] if len(parts) >= 3 else None,
                "slots": None,
            })
    return _finish_group_records(raw_records, str(p))


def load_group_slots_file(path: str | Path | None) -> list[dict[str, Any]]:
    if not path:
        return []
    p = Path(path)
    raw_records: list[dict[str, Any]] = []
    current: list[int] = []
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("//"):
            continue
        first = parse_slot_token(line.split()[0])
        if first == 0:
            if current:
                current_sorted = sorted(set(current))
                raw_records.append({"id": f"S{len(raw_records)}", "start": current_sorted[0], "end": current_sorted[-1] + 8, "slots": current_sorted, "dll": None})
                current = []
            continue
        current.append(first)
    if current:
        ss = sorted(set(current))
        raw_records.append({"id": f"S{len(raw_records)}", "start": ss[0], "end": ss[-1] + 8, "slots": ss, "dll": None})
    return _finish_group_records(raw_records, str(p))


def group_range_label(g: dict[str, Any]) -> str:
    span = f"[{int(g['start']):#x}, {int(g['end']):#x})"
    if g.get("slots"):
        return f"{span} ({len(g['slots'])} listed slots)"
    return span


# ---------------------------------------------------------------------------
# Map line parsing
# ---------------------------------------------------------------------------

def parse_map_text(text: str, *, source: str = "<map>") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for line_no, raw in enumerate(text.splitlines(), 1):
        clean = raw
        for marker in ("#", ";", "//"):
            pos = clean.find(marker)
            if pos != -1:
                clean = clean[:pos]
        clean = clean.strip()
        if not clean:
            continue
        parts = clean.split()
        try:
            slot = parse_slot_token(parts[0])
            if len(parts) == 1:
                rows.append({"slot": slot, "dll": None, "proc": None, "unmapped": True, "line": line_no, "source": source, "raw": raw})
                continue
            tok2 = parts[1].strip('"').strip("'")
            if "!" in tok2 and (len(parts) == 2 or parts[2].lower() in UNMAPPED_TOKENS):
                left, right = tok2.split("!", 1)
                dll = normalize_dll(left)
                proc_tok: str | None = right
            elif len(parts) == 2:
                dll, proc_tok = normalize_dll(tok2), None
            else:
                dll, proc_tok = normalize_dll(tok2), parts[2].strip('"').strip("'")

            unmapped = False
            proc_clean: str | None
            if proc_tok is None:
                unmapped, proc_clean = True, None
            else:
                pt = proc_tok.strip()
                if pt.lower() in UNMAPPED_TOKENS:
                    unmapped, proc_clean = True, None
                else:
                    proc_clean = strip_imp_prefix(pt)
                    if not proc_clean or proc_clean.lower() in UNMAPPED_TOKENS:
                        unmapped, proc_clean = True, None
            rows.append({"slot": slot, "dll": dll, "proc": proc_clean, "unmapped": unmapped, "line": line_no, "source": source, "raw": raw})
        except Exception as exc:
            errors.append({
                "severity": "error",
                "code": "parse_error",
                "slot": None,
                "dll": None,
                "proc": None,
                "message": f"{source}:{line_no}: invalid map line ({type(exc).__name__}: {exc}): {raw.strip()[:120]}",
            })
    return rows, errors


def load_map_files(paths: Iterable[str | Path]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    errs: list[dict[str, Any]] = []
    for p in paths:
        if str(p) == "-":
            sub_rows, sub_errs = parse_map_text(sys.stdin.read(), source="<stdin>")
        else:
            path_obj = Path(p)
            if not path_obj.is_file():
                raise FileNotFoundError(f"map file not found: {path_obj}")
            sub_rows, sub_errs = parse_map_text(path_obj.read_text(encoding="utf-8"), source=str(path_obj))
        rows.extend(sub_rows)
        errs.extend(sub_errs)
    return rows, errs


# ---------------------------------------------------------------------------
# EAT lookup source
# ---------------------------------------------------------------------------

class EatResolver:
    def __init__(
        self,
        *,
        eat_map: dict[str, Any] | None = None,
        eat_json_file: str | Path | None = None,
        dll_dirs: Iterable[str | Path] = (),
        use_system32: bool = False,
        prefer_pefile: bool = False,
    ) -> None:
        self._overrides: dict[str, set[str]] = {}
        sources = []
        if eat_map:
            sources.append(eat_map)
        if eat_json_file:
            obj = json.loads(Path(eat_json_file).read_text(encoding="utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("--eat-json must contain a JSON object mapping dll names to export arrays")
            sources.append(obj)
        for src in sources:
            for k, v in src.items():
                if isinstance(v, dict):
                    v = v.get("exports", v.get("names", []))
                if isinstance(v, str):
                    v = [x.strip() for x in v.split(",") if x.strip()]
                if not isinstance(v, (list, tuple, set)):
                    raise ValueError(f"EAT override for {k!r} must be list/set of names")
                bucket = self._overrides.setdefault(self._dll_key(str(k)), set())
                for name in v:
                    bucket.add(strip_imp_prefix(str(name)))

        self.dll_dirs = [Path(d) for d in dll_dirs]
        self.use_system32 = bool(use_system32)
        self.prefer_pefile = bool(prefer_pefile)
        self._cache: dict[str, tuple[set[str] | None, str]] = {}

    @staticmethod
    def _dll_key(name: str) -> str:
        base = (name or "").replace("\\", "/").split("/")[-1].strip('\'"').lower()
        if base.endswith(".dll"):
            return base[:-4]
        return base

    def _probe_disk(self, base_filename: str) -> tuple[set[str] | None, str] | None:
        dirs: list[Path] = list(self.dll_dirs)
        if self.use_system32:
            sysroot = os.environ.get("SystemRoot", r"C:\Windows")
            dirs.append(Path(sysroot) / "System32")
        for d in dirs:
            if not d.is_dir():
                continue
            candidates = [base_filename]
            if "." not in base_filename:
                candidates.append(base_filename + ".dll")
            for cand in candidates:
                direct = d / cand
                if direct.is_file():
                    return self._parse_safe(direct)
            try:
                by_lower = {ch.name.lower(): ch for ch in d.iterdir() if ch.is_file()}
            except OSError:
                by_lower = {}
            for cand in candidates:
                hit = by_lower.get(cand.lower())
                if hit is not None:
                    return self._parse_safe(hit)
        return None

    def resolve(self, dll: str | None) -> tuple[set[str] | None, str]:
        key = self._dll_key(dll or "")
        if not key:
            return None, "unknown_dll"
        if key in self._overrides:
            return set(self._overrides[key]), "override"
        if key in self._cache:
            cached_set, src = self._cache[key]
            return (set(cached_set) if cached_set is not None else None), src

        basename = (dll or "").replace("\\", "/").split("/")[-1].strip('\'"')
        probed = self._probe_disk(basename)
        if probed is not None:
            self._cache[key] = (probed[0], probed[1])
            return (set(probed[0]) if probed[0] is not None else None), probed[1]

        self._cache[key] = (None, "unavailable")
        return None, "unavailable"

    def _parse_safe(self, file_path: Path) -> tuple[set[str] | None, str]:
        try:
            res = get_pe_exports(file_path, prefer_pefile=self.prefer_pefile)
            tag = str(res.get("source", "struct"))
            return set(res["exports"]), f"{tag}:{file_path.as_posix()}"
        except Exception:
            return None, f"parse_failed:{file_path.as_posix()}"


# ---------------------------------------------------------------------------
# Static call-site checks
# ---------------------------------------------------------------------------

def normalize_callsites_input(callsites: Any) -> tuple[list[dict[str, Any]], int | None]:
    if callsites is None:
        return [], None
    root_window: int | None = None
    if isinstance(callsites, dict):
        if "window" in callsites:
            w = parse_numeric(callsites.get("window"))
            if w is not None and w > 0:
                root_window = int(w)
        events: Any = None
        found_key = False
        for key in ("events", "sequence", "sites", "callsites"):
            if key in callsites:
                events = callsites[key]
                found_key = True
                break
        if not found_key:
            if callsites and all(isinstance(v, dict) for v in callsites.values()):
                events = []
                for k, v in callsites.items():
                    d = dict(v)
                    d.setdefault("slot", k)
                    events.append(d)
            else:
                raise ValueError("callsite JSON object must contain 'events' (or 'sequence'/'sites') or map slot keys to event objects")
    elif isinstance(callsites, list):
        events = callsites
    else:
        raise ValueError("callsite input must be a JSON list or object")
    if not isinstance(events, list):
        raise ValueError("callsite events must be a JSON array")
    for idx, ev in enumerate(events):
        if not isinstance(ev, dict):
            raise ValueError(f"callsite event #{idx} must be an object")
    return events, root_window


def desired_access_param_present(proc_name: str) -> bool:
    if proc_name.startswith(("OpenMutex", "OpenSemaphore", "OpenEvent")):
        return True
    return proc_name.startswith(("CreateMutexEx", "CreateSemaphoreEx", "CreateEventEx"))


def collect_access_mask_findings(ev: dict[str, Any], proc_name: str, origin_label: str) -> list[dict[str, Any]]:
    """Return finding argument tuples (severity, code, slot, dll, proc, message, extra_dict)."""
    out: list[dict[str, Any]] = []
    if not (proc_name.startswith("Open") or proc_name.startswith("Create")):
        return out
    if not any(x in proc_name for x in ("Mutex", "Mutant", "Semaphore", "Event")):
        return out

    explicit_mask = "access_mask" in ev and parse_numeric(ev.get("access_mask")) is not None
    if explicit_mask:
        mask_num = parse_numeric(ev.get("access_mask"))
        masks = {int(mask_num)}
    else:
        masks = {m for m in event_immediates(ev) if m in (MUTEX_ALL_ACCESS, SEMAPHORE_ALL_ACCESS, EVENT_ALL_ACCESS)}
    if not masks:
        return out

    slot_val = ev.get("_slot_int")
    slot_dll = ev.get("_slot_dll")
    is_open_or_ex = (proc_name.startswith("Open") or desired_access_param_present(proc_name))

    is_mutex_kind = ("Mutex" in proc_name or "Mutant" in proc_name)
    is_sem_kind = "Semaphore" in proc_name
    is_event_kind = ("Event" in proc_name and not is_mutex_kind)

    if is_mutex_kind and SEMAPHORE_ALL_ACCESS in masks:
        sev = "error" if (explicit_mask or is_open_or_ex) else "warning"
        detail = "" if sev == "error" else " (warning-only for plain 3-arg CreateMutex* because it has no desiredAccess parameter; immediate may belong to an adjacent call or event)"
        out.append({
            "severity": sev, "code": "access_mask_mismatch", "slot": slot_val, "dll": slot_dll, "proc": proc_name,
            "message": f"Access mask immediate {SEMAPHORE_ALL_ACCESS:#x} (SEMAPHORE_ALL_ACCESS / EVENT_ALL_ACCESS) paired with {proc_name} as mutex label ({origin_label}); "
                       f"expected MUTEX_ALL_ACCESS {MUTEX_ALL_ACCESS:#x} — OpenMutexW vs OpenSemaphoreW map confusion mask.{detail}",
            "found_masks": [hex(m) for m in sorted(masks)], "expected_mask_names": ["MUTEX_ALL_ACCESS"],
            "origin": origin_label, "direct_param": explicit_mask or is_open_or_ex,
        })
    if is_sem_kind and MUTEX_ALL_ACCESS in masks:
        sev = "error" if (explicit_mask or is_open_or_ex) else "warning"
        out.append({
            "severity": sev, "code": "access_mask_mismatch", "slot": slot_val, "dll": slot_dll, "proc": proc_name,
            "message": f"Access mask immediate {MUTEX_ALL_ACCESS:#x} (MUTANT_ALL_ACCESS / MUTEX_ALL_ACCESS) paired with {proc_name} as semaphore label ({origin_label}); "
                       f"expected SEMAPHORE_ALL_ACCESS {SEMAPHORE_ALL_ACCESS:#x} — OpenSemaphoreW vs OpenMutexW map confusion.",
            "found_masks": [hex(m) for m in sorted(masks)], "expected_mask_names": ["SEMAPHORE_ALL_ACCESS"],
            "origin": origin_label, "direct_param": explicit_mask or is_open_or_ex,
        })
    if is_event_kind and MUTEX_ALL_ACCESS in masks:
        out.append({
            "severity": "warning", "code": "access_mask_mismatch", "slot": slot_val, "dll": slot_dll, "proc": proc_name,
            "message": f"Mutex-specific ALL_ACCESS mask {MUTEX_ALL_ACCESS:#x} paired with event API '{proc_name}' ({origin_label}); verify event vs mutex handle kinds.",
            "found_masks": [hex(MUTEX_ALL_ACCESS)], "expected_mask_names": ["EVENT_ALL_ACCESS (Event mix check)"],
            "origin": origin_label, "direct_param": explicit_mask,
        })
    return out


def run_callsite_checks(
    cs_events: list[dict[str, Any]],
    by_slot_rows: dict[int, list[dict[str, Any]]],
    window: int,
    arch: str,
    add: Callable[..., None],
) -> None:
    sizeof_cs = 40 if arch == "x64" else 24
    sizeof_srw = 8 if arch == "x64" else 4

    handles: dict[str, dict[str, Any]] = {}   # handle_ref -> {producer, cat, closed, last_i, held_mutex, slot}
    locks: dict[str, dict[str, Any]] = {}     # lock_obj_ref -> {kind, proc, last_i, slot}

    def expire_state(i_now: int) -> None:
        for ref in list(handles.keys()):
            if i_now - int(handles[ref]["last_i"]) > window:
                del handles[ref]
        for ref in list(locks.keys()):
            if i_now - int(locks[ref]["last_i"]) > window:
                del locks[ref]

    for i_now, raw_ev in enumerate(cs_events):
        ev = dict(raw_ev)
        slot_int: int | None = None
        if ev.get("slot") is not None:
            sv = ev.get("slot")
            try:
                if isinstance(sv, str) and sv.strip().lower().startswith("0x"):
                    slot_int = parse_slot_token(sv)
                else:
                    slot_int = parse_quantity(sv, "slot")
            except ValueError:
                slot_int = None
        matched = by_slot_rows.get(slot_int, []) if slot_int is not None else []
        bound_row: dict[str, Any] | None = None
        for row in matched:
            if not row.get("unmapped") and row.get("proc"):
                bound_row = row
                break
        if bound_row is None and matched:
            for row in matched:
                if row.get("unmapped"):
                    bound_row = row
                    break

        bound_proc = bound_row.get("proc") if bound_row and not bound_row.get("unmapped") else None
        bound_dll = bound_row.get("dll") if (bound_row and bound_row.get("dll")) else normalize_dll(ev.get("dll"))
        ev_proc = str(ev["proc"]).strip() if isinstance(ev.get("proc"), str) and ev["proc"].strip() else None
        expected_proc = str(ev["expected_proc"]).strip() if isinstance(ev.get("expected_proc"), str) and ev["expected_proc"].strip() else None
        subject_api = ev_proc or expected_proc or bound_proc
        ev["_slot_int"] = slot_int
        ev["_slot_dll"] = bound_dll

        expire_state(i_now)

        # Map vs callsite binding contradictions
        if slot_int is not None and slot_int in by_slot_rows:
            if bound_proc and ev_proc and bound_proc != ev_proc:
                add(
                    "warning", "slot_proc_mismatch_vs_context", slot_int, bound_dll, bound_proc,
                    f"Map binds slot {slot_int:#x} to {bound_proc} ({bound_dll}), but call-site event identifies proc '{ev_proc}'. Distinct slot proc from context label.",
                    bound_proc=bound_proc, event_proc=ev_proc,
                )
        elif slot_int is not None:
            target = ev_proc or expected_proc
            if target and (is_handle_factory_name(target) or target in LOCK_INIT_ALL):
                add(
                    "error", "factory_unmapped_slot", slot_int, bound_dll, target,
                    f"Callsite expects high-risk factory/lock-init target '{target}' at slot {slot_int:#x}, but slot is ABSENT from map "
                    "(0-duplicate rule or missing slice dropped real IAT slot; skipped/NULL target produces NULL handle or unacquired lock cascade).",
                    expected_factory=target,
                )
            else:
                add(
                    "warning", "slot_not_in_map", slot_int, bound_dll, target,
                    f"Callsite slot {slot_int:#x} not found in map rows; evaluate supplied callsite context labels only.",
                )

        if bound_row is not None and bool(bound_row.get("unmapped")):
            want_fac = ev_proc or expected_proc
            if want_fac and (is_handle_factory_name(want_fac) or want_fac in LOCK_INIT_ALL):
                add(
                    "error", "factory_unmapped_slot", slot_int, bound_row.get("dll"), want_fac,
                    f"Slot {slot_int:#x} is explicitly unmapped/NULL in map yet callsite identifies {want_fac} at this target — "
                    f"calling unmapped factory or skipped {want_fac} returning NULL cascades bad handle/lock state into downstream closes/releases.",
                    expected_factory=want_fac,
                )

        # Access mask checks across distinct explicit proc labels and bound slot proc label (once per proc name)
        distinct_procs = list(dict.fromkeys([p for p in (ev_proc, expected_proc, bound_proc) if p]))
        for pname in distinct_procs:
            origin = "map_slot_proc" if (bound_proc == pname and not ev_proc and not expected_proc) else "callsite_hint_proc"
            for fitem in collect_access_mask_findings(ev, pname, origin):
                add(
                    fitem["severity"], fitem["code"], slot_int, fitem["dll"] or bound_dll, fitem["proc"],
                    fitem["message"], found=fitem["found_masks"], expected=fitem["expected_mask_names"], origin=fitem["origin"],
                )

        # Lock-init and CRITICAL_SECTION vs SRWLOCK size checks and lock state tracking
        lref = lock_object_key(ev)
        size_v = None
        for sk in ("size", "alloc_size", "object_size"):
            if ev.get(sk) is not None:
                n = parse_numeric(ev[sk])
                if n is not None:
                    size_v = n
                    break

        for lock_proc in list(dict.fromkeys(([p for p in (ev_proc, bound_proc) if p in LOCK_INIT_ALL]))):
            if lock_proc in LOCK_INIT_CS:
                locks[lref] = {"kind": "cs", "proc": lock_proc, "last_i": i_now, "slot": slot_int}
                if size_v is not None:
                    if size_v < sizeof_srw:
                        add(
                            "error", "srwlock_size_for_cs", slot_int, bound_dll, lock_proc,
                            f"CRITICAL_SECTION init '{lock_proc}' given size {size_v}B smaller even than SRWLOCK ({sizeof_srw}B on {arch}) — undersized structure/allocation.",
                            size=size_v, expected_cs_bytes=sizeof_cs,
                        )
                    elif size_v < sizeof_cs:
                        add(
                            "error", "srwlock_size_for_cs", slot_int, bound_dll, lock_proc,
                            f"Allocation/object size {size_v}B matches SRWLOCK ({sizeof_srw}B on {arch}) rather than CRITICAL_SECTION ({sizeof_cs}B on {arch}) "
                            f"passed to '{lock_proc}' — classic InitializeCriticalSection vs InitializeSRWLock slot confusion.",
                            size=size_v, expected_cs_bytes=sizeof_cs,
                            confusion_hint="InitializeCriticalSection vs InitializeSRWLock",
                        )
            elif lock_proc == "InitializeSRWLock":
                locks[lref] = {"kind": "srw", "proc": lock_proc, "last_i": i_now, "slot": slot_int}
                if size_v is not None and size_v == sizeof_cs:
                    add(
                        "warning", "cs_size_for_srwlock", slot_int, bound_dll, lock_proc,
                        f"Object size {size_v}B equals CRITICAL_SECTION size ({sizeof_cs}B on {arch}) but target label is InitializeSRWLock ({sizeof_srw}B SRWLOCK) — "
                        "check SRW/CS swap via subsequent consumers.",
                        size=size_v, srlock_size=sizeof_srw,
                    )
                if ev.get("cv_adjacent") is True:
                    add(
                        "info", "cv_adjacency_note", slot_int, bound_dll, lock_proc,
                        "Adjacent CONDITION_VARIABLE observed: CONDITION_VARIABLE works with BOTH CRITICAL_SECTION (SleepConditionVariableCS) and SRWLOCK "
                        "(SleepConditionVariableSRW); check that specific SleepConditionVariable* consumer to disambiguate InitializeCriticalSection vs InitializeSRWLock.",
                        note_type="CRITICAL_SECTION vs CONDITION_VARIABLE adjacency",
                    )

        # Lock consumer pairing on tracked lock object ref
        lock_consumer_name = ev_proc or bound_proc or expected_proc
        if lref in locks and (i_now - int(locks[lref]["last_i"])) <= window:
            linfo = locks[lref]
            if lock_consumer_name in CS_ONLY_CONSUMERS and linfo["kind"] != "cs":
                add(
                    "error", "lock_consumer_mismatch", slot_int, bound_dll, lock_consumer_name,
                    f"CRITICAL_SECTION consumer '{lock_consumer_name}' paired with object initialized by '{linfo['proc']}' (SRWLOCK init) -> lock-family mismatch.",
                    lock_kind_expected="cs", init_proc=linfo["proc"], lock_object=lref,
                )
            elif lock_consumer_name in SRW_ONLY_CONSUMERS and linfo["kind"] == "cs":
                add(
                    "error", "lock_consumer_mismatch", slot_int, bound_dll, lock_consumer_name,
                    f"SRWLOCK consumer '{lock_consumer_name}' paired with object initialized by '{linfo['proc']}' (CRITICAL_SECTION init) -> lock-family mismatch.",
                    lock_kind_expected="srw", init_proc=linfo["proc"], lock_object=lref,
                )
            if lock_consumer_name in (CS_ONLY_CONSUMERS | SRW_ONLY_CONSUMERS):
                linfo["last_i"] = i_now

        # CloseHandle vs ReleaseMutex/Semaphore label confusion (via slot mapping vs expected label)
        release_labels = ("ReleaseMutex", "ReleaseSemaphore")
        map_bound_is_close = (bound_proc == "CloseHandle" and ev_proc != "CloseHandle" and expected_proc not in release_labels) or (
            bound_row is None and ev_proc == "CloseHandle" and expected_proc in release_labels
        )
        map_bound_is_release_vs_close = (bound_proc in release_labels and (ev_proc == "CloseHandle" or expected_proc == "CloseHandle"))
        close_vs_release_hit = (
            (bound_proc == "CloseHandle" and (ev_proc in release_labels or expected_proc in release_labels))
            and not (bound_proc == "CloseHandle" and ev_proc == "CloseHandle" and expected_proc not in release_labels)
        ) or map_bound_is_release_vs_close
        if close_vs_release_hit:
            add(
                "warning", "close_vs_release_confusion", slot_int, bound_dll, bound_proc,
                f"Single-arg handle API mixup between slot-bound '{bound_proc}' and event/expected label '{ev_proc or expected_proc}': "
                "CloseHandle drops a handle reference without releasing mutex ownership on a live thread, whereas ReleaseMutex releases an owned mutex lock "
                "(and ReleaseSemaphore releases a semaphore count). Mis-mapping causes unreleased locked mutex or premature close.",
                confusion_pair=[p for p in dict.fromkeys([bound_proc, ev_proc, expected_proc]) if p],
            )

        # Handle producer/consumer lifetime pairing
        prod_api = ev_proc or bound_proc or expected_proc
        prod_flag_override = ev.get("produces_handle")
        is_prod = prod_flag_override if isinstance(prod_flag_override, bool) else is_handle_factory_name(prod_api)

        if is_prod and prod_api:
            cat = handle_type_hint(ev) or api_object_category(prod_api)
            refs = handle_refs_for_producer(ev)
            for ref in refs:
                handles[ref] = {
                    "producer": prod_api, "cat": cat, "closed": False, "last_i": i_now,
                    "held_mutex": False, "slot": slot_int, "producer_dll": bound_dll,
                }
        else:
            # Consumer operations
            cons_api = ev_proc or bound_proc or expected_proc
            refs = handle_refs_for_consumer(ev)
            if cons_api == "CloseHandle":
                for ref in refs:
                    entry = handles.get(ref)
                    if entry is not None:
                        if entry["closed"]:
                            add(
                                "error", "double_close_handle", slot_int, bound_dll, cons_api,
                                f"Two CloseHandle calls on tracked handle ref '{ref}' without an intervening Open*/Create* producing a new handle "
                                f"(first close after producer '{entry['producer']}', prior close already closed this handle). Second CloseHandle can close an unrelated handle.",
                                handle_ref=ref, original_producer=entry["producer"],
                            )
                        else:
                            if entry.get("held_mutex"):
                                add(
                                    "warning", "close_on_acquired_mutex", slot_int, bound_dll, cons_api,
                                    f"CloseHandle on tracked mutex handle ref '{ref}' which was marked acquired (acquire_lock=true) and never released with ReleaseMutex "
                                    f"before hand; CloseHandle on a live thread does not release an owned mutex — suspect CloseHandle vs ReleaseMutex slot confusion.",
                                    handle_ref=ref, original_producer=entry["producer"],
                                )
                            entry["closed"] = True
                            entry["held_mutex"] = False
                        entry["last_i"] = i_now
            elif cons_api in ("ReleaseMutex", "ReleaseSemaphore"):
                for ref in refs:
                    entry = handles.get(ref)
                    if entry is None:
                        continue
                    if entry["closed"]:
                        add(
                            "error", "use_after_close", slot_int, bound_dll, cons_api,
                            f"{cons_api} consumer paired on handle ref '{ref}' after that handle was already closed by CloseHandle (producer was '{entry['producer']}'), "
                            "with no intervening Open*/Create* producing a new handle on this ref.",
                            handle_ref=ref, original_producer=entry["producer"],
                        )
                    else:
                        cat = handle_type_hint(ev) or str(entry["cat"])
                        if cons_api == "ReleaseSemaphore" and cat == "mutex":
                            add(
                                "error", "release_semaphore_on_mutex", slot_int, bound_dll, cons_api,
                                f"ReleaseSemaphore consumer on tracked handle ref '{ref}' whose producer label was mutex API '{entry['producer']}' "
                                f"(producer slot {_slot_hex(entry.get('slot'))}). ReleaseSemaphore consumer implies semaphore type, not mutex — "
                                "classic OpenMutex vs OpenSemaphore (or producer label) confusion.",
                                producer_slot=_slot_hex(entry.get("slot")), producer_proc=entry["producer"], handle_ref=ref,
                            )
                        elif cons_api == "ReleaseMutex" and cat in ("semaphore", "event"):
                            add(
                                "error", "handle_consumer_type_mismatch", slot_int, bound_dll, cons_api,
                                f"ReleaseMutex consumer on handle produced by non-mutex '{entry['producer']}' ({cat} handle): releasing a semaphore/event as a mutex. "
                                f"Check producer slot {_slot_hex(entry.get('slot'))} and OpenMutex/OpenSemaphore mapping.",
                                producer_slot=_slot_hex(entry.get("slot")), producer_proc=entry["producer"], observed_category=cat, handle_ref=ref,
                            )
                        if cons_api == "ReleaseMutex":
                            entry["held_mutex"] = False
                    entry["last_i"] = i_now
            elif cons_api == "WaitForSingleObject" and len(refs) == 1 and refs[0] in handles:
                if handles[refs[0]]["cat"] == "mutex" and ev.get("acquire_lock") is True:
                    handles[refs[0]]["held_mutex"] = True
                    handles[refs[0]]["last_i"] = i_now

        # Optional explicit 'acquire_lock: true' hint (e.g. NtWaitForSingleObject or traced CS lock acquire)
        if not is_prod and ev.get("acquire_lock") is True and (ev_proc or bound_proc or "") != "ReleaseMutex":
            for ref in handle_refs_for_consumer(ev):
                if ref in handles and handles[ref]["cat"] == "mutex":
                    handles[ref]["held_mutex"] = True
                    handles[ref]["last_i"] = i_now


# ---------------------------------------------------------------------------
# Master auditor
# ---------------------------------------------------------------------------

def _slot_hex(slot: Any) -> str | None:
    if slot is None:
        return None
    return f"0x{int(slot):x}"


def audit_private_iat(
    *,
    map_files: Iterable[str | Path] = (),
    map_text: str | None = None,
    map_rows: list[dict[str, Any]] | None = None,
    pre_errors: list[dict[str, Any]] | None = None,
    eat_map: dict[str, Any] | None = None,
    eat_json_file: str | Path | None = None,
    dll_dirs: Iterable[str | Path] = (),
    use_system32: bool = False,
    prefer_pefile: bool = False,
    groups: list[dict[str, Any]] | None = None,
    strict_groups: bool = False,
    callsites: Any = None,
    window: int = 16,
    arch: str = "x64",
) -> dict[str, Any]:
    if arch not in ("x64", "x86"):
        raise ValueError(f"Unsupported arch {arch!r}; expected x64 or x86")
    if int(window) <= 0:
        raise ValueError("window must be a positive integer")
    window = int(window)
    map_files = [str(m) for m in map_files]

    findings: list[dict[str, Any]] = []

    def add(
        severity: str, code: str, slot: Any, dll: str | None, proc: str | None, message: str, **extra: Any
    ) -> None:
        item: dict[str, Any] = {
            "severity": severity,
            "code": code,
            "slot": _slot_hex(slot) if isinstance(slot, int) else (str(slot) if slot is not None else None),
            "dll": dll,
            "proc": proc,
            "message": str(message),
        }
        for k, v in extra.items():
            item[k] = v
        findings.append(item)

    parse_errs = list(pre_errors or [])
    if map_rows is not None:
        rows_in = list(map_rows)
    else:
        rows_in_fs, fs_errs = load_map_files(map_files)
        parse_errs.extend(fs_errs)
        rows_in = list(rows_in_fs)
    if map_text is not None:
        mt_rows, mt_errs = parse_map_text(map_text, source="<map_text>")
        parse_errs.extend(mt_errs)
        rows_in.extend(mt_rows)
    findings.extend(parse_errs)

    if not rows_in:
        add(
            "warning", "empty_map", None, None, None,
            "Input contained zero parsed IAT map rows; expected '<hex_slot> <dll> <proc>' lines.",
        )

    groups_in = list(groups or [])
    normalized_groups: list[dict[str, Any]] = []
    for idx, g in enumerate(groups_in):
        slots_ls = g.get("slots")
        if isinstance(slots_ls, list) and slots_ls:
            sl_clean = sorted(set(parse_quantity(s, "group.slots") for s in slots_ls))
            st, en = sl_clean[0], sl_clean[-1] + 8
        else:
            sl_clean = None
            st = parse_quantity(g.get("start"), "group.start") if g.get("start") is not None else 0
            en = parse_quantity(g.get("end"), "group.end") if g.get("end") is not None else 0
        if en <= st:
            raise ValueError(f"Group {g.get('id', idx)} has empty span [{st:#x}, {en:#x})")
        normalized_groups.append({
            "id": str(g.get("id") or f"G{idx}"),
            "start": st, "end": en, "slots": sl_clean,
            "dll": normalize_dll(g.get("dll")),
        })
    groups_in = normalized_groups

    # Group assignment for map rows and consensus EAT lookup DLL for rows missing explicit DLL:
    slot_group_ids: dict[int, list[str]] = {}
    group_consensus_dll: dict[str, str | None] = {}
    group_members_map: dict[str, list[dict[str, Any]]] = {}
    for g in groups_in:
        gid = str(g["id"])
        members = [r for r in rows_in if row_belongs_to_group(int(r["slot"]), g)]
        group_members_map[gid] = members
        for r in members:
            slot_group_ids.setdefault(int(r["slot"]), []).append(gid)
        u_dl = sorted({str(r["dll"]) for r in members if r.get("dll")})
        group_consensus_dll[gid] = u_dl[0] if len(u_dl) == 1 else None

    # Cross-DLL concerns inside group -> warnings (or --strict-groups hard errors)
    for g in groups_in:
        gid = str(g["id"])
        members = group_members_map[gid]
        if not members:
            continue
        labelled = sorted({str(r["dll"]) for r in members if r.get("dll")})
        expected = g.get("dll")
        versus_expected = sorted(d for d in labelled if d != expected) if expected else []
        if len(labelled) > 1 or (expected and versus_expected):
            sev = "error" if strict_groups else "warning"
            first = members[0]
            extra_notes: list[str] = []
            if len(labelled) > 1:
                extra_notes.append(f"member slots label multiple DLLs: {', '.join(labelled)}")
            if expected and versus_expected:
                extra_notes.append(f"group expected DLL '{expected}' conflicts with member DLL claims {', '.join(versus_expected)}")
            add(
                sev, "group_cross_dll", int(first["slot"]), expected or first.get("dll"), None,
                f"Group {gid} {group_range_label(g)} cross-DLL contradiction ({'; '.join(extra_notes)}). "
                "Slots in one contiguous private-IAT table group typically come from the same IAT descriptor/DLL; "
                "divided DLL claims suggest group-range split or wrong loader group boundary (warning by default, "
                f"hard error under --strict-groups; currently {'error' if strict_groups else 'warning'}).",
                group_id=gid, claimed_dlls=labelled, group_expected_dll=expected,
            )

    # Same DLL across disjoint groups -> warning always
    axis_idx = sorted(range(len(groups_in)), key=lambda g_i: (int(groups_in[g_i]["start"]), int(g_i)))
    top_groups_axis = [groups_in[idx_g] for idx_g in axis_idx]
    group_dlls_vec = [
        {str(r["dll"]) for r in rows_in if r.get("dll") and row_belongs_to_group(int(r["slot"]), g)}
        for g in top_groups_axis
    ]
    all_group_dll_names = sorted(set().union(*group_dlls_vec)) if group_dlls_vec else []
    for dll_name in all_group_dll_names:
        pos_list = [idx_p for idx_p, ds in enumerate(group_dlls_vec) if dll_name in ds]
        if len(pos_list) >= 2 and any((b - a) > 1 for a, b in zip(pos_list, pos_list[1:])):
            listed = [f"{top_groups_axis[idx_p]['id']} ({group_range_label(top_groups_axis[idx_p])})" for idx_p in pos_list]
            add(
                "warning", "dll_split_groups", None, dll_name, None,
                f"DLL {dll_name} occurs across non-adjacent disjoint groups {', '.join(listed)} separated by other DLL groups. "
                "Reported as a warning (legitimate DLL splits exist; cross-DLL contradiction inside a single group is what --strict-groups escalates).",
                group_ids=[top_groups_axis[idx_p]["id"] for idx_p in pos_list],
            )

    # Duplicate slots and per-proc multi-slot mapping (all preserved, never deduplicated)
    by_slot_rows: dict[int, list[dict[str, Any]]] = {}
    by_proc_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for r in rows_in:
        by_slot_rows.setdefault(int(r["slot"]), []).append(r)
        if not r["unmapped"] and r.get("proc") and r.get("dll"):
            by_proc_key.setdefault((str(r["dll"]), str(r["proc"])), []).append(r)

    for sl_val, srows in sorted(by_slot_rows.items()):
        if len(srows) <= 1:
            continue
        forms = {(s.get("dll"), s.get("proc"), bool(s.get("unmapped"))) for s in srows}
        if len(forms) > 1:
            add(
                "error", "duplicate_slot_conflict", sl_val, None, None,
                "Multiple map rows bind same slot to conflicting targets: "
                + "; ".join(f"{s.get('dll')}:{s.get('proc') or 'UNMAPPED'}" for s in srows),
                slot_rows_sources=[s.get("line") for s in srows],
            )
        else:
            add(
                "warning", "duplicate_map_line", sl_val, srows[0].get("dll"), srows[0].get("proc"),
                f"Identical map line repeated {len(srows)} times for slot {_slot_hex(sl_val)} (kept, audited once per unique row plus warning).",
            )

    for (dll_n, proc_n), prows in sorted(by_proc_key.items()):
        slots_distinct = sorted({int(p["slot"]) for p in prows})
        if len(slots_distinct) > 1:
            add(
                "warning", "multi_slot_same_proc", slots_distinct[0], dll_n, proc_n,
                f"Proc {dll_n}:{proc_n} appears on {len(slots_distinct)} independent slots ({', '.join(_slot_hex(s) or '' for s in slots_distinct)}). "
                "All slots were preserved and audited (a 0-duplicate global proc-name rule that drops duplicate procs loses real slots in multi-IAT binaries).",
                slot_list=[_slot_hex(s) for s in slots_distinct],
            )

    # EAT checks per row
    resolver = EatResolver(
        eat_map=eat_map,
        eat_json_file=eat_json_file,
        dll_dirs=dll_dirs,
        use_system32=use_system32,
        prefer_pefile=prefer_pefile,
    )
    unavailable_dlls_noted: set[str] = set()
    advisory_seen: set[str] = set()
    eat_checked = 0
    eat_ok = 0
    eat_missing = 0
    case_mismatch_count = 0

    for row in rows_in:
        sl_val = int(row["slot"])
        proc_name = row.get("proc")
        explicit_dll = row.get("dll")
        lookup_dll = explicit_dll
        if not lookup_dll:
            cands = {group_consensus_dll.get(gid) for gid in slot_group_ids.get(sl_val, []) if group_consensus_dll.get(gid)}
            if len(cands) == 1:
                lookup_dll = next(iter(cands))

        if row.get("unmapped") or not proc_name:
            add(
                "warning", "unmapped_map_slot", sl_val, lookup_dll, None,
                f"Slot {_slot_hex(sl_val)} has unmapped/NULL placeholder '{(row.get('raw') or '').strip()[:100]}' — unresolved private-IAT target. "
                "Verify loader group context offline before live runs (unmapped factory slots cause NULL-return skip cascades).",
            )
            continue

        exports_set, src_desc = resolver.resolve(lookup_dll)
        if exports_set is None:
            u_key = lookup_dll or "unknown"
            if u_key not in unavailable_dlls_noted:
                unavailable_dlls_noted.add(u_key)
                add(
                    "warning", "eat_unavailable", sl_val, lookup_dll, proc_name,
                    f"No EAT export data found for DLL '{lookup_dll}' (sampled first slot {_slot_hex(sl_val)}) so EAT name existence could not be checked for this DLL. "
                    "Supply --eat-json / dll_dirs override or --dll-dir / --system32 if the DLL is available offline.",
                    eat_source_note=src_desc,
                )
            continue

        eat_checked += 1
        if proc_name in exports_set:
            eat_ok += 1
        else:
            eat_missing += 1
            if proc_name.lower() in {e.lower() for e in exports_set}:
                case_mismatch_count += 1
                exact_name = next(e for e in exports_set if e.lower() == proc_name.lower())
                cand_names = [exact_name]
                add(
                    "error", "eat_case_mismatch", sl_val, lookup_dll, proc_name,
                    f"Export '{proc_name}' differs in case only from actual EAT name '{exact_name}' in {lookup_dll}. GetProcAddress name lookup is case-sensitive.",
                    actual_name_exact=exact_name, suggestions=cand_names, eat_source=src_desc,
                )
            else:
                close_matches = difflib.get_close_matches(proc_name, sorted(exports_set), n=4, cutoff=0.55)
                siblings = CONFUSION_HINTS.get(proc_name, [])
                hints_str = ", ".join(close_matches) if close_matches else "; ".join(siblings)
                msg_extr = f" Closest export name / confusion-sibling suggestions: {hints_str}." if hints_str else " Check whether proc belongs to another DLL or ordinal-only import (and cross-check belonging group labels)."
                add(
                    "error", "eat_missing_proc", sl_val, lookup_dll, proc_name,
                    f"Mapped proc '{proc_name}' is NOT present in {lookup_dll} export table (slot {_slot_hex(sl_val)}).{msg_extr}",
                    suggestions=close_matches, confusion_siblings=siblings, eat_exports_count=len(exports_set),
                )

        if lookup_dll and proc_name in HIGH_RISK_APIS and proc_name not in advisory_seen:
            advisory_seen.add(proc_name)
            meta = HIGH_RISK_APIS[proc_name]
            add(
                "info", "high_risk_api_note", sl_val, lookup_dll, proc_name,
                f"High-risk API {lookup_dll}!{proc_name} (risk class {meta['risk_class']}): {meta['reason']} Mitigation: {meta['mitigation']}",
                risk_class=meta["risk_class"],
            )

    # Static callsite audit
    cs_events, root_window = normalize_callsites_input(callsites)
    if root_window is not None:
        window_eff = root_window
    else:
        window_eff = window
    if cs_events:
        run_callsite_checks(cs_events, by_slot_rows, window_eff, arch, add)

    ranked = sorted(
        enumerate(findings),
        key=lambda pair: (
            SEVERITY_ORDER.get(str(pair[1].get("severity", "info")), 3),
            (0, int(pair[1]["slot"], 16)) if isinstance(pair[1].get("slot"), str) and pair[1]["slot"].lower().startswith("0x") else (1, 0),
            pair[1].get("code") or "",
            pair[0],  # deterministic stable tiebreaker by original insertion order
        ),
    )
    ordered = [item for _, item in ranked]
    n_err = sum(1 for f in ordered if f["severity"] == "error")
    n_warn = sum(1 for f in ordered if f["severity"] == "warning")
    n_info = sum(1 for f in ordered if f["severity"] == "info")

    result = {
        "status": "pass" if n_err == 0 else "fail",
        "summary": {
            "errors": n_err,
            "warnings": n_warn,
            "info": n_info,
            "map_rows": len(rows_in),
            "unique_map_slots": len(by_slot_rows),
            "eat_checked": eat_checked,
            "eat_ok": eat_ok,
            "eat_missing": eat_missing,
            "case_mismatches": case_mismatch_count,
            "callsite_events": len(cs_events),
            "codes": dict(sorted(Counter(f["code"] for f in ordered).items())),
        },
        "config": {"strict_groups": bool(strict_groups), "arch": arch, "window": window_eff},
        "findings": ordered,
    }
    if map_text is not None and not map_files:
        src_sha = _map_sha256_hex(map_text)
    elif map_text is None and len(map_files) == 1 and map_files[0] != "-" and map_rows is None:
        try:
            src_sha = hashlib.sha256(Path(map_files[0]).read_bytes()).hexdigest()
        except OSError:
            canonical_rows = json.dumps(rows_in, sort_keys=True, separators=(",", ":"), default=str)
            src_sha = _map_sha256_hex(canonical_rows)
    else:
        canonical_rows = json.dumps(rows_in, sort_keys=True, separators=(",", ":"), default=str)
        src_sha = _map_sha256_hex(canonical_rows)
    return _attach_audit_receipt(result, input_count=len(rows_in), processed_slot_count=len(rows_in), src_sha256=src_sha)


# ---------------------------------------------------------------------------
# Uniform additive IAT receipt contract (`mini-red-iat-receipt/1`)
# ---------------------------------------------------------------------------

RECEIPT_SCHEMA = "mini-red-iat-receipt/1"
RECEIPT_SCHEMA_VERSION = 1


def _map_sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _attach_audit_receipt(
    res: dict[str, Any],
    *,
    input_count: int,
    processed_slot_count: int,
    src_sha256: str | None,
) -> dict[str, Any]:
    """Attach additive uniform receipt fields without removing/renaming any existing audit keys.

    `ok` is defined strictly as `status == "pass"`, never independently, so
    `ok == (status == expected_success_value)` holds by construction on every path.
    """
    summary = res.get("summary") if isinstance(res.get("summary"), dict) else {}
    error_count = int(summary.get("errors") or 0)
    warning_count = int(summary.get("warnings") or 0)
    status = str(res.get("status") or "fail")
    ok = (status == "pass")
    res["status"] = status
    res["ok"] = ok
    res["schema_version"] = RECEIPT_SCHEMA_VERSION
    res["error_count"] = error_count
    res["warning_count"] = warning_count
    res["added_count"] = 0
    res["skipped_count"] = 0
    res["input_count"] = int(input_count)
    res["processed_slot_count"] = int(processed_slot_count)
    res["receipt"] = {
        "schema": RECEIPT_SCHEMA,
        "operation": "audit",
        "ok": bool(ok),
        "status": status,
        "error_count": error_count,
        "warning_count": warning_count,
        "added_count": 0,
        "skipped_count": 0,
        "input_count": int(input_count),
        "processed_slot_count": int(processed_slot_count),
        "errors_present": bool(error_count > 0),
        "generation_or_src_out_sha256": src_sha256,
    }
    return res


def _attach_merge_receipt(
    res: dict[str, Any],
    *,
    base_row_count: int,
    add_row_count: int,
    parse_error_addition_count: int = 0,
) -> dict[str, Any]:
    """Attach additive uniform receipt fields on merge results (Python function and CLI merge receipt).

    Count semantics:
      - `added_count`: number of candidate new slot lines actually applied (`added_new_slot_count`).
      - `skipped_count`: candidate addition lines not applied (`add_rows + addition_parse_errors - added_count`); on all-or-nothing rejected merges none are applied, on clean deduplicating merges equals exact duplicate count.
      - `input_count`: base parsed rows + candidate addition considered lines (`add_rows + addition_parse_errors`) + skipped count bookkeeping incorporated once.
      - `processed_slot_count`: `summary['map_rows']` when present, otherwise pre-existing + added rows in `merged_text`.
      - `generation_or_src_out_sha256`: SHA-256 of UTF-8 bytes of returned `merged_text` (on failure `merged_text` is safe unchanged base).
    """
    summary = res.get("summary") if isinstance(res.get("summary"), dict) else {}
    status = str(res.get("status") or "fail")
    ok = (status == "pass")
    res["status"] = status
    res["ok"] = ok
    res["schema_version"] = RECEIPT_SCHEMA_VERSION
    issues_list = res.get("issues") if isinstance(res.get("issues"), list) else []
    n_err_sum = int(summary.get("errors") or 0)
    issue_errors = sum(1 for it in issues_list if isinstance(it, dict) and str(it.get("severity") or "error") == "error")
    error_count = n_err_sum if ok else max(n_err_sum, issue_errors, 1)
    warning_count = int(summary.get("warnings") or 0)
    added_count = int(res.get("added_new_slot_count") or 0) if ok else 0
    skipped_count = max(0, int(add_row_count) + int(parse_error_addition_count) - added_count)
    input_count = max(0, int(base_row_count) + int(add_row_count) + int(parse_error_addition_count))
    if summary.get("map_rows") is not None:
        processed_slot_count = int(summary.get("map_rows") or 0)
    else:
        processed_slot_count = int(res.get("preexisting_rows_count") or 0) + added_count
    merged_text_val = res.get("merged_text")
    src_out_sha = _map_sha256_hex(merged_text_val) if isinstance(merged_text_val, str) else None

    res["error_count"] = int(error_count)
    res["warning_count"] = int(warning_count)
    res["added_count"] = int(added_count)
    res["skipped_count"] = int(skipped_count)
    res["input_count"] = int(input_count)
    res["processed_slot_count"] = int(processed_slot_count)
    res["receipt"] = {
        "schema": RECEIPT_SCHEMA,
        "operation": "merge",
        "ok": bool(ok),
        "status": status,
        "error_count": int(error_count),
        "warning_count": int(warning_count),
        "added_count": int(added_count),
        "skipped_count": int(skipped_count),
        "input_count": int(input_count),
        "processed_slot_count": int(processed_slot_count),
        "errors_present": bool(error_count > 0),
        "generation_or_src_out_sha256": src_out_sha,
    }
    return res


def merge_map_additions_preserving_existing(
    base_map_text: str,
    additions_text: str,
    *,
    eat_map: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Public wrapper around `_merge_map_additions_impl` adding the uniform additive receipt contract."""
    base_parsed, _base_errs = parse_map_text(base_map_text, source="<base-map>")
    add_parsed, add_errs = parse_map_text(additions_text, source="<additions>")
    out = _merge_map_additions_impl(base_map_text, additions_text, eat_map=eat_map)
    return _attach_merge_receipt(
        out,
        base_row_count=len(base_parsed),
        add_row_count=len(add_parsed),
        parse_error_addition_count=len(add_errs),
    )


def _make_error_receipt_payload(message: str, *, operation: str) -> dict[str, Any]:
    return {
        "status": "error",
        "ok": False,
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "error": message,
        "error_count": 1,
        "warning_count": 0,
        "added_count": 0,
        "skipped_count": 0,
        "input_count": 0,
        "processed_slot_count": 0,
        "receipt": {
            "schema": RECEIPT_SCHEMA,
            "operation": operation,
            "ok": False,
            "status": "error",
            "error_count": 1,
            "warning_count": 0,
            "added_count": 0,
            "skipped_count": 0,
            "input_count": 0,
            "processed_slot_count": 0,
            "errors_present": True,
            "generation_or_src_out_sha256": None,
        },
    }


class _IatArgumentParser(argparse.ArgumentParser):
    """Argparse subclass emitting structured single-line JSON and exit code 2 (never bare Traceback/usage text)."""

    def error(self, message: str) -> None:
        payload = _make_error_receipt_payload(f"ArgumentError: {message}", operation="audit")
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
        sys.stderr.write(f"error: {self.prog}: {message}\n")
        raise SystemExit(2)


def _emit_cli_input_error(message: str, *, want_json: bool, additions_mode: bool) -> int:
    operation = "merge" if additions_mode else "audit"
    payload = _make_error_receipt_payload(message, operation=operation)
    line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write(line + "\n")
    if not want_json:
        sys.stderr.write(f"error: {message}\n")
    return 2


def _atomic_write_map_utf8(dest_path: str, content_text: str, guard_input_paths: Iterable[str | None]) -> None:
    """Atomically write UTF-8 merged map via temp file in destination dir + `os.replace`.

    Refuses overwriting an input map/additions path in place and requires an existing parent directory so a failed
    merge or bad destination never leaves a partial or corrupted output file behind.
    """
    dest = Path(dest_path)
    dest_key = os.path.normcase(os.path.abspath(str(dest)))
    for inp in guard_input_paths:
        if inp and str(inp) != "-":
            in_key = os.path.normcase(os.path.abspath(str(inp)))
            if in_key == dest_key:
                raise ValueError(f"--merge-output refuses to overwrite input map/additions file in place: {dest}")
    parent = dest.parent if str(dest.parent) else Path(".")
    if not parent.is_dir():
        raise FileNotFoundError(f"--merge-output parent directory does not exist: {parent}")
    if dest.exists() and dest.is_dir():
        raise IsADirectoryError(f"--merge-output destination is a directory, not a file: {dest}")
    raw = content_text.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, str(dest))
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError as exc:
                sys.stderr.write(f"warning: could not remove temporary merge staging file {tmp_name}: {exc}\n")

# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def _build_cli() -> argparse.ArgumentParser:
    epilog = (
        "Exit codes: 0 = clean or warnings/info only; 1 = >=1 hard error finding (EAT-missing, label conflicts, "
        "context contradictions, or --strict-groups cross-DLL groups); 2 = input/usage error.\n\n"
        "Example: python tools/ReIatMapAudit.py map.txt --eat-json synthetic-eat.json --groups ranges.json "
        "--group-slots zero-term-slots.txt --callsites context.json --strict-groups --json"
    )
    p = _IatArgumentParser(
        description="Offline private-IAT map auditor (EAT, group ranges, call-site context).",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("map_path", nargs="?", default=None, help="Map text file '<hex_slot> <dll> <proc>' ('-' reads stdin); optional with --map/--map-text/stdin.")
    p.add_argument("--map", dest="map_files", action="append", default=[], help="Additional map file (repeatable).")
    p.add_argument("--map-text", default=None, help="Inline map text lines (convenient for quick offline runs/tests).")
    p.add_argument("--eat-json", default=None, help="JSON file mapping dll file name -> list of exact export names (overrides disk lookup for those DLLs).")
    p.add_argument("--dll-dir", action="append", default=[], help="Directory containing DLL images to parse EAT exports from (repeatable).")
    p.add_argument("--system32", action="store_true", help="Also look up DLL files from %%SystemRoot%%\\System32 (opt-in host EAT source, never executed).")
    p.add_argument("--pefile", action="store_true", help="Prefer pefile for PE export parsing when installed, with automatic fallback to built-in struct parser.")
    p.add_argument("--groups", default=None, help="Group ranges JSON or '<start_hex> <end_hex_exclusive> [dll]' text file.")
    p.add_argument("--group-slots", default=None, help="Zero-terminator slot list text file (slot '0' or '0x0' terminates each group block).")
    p.add_argument("--strict-groups", action="store_true", help="Escalate group_cross_dll findings from warnings to hard errors (dll_split_groups always stays a warning).")
    p.add_argument("--callsites", default=None, help="Offline call-site context JSON file path or inline JSON object/list ({'events': [...]}).")
    p.add_argument("--arch", choices=["x64", "x86"], default="x64", help="Target architecture for CS (40B/24B) vs SRWLOCK (8B/4B) lock size notes (default x64).")
    p.add_argument("--window", type=int, default=16, help="Maximum event distance for handle/lock producer-consumer tracking (default 16).")
    p.add_argument("--json", action="store_true", help="Output JSON report instead of human-readable report lines.")
    p.add_argument("--additions-map", default=None, help="Candidate additions map file containing NEW verified `<slot> <dll> <proc>` rows to merge onto base map keeping every pre-existing slot byte-identical")
    p.add_argument("--merge-output", default=None, help="Optional explicit destination path for merged map text (written ONLY when merge succeeds; never reads/writes implicit temp files)")
    return p


def main(argv: list[str] | None = None) -> int:
    p = _build_cli()
    args = p.parse_args(argv)
    want_json = bool(args.json)
    try:
        map_files = ([args.map_path] if args.map_path else []) + list(args.map_files)
        map_text = args.map_text
        if not map_files and map_text is None and not sys.stdin.isatty():
            auto_stdin = sys.stdin.read()
            if auto_stdin.strip():
                map_text = auto_stdin

        all_groups = list(load_groups(args.groups)) + list(load_group_slots_file(args.group_slots))
        callsites_obj = None
        if args.callsites:
            raw_cs = str(args.callsites).strip()
            if raw_cs.startswith("{") or raw_cs.startswith("["):
                callsites_obj = json.loads(raw_cs)
            else:
                callsites_obj = json.loads(Path(raw_cs).read_text(encoding="utf-8"))

        if args.additions_map is not None:
            # Verify EVERY candidate merge through the full standalone audit path (EAT/System32/groups/strict-groups/callsites),
            # not only when --eat-json is supplied, and expose uniform top-level `summary` matching standalone mode.
            if args.additions_map != "-" and not Path(args.additions_map).is_file():
                raise FileNotFoundError(f"--additions-map file not found: {args.additions_map}")
            if map_text is not None:
                base_txt = map_text
            elif map_files:
                missing_base = [mp for mp in map_files if mp != "-" and not Path(mp).is_file()]
                if missing_base:
                    raise FileNotFoundError(f"base map file not found for merge: {missing_base[0]}")
                base_txt = "\n".join(sys.stdin.read() if mp == "-" else Path(mp).read_bytes().decode("utf-8", errors="strict") for mp in map_files)
            else:
                base_txt = ""
            add_txt = sys.stdin.read() if args.additions_map == "-" else Path(args.additions_map).read_bytes().decode("utf-8", errors="strict")

            mres = merge_map_additions_preserving_existing(base_txt, add_txt, eat_map=None)
            merged_cand_text = str(mres["merged_text"])
            summary: dict[str, Any]
            audit_res: dict[str, Any] | None = None
            if mres["ok"]:
                audit_res = audit_private_iat(
                    map_text=merged_cand_text,
                    eat_json_file=args.eat_json,
                    dll_dirs=args.dll_dir,
                    use_system32=args.system32,
                    prefer_pefile=args.pefile,
                    groups=all_groups,
                    strict_groups=args.strict_groups,
                    callsites=callsites_obj,
                    window=args.window,
                    arch=args.arch,
                )
                summary = dict(audit_res["summary"])
                ok_all = (audit_res["status"] == "pass")
                out_main_map = merged_cand_text if ok_all else base_txt
                summary_describes = "merged_text" if ok_all else "candidate_merged_text"
            else:
                summary = dict(audit_private_iat(map_text=base_txt, use_system32=False)["summary"])
                ok_all = False
                out_main_map = base_txt
                summary_describes = "merged_text"

            issues_out = list(mres.get("issues") or [])
            if mres["ok"] and not ok_all:
                issues_out.append({
                    "code": "MERGE_CANDIDATE_POST_AUDIT_REJECTED",
                    "severity": "error",
                    "message": (
                        f"Structural merge ok, but full post-merge ReIatMapAudit found "
                        f"{int(summary.get('errors') or 0)} hard error(s); "
                        "merged_text kept equal to unchanged base and --merge-output not written."
                    ),
                })
            elif not mres["ok"] and not issues_out:
                issues_out.append({"code": "MERGE_STRUCTURAL_CHECK_REJECTED", "severity": "error", "message": "Structural merge failed without enumerated issues"})

            out_written = False
            if args.merge_output and ok_all:
                _atomic_write_map_utf8(
                    str(args.merge_output),
                    out_main_map,
                    guard_input_paths=([args.map_path] if args.map_path else []) + list(args.map_files) + [args.additions_map],
                )
                out_written = True
            official_block = None
            if audit_res is not None:
                official_block = {
                    "status": audit_res["status"],
                    "summary": dict(audit_res["summary"]),
                    "summary_codes": sorted({str(f.get("code")) for f in audit_res["findings"] if f.get("severity") == "error"}),
                    "scope_note": "Full audit_private_iat on merged candidate with all caller EAT/System32/dll-dir/groups/strict-groups/callsites/arch options applied (same code path as standalone audit).",
                }

            payload = dict(mres)
            payload.update({
                "status": "pass" if ok_all else "fail",
                "ok": ok_all,
                "merged_text": out_main_map,
                "safe_merged_text_is_base_unchanged": (out_main_map == base_txt),
                "candidate_merged_text": mres.get("candidate_merged_text", merged_cand_text),
                "issues": issues_out,
                "summary": summary,
                "reiat_map_audit_result": official_block,
                "official_audit_requested": True,
                "official_audit_executed": (audit_res is not None),
                "summary_describes_map_field": summary_describes,
                "eat_verified_all_rows": bool(
                    audit_res is not None and ok_all
                    and int(summary.get("eat_checked") or 0) == int(summary.get("map_rows") or 0)
                    and int(summary.get("map_rows") or 0) > 0
                    and int(summary.get("eat_missing") or 0) == 0
                ),
                "merge_receipt_schema_note": (
                    "Keeps pre-existing merge receipt keys plus uniform `summary` from standalone-style `audit_private_iat` "
                    "(fields errors/warnings/map_rows/eat_checked/eat_ok/eat_missing are always present). "
                    "`summary_describes_map_field` names which map field (`merged_text` or `candidate_merged_text`) `summary` describes."
                ),
            })
            payload["merge_output_non_base_written"] = out_written
            base_parsed_for_rc, _be_rc = parse_map_text(base_txt, source="<merge-receipt-base>")
            add_parsed_for_rc, add_errs_for_rc = parse_map_text(add_txt, source="<merge-receipt-add>")
            payload = _attach_merge_receipt(
                payload,
                base_row_count=len(base_parsed_for_rc),
                add_row_count=len(add_parsed_for_rc),
                parse_error_addition_count=len(add_errs_for_rc),
            )
            if want_json:
                print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
            else:
                s = summary
                print(
                    f"Merge status={payload['status']} ok={payload['ok']} added_new_slots={payload['added_new_slot_count']} "
                    f"preexisting_byte_identical={payload['preexisting_slots_byte_identical']} "
                    f"errors={s.get('errors')} eat_ok={s.get('eat_ok')}/{s.get('map_rows')}"
                )
                if args.merge_output and out_written:
                    print(f"Wrote verified merged map to {args.merge_output}")
            return 0 if ok_all else 1

        res = audit_private_iat(
            map_files=map_files,
            map_text=map_text,
            eat_json_file=args.eat_json,
            dll_dirs=args.dll_dir,
            use_system32=args.system32,
            prefer_pefile=args.pefile,
            groups=all_groups,
            strict_groups=args.strict_groups,
            callsites=callsites_obj,
            window=args.window,
            arch=args.arch,
        )
        if want_json:
            print(json.dumps(res, ensure_ascii=False, separators=(",", ":")))
        else:
            tag_map = {"error": "ERROR", "warning": "WARN ", "info": "INFO "}
            for f in res["findings"]:
                bits = []
                if f.get("slot"):
                    bits.append(f"slot={f['slot']}")
                if f.get("dll"):
                    bits.append(f"dll={f['dll']}")
                if f.get("proc"):
                    bits.append(f"proc={f['proc']}")
                scope = f" [{' '.join(bits)}]" if bits else ""
                print(f"[{tag_map.get(f['severity'], 'INFO ')}] {f['code']}{scope}: {f['message']}")
            s = res["summary"]
            print(
                f"Summary: {s['errors']} errors, {s['warnings']} warnings, {s['info']} info | "
                f"map_rows={s['map_rows']} unique_slots={s['unique_map_slots']} eat_checked={s['eat_checked']} "
                f"eat_ok={s['eat_ok']} eat_missing={s['eat_missing']} | status={res['status'].upper()}"
            )
        return 0 if res["status"] == "pass" else 1
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        msg = f"{type(exc).__name__}: {exc}"
        return _emit_cli_input_error(msg, want_json=want_json, additions_mode=bool(args.additions_map is not None))
    except Exception as exc:
        msg = f"{type(exc).__name__}: {exc}"
        return _emit_cli_input_error(msg, want_json=want_json, additions_mode=bool(args.additions_map is not None))


if __name__ == "__main__":
    raise SystemExit(main())
