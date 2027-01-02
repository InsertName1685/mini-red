#!/usr/bin/env python3
'Headless pe-sieve / Scylla verification, intake, planning, and dump/IAT audit.'; from __future__ import annotations; import sys; sys.dont_write_bytecode = True; import argparse, contextlib, csv, ctypes, hashlib, io, json, ntpath, os, re, secrets, shutil, struct, subprocess, time; import urllib.parse, urllib.request; from datetime import datetime, timezone
from pathlib import Path; MODULE_DIR = Path(__file__).resolve().parent; WORKBENCH = str(Path(__file__).resolve().parents[1]); HEAVY_LOCK_DIR = os.environ.get('MRED_HEAVY_LOCK_DIR') or os.path.join(os.environ.get('TEMP') or os.environ.get('TMP') or '.', 'mred_heavy_tool_step.lock'); PESIEVE_URL = 'https://github.com/hasherezade/pe-sieve/releases/download/v0.4.1.1/pe-sieve64.exe'; PESIEVE_SHA = '9f3ff2884a2c61006cd0a92b7572a815b8dc17012be7747a6abd6ca07c503a3b'; PESIEVE_SIZE = 1265152
SCYLLA_URL = 'https://github.com/NtQuery/Scylla/releases/download/v0.9.8/Scylla_v0.9.8.rar'; SCYLLA_SIZE = 1009540; SCYLLA_README_URL = 'https://raw.githubusercontent.com/NtQuery/Scylla/master/README.md'; MAX_PE_BYTES, HASH_CHUNK, DL_CHUNK = (128 * 1024 * 1024, 1024 * 1024, 512 * 1024); ALLOWED_EXTRA, OUT_CANDIDATES = (frozenset({'/data', '/shell', '/pe', '/stat'}), ('/outdir', '/out', '/output'))
DL_HOSTS = frozenset({'github.com', 'api.github.com', 'raw.githubusercontent.com', 'codeload.github.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com', 'github-releases.githubusercontent.com'}); CREATE_NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0); HEX64 = re.compile('^[0-9a-f]{64}$')
class ToolInputError(ValueError):
    def __init__(self, message, code='invalid_input'):
        self.code = str(code); super().__init__(str(message))
class HeavyStepLockTimeout(RuntimeError):
    """Raised when an exclusive heavy-tool lock cannot be acquired before deadline."""
class ToolArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ToolInputError(str(message), 'argument_error')
def decode_child_text(raw: bytes) -> str:
    sample = raw[:65536]; ratio = sample.count(b'\x00') / len(sample) if sample else 0.0
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')) or ratio > 0.15:
        even = raw if len(raw) % 2 == 0 else raw[:-1]
        if raw.startswith(b'\xfe\xff'):
            return even.decode('utf-16-be', errors='replace')
        body = even[2:] if even.startswith(b'\xff\xfe') else even; return body.decode('utf-16-le', errors='replace')
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return raw.decode('utf-8', errors='replace')
def file_size_and_sha(path):
    h, n = hashlib.sha256(), 0
    with open(path, 'rb') as fh:
        while True:
            b = fh.read(HASH_CHUNK)
            if not b:
                return n, h.hexdigest()
            n += len(b); h.update(b)
def hash_file(path) -> str:
    return file_size_and_sha(path)[1]
def read_text_capped(path, cap=4 * 1024 * 1024) -> str:
    p = Path(path)
    if not p.is_file() or p.stat().st_size > cap:
        raise ToolInputError(f'text file missing or > {cap} bytes: {p}', 'text_size_refused')
    with open(p, 'rb') as fh:
        return decode_child_text(fh.read(cap))
def atomic_write_bytes(dest: Path, data: bytes) -> Path:
    part = Path(str(dest) + '.part')
    with open(part, 'wb') as fh:
        fh.write(data)
    os.replace(part, dest); return dest
def atomic_json(path, obj) -> Path:
    p = Path(path); p.parent.mkdir(parents=True, exist_ok=True); return atomic_write_bytes(p, json.dumps(obj, indent=2, sort_keys=True).encode('utf-8'))
def receipt_self_hash(doc: dict) -> str:
    return hashlib.sha256(json.dumps({k: v for k, v in doc.items() if k != 'receipt_hash'}, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
def compute_receipt_hash(doc: dict) -> str:
    return receipt_self_hash(doc)
def forbidden_writable(text_path: str) -> bool:
    low = os.path.normcase(os.path.abspath(str(text_path))); wind = os.path.normcase(os.path.abspath(os.environ.get('SystemRoot', 'C:\\Windows'))); zones = [wind, 'c:\\program files', 'c:\\program files (x86)', 'c:\\lab', os.path.normcase(WORKBENCH + '\\tools'), os.path.normcase(WORKBENCH + '\\.omp'), os.path.normcase(WORKBENCH + '\\lab'), os.path.normcase(str(MODULE_DIR))]
    return any(low == z or low.startswith(z + os.sep) for z in zones) or '.git' in [s.lower() for s in Path(low).parts]
def ensure_safe_out_root(root) -> Path:
    if root is None or not str(root).strip() or forbidden_writable(root):
        raise ToolInputError(f'writable root is protected or empty: {root}', 'protected_output_root')
    real = Path(root).expanduser().resolve()
    if forbidden_writable(str(real)):
        raise ToolInputError(f'resolved output root protected: {real}', 'protected_output_root')
    return real
def ensure_under_root(child, root) -> Path:
    c, r = Path(child).resolve(), Path(root).resolve()
    if not c.is_relative_to(r):
        raise ToolInputError(f'child path outside root: {c}', 'path_escape')
    return c
def fresh_run_dir(out_root, prefix='run') -> Path:
    root = ensure_safe_out_root(out_root); root.mkdir(parents=True, exist_ok=True)
    for _ in range(12):
        path = root / f'{prefix}_{datetime.now().strftime("%Y%m%d_%H%M%S")}_{os.getpid()}_{secrets.token_hex(3)}'
        try:
            path.mkdir(); return ensure_under_root(path, root)
        except FileExistsError:
            continue
    raise ToolInputError('fresh run dir allocation failed', 'run_dir_collision')
def file_artifact_entry(path, root_dir) -> dict:
    full = ensure_under_root(path, root_dir); size, sha = file_size_and_sha(full); rel = os.path.relpath(full, str(Path(root_dir).resolve())).replace(os.sep, '/'); return {'path': rel, 'name': full.name, 'size': size, 'sha256': sha}
def write_final_receipt(r_dir, doc: dict, root_dir=None) -> Path:
    root = Path(root_dir or r_dir).resolve(); dest = ensure_under_root(Path(r_dir) / 'receipt.json', root); doc['receipt_hash'] = receipt_self_hash(doc); return atomic_json(dest, doc)
def _verify_entry_noise_or_list(entry, parent: Path):
    if not isinstance(entry, dict):
        return None, ['entry_not_object']
    rel, size, sha = entry.get('path'), entry.get('size'), entry.get('sha256')
    if not isinstance(rel, str) or not rel or not isinstance(size, int) or isinstance(size, bool) or size < 0 or not isinstance(sha, str) or not HEX64.match(sha):
        return None, ['entry_fields_invalid']
    return (rel, size, sha), []
def _verify_rel_path(rel, size, sha, parent: Path):
    sl = rel.replace('\\', '/')
    if os.path.isabs(rel) or rel.startswith(('/', '\\')) or re.match(r'^[A-Za-z]:', rel) or any(p in ('', '..') for p in sl.split('/')):
        return ['artifact_path_escape:' + rel[:100]]
    rp = (parent / rel).resolve()
    if not rp.is_relative_to(parent.resolve()):
        return ['artifact_path_escape:' + rel[:100]]
    if not rp.is_file():
        return ['artifact_missing:' + rel]
    rsz, rsha = file_size_and_sha(rp); out = ([f'artifact_size_mismatch:{rel}'] if rsz != size else []) + ([f'artifact_hash_mismatch:{rel}'] if rsha != sha else []); return out
def verify_receipt(path):
    rp = Path(path)
    if not rp.is_file():
        return {'status': 'fail', 'ok': False, 'reasons': ['receipt_missing'], 'total_reasons': 1}, 1
    sz = rp.stat().st_size
    if sz <= 0 or sz > 16 * 1024 * 1024:
        raise ToolInputError('receipt size out of bounds', 'receipt_size_invalid')
    try:
        doc = json.loads(rp.read_bytes().decode('utf-8'))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ToolInputError(f'malformed receipt JSON: {exc}', 'receipt_malformed_json') from exc
    if not isinstance(doc, dict):
        return {'status': 'fail', 'ok': False, 'reasons': ['receipt_root_not_object'], 'total_reasons': 1}, 1
    reasons = [f'schema_missing:{k}' for k in ('receipt_hash', 'argv', 'artifacts', 'returncode', 'timed_out') if k not in doc]
    if not isinstance(doc.get('argv'), list) or not all(isinstance(x, str) for x in doc.get('argv', [])):
        reasons.append('argv_invalid')
    h = doc.get('receipt_hash')
    if not isinstance(h, str) or not HEX64.match(h):
        reasons.append('receipt_self_hash_invalid')
    elif receipt_self_hash(doc) != h:
        reasons.append('receipt_self_hash_mismatch')
    if doc.get('input_unchanged', True) is not True:
        reasons.append('input_unchanged_incorrect')
    before, after = doc.get('input_hashes_before'), doc.get('input_hashes_after')
    if isinstance(before, dict) and isinstance(after, dict) and before != after:
        reasons.append('input_hash_maps_differ')
    base, seen = rp.resolve().parent, set()
    for fld in ('artifacts', 'logs'):
        rows = doc.get(fld, [])
        if not isinstance(rows, list):
            reasons.append(fld + '_not_list'); continue
        for item in rows:
            key, pr = _verify_entry_noise_or_list(item, base); reasons.extend(pr)
            if key is not None and key not in seen:
                seen.add(key); reasons.extend(_verify_rel_path(*key, base))
    out = {'status': 'pass' if not reasons else 'fail', 'ok': not reasons, 'reasons': reasons[:40], 'total_reasons': len(reasons), 'receipt_path': str(rp)}; return (out, 0 if not reasons else 1)
def validate_archive_names(names) -> bool:
    if isinstance(names, (str, bytes, bytearray)):
        raise ToolInputError('archive names must be string sequence', 'archive_names_not_iter_err')
    items = list(names)
    if not items or len(items) > 200000:
        raise ToolInputError('archive member list empty or too large', 'archive_member_count')
    for name in items:
        bad = not isinstance(name, str) or not name or len(name) > 1024 or ('\x00' in name) or any((ord(c) < 32 for c in name)) or name.startswith(('/', '\\')) or (':' in name); parts = re.split('[/\\\\]', name) if isinstance(name, str) else ['..']; core = parts[:-1] if name and name.endswith(('/', '\\')) else parts
        if bad or '..' in core or '' in core:
            raise ToolInputError(f'unsafe archive member name: {str(name)[:100]}', 'unsafe_archive_member')
    return True
def parse_help_tokens(help_text) -> set:
    tokens = set()
    for m in re.finditer(r'(?<![A-Za-z0-9_:/\\])[-/]+[A-Za-z][A-Za-z0-9_-]{0,63}:?(?![A-Za-z0-9_])', help_text or ''):
        t = m.group(0).lower(); tokens.add(t)
        if t.endswith(':'):
            tokens.add(t[:-1])
    return tokens
def parse_help_switches(help_text):
    return parse_help_tokens(help_text)
def find_pid_switch_in_help(help_text) -> str:
    m = re.search(r'(?<![\w])[-/]+pid(?![\w])', help_text or '', flags=re.I)
    if not m:
        raise ToolInputError('help text has no PID switch matching /pid, -pid, or --pid', 'sieve_pid_switch_missing')
    return m.group(0).lower()
def build_sieve_args(help_text, target_pid, imp_rebuild=True, extra_allowed_options=()) -> list:
    if isinstance(target_pid, bool) or not isinstance(target_pid, int) or target_pid <= 4:
        raise ToolInputError('target_pid must be integer > 4', 'invalid_target_pid')
    items = [extra_allowed_options] if isinstance(extra_allowed_options, str) else list(extra_allowed_options); tokens, res = (parse_help_tokens(help_text or ''), [find_pid_switch_in_help(help_text or ''), str(int(target_pid))])
    if imp_rebuild:
        if '/imp' in tokens:
            res.append('/imp')
        elif '--imp' in tokens:
            res.append('--imp')
    for item in items:
        opt = item.strip().lower() if isinstance(item, str) else ''
        if opt not in ALLOWED_EXTRA:
            raise ToolInputError('disallowed pe-sieve switch refused before spawn: ' + str(item), 'disallowed_sieve_option')
        for spelling in ('/' + opt[1:], '--' + opt[1:], '-' + opt[1:]):
            if spelling in tokens:
                res.append(spelling); break
    return res
def select_out_switch(help_text):
    tokens = parse_help_tokens(help_text)
    for canonical in OUT_CANDIDATES:
        for form in (canonical, '-' + canonical[1:], '--' + canonical[1:]):
            if form in tokens:
                return form
    return None
def validate_bare_image_name(name: str) -> str:
    if not isinstance(name, str) or not name or name in ('.', '..') or len(name) > 260 or any(c in name for c in ('/', '\\', ':')) or ntpath.basename(name) != name:
        raise ToolInputError('expect-image-name must be a bare image filename', 'invalid_image_name')
    return name
def parse_tasklist_csv(text, target_pid):
    for row in csv.reader(io.StringIO(text or '')):
        if len(row) >= 2 and row[1].strip().strip('"').isdigit() and int(row[1].strip().strip('"')) == int(target_pid) and row[0].strip():
            return {'image_name': row[0].strip(), 'pid': int(target_pid)}
    return None
def k32():
    if os.name != 'nt':
        raise OSError('kernel32 is Windows-only')
    lib = ctypes.WinDLL('kernel32', use_last_error=True); lib.OpenProcess.argtypes, lib.OpenProcess.restype = ([ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p); lib.CloseHandle.argtypes, lib.CloseHandle.restype = ([ctypes.c_void_p], ctypes.c_int); lib.WaitForSingleObject.argtypes, lib.WaitForSingleObject.restype = ([ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32); return lib
def process_image_path_via_kernel32(pid):
    if os.name != 'nt' or not isinstance(pid, int) or pid <= 4:
        return None
    try:
        lib = k32(); lib.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]; lib.QueryFullProcessImageNameW.restype = ctypes.c_int; h = lib.OpenProcess(4096, 0, int(pid))
        if not h:
            return None
        try:
            buf, n = (ctypes.create_unicode_buffer(32768), ctypes.c_uint32(32768)); ok = lib.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)); return buf.value if ok else None
        finally:
            lib.CloseHandle(h)
    except OSError:
        return None
def heavy_owner_proven_dead(ldir) -> bool:
    ldir = Path(ldir); owner = None
    try:
        p = ldir / 'owner.json'
        if p.is_file() and p.stat().st_size <= 16384:
            obj = json.loads(p.read_text(encoding='utf-8')); owner = obj if isinstance(obj, dict) else None
    except (OSError, ValueError):
        owner = None
    pid = owner.get('pid') if isinstance(owner, dict) else None
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 and os.name == 'nt':
        lib = k32(); h = lib.OpenProcess(1048576, 0, int(pid))
        if not h:
            return True
        try:
            if lib.WaitForSingleObject(h, 0) == 0:
                return True
        finally:
            lib.CloseHandle(h)
    try:
        return (time.time() - ldir.stat().st_mtime) > 240.0
    except OSError:
        return False
@contextlib.contextmanager
def acquire_heavy_tool_lock(custom_lock_dir_path, label, timeout_s=180.0, poll_interval_s=1.5):
    ldir, token = (Path(custom_lock_dir_path), secrets.token_hex(6)); deadline = time.monotonic() + float(timeout_s); info = {'lock_dir': str(ldir), 'token': token, 'released': False, 'token_mismatch_on_release': False}; acquired = False
    while not acquired:
        try:
            os.mkdir(ldir)
            with open(ldir / 'owner.json', 'w', encoding='utf-8') as fh:
                json.dump({'pid': int(os.getpid()), 'started': time.time(), 'label': str(label), 'token': token}, fh)
            acquired = True
        except FileExistsError:
            try:
                stale = heavy_owner_proven_dead(ldir)
            except OSError:
                stale = False
            if stale:
                with contextlib.suppress(OSError):
                    os.unlink(ldir / 'owner.json')
                with contextlib.suppress(OSError):
                    os.rmdir(ldir)
                if not ldir.exists():
                    continue
            if time.monotonic() >= deadline:
                raise HeavyStepLockTimeout('heavy tool lock timeout after ' + str(timeout_s) + 's')
            time.sleep(min(float(poll_interval_s), max(0.05, deadline - time.monotonic())))
    try:
        yield info
    finally:
        try:
            cur = json.loads((ldir / 'owner.json').read_text(encoding='utf-8'))
            if isinstance(cur, dict) and cur.get('token') == token:
                with contextlib.suppress(OSError):
                    os.unlink(ldir / 'owner.json')
                with contextlib.suppress(OSError):
                    os.rmdir(ldir)
                info['released'] = True
            else:
                info['token_mismatch_on_release'] = True
        except FileNotFoundError:
            info['released'] = not ldir.exists()
        except (OSError, ValueError) as exc:
            info['release_error'] = type(exc).__name__
class _NoHeavyLock:
    def __enter__(self):
        return {'lock_dir': None, 'lock_acquired': False}
    def __exit__(self, exc_type, exc, tb):
        return False
def heavy_context(enabled, label):
    return acquire_heavy_tool_lock(HEAVY_LOCK_DIR, label) if enabled else _NoHeavyLock()
class _MemStatus(ctypes.Structure):
    _fields_ = [('dwLength', ctypes.c_uint32), ('dwMemoryLoad', ctypes.c_uint32), ('ullTotalPhys', ctypes.c_ulonglong), ('ullAvailPhys', ctypes.c_ulonglong),
                ('ullTotalPageFile', ctypes.c_ulonglong), ('ullAvailPageFile', ctypes.c_ulonglong), ('ullTotalVirtual', ctypes.c_ulonglong), ('ullAvailVirtual', ctypes.c_ulonglong),
                ('ullAvailExtendedVirtual', ctypes.c_ulonglong)]
def query_host_memory_status():
    lib = ctypes.WinDLL('kernel32', use_last_error=True); lib.GlobalMemoryStatusEx.argtypes, lib.GlobalMemoryStatusEx.restype = ([ctypes.POINTER(_MemStatus)], ctypes.c_int); st = _MemStatus(); st.dwLength = ctypes.sizeof(_MemStatus)
    if not lib.GlobalMemoryStatusEx(ctypes.byref(st)):
        raise OSError('GlobalMemoryStatusEx call failed')
    return {'avail_phys': int(st.ullAvailPhys), 'avail_pagefile': int(st.ullAvailPageFile)}
def host_memory_thresholds_match(avail_phys, avail_pagefile, min_phys=int(1.5 * 1024 ** 3), min_commit=int(2.2 * 1024 ** 3)):
    return avail_phys >= min_phys and avail_pagefile >= min_commit
def memory_capacity_ok(avail_phys, avail_pagefile):
    return host_memory_thresholds_match(avail_phys, avail_pagefile)
def wait_for_host_commit_ready(timeout_s=45.0, interval_s=3.0, probe_fn=None, sleeper=time.sleep):
    probe, deadline = probe_fn or query_host_memory_status, time.monotonic() + float(timeout_s)
    while True:
        try:
            snap = probe()
            if host_memory_thresholds_match(snap['avail_phys'], snap['avail_pagefile']):
                return True
        except (OSError, KeyError):
            return False
        if time.monotonic() >= deadline:
            return False
        sleeper(min(float(interval_s), max(0.01, deadline - time.monotonic())))
def requires_heavy_lock(launch_path, explicit_heavy=None, real_worker_flag=False):
    if explicit_heavy is not None:
        return bool(explicit_heavy)
    txt = str(launch_path or '').lower(); return txt.endswith('.exe') or bool(real_worker_flag)
def kill_spawned_pid_tree(proc, log_dir):
    pid_int, info = (int(proc.pid), {}); argv_task = ['taskkill', '/PID', str(int(pid_int)), '/T', '/F']; info['taskkill_argv'] = argv_task; Path(log_dir).mkdir(parents=True, exist_ok=True)
    try:
        with open(Path(log_dir) / 'taskkill.out.log', 'ab') as fo, open(Path(log_dir) / 'taskkill.err.log', 'ab') as fe:
            r = subprocess.run(argv_task, shell=False, stdin=subprocess.DEVNULL, stdout=fo, stderr=fe, timeout=20, creationflags=CREATE_NO_WINDOW)
        info['taskkill_returncode'] = r.returncode
    except Exception as exc:  # noqa: BLE001 - always run direct handle fallback
        info['taskkill_exception'] = type(exc).__name__
    if proc.poll() is None:
        with contextlib.suppress(OSError):
            proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=15)
    info['child_terminated'] = proc.poll() is not None; return info
def run_child_exact(argv, stdout_path, stderr_path, cwd, timeout_s, env=None, on_spawn=None):
    op, ep, wd = (Path(stdout_path), Path(stderr_path), Path(cwd).resolve()); op.parent.mkdir(parents=True, exist_ok=True); ep.parent.mkdir(parents=True, exist_ok=True); timed_out, kill_info, started = (False, {}, time.monotonic())
    with contextlib.ExitStack() as stack:
        ofh, efh = stack.enter_context(open(op, 'wb')), stack.enter_context(open(ep, 'wb'))
        try:
            proc = subprocess.Popen([str(a) for a in argv], shell=False, stdin=subprocess.DEVNULL, stdout=ofh, stderr=efh, cwd=str(wd),
                                    env=dict(os.environ) if env is None else dict(env), creationflags=CREATE_NO_WINDOW)
        except OSError as exc:
            raise ToolInputError('child spawn failed: ' + str(exc), 'child_spawn_failed') from exc
        pid = int(proc.pid)
        if on_spawn:
            on_spawn(pid)
        try:
            proc.wait(timeout=float(timeout_s))
        except subprocess.TimeoutExpired:
            timed_out, kill_info = True, kill_spawned_pid_tree(proc, ep.parent)
        finally:
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.kill()
            if proc.returncode is None:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=10)
    return {'pid': pid, 'returncode': proc.returncode, 'timed_out': timed_out, 'elapsed_ms': int((time.monotonic() - started) * 1000),
            'kill_info': kill_info, 'child_completed': proc.poll() is not None}
def run_child_part_logs(argv, stdout_final, stderr_final, cwd, timeout_s, env=None, on_spawn=None):
    fo, fe = (Path(stdout_final), Path(stderr_final)); info = run_child_exact(argv, str(fo) + '.part', str(fe) + '.part', cwd, timeout_s, env=env, on_spawn=on_spawn); go = Path(str(fo) + '.partial') if info['timed_out'] else fo; ge = Path(str(fe) + '.partial') if info['timed_out'] else fe; os.replace(str(fo) + '.part', go); os.replace(str(fe) + '.part', ge); info.update({'stdout_file': str(go), 'stderr_file': str(ge)})
    return info
def probe_target_identity(pid, work_dir):
    work_dir = Path(work_dir); work_dir.mkdir(parents=True, exist_ok=True); tl = Path(os.environ.get('SystemRoot', 'C:\\Windows')) / 'System32' / 'tasklist.exe'; exe = str(tl) if tl.is_file() else 'tasklist.exe'; argv = [exe, '/FI', 'PID eq ' + str(int(pid)), '/FO', 'CSV', '/NH']; info = run_child_part_logs(argv, work_dir / 'tasklist_stdout.log', work_dir / 'tasklist_stderr.bin', work_dir, 10.0)
    with open(info['stdout_file'], 'rb') as fh:
        raw = fh.read(2 * 1024 * 1024)
    found = parse_tasklist_csv(decode_child_text(raw), pid); return {'tasklist_found': bool(found), 'tasklist_image_name': found['image_name'] if found else None, 'image_full_path': process_image_path_via_kernel32(pid), 'probe_argv': argv, 'probe_returncode': info['returncode'], 'probe_logs': [info['stdout_file'], info['stderr_file']]}
# ---- PE + IAT verification ----
def verify_pe_iat(path, layout='auto') -> dict:
    if layout not in ('auto', 'file', 'virtual'):
        raise ToolInputError('layout must be auto, file, or virtual', 'layout_invalid')
    p = Path(path)
    if not p.is_file():
        raise ToolInputError('PE path is not a file: ' + str(p), 'pe_input_missing')
    sz = p.stat().st_size
    if sz > MAX_PE_BYTES:
        raise ToolInputError('PE file exceeds 128 MiB verification cap', 'pe_exceeds_128mib')
    with open(p, 'rb') as fh:
        buf = fh.read(MAX_PE_BYTES)
    res = parse_pe_bytes(buf, layout); res['path'] = str(p); return res
def parse_pe_bytes(data, layout='auto') -> dict:
    if layout not in ('auto', 'file', 'virtual'):
        raise ToolInputError('layout must be auto, file, or virtual', 'layout_invalid')
    res = {'size': len(data), 'layout_requested': layout, 'layout_used': None, 'machine': None, 'machine_hex': None, 'pe_kind': None,
           'num_sections': 0, 'oep_rva': 0, 'oep_in_exec_section': False, 'pe_struct_ok': False, 'imports_present': False,
           'import_table_state': 'unevaluated', 'imports_verified_bool': False, 'dll_count': 0, 'total_thunk_slots': 0, 'named_imports': 0,
           'ordinal_imports': 0, 'dlls': {}, 'errors': [], 'import_errors': [], 'terminator_seen': False}
    if len(data) > MAX_PE_BYTES:
        raise ToolInputError('input buffer above 128 MiB', 'pe_exceeds_128mib')
    try:
        meta = _pe_hdr_info(data, res)
        if meta is None or not res['pe_struct_ok']:
            return res
        if meta['imp_rva'] == 0:
            mode = layout if layout != 'auto' else 'file'; res.update({'layout_used': mode, 'import_table_state': 'absent_directory', 'import_errors': ['import_directory_absent']}); res['errors'] = list(res['errors']) + ['import_directory_absent']; return res
        modes = [layout] if layout != 'auto' else ['file', 'virtual']; cands = [_import_candidate(data, meta, m) for m in modes]; cands.sort(key=lambda c: (len(c['import_errors']), -c['dll_count'], -(c['named_imports'] + c['ordinal_imports']))); best = cands[0]; res['layout_used'] = best['layout_mode']; res['layout_candidates'] = {c['layout_mode']: {'errors': len(c['import_errors']), 'dlls': c['dll_count']} for c in cands}
        for key in ('imports_present', 'import_table_state', 'imports_verified_bool', 'dll_count', 'total_thunk_slots', 'named_imports', 'ordinal_imports', 'dlls', 'import_errors', 'terminator_seen'):
            res[key] = best[key]
        res['errors'] = list(res['errors']) + list(best['import_errors'])
    except struct.error:
        res['pe_struct_ok'], res['imports_verified_bool'] = (False, False); res['errors'] = res['errors'] + ['struct_error_guard_triggered']
    res['errors'] = list(res['errors'] or res['import_errors']); return res
def _pe_hdr_info(data, res):
    n = len(data)
    if n < 64 or data[:2] != b'MZ':
        res['errors'] = ['missing_mz']; return None
    e = struct.unpack_from('<I', data, 0x3C)[0]
    if e < 0x40 or e + 24 > n or data[e:e + 4] != b'PE\0\0':
        res['errors'] = ['invalid_e_lfanew_or_pe_signature']; return None
    coff, machine = (e + 4, struct.unpack_from('<H', data, e + 4)[0]); nsec = struct.unpack_from('<H', data, coff + 2)[0]; osz = struct.unpack_from('<H', data, coff + 16)[0]; opt, errs = (coff + 20, []); res.update({'machine': machine, 'machine_hex': hex(machine), 'num_sections': nsec})
    if machine not in (0x8664, 0x14C):
        errs.append('machine_not_x86_or_x64:' + hex(machine))
    if nsec < 1 or nsec > 256:
        errs.append('num_sections_invalid:' + str(nsec))
    if osz < 112 or opt + osz > n:
        res['errors'] = errs + ['optional_header_size_or_bounds']; return None
    magic = struct.unpack_from('<H', data, opt)[0]
    if magic not in (0x10B, 0x20B):
        res['errors'] = errs + ['optional_header_magic:' + hex(magic)]; return None
    res['pe_kind'] = 'PE32+' if magic == 0x20B else 'PE32'
    if (magic == 0x20B and machine != 0x8664) or (magic == 0x10B and machine != 0x14C):
        errs.append('machine_magic_mismatch')
    oep = struct.unpack_from('<I', data, opt + 16)[0]; res['oep_rva'] = oep; dd = opt + (112 if magic == 523 else 96); imp_rva, imp_sz = (0, 0)
    if dd + 16 > opt + osz or dd + 16 > n:
        errs.append('import_dir_oob_optional')
    else:
        imp_rva, imp_sz = struct.unpack_from('<II', data, dd + 8)
    hdr_sz = struct.unpack_from('<I', data, opt + 60)[0] if opt + 64 <= n else 0; so = opt + osz; secs = []
    if so + nsec * 40 > n:
        errs.append('section_headers_oob')
    else:
        for i in range(nsec):
            q = so + i * 40; vs, va, rs, rp = struct.unpack_from('<IIII', data, q + 8); ch = struct.unpack_from('<I', data, q + 36)[0]
            if rp + rs > n:
                errs.append(f'section_raw_ptr_size_oob:{i}')
            secs.append((va, max(vs, rs, 1), rp, rs, ch))
    res['oep_in_exec_section'] = bool(oep and any((va <= oep < va + span and ch & (536870912 | 32) for va, span, _r, _s, ch in secs))); res['pe_struct_ok'] = not errs; res['errors'] = errs; return {'magic': magic, 'imp_rva': imp_rva, 'imp_size': imp_sz, 'sections': secs, 'hdr_span': max(hdr_sz, 1024)}
def _make_lookup(total, mode, secs, hdr_span):
    min_va = min((s[0] for s in secs), default=0x10000)
    def lkp(rva, need=2):
        if rva < 0 or rva > 0xFFFFFFFF or need < 0:
            return []
        offs = []
        for va, span, rp, rs, _ch in secs:
            if va <= rva < va + max(span, rs, 1):
                if mode == 'file':
                    offs = [rp + (rva - va)]
                else:
                    offs = [rva] if rp == 0 else [rva, rp + (rva - va)]
                break
        else:
            offs = [rva] if rva < max(hdr_span, min_va) else []
        return [o for o in dict.fromkeys(offs) if 0 <= o and o + need <= total]
    return lkp
def _ascii_cstr(data, off, cap):
    if off < 0 or off >= len(data):
        return None
    end_lim = min(len(data), off + cap + 1); z = data.find(b'\x00', off, end_lim); chunk = data[off:z] if z >= 0 else b''
    if not (1 <= len(chunk) <= cap) or any(b < 32 or b > 126 for b in chunk):
        return None
    return chunk.decode('ascii')
def _thunk_walk(data, lkp, th_rva, width):
    fmt, oflag, msk = ('<Q', 9223372036854775808, 2147483647) if width == 8 else ('<I', 2147483648, 2147483647); named, ordinal, slots, errs = (0, 0, 0, [])
    for j in range(100000):
        offs = lkp(th_rva + j * width, width)
        if not offs:
            errs.append('thunk_entry_rva_unmapped'); return (named, ordinal, slots, False, True, errs)
        v = struct.unpack_from(fmt, data, offs[0])[0]
        if v == 0:
            return named, ordinal, slots, True, False, errs
        slots += 1
        if v & oflag:
            ordinal += 1
        else:
            rp_rva = val_name_rva(v, width, msk); sym = next((s for o in lkp(rp_rva, 2) for s in [_ascii_cstr(data, o + 2, 512)] if s is not None), None)
            if sym is None:
                errs.append('import_hint_name_body_invalid'); return (named, ordinal, slots, False, True, errs)
            named += 1
    errs.append('thunk_nonzero_exceeded_100000'); return (named, ordinal, slots, False, True, errs)
def val_name_rva(val, width, _mask):
    return val & (0x7FFFFFFF if width == 4 else 0xFFFFFFFF)
def _import_candidate(data, meta, mode):
    lkp, width, dl, ie = (_make_lookup(len(data), mode, meta['sections'], meta['hdr_span']), 8 if meta['magic'] == 523 else 4, {}, []); ntot = ottot = stot = 0; term, dcount = (False, 0)
    for i in range(2048):
        doff = next(iter(lkp(meta['imp_rva'] + i * 20, 20)), None)
        if doff is None:
            ie.append('import_descriptor_unmapped'); break
        oft, tds, fwd, nrva, ft = struct.unpack_from('<IIIII', data, doff)
        if oft == tds == fwd == nrva == ft == 0:
            term = True; break
        nd = next((s for o in lkp(nrva, 1) for s in [_ascii_cstr(data, o, 260)] if s and s.lower().endswith('.dll')), None); trva = oft if oft else ft
        if not nd or trva == 0:
            ie.append('dll_name_or_thunk_invalid_at:' + str(i)); break
        nt, ot, ct, terminated, fatal, terrs = _thunk_walk(data, lkp, trva, width); dl[nd] = dl.get(nd, 0) + ct; ntot, ottot, stot, dcount = (ntot + nt, ottot + ot, stot + ct, dcount + 1); ie.extend(terrs)
        if not terminated or fatal:
            break
    empty_ok = not dl and term and (not ie) and (meta['imp_size'] >= 20); pop_ok = bool(dl) and bool(stot) and term and (not ie); state = 'populated' if pop_ok else 'explicit_empty' if empty_ok else 'present_unverified' if dl or meta['imp_size'] else 'absent'
    return {'layout_mode': mode, 'dlls': dl, 'dll_count': len(dl), 'named_imports': ntot, 'ordinal_imports': ottot, 'total_thunk_slots': stot,
            'imports_present': bool(dl) or meta['imp_size'] > 0, 'import_table_state': state, 'imports_verified_bool': bool(pop_ok or empty_ok),
            'import_errors': ie[:200], 'terminator_seen': term}
# ---- Official downloads and archive safety ----
def valid_dl_url(url) -> bool:
    u = urllib.parse.urlsplit(str(url)); return not u.username and (not u.password) and (u.scheme == 'https') and (u.port in (None, 443)) and ((u.hostname or '').lower() in DL_HOSTS)
def validate_download_url(url):
    if not valid_dl_url(url):
        raise ToolInputError('download URL rejected by scheme/host allowlist: ' + str(url)[:160], 'download_url_forbidden')
def _expected_publisher_sha(publisher_digest):
    if publisher_digest is None or publisher_digest == '':
        return None
    text = str(publisher_digest).strip().lower(); text = text[7:] if text.startswith('sha256:') else text
    if not re.fullmatch(r'[0-9a-f]{64}', text):
        raise ToolInputError('publisher digest must be 64 hex chars or sha256:hex', 'publisher_digest_invalid')
    return text
def download_to_part(url, part_path, max_bytes, expected_size=None, expected_sha256=None, publisher_digest=None, timeout=180):
    validate_download_url(url); part = Path(part_path); pub_hex = _expected_publisher_sha(publisher_digest); want_sha = expected_sha256.lower() if expected_sha256 else pub_hex
    if pub_hex and expected_sha256 and pub_hex != expected_sha256.lower():
        raise ToolInputError('publisher digest disagrees with pinned expected SHA256', 'publisher_digest_conflict')
    part.parent.mkdir(parents=True, exist_ok=True)
    if part.exists():
        part.unlink()
    used, sha_sum = 0, hashlib.sha256()
    try:
        req = urllib.request.Request(str(url), headers={'User-Agent': 'ReDumpRebuild/1.0'})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            final_url = resp.geturl(); validate_download_url(final_url); clen = resp.headers.get('Content-Length')
            if clen is not None:
                ok_digits = str(clen).isdigit(); dvalue = int(clen) if ok_digits else -1
                if dvalue < 0 or dvalue > max_bytes or (expected_size is not None and dvalue != int(expected_size)):
                    raise ToolInputError('HTTP Content-Length outside declared bounds', 'download_content_length_rejected')
            with open(part, 'wb') as fh:
                while True:
                    room = min(DL_CHUNK, max_bytes + 1 - used); block = resp.read(room)
                    if not block:
                        break
                    used += len(block)
                    if used > max_bytes or (expected_size is not None and used > int(expected_size)):
                        raise ToolInputError('download exceeded byte limit while streaming', 'download_bytes_over_cap')
                    fh.write(block); sha_sum.update(block)
        digest = sha_sum.hexdigest()
        if expected_size is not None and used != int(expected_size):
            raise ToolInputError(f'streamed size {used} != {expected_size}', 'download_size_mismatch')
        if want_sha and digest != want_sha:
            raise ToolInputError('sha256 mismatch on download', 'download_sha256_mismatch')
        disk_size, disk_sha = file_size_and_sha(part)
        if (disk_size, disk_sha) != (used, digest):
            raise ToolInputError('post-write .part disk verification mismatch', 'download_disk_verify_failed')
    except BaseException:
        part.unlink(missing_ok=True); raise
    return {'url': str(url), 'final_url': final_url, 'bytes': used, 'sha256': digest, 'part_path': str(part), 'publisher_digest': publisher_digest}
def system_tar_exe() -> str:
    p = Path(os.environ.get('SystemRoot', 'C:\\Windows')) / 'System32' / 'tar.exe'; found = str(p.resolve()) if p.is_file() else shutil.which('tar.exe') or shutil.which('tar')
    if not found:
        raise ToolInputError('Windows tar.exe not found', 'tar_missing')
    return str(Path(found).resolve())
def verify_extracted_tree_bounds(root_dir):
    root, stack = (Path(root_dir).resolve(), [Path(root_dir).resolve()]); count_f, count_d, total = (0, 0, 0)
    while stack:
        with os.scandir(stack.pop()) as it:
            for e in it:
                st = e.stat(follow_symlinks=False)
                if e.is_symlink() or (int(getattr(st, 'st_file_attributes', 0)) & 0x400):
                    raise ToolInputError('reparse or symlink entry in extracted tree', 'extract_symlink_refused')
                p = Path(e.path)
                if not p.resolve().is_relative_to(root):
                    raise ToolInputError('extracted path escapes target root', 'path_escape')
                if e.is_dir(follow_symlinks=False):
                    count_d += 1; stack.append(p)
                elif e.is_file(follow_symlinks=False):
                    count_f, total = count_f + 1, total + int(st.st_size)
                    if count_f > 5000 or total > 300 * 1024 * 1024:
                        raise ToolInputError('extracted files >5000 or bytes >300MB', 'extracted_bounds_exceeded')
    return {'extracted_files': count_f, 'extracted_dirs': count_d, 'extracted_bytes': total}
def remove_own_extract_dir(tmp_dir, cache_root):
    td, cr = Path(tmp_dir), Path(cache_root).resolve()
    if td.exists() and not td.is_symlink() and td.parent.resolve() == cr and td.name.startswith('extract_scylla_'):
        shutil.rmtree(td)
def _install_moved_scylla_tree(tmp_dir, cache_root):
    dest, backup = (Path(cache_root) / 'scylla', Path(cache_root) / ('scylla_old_' + secrets.token_hex(4))); had_old = dest.exists()
    try:
        if had_old:
            os.rename(dest, backup)
        os.rename(tmp_dir, dest)
    except OSError as exc:
        if had_old and not dest.exists() and backup.exists():
            os.rename(backup, dest)
        raise ToolInputError('atomic rename moving Scylla tree failed: ' + str(exc), 'scylla_move_failed') from exc
    if had_old and backup.exists():
        shutil.rmtree(backup)
    return str(dest.resolve())
def fallback_rar_extractors_present():
    return [s for s in (r'C:\Program Files\7-Zip\7z.exe', r'C:\Program Files\WinRAR\UnRAR.exe') if Path(s).is_file()]
def extract_scylla_rar(archive_path, cache_root, log_dir):
    cache, logs = (Path(cache_root).resolve(), Path(log_dir)); tar_bin = system_tar_exe(); list_r = run_child_part_logs([tar_bin, '-tf', str(archive_path)], logs / 'scylla_list.out.log', logs / 'scylla_list.err.log', cache, 30.0); list_err = read_text_capped(list_r['stderr_file'], 2 * 1024 * 1024)
    out = {'tar_exe': tar_bin, 'tar_list_argv': [tar_bin, '-tf', str(archive_path)], 'tar_list_returncode': list_r['returncode'],
           'tar_list_timed_out': list_r['timed_out'], 'tar_list_stderr': list_err, 'tar_extract_stdout_file': None,
           'tar_list_stdout_file': list_r['stdout_file'], 'tar_list_stderr_file': list_r['stderr_file'], 'member_list_safe': False}
    if list_r['returncode'] != 0 or list_r['timed_out']:
        out.update({'extraction_status': 'unproven_partial', 'unproven_reason': 'tar_list_failed', 'exact_extract_stderr': list_err}); return out
    raw_list = Path(list_r['stdout_file']).read_bytes().decode('utf-8', errors='replace'); names = [ln.rstrip('\r') for ln in raw_list.splitlines() if ln.rstrip('\r').strip()]; non_dirs = [n for n in names if not n.endswith(('/', '\\'))]
    if not names or len(names) > 20000 or len(non_dirs) > 5000:
        out.update({'extraction_status': 'unproven_partial', 'unproven_reason': 'member_count_limit_or_empty', 'raw_member_lines': len(names)}); return out
    validate_archive_names(names); out.update({'member_list_safe': True, 'member_count': len(names), 'non_dir_member_count': len(non_dirs), 'sample_member_names': names[:25]}); tmp = cache / ('extract_scylla_' + secrets.token_hex(4)); tmp.mkdir(); extract_invoke = [tar_bin, '-xf', str(archive_path), '-C', str(tmp)]
    try:
        ex_r = run_child_part_logs(extract_invoke, logs / 'scylla_extract.out.log', logs / 'scylla_extract.err.log', cache, 90.0); ex_err = read_text_capped(ex_r['stderr_file'], 4 * 1024 * 1024); out.update({'tar_extract_argv': extract_invoke, 'tar_extract_returncode': ex_r['returncode'], 'tar_extract_timed_out': ex_r['timed_out'], 'exact_extract_stderr': ex_err, 'tar_extract_stdout_file': ex_r['stdout_file'], 'tar_extract_stderr_file': ex_r['stderr_file']})
        if ex_r['returncode'] != 0 or ex_r['timed_out']:
            out['extraction_status'], out['unproven_reason'] = ('unproven_partial', 'tar_extract_failed_or_timeout'); remove_own_extract_dir(tmp, cache); return out
        try:
            out['tree_bounds'] = verify_extracted_tree_bounds(tmp)
        except ToolInputError as b_exc:
            out['extraction_status'], out['unproven_reason'], out['bounds_error'] = ('unproven_partial', 'tree_bounds_rejected', str(b_exc)); remove_own_extract_dir(tmp, cache); return out
        moved = _install_moved_scylla_tree(tmp, cache); out.update({'extraction_status': 'proven', 'scylla_dir': moved, 'exact_extract_stderr': ex_err}); return out
    except BaseException as exc:
        remove_own_extract_dir(tmp, cache); raise
def walk_exe_files(base_dir, cap=5000):
    stack, found, seen = [Path(base_dir)], [], 0
    while stack and seen < cap:
        with os.scandir(stack.pop()) as it:
            for e in it:
                seen += 1
                if seen > cap:
                    break
                p = Path(e.path)
                if e.is_dir(follow_symlinks=False):
                    stack.append(p)
                elif e.is_file(follow_symlinks=False) and p.name.lower().endswith('.exe'):
                    found.append(p.resolve())
    found.sort(key=lambda p: (p.name.lower() != 'scylla_x64.exe', len(p.parts), p.name.lower())); return found
def read_scylla_bundled_docs(scylla_dir, limit_files=16):
    found, stack, seen = [], [Path(scylla_dir)], 0
    while stack and seen < 1000:
        with os.scandir(stack.pop()) as it:
            for e in it:
                seen += 1; p = Path(e.path)
                if e.is_dir(follow_symlinks=False):
                    stack.append(p)
                elif e.is_file(follow_symlinks=False):
                    nm = e.name.lower()
                    if ('readme' in nm or nm.endswith(('.txt', '.md'))) and e.stat(follow_symlinks=False).st_size < 200 * 1024:
                        found.append(p)
    texts, names = [], []
    for p in sorted(set(found))[:limit_files]:
        with open(p, 'rb') as fh:
            texts.append(decode_child_text(fh.read(199 * 1024)))
        names.append(str(p))
    return texts, names
def probe_scylla_capabilities(scylla_dir, probe_dir):
    bundled_text, bundled_names = read_scylla_bundled_docs(scylla_dir) if scylla_dir else ([], []); up_part = Path(probe_dir) / 'upstream_readme.part'; up_path, up_status, up_error = (Path(probe_dir) / 'upstream_readme.md', 'not_fetched', None)
    try:
        download_to_part(SCYLLA_README_URL, up_part, 2 * 1024 * 1024, timeout=30); os.replace(up_part, up_path); up_status = 'downloaded_and_saving_to_probe'
    except Exception as exc:  # noqa: BLE001 - network failure recorded without crashing install
        up_status, up_error = 'fetch_failed', f'{type(exc).__name__}: {str(exc)[:300]}'
    pieces = list(bundled_text)
    if up_path.exists():
        pieces.append(read_text_capped(up_path, 2 * 1024 * 1024 - 16))
    merged = '\n'.join(pieces); mlist = merged.splitlines(); notes = [s.strip()[:260] for s in mlist if 'command line' in s.lower() or 'cmdline' in s.lower()][:12]; dash_tokens = sorted(set((m.group(0) for m in re.finditer('(?<!\\w)--?[A-Za-z][A-Za-z0-9-]{1,30}(?!\\w)', merged))))[:100]
    return {'bundled_docs_read': bundled_names, 'bundled_docs_under_200kb': True, 'upstream_readme_status': up_status,
            'upstream_readme_error': up_error, 'upstream_readme_path': str(up_path) if up_path.exists() else None,
            'upstream_readme_sha256': (hash_file(up_path) if up_path.exists() else None),
            'cli_switch_tokens_in_docs': dash_tokens, 'documentation_command_line_lines': notes,
            'scylla_gui_launched': False, 'capture_initiated_by_this_wrapper': False}
def run_parts_maybe_heavy(argv, out_final, err_final, cwd, timeout_s, label, use_heavy, ready_timeout=45.0):
    op, ep = (Path(out_final), Path(err_final)); op.parent.mkdir(parents=True, exist_ok=True); pp_out, pp_err = (Path(str(op) + '.part'), Path(str(ep) + '.part'))
    try:
        with heavy_context(use_heavy, label) as lock_info:
            ldir = Path(lock_info['lock_dir']) if lock_info.get('lock_dir') else None
            if use_heavy and not wait_for_host_commit_ready(ready_timeout, 3.0):
                return {'deferred_reason': 'host_commit_pressure_deferred_run', 'returncode': None, 'timed_out': False, 'ran': False,
                        'heavy_used': use_heavy}, None, None
            def touch_payload(_child_pid):
                if ldir is not None and ldir.exists():
                    with contextlib.suppress(OSError):
                        os.utime(ldir, None)
            raw = run_child_exact(argv, pp_out, pp_err, cwd, timeout_s, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'), on_spawn=touch_payload)
            if ldir is not None:
                with contextlib.suppress(OSError):
                    os.utime(ldir, None)
    except HeavyStepLockTimeout:
        return {'deferred_reason': 'heavy_tool_lock_timeout', 'returncode': None, 'timed_out': False, 'ran': False, 'heavy_used': use_heavy}, None, None
    fout = Path(str(op) + '.partial') if raw['timed_out'] else op; ferr = Path(str(ep) + '.partial') if raw['timed_out'] else ep; os.replace(pp_out, fout); os.replace(pp_err, ferr); raw.update({'deferred_reason': None, 'ran': True, 'heavy_used': use_heavy, 'stdout_file': str(fout), 'stderr_file': str(ferr)}); return (raw, str(fout), str(ferr))
def probe_sieve_help_real(exe_path: Path, cache_root: Path, probe_dir: Path):
    texts, runs_meta, files_ref = [], [], []
    for tag, flag in (('help_dash', '--help'), ('help_slash', '/help')):
        cwd = ensure_under_root(probe_dir / ('empty_cwd_' + tag + '_' + secrets.token_hex(3)), cache_root); cwd.mkdir(); pre_count = len(list(cwd.iterdir())); out_t, err_t = (probe_dir / ('pe_sieve_' + tag + '_stdout.log'), probe_dir / ('pe_sieve_' + tag + '_stderr.log')); raw, fout, ferr = run_parts_maybe_heavy([str(exe_path), flag], out_t, err_t, cwd, 10.0, 'pe-sieve-help', True); texts.append(f"=== {flag} returncode={raw['returncode']} ===\n")
        for p in (fout, ferr):
            if p and Path(p).stat().st_size < 4 * 1024 * 1024:
                texts.append(read_text_capped(p)); files_ref.append(p)
        runs_meta.append({'flag': flag, 'argv': [str(exe_path), flag], 'returncode': raw['returncode'], 'timed_out': raw['timed_out'],
                          'deferred_reason': raw['deferred_reason'], 'cwd_initially_empty': pre_count == 0 and cwd.exists(),
                          'cwd_entries_after': len(list(cwd.iterdir()))})
    combined = '\n'.join(texts); return (combined, runs_meta, files_ref)
def install_pe_sieve(cache_dir, refresh_install=False):
    cache = ensure_safe_out_root(cache_dir); bin_dir, probe_dir = (ensure_under_root(cache / 'bin', cache), ensure_under_root(cache / 'probe', cache)); bin_dir.mkdir(parents=True, exist_ok=True); probe_dir.mkdir(parents=True, exist_ok=True); exe = bin_dir / 'pe-sieve64.exe'; action = 'downloaded'
    if exe.exists():
        esz, esha = file_size_and_sha(exe)
        if esz == PESIEVE_SIZE and esha == PESIEVE_SHA:
            action = 'already_present_with_exact_pinned_sha'
        elif not refresh_install:
            raise ToolInputError('pre-existing pe-sieve64.exe hash/size wrong; pass --refresh-install to replace', 'pe_sieve_preexisting_wrong_sha')
    if action == 'downloaded':
        part = cache / 'pe-sieve64.download.part'; download_to_part(PESIEVE_URL, part, 32 * 1024 * 1024, PESIEVE_SIZE, PESIEVE_SHA); os.replace(part, exe); action = 'refreshed_verified_mirror_exchange' if refresh_install else 'downloaded_verified_atomic_move'
    final_sz, final_sha = file_size_and_sha(exe); help_text, probes, saved_logs = probe_sieve_help_real(exe, cache, probe_dir); tokens = sorted(parse_help_tokens(help_text)); help_file = atomic_write_bytes(probe_dir / 'sieve_help.txt', help_text.encode('utf-8')); tokens_file = atomic_json(probe_dir / 'sieve_switches.json', {'tokens': tokens, 'count': len(tokens)}); pid_switch = find_pid_switch_optional(help_text); reasons = []
    if pid_switch is None:
        reasons.append('pid_switch_not_found_in_real_help')
    if final_sha != PESIEVE_SHA or final_sz != PESIEVE_SIZE:
        reasons.append('binary_hash_or_size_not_equal_pinned')
    if any(p['timed_out'] or p['deferred_reason'] for p in probes):
        reasons.append('help_probe_timed_out_or_deferred')
    ok = not reasons
    detail = {'tool': 'pe-sieve', 'url': PESIEVE_URL, 'expected_sha256': PESIEVE_SHA, 'expected_size': PESIEVE_SIZE, 'binary_sha256': final_sha, 'binary_size': final_sz, 'action': action, 'saved_help_text_file': str(help_file), 'help_byte_count': help_file.stat().st_size, 'switch_set_count': len(tokens), 'pid_switch': pid_switch, 'switches': tokens, 'probes': probes, 'exitcode_interpretation_from_help_lines': [ln.strip() for ln in help_text.splitlines() if 'exit' in ln.lower()][:8]}
    full_file = atomic_json(probe_dir / 'pe_sieve_full.json', detail); receipt_logs = [file_artifact_entry(p, cache) for p in saved_logs if p and Path(p).exists()]
    rec = {'tool': 'ReDumpRebuild', 'action': 'install:pe-sieve', 'created_utc': datetime.now(timezone.utc).isoformat(), 'argv': probes[0]['argv'], 'binary_sha': final_sha, 'returncode': probes[0]['returncode'], 'timed_out': any((p['timed_out'] for p in probes)), 'input_unchanged': True, 'status': 'pass' if ok else 'fail', 'ok': ok, 'validation_level': 'offline_fake_harness_validated', 'reasons': reasons, 'artifacts': [file_artifact_entry(exe, cache), file_artifact_entry(help_file, cache), file_artifact_entry(tokens_file, cache), file_artifact_entry(full_file, cache)], 'logs': receipt_logs}
    rp = write_final_receipt(cache, rec, cache)
    summary = {'status': rec['status'], 'ok': ok, 'tool': 'pe-sieve', 'installed_path': str(exe), 'binary_sha256': final_sha, 'binary_size': final_sz, 'action': action, 'probes': probes, 'pid_switch': pid_switch, 'imp_token_in_help': '/imp' in tokens or '--imp' in tokens, 'switch_count': len(tokens), 'sieve_help_file': str(help_file), 'reasons': reasons, 'receipt_path': str(rp), 'receipt_hash': rec['receipt_hash'], 'validation_level': rec['validation_level']}
    return (0 if ok else 1), summary
def find_pid_switch_optional(text):
    try:
        return find_pid_switch_in_help(text)
    except ToolInputError:
        return None
def install_scylla(cache_dir, refresh_install=False):
    cache = ensure_safe_out_root(cache_dir); dl_dir, p_dir = (ensure_under_root(cache / 'downloads', cache), ensure_under_root(cache / 'probe', cache)); dl_dir.mkdir(parents=True, exist_ok=True); p_dir.mkdir(parents=True, exist_ok=True); archive = dl_dir / 'Scylla_v0.9.8.rar'; action = 'downloaded_official_scylla_rar'
    if archive.exists() and archive.stat().st_size == SCYLLA_SIZE and not refresh_install:
        action = 'existing_archive_size_checked_sha_computed'
    else:
        archive.unlink(missing_ok=True); part = dl_dir / (archive.name + '.part'); download_to_part(SCYLLA_URL, part, 64 * 1024 * 1024, SCYLLA_SIZE); os.replace(part, archive)
    arc_size, arc_sha = file_size_and_sha(archive); tar_log_dir = p_dir / 'scylla_tar_logs'; extracted = extract_scylla_rar(archive, cache, tar_log_dir); dig_dir = Path(extracted['scylla_dir']) if extracted.get('scylla_dir') else cache / 'scylla' if (cache / 'scylla').is_dir() else None; exes = walk_exe_files(dig_dir) if dig_dir and dig_dir.is_dir() else []
    if dig_dir and dig_dir.is_dir():
        caps = probe_scylla_capabilities(dig_dir, p_dir)
    else:
        caps = {'scylla_gui_launched': False, 'cli_doc_note': 'no extracted tree available for bundled doc scan', 'capture_initiated_by_this_wrapper': False}
    proven = extracted['extraction_status'] == 'proven'; label_truth = 'proven' if proven else 'unproven_partial'; seriously_ok = proven and bool(exes) and (arc_size == SCYLLA_SIZE); reasons = [] if seriously_ok else [extracted.get('unproven_reason', 'scylla_binary_or_archive_not_verified')]; fallback_set = fallback_rar_extractors_present()
    full_json = {'tool': 'scylla', 'url': SCYLLA_URL, 'archive_sha256': arc_sha, 'archive_size': arc_size, 'expected_size': SCYLLA_SIZE, 'install_action': action, 'publisher_digest': None, 'member_list_safe': extracted['member_list_safe'], 'member_count': extracted.get('member_count'), 'extraction_status': label_truth, 'rar_extraction_result': label_truth, 'extraction_truth': label_truth, 'unrarless_rar_archive_verified_present': archive.is_file() and arc_size == SCYLLA_SIZE, 'fallback_non_gui_rar_tools_present_on_host': fallback_set, 'tar_list_returncode': extracted['tar_list_returncode'], 'tar_extract_returncode': extracted.get('tar_extract_returncode'), 'tar_list_stderr_full': extracted.get('tar_list_stderr'), 'tar_extract_stderr_full_exact': extracted.get('exact_extract_stderr', ''), 'tar_extract_stderr_exact': extracted.get('exact_extract_stderr', ''), 'unproven_reason': extracted.get('unproven_reason'), 'members_sample': extracted.get('sample_member_names'), 'tree_bounds': extracted.get('tree_bounds'), 'scylla_binary_files': [str(p) for p in exes], 'scylla_x64_present': any((p.name.lower() == 'scylla_x64.exe' for p in exes)), 'companion_dlls_kept_with_binary_directory': (str(dig_dir) if dig_dir else None), 'headless_probe_summary': caps, 'command_line_flags_doc_tokens': caps.get('cli_switch_tokens_in_docs'), 'provenance_of_external_intake': 'untrusted_external_dump_files', 'capture_initiated_by_this_wrapper': False, 'scylla_binary_launched': False, 'scylla_gui_launched': False}
    full_path = atomic_json(p_dir / 'scylla_install_truth_full.json', full_json); main_artifacts = [archive, full_path] + ([exes[0]] if exes else []); logs = []
    for nm in ('scylla_list.out.log', 'scylla_list.err.log', 'scylla_extract.out.log', 'scylla_extract.err.log'):
        lp = tar_log_dir / nm
        if lp.is_file():
            logs.append(file_artifact_entry(lp, cache))
    st_label = 'pass' if seriously_ok else 'fail'
    rec = {'tool': 'ReDumpRebuild', 'action': 'install:scylla', 'created_utc': datetime.now(timezone.utc).isoformat(), 'argv': extracted['tar_list_argv'], 'binary_sha': hash_file(Path(extracted['tar_exe'])), 'returncode': extracted['tar_list_returncode'], 'timed_out': extracted['tar_list_timed_out'], 'input_unchanged': True, 'status': st_label, 'ok': seriously_ok, 'validation_level': 'offline_plan_only', 'reasons': reasons, 'artifacts': [file_artifact_entry(p, cache) for p in main_artifacts], 'logs': logs}
    rp = write_final_receipt(cache, rec, cache)
    summary = {'status': st_label, 'ok': seriously_ok, 'tool': 'scylla', 'confidence_label': label_truth, 'unrarless_rar_archive_verified_present': full_json['unrarless_rar_archive_verified_present'], 'rar_extraction_result': label_truth, 'extraction_status': label_truth, 'extraction_truth_label': label_truth, 'archive_sha256': arc_sha, 'archive_size': arc_size, 'member_list_safe': extracted['member_list_safe'], 'member_count': extracted.get('member_count'), 'tar_list_returncode': extracted['tar_list_returncode'], 'tar_extract_returncode': extracted.get('tar_extract_returncode'), 'error_stderr_exact_for_prog_comparison': extracted.get('exact_extract_stderr'), 'error_stderr_preview': (extracted.get('exact_extract_stderr') or extracted.get('tar_list_stderr') or '')[:1200], 'scylla_x64_found': full_json['scylla_x64_present'], 'scylla_exe_rel_paths': [str(p.relative_to(cache)).replace(os.sep, '/') for p in exes], 'headless_flags_documented_preview': (caps.get('cli_switch_tokens_in_docs') or [])[:40], 'capture_initiated_by_this_wrapper': False, 'scylla_gui_launched': False, 'full_truth_json': str(full_path), 'install_report_json': str(full_path), 'receipt_path': str(rp), 'reasons': reasons}
    return (0 if seriously_ok else 1), summary
def build_scylla_operator_plan(target_pid, expected_image_name=None, module_base=None, module_size=None):
    if isinstance(target_pid, bool) or not isinstance(target_pid, int) or target_pid <= 4:
        raise ToolInputError('scylla-plan target_pid must be integer > 4', 'invalid_target_pid')
    ename = validate_bare_image_name(expected_image_name) if expected_image_name else None; key_values = {'target_pid': int(target_pid), 'expected_image_name': ename, 'module_base': module_base, 'module_size': module_size}
    return {'workflow': 'scylla-operator-guided-plan', 'validation_level': 'offline_plan_only', 'status': 'pass', 'ok': True, 'operator_target_key_values': key_values,
            'capture_initiated_by_this_wrapper': False, 'provenance_for_future_dumps': 'untrusted_external_dump_files'}
def select_files_for_audit(raw_paths):
    def flat_items(seq):
        for it in seq:
            if isinstance(it, list):
                yield from flat_items(it)
            elif it is not None:
                yield str(it)
    out, explicit, seen = [], set(), set()
    for raw in flat_items(list(raw_paths or [])):
        p = Path(raw).expanduser()
        if not p.exists():
            raise ToolInputError('audit input path missing: ' + str(p), 'audit_path_missing')
        real = p.resolve()
        if real.is_file():
            if real not in seen:
                seen.add(real); explicit.add(real); out.append(real)
        elif real.is_dir():
            witnessed = 0
            for base, _dirs, names in os.walk(real, followlinks=False):
                for nm in sorted(names):
                    fp = Path(base) / nm; witnessed += 1
                    if witnessed > 20000:
                        raise ToolInputError('directory has >20000 entries', 'directory_entry_cap')
                    ext = fp.suffix.lower()
                    if fp.is_symlink() or ext not in ('.exe', '.dll', '.sys', '.bin'):
                        continue
                    rp = fp.resolve()
                    if rp not in seen:
                        seen.add(rp); out.append(rp)
    out.sort(key=lambda q: str(q).lower()); return (out, explicit)
def audit_pe_collection(raw_paths, require_imports=False, require_oep_nonzero=False, require_clean=False):
    files, explicit = select_files_for_audit(raw_paths); before = {str(p): hash_file(p) for p in files}; results, failure_msgs = ([], [])
    for p in files:
        info = verify_pe_iat(p, 'auto'); fails = []; direct_or_pe = p in explicit or info['pe_struct_ok'] or p.suffix.lower() in ('.exe', '.dll', '.sys')
        if not info['pe_struct_ok'] and direct_or_pe:
            fails.append('pe_struct_invalid')
        if info['pe_struct_ok'] and require_imports and not (info['imports_verified_bool'] and info['named_imports'] + info['ordinal_imports'] > 0):
            fails.append('require_imports_failed')
        if info['pe_struct_ok'] and require_clean and not info['imports_verified_bool']:
            fails.append('require_clean_imports_failed')
        if info['pe_struct_ok'] and require_oep_nonzero and info['oep_rva'] == 0:
            fails.append('require_oep_nonzero_failed')
        failure_msgs.extend((str(p) + ':' + f for f in fails)); item = {k: info[k] for k in ('size', 'pe_struct_ok', 'imports_verified_bool', 'dll_count', 'total_thunk_slots', 'named_imports', 'ordinal_imports', 'oep_rva', 'oep_in_exec_section', 'layout_used', 'import_table_state', 'dlls')}; item.update({'path': str(p), 'local_failures': fails, 'errors_preview': info['errors'][:8]}); results.append(item)
    after = {str(p): hash_file(p) for p in files}; unchanged = before == after
    if not unchanged:
        failure_msgs.append('input_files_hash_changed')
    unique_reasons = list(dict.fromkeys(failure_msgs))
    return {'status': 'pass' if not unique_reasons else 'fail', 'ok': not unique_reasons, 'selected_files_count': len(files),
            'pe_struct_ok_files_count': sum(1 for r in results if r['pe_struct_ok']),
            'files_passing_checks_count': sum(1 for r in results if not r['local_failures']), 'input_unchanged': unchanged,
            'input_hashes_before': before, 'input_hashes_after': after, 'results': results, 'reasons': unique_reasons[:40], 'reasons_total': len(unique_reasons)}
def write_audit_receipt_and_files(out_root, action, report, report_file_label):
    if not out_root:
        return {}
    run_dir = fresh_run_dir(out_root, action); done_path = atomic_json(run_dir / report_file_label, report)
    rec = {'tool': 'ReDumpRebuild', 'action': action, 'created_utc': datetime.now(timezone.utc).isoformat(), 'argv': ['offline selected-file audit'], 'binary_sha': hash_file(__file__), 'returncode': 0 if report['ok'] else 1, 'timed_out': False, 'input_hashes_before': report['input_hashes_before'], 'input_hashes_after': report['input_hashes_after'], 'input_unchanged': report['input_unchanged'], 'status': report['status'], 'ok': report['ok'], 'validation_level': report.get('validation_level', 'offline_plan_only'), 'reasons': report['reasons'], 'artifacts': [file_artifact_entry(done_path, run_dir)], 'logs': []}
    rp = write_final_receipt(run_dir, rec); return {'run_dir': str(run_dir), 'report_path': str(done_path), 'receipt_path': str(rp), 'receipt_hash': rec['receipt_hash']}
def flatten_str_list_opts(opt_multi, opt_single=None):
    result = []
    def visit(seq):
        for x in seq or []:
            if isinstance(x, list):
                visit(x)
            elif x is not None:
                result.extend(part for part in str(x).split() if part)
    visit(opt_multi); visit(opt_single or []); return result
def load_pe_sieve_exe_and_help(args):
    pe_arg = getattr(args, 'pe_sieve_exe', None) or (str(Path(args.cache_dir) / 'bin' / 'pe-sieve64.exe') if getattr(args, 'cache_dir', None) else None)
    if not pe_arg:
        raise ToolInputError('provide --cache-dir or --pe-sieve-exe', 'pe_sieve_path_required')
    pe_path = Path(pe_arg).expanduser().resolve(); help_txt = None
    if getattr(args, 'help_file', None):
        help_txt = read_text_capped(Path(args.help_file).resolve())
    elif getattr(args, 'help_text', None):
        help_txt = args.help_text
    elif getattr(args, 'cache_dir', None):
        hp = Path(args.cache_dir) / 'probe' / 'sieve_help.txt'
        if hp.is_file():
            help_txt = read_text_capped(hp)
    if help_txt is None:
        raise ToolInputError('provide --help-file, --help-text, or cache probe/sieve_help.txt', 'sieve_help_missing')
    if not pe_path.is_file():
        raise ToolInputError('pe-sieve executable/script path missing: ' + str(pe_path), 'sieve_target_missing')
    return pe_path, help_txt
def set_files_under_dirs(dirs):
    result = set()
    for d in dirs:
        for p in Path(d).rglob('*'):
            if p.is_file() and not p.is_symlink():
                result.add(p.resolve())
    return result
def verify_sieve_target_before_spawn(args, work_dir):
    pid_ok = isinstance(args.target_pid, int) and not isinstance(args.target_pid, bool) and args.target_pid > 4
    if not pid_ok:
        raise ToolInputError('--target-pid must be integer > 4', 'invalid_target_pid')
    expected = validate_bare_image_name(args.expect_image_name); ident = probe_target_identity(args.target_pid, work_dir); reasons = []
    if not ident['tasklist_found']:
        reasons.append('pid_not_confirmed_by_tasklist')
    elif ident['tasklist_image_name'].lower() != expected.lower():
        reasons.append('target_image_name_mismatch')
    if args.allowed_image_root:
        root = Path(args.allowed_image_root).expanduser().resolve()
        if not root.is_dir():
            raise ToolInputError('--allowed-image-root not directory', 'allowed_root_bad')
        full = ident['image_full_path']
        if not full or not Path(full).resolve().is_relative_to(root):
            reasons.append('process_image_outside_allowed_root')
    return expected, ident, reasons
def hash_watch_inputs(candidate_paths, required_paths):
    required_set = {str(Path(r).resolve()) for r in required_paths}; out, ordered = ({}, [])
    for raw in candidate_paths:
        key = str(Path(raw).resolve())
        if key in out:
            continue
        try:
            out[key] = hash_file(key); ordered.append(key)
        except OSError as exc:
            if key in required_set:
                raise ToolInputError(f'required input unhashable {key}: {exc}', 'required_input_unhashable') from exc
    return {k: out[k] for k in ordered}
def inspect_new_sieve_files(run_dir, scan_dirs, before_set, require_clean):
    added = sorted(set_files_under_dirs(scan_dirs) - before_set); dump_items, ver_details, reasons = ([], [], [])
    for path in added:
        real = ensure_under_root(path, run_dir); size, sha = file_size_and_sha(real)
        with open(real, 'rb') as fh:
            magic = fh.read(2)
        is_bin, is_mz = (real.suffix.lower() == '.bin', magic == b'MZ'); rel = real.relative_to(run_dir.resolve()).as_posix()
        if size <= 0 or not (is_bin or is_mz):
            continue
        row = {'path': rel, 'size': size, 'sha256': sha, 'suffix': real.suffix.lower(), 'is_pe_magic': is_mz}
        if is_mz:
            info = verify_pe_iat(real, 'auto')
            for k in ('pe_struct_ok', 'imports_verified_bool', 'dll_count', 'named_imports', 'ordinal_imports', 'total_thunk_slots', 'oep_rva', 'oep_in_exec_section', 'layout_used', 'import_table_state'):
                row[k] = info[k]
            ver_details.append(dict(row))
            if not info['pe_struct_ok']:
                reasons.append('pe_struct_ok_false:' + rel)
            if require_clean and not info['imports_verified_bool']:
                reasons.append('require_clean_imports_failed:' + rel)
        dump_items.append(row)
    if not dump_items:
        reasons.append('no_new_non_empty_pe_or_bin_dumps_created')
    return dump_items, ver_details, reasons
def adapt_imp_mode_argument(help_text, built_args):
    m = re.search(r'(?m)^\s*(/imp|--imp)\s+<[^\n>]+>', help_text or '')
    chosen = m.group(1).lower() if m else None
    return list(built_args[:built_args.index(chosen) + 1] + ['1'] + built_args[built_args.index(chosen) + 1:]) if chosen in built_args else list(built_args)


def prepare_sieve_run_context(args):
    if not (1 <= float(args.timeout_s) <= 3600):
        raise ToolInputError('--timeout-s must be within 1..3600', 'timeout_out_of_bounds')
    pe_path, help_text = load_pe_sieve_exe_and_help(args); extras = flatten_str_list_opts(args.extra_options, args.extra_arg); base_args = adapt_imp_mode_argument(help_text, build_sieve_args(help_text, args.target_pid, args.imp_rebuild, extras)); run_dir = fresh_run_dir(args.out, 'sieve_run'); out_dir, cwd_dir, probe_dir = (run_dir / 'sieve_output', run_dir / 'private_cwd', run_dir / 'logs')
    for sub in (out_dir, cwd_dir, probe_dir):
        sub.mkdir()
    out_switch = select_out_switch(help_text); sieve_args = base_args + ([out_switch, str(out_dir)] if out_switch else [])
    if args.interpreter:
        interp = Path(args.interpreter).resolve()
        if not interp.is_file():
            raise ToolInputError('--interpreter file missing: ' + str(interp), 'interp_missing')
        child_argv = [str(interp), '-B', str(pe_path)] + sieve_args
    else:
        child_argv = [str(pe_path)] + sieve_args
    expected, ident, reasons = verify_sieve_target_before_spawn(args, run_dir / 'identity'); explicit = [Path(x).expanduser().resolve() for x in args.input_file or []]
    for p in explicit:
        if not p.is_file():
            raise ToolInputError('--input-file missing: ' + str(p), 'input_file_missing')
    watch_candidates = [pe_path] + explicit + ([ident['image_full_path']] if ident['image_full_path'] else []); before_map = hash_watch_inputs(watch_candidates, [pe_path] + explicit)
    return {'run_dir': run_dir, 'pe_path': pe_path, 'help_text': help_text, 'sieve_args': sieve_args, 'child_argv': child_argv,
            'out_switch': out_switch, 'out_dir': out_dir, 'cwd_dir': cwd_dir, 'probe_dir': probe_dir, 'expected': expected,
            'ident': ident, 'reasons': reasons, 'before_map': before_map, 'explicit_file_count': len(explicit) + 1}
def persist_sieve_run_and_receipt(ctx, report, ver_details, reasons):
    run_dir, pe_path = (ctx['run_dir'], ctx['pe_path']); report_path = atomic_json(run_dir / 'sieve_run_report.json', report); ver_path = atomic_json(run_dir / 'sieve_file_verifications.json', ver_details); arts = [report_path, ver_path] + [ensure_under_root(run_dir / item['path'], run_dir) for item in report['new_dump_files_detail']]; a_set = {str(p.resolve()) for p in arts}; after_map = {k: hash_file(k) for k in ctx['before_map']}
    log_paths = sorted((p for p in run_dir.rglob('*') if p.is_file() and p.name != 'receipt.json' and (str(p.resolve()) not in a_set) and (not p.name.endswith('.part'))))
    rec = {'tool': 'ReDumpRebuild', 'action': 'sieve-run', 'created_utc': datetime.now(timezone.utc).isoformat(), 'argv': report['argv'], 'binary_sha': hash_file(pe_path), 'returncode': report['returncode'], 'timed_out': report['timed_out'], 'input_hashes_before': ctx['before_map'], 'input_hashes_after': after_map, 'input_unchanged': report['input_unchanged'], 'status': report['status'], 'ok': report['ok'], 'validation_level': report['validation_level'], 'reasons': reasons, 'artifacts': [file_artifact_entry(p, run_dir) for p in arts], 'logs': [file_artifact_entry(p, run_dir) for p in log_paths]}
    rp = write_final_receipt(run_dir, rec); return rp
def execute_sieve_run(args):
    ctx = prepare_sieve_run_context(args); reasons = list(ctx['reasons']); before_snap = set_files_under_dirs([ctx['out_dir'], ctx['cwd_dir']]); heavy_flag = requires_heavy_lock(ctx['pe_path'], args.heavy, False)
    if reasons:
        run_result = {'returncode': None, 'timed_out': False, 'deferred_reason': None, 'not_run_preflight_refused': True}
    else:
        out_log, err_log = (ctx['probe_dir'] / 'pe_sieve_stdout.log', ctx['probe_dir'] / 'pe_sieve_stderr.log'); run_result, _fo, _fe = run_parts_maybe_heavy(ctx['child_argv'], out_log, err_log, ctx['cwd_dir'], args.timeout_s, 'sieve-run', heavy_flag, float(args.host_ready_timeout_s))
    after_map = {k: hash_file(k) for k in ctx['before_map']}; unchanged = before_map_invariant(ctx['before_map'], after_map)
    if not unchanged:
        reasons.append('input_unchanged_false_hash_mismatch_before_after')
    dumps, ver_details, dump_problems = inspect_new_sieve_files(ctx['run_dir'], [ctx['out_dir'], ctx['cwd_dir']], before_snap, args.require_clean_imports); reasons.extend(dump_problems)
    if run_result.get('deferred_reason'):
        reasons.append(run_result['deferred_reason'])
    if run_result.get('timed_out'):
        reasons.append('sieve_timeout_killed_spawned_pid_tree_only')
    pe_valid = sum((1 for d in dumps if d.get('pe_struct_ok') is True)); rebuilt = [r for r in dumps if r['suffix'] in ('.exe', '.dll') and r.get('starts_mz', r.get('is_pe_magic'))]; fidelity = 'proven' if args.imp_rebuild and rebuilt and all((r.get('imports_verified_bool') and r['dll_count'] > 0 for r in rebuilt)) else 'observed_output_files_not_rebuilt_iat'
    scope = 'imports_verified_bool_required_for_all_new_pe_outputs' if args.require_clean_imports else 'pe_struct_ok_required_for_all_new_pe_outputs_imports_reported_honestly_with_mapped_mode_caveat'; reasons = list(dict.fromkeys(reasons)); run_rc = run_result.get('returncode')
    report = {'status': 'pass' if not reasons else 'fail', 'ok': not reasons, 'argv': ctx['child_argv'], 'sieve_args': ctx['sieve_args'], 'sieve_exitcode': run_rc, 'returncode': run_rc, 'pe_sieve_returncode': run_rc, 'timed_out': bool(run_result.get('timed_out')), 'out_switch_used': ctx['out_switch'], 'private_cwd_used': str(ctx['cwd_dir']), 'new_files_count': len(dumps), 'pe_files_valid_count': pe_valid, 'new_dump_files_detail': dumps, 'real_IAT_rebuild_fidelity': fidelity, 'import_verification_scope': scope, 'tasklist_observed_image_name': ctx['ident']['tasklist_image_name'], 'expect_image_name': ctx['expected'], 'target_pid': args.target_pid, 'input_unchanged': unchanged, 'validation_level': args.validation_level or 'offline_fake_harness_validated', 'help_exitcode_notes': [ln.strip() for ln in ctx['help_text'].splitlines() if 'exit' in ln.lower()][:8], 'reasons': reasons}
    report['sieve_exitcode_meaning_note'] = 'Pe-sieve may return count/status integer; we verify outputs on disk, structure, and flags rather than assuming rc==0.'; rp = persist_sieve_run_and_receipt(ctx, report, ver_details, reasons)
    summary = {k: report[k] for k in ('status', 'ok', 'sieve_exitcode', 'timed_out', 'new_files_count', 'pe_files_valid_count', 'real_IAT_rebuild_fidelity', 'import_verification_scope', 'input_unchanged', 'out_switch_used', 'validation_level')}; summary.update({'run_dir': str(ctx['run_dir']), 'receipt_path': str(rp), 'reasons': reasons, 'pe_sieve_returncode': run_rc}); report['receipt_path_written'] = str(rp); return (0 if report['ok'] else 1, summary)
def before_map_invariant(before_map, after_map):
    return bool(before_map) and before_map == after_map
def load_sieve_help_only(args):
    if getattr(args, 'help_file', None):
        return read_text_capped(Path(args.help_file).resolve())
    if getattr(args, 'help_text', None):
        return str(args.help_text)
    if getattr(args, 'cache_dir', None):
        hp = Path(args.cache_dir).expanduser().resolve() / 'probe' / 'sieve_help.txt'
        if hp.is_file():
            return read_text_capped(hp)
    raise ToolInputError('sieve-plan needs --help-file, --help-text, or cached --cache-dir probe text', 'sieve_help_missing')
def sieve_plan_output(args):
    help_text = load_sieve_help_only(args)
    if args.target_pid is None or args.target_pid <= 4:
        raise ToolInputError('sieve-plan requires --target-pid integer > 4', 'invalid_target_pid')
    expect = validate_bare_image_name(args.expect_image_name) if args.expect_image_name else None; extra_list = flatten_str_list_opts(args.extra_options, args.extra_arg); args_out = build_sieve_args(help_text, args.target_pid, args.imp_rebuild, extra_list)
    report = {'status': 'pass', 'ok': True, 'validation_level': 'offline_plan_only', 'target_pid': args.target_pid, 'expect_image_name': expect, 'raw_sieve_args': args_out, 'selected_outdir_switch_if_supported': select_out_switch(help_text), 'no_process_launched': True}; saved = save_optional_offline_plan(args.out, 'sieve_plan', report); body = dict(report, **saved); return (0, body)
def save_optional_offline_plan(out_root, name_part, report):
    if not out_root:
        return {}
    rd = fresh_run_dir(out_root, name_part); pf = atomic_json(rd / (name_part + '.json'), report)
    rec = {'tool': 'ReDumpRebuild', 'action': 'offline_plan', 'created_utc': datetime.now(timezone.utc).isoformat(), 'argv': ['offline_plan_no_process_spawned'], 'binary_sha': hash_file(__file__), 'returncode': 0, 'timed_out': False, 'input_unchanged': True, 'status': 'pass', 'ok': True, 'validation_level': report.get('validation_level', 'offline_plan_only'), 'artifacts': [file_artifact_entry(pf, rd)], 'logs': []}; rp = write_final_receipt(rd, rec)
    return {'plan_file_path': str(pf), 'receipt_path': str(rp), 'receipt_hash': rec['receipt_hash']}
def scylla_plan_output(args):
    plan = build_scylla_operator_plan(args.target_pid, args.expect_image_name, args.module_base, args.module_size); saved = save_optional_offline_plan(args.out, 'scylla_plan', plan); return (0, dict(plan, **saved))
def audit_command_output(args, scylla_mode=False):
    report = audit_pe_collection(args.path, args.require_imports, args.require_oep, args.require_clean_imports); report['validation_level'] = 'offline_plan_only'
    if scylla_mode:
        report.update({'capture_initiated_by_this_wrapper': False, 'provenance': 'untrusted_external_dump_files'})
    saved = write_audit_receipt_and_files(args.out, args.cmd, report, args.cmd + '_report.json'); keys = ('status', 'ok', 'selected_files_count', 'pe_struct_ok_files_count', 'files_passing_checks_count', 'input_unchanged', 'reasons', 'reasons_total'); body = {k: report[k] for k in keys}; body.update(saved)
    if scylla_mode:
        body.update({'capture_initiated_by_this_wrapper': False, 'provenance': 'untrusted_external_dump_files'})
    return (0 if report['ok'] else 1), body
def _add_sieve_common(p, require_out, require_pid_and_name=True):
    p.add_argument('--target-pid', '--pid', dest='target_pid', type=int, required=require_pid_and_name, default=None); p.add_argument('--expect-image-name', '--image-name', dest='expect_image_name', required=require_pid_and_name, default=None); (p.add_argument('--cache-dir'), p.add_argument('--pe-sieve-exe'), p.add_argument('--help-file'), p.add_argument('--help-text')); p.add_argument('--no-imp', dest='imp_rebuild', action='store_false', default=True)
    p.add_argument('--extra-options', '--extra-allowed-options', '--sieve-options', '--extra-args', dest='extra_options', nargs='*', action='append', default=[]); p.add_argument('--extra-arg', action='append', default=[]); p.add_argument('--out', required=require_out, default=None)
def make_arg_parser():
    parser = ToolArgumentParser(prog='ReDumpRebuild.py', description='Headless pe-sieve and Scylla rebuild/intake verification tool'); parser.add_argument('--self-test', action='store_true', help='Run pure in-memory assertions only'); subs = parser.add_subparsers(dest='cmd', parser_class=ToolArgumentParser); inst = subs.add_parser('install', help='Install verified official pe-sieve or Scylla release into cache')
    inst.add_argument('--tool', required=True, choices=('pe-sieve', 'scylla')); inst.add_argument('--cache-dir', required=True); inst.add_argument('--refresh-install', action='store_true'); pp = subs.add_parser('sieve-plan', help='Build safe sieve argument plan from help text without spawning'); _add_sieve_common(pp, False, False); pr = subs.add_parser('sieve-run', help='Verify process identity and run pe-sieve with timeouts, tree snapshots, and receipts')
    _add_sieve_common(pr, True, True); (pr.add_argument('--interpreter'), pr.add_argument('--allowed-image-root')); (pr.add_argument('--timeout-s', type=float, default=120.0), pr.add_argument('--host-ready-timeout-s', type=float, default=45.0)); (pr.add_argument('--require-clean-imports', action='store_true'), pr.add_argument('--input-file', action='append', default=[])); pr.add_argument('--heavy', dest='heavy', action='store_const', const=True, default=None)
    pr.add_argument('--no-heavy', dest='heavy', action='store_const', const=False); pr.add_argument('--validation-level', choices=('offline_plan_only', 'offline_fake_harness_validated', 'live_host_owned_process_validated'))
    for nm in ('sieve-check', 'verify-dumps'):
        chk = subs.add_parser(nm, help='Verify pre-existing PE dump paths without launching pe-sieve'); chk.add_argument('--path', action='append', nargs='+', required=True); chk.add_argument('--require-imports', action='store_true'); chk.add_argument('--require-oep-nonzero', dest='require_oep', action='store_true'); chk.add_argument('--require-clean-imports', dest='require_clean_imports', action='store_true'); chk.add_argument('--out')
    scp = subs.add_parser('scylla-plan', help='Write operator-guided Scylla plan with explicit non-capture provenance'); scp.add_argument('--target-pid', '--pid', dest='target_pid', type=int, required=True); (scp.add_argument('--expect-image-name'), scp.add_argument('--module-base'), scp.add_argument('--module-size'), scp.add_argument('--out')); sci = subs.add_parser('scylla-intake', help='Audit untrusted external Scylla-produced dump files or folders')
    sci.add_argument('--path', action='append', nargs='+', required=True); (sci.add_argument('--require-imports', action='store_true'), sci.add_argument('--require-oep-nonzero', dest='require_oep', action='store_true')); (sci.add_argument('--require-clean-imports', dest='require_clean_imports', action='store_true'), sci.add_argument('--out', required=True))
    ver = subs.add_parser('verify', help='Verify receipt schema, self-hash, relative paths, and all stored file hashes'); ver.add_argument('--receipt', required=True); return parser
def dispatch(args):
    if args.cmd == 'install':
        return install_pe_sieve(args.cache_dir, args.refresh_install) if args.tool == 'pe-sieve' else install_scylla(args.cache_dir, args.refresh_install)
    if args.cmd == 'sieve-plan':
        return sieve_plan_output(args)
    if args.cmd == 'sieve-run':
        return execute_sieve_run(args)
    if args.cmd in ('sieve-check', 'verify-dumps'):
        return audit_command_output(args, False)
    if args.cmd == 'scylla-plan':
        return scylla_plan_output(args)
    if args.cmd == 'scylla-intake':
        return audit_command_output(args, True)
    if args.cmd == 'verify':
        out, rc = verify_receipt(args.receipt); return (rc, out)
    raise ToolInputError('missing or unknown subcommand', 'missing_subcommand')
def _self_fails(fn):
    try:
        fn(); return False
    except ToolInputError:
        return True
def self_test_checks():
    c_utf16 = decode_child_text(b'\xff\xfe' + 'UnitTest✓'.encode('utf-16-le')); csv_probe = parse_tasklist_csv('"App, With Comma.exe","412","Console","1","4,000 K"\r\n', 412)
    return [
        ('archive_valid_relative_path', validate_archive_names(['bundle/bin/Scylla_x64.exe', 'bundle/dlls/']) is True),
        ('archive_rejects_parent_dotdot', _self_fails(lambda: validate_archive_names(['../outside.dll']))),
        ('archive_rejects_nested_dotdot', _self_fails(lambda: validate_archive_names(['top\\..\\escape']))),
        ('archive_rejects_drive_prefix', _self_fails(lambda: validate_archive_names(['D:subdir/file.dll']))),
        ('archive_rejects_absolute_posix', _self_fails(lambda: validate_archive_names(['/tmp/x']))),
        ('archive_rejects_unc', _self_fails(lambda: validate_archive_names(['\\\\server\\share\\f']))),
        ('archive_rejects_ads_colon', _self_fails(lambda: validate_archive_names(['folder/a.dll:stream']))),
        ('sieve_build_plain_pid_imp', build_sieve_args('Usage: pe-sieve /pid <pid> /imp', 640) == ['/pid', '640', '/imp']),
        ('sieve_build_double_dash_style', build_sieve_args('Usage --pid N --imp', 641, True) == ['--pid', '641', '--imp']),
        ('sieve_imp_omitted_without_help_token', build_sieve_args('/pid N', 642, True) == ['/pid', '642']),
        ('sieve_allowed_extra_present_only', build_sieve_args('/pid /stat', 643, True, ['/stat', '/data']) == ['/pid', '643', '/stat']),
        ('sieve_forbids_unhook', _self_fails(lambda: build_sieve_args('/pid /unhook', 644, True, ['/unhook']))),
        ('sieve_forbids_kill', _self_fails(lambda: build_sieve_args('/pid /kill', 645, True, ['/kill']))),
        ('sieve_invalid_pid_zero_refused', _self_fails(lambda: build_sieve_args('/pid', 0))),
        ('sieve_pid_gt4_boundary', _self_fails(lambda: build_sieve_args('/pid', 4))),
        ('sieve_help_must_document_pid', _self_fails(lambda: build_sieve_args('No flags here', 646))),
        ('decode_handles_utf16_bom', c_utf16 == 'UnitTest✓'),
        ('decode_handles_utf8', decode_child_text('hello dumps'.encode('utf-8')) == 'hello dumps'),
        ('receipt_hash_ignores_own_field', receipt_self_hash({'k': [1], 'receipt_hash': 'zzz'}) == receipt_self_hash({'k': [1]})),
        ('host_memory_thresholds_pure', memory_capacity_ok(int(2 * 1024 ** 3), int(3 * 1024 ** 3)) and not memory_capacity_ok(100, 100)),
        ('heavy_lock_predicate_pure', requires_heavy_lock('pe-sieve64.exe') and not requires_heavy_lock('fake_dumper.py')),
        ('tasklist_csv_handles_comma', csv_probe == {'image_name': 'App, With Comma.exe', 'pid': 412}),
        ('non_pe_parser_errors_cleanly', parse_pe_bytes(b'definitely not a PE image at all', 'auto')['pe_struct_ok'] is False),
        ('bad_e_lfanew_pe_fails_pe_struct', parse_pe_bytes(b'MZ' + b'\x00' * 62 + (0xFFFFFF).to_bytes(4, 'little'), 'auto')['errors'] == ['invalid_e_lfanew_or_pe_signature']),
    ]
def write_json_stdout(payload):
    sys.stdout.write(json.dumps(payload, separators=(',', ':'), ensure_ascii=True) + '\n'); sys.stdout.flush()
def run_self_test_cli():
    pairs = self_test_checks(); failures = [name for name, ok in pairs if not ok]; n, fail_n = (len(pairs), len(failures)); body = {'status': 'pass' if fail_n == 0 else 'fail', 'ok': fail_n == 0, 'count': n, 'passed': n - fail_n, 'failed': fail_n, 'checks': [name for name, _ in pairs]}
    if failures:
        body['errors'] = failures
    write_json_stdout(body); return 0 if fail_n == 0 else 1
def main(argv=None):
    try:
        args = make_arg_parser().parse_args(list(argv) if argv is not None else None)
        if args.self_test:
            return run_self_test_cli()
        if not args.cmd:
            raise ToolInputError('choose a subcommand or use --self-test', 'missing_subcommand')
        code, body = dispatch(args); write_json_stdout(body); return int(code)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2; return int(code)
    except ToolInputError as exc:
        write_json_stdout({'status': 'error', 'ok': False, 'error_code': exc.code, 'message': str(exc), 'error_type': type(exc).__name__}); return 2
    except json.JSONDecodeError as exc:
        write_json_stdout({'status': 'error', 'ok': False, 'error_code': 'invalid_json', 'message': str(exc)[:400], 'error_type': 'JSONDecodeError'}); return 2
    except HeavyStepLockTimeout as exc:
        write_json_stdout({'status': 'fail', 'ok': False, 'error_code': 'heavy_tool_lock_timeout', 'message': str(exc), 'error_type': type(exc).__name__, 'reasons': ['heavy_tool_lock_timeout']}); return 1
    except (OSError, ValueError, KeyError, struct.error, TypeError) as exc:
        write_json_stdout({'status': 'error', 'ok': False, 'error_code': 'argument_or_filesystem_error', 'message': str(exc)[:400], 'error_type': type(exc).__name__}); return 2
if __name__ == '__main__':
    sys.exit(main())
