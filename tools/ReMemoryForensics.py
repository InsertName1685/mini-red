#!/usr/bin/env python3
'Headless Volatility 3 adapter with bounded streaming render validation.'; from __future__ import annotations; import sys; sys.dont_write_bytecode = True; import argparse, codecs, ctypes, contextlib, hashlib, json, os, re, secrets, shutil, stat, struct, subprocess, time, urllib.parse, urllib.request, zipfile; from datetime import datetime, timezone; from pathlib import Path
MODULE_DIR = Path(__file__).resolve().parent; WORKBENCH = str(Path(__file__).resolve().parents[1]); HEAVY_LOCK_DIR = os.environ.get('MRED_HEAVY_LOCK_DIR') or os.path.join(os.environ.get('TEMP') or os.environ.get('TMP') or '.', 'mred_heavy_tool_step.lock'); VOL_RELEASE_API = 'https://api.github.com/repos/volatilityfoundation/volatility3/releases/latest'; VOL_ZIP_MAX_BYTES = 150 * 1024 * 1024; TRACE_NEEDLE = b'Traceback (most recent call last)'
TRACE_CAVEAT_TEXT = 'zero rows never proves process or system free of intrusion and plugin needs a verified physical memory image identity'; ZERO_FORENSIC_LABEL = 'unproven_for_absence_of_evidence'; PLUGIN_RE = re.compile('windows\\.[a-z0-9_]+(?:\\.[a-z0-9_]{1,32}){0,3}'); PLUGIN_ARG_FLAG_RE = re.compile('--[a-z][a-z0-9-]{0,35}$'); PLUGIN_FLAG_DENY = frozenset({'-f', '--file', '-o', '--output', '-r', '--renderer', '--write', '--cache'})
PLUGIN_FLAG_ALLOW = frozenset({'--pid', '--offset', '--physical', '--type', '--address', '--filter', '--pattern', '--name'}); CREATE_NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0); ZIP_HOSTS = frozenset({'github.com', 'api.github.com', 'raw.githubusercontent.com', 'codeload.github.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com', 'github-releases.githubusercontent.com'})
class ToolInputError(ValueError):
    def __init__(self, message, code='invalid_input'):
        self.code = str(code); self.error_code = str(code); super().__init__(str(message))
class HeavyToolLockTimeout(RuntimeError):
    """Heavy native analyzer step could not acquire cross-lane lock."""
class ToolArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ToolInputError(str(message), 'argument_error')
def sha256_file(path, chunk_bytes=1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        while True:
            b = fh.read(chunk_bytes)
            if not b:
                return h.hexdigest()
            h.update(b)
def decode_child_text(raw: bytes) -> str:
    sample = raw[:65536]; nul_ratio = sample.count(b'\x00') / len(sample) if sample else 0.0
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')) or nul_ratio > 0.15:
        even = raw if len(raw) % 2 == 0 else raw[:-1]
        if raw.startswith(b'\xfe\xff'):
            return even.decode('utf-16-be', errors='replace')
        segment = even[2:] if even.startswith(b'\xff\xfe') else even; return segment.decode('utf-16-le', errors='replace')
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return raw.decode('utf-8', errors='replace')
def read_small_text(path, limit_bytes=8 * 1024 * 1024) -> str:
    p = Path(path)
    if not p.is_file() or p.stat().st_size > limit_bytes:
        raise ToolInputError(f'file missing or larger than bounded read ({limit_bytes}): {p}', 'text_read_refused')
    with open(p, 'rb') as fh:
        return decode_child_text(fh.read(limit_bytes))
def atomic_write_bytes(dest: Path, data: bytes) -> Path:
    part = Path(str(dest) + '.part')
    with open(part, 'wb') as fh:
        fh.write(data)
    os.replace(part, dest); return dest
def atomic_write_json(path, obj) -> Path:
    dest = Path(path); dest.parent.mkdir(parents=True, exist_ok=True); return atomic_write_bytes(dest, json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True).encode('utf-8'))
atomic_json = atomic_write_json
def forbidden_writable_root(raw_path) -> bool:
    low = os.path.normcase(os.path.abspath(str(raw_path))); windir = os.path.normcase(os.path.abspath(os.environ.get('SystemRoot', 'C:\\Windows'))); zones = [windir, 'c:\\program files', 'c:\\program files (x86)', 'c:\\lab', os.path.normcase(WORKBENCH + '\\tools'), os.path.normcase(WORKBENCH + '\\.omp'), os.path.normcase(WORKBENCH + '\\lab'), os.path.normcase(str(MODULE_DIR))]
    return any(low == z or low.startswith(z + os.sep) for z in zones) or '.git' in [p.lower() for p in Path(low).parts]
def safe_out_root(root_path) -> Path:
    if root_path is None or not str(root_path).strip() or forbidden_writable_root(root_path):
        raise ToolInputError(f'output root protected or empty: {root_path}', 'protected_output_root')
    real = Path(root_path).expanduser().resolve()
    if forbidden_writable_root(str(real)):
        raise ToolInputError('resolvable output targets forbidden parent', 'protected_output_root')
    return real
def ensure_under(parent, child) -> Path:
    p, r = Path(child).resolve(), Path(parent).resolve()
    if not p.is_relative_to(r):
        raise ToolInputError(f'path escapes explicit root: {p} not inside {r}', 'path_outside_root')
    return p
def new_run_directory(out_root, prefix='vol_run') -> Path:
    root = safe_out_root(out_root); root.mkdir(parents=True, exist_ok=True)
    for _ in range(12):
        cand = root / '{}_{}_{}_{}'.format(prefix, time.strftime('%Y%m%d_%H%M%S'), os.getpid(), secrets.token_hex(3))
        try:
            cand.mkdir(); return ensure_under(root, cand)
        except FileExistsError:
            continue
    raise ToolInputError('cannot create unique run directory', 'run_dir_collision')
def rel_file_meta(abs_path, root_dir) -> dict:
    full = ensure_under(root_dir, abs_path); return {'path': os.path.relpath(full, str(Path(root_dir).resolve())).replace(os.sep, '/'), 'name': full.name, 'size': full.stat().st_size, 'sha256': sha256_file(full)}
def compute_receipt_hash(receipt_doc) -> str:
    body = {k: v for k, v in receipt_doc.items() if k != 'receipt_hash'}; return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
def write_run_receipt(run_dir, doc, root_dir=None) -> Path:
    root = Path(root_dir or run_dir).resolve(); dest = ensure_under(root, Path(run_dir) / 'receipt.json'); doc['receipt_hash'] = compute_receipt_hash(doc); return atomic_write_json(dest, doc)
def _entry_error_list(entry, base: Path):
    if not isinstance(entry, dict):
        return None, ['entry_not_object']
    rel, sz, sh = (entry.get('path'), entry.get('size'), entry.get('sha256')); ok = isinstance(rel, str) and bool(rel) and isinstance(sz, int) and (not isinstance(sz, bool)) and (sz >= 0) and isinstance(sh, str) and (re.match('^[0-9a-f]{64}$', sh) is not None); return ((rel, sz, sh), [] if ok else ['entry_fields_invalid'])
def _check_relative_file(base: Path, rel, sz, sh):
    sl = rel.replace('\\', '/')
    if os.path.isabs(rel) or rel.startswith(('/', '\\')) or re.match(r'^[A-Za-z]:', rel) or any(p in ('', '..') for p in sl.split('/')):
        return ['artifact_path_escape:' + rel[:80]]
    target = (base / rel).resolve()
    if not target.is_relative_to(base):
        return ['artifact_path_escape:' + rel[:80]]
    if not target.is_file():
        return ['artifact_missing:' + rel]
    actual_sz, actual_sha = (target.stat().st_size, sha256_file(target)); out = ['artifact_size_mismatch:' + rel] if actual_sz != sz else []
    if actual_sha != sh:
        out.append('artifact_hash_mismatch:' + rel)
    return out
def verify_receipt(receipt_path):
    rp = Path(receipt_path)
    if not rp.is_file():
        return {'status': 'fail', 'ok': False, 'reasons': ['receipt_missing']}, 1
    if not (0 < rp.stat().st_size <= 16 * 1024 * 1024):
        raise ToolInputError('receipt size invalid', 'receipt_size_bad')
    try:
        doc = json.loads(rp.read_bytes().decode('utf-8'))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ToolInputError(f'malformed receipt JSON: {exc}', 'receipt_malformed_json') from exc
    if not isinstance(doc, dict):
        return {'status': 'fail', 'ok': False, 'reasons': ['receipt_not_object']}, 1
    reasons = ['missing_key:' + k for k in ('receipt_hash', 'argv', 'returncode', 'timed_out', 'artifacts') if k not in doc]
    if not isinstance(doc.get('argv'), list) or not all(isinstance(x, str) for x in doc.get('argv', [])):
        reasons.append('argv_invalid')
    rh = doc.get('receipt_hash')
    if not isinstance(rh, str) or len(rh) != 64 or compute_receipt_hash(doc) != rh:
        reasons.append('receipt_self_hash_mismatch')
    if doc.get('input_unchanged', True) is not True:
        reasons.append('input_unchanged_false')
    base, seen = rp.resolve().parent, set()
    for kc in ('artifacts', 'logs'):
        rows = doc.get(kc, [])
        if not isinstance(rows, list):
            reasons.append(kc + '_not_list'); continue
        for e in rows:
            key, errs = _entry_error_list(e, base); reasons.extend(errs)
            if key is not None and key not in seen:
                seen.add(key); reasons.extend(_check_relative_file(base, *key))
    return {'status': 'pass' if not reasons else 'fail', 'ok': not reasons, 'reasons': reasons[:40], 'checked_files': len(seen)}, (0 if not reasons else 1)
def sanitize_plugin_name(s):
    if not isinstance(s, str) or len(s) > 80 or PLUGIN_RE.fullmatch(s) is None:
        raise ToolInputError('plugin name failed windows.* strict regex or max length 80: ' + str(s)[:80], 'invalid_plugin_name')
    return s
def validate_plugin_name(s):
    return sanitize_plugin_name(s)
def sanitize_plugin_args(raw_json_or_seq):
    if raw_json_or_seq is None or raw_json_or_seq == '':
        return []
    if isinstance(raw_json_or_seq, str):
        try:
            parsed = json.loads(raw_json_or_seq)
        except ValueError as exc:
            raise ToolInputError('plugin-args-json is not valid JSON', 'plugin_args_json_invalid') from exc
    else:
        parsed = raw_json_or_seq
    if not isinstance(parsed, list) or len(parsed) > 32:
        raise ToolInputError('plugin args must be a JSON list of at most 32 strings', 'plugin_args_list_invalid')
    out = []
    for tok in parsed:
        if not isinstance(tok, str) or len(tok) > 200 or any(c in tok for c in ('\x00', '\r', '\n')):
            raise ToolInputError('plugin arg token violates length or control-char limits', 'plugin_arg_token_invalid')
        if tok.startswith('-') and tok.lower() in PLUGIN_FLAG_DENY:
            raise ToolInputError('global Volatility override flag forbidden inside plugin args: ' + tok, 'plugin_arg_denied_flag')
        if tok.startswith('-'):
            if PLUGIN_ARG_FLAG_RE.fullmatch(tok) is None or tok not in PLUGIN_FLAG_ALLOW:
                raise ToolInputError('plugin arg flag not in strict local allow set: ' + tok, 'plugin_arg_flag_not_allowed')
        out.append(tok)
    return out
def build_plugin_child_env(site_dirs, base_env=None) -> dict:
    env = dict(os.environ if base_env is None else base_env); dirs = [str(d) for d in site_dirs or [] if str(d or '').strip()]; prior = env.get('PYTHONPATH', ''); joined_parts = dirs + ([prior] if prior else []); env['PYTHONPATH'] = os.pathsep.join(joined_parts); env['PYTHONDONTWRITEBYTECODE'] = '1'; env['PYTHONIOENCODING'] = 'utf-8'
    return env
def validate_archive_names(names) -> bool:
    if isinstance(names, (str, bytes)):
        raise ToolInputError('archive names must be iterable strings', 'archive_names_bad_type')
    items = list(names)
    if not items:
        raise ToolInputError('archive member list empty', 'archive_empty')
    for name in items:
        if not isinstance(name, str) or not name or len(name) > 1024 or '\x00' in name or any(ord(c) < 32 for c in name) or name.startswith(('/', '\\')) or ':' in name:
            raise ToolInputError('unsafe archive member name: ' + str(name)[:80], 'unsafe_archive_member')
        parts = re.split('[/\\\\]', name); body = parts[:-1] if name.endswith(('/', '\\')) else parts
        if '..' in body or '' in body:
            raise ToolInputError('archive member traversal rejected', 'unsafe_archive_member')
    return True
def make_source_layout_clean(normalized_source_or_relpaths, destination_dir=None):
    """Pure path-list layout planner when given sequences of names; FS flatten when given two paths."""
    if isinstance(normalized_source_or_relpaths, (list, tuple)):
        raw_names = list(normalized_source_or_relpaths)
        if not raw_names:
            raise ToolInputError('layout member list cannot be empty', 'layout_list_empty')
        validate_archive_names(raw_names); cleaned = [re.sub('^(?:\\./)+', '', n.replace('\\', '/')) for n in raw_names]; tops = {c.split('/', 1)[0] for c in cleaned if '/' in c}; strip_top = next(iter(tops)) if len(tops) == 1 and all(('/' in c or c == '' for c in cleaned)) else None; stripped = []
        for c in cleaned:
            if strip_top and c.startswith(strip_top + '/'):
                rest = c[len(strip_top) + 1:]
                if rest:
                    stripped.append(rest)
            elif not strip_top:
                stripped.append(c)
        return {'strip_top': strip_top, 'stripped_relative_paths': stripped,
                'vol_py_present_at_root_after_strip': 'vol.py' in stripped, 'requirements_candidates': [p for p in stripped if p.endswith('requirements.txt')]}
    if destination_dir is None:
        raise ToolInputError('filesystem layout helper requires destination_dir', 'layout_dest_missing')
    src_root = Path(normalized_source_or_relpaths).resolve(); dest = Path(destination_dir).resolve()
    if not src_root.is_dir():
        raise ToolInputError('extracted source root missing: ' + str(src_root), 'source_root_missing')
    top_entries = sorted(src_root.iterdir(), key=lambda p: p.name); direct_vol = any((p.is_file() and p.name == 'vol.py' for p in top_entries))
    if not direct_vol and len(top_entries) == 1 and top_entries[0].is_dir() and not top_entries[0].is_symlink():
        effective = top_entries[0]; strip_name = effective.name
    else:
        effective, strip_name = src_root, None
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        raise ToolInputError('source layout destination already exists (remove old cache layout deliberately)', 'source_dest_exists')
    dest.mkdir()
    for entry in sorted(effective.iterdir(), key=lambda p: p.name):
        target = ensure_under(dest.parent, dest / entry.name); shutil.move(str(entry), str(target))
    if not (dest / 'vol.py').is_file():
        raise ToolInputError('vol.py missing after source layout normalization', 'vol_py_missing_after_layout')
    return {'source_layout_effective_root': str(effective), 'destination_dir': str(dest), 'vol_py_path': str(dest / 'vol.py'), 'removed_top_dir': strip_name}
class _IncrementalArrayReader:
    """Small memory JSON-array cursor over incremental UTF-8 chunks (256 KiB file chunks)."""
    def __init__(self, byte_chunks, max_item_bytes=16 * 1024 * 1024, strict_suffix=True):
        self.it, self.max_item_bytes, self.strict_suffix = (iter(byte_chunks), int(max_item_bytes), bool(strict_suffix)); self.utf = codecs.getincrementaldecoder('utf-8-sig')('strict'); self.jd = json.JSONDecoder(); self.buf, self.pos, self.eof, self.bytes_read = ('', 0, False, 0)
    def _compact_consumed(self):
        if self.pos > 0:
            self.buf = self.buf[self.pos:]; self.pos = 0
    def _pull_chunk_text(self):
        if self.eof:
            return False
        self._compact_consumed(); sentinel = object()
        while True:
            piece = next(self.it, sentinel)
            if piece is sentinel:
                try:
                    tail = self.utf.decode(b'', final=True)
                except UnicodeDecodeError as exc:
                    raise ToolInputError('invalid_json_stream', 'invalid_json_stream') from exc
                self.eof = True; self.buf += tail; return bool(self.buf)
            raw = bytes(piece); self.bytes_read += len(raw)
            try:
                chunk_text = self.utf.decode(raw, final=False)
            except UnicodeDecodeError as exc:
                raise ToolInputError('invalid_json_stream', 'invalid_json_stream') from exc
            if chunk_text:
                self.buf += chunk_text; return True
    def _skip_ws_to_next(self):
        while True:
            while self.pos < len(self.buf) and self.buf[self.pos] in ' \t\r\n':
                self.pos += 1
            self._compact_consumed()
            if self.pos < len(self.buf):
                return True
            if self.eof:
                return False
            self._pull_chunk_text()
            if self.pos < len(self.buf):
                return True
    def _take_array_open(self):
        if not self._skip_ws_to_next() or self.buf[self.pos] != '[':
            raise ToolInputError('invalid_json_stream', 'invalid_json_stream')
        self.pos += 1; self._compact_consumed()
    def _decode_one_value(self):
        limit = self.max_item_bytes
        while True:
            if len(self.buf) - self.pos > limit:
                raise ToolInputError('single_json_item_exceeds_limit', 'single_json_item_exceeds_limit')
            try:
                obj, end_pos = self.jd.raw_decode(self.buf, self.pos)
            except json.JSONDecodeError:
                if self.eof:
                    raise ToolInputError('invalid_json_stream', 'invalid_json_stream')
                self._pull_chunk_text(); continue
            except RecursionError as exc:
                raise ToolInputError('invalid_json_stream', 'invalid_json_stream') from exc
            if end_pos - self.pos > limit:
                raise ToolInputError('single_json_item_exceeds_limit', 'single_json_item_exceeds_limit')
            self.pos = end_pos; return obj
    def _finish_suffix_after_bracket(self):
        self._compact_consumed()
        if not self.strict_suffix:
            return
        while True:
            if self.buf[self.pos:].strip(' \t\r\n') != '':
                raise ToolInputError('trailing_json_garbage', 'trailing_json_garbage')
            self.pos = len(self.buf); self._compact_consumed()
            if self.eof:
                return
            self._pull_chunk_text()
def stream_json_chunks(byte_chunks, on_item_callback=None, max_item_bytes=16 * 1024 * 1024, strict_suffix=True) -> dict:
    'Stream any iterable of byte chunks without ever materialising all rows in a list.'; r = _IncrementalArrayReader(byte_chunks, max_item_bytes=max_item_bytes, strict_suffix=strict_suffix); r._take_array_open(); count, dict_rows, other_rows, fields, overflow = (0, 0, 0, set(), False); after_comma = False
    while True:
        if not r._skip_ws_to_next():
            raise ToolInputError('invalid_json_stream', 'invalid_json_stream')
        ch = r.buf[r.pos]
        if ch == ']':
            if after_comma:
                raise ToolInputError('invalid_json_stream', 'invalid_json_stream')
            r.pos += 1; r._compact_consumed(); break
        item = r._decode_one_value(); count += 1
        if isinstance(item, dict):
            dict_rows += 1
            for key in item.keys():
                if key in fields:
                    continue
                if len(fields) < 128:
                    fields.add(key)
                else:
                    overflow = True
        else:
            other_rows += 1
        if on_item_callback is not None:
            on_item_callback(item)
        r._compact_consumed()
        if not r._skip_ws_to_next():
            raise ToolInputError('invalid_json_stream', 'invalid_json_stream')
        sep = r.buf[r.pos]
        if sep == ']':
            r.pos += 1; r._compact_consumed(); break
        if sep != ',':
            raise ToolInputError('invalid_json_stream', 'invalid_json_stream')
        r.pos += 1; r._compact_consumed(); after_comma = True
    r._finish_suffix_after_bracket(); return {'row_count': count, 'record_count': count, 'dict_rows': dict_rows, 'other_value_rows': other_rows, 'field_names': sorted(fields), 'field_count_capped_at_128': overflow, 'bytes_streamed': r.bytes_read, 'json_render_valid': True}
def _file_byte_chunks(fh, block_size=262144):
    while True:
        block = fh.read(block_size)
        if not block:
            break
        yield block
def stream_json_records(path, on_item_callback=None, max_item_bytes=16 * 1024 * 1024, strict_suffix=True) -> dict:
    """Incremental streaming parser for a JSON-array file on disk."""
    with open(path, 'rb') as fh:
        return stream_json_chunks(_file_byte_chunks(fh, 262144), on_item_callback=on_item_callback,
                                  max_item_bytes=max_item_bytes, strict_suffix=strict_suffix)
def check_stderr_traceback(path, max_bytes=16 * 1024 * 1024) -> bool:
    'Bounded chunked substring scan (never loads stderr whole into RAM).'; p = Path(path)
    if not p.is_file() or p.stat().st_size == 0:
        return False
    limit, scanned, carry = int(max_bytes), 0, b''
    with open(p, 'rb') as fh:
        while scanned < limit and carry.find(TRACE_NEEDLE) < 0:
            want = min(1024 * 1024, limit - scanned); block = fh.read(want)
            if not block:
                break
            scanned += len(block); merged = carry + block
            if TRACE_NEEDLE in merged:
                return True
            carry = merged[-(len(TRACE_NEEDLE) - 1):]
    return TRACE_NEEDLE in carry
def small_sample_row(item):
    """Sanitize sample values for compact disk sample_rows.json without keeping big strings."""
    def cut(value, depth=0):
        if isinstance(value, str):
            return value[:160]
        if value is None or isinstance(value, (int, float, bool)):
            return value
        if isinstance(value, list) and depth < 2:
            return [cut(x, depth + 1) for x in value[:5]]
        if isinstance(value, dict) and depth < 2:
            return {str(k)[:40]: cut(v, depth + 1) for k, v in list(value.items())[:8]}
        return '<' + type(value).__name__ + '>'
    if isinstance(item, dict):
        return {str(k)[:60]: cut(v) for k, v in list(item.items())[:32]}
    return cut(item)
def _kernel32():
    lib = ctypes.WinDLL('kernel32', use_last_error=True); lib.OpenProcess.argtypes, lib.OpenProcess.restype = ([ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p); lib.CloseHandle.argtypes, lib.CloseHandle.restype = ([ctypes.c_void_p], ctypes.c_int); lib.WaitForSingleObject.argtypes, lib.WaitForSingleObject.restype = ([ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32); return lib
def owner_pid_proven_dead(pid):
    if os.name != 'nt' or not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    lib = _kernel32(); h = lib.OpenProcess(1048576, 0, int(pid))
    if not h:
        return True
    try:
        return int(lib.WaitForSingleObject(h, 0)) == 0
    finally:
        lib.CloseHandle(h)
def heavy_lock_owner_stale(ldir: Path) -> bool:
    try:
        op = ldir / 'owner.json'; jar = json.loads(op.read_text(encoding='utf-8')) if op.is_file() and op.stat().st_size <= 16384 else None
        if isinstance(jar, dict) and owner_pid_proven_dead(jar.get('pid')):
            return True
    except (OSError, ValueError):
        jar = None
    try:
        return time.time() - ldir.stat().st_mtime > 240.0
    except OSError:
        return False
@contextlib.contextmanager
def acquire_heavy_tool_lock(custom_lock_dir_path, label, timeout_s=180.0, poll_interval_s=1.5):
    ldir, token = (Path(custom_lock_dir_path), secrets.token_hex(6)); deadline, info = (time.monotonic() + float(timeout_s), {'lock_dir': str(ldir), 'token': token, 'released': False, 'token_mismatch_on_release': False})
    while True:
        try:
            ldir.mkdir()
        except FileExistsError:
            if heavy_lock_owner_stale(ldir):
                with contextlib.suppress(OSError):
                    os.unlink(ldir / 'owner.json')
                with contextlib.suppress(OSError):
                    os.rmdir(ldir)
                if not ldir.exists():
                    continue
            if time.monotonic() >= deadline:
                raise HeavyToolLockTimeout('heavy tool lock timeout after ' + str(timeout_s) + 's')
            time.sleep(min(float(poll_interval_s), max(0.05, deadline - time.monotonic()))); continue
        with open(ldir / 'owner.json', 'w', encoding='utf-8') as fh:
            json.dump({'pid': int(os.getpid()), 'started': time.time(), 'label': str(label), 'token': token}, fh)
        break
    try:
        yield info
    finally:
        info['token_mismatch_on_release'] = not current_lock_token_matches(ldir, token) if _lock_still_here(ldir) else False; info['released'] = release_heavy_tool_lock(ldir, token)
def _lock_still_here(ldir: Path) -> bool:
    return ldir.exists()
def current_lock_token_matches(ldir: Path, token: str) -> bool:
    try:
        cur = json.loads((ldir / 'owner.json').read_text(encoding='utf-8')); return isinstance(cur, dict) and cur.get('token') == token
    except (OSError, ValueError):
        return False
def release_heavy_tool_lock(lock_dir, token) -> bool:
    ldir = Path(lock_dir)
    if not current_lock_token_matches(ldir, str(token)):
        return False
    with contextlib.suppress(OSError):
        os.unlink(ldir / 'owner.json')
    with contextlib.suppress(OSError):
        os.rmdir(ldir)
    return not ldir.exists()
class MemoryStatEx(ctypes.Structure):
    _fields_ = [('dwLength', ctypes.c_uint32), ('dwMemoryLoad', ctypes.c_uint32), ('ullTotalPhys', ctypes.c_ulonglong),
                ('ullAvailPhys', ctypes.c_ulonglong), ('ullTotalPageFile', ctypes.c_ulonglong), ('ullAvailPageFile', ctypes.c_ulonglong),
                ('ullTotalVirtual', ctypes.c_ulonglong), ('ullAvailVirtual', ctypes.c_ulonglong), ('ullAvailExtendedVirtual', ctypes.c_ulonglong)]
def query_host_memory_status():
    lib = ctypes.WinDLL('kernel32', use_last_error=True); lib.GlobalMemoryStatusEx.argtypes, lib.GlobalMemoryStatusEx.restype = ([ctypes.POINTER(MemoryStatEx)], ctypes.c_int); m = MemoryStatEx(); m.dwLength = ctypes.sizeof(MemoryStatEx)
    if not lib.GlobalMemoryStatusEx(ctypes.byref(m)):
        raise OSError('GlobalMemoryStatusEx failed')
    return {'avail_phys': int(m.ullAvailPhys), 'avail_pagefile': int(m.ullAvailPageFile)}
def host_memory_sufficient(avail_phys, avail_pagefile):
    return int(avail_phys) >= int(1.5 * 1024 ** 3) and int(avail_pagefile) >= int(2.2 * 1024 ** 3)
def wait_for_host_memory_ready(timeout_s=45.0, interval_s=3.0, probe_fn=None, sleeper=time.sleep):
    probe, deadline = probe_fn or query_host_memory_status, time.monotonic() + float(timeout_s)
    while True:
        try:
            row = probe()
            if host_memory_sufficient(row['avail_phys'], row['avail_pagefile']):
                return True
        except (OSError, KeyError):
            return False
        if time.monotonic() >= deadline:
            return False
        sleeper(min(float(interval_s), max(0.01, deadline - time.monotonic())))
wait_for_host_commit_ready = wait_for_host_memory_ready
class _NoLockContext:
    def __enter__(self):
        return {'lock_dir': None, 'heavy': False}
    def __exit__(self, exc_type, exc, tb):
        return False
def heavy_context(enabled: bool, label: str):
    return acquire_heavy_tool_lock(HEAVY_LOCK_DIR, label) if enabled else _NoLockContext()
def is_real_volatility_file(resolved_entry_path) -> bool:
    p = Path(resolved_entry_path).resolve(); return (p.parent / 'vol_install_ownership.json').is_file() or (p.parent.parent / 'vol_install_ownership.json').is_file()
def requires_heavy_lock(entry_path, explicit_heavy=None, real_volatility_flag=False):
    if explicit_heavy is not None:
        return bool(explicit_heavy)
    return bool(str(entry_path or '').strip().lower().endswith('.exe') or real_volatility_flag)
def kill_spawned_child_pid_tree(proc, log_dir):
    pid_int = int(proc.pid); argv_tk = ['taskkill', '/PID', str(pid_int), '/T', '/F']; result_meta = {'taskkill_argv': argv_tk, 'taskkill_rc': None, 'direct_handle_kill_used': False}; Path(log_dir).mkdir(parents=True, exist_ok=True)
    try:
        with open(Path(log_dir) / 'taskkill_stdout.bin', 'ab') as ofh, open(Path(log_dir) / 'taskkill_stderr.bin', 'ab') as efh:
            done = subprocess.run(argv_tk, shell=False, stdin=subprocess.DEVNULL, stdout=ofh, stderr=efh, timeout=20, creationflags=CREATE_NO_WINDOW); result_meta['taskkill_rc'] = int(done.returncode)
    except Exception as exc:  # noqa: BLE001 - keep direct Popen handle fallback path safe
        result_meta['taskkill_exception_type'] = type(exc).__name__
    if proc.poll() is None:
        result_meta['direct_handle_kill_used'] = True
        with contextlib.suppress(OSError):
            proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=15)
    result_meta['child_reaped'] = proc.poll() is not None; return result_meta
def spawn_with_binary_handles(argv, stdout_file, stderr_file, cwd_dir, timeout_s, env_map, on_spawn=None):
    out_p, err_p, wd = (Path(stdout_file), Path(stderr_file), Path(cwd_dir).resolve()); out_p.parent.mkdir(parents=True, exist_ok=True); err_p.parent.mkdir(parents=True, exist_ok=True); timed_out, kill_info, t_start = (False, {}, time.monotonic())
    with contextlib.ExitStack() as stack:
        ofh, efh = stack.enter_context(open(out_p, 'wb')), stack.enter_context(open(err_p, 'wb'))
        try:
            proc = subprocess.Popen([str(a) for a in argv], shell=False, stdin=subprocess.DEVNULL, stdout=ofh, stderr=efh,
                                    cwd=str(wd), env=dict(os.environ) if env_map is None else dict(env_map), creationflags=CREATE_NO_WINDOW)
        except OSError as exc:
            raise ToolInputError(f'could not spawn Volatility child: {exc}', 'vol_child_spawn_failed') from exc
        child_pid = int(proc.pid)
        if on_spawn:
            on_spawn(child_pid)
        try:
            proc.wait(timeout=float(timeout_s))
        except subprocess.TimeoutExpired:
            timed_out, kill_info = True, kill_spawned_child_pid_tree(proc, err_p.parent)
        finally:
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.kill()
            if proc.returncode is None:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=10)
        final_rc = int(proc.returncode) if proc.returncode is not None else -1
    return {'pid': child_pid, 'returncode': final_rc, 'timed_out': timed_out, 'kill_info': kill_info,
            'elapsed_ms': int((time.monotonic() - t_start) * 1000), 'stdout_path': str(out_p), 'stderr_path': str(err_p)}
def run_vol_child_policy(argv, stdout_target, stderr_target, cwd_dir, timeout_s, env_map, need_heavy, label, ready_wait=45.0):
    try:
        with heavy_context(need_heavy, label) as lock_info:
            ldir = Path(lock_info['lock_dir']) if lock_info.get('lock_dir') else None
            if need_heavy and not wait_for_host_memory_ready(ready_wait, 3.0):
                return {'ran': False, 'returncode': None, 'timed_out': False, 'pid': None, 'deferred_reason': 'host_commit_pressure_deferred_run',
                        'heavy_lock_used': need_heavy, 'stdout_path': str(stdout_target), 'stderr_path': str(stderr_target)}
            def after_spawn_touch(_child_id):
                if ldir is not None and ldir.exists():
                    with contextlib.suppress(OSError):
                        os.utime(ldir, None)
            res = spawn_with_binary_handles(argv, stdout_target, stderr_target, cwd_dir, timeout_s, env_map, on_spawn=after_spawn_touch); res.update({'ran': True, 'deferred_reason': None, 'heavy_lock_used': need_heavy}); return res
    except HeavyToolLockTimeout:
        return {'ran': False, 'returncode': None, 'timed_out': False, 'pid': None, 'deferred_reason': 'heavy_tool_lock_timeout',
                'heavy_lock_used': need_heavy, 'stdout_path': str(stdout_target), 'stderr_path': str(stderr_target)}
def extract_zip_safely(zip_path, dest_dir, max_total_bytes=1536 * 1024 * 1024, max_members=50000) -> dict:
    dest = Path(dest_dir).resolve(); dest.mkdir(parents=True, exist_ok=True); infos, count_total = ([], 0)
    with zipfile.ZipFile(str(zip_path), 'r') as zf:
        members = zf.infolist()
        if not members or len(members) > max_members:
            raise ToolInputError('zip member count empty or exceeds cap', 'zip_member_count')
        validate_archive_names([m.filename for m in members]); total_declared = 0
        for info in members:
            unix_type = stat.S_IFMT((info.external_attr >> 16) & 0xFFFF)
            if unix_type == stat.S_IFLNK or (unix_type not in (0, stat.S_IFREG, stat.S_IFDIR)):
                raise ToolInputError('zip contains symlink or special member: ' + info.filename, 'zip_symlink_refused')
            total_declared += int(info.file_size); infos.append(info)
            if info.file_size > 1024 ** 3:
                raise ToolInputError('single uncompressed zip entry exceeds 1 GiB', 'zip_entry_bomb_cap')
        if total_declared > max_total_bytes:
            raise ToolInputError('zip uncompressed total exceeds byte cap', 'zip_total_bomb_cap')
        free_bytes = shutil.disk_usage(str(dest)).free
        if free_bytes < total_declared + 256 * 1024 * 1024:
            raise ToolInputError('insufficient free disk before extracting zip', 'low_disk_for_zip')
        written_total, extracted_files = 0, 0
        for info in infos:
            rel_pure = info.filename.replace('\\', '/'); target = ensure_under(dest, dest / rel_pure)
            if info.is_dir() or rel_pure.endswith('/'):
                target.mkdir(parents=True, exist_ok=True); continue
            target.parent.mkdir(parents=True, exist_ok=True); count_total += 1; entry_written = 0
            with zf.open(info, 'r') as src, open(target, 'wb') as dst_fh:
                while True:
                    block = src.read(1024 * 1024)
                    if not block:
                        break
                    entry_written += len(block)
                    if entry_written > max(1024 * 1024, info.file_size * 2 + 1024):
                        raise ToolInputError('zip stream size exceeded declared member ratio', 'zip_stream_growth_refused')
                    dst_fh.write(block); written_total += len(block)
                    if written_total > max_total_bytes:
                        raise ToolInputError('actual extracted bytes exceeded cap', 'zip_actual_byte_cap')
            extracted_files += 1
            if not target.resolve().is_relative_to(dest) or target.is_symlink():
                raise ToolInputError('post-unpack file outside dest or symlink', 'zip_post_escape')
    return {'files_extracted': extracted_files, 'entries_processed': count_total, 'total_uncompressed_bytes': sum(m.file_size for m in infos)}
def parse_requirement_lines(text: str) -> list:
    out = []
    for raw in (text or '').splitlines():
        s = raw.strip()
        if not s or s.startswith('#') or s.startswith('-') or s == '.' or s.startswith('./'):
            continue
        s = re.sub(r'\s+#.*$', '', s).strip()
        if not s:
            continue
        if len(s) > 512 or '\x00' in s or any(c in s for c in ('\r', '\n')):
            raise ToolInputError('requirement line has unsafe characters or length', 'unsafe_requirement_line')
        out.append(s)
    return out
def requirements_with_core_packages(existing_lines, essentials=('pefile', 'capstone')) -> list:
    result, bases = list(existing_lines), set()
    for item in existing_lines:
        m = re.match(r'^([A-Za-z0-9][A-Za-z0-9_.-]*)', item)
        if m:
            bases.add(m.group(1).lower())
    for pkg in essentials:
        if pkg.lower() not in bases:
            result.append(pkg); bases.add(pkg.lower())
    return result
def download_guard_url(url: str) -> None:
    u = urllib.parse.urlsplit(str(url))
    if u.scheme != 'https' or u.username or u.password or u.port not in (None, 443) or (u.hostname or '').lower() not in ZIP_HOSTS:
        raise ToolInputError('network URL rejected by official HTTPS host allowlist: ' + str(url)[:120], 'download_url_rejected')
def download_stream_to_file(url, dest_file, max_bytes=VOL_ZIP_MAX_BYTES, publisher_digest=None, expected_sha256=None, timeout=180) -> dict:
    download_guard_url(str(url)); wanted_digest = None
    if publisher_digest not in (None, ''):
        text = str(publisher_digest).lower().strip(); hex_part = text[7:] if text.startswith('sha256:') else text
        if re.fullmatch(r'[0-9a-f]{64}', hex_part) is None:
            raise ToolInputError('publisher digest not a valid sha256 string', 'publisher_digest_invalid')
        wanted_digest = hex_part
    if expected_sha256 and wanted_digest and expected_sha256.lower() != wanted_digest:
        raise ToolInputError('publisher digest conflicts with explicit expected sha256', 'publisher_digest_conflict')
    final_want = expected_sha256 or wanted_digest; dest = Path(dest_file); part = Path(str(dest) + '.part'); dest.parent.mkdir(parents=True, exist_ok=True); part.unlink(missing_ok=True); total, h, response_final = (0, hashlib.sha256(), str(url))
    try:
        req = urllib.request.Request(str(url), headers={'User-Agent': 'ReMemoryForensics-headless/1.0'})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            response_final = resp.geturl(); download_guard_url(response_final); hdr = resp.headers.get('Content-Length')
            if hdr is not None:
                hdr_int = int(hdr) if str(hdr).isdigit() else -1
                if hdr_int < 0 or hdr_int > max_bytes:
                    raise ToolInputError('download Content-Length outside byte cap', 'content_length_over_cap')
            with open(part, 'wb') as fh:
                while True:
                    buf = resp.read(min(512 * 1024, max_bytes + 1 - total))
                    if not buf:
                        break
                    total += len(buf)
                    if total > max_bytes:
                        raise ToolInputError('network stream exceeded maximum byte cap', 'download_stream_cap_exceeded')
                    fh.write(buf); h.update(buf)
        digest = h.hexdigest(); disk_sha = sha256_file(part)
        if disk_sha != digest:
            raise ToolInputError('written artifact sha256 differs from streamed hash', 'written_hash_discrepancy')
        if final_want and digest != str(final_want).lower():
            raise ToolInputError('download SHA256 mismatch against publisher/pin', 'download_publisher_digest_mismatch')
        os.replace(part, dest)
    except BaseException:
        part.unlink(missing_ok=True); raise
    return {'dest_path': str(dest), 'final_url': response_final, 'bytes': total, 'sha256': digest}
def pip_install_into_site(python_exe, req_lines, site_dir, log_dir, timeout_s=480.0):
    'Injectable production pip target installer (never invoked by offline unit tests).'; timeout_val = min(480.0, max(1.0, float(timeout_s))); work_dir = Path(log_dir).parent; cmd = [resolve_python_executable(python_exe), '-B', '-m', 'pip', 'install', '--disable-pip-version-check', '--no-input', '--target', str(site_dir)] + [str(r) for r in req_lines]; env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PIP_DISABLE_PIP_VERSION_CHECK='1')
    try:
        with heavy_context(True, 'volatility pip site dependency install'):
            if not wait_for_host_memory_ready(45.0, 3.0):
                return {'returncode': None, 'timed_out': False, 'deferred_reason': 'host_commit_pressure_deferred_run', 'ran': False}
            with contextlib.ExitStack() as stack:
                out_fh = stack.enter_context(open(Path(log_dir).with_name('pip_install_stdout.log'), 'wb')); err_fh = stack.enter_context(open(Path(log_dir).with_name('pip_install_stderr.log'), 'wb')); proc = subprocess.Popen(cmd, shell=False, stdin=subprocess.DEVNULL, stdout=out_fh, stderr=err_fh, cwd=str(work_dir), env=env, creationflags=CREATE_NO_WINDOW)
                try:
                    proc.wait(timeout=timeout_val)
                except subprocess.TimeoutExpired:
                    return_after_kill = kill_spawned_child_pid_tree(proc, err_fh.name); return {'returncode': proc.returncode, 'timed_out': True, 'deferred_reason': None, 'ran': True, 'kill_info': return_after_kill}
            return {'returncode': proc.returncode, 'timed_out': False, 'deferred_reason': None, 'ran': True, 'argv': cmd}
    except HeavyToolLockTimeout:
        return {'returncode': None, 'timed_out': False, 'deferred_reason': 'heavy_tool_lock_timeout', 'ran': False}
def pip_list_into_text(python_exe, site_dir, text_out_path):
    cmd = [resolve_python_executable(python_exe), '-B', '-m', 'pip', 'list', '--path', str(site_dir)]; err_path = Path(str(text_out_path) + '.stderr')
    with open(text_out_path, 'wb') as ofh, open(err_path, 'wb') as efh:
        proc = subprocess.Popen(cmd, shell=False, stdin=subprocess.DEVNULL, stdout=ofh, stderr=efh, creationflags=CREATE_NO_WINDOW, cwd=str(Path(text_out_path).parent))
        try:
            proc.wait(timeout=90)
        except subprocess.TimeoutExpired:
            kill_spawned_child_pid_tree(proc, err_path.parent)
    raw_small = read_bytes_bounded(text_out_path, 4 * 1024 * 1024); low = decode_child_text(raw_small).lower(); size_b, digest = (Path(text_out_path).stat().st_size, sha256_file(text_out_path)); return {'pip_list_bytes': size_b, 'pip_list_sha256': digest, 'returncode': int(proc.returncode or 0), 'pefile_present': bool(re.search('(?m)^pefile\\s', low)), 'capstone_present': bool(re.search('(?m)^capstone', low))}
def validate_site_dirs(site_dirs, must_exist=True):
    out = []
    for raw in site_dirs or []:
        if isinstance(raw, list):
            out.extend(validate_site_dirs(raw, must_exist=must_exist)); continue
        p = Path(str(raw)).expanduser()
        if must_exist and not p.is_dir():
            raise ToolInputError('--site-packages dir does not exist: ' + str(p), 'site_packages_missing')
        out.append(str(p.resolve()) if p.exists() else str(raw))
    return out
def resolve_vol_entry(vol_root):
    raw = Path(vol_root).expanduser()
    if not raw.exists():
        raise ToolInputError('vol-root path does not exist: ' + str(raw), 'vol_root_missing')
    root = raw.resolve()
    if root.is_dir():
        script = root / 'vol.py'
        if script.is_file():
            return script.resolve(), 'script'
        exes = sorted(p for p in root.glob('*.exe') if p.is_file() and p.name.lower().startswith('vol')) or sorted(p for p in root.iterdir() if p.is_file() and p.suffix.lower() == '.exe')
        if exes:
            return exes[0].resolve(), 'exe'
        raise ToolInputError('directory vol-root contains neither vol.py nor a .exe entry: ' + str(root), 'vol_entry_missing')
    if root.is_file() and root.suffix.lower() in ('.py', '.exe'):
        return root, 'script' if root.suffix.lower() == '.py' else 'exe'
    raise ToolInputError('vol-root file must be an existing .py or .exe path', 'vol_entry_invalid')
def resolve_python_executable(python_exe, must_exist=True) -> str:
    name = str(python_exe or sys.executable); direct = Path(name).expanduser()
    if direct.is_file():
        return str(direct.resolve())
    found = shutil.which(name)
    if found and Path(found).is_file():
        return str(Path(found).resolve())
    if not must_exist:
        return name
    raise ToolInputError('python-exe not located: ' + name, 'python_missing')
def build_vol_base_argv(entry_path, entry_kind, python_exe=None) -> list:
    if entry_kind == 'script':
        py = resolve_python_executable(python_exe or sys.executable); return [py, '-B', str(entry_path)]
    return [str(entry_path)]
def read_bytes_bounded(file_path, max_read=4 * 1024 * 1024) -> bytes:
    p = Path(file_path)
    if not p.exists():
        return b''
    with open(p, 'rb') as fh:
        return fh.read(max_read)
def write_collection_receipt(run_dir, action, child_argv, binary_sha, returncode, timed_out, before_map, after_map, report, artifact_names, log_names, validation_level):
    root = Path(run_dir).resolve(); art_list = [rel_file_meta(root / n, root) for n in artifact_names if (root / n).is_file()]; log_list = [rel_file_meta(root / n, root) for n in log_names if (root / n).is_file()]; input_ok = bool(before_map) and before_map == after_map
    doc = {'tool': 'ReMemoryForensics', 'action': action, 'created_utc': datetime.now(timezone.utc).isoformat(), 'argv': [str(x) for x in child_argv], 'binary_sha': binary_sha, 'returncode': returncode, 'timed_out': bool(timed_out), 'input_unchanged': input_ok, 'input_hashes_before': before_map, 'input_hashes_after': after_map, 'status': report.get('status', 'pass'), 'ok': bool(report.get('ok', True)), 'validation_level': validation_level, 'reasons': list(report.get('reasons', [])), 'artifacts': art_list, 'logs': log_list}
    rp = write_run_receipt(root, doc); return (rp, doc)
def summarize_vol_help(raw_text, returncode, timed_out, stderr_traceback_seen, entry_path):
    text = str(raw_text or ''); help_signal = bool(re.search('(\\busage\\b|--help|windows\\.pslist|vol\\.py)', text, flags=re.I)) or len(text.strip()) >= 200; pslist_token = 'windows.pslist' in text; versions = [s.strip()[:120] for s in re.findall('(?:Volatility[^\\r\\n]{0,70}|\\b[0-9]+\\.[0-9]+\\.[0-9]+\\b)', text, re.I)[:6]]; messages = []
    for pat in ('ModuleNotFoundError', 'ImportError', 'Traceback', 'error'):
        messages.extend(m[:120] for m in re.findall(pat + r'[^\r\n]{0,110}', text, re.I)[:4])
    ready = bool(returncode == 0 and (not timed_out) and help_signal and (not stderr_traceback_seen)); return {'ready': ready, 'help_signal_present': help_signal, 'windows_pslist_token_found': pslist_token, 'windows_pslist_present': pslist_token, 'version_signals': versions, 'dependency_not_ready_messages': messages[:12], 'stderr_traceback_present': stderr_traceback_seen, 'help_length_chars': len(text), 'probed_entry_file': str(entry_path)}
def vol_status_probe(vol_root, python_exe=None, site_dirs=None, timeout_s=30.0, out_dir=None, validation_level='offline_fake_harness_validated'):
    import tempfile
    if not (1.0 <= float(timeout_s) <= 900.0):
        raise ToolInputError('status timeout_s must be in 1..900', 'status_timeout_bad')
    entry, kind = resolve_vol_entry(vol_root); site_clean = validate_site_dirs(site_dirs or [], must_exist=True); py = resolve_python_executable(python_exe or sys.executable) if kind == 'script' else None; env_map = build_plugin_child_env(site_clean); argv = build_vol_base_argv(entry, kind, py) + ['-h']; entry_sha_before = sha256_file(entry)
    with contextlib.ExitStack() as stack:
        run_dir = new_run_directory(out_dir, 'vol_status') if out_dir else Path(stack.enter_context(tempfile.TemporaryDirectory())); cwd_dir = run_dir / 'probe_cwd'; cwd_dir.mkdir(exist_ok=True); out_path, err_path = (run_dir / 'help_stdout.bin', run_dir / 'stderr.bin'); pr = run_vol_child_policy(argv, out_path, err_path, cwd_dir, float(timeout_s), env_map, False, 'vol-status-help'); trace_seen = check_stderr_traceback(err_path) if err_path.exists() else False
        report = summarize_vol_help(decode_child_text(read_bytes_bounded(out_path)) if pr['ran'] else '', pr['returncode'], pr['timed_out'], trace_seen, entry); reasons = [] if pr['ran'] else [pr.get('deferred_reason') or 'probe_not_run']
        report.update({'returncode': pr['returncode'], 'timed_out': bool(pr['timed_out']), 'command_argv': argv, 'status': 'pass', 'ok': True,
                       'reasons': reasons, 'timeout_s_bound': float(timeout_s), 'validation_level': validation_level, 'input_unchanged': True})
        if out_dir:
            atomic_json(run_dir / 'status_report.json', report); rp, rec = write_collection_receipt(run_dir, 'status', argv, entry_sha_before, pr['returncode'], pr['timed_out'], {str(entry): entry_sha_before}, {str(entry): sha256_file(entry)}, report, ['status_report.json'], ['help_stdout.bin', 'stderr.bin'], validation_level); report.update({'receipt_path': str(rp), 'receipt_hash': rec['receipt_hash'], 'binary_sha': rec['binary_sha'], 'run_dir': str(run_dir)})
        return 0, report
def _remove_cache_subdir_named(cache_root: Path, folder: Path, required_prefix: str):
    p, c = Path(folder), Path(cache_root).resolve()
    if p.exists() and p.is_dir() and not p.is_symlink() and p.resolve().parent == c and p.name.startswith(required_prefix):
        shutil.rmtree(p.resolve())
def _install_staged_source_into_cache(cache_root: Path, staged_source_dir: Path) -> Path:
    target, old = (Path(cache_root) / 'source', Path(cache_root) / ('source_old_layout_' + secrets.token_hex(3))); dest = Path(staged_source_dir); expect_c = Path(cache_root).resolve()
    if dest.parent.resolve() != expect_c or not dest.name.startswith('source_flat_'):
        raise ToolInputError('staged source path outside cache root contract', 'source_layout_path_refused')
    had_old = target.exists()
    if had_old:
        os.rename(target, old)
    try:
        os.rename(dest, target)
    except OSError as exc:
        if had_old and not target.exists() and old.exists():
            os.rename(old, target)
        raise ToolInputError('swapping normalized Volatility source failed: ' + str(exc), 'source_swap_failed') from exc
    _remove_cache_subdir_named(expect_c, old, 'source_old_layout_'); return target.resolve()
def _download_unpack_vol_source(cache: Path, dl_dir: Path, publisher_sha256, expected_zip_sha256):
    rel_json_file = dl_dir / 'github_latest_release.json'; download_stream_to_file(VOL_RELEASE_API, rel_json_file, max_bytes=8 * 1024 * 1024, timeout=45); meta = json.loads(read_small_text(rel_json_file, 8 * 1024 * 1024))
    if not isinstance(meta, dict):
        raise ToolInputError('github release metadata root not an object', 'release_api_json_bad')
    tag_name, zip_url = (str(meta.get('tag_name') or ''), str(meta.get('zipball_url') or '')); download_guard_url(zip_url)
    if not tag_name or not zip_url:
        raise ToolInputError('release JSON missing tag_name or zipball_url', 'release_api_fields_missing')
    auto_pub = next((a.get('digest') for a in meta.get('assets') or [] if isinstance(a, dict) and str(a.get('browser_download_url') or '') == zip_url and a.get('digest')), None); chosen_pub = publisher_sha256 or auto_pub; safe_tag = re.sub('[^A-Za-z0-9_.-]', '_', tag_name)[:80]; zip_file = dl_dir / ('volatility3_' + safe_tag + '.zip')
    zip_info = download_stream_to_file(zip_url, zip_file, max_bytes=VOL_ZIP_MAX_BYTES, publisher_digest=chosen_pub, expected_sha256=expected_zip_sha256, timeout=240); extract_tmp = cache / ('extract_vol_zip_' + secrets.token_hex(4)); extract_tmp.mkdir(); layout_sum = {}
    try:
        zip_stats = extract_zip_safely(zip_info['dest_path'], extract_tmp); stage_flat = cache / ('source_flat_' + secrets.token_hex(4)); layout_sum = make_source_layout_clean(extract_tmp, stage_flat); layout_sum.update(zip_stats); source_final = _install_staged_source_into_cache(cache, stage_flat)
    finally:
        _remove_cache_subdir_named(cache, extract_tmp, 'extract_vol_zip_')
    return {'ok_download': True, 'cache_dir': cache, 'rel_json_file': rel_json_file, 'tag_name': tag_name, 'zipball_url': zip_url,
            'zip_path': zip_info['dest_path'], 'zip_sha256': zip_info['sha256'], 'zip_bytes': zip_info['bytes'], 'publisher_digest_applied': chosen_pub,
            'source_dir': source_final, 'zip_layout_facts': layout_sum, 'failure_reason': None}
def _assemble_install_outcome(cache: Path, inner_src: Path, req_lines: list, pip_facts: dict, inv_facts: dict, reasons: list, prepped: dict, pip_timeout_s, art_paths, pip_inv_file):
    install_ok = not reasons and pip_facts.get('ran') and (pip_facts.get('returncode') == 0) and (not pip_facts.get('timed_out')) and (inner_src is not None) and (Path(inner_src) / 'vol.py').is_file(); status_str, ok_code = ('pass' if install_ok else 'fail', 0 if install_ok else 1); rd = early_install_receipt_dict(status_str, install_ok, reasons, cache, art_paths, cache / 'pip'); rp = write_cache_receipt_atomic(cache, rd)
    summary = {'status': status_str, 'ok': install_ok, 'validation_level': 'offline_plan_only', 'cache_dir': str(cache), 'site_dir': str(cache / 'site'), 'vol_py_path': str(Path(inner_src) / 'vol.py') if inner_src else None, 'sanitized_requirement_count': len(req_lines), 'requirements_used_count': len(req_lines), 'core_dependencies_requested': ['pefile', 'capstone'], 'release_tag_name': prepped.get('tag_name') if prepped else None, 'zipball_url': prepped.get('zipball_url') if prepped else None, 'source_zip_sha256': prepped.get('zip_sha256') if prepped else None, 'source_zip_bytes': prepped.get('zip_bytes') if prepped else None, 'publisher_digest_applied_when_non_null': prepped.get('publisher_digest_applied') if prepped else None, 'pip_install_returncode': pip_facts.get('returncode'), 'pip_install_timed_out': bool(pip_facts.get('timed_out', False)), 'pip_timeout_requested_s': min(480.0, float(pip_timeout_s)), 'pip_list_inventory_metadata_file': str(pip_inv_file), 'pip_list_sha256': sha256_file(pip_inv_file) if Path(pip_inv_file).exists() else None, 'pip_list_bytes': Path(pip_inv_file).stat().st_size if Path(pip_inv_file).exists() else 0, 'deps_observed': {k: bool(inv_facts.get(k)) for k in ('pefile_present', 'capstone_present')}, 'receipt_path': str(rp), 'receipt_hash': rd['receipt_hash'], 'reasons': list(reasons[:20])}
    return ok_code, summary
def install_volatility(cache_dir, python_exe=None, pip_timeout_s=480.0, publisher_sha256=None, expected_zip_sha256=None):
    for opt_sha in (publisher_sha256, expected_zip_sha256):
        if opt_sha and not re.fullmatch(r'[0-9a-fA-F]{64}', str(opt_sha)):
            raise ToolInputError('expected SHA256 option must be 64 hex characters', 'bad_expected_sha256_hex')
    cache = safe_out_root(cache_dir); cache.mkdir(parents=True, exist_ok=True); dl_dir, pip_dir = (cache / 'downloads', cache / 'pip'); dl_dir.mkdir(exist_ok=True); pip_dir.mkdir(exist_ok=True); py_exe = resolve_python_executable(python_exe or sys.executable, must_exist=True); prepped = None
    try:
        prepped = _download_unpack_vol_source(cache, dl_dir, publisher_sha256, expected_zip_sha256); inner_src = prepped['source_dir']
    except ToolInputError:
        raise
    except Exception as exc:  # noqa: BLE001 - upstream/network errors return clean status fail exit 1
        rsn = [f'download_or_unpack_error:{type(exc).__name__}:{str(exc)[:350]}']; inv_f = pip_dir / 'pip_list_inventory.txt'; return _assemble_install_outcome(cache, cache / 'source', [], {'ran': False, 'returncode': None, 'timed_out': False}, {}, rsn, None, pip_timeout_s, [prepped['rel_json_file']] if prepped else [dl_dir / 'github_latest_release.json'], inv_f)
    min_r, max_r = (inner_src / 'requirements-minimal.txt', inner_src / 'requirements.txt'); chosen = min_r if min_r.is_file() else max_r if max_r.is_file() else None; req_raw = read_small_text(chosen, 1024 * 1024) if chosen else ''; req_lines = requirements_with_core_packages(parse_requirement_lines(req_raw), ('pefile', 'capstone')); chosen_label = chosen.name if chosen else 'core_only'; site_dir = cache / 'site'; site_dir.mkdir(exist_ok=True)
    atomic_json(pip_dir / 'used_requirements.json', {'chosen_file': chosen_label, 'requirements': req_lines}); pip_info = pip_install_into_site(py_exe, req_lines, site_dir, pip_dir / 'pip_install_stdout.log', min(480.0, float(pip_timeout_s))); inv_file = pip_dir / 'pip_list_inventory.txt'; inv_facts = pip_list_into_text(py_exe, site_dir, inv_file)
    reasons = [] if pip_info.get('ran') and pip_info.get('returncode') == 0 and (not pip_info.get('timed_out')) else ['pip_install_failed_or_deferred_returncode=' + str(pip_info.get('returncode'))]; owner_path = cache / 'vol_install_ownership.json'
    ownership = {'owner': 'ReMemoryForensics.install', 'source_directory': str(inner_src), 'vol_py_entry': str(inner_src / 'vol.py'), 'release_tag_name': prepped['tag_name'], 'zipball_url': prepped['zipball_url'], 'source_zip_sha256': prepped['zip_sha256'], 'site_dir': str(site_dir), 'installed_unix_time': time.time()}; atomic_json(owner_path, ownership)
    artifacts_cand = [prepped['rel_json_file'], Path(prepped['zip_path']), inner_src / 'vol.py', pip_dir / 'used_requirements.json', owner_path, inv_file]; return _assemble_install_outcome(cache, inner_src, req_lines, pip_info, inv_facts, reasons, prepped, pip_timeout_s, artifacts_cand, inv_file)
def early_install_receipt_dict(status_str, ok_bool, reasons_list, cache_root: Path, art_paths: list, logs_parent_dir: Path) -> dict:
    entries_art = []
    for p in art_paths:
        if p and Path(p).is_file():
            entries_art.append(rel_file_meta(p, cache_root))
    log_entries = [rel_file_meta(p, cache_root) for p in sorted(Path(logs_parent_dir).iterdir()) if p.is_file() and p.name not in ('pip_list_inventory.txt',)] if Path(logs_parent_dir).is_dir() else []
    return {'tool': 'ReMemoryForensics', 'action': 'install', 'created_utc': datetime.now(timezone.utc).isoformat(),
            'argv': ['install-vol-packages-into-cache'], 'binary_sha': sha256_file(__file__), 'returncode': 0 if ok_bool else 1, 'timed_out': False,
            'input_unchanged': True, 'status': status_str, 'ok': ok_bool, 'validation_level': 'offline_plan_only', 'reasons': reasons_list[:20],
            'artifacts': entries_art, 'logs': log_entries}
def write_cache_receipt_atomic(cache_root: Path, doc: dict) -> Path:
    return write_run_receipt(cache_root, doc, cache_root)
def help_contains_output_switch(help_text: str) -> bool:
    return bool(re.search(r'(?<![\w])(?:-o|--output)(?![\w-])|\bOUTPUT\b', help_text or ''))
def should_pass_output_directory(option_help_cached: bool, caller_pass_output_dir: bool, help_text: str) -> bool:
    return bool(option_help_cached or caller_pass_output_dir) and help_contains_output_switch(help_text)
def evaluate_pslist_strict_schema(plugin_name: str, row_count: int, lower_field_union, strict_enabled: bool):
    key_hits = 'pid' in lower_field_union and 'imagefilename' in lower_field_union if row_count else False; failed = bool(strict_enabled and plugin_name == 'windows.pslist' and (row_count > 0) and (not key_hits)); return (key_hits, failed)
def prepare_vol_run_context(args):
    if not (1 <= float(args.timeout_s) <= 3600):
        raise ToolInputError('run timeout_s must be an integer/float within 1..3600 seconds', 'run_timeout_out_of_range')
    req_min = int(args.require_min_rows)
    if isinstance(args.require_min_rows, bool) or req_min < 0:
        raise ToolInputError('--require-min-rows must be a non-negative integer', 'require_min_rows_negative')
    plugin_clean = sanitize_plugin_name(args.plugin); plugin_extra = sanitize_plugin_args(args.plugin_args_json); mem_path = Path(args.input_memory).expanduser()
    if not mem_path.is_file():
        raise ToolInputError('--input-memory does not exist or is not a regular file: ' + str(mem_path), 'input_memory_missing')
    mem_real = mem_path.resolve(); site_clean = validate_site_dirs(list(args.site_packages or []), True); provenance_path, provenance_sha = (None, None)
    if getattr(args, 'provenance_evidence', None):
        prov_p = Path(args.provenance_evidence).expanduser().resolve()
        if not prov_p.is_file() or prov_p.stat().st_size <= 0:
            raise ToolInputError('--provenance-evidence file missing or empty: ' + str(prov_p), 'provenance_file_invalid')
        provenance_path, provenance_sha = prov_p, sha256_file(prov_p)
    entry, kind = resolve_vol_entry(args.vol_root); py_exec = resolve_python_executable(args.python_exe or sys.executable) if kind == 'script' else None; base_argv = build_vol_base_argv(entry, kind, py_exec); run_dir = new_run_directory(args.out, 'vol_run'); cwd_dir = ensure_under(run_dir, run_dir / 'child_cwd'); cwd_dir.mkdir(); scratch_dir = ensure_under(run_dir, run_dir / 'plugin_output_scratch')
    scratch_dir.mkdir(); child_env = build_plugin_child_env(site_clean); entry_sha_before = sha256_file(entry)
    return {'entry': entry, 'kind': kind, 'base_argv': base_argv, 'plugin': plugin_clean, 'plugin_extra': plugin_extra,
            'mem_path': mem_real, 'site_dirs': site_clean, 'child_env': child_env, 'run_dir': run_dir, 'cwd_dir': cwd_dir,
            'scratch_dir': scratch_dir, 'require_min_rows': req_min, 'timeout_s': float(args.timeout_s), 'entry_sha': entry_sha_before,
            'provenance_path': provenance_path, 'provenance_sha': provenance_sha, 'strict_schema': bool(args.strict_schema)}
def run_help_probe_for_output_flag(ctx, pass_output_dir_flag):
    run_dir = ctx['run_dir']; fort, fef = (run_dir / 'help_probe_stdout.log', run_dir / 'help_probe_stderr.log'); tsec = min(30.0, max(2.0, ctx['timeout_s'])); pr = run_vol_child_policy(ctx['base_argv'] + ['-h'], fort, fef, run_dir, tsec, ctx['child_env'], False, 'vol-help-for-o-probe', ready_wait=5.0); help_text = decode_child_text(read_bytes_bounded(fort, 4 * 1024 * 1024)) if Path(fort).exists() and (not pr['timed_out']) else ''
    atomic_write_bytes(run_dir / 'help_cache.txt', help_text.encode('utf-8')); help_cached = bool(help_text.strip()) and pr['ran'] and (not pr['timed_out']) and (pr['returncode'] == 0); use_o = should_pass_output_directory(help_cached, pass_output_dir_flag, help_text); global_flags = ['-f', str(ctx['mem_path']), '-r', 'json'] + (['-o', str(ctx['scratch_dir'])] if use_o else [])
    final_argv = list(ctx['base_argv']) + global_flags + [ctx['plugin']] + list(ctx['plugin_extra']); return (final_argv, {'help_cached_for_run': help_cached, 'help_has_o_or_OUTPUT': help_contains_output_switch(help_text), 'output_dir_switch_used': use_o, 'plugin_output_scratch_dir': str(ctx['scratch_dir'])})
def parse_render_part_with_stats(raw_part_path):
    decoded_count = {'n': 0, 'ps_missing_lower_keys': 0}; samples = []
    def on_row(item):
        decoded_count['n'] += 1
        if isinstance(item, dict):
            lower_keys = {str(k).lower() for k in item.keys()}
            if not ('pid' in lower_keys and 'imagefilename' in lower_keys):
                decoded_count['ps_missing_lower_keys'] += 1
        if len(samples) < 3:
            samples.append(small_sample_row(item))
    try:
        info = stream_json_records(raw_part_path, on_item_callback=on_row, max_item_bytes=16 * 1024 * 1024, strict_suffix=True)
    except ToolInputError as p_err:
        code_name = getattr(p_err, 'code', 'invalid_json_stream') or 'invalid_json_stream'; stats = {'row_count': decoded_count['n'], 'dict_rows': 0, 'other_value_rows': 0, 'field_names': []}; return (False, stats, code_name, samples)
    info['ps_rows_missing_expected_keys'] = decoded_count['ps_missing_lower_keys']; return (True, info, None, samples)
def promote_render_or_mark_partial(run_dir: Path, raw_part: Path, renderer_clean: bool):
    final_render, partial_name = run_dir / 'render.json', run_dir / 'raw_render.partial'
    for old_path in (final_render, partial_name):
        if old_path.exists():
            old_path.unlink()
    if not raw_part.exists():
        return None, None, None
    if renderer_clean:
        os.replace(raw_part, final_render); selected = final_render
    else:
        os.replace(raw_part, partial_name); selected = partial_name
    return selected, ('render.json' if selected == final_render else 'raw_render.partial'), sha256_file(selected)
def collect_vol_runner_reason_codes(pr, json_ok, json_code, trace_seen, row_count, require_min, ps_failed, input_same):
    reasons = []
    def add(label):
        if label and label not in reasons:
            reasons.append(label)
    if pr.get('deferred_reason'):
        add(pr['deferred_reason'])
    if pr['timed_out']:
        add('volatility_timeout_killed_spawned_child_tree')
    elif pr['ran'] and pr['returncode'] != 0:
        add('volatility_plugin_returncode_nonzero')
    if not json_ok and not pr['timed_out'] and not pr.get('deferred_reason') and json_code:
        add('json_parse_' + str(json_code) if str(json_code).startswith('child_') else str(json_code))
    if trace_seen:
        add('renderer_stderr_traceback_detected')
    if row_count < require_min:
        add('row_count_below_requested_min')
    if ps_failed:
        add('pslist_schema_fields_missing')
    if not input_same:
        add('input_memory_image_file_changed_during_run')
    return reasons
def assess_forensic_run_outcome(ctx, final_argv, pass_out_meta, pr, sha_before_input, args, samples):
    run_dir = ctx['run_dir']; raw_part, stderr_file = (run_dir / 'raw_render.part', run_dir / 'stderr.bin'); sha_after_input = sha256_file(ctx['mem_path']) if ctx['mem_path'].is_file() else ''; input_same = sha_before_input == sha_after_input and bool(sha_before_input); trace_seen = check_stderr_traceback(stderr_file) if stderr_file.exists() else False; json_ok, json_code = (False, None)
    empty_stats = {'row_count': 0, 'dict_rows': 0, 'other_value_rows': 0, 'field_names': []}
    if not pr['ran'] or pr['timed_out']:
        json_code, stats = pr.get('deferred_reason') or ('child_timed_out' if pr['timed_out'] else 'child_deferred'), empty_stats
    elif raw_part.exists():
        json_ok, stats, json_code, samples = parse_render_part_with_stats(raw_part)
    else:
        json_code, stats = 'raw_render_part_missing', empty_stats
    atomic_json(run_dir / 'sample_rows.json', samples[:3]); row_count, dict_rows, other_rows = (int(stats['row_count']), int(stats.get('dict_rows', 0)), int(stats.get('other_value_rows', 0))); fields_lower = {str(k).lower() for k in stats.get('field_names', [])}; is_ps = ctx['plugin'] == 'windows.pslist'; keys_present = bool(is_ps and row_count > 0 and ('pid' in fields_lower) and ('imagefilename' in fields_lower))
    ps_schema_failed = bool(is_ps and ctx['strict_schema'] and (row_count > 0) and (not keys_present)); renderer_clean = bool(pr['ran'] and (not pr['timed_out']) and (pr['returncode'] == 0) and (not trace_seen) and json_ok and input_same); rendered_full, render_rel, render_sha = promote_render_or_mark_partial(run_dir, raw_part, renderer_clean)
    reasons = collect_vol_runner_reason_codes(pr, json_ok, json_code, trace_seen, row_count, ctx['require_min_rows'], ps_schema_failed, input_same); stem_ok = 'render.json'; chose_render = render_rel == stem_ok; render_json_path = str(rendered_full) if chose_render and rendered_full else None; partial_path_str = str(rendered_full) if not chose_render and rendered_full else None
    stderr_tail = decode_child_text(read_bytes_bounded(stderr_file, 4096))[-1000:] if stderr_file.exists() else ''; passed, prov_ok = (not reasons, ctx['provenance_path'] is not None); baseline_obj = {'input_memory_identity_basis': 'caller_supplied_provenance_evidence' if prov_ok else 'not_supplied_unverified_input_bytes'}
    report = {'status': 'pass' if passed else 'fail', 'ok': passed, 'wrapper_run_status': 'pass' if passed else 'fail', 'json_render_valid': bool(json_ok), 'render_json_completeness_clean': renderer_clean, 'returncode': pr['returncode'], 'timed_out': bool(pr['timed_out']), 'child_pid': pr.get('pid'), 'elapsed_ms': pr.get('elapsed_ms'), 'row_count': row_count, 'dict_rows': dict_rows, 'other_value_rows': other_rows, 'field_names_count': len(stats.get('field_names', [])), 'field_names': stats.get('field_names', []), 'bytes_streamed': stats.get('bytes_streamed', 0), 'json_stream_error_code': json_code, 'stderr_traceback_present': trace_seen, 'stderr_excerpt_tail': stderr_tail, 'render_json_path_on_disk': render_json_path, 'partial_render_path_on_disk': partial_path_str, 'rendered_file_sha256': render_sha, 'pslist_expected_keys_present': keys_present, 'require_min_rows': ctx['require_min_rows'], 'strict_schema_enforced': bool(ctx['strict_schema'] and is_ps), 'input_memory_path': str(ctx['mem_path']), 'input_memory_sha256_before': sha_before_input, 'input_memory_sha256_after': sha_after_input, 'input_unchanged': input_same, 'input_memory_image_identity_verified': prov_ok, **baseline_obj, 'provenance_evidence_sha256': ctx['provenance_sha'], 'forensic_interpretation_label': ZERO_FORENSIC_LABEL, 'forensic_interpretation_warning': TRACE_CAVEAT_TEXT, 'zero_rows_interpretation_warning': TRACE_CAVEAT_TEXT, 'positive_forensic_memory_image_analysis': 'untested', 'argv': final_argv, 'plugin': ctx['plugin'], 'reasons': reasons, 'reason_code': reasons[0] if reasons else None, 'validation_level': args.validation_level or 'offline_fake_harness_validated', **pass_out_meta}
    report.update(pass_out_meta); return report
def execute_vol_run(args):
    ctx = prepare_vol_run_context(args); final_argv, out_flag_meta = run_help_probe_for_output_flag(ctx, bool(args.pass_output_dir)); need_heavy = requires_heavy_lock(ctx['entry'], args.heavy, is_real_volatility_file(ctx['entry'])); ready_cap = min(45.0, max(1.0, float(getattr(args, 'heavy_ready_timeout_s', 45.0)))); before_hash = sha256_file(ctx['mem_path'])
    pr = run_vol_child_policy(final_argv, ctx['run_dir'] / 'raw_render.part', ctx['run_dir'] / 'stderr.bin', ctx['run_dir'], ctx['timeout_s'], ctx['child_env'], need_heavy, 'vol-plugin-run', ready_wait=ready_cap); report = assess_forensic_run_outcome(ctx, final_argv, out_flag_meta, pr, before_hash, args, []); run_dir = ctx['run_dir']; atomic_json(run_dir / 'forensic_run_summary.json', report)
    art_names = ['forensic_run_summary.json', 'sample_rows.json'] + (['render.json'] if (run_dir / 'render.json').exists() else []); other_names = []
    for p in sorted(run_dir.rglob('*')):
        if p.is_file() and p.name != 'receipt.json' and not p.name.endswith('.part'):
            rel_name = p.resolve().relative_to(run_dir.resolve()).as_posix()
            if rel_name not in art_names:
                other_names.append(rel_name)
    rc_num = pr['returncode'] if pr['returncode'] is not None else -1; rp, rec = write_collection_receipt(run_dir, 'run', final_argv, sha256_file(ctx['entry']), rc_num, pr['timed_out'], {str(ctx['mem_path']): before_hash}, {str(ctx['mem_path']): report['input_memory_sha256_after']}, report, art_names, other_names, report['validation_level'])
    summary_fields = ('status', 'ok', 'wrapper_run_status', 'json_render_valid', 'returncode', 'timed_out', 'row_count', 'dict_rows', 'other_value_rows', 'rendered_file_sha256', 'stderr_traceback_present', 'pslist_expected_keys_present', 'input_unchanged', 'input_memory_image_identity_verified', 'forensic_interpretation_label', 'forensic_interpretation_warning', 'validation_level'); compact = {k: report[k] for k in summary_fields}
    compact.update({'plugin': ctx['plugin'], 'reasons': report['reasons'], 'reason_code': report['reason_code'], 'render_json_file': report['render_json_path_on_disk'], 'partial_render_file': report['partial_render_path_on_disk'], 'sample_rows_file': str(run_dir / 'sample_rows.json'), 'run_dir': str(run_dir), 'summary_on_disk': str(run_dir / 'forensic_run_summary.json'), 'receipt_path': str(rp), 'receipt_hash': rec['receipt_hash']})
    return (0 if report['ok'] else 1), compact
def build_arg_parser():
    parser = ToolArgumentParser(prog='ReMemoryForensics.py', description='Headless Volatility 3 adapter with streaming render verification'); parser.add_argument('--self-test', action='store_true', help='Run pure in-memory logic self-tests only'); sub = parser.add_subparsers(dest='cmd', parser_class=ToolArgumentParser); st = sub.add_parser('status', help='Probe vol.py -h, reporting readiness without failing exit on dependency gaps')
    (st.add_argument('--vol-root', required=True), st.add_argument('--python-exe', default=sys.executable)); st.add_argument('--site-packages', action='append', nargs='+', default=[]); (st.add_argument('--timeout-s', type=float, default=30.0), st.add_argument('--out', default=None)); st.add_argument('--validation-level', choices=('offline_plan_only', 'offline_fake_harness_validated', 'live_host_owned_process_validated'))
    for install_name in ('install', 'install-vol'):
        ins = sub.add_parser(install_name, help='Install official Volatility 3 zip source and isolated dependencies into cache'); (ins.add_argument('--cache-dir', required=True), ins.add_argument('--python-exe', default=sys.executable)); (ins.add_argument('--pip-timeout-s', type=float, default=480.0), ins.add_argument('--publisher-sha256', default=None)); ins.add_argument('--expected-zip-sha256', default=None)
    rn = sub.add_parser('run', help='Run allowed windows.* plugin via json renderer and validate streamed rendering and receipts'); (rn.add_argument('--input-memory', required=True), rn.add_argument('--plugin', required=True), rn.add_argument('--vol-root', required=True)); (rn.add_argument('--out', required=True), rn.add_argument('--python-exe', default=sys.executable))
    (rn.add_argument('--plugin-args-json', default=None), rn.add_argument('--timeout-s', type=float, default=300.0)); rn.add_argument('--site-packages', '--site-package', dest='site_packages', action='append', nargs='+', default=[]); (rn.add_argument('--require-min-rows', type=int, default=0), rn.add_argument('--strict-schema', action='store_true'))
    (rn.add_argument('--pass-output-dir', action='store_true'), rn.add_argument('--provenance-evidence', default=None)); rn.add_argument('--heavy', dest='heavy', action='store_const', const=True, default=None); rn.add_argument('--no-heavy', dest='heavy', action='store_const', const=False); rn.add_argument('--heavy-ready-timeout-s', type=float, default=45.0)
    rn.add_argument('--validation-level', choices=('offline_plan_only', 'offline_fake_harness_validated', 'live_host_owned_process_validated')); vr = sub.add_parser('verify', help='Verify receipt self-hash, schema, safe relative paths, and file hashes on disk'); vr.add_argument('--receipt', required=True); return parser
def dispatch_cli_command(args):
    if args.cmd == 'status':
        lvl = args.validation_level or 'offline_fake_harness_validated'; return vol_status_probe(args.vol_root, python_exe=args.python_exe, site_dirs=args.site_packages, timeout_s=args.timeout_s, out_dir=args.out, validation_level=lvl)
    if args.cmd in ('install', 'install-vol'):
        return install_volatility(args.cache_dir, python_exe=args.python_exe, pip_timeout_s=args.pip_timeout_s,
                                  publisher_sha256=args.publisher_sha256, expected_zip_sha256=args.expected_zip_sha256)
    if args.cmd == 'run':
        return execute_vol_run(args)
    if args.cmd == 'verify':
        verdict, code = verify_receipt(args.receipt); return (int(code), verdict)
    raise ToolInputError('unsupported or missing subcommand', 'missing_subcommand')
receipt_self_hash = compute_receipt_hash
def _code_error(fn, want_code):
    try:
        fn(); return False
    except ToolInputError as exc:
        return exc.code == want_code
def _eval_pure_self_cases():
    layout_payload = make_source_layout_clean(['v2/vol.py', 'v2/requirements.txt']); req_list = requirements_with_core_packages(['pefile>=1.0']); req_parsed = parse_requirement_lines('# comment\n-r other.txt\n.\npefile>=2017 # pinned\n')
    return [
        ('valid_plugin_lower_name', sanitize_plugin_name('windows.pslist') == 'windows.pslist'),
        ('valid_plugin_two_segments', sanitize_plugin_name('windows.malware.malfind') is not None),
        ('reject_plugin_command_semicolon', _code_error(lambda: sanitize_plugin_name('windows.pslist;whoami'), 'invalid_plugin_name')),
        ('reject_plugin_spaces', _code_error(lambda: sanitize_plugin_name('windows.pslist --slow'), 'invalid_plugin_name')),
        ('reject_plugin_predash', _code_error(lambda: sanitize_plugin_name('-windows.pslist'), 'invalid_plugin_name')),
        ('reject_plugin_parent_dots', _code_error(lambda: sanitize_plugin_name('windows..pslist'), 'invalid_plugin_name')),
        ('reject_plugin_overlong', _code_error(lambda: sanitize_plugin_name('windows.' + 'a' * 80), 'invalid_plugin_name')),
        ('allow_plugin_pid_args', sanitize_plugin_args('["--pid", "12"]') == ['--pid', '12']),
        ('deny_plugin_global_f_inside_args', _code_error(lambda: sanitize_plugin_args('["-f", "evil.raw"]'), 'plugin_arg_denied_flag')),
        ('deny_plugin_global_o_inside_args', _code_error(lambda: sanitize_plugin_args('["--output", "x"]'), 'plugin_arg_denied_flag')),
        ('deny_plugin_renderer_r_inside_args', _code_error(lambda: sanitize_plugin_args('["-r", "csv"]'), 'plugin_arg_denied_flag')),
        ('deny_plugin_flag_equals_override', _code_error(lambda: sanitize_plugin_args('["--pid=12"]'), 'plugin_arg_flag_not_allowed')),
        ('deny_plugin_control_chars', _code_error(lambda: sanitize_plugin_args(['a' + chr(10) + 'b']), 'plugin_arg_token_invalid')),
        ('pure_layout_find_root_vol_py', layout_payload == {'strip_top': 'v2', 'stripped_relative_paths': ['vol.py', 'requirements.txt'], 'vol_py_present_at_root_after_strip': True, 'requirements_candidates': ['requirements.txt']}),
        ('pure_requirements_skip_comments_options_dot', req_parsed == ['pefile>=2017']),
        ('core_pip_packages_always_present_once', len(req_list) == 2 and req_list[0] == 'pefile>=1.0' and 'capstone' in req_list and len(requirements_with_core_packages([])) == 2),
        ('empty_vol_stream_valid_zero_rows', stream_json_chunks([b'[\n]'])['row_count'] == 0),
        ('streaming_non_str_values_counted', stream_json_chunks([b'[1, "a", true]'])['other_value_rows'] == 3),
        ('missing_comma_rejected_cleanly', _code_error(lambda: stream_json_chunks([b'[{"x":1}{"y":2}]']), 'invalid_json_stream')),
        ('trailing_garbage_rejected_cleanly', _code_error(lambda: stream_json_chunks([b'[]BEFOREEND']), 'trailing_json_garbage')),
        ('oversize_single_item_flagged', _code_error(lambda: stream_json_chunks([b'["123456789012345"]'], max_item_bytes=8), 'single_json_item_exceeds_limit')),
        ('truncated_string_eof_flagged', _code_error(lambda: stream_json_chunks([b'["not closed']), 'invalid_json_stream')),
        ('escaped_quote_not_broken', stream_json_chunks([json.dumps([{'s': 'text with \\"quoted\\" bracket ]' }]).encode('utf-8')])['row_count'] == 1),
        ('output_dir_flag_only_with_cache_and_help', should_pass_output_directory(True, False, '-o selected') and not should_pass_output_directory(False, False, '-o selected') and not should_pass_output_directory(True, True, 'no out opts')),
        ('host_memory_gate_boundaries_pure', host_memory_sufficient(2 * 1024 ** 3, 3 * 1024 ** 3) and not host_memory_sufficient(10, 10)),
        ('heavy_lock_policy_pure_names', requires_heavy_lock('volatility.exe', None, False) and not requires_heavy_lock('fake_vol.py', False, False)),
    ]
def json_stdout_one_line(obj):
    sys.stdout.write(json.dumps(obj, separators=(',', ':'), ensure_ascii=True) + '\n'); sys.stdout.flush()
def run_self_test_command():
    checks = _eval_pure_self_cases(); bad = [name for name, flag in checks if not flag]; total, fails = (len(checks), len(bad)); payload = {'status': 'pass' if not fails else 'fail', 'ok': fails == 0, 'count': total, 'passed': total - fails, 'failed': fails, 'checks': [name for name, _ in checks]}
    if fails:
        payload['failures'] = bad
    json_stdout_one_line(payload); return 0 if fails == 0 else 1
def main(argv=None):
    try:
        args = build_arg_parser().parse_args(argv)
        if args.self_test:
            return run_self_test_command()
        if not args.cmd:
            raise ToolInputError('choose a subcommand or --self-test', 'missing_subcommand')
        code, payload = dispatch_cli_command(args); json_stdout_one_line(payload); return int(code)
    except SystemExit as exc:
        return int(exc.code if isinstance(exc.code, int) else 0)
    except ToolInputError as exc:
        json_stdout_one_line({'status': 'error', 'ok': False, 'error_code': exc.code, 'message': str(exc), 'error_type': type(exc).__name__}); return 2
    except json.JSONDecodeError as exc:
        json_stdout_one_line({'status': 'error', 'ok': False, 'error_code': 'invalid_json', 'message': str(exc)[:300], 'error_type': 'JSONDecodeError'}); return 2
    except (OSError, ValueError, KeyError, TypeError) as exc:
        json_stdout_one_line({'status': 'error', 'ok': False, 'error_code': 'cli_or_validation_input_error', 'message': str(exc)[:400], 'error_type': type(exc).__name__}); return 2
if __name__ == '__main__':
    sys.exit(main())
