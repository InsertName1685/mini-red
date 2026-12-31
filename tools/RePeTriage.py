#!/usr/bin/env python3
"""Bounded, non-executing PE triage with stable artifact identity."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path

import pefile

INTERESTING = re.compile(r"auth|licen[cs]e|login|token|key|serial|activat|register|trial|debug|vmprotect|themida|virtual|protect|crypt|https?://|socket|pipe|driver|service|decomp|error|success|fail|password|hwid|machine|device|integrity|tamper|inject|hook", re.I)
ANTI_DEBUG = {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "NtSetInformationThread", "OutputDebugStringA", "OutputDebugStringW", "NtClose", "NtQuerySystemInformation", "NtQueryInformationThread", "NtGetContextThread", "NtSetContextThread"}
NETWORK = {"WinHttp.dll", "WinInet.dll", "Ws2_32.dll", "mswsock.dll", "httpapi.dll", "winhttp.dll", "wininet.dll", "ws2_32.dll"}
CRYPTO = {"Advapi32.dll", "BCrypt.dll", "Crypt32.dll", "NCrypt.dll", "bcrypt.dll", "crypt32.dll", "ncrypt.dll"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    size = len(data)
    return round(-sum((count / size) * math.log2(count / size) for count in counts if count), 4)


def strings(data: bytes, limit: int = 12000) -> list[dict]:
    found = []
    for match in re.finditer(rb"[\x20-\x7e]{4,}", data):
        value = match.group().decode("ascii", "replace")
        found.append({"offset": match.start(), "encoding": "ascii", "value": value})
        if len(found) >= limit:
            return found
    for match in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data):
        value = match.group().decode("utf-16le", "replace")
        found.append({"offset": match.start(), "encoding": "utf-16le", "value": value})
        if len(found) >= limit:
            break
    return found


def directory(pe: pefile.PE, index: int) -> dict:
    entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[index]
    return {"rva": entry.VirtualAddress, "size": entry.Size}


def analyze(path: Path, string_limit: int) -> dict:
    data = path.read_bytes()
    pe = pefile.PE(str(path), fast_load=False)
    imports = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        imports.append({"dll": entry.dll.decode("utf-8", "replace"), "functions": [{"name": imp.name.decode("utf-8", "replace") if imp.name else None, "ordinal": imp.ordinal, "iat_rva": imp.address - pe.OPTIONAL_HEADER.ImageBase} for imp in entry.imports]})
    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        exports = [{"name": symbol.name.decode("utf-8", "replace") if symbol.name else None, "ordinal": symbol.ordinal, "rva": symbol.address} for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols]
    sections = []
    for section in pe.sections:
        raw = section.get_data()
        sections.append({"name": section.Name.rstrip(b"\0").decode("ascii", "replace"), "rva": section.VirtualAddress, "virtual_size": section.Misc_VirtualSize, "raw_offset": section.PointerToRawData, "raw_size": section.SizeOfRawData, "entropy": entropy(raw), "characteristics": section.Characteristics})
    all_strings = strings(data, string_limit)
    interesting = [item for item in all_strings if INTERESTING.search(item["value"])]
    imported_names = {func["name"] for entry in imports for func in entry["functions"] if func["name"]}
    imported_dlls = {entry["dll"] for entry in imports}
    debug = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        debug.append({"type": entry.struct.Type, "rva": entry.struct.AddressOfRawData, "size": entry.struct.SizeOfData})
    tls = directory(pe, 9)
    load_config = directory(pe, 10)
    com_descriptor = directory(pe, 14)
    overlay_offset = pe.get_overlay_data_start_offset()
    version = {}
    for file_info in getattr(pe, "FileInfo", []):
        for table in getattr(file_info, "StringTable", []):
            for key, value in table.entries.items():
                version[key.decode("utf-8", "replace")] = value.decode("utf-8", "replace")
    indicators = {
        "dotnet_com_descriptor": com_descriptor["rva"] != 0 and com_descriptor["size"] != 0,
        "high_entropy_sections": [section["name"] for section in sections if section["entropy"] >= 7.2 and section["raw_size"] > 4096],
        "anti_debug_imports": sorted(imported_names & ANTI_DEBUG),
        "network_dlls": sorted(imported_dlls & NETWORK),
        "crypto_dlls": sorted(imported_dlls & CRYPTO),
        "tls_directory_present": tls["rva"] != 0 and tls["size"] != 0,
        "load_config_present": load_config["rva"] != 0 and load_config["size"] != 0,
        "overlay_present": overlay_offset is not None and overlay_offset < len(data),
        "protection_strings": [item["value"] for item in all_strings if re.search(r"vmprotect|themida|enigma|asprotect|obsidium|confuserex|dotnet reactor|virtualization|virtualization", item["value"], re.I)][:50],
        "interesting_string_count": len(interesting),
    }
    return {
        "path": str(path), "sha256": sha256(path), "size": len(data),
        "machine": pe.FILE_HEADER.Machine, "pe32_plus": pe.OPTIONAL_HEADER.Magic == 0x20B,
        "timestamp": pe.FILE_HEADER.TimeDateStamp, "image_base": pe.OPTIONAL_HEADER.ImageBase,
        "entry_rva": pe.OPTIONAL_HEADER.AddressOfEntryPoint, "subsystem": pe.OPTIONAL_HEADER.Subsystem,
        "sections": sections, "imports": imports, "exports": exports,
        "directories": {"exception": directory(pe, 3), "security": directory(pe, 4), "basereloc": directory(pe, 5), "debug": directory(pe, 6), "tls": tls, "load_config": load_config, "com_descriptor": com_descriptor},
        "debug_entries": debug, "overlay_offset": overlay_offset, "overlay_size": len(data) - overlay_offset if overlay_offset is not None else 0,
        "version_info": version, "indicators": indicators, "interesting_strings": interesting[:2000],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--string-limit", type=int, default=12000)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    results = []
    for path in args.paths:
        result = analyze(path.resolve(), args.string_limit)
        results.append(result)
        destination = args.output / f"{result['sha256'][:16]}.json"
        destination.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps({"path": result["path"], "sha256": result["sha256"], "size": result["size"], "pe32_plus": result["pe32_plus"], "sections": len(result["sections"]), "imports": len(result["imports"]), "exports": len(result["exports"]), "indicators": result["indicators"], "output": str(destination)}, ensure_ascii=False))
    (args.output / "summary.json").write_text(json.dumps({"createdUtc": datetime.now(timezone.utc).isoformat(), "artifacts": results}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
