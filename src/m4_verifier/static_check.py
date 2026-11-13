"""
Module 4 — Static Analysis.

Phân tích file Loader (.exe) mà không cần chạy.
Bao gồm: Entropy scan, PE Header analysis, String extraction.
"""

from __future__ import annotations

import math
import re
from pathlib import Path

import pefile

from src.common.logger import get_m4_logger

_log = get_m4_logger()

# Các hàm API bị AV/EDR đánh dấu là nguy hiểm nếu import trực tiếp
SUSPICIOUS_IMPORTS = {
    "VirtualAlloc", "VirtualProtect", "CreateRemoteThread",
    "NtCreateThreadEx", "QueueUserAPC", "AmsiScanBuffer",
    "WriteProcessMemory", "CreateThread"
}

# Các chuỗi nhạy cảm không nên xuất hiện dưới dạng cleartext
SUSPICIOUS_STRINGS = [
    b"amsi.dll", b"AmsiScanBuffer", b"VirtualAlloc",
    b"powershell", b"Invoke-Mimikatz", b"meterpreter",
    b"Cobalt Strike", b"http://", b"https://"
]


def shannon_entropy(data: bytes) -> float:
    """Tính Shannon entropy của một khối dữ liệu."""
    if not data:
        return 0.0
    entropy = 0.0
    for x in range(256):
        p_x = float(data.count(bytes([x]))) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return entropy


def scan_entropy(loader_path: str | Path) -> dict:
    """Quét entropy của toàn file và từng section."""
    pe = pefile.PE(loader_path)
    raw_data = Path(loader_path).read_bytes()

    report = {
        "global_entropy": shannon_entropy(raw_data),
        "sections": {},
        "entropy_flag_high": False,
        "entropy_flag_critical": False,
    }

    for section in pe.sections:
        name = section.Name.decode(errors="ignore").strip("\x00")
        sec_data = section.get_data()
        ent = shannon_entropy(sec_data)
        report["sections"][name] = ent

        if ent > 7.5:
            report["entropy_flag_critical"] = True
        elif ent > 7.2:
            report["entropy_flag_high"] = True

    return report


def analyze_pe_header(loader_path: str | Path) -> dict:
    """Phân tích PE Header (IAT, Section Permissions, PDB)."""
    pe = pefile.PE(loader_path)
    issues = []

    # 1. Kiểm tra Suspicious Imports (IAT)
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    func_name = imp.name.decode()
                    if func_name in SUSPICIOUS_IMPORTS:
                        issues.append({
                            "type": "suspicious_import",
                            "detail": f"{entry.dll.decode()}!{func_name}"
                        })

    # 2. Kiểm tra Section RWX (Read-Write-Execute)
    for section in pe.sections:
        chars = section.Characteristics
        is_rwx = (chars & 0x80000000) and (chars & 0x40000000) and (chars & 0x20000000)
        if is_rwx:
            issues.append({
                "type": "rwx_section",
                "detail": section.Name.decode(errors="ignore").strip("\x00")
            })

    # 3. Kiểm tra lộ PDB Path
    if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        for dbg in pe.DIRECTORY_ENTRY_DEBUG:
            if hasattr(dbg.entry, "PdbFileName"):
                issues.append({
                    "type": "pdb_path_leaked",
                    "detail": dbg.entry.PdbFileName.decode(errors="ignore")
                })

    return {"pe_issues": issues}


def extract_suspicious_strings(loader_path: str | Path) -> dict:
    """Tìm các chuỗi nhạy cảm dạng cleartext trong file."""
    raw_data = Path(loader_path).read_bytes()
    found_strings = []

    for s in SUSPICIOUS_STRINGS:
        if s in raw_data:
            found_strings.append(s.decode(errors="ignore"))

    return {
        "suspicious_strings": found_strings,
        "suspicious_string_count": len(found_strings)
    }


def run_all_static_checks(loader_path: str | Path) -> dict:
    """Chạy toàn bộ các bài kiểm tra tĩnh và gộp kết quả."""
    _log.info("Running static analysis on: %s", loader_path)
    
    results = {}
    results.update(scan_entropy(loader_path))
    results.update(analyze_pe_header(loader_path))
    results.update(extract_suspicious_strings(loader_path))
    
    # Gắn cờ nếu có bất kỳ issue nào trong PE
    results["has_pe_issues"] = len(results.get("pe_issues", [])) > 0
    
    return results