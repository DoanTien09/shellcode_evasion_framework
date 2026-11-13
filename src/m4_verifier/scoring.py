"""
Module 4 — Score Aggregator.

Chấm điểm Evasion (0-100) dựa trên các vi phạm (penalties) từ static check.
100 = Hoàn hảo (không bị phát hiện), 0 = Bị phát hiện hoàn toàn.
"""

from __future__ import annotations

from src.common.logger import get_m4_logger

_log = get_m4_logger()

# ══════════════════════════════════════════════════════════════════════════
# PENALTY WEIGHTS (Dựa trên mức độ nguy hiểm của IOC)
# ══════════════════════════════════════════════════════════════════════════

PENALTY_WEIGHTS = {
    # --- Static Penalties ---
    "entropy_section_high": 15,       # Section có entropy > 7.2
    "entropy_section_critical": 25,   # Section có entropy > 7.5
    "yara_match_low": 5,              # Dính YARA rule mức thấp
    "yara_match_medium": 15,          # Dính YARA rule mức trung bình
    "yara_match_high": 30,            # Dính YARA rule mức cao
    "yara_match_critical": 50,        # Dính YARA rule mức nguy hiểm
    "suspicious_string": 10,          # Lộ chuỗi nhạy cảm (VD: "amsi.dll")
    "suspicious_import": 20,          # Import hàm nguy hiểm (VD: VirtualAlloc)
    "rwx_section": 25,                # Có section quyền RWX (Đọc-Ghi-Chạy)
    "pdb_path_leaked": 10,            # Lộ đường dẫn PDB (lộ môi trường build)

    # --- Dynamic Penalties (Sẽ dùng ở Phase sau) ---
    "hooked_api_detected": 20,
    "rwx_memory_alloc": 30,
    "new_thread_created": 10,
    "remote_thread_created": 35,
    "network_c2_connection": 5,
    "suspicious_child_process": 25,
}


def compute_evasion_score(static_results: dict, dynamic_results: dict = None) -> int:
    """
    Tính điểm Evasion từ kết quả Static và Dynamic check.

    Args:
        static_results: Dict chứa kết quả từ static_check.py.
        dynamic_results: Dict chứa kết quả từ dynamic_check.py (tùy chọn).

    Returns:
        Điểm từ 0 đến 100.
    """
    total_penalty = 0

    # 1. Phạt lỗi Entropy
    if static_results.get("entropy_flag_critical"):
        total_penalty += PENALTY_WEIGHTS["entropy_section_critical"]
    elif static_results.get("entropy_flag_high"):
        total_penalty += PENALTY_WEIGHTS["entropy_section_high"]

    # 2. Phạt lỗi YARA
    for match in static_results.get("yara_matches", []):
        severity = match.get("severity", "low")
        total_penalty += PENALTY_WEIGHTS.get(f"yara_match_{severity}", 10)

    # 3. Phạt PE Header (RWX, Suspicious Imports, PDB)
    for issue in static_results.get("pe_issues", []):
        issue_type = issue.get("type")
        total_penalty += PENALTY_WEIGHTS.get(issue_type, 10)

    # 4. Phạt Suspicious Strings
    string_count = static_results.get("suspicious_string_count", 0)
    total_penalty += (string_count * PENALTY_WEIGHTS["suspicious_string"])

    # 5. Phạt Dynamic (nếu có)
    if dynamic_results:
        for ioc in dynamic_results.get("iocs", []):
            total_penalty += PENALTY_WEIGHTS.get(ioc.get("type"), 10)

    # Tính điểm cuối cùng (thấp nhất là 0)
    score = max(0, 100 - total_penalty)

    _log.info("Score computed: %d (Total penalty: %d)", score, total_penalty)
    return score