"""
Module 4 — Verifier Orchestrator.

Kết nối các thành phần: Static Check -> Scoring -> Feedback Loop.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Optional

from src.common.logger import get_m4_logger
from src.m4_verifier.static_check import run_all_static_checks
from src.m4_verifier.scoring import compute_evasion_score

_log = get_m4_logger()

DEFAULT_THRESHOLD = 90
MAX_ITERATIONS = 3

def run_single_verification(loader_path: str | Path) -> dict:
    """Chạy một vòng đánh giá duy nhất (không loop)."""
    loader_path = Path(loader_path)
    if not loader_path.exists():
        raise FileNotFoundError(f"Loader not found: {loader_path}")

    _log.info("Verifying loader: %s", loader_path.name)

    # 1. Chạy phân tích tĩnh
    static_results = run_all_static_checks(loader_path)

    # 2. Tính điểm
    score = compute_evasion_score(static_results)

    return {
        "loader_path": str(loader_path),
        "score": score,
        "static_results": static_results,
        "status": "PASSED" if score >= DEFAULT_THRESHOLD else "FAILED"
    }

def verifier_pipeline(
    rebuild_callback: Optional[Callable[[int], str]] = None,
    threshold: int = DEFAULT_THRESHOLD,
    max_iterations: int = MAX_ITERATIONS
) -> dict:
    """
    Pipeline tự động: Verify -> Nếu rớt -> Gọi hàm rebuild -> Verify lại.

    Args:
        rebuild_callback: Hàm callback do người dùng truyền vào.
                          Nhận vào iteration hiện tại, trả về đường dẫn file .exe mới.
        threshold: Điểm tối thiểu để chấp nhận (mặc định 90).
        max_iterations: Số lần thử lại tối đa.

    Returns:
        Dict chứa kết quả cuối cùng và lịch sử các lần build.
    """
    history = []
    best_score = -1
    best_loader = None
    best_result = None

    for iteration in range(1, max_iterations + 1):
        _log.info("=== VERIFICATION ITERATION %d / %d ===", iteration, max_iterations)

        # 1. Build (lần đầu tiên dùng file có sẵn, các lần sau gọi callback)
        if iteration == 1:
            if not rebuild_callback:
                raise ValueError("Must provide rebuild_callback for iteration 1")
            loader_path = rebuild_callback(iteration)
        else:
            if not rebuild_callback:
                break
            _log.info("Score below threshold. Triggering rebuild...")
            loader_path = rebuild_callback(iteration)

        # 2. Verify
        result = run_single_verification(loader_path)
        history.append(result)

        # Lưu lại kết quả tốt nhất
        if result["score"] > best_score:
            best_score = result["score"]
            best_loader = loader_path
            best_result = result

        # 3. Kiểm tra điều kiện dừng
        if result["score"] >= threshold:
            _log.info("✓ SUCCESS: Score %d >= threshold %d", result["score"], threshold)
            return {
                "status": "APPROVED",
                "final_score": result["score"],
                "best_loader": best_loader,
                "history": history,
                "iterations": iteration
            }

        _log.warning("✗ Score %d < threshold %d. Need to retry.", result["score"], threshold)
        time.sleep(1)  # Nghỉ 1 giây trước khi rebuild

    # Nếu hết vòng lặp mà vẫn không đạt
    _log.error("MAX ITERATIONS REACHED. Best score: %d", best_score)
    return {
        "status": "BEST_EFFORT",
        "final_score": best_score,
        "best_loader": best_loader,
        "history": history,
        "iterations": max_iterations
    }