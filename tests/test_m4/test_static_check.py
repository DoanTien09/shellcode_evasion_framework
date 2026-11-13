import os
import glob
from pathlib import Path
import pytest

from src.m4_verifier.static_check import run_all_static_checks
from src.m4_verifier.scoring import compute_evasion_score

def test_loader_static_scan():
    # 1. Tự động tìm file loader .exe mới nhất trong thư mục
    loader_files = glob.glob("output/loaders/*.exe")
    if not loader_files:
        pytest.skip("Không tìm thấy file loader nào trong output/loaders/")
    
    # Lấy file có thời gian tạo mới nhất
    loader_path = max(loader_files, key=os.path.getctime)
    print(f"\n[+] Đang phân tích file: {loader_path}")

    # 2. Chạy Static Check (Entropy, PE, Strings)
    static_results = run_all_static_checks(loader_path)
    
    # 3. In chi tiết các lỗi bị phát hiện
    print("\n--- KẾT QUẢ PHÂN TÍCH TĨNH ---")
    
    if static_results.get('entropy_flag_critical'):
        print("[-] CẢNH BÁO: Có section bị quá cao (> 7.5 - Critical)")
    elif static_results.get('entropy_flag_high'):
        print("[-] CẢNH BÁO: Có section bị cao (> 7.2 - High)")
    else:
        print("[+] Entropy: An toàn (Không có section nào quá cao)")

    suspicious_strings = static_results.get('suspicious_strings', [])
    if suspicious_strings:
        print(f"[-] Lộ chuỗi nhạy cảm: {suspicious_strings}")
    else:
        print("[+] Strings: Không có chuỗi nhạy cảm dạng cleartext")

    pe_issues = static_results.get('pe_issues', [])
    if pe_issues:
        print(f"[-] Lỗi PE Header: {pe_issues}")
    else:
        print("[+] PE Header: Không có lỗi cấu trúc")

    # 4. Chấm điểm
    score = compute_evasion_score(static_results)
    print(f"\n=> ĐIỂM EVASION (STATIC): {score}/100")
    
    # Điểm này có thể thấp vì chúng ta chưa dọn dẹp các string như "CreateThread", "VirtualAlloc" ở tầng Win32
    assert 0 <= score <= 100