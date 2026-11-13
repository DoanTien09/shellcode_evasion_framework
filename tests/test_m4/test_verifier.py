import glob
import os
import pytest

from src.m4_verifier.verifier import verifier_pipeline

def test_feedback_loop():
    # Tìm file loader mới nhất
    loader_files = glob.glob("output/loaders/*.exe")
    if not loader_files:
        pytest.skip("Không tìm thấy file loader nào.")
    loader_path = max(loader_files, key=os.path.getctime)

    # Hàm callback giả lập việc build lại file
    def mock_rebuild(iteration: int) -> str:
        print(f"\n[MOCK] Đang build lại lần {iteration}...")
        # Thực tế ở đây bạn sẽ gọi M2 và M3 pipeline
        return loader_path 

    # Chạy pipeline với ngưỡng 90 (vì file hiện tại đang 80 nên sẽ bị fail)
    result = verifier_pipeline(
        rebuild_callback=mock_rebuild,
        threshold=90,
        max_iterations=3
    )

    # In kết quả
    print("\n--- KẾT QUẢ PIPELINE ---")
    print(f"Status: {result['status']}")
    print(f"Final Score: {result['final_score']}/100")
    print(f"Số lần thử: {result['iterations']}")
    
    # Kiểm tra logic
    assert result["status"] == "BEST_EFFORT"  # Vì điểm max là 80 < 90
    assert result["iterations"] == 3           # Đã thử 3 lần
    assert len(result["history"]) == 3         # Có 3 lần verify
    assert result["final_score"] == 80         # Điểm cao nhất vẫn là 80