import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.pipeline.orchestrator import Orchestrator
from src.m4_verifier.verifier import verifier_pipeline

def main():
    shellcode_path = "tests/fixtures/calc.bin"
    m2_cfg = {
        "key_strategy": "static",
        "chunking": {"strategy": "random", "min_size": 64, "max_size": 256},
        "null_byte": {"enabled": True},
        "entropy": {"enabled": True}
    }

    orch = Orchestrator(m2_config=m2_cfg)
    
    # Hàm callback giả lập việc M2 và M3 tự động build lại
    def rebuild_callback(iteration: int) -> str:
        print(f"\n[*] [FEEDBACK LOOP] Điểm thấp, tự động gọi lại M1->M2->M3 (Lần {iteration})...")
        result = orch.run(shellcode_path)
        return str(result.loader_path)

    print("=== BẮT ĐẦU CHẠY HỆ THỐNG TỰ ĐỘNG ===")
    # Chạy Verifier với vòng lặp (Ngưỡng điểm là 90)
    final_result = verifier_pipeline(
        rebuild_callback=rebuild_callback,
        threshold=90,
        max_iterations=3
    )
    
    print("\n" + "="*50)
    print("FINAL RESULT:")
    print(f"- Status: {final_result['status']}")
    print(f"- Evasion Score: {final_result['final_score']}/100")
    print(f"- Best Loader: {final_result['best_loader']}")
    print("="*50)
    print("Copy the loader above to the Windows VM for dynamic testing!")

if __name__ == "__main__":
    main()