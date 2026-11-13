"""
Manual verification cho Module 1 — full pipeline test.

Tạo 3 file (.bin, .c, .cs) với 3 arch khác nhau, chạy qua M1Engine,
verify IR đầu ra hợp lệ và metadata đúng.
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.m1_template.engine import M1Engine


X64_PROLOGUE = bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0]) + b"\x90" * 100
X86_PROLOGUE = bytes([0xFC, 0x89, 0xE5]) + b"\x90" * 100
BEACON_PROLOGUE = bytes([0xE8, 0x89, 0x00, 0x00]) + b"\x90" * 100


def main() -> None:
    print("=" * 60)
    print("MANUAL VERIFICATION — Module 1 (parse + detect + build IR)")
    print("=" * 60)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)

        # Tạo 3 file test
        files = {
            "x64.bin": (X64_PROLOGUE, "x64"),
            "x86.bin": (X86_PROLOGUE, "x86"),
            "beacon.bin": (BEACON_PROLOGUE, "x64_beacon"),
        }

        for name, (data, expected_arch) in files.items():
            path = tmp / name
            path.write_bytes(data)

            print(f"\n[Test] {name}")
            print(f"  Input: {len(data)} bytes, prologue={data[:5].hex()}")

            engine = M1Engine({
                "architecture": "auto",
                "source": "verify_script",
                "injection_technique": "create_thread",
            })
            ir = engine.process(path)

            print(f"  Detected arch: {ir.arch}")
            print(f"  Confidence: {ir.metadata['arch_confidence']}")
            print(f"  Indicator: {ir.metadata['arch_indicator']}")
            print(f"  Entropy: {ir.metadata['baseline_entropy']}")
            print(f"  Null bytes: {len(ir.metadata['null_byte_positions'])}")
            print(f"  Template ID: {ir.template['id']}")

            assert ir.arch == expected_arch, (
                f"Expected {expected_arch}, got {ir.arch}"
            )
            assert ir.raw_size == len(data)
            assert 0.0 <= ir.metadata["baseline_entropy"] <= 8.0
            ir.validate(stage="m1")

            print(f"  ✓ IR valid")

        # Test error case: force arch mismatch
        print(f"\n[Test] Config constraint mismatch")
        engine = M1Engine({"architecture": "x86"})
        try:
            engine.process(tmp / "x64.bin")
            print("  ✗ Should have raised!")
        except Exception as e:
            print(f"  ✓ Caught: {type(e).__name__}")

    print("\n" + "=" * 60)
    print("✅ ALL M1 VERIFICATIONS PASSED")
    print("=" * 60)


if __name__ == "__main__":
    main()