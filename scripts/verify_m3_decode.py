"""
Manual verification cho Phase 3B.1 + 3B.2.

Flow:
    1. Sinh IR qua M2 pipeline (Python)
    2. Generate C source
    3. Compile → chạy → capture output
    4. Verify khớp với Python reference
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.common.ir import ir_from_m1
from src.m2_transform.pipeline import M2Pipeline, default_config
from src.m3_loader.builder import LoaderBuilder
from src.m3_loader.decode import (
    extract_decoded_data,
    generate_full_source,
)


def run_loader(binary_path: Path, cwd: Path, timeout: int = 10):
    """Chạy loader, trả stdout."""
    proc = subprocess.run(
        [str(binary_path)],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return proc


def main() -> None:
    print("=" * 60)
    print("MANUAL VERIFICATION — M3 Decode Phase 3B.1 + 3B.2")
    print("=" * 60)

    # ═══════════════════════════════════════════════════════════════════
    # Setup: sinh shellcode + M2 output
    # ═══════════════════════════════════════════════════════════════════
    print("\n[Setup] Generating M2 output...")
    shellcode = bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0]) + bytes(
        (i * 7 + 13) % 256 for i in range(1019)
    )
    print(f"  Raw shellcode: {len(shellcode)} bytes")

    cfg = default_config()
    cfg["key_strategy"] = "deterministic"
    cfg["seed"] = 42
    cfg["chunking"]["seed"] = 42
    cfg["chunking"]["strategy"] = "fixed"
    cfg["chunking"]["chunk_size"] = 256
    cfg["null_byte"]["enabled"] = False
    cfg["entropy"]["enabled"] = False

    m1_ir = ir_from_m1(
        arch="x64", raw_bytes=shellcode,
        source="verify", template_id="x64_test",
    )
    ir = M2Pipeline(cfg).process(m1_ir)
    print(f"  M2 output: {ir.payload['chunk_count']} chunks")
    print(f"  Encrypted sizes: {ir.payload['encrypted_sizes']}")

    decoded = extract_decoded_data(ir)
    print(f"  combined_aes (ref): {len(decoded.combined_aes)} bytes")

    # ═══════════════════════════════════════════════════════════════════
    # Phase 3B.1: Verify metadata
    # ═══════════════════════════════════════════════════════════════════
    print("\n[Phase 3B.1] Verify metadata load...")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        builder = LoaderBuilder()

        source_b1 = generate_full_source(decoded, phase="b1")
        result_b1 = builder.build(
            template_source=source_b1,
            placeholders={},  # Đã render trong generate_full_source
            output_dir=tmp,
            output_name="test_b1.exe",
            cflags=["-O2", "-s"],
        )

        proc = run_loader(result_b1.binary_path, cwd=tmp)
        print(f"  Exit: {proc.returncode}")
        print(f"  Stdout:")
        for line in proc.stdout.strip().split("\n"):
            print(f"    {line}")

        # Verify output
        expected = {
            "chunk_count": str(decoded.chunk_count),
            "has_escape": "0" if not decoded.has_escape else "1",
            "escape_byte": str(decoded.escape_byte or 0),
            "decoy_count": str(decoded.decoy_count),
            "final_blob_len": str(len(decoded.final_blob)),
            "master_key_len": str(len(decoded.master_key)),
            "xor_key_len": str(len(decoded.xor_key)),
        }

        for key, val in expected.items():
            assert f"{key}={val}" in proc.stdout, (
                f"Expected {key}={val}, got: {proc.stdout}"
            )
        print(f"  ✓ All metadata matches Python")

    # ═══════════════════════════════════════════════════════════════════
    # Phase 3B.2: Verify decode (decoy + unescape)
    # ═══════════════════════════════════════════════════════════════════
    print("\n[Phase 3B.2] Verify decode (decoy + unescape)...")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        builder = LoaderBuilder()

        source_b2 = generate_full_source(
            decoded, phase="b2", output_path="combined_aes.bin"
        )
        result_b2 = builder.build(
            template_source=source_b2,
            placeholders={},
            output_dir=tmp,
            output_name="test_b2.exe",
            cflags=["-O2", "-s"],
        )

        proc = run_loader(result_b2.binary_path, cwd=tmp)
        print(f"  Exit: {proc.returncode}")
        print(f"  Stdout: {proc.stdout.strip()}")

        assert proc.returncode == 0

        # Verify file output
        output_file = tmp / "combined_aes.bin"
        assert output_file.exists(), "Loader did not write output file"

        c_output = output_file.read_bytes()
        print(f"  C decoded: {len(c_output)} bytes")
        print(f"  Python ref: {len(decoded.combined_aes)} bytes")

        assert len(c_output) == len(decoded.combined_aes), (
            f"Size mismatch: C={len(c_output)}, "
            f"Python={len(decoded.combined_aes)}"
        )

        assert c_output == decoded.combined_aes, (
            "Content mismatch between C decode and Python reference"
        )
        print(f"  ✓ combined_aes matches Python reference EXACTLY")

    print("\n" + "=" * 60)
    print("✅ PHASE 3B.1 + 3B.2 VERIFICATION PASSED")
    print("=" * 60)
    print("\nNext: Phase 3B.3 — AES decrypt + HKDF (BCrypt-based)")


if __name__ == "__main__":
    main()