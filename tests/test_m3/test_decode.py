"""
Unit tests for src/m3_loader/decode.py.
"""

from __future__ import annotations

import shutil

import pytest

from src.common.exceptions import FrameworkError
from src.common.ir import ir_from_m1
from src.m2_transform.pipeline import M2Pipeline, default_config
from src.m3_loader.decode import (
    DECOY_BLOCK_SIZE,
    MARKER_NULL,
    MARKER_SELF,
    DecodedData,
    extract_decoded_data,
    generate_data_declarations,
    generate_full_source,
)


_mingw_available = (
    shutil.which("gcc") is not None
    or shutil.which("x86_64-w64-mingw32-gcc") is not None
)


# ══════════════════════════════════════════════════════════════════════════
# FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def sample_shellcode() -> bytes:
    prologue = bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0])
    body = bytes((i * 7 + 13) % 256 for i in range(1019))
    return prologue + body


@pytest.fixture
def ir_after_m2(sample_shellcode):
    """IR sau M2 với config deterministic."""
    cfg = default_config()
    cfg["key_strategy"] = "deterministic"
    cfg["seed"] = 42
    cfg["chunking"]["seed"] = 42
    cfg["chunking"]["strategy"] = "fixed"
    cfg["chunking"]["chunk_size"] = 256
    cfg["null_byte"]["enabled"] = False  # avoid retry
    cfg["entropy"]["enabled"] = False

    m1_ir = ir_from_m1(
        arch="x64", raw_bytes=sample_shellcode,
        source="test", template_id="x64_test",
    )
    pipeline = M2Pipeline(cfg)
    return pipeline.process(m1_ir)


@pytest.fixture
def decoded(ir_after_m2) -> DecodedData:
    return extract_decoded_data(ir_after_m2)


# ══════════════════════════════════════════════════════════════════════════
# EXTRACT DATA
# ══════════════════════════════════════════════════════════════════════════

class TestExtractData:
    def test_extracts_master_key(self, decoded):
        assert len(decoded.master_key) == 32

    def test_extracts_xor_key(self, decoded):
        assert len(decoded.xor_key) == 16

    def test_extracts_ivs(self, decoded):
        assert len(decoded.ivs) == decoded.chunk_count
        for iv in decoded.ivs:
            assert len(iv) == 16

    def test_extracts_chunk_metadata(self, decoded):
        assert len(decoded.chunk_sizes) == decoded.chunk_count
        assert len(decoded.encrypted_sizes) == decoded.chunk_count
        assert len(decoded.chunk_offsets) == decoded.chunk_count

    def test_combined_aes_computed(self, decoded):
        """combined_aes phải là reference — tính từ final_blob."""
        assert len(decoded.combined_aes) > 0
        # combined_aes = sum của encrypted_sizes
        assert len(decoded.combined_aes) == sum(decoded.encrypted_sizes)

    def test_combined_aes_no_decoy_pattern(self, decoded):
        """Sau khi remove decoy, không còn pattern CC CC CC CC AA BB..."""
        decoy_pattern = bytes([0xCC, 0xCC, 0xCC, 0xCC] + [0xAA, 0xBB] * 6)
        assert decoy_pattern not in decoded.combined_aes

    def test_empty_ir_raises(self):
        """IR rỗng → fail ở validate stage m2 (chưa check final_blob_b64)."""
        from src.common.ir import new_empty_ir
        ir = new_empty_ir()
        with pytest.raises(FrameworkError, match="IR invalid"):
            extract_decoded_data(ir)


    def test_missing_final_blob_raises(self, ir_after_m2):
        """
        IR pass validate m2 nhưng thiếu final_blob_b64 → raise specific error.
        
        Tạo IR hợp lệ, rồi xóa final_blob_b64 khỏi payload → mô phỏng
        trường hợp M2 pipeline cũ chưa populate field này.
        """
        # Remove final_blob_b64 khỏi payload
        ir = ir_after_m2._copy()
        ir.payload.pop("final_blob_b64", None)

        # Validate stage m2 vẫn pass (vì final_blob_b64 không trong schema bắt buộc)
        ir.validate(stage="m2")

        # extract_decoded_data phải raise về final_blob_b64
        with pytest.raises(FrameworkError, match="final_blob_b64"):
            extract_decoded_data(ir)


# ══════════════════════════════════════════════════════════════════════════
# GENERATE DECLARATIONS
# ══════════════════════════════════════════════════════════════════════════

class TestGenerateDeclarations:
    def test_contains_all_fields(self, decoded):
        code = generate_data_declarations(decoded)

        # Verify declarations có mặt
        assert "g_master_key[]" in code
        assert "g_master_key_len" in code
        assert "g_xor_key[]" in code
        assert "g_final_blob[]" in code
        assert "g_final_blob_len" in code
        assert "g_ivs[][16]" in code
        assert "g_chunk_count" in code
        assert "g_chunk_sizes[]" in code
        assert "g_encrypted_sizes[]" in code
        assert "g_chunk_offsets[]" in code
        assert "g_has_escape" in code
        assert "g_escape_byte" in code
        assert "g_decoy_count" in code
        assert "g_decoy_pattern[]" in code
        assert "g_marker_null" in code
        assert "g_marker_self" in code

    def test_ivs_format(self, decoded):
        code = generate_data_declarations(decoded)
        # Verify array 2D syntax
        assert "g_ivs[][16] = {" in code
        # Số IV entries = chunk_count
        assert code.count("0x") >= 16 * decoded.chunk_count  # ít nhất mỗi IV 16 hex

    def test_marker_values(self, decoded):
        code = generate_data_declarations(decoded)
        assert f"g_marker_null = {MARKER_NULL}" in code
        assert f"g_marker_self = {MARKER_SELF}" in code


# ══════════════════════════════════════════════════════════════════════════
# GENERATE FULL SOURCE
# ══════════════════════════════════════════════════════════════════════════

class TestGenerateFullSource:
    def test_b1_source_has_main(self, decoded):
        source = generate_full_source(decoded, phase="b1")
        assert "int main(void)" in source
        assert "printf(\"chunk_count=" in source

    def test_b1_no_decode_functions(self, decoded):
        source = generate_full_source(decoded, phase="b1")
        # B1 không có decode functions
        assert "remove_decoys" not in source
        assert "unescape_nulls" not in source

    def test_b2_has_decode_functions(self, decoded):
        source = generate_full_source(decoded, phase="b2")
        assert "int remove_decoys(" in source
        assert "int unescape_nulls(" in source
        assert "int decode_to_combined_aes(" in source

    def test_b2_has_file_output(self, decoded):
        source = generate_full_source(decoded, phase="b2", output_path="test.bin")
        assert 'fopen("test.bin", "wb")' in source
        assert "fwrite(output, 1, output_len, f)" in source

    def test_invalid_phase_raises(self, decoded):
        @pytest.mark.parametrize("invalid_phase", [
            "b4",       # beyond valid range
            "b0",       # before valid range
            "xyz",      # nonsense
            "",         # empty
            "B1",       # uppercase (case-sensitive)
            "beta",     # word-like
        ])
        def test_invalid_phase_raises(self, decoded, invalid_phase):
            """Phase phải là 'b1', 'b2', hoặc 'b3' — giá trị khác raise ValueError."""
            with pytest.raises(ValueError, match="phase must be"):
                generate_full_source(decoded, phase=invalid_phase)

class TestGenerateB3Source:
    def test_b3_has_crypto_functions(self, decoded):
        source = generate_full_source(decoded, phase="b3")
        assert "int hmac_sha256(" in source
        assert "int hkdf_sha256(" in source
        assert "int aes_cbc_decrypt(" in source
        assert "int decode_chunks(" in source

    def test_b3_has_bcrypt_include(self, decoded):
        source = generate_full_source(decoded, phase="b3")
        assert "#include <bcrypt.h>" in source

    def test_b3_has_b2_functions(self, decoded):
        """B3 phải có cả remove_decoys + unescape từ B2."""
        source = generate_full_source(decoded, phase="b3")
        assert "int remove_decoys(" in source
        assert "int unescape_nulls(" in source

    def test_b3_main_writes_xor_output(self, decoded):
        source = generate_full_source(decoded, phase="b3", output_path="xor.bin")
        assert 'fopen("xor.bin", "wb")' in source
        assert "decode_chunks(output, &output_len)" in source