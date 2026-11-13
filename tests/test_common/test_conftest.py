"""
Tests cho tests/conftest.py — verify fixtures hoạt động đúng.

Đây là meta-test: test cho test infrastructure.
Cần thiết vì nếu fixtures bị sai → mọi test khác sẽ fail một cách khó hiểu.
"""

from __future__ import annotations

from pathlib import Path

import pytest


# ══════════════════════════════════════════════════════════════════════════
# TEST: Path fixtures
# ══════════════════════════════════════════════════════════════════════════

class TestPathFixtures:
    """Test các fixture liên quan đến path."""

    def test_project_root_exists(self, project_root: Path):
        """Project root phải tồn tại và là folder."""
        assert project_root.exists()
        assert project_root.is_dir()
        assert (project_root / "src").exists()
        assert (project_root / "tests").exists()

    def test_fixtures_dir_exists(self, fixtures_dir: Path):
        """Fixtures dir phải tồn tại (tự tạo nếu chưa có)."""
        assert fixtures_dir.exists()
        assert fixtures_dir.is_dir()
        assert fixtures_dir.name == "fixtures"

    def test_tmp_output_dir_is_unique(self, tmp_output_dir: Path):
        """Mỗi test có tmp_output_dir riêng."""
        assert tmp_output_dir.exists()
        assert tmp_output_dir.is_dir()
        # Ghi file để verify writable
        test_file = tmp_output_dir / "test.txt"
        test_file.write_text("test")
        assert test_file.exists()


# ══════════════════════════════════════════════════════════════════════════
# TEST: Synthetic shellcode fixtures
# ══════════════════════════════════════════════════════════════════════════

class TestSyntheticFixtures:
    """Test synthetic shellcode fixtures."""

    def test_synthetic_x64_is_bytes(self, synthetic_x64_bytes: bytes):
        """Phải là bytes."""
        assert isinstance(synthetic_x64_bytes, bytes)

    def test_synthetic_x64_correct_size(self, synthetic_x64_bytes: bytes):
        """Phải có đúng 512 bytes."""
        assert len(synthetic_x64_bytes) == 512

    def test_synthetic_x64_has_valid_prologue(self, synthetic_x64_bytes: bytes):
        """
        Prologue phải đúng format x64:
        FC 48 83 E4 F0 = CLD + AND RSP, -0x10
        """
        expected_prologue = bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0])
        assert synthetic_x64_bytes[:5] == expected_prologue

    def test_synthetic_x64_is_deterministic(self, synthetic_x64_bytes: bytes):
        """
        Gọi 2 lần phải cho cùng kết quả (seed cố định).
        Đảm bảo test reproducible — không flaky.
        """
        from tests.conftest import _make_synthetic_x64_shellcode

        again = _make_synthetic_x64_shellcode(size=512, seed=42)
        assert synthetic_x64_bytes == again

    def test_synthetic_x86_is_bytes(self, synthetic_x86_bytes: bytes):
        """Phải là bytes."""
        assert isinstance(synthetic_x86_bytes, bytes)

    def test_synthetic_x86_correct_size(self, synthetic_x86_bytes: bytes):
        """Phải có đúng 256 bytes."""
        assert len(synthetic_x86_bytes) == 256

    def test_synthetic_x86_has_valid_prologue(self, synthetic_x86_bytes: bytes):
        """
        Prologue phải đúng format x86:
        FC 89 E5 = CLD + MOV EBP, ESP
        """
        expected_prologue = bytes([0xFC, 0x89, 0xE5])
        assert synthetic_x86_bytes[:3] == expected_prologue

    def test_x64_and_x86_differ(self, synthetic_x64_bytes: bytes, synthetic_x86_bytes: bytes):
        """2 fixture phải khác nhau về size và prologue."""
        assert len(synthetic_x64_bytes) != len(synthetic_x86_bytes)
        assert synthetic_x64_bytes[:3] != synthetic_x86_bytes[:3]


# ══════════════════════════════════════════════════════════════════════════
# TEST: Benign fixtures (cần skip nếu chưa sinh)
# ══════════════════════════════════════════════════════════════════════════

class TestBenignFixtures:
    """Test benign fixtures — có thể skip nếu chưa sinh file."""

    def test_benign_x64_loads(self, benign_x64_bytes: bytes):
        """Nếu file tồn tại → load được."""
        assert isinstance(benign_x64_bytes, bytes)
        assert len(benign_x64_bytes) > 0

    def test_benign_x64_has_x64_prologue(self, benign_x64_bytes: bytes):
        """Shellcode thật của msfvenom cũng có prologue x64."""
        # msfvenom x64 shellcode thường bắt đầu bằng FC 48 83 E4 F0
        assert benign_x64_bytes[0] == 0xFC


# ══════════════════════════════════════════════════════════════════════════
# TEST: Malformed/edge case fixtures
# ══════════════════════════════════════════════════════════════════════════

class TestEdgeCaseFixtures:
    """Test edge case fixtures."""

    def test_malformed_bytes(self, malformed_bytes: bytes):
        """Malformed bytes không match prologue nào."""
        assert isinstance(malformed_bytes, bytes)
        assert len(malformed_bytes) == 128
        # Không bắt đầu bằng CLD (0xFC)
        assert malformed_bytes[0] != 0xFC

    def test_empty_bytes(self, empty_bytes: bytes):
        """Empty bytes đúng là rỗng."""
        assert empty_bytes == b""
        assert len(empty_bytes) == 0

    def test_single_byte(self, single_byte: bytes):
        """Chỉ 1 byte."""
        assert len(single_byte) == 1
        assert single_byte[0] == 0xFC

    def test_all_nulls(self, all_nulls: bytes):
        """Toàn null byte."""
        assert len(all_nulls) == 64
        assert all(b == 0x00 for b in all_nulls)

    def test_bytes_with_nulls(self, bytes_with_nulls: bytes):
        """Có null byte nhưng cũng có prologue."""
        assert bytes_with_nulls[0] == 0xFC  # Prologue đúng
        assert b"\x00" in bytes_with_nulls   # Có null byte


# ══════════════════════════════════════════════════════════════════════════
# TEST: Config fixtures
# ══════════════════════════════════════════════════════════════════════════

class TestConfigFixtures:
    """Test config fixtures."""

    def test_clean_config_has_required_fields(self, clean_config: dict):
        """Clean config phải có đủ field cho 4 module."""
        required = [
            "architecture",
            "encoding_scheme",
            "key_length",
            "chunk_strategy",
            "injection_technique",
            "verifier_threshold",
            "seed",
        ]
        for field in required:
            assert field in clean_config, f"Missing field: {field}"

    def test_clean_config_is_deterministic(self, clean_config: dict):
        """Clean config phải có seed cố định."""
        assert clean_config["seed"] == 42

    def test_clean_config_isolated_per_test(self, clean_config: dict):
        """Mỗi test nhận config riêng — không ảnh hưởng lẫn nhau."""
        original_seed = clean_config["seed"]
        clean_config["seed"] = 999
        # Test tiếp theo sẽ nhận lại seed=42
        assert original_seed == 42

    def test_deterministic_config(self, deterministic_config: dict):
        """Deterministic config chỉ có 3 field."""
        assert "encoding_scheme" in deterministic_config
        assert "key_length" in deterministic_config
        assert "seed" in deterministic_config

    def test_x86_config(self, x86_config: dict):
        """x86 config có architecture=x86."""
        assert x86_config["architecture"] == "x86"
        # Nhưng vẫn giữ các field khác
        assert x86_config["encoding_scheme"] == "AES-CBC"

    def test_x86_config_isolated(self, clean_config: dict, x86_config: dict):
        """x86_config sửa không ảnh hưởng clean_config."""
        assert clean_config["architecture"] == "x64"
        assert x86_config["architecture"] == "x86"


# ══════════════════════════════════════════════════════════════════════════
# TEST: IR fixtures
# ══════════════════════════════════════════════════════════════════════════

class TestIRFixtures:
    """Test IR fixtures."""

    def test_tmp_ir_is_empty(self, tmp_ir):
        """tmp_ir phải là IR rỗng."""
        assert tmp_ir.metadata == {}
        assert tmp_ir.payload == {}
        assert tmp_ir.raw_bytes is None

    def test_ir_after_m1_valid(self, ir_after_m1, synthetic_x64_bytes: bytes):
        """ir_after_m1 phải pass validate stage M1."""
        ir_after_m1.validate(stage="m1")
        assert ir_after_m1.arch == "x64"
        assert ir_after_m1.raw_size == len(synthetic_x64_bytes)
        assert ir_after_m1.raw_bytes == synthetic_x64_bytes

    def test_ir_after_m2_valid(self, ir_after_m2):
        """ir_after_m2 phải pass validate stage M2."""
        ir_after_m2.validate(stage="m2")
        assert ir_after_m2.chunk_count == 4
        assert ir_after_m2.master_key == b"\x01" * 32
        assert len(ir_after_m2.encrypted_chunks) == 4

    def test_ir_after_m3_valid(self, ir_after_m3):
        """ir_after_m3 phải pass validate stage M3."""
        ir_after_m3.validate(stage="m3")
        assert ir_after_m3.template["injection"] == "apc_injection"
        assert ir_after_m3.template["amsi_bypass"] is True

    def test_ir_fixtures_are_isolated(self, tmp_ir, ir_after_m1):
        """Mỗi fixture IR là object riêng — không share state."""
        # Sửa tmp_ir không ảnh hưởng ir_after_m1
        tmp_ir.metadata["test"] = "value"
        assert "test" not in ir_after_m1.metadata


# ══════════════════════════════════════════════════════════════════════════
# TEST: Helper fixtures
# ══════════════════════════════════════════════════════════════════════════

class TestHelperFixtures:
    """Test helper fixtures."""

    def test_temp_shellcode_file(
        self,
        temp_shellcode_file: Path,
        synthetic_x64_bytes: bytes,
    ):
        """File tạm được ghi đúng nội dung."""
        assert temp_shellcode_file.exists()
        assert temp_shellcode_file.suffix == ".bin"
        content = temp_shellcode_file.read_bytes()
        assert content == synthetic_x64_bytes

    def test_temp_config_file(self, temp_config_file: Path):
        """Config file tạm được ghi đúng format JSON."""
        import json

        assert temp_config_file.exists()
        assert temp_config_file.suffix == ".json"
        content = json.loads(temp_config_file.read_text(encoding="utf-8"))
        assert content["architecture"] == "x64"

    def test_base64_x64_valid(self, base64_x64: str):
        """Base64 string phải decode được."""
        import base64

        assert isinstance(base64_x64, str)
        decoded = base64.b64decode(base64_x64)
        assert len(decoded) == 512
        assert decoded[:5] == bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0])

    def test_base64_x64_is_valid_chars(self, base64_x64: str):
        """Base64 string chỉ chứa ký tự hợp lệ."""
        import string

        valid_chars = set(string.ascii_letters + string.digits + "+/=")
        assert all(c in valid_chars for c in base64_x64)