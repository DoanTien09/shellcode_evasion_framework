"""Unit tests for src/m1_template/engine.py."""

import pytest

from src.common.exceptions import (
    ConfigValidationError,
    InvalidInputError,
)
from src.m1_template.engine import M1Engine


# ══════════════════════════════════════════════════════════════════════════
# FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def x64_prologue() -> bytes:
    return bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0]) + b"\x90" * 100


@pytest.fixture
def x86_prologue() -> bytes:
    return bytes([0xFC, 0x89, 0xE5]) + b"\x90" * 100


@pytest.fixture
def x64_bin_file(tmp_path, x64_prologue):
    path = tmp_path / "shell64.bin"
    path.write_bytes(x64_prologue)
    return path


@pytest.fixture
def x86_bin_file(tmp_path, x86_prologue):
    path = tmp_path / "shell86.bin"
    path.write_bytes(x86_prologue)
    return path


# ══════════════════════════════════════════════════════════════════════════
# Config validation
# ══════════════════════════════════════════════════════════════════════════

class TestConfigValidation:
    def test_default_config_valid(self):
        engine = M1Engine()
        assert engine.config["architecture"] == "auto"

    def test_invalid_architecture_raises(self):
        with pytest.raises(ConfigValidationError, match="invalid architecture"):
            M1Engine({"architecture": "arm64"})

    def test_invalid_injection_raises(self):
        with pytest.raises(ConfigValidationError, match="invalid injection"):
            M1Engine({"injection_technique": "nonsense"})

    def test_custom_template_id_accepted(self):
        engine = M1Engine({"template_id": "custom_template"})
        assert engine.config["template_id"] == "custom_template"


# ══════════════════════════════════════════════════════════════════════════
# process — full flow
# ══════════════════════════════════════════════════════════════════════════

class TestProcessX64:
    def test_returns_valid_ir(self, x64_bin_file, x64_prologue):
        engine = M1Engine({"architecture": "auto"})
        ir = engine.process(x64_bin_file)

        ir.validate(stage="m1")
        assert ir.arch == "x64"
        assert ir.raw_size == len(x64_prologue)
        assert ir.raw_bytes == x64_prologue

    def test_metadata_populated(self, x64_bin_file):
        engine = M1Engine()
        ir = engine.process(x64_bin_file)

        assert "baseline_entropy" in ir.metadata
        assert "null_byte_positions" in ir.metadata
        assert "arch_confidence" in ir.metadata
        assert "original_filename" in ir.metadata
        assert ir.metadata["original_filename"] == "shell64.bin"

    def test_entropy_in_range(self, x64_bin_file):
        engine = M1Engine()
        ir = engine.process(x64_bin_file)

        entropy = ir.metadata["baseline_entropy"]
        assert 0.0 <= entropy <= 8.0

    def test_null_byte_positions(self, tmp_path):
        """Shellcode có null byte → detect positions."""
        data = bytes([0xFC, 0x48, 0x00, 0x83, 0x00, 0xE4])
        path = tmp_path / "with_nulls.bin"
        path.write_bytes(data)

        engine = M1Engine()
        ir = engine.process(path)

        assert ir.metadata["null_byte_positions"] == [2, 4]

    def test_template_id_generated(self, x64_bin_file):
        engine = M1Engine({"injection_technique": "apc_injection"})
        ir = engine.process(x64_bin_file)

        assert ir.template["id"] == "x64_apc_injection_v1"


class TestProcessX86:
    def test_x86_detection(self, x86_bin_file):
        engine = M1Engine()
        ir = engine.process(x86_bin_file)
        assert ir.arch == "x86"

    def test_x86_template_id(self, x86_bin_file):
        engine = M1Engine({"injection_technique": "create_thread"})
        ir = engine.process(x86_bin_file)
        assert ir.template["id"] == "x86_create_thread_v1"


# ══════════════════════════════════════════════════════════════════════════
# Config constraint — forced architecture
# ══════════════════════════════════════════════════════════════════════════

class TestArchitectureConstraint:
    def test_forced_x64_matching_detected(self, x64_bin_file):
        """Config force x64, detected x64 → OK."""
        engine = M1Engine({"architecture": "x64"})
        ir = engine.process(x64_bin_file)
        assert ir.arch == "x64"

    def test_forced_x64_mismatch_raises(self, x86_bin_file):
        """Config force x64, detected x86 → raise."""
        engine = M1Engine({"architecture": "x64"})
        with pytest.raises(ConfigValidationError, match="mismatch"):
            engine.process(x86_bin_file)

    def test_forced_x86_mismatch_raises(self, x64_bin_file):
        engine = M1Engine({"architecture": "x86"})
        with pytest.raises(ConfigValidationError, match="mismatch"):
            engine.process(x64_bin_file)

    def test_forced_arch_when_unknown(self, tmp_path):
        """Detection unknown + force x64 → dùng x64."""
        path = tmp_path / "unknown.bin"
        path.write_bytes(b"Hello, World!")

        engine = M1Engine({"architecture": "x64"})
        ir = engine.process(path)
        assert ir.arch == "x64"

    def test_beacon_normalized_to_x64(self, tmp_path):
        """x64_beacon + config=x64 → chấp nhận."""
        path = tmp_path / "beacon.bin"
        path.write_bytes(b"\xE8\x89\x00\x00" + b"\x90" * 100)

        engine = M1Engine({"architecture": "x64"})
        ir = engine.process(path)
        assert ir.arch == "x64_beacon"


# ══════════════════════════════════════════════════════════════════════════
# process_bytes — testing helper
# ══════════════════════════════════════════════════════════════════════════

class TestProcessBytes:
    def test_works_without_file(self, x64_prologue):
        engine = M1Engine()
        ir = engine.process_bytes(x64_prologue)
        assert ir.arch == "x64"
        assert ir.raw_bytes == x64_prologue

    def test_empty_bytes_raises(self):
        engine = M1Engine()
        with pytest.raises(InvalidInputError, match="empty bytes"):
            engine.process_bytes(b"")

    def test_source_name_in_metadata(self, x64_prologue):
        engine = M1Engine()
        ir = engine.process_bytes(x64_prologue, source_name="test.bin")
        assert ir.metadata["original_filename"] == "test.bin"


# ══════════════════════════════════════════════════════════════════════════
# Error handling
# ══════════════════════════════════════════════════════════════════════════

class TestErrors:
    def test_missing_file_raises(self, tmp_path):
        engine = M1Engine()
        with pytest.raises(InvalidInputError):
            engine.process(tmp_path / "nonexistent.bin")

    def test_empty_file_raises(self, tmp_path):
        path = tmp_path / "empty.bin"
        path.write_bytes(b"")
        engine = M1Engine()
        with pytest.raises(InvalidInputError):
            engine.process(path)


# ══════════════════════════════════════════════════════════════════════════
# Integration — full M1 pipeline
# ══════════════════════════════════════════════════════════════════════════

class TestFullPipeline:
    def test_x64_c_file_to_ir(self, tmp_path):
        """File C escape → IR hoàn chỉnh."""
        path = tmp_path / "shell.c"
        path.write_text(
            'unsigned char buf[] = "\\xfc\\x48\\x83\\xe4\\xf0";'
        )

        engine = M1Engine({"source": "msfvenom"})
        ir = engine.process(path)

        assert ir.arch == "x64"
        assert ir.metadata["source"] == "msfvenom"
        assert ir.raw_size == 5
        ir.validate(stage="m1")

    def test_hex_file_to_ir(self, tmp_path):
        """File hex array → IR hoàn chỉnh."""
        path = tmp_path / "shell.cs"
        path.write_text(
            "byte[] buf = { 0xfc, 0x89, 0xe5, 0x90 };"
        )

        engine = M1Engine()
        ir = engine.process(path)

        assert ir.arch == "x86"
        assert ir.raw_size == 4
        ir.validate(stage="m1")

    def test_ir_is_valid_after_full_flow(self, x64_bin_file):
        engine = M1Engine()
        ir = engine.process(x64_bin_file)
        ir.validate(stage="m1")  # Không raise

    def test_summary_readable(self, x64_bin_file):
        engine = M1Engine()
        ir = engine.process(x64_bin_file)
        summary = ir.summary()
        assert "x64" in summary
        assert "bytes" in summary