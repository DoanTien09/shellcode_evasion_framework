"""
Unit tests for src/common/exceptions.py.
"""

import pytest

from src.common.exceptions import (
    FrameworkError,
    ConfigNotFoundError,
    InvalidInputError,
    UnknownArchitectureError,
    NullByteError,
    EntropyTooHighError,
    BuildError,
    VerifyFailedError,
)


class TestFrameworkError:
    """Test base class."""

    def test_base_error_message(self):
        exc = FrameworkError("Something went wrong")
        assert str(exc) == "Something went wrong"
        assert exc.error_code == "FRAMEWORK_ERROR"

    def test_base_error_with_context(self):
        exc = FrameworkError("Failed", path="/tmp/x", size=100)
        assert "path='/tmp/x'" in str(exc)
        assert "size=100" in str(exc)
        assert exc.context == {"path": "/tmp/x", "size": 100}

    def test_to_dict(self):
        exc = FrameworkError("Failed", key="value")
        d = exc.to_dict()
        assert d["error_code"] == "FRAMEWORK_ERROR"
        assert d["error_type"] == "FrameworkError"
        assert d["message"] == "Failed"
        assert d["context"] == {"key": "value"}

    def test_all_inherit_from_framework_error(self):
        """Mọi exception phải kế thừa FrameworkError."""
        for exc_cls in [
            ConfigNotFoundError,
            InvalidInputError,
            NullByteError,
            EntropyTooHighError,
            BuildError,
            VerifyFailedError,
        ]:
            assert issubclass(exc_cls, FrameworkError)


class TestConfigErrors:
    def test_config_not_found(self):
        exc = ConfigNotFoundError("/path/to/config.json")
        assert "Configuration file not found" in str(exc)
        assert exc.error_code == "CONFIG_NOT_FOUND"


class TestInputErrors:
    def test_invalid_input(self):
        exc = InvalidInputError("shell.bin", "file is empty")
        assert "Invalid shellcode input" in str(exc)
        assert "file is empty" in str(exc)

    def test_unknown_arch(self):
        exc = UnknownArchitectureError("aabbccdd", size=4)
        assert "Cannot detect shellcode architecture" in str(exc)
        assert exc.context["prologue_hex"] == "aabbccdd"


class TestModule2Errors:
    def test_null_byte_error(self):
        exc = NullByteError([10, 20, 30], context="output", total_size=100)
        assert "Null byte detected at 3 position(s)" in str(exc)
        # Chỉ giữ tối đa 20 vị trí để log gọn.
        assert len(exc.context["positions"]) == 3

    def test_null_byte_error_truncates_positions(self):
        """Nếu có > 20 positions → chỉ giữ 20."""
        positions = list(range(100))
        exc = NullByteError(positions, context="test")
        assert len(exc.context["positions"]) == 20

    def test_entropy_too_high(self):
        exc = EntropyTooHighError(7.8, 7.5)
        assert "7.8000" in str(exc)
        assert "7.5000" in str(exc)
        assert abs(exc.context["excess"] - 0.3) < 1e-9


class TestModule3Errors:
    def test_build_error_truncates_stderr(self):
        """stderr dài → chỉ giữ 500 ký tự đầu."""
        long_stderr = "x" * 2000
        exc = BuildError("gcc", 1, long_stderr, cmd=["gcc", "-o", "out.c"])
        assert len(exc.context["stderr"]) <= 503  # 500 + "..."
        assert exc.context["compiler"] == "gcc"


class TestModule4Errors:
    def test_verify_failed(self):
        exc = VerifyFailedError(best_score=55, threshold=70, iterations=5)
        assert "55" in str(exc)
        assert "70" in str(exc)
        assert exc.context["iterations"] == 5