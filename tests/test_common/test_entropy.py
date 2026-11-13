"""Unit tests for src/common/entropy.py."""

import math
import pytest

from src.common.entropy import shannon_entropy, entropy_per_section


class TestShannonEntropy:
    def test_empty_data_returns_zero(self):
        assert shannon_entropy(b"") == 0.0

    def test_single_byte_returns_zero(self):
        assert shannon_entropy(b"\x00") == 0.0
        assert shannon_entropy(b"\xFF") == 0.0

    def test_constant_data_returns_zero(self):
        """Toàn cùng 1 byte → entropy = 0."""
        assert shannon_entropy(b"\x00" * 1000) == 0.0
        assert shannon_entropy(b"\xAA" * 500) == 0.0

    def test_uniform_256_returns_eight(self):
        """Đủ 256 byte distinct → entropy = 8.0."""
        data = bytes(range(256))
        assert abs(shannon_entropy(data) - 8.0) < 1e-9

    def test_uniform_512_returns_eight(self):
        """256 byte distinct × 2 → vẫn là 8.0."""
        data = bytes(range(256)) * 2
        assert abs(shannon_entropy(data) - 8.0) < 1e-9

    def test_two_distinct_bytes(self):
        """50% / 50% của 2 byte → entropy = 1.0."""
        data = b"\x00\x01" * 100
        assert abs(shannon_entropy(data) - 1.0) < 1e-9

    def test_four_uniform_bytes(self):
        """4 byte đều nhau → entropy = 2.0."""
        data = b"\x00\x01\x02\x03" * 100
        assert abs(shannon_entropy(data) - 2.0) < 1e-9

    def test_biased_distribution(self):
        """90% A, 10% B → entropy < 1.0."""
        data = b"\xAA" * 900 + b"\xBB" * 100
        entropy = shannon_entropy(data)
        assert 0.4 < entropy < 0.5  # -0.9*log2(0.9) - 0.1*log2(0.1) ≈ 0.469

    def test_returns_float(self):
        assert isinstance(shannon_entropy(b"\x00\x01"), float)

    def test_real_shellcode_in_range(self):
        """Shellcode thật thường có entropy 5.0 - 6.5."""
        prologue = bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0])
        body = bytes(range(256)) * 2
        entropy = shannon_entropy(prologue + body)
        assert 5.0 < entropy < 8.0

    @pytest.mark.parametrize("data,expected", [
        (b"", 0.0),
        (b"\x00", 0.0),
        (b"\x00\x00\x00", 0.0),
        (bytes(range(256)), 8.0),
    ])
    def test_parametrized(self, data, expected):
        assert abs(shannon_entropy(data) - expected) < 1e-9


class TestEntropyPerSection:
    def test_empty_dict(self):
        assert entropy_per_section({}) == {}

    def test_single_section(self):
        sections = {".text": bytes(range(256))}
        result = entropy_per_section(sections)
        assert abs(result[".text"] - 8.0) < 1e-9

    def test_multiple_sections(self):
        sections = {
            ".text": b"\x00" * 100,
            ".data": bytes(range(256)),
        }
        result = entropy_per_section(sections)
        assert result[".text"] == 0.0
        assert abs(result[".data"] - 8.0) < 1e-9