"""
Unit tests for src/m2_transform/entropy.py.
"""

from __future__ import annotations

import os

import pytest

from src.common.exceptions import EntropyTooHighError
from src.m2_transform.entropy import (
    DECOY_BLOCK_ENTROPY,
    DECOY_BLOCK_SIZE,
    DECOY_MAGIC,
    DEFAULT_CRITICAL_THRESHOLD,
    DEFAULT_WARN_THRESHOLD,
    EntropyReport,
    calculate_entropy,
    check_entropy,
    estimate_decoy_overhead,
    interleave_decoys,
    is_decoy_block,
    make_decoy_block,
    remove_decoys,
    required_decoy_ratio,
)


# ══════════════════════════════════════════════════════════════════════════
# FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def low_entropy_data() -> bytes:
    """Data entropy thấp (all zeros)."""
    return b"\x00" * 512


@pytest.fixture
def medium_entropy_data() -> bytes:
    """Data entropy trung bình (~5.0)."""
    return b"ABC" * 200


@pytest.fixture
def high_entropy_data() -> bytes:
    """Random bytes — entropy ~7.99."""
    return os.urandom(512)


# ══════════════════════════════════════════════════════════════════════════
# calculate_entropy
# ══════════════════════════════════════════════════════════════════════════

class TestCalculateEntropy:
    def test_empty(self):
        assert calculate_entropy(b"") == 0.0

    def test_constant(self, low_entropy_data):
        assert calculate_entropy(low_entropy_data) == 0.0

    def test_uniform_256(self):
        assert abs(calculate_entropy(bytes(range(256))) - 8.0) < 1e-9

    def test_random_high(self, high_entropy_data):
        assert calculate_entropy(high_entropy_data) > 7.5


# ══════════════════════════════════════════════════════════════════════════
# check_entropy
# ══════════════════════════════════════════════════════════════════════════

class TestCheckEntropy:
    def test_low_entropy_no_flags(self, low_entropy_data):
        report = check_entropy(low_entropy_data)
        assert report.is_warning is False
        assert report.is_critical is False
        assert report.entropy == 0.0

    def test_high_entropy_critical_flag(self, high_entropy_data):
        report = check_entropy(high_entropy_data)
        assert report.is_warning is True
        assert report.is_critical is True

    def test_medium_entropy_no_flag(self, medium_entropy_data):
        report = check_entropy(medium_entropy_data)
        assert report.is_warning is False
        assert report.is_critical is False

    def test_custom_thresholds(self):
        data = os.urandom(100)  # entropy ~7.99
        report = check_entropy(data, warn_threshold=8.0, critical_threshold=8.5)
        assert report.is_warning is False
        assert report.is_critical is False

    def test_size_and_unique_reported(self, high_entropy_data):
        report = check_entropy(high_entropy_data)
        assert report.size == len(high_entropy_data)
        assert report.unique_bytes > 0

    def test_to_dict(self, high_entropy_data):
        report = check_entropy(high_entropy_data)
        d = report.to_dict()
        assert "entropy" in d
        assert "is_warning" in d
        assert "size" in d

    def test_warn_greater_than_critical_raises(self):
        with pytest.raises(ValueError, match="must be"):
            check_entropy(b"data", warn_threshold=8.0, critical_threshold=7.0)


# ══════════════════════════════════════════════════════════════════════════
# Decoy block
# ══════════════════════════════════════════════════════════════════════════

class TestDecoyBlock:
    def test_size_is_16(self):
        assert len(make_decoy_block()) == DECOY_BLOCK_SIZE

    def test_starts_with_magic(self):
        block = make_decoy_block()
        assert block[:4] == DECOY_MAGIC

    def test_low_entropy(self):
        """Entropy decoy block phải thấp."""
        block = make_decoy_block()
        assert calculate_entropy(block) < 2.0

    def test_deterministic(self):
        """Cùng output mỗi lần gọi."""
        assert make_decoy_block() == make_decoy_block()

    def test_is_decoy_block_true(self):
        assert is_decoy_block(make_decoy_block()) is True

    def test_is_decoy_block_false(self):
        assert is_decoy_block(b"\x00" * 16) is False
        assert is_decoy_block(b"\xff\xff\xff\xff") is False

    def test_is_decoy_block_short(self):
        assert is_decoy_block(b"\xcc\xcc") is False

    def test_magic_4_bytes_avoids_false_positive(self):
        """Magic 4 byte → hầu như không false positive."""
        # 3 byte CC (không đủ magic)
        assert is_decoy_block(b"\xcc\xcc\xcc" + b"\x00" * 13) is False


# ══════════════════════════════════════════════════════════════════════════
# required_decoy_ratio
# ══════════════════════════════════════════════════════════════════════════

class TestRequiredDecoyRatio:
    def test_zero_when_below_target(self):
        assert required_decoy_ratio(6.0, 7.2) == 0.0

    def test_zero_when_equal_target(self):
        assert required_decoy_ratio(7.2, 7.2) == 0.0

    def test_positive_when_above_target(self):
        ratio = required_decoy_ratio(7.99, 7.2)
        assert ratio > 0
        assert ratio < 1  # không quá 100%

    def test_higher_current_higher_ratio(self):
        r1 = required_decoy_ratio(7.5, 7.2)
        r2 = required_decoy_ratio(7.9, 7.2)
        assert r2 > r1

    def test_lower_target_higher_ratio(self):
        r1 = required_decoy_ratio(7.99, 7.5)
        r2 = required_decoy_ratio(7.99, 7.2)
        assert r2 > r1

    def test_invalid_target_raises(self):
        with pytest.raises(ValueError, match="must be"):
            required_decoy_ratio(7.99, 1.0)

    def test_known_value(self):
        """Với current=7.99, target=7.2, decoy=1.56:"""
        ratio = required_decoy_ratio(7.99, 7.2, decoy_entropy=1.56)
        # (7.99-7.2)/(7.2-1.56) = 0.79/5.64 ≈ 0.14
        assert 0.13 < ratio < 0.15


# ══════════════════════════════════════════════════════════════════════════
# estimate_decoy_overhead
# ══════════════════════════════════════════════════════════════════════════

class TestEstimateOverhead:
    def test_empty(self):
        assert estimate_decoy_overhead(b"") == 0.0

    def test_low_entropy_no_overhead(self, low_entropy_data):
        assert estimate_decoy_overhead(low_entropy_data) == 0.0

    def test_high_entropy_positive_overhead(self, high_entropy_data):
        overhead = estimate_decoy_overhead(high_entropy_data)
        assert 0.1 < overhead < 0.5

    def test_respects_max_ratio(self, high_entropy_data):
        overhead = estimate_decoy_overhead(high_entropy_data, max_ratio=0.1)
        assert overhead <= 0.1


# ══════════════════════════════════════════════════════════════════════════
# interleave_decoys
# ══════════════════════════════════════════════════════════════════════════

class TestInterleaveDecoys:
    def test_empty_input(self):
        assert interleave_decoys(b"") == b""

    def test_low_entropy_unchanged(self, low_entropy_data):
        result = interleave_decoys(low_entropy_data)
        assert result == low_entropy_data

    def test_high_entropy_size_increases(self, high_entropy_data):
        result = interleave_decoys(high_entropy_data)
        assert len(result) > len(high_entropy_data)

    def test_entropy_reduced(self, high_entropy_data):
        current = calculate_entropy(high_entropy_data)
        result = interleave_decoys(high_entropy_data, target_entropy=7.2)
        new_entropy = calculate_entropy(result)
        assert new_entropy < current
        assert new_entropy <= 7.2

    def test_contains_decoy_blocks(self, high_entropy_data):
        result = interleave_decoys(high_entropy_data)
        assert result.count(DECOY_MAGIC) >= 1

    def test_deterministic(self, high_entropy_data):
        """Cùng input → cùng output (không random)."""
        r1 = interleave_decoys(high_entropy_data)
        r2 = interleave_decoys(high_entropy_data)
        assert r1 == r2

    def test_raises_when_max_ratio_exceeded(self, high_entropy_data):
        """Nếu max_ratio không đủ → raise."""
        with pytest.raises(EntropyTooHighError):
            interleave_decoys(high_entropy_data, target_entropy=2.0, max_ratio=0.5)

    def test_small_data_still_works(self):
        """Data nhỏ (32 bytes high entropy) vẫn hoạt động."""
        small = os.urandom(32)
        result = interleave_decoys(small, target_entropy=7.5)
        # Không crash, decoy được thêm vào
        assert len(result) >= len(small)

    def test_custom_target(self, high_entropy_data):
        result = interleave_decoys(high_entropy_data, target_entropy=7.5)
        assert calculate_entropy(result) <= 7.5

    def test_preserves_data_bytes(self, high_entropy_data):
        """Data gốc vẫn còn nguyên sau khi remove decoy."""
        result = interleave_decoys(high_entropy_data)
        cleaned = remove_decoys(result)
        assert cleaned == high_entropy_data


# ══════════════════════════════════════════════════════════════════════════
# remove_decoys
# ══════════════════════════════════════════════════════════════════════════

class TestRemoveDecoys:
    def test_empty(self):
        assert remove_decoys(b"") == b""

    def test_no_decoys_unchanged(self):
        data = b"\x00\x01\x02\x03" * 10
        assert remove_decoys(data) == data

    def test_removes_single_decoy(self):
        data = b"AB" + make_decoy_block() + b"CD"
        assert remove_decoys(data) == b"ABCD"

    def test_removes_multiple_decoys(self):
        data = b"AA" + make_decoy_block() + b"BB" + make_decoy_block() + b"CC"
        assert remove_decoys(data) == b"AABBCC"

    def test_roundtrip(self, high_entropy_data):
        interleaved = interleave_decoys(high_entropy_data)
        cleaned = remove_decoys(interleaved)
        assert cleaned == high_entropy_data

    def test_roundtrip_with_multiple_inputs(self):
        for _ in range(5):
            data = os.urandom(200)
            interleaved = interleave_decoys(data)
            assert remove_decoys(interleaved) == data


# ══════════════════════════════════════════════════════════════════════════
# Integration — full flow
# ══════════════════════════════════════════════════════════════════════════

class TestIntegration:
    def test_monitor_then_reduce(self, high_entropy_data):
        """Flow: check entropy → thấy critical → reduce."""
        report = check_entropy(high_entropy_data)
        assert report.is_critical

        reduced = interleave_decoys(high_entropy_data)
        new_report = check_entropy(reduced)
        assert new_report.is_critical is False
        assert new_report.is_warning is False

    def test_pipeline_simulation(self):
        """Mô phỏng pipeline M2: encode → check → reduce."""
        # Giả lập sau AES: entropy cao
        ciphertext = os.urandom(1024)

        # Check
        report = check_entropy(ciphertext)
        assert report.entropy > 7.5

        # Reduce
        reduced = interleave_decoys(ciphertext, target_entropy=7.2)

        # Verify
        final = check_entropy(reduced)
        assert final.entropy <= 7.2
        assert final.size > report.size  # Có overhead
        # Nhưng không quá 50%
        assert final.size <= report.size * 1.5

    def test_roundtrip_preserves_data(self):
        """Data gốc recover được chính xác."""
        original = os.urandom(512)
        reduced = interleave_decoys(original)
        assert remove_decoys(reduced) == original