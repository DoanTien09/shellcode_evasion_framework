"""
Unit tests for src/m2_transform/nullbyte.py.
"""

from __future__ import annotations

import os

import pytest
from hypothesis import given, strategies as st, settings, HealthCheck

from src.common.exceptions import NullByteError
from src.m2_transform.nullbyte import (
    DEFAULT_MAX_OVERHEAD_RATIO,
    MARKER_NULL,
    MARKER_SELF,
    EscapedResult,
    choose_escape_byte,
    count_null_bytes,
    escape_nulls,
    has_null_bytes,
    null_byte_escape,
    null_byte_unescape,
    validate_no_nulls,
)


# ══════════════════════════════════════════════════════════════════════════
# FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def no_null_data() -> bytes:
    """Data không có null byte."""
    return bytes([0xAA, 0xBB, 0xCC, 0xDD] * 100)


@pytest.fixture
def some_null_data() -> bytes:
    """Data có 3 null bytes."""
    return b"\xAA\x00\xBB\x00\xCC\x00\xDD"


@pytest.fixture
def all_null_data() -> bytes:
    """Data toàn null."""
    return b"\x00" * 32


@pytest.fixture
def random_ciphertext() -> bytes:
    """Random data (giả lập AES ciphertext)."""
    return os.urandom(512)


# ══════════════════════════════════════════════════════════════════════════
# choose_escape_byte
# ══════════════════════════════════════════════════════════════════════════

class TestChooseEscapeByte:
    def test_empty_data_returns_fallback(self):
        # Empty → min_freq = inf → chọn byte đầu tiên không forbidden
        esc = choose_escape_byte(b"")
        assert 0 <= esc <= 0xFF
        assert esc not in {0x00, 0x01, 0x02}

    def test_picks_missing_byte(self):
        """Data thiếu nhiều byte → chọn byte freq=0."""
        data = bytes([0xAA, 0xBB, 0xCC])
        esc = choose_escape_byte(data)
        assert esc not in {0x00, 0x01, 0x02, 0xAA, 0xBB, 0xCC}

    def test_picks_lowest_frequency(self):
        """Data có đủ 256 distinct → chọn byte freq thấp nhất."""
        data = bytes(range(256))
        esc = choose_escape_byte(data)
        assert esc not in {0x00, 0x01, 0x02}

    def test_never_picks_forbidden(self):
        for _ in range(20):
            data = os.urandom(100)
            esc = choose_escape_byte(data)
            assert esc not in {0x00, 0x01, 0x02}

    def test_picks_skip_null_byte(self):
        """Data toàn null → không chọn 0x00 làm ESC."""
        data = b"\x00" * 100
        esc = choose_escape_byte(data)
        assert esc != 0x00
        assert esc not in {0x01, 0x02}

    def test_picks_skip_marker_bytes(self):
        """Data chứa 0x01/0x02 với freq cao → không chọn chúng."""
        data = b"\x01" * 50 + b"\x02" * 50 + b"\x00"
        esc = choose_escape_byte(data)
        assert esc not in {0x00, 0x01, 0x02}


# ══════════════════════════════════════════════════════════════════════════
# null_byte_escape
# ══════════════════════════════════════════════════════════════════════════

class TestEscape:
    def test_empty_data(self):
        assert null_byte_escape(b"", 0xFF) == b""

    def test_no_nulls_unchanged(self, no_null_data):
        assert null_byte_escape(no_null_data, 0xFF) == no_null_data

    def test_single_null(self):
        assert null_byte_escape(b"\x00", 0xFF) == bytes([0xFF, MARKER_NULL])

    def test_multiple_nulls(self, some_null_data):
        esc = 0xFF
        result = null_byte_escape(some_null_data, esc)
        # 0xAA 0xFF01 0xBB 0xFF01 0xCC 0xFF01 0xDD
        expected = (
            b"\xAA" + bytes([esc, MARKER_NULL])
            + b"\xBB" + bytes([esc, MARKER_NULL])
            + b"\xCC" + bytes([esc, MARKER_NULL])
            + b"\xDD"
        )
        assert result == expected

    def test_all_nulls(self, all_null_data):
        esc = 0xFF
        result = null_byte_escape(all_null_data, esc)
        # 32 null → 64 bytes
        assert len(result) == 64
        assert result[:2] == bytes([esc, MARKER_NULL])
        assert 0x00 not in result

    def test_self_escape(self):
        """Data chứa ESC byte → phải self-escape."""
        data = b"\xAA\xFF\xBB"
        esc = 0xFF
        result = null_byte_escape(data, esc)
        # 0xAA ESC SELF 0xBB
        expected = b"\xAA" + bytes([esc, MARKER_SELF]) + b"\xBB"
        assert result == expected

    def test_combined_null_and_self_escape(self):
        """Data chứa cả null và ESC."""
        data = b"\x00\xFF"
        esc = 0xFF
        result = null_byte_escape(data, esc)
        # ESC NULL, ESC SELF
        assert result == bytes([esc, MARKER_NULL, esc, MARKER_SELF])

    def test_output_never_contains_null(self, random_ciphertext):
        esc = choose_escape_byte(random_ciphertext)
        result = null_byte_escape(random_ciphertext, esc)
        assert 0x00 not in result

    def test_invalid_escape_byte_raises(self):
        for bad in [0x00, 0x01, 0x02, 256, -1]:
            with pytest.raises(NullByteError):
                null_byte_escape(b"data", bad)


# ══════════════════════════════════════════════════════════════════════════
# null_byte_unescape
# ══════════════════════════════════════════════════════════════════════════

class TestUnescape:
    def test_empty(self):
        assert null_byte_unescape(b"", 0xFF) == b""

    def test_no_markers_unchanged(self, no_null_data):
        assert null_byte_unescape(no_null_data, 0xFF) == no_null_data

    def test_roundtrip_single(self):
        original = b"\x00"
        esc = 0xFF
        encoded = null_byte_escape(original, esc)
        assert null_byte_unescape(encoded, esc) == original

    def test_roundtrip_complex(self, some_null_data):
        esc = 0xFF
        encoded = null_byte_escape(some_null_data, esc)
        assert null_byte_unescape(encoded, esc) == some_null_data

    def test_roundtrip_self_escape(self):
        original = b"\xAA\xFF\xBB"
        esc = 0xFF
        assert null_byte_unescape(null_byte_escape(original, esc), esc) == original

    def test_roundtrip_random(self, random_ciphertext):
        esc = choose_escape_byte(random_ciphertext)
        encoded = null_byte_escape(random_ciphertext, esc)
        assert null_byte_unescape(encoded, esc) == random_ciphertext

    def test_trailing_escape_raises(self):
        with pytest.raises(NullByteError, match="trailing"):
            null_byte_unescape(bytes([0xFF]), 0xFF)

    def test_invalid_marker_raises(self):
        with pytest.raises(NullByteError, match="invalid marker"):
            null_byte_unescape(bytes([0xFF, 0x42]), 0xFF)

    def test_invalid_escape_byte_raises(self):
        for bad in [0x00, 0x01, 0x02]:
            with pytest.raises(NullByteError):
                null_byte_unescape(b"data", bad)


# ══════════════════════════════════════════════════════════════════════════
# validate_no_nulls
# ══════════════════════════════════════════════════════════════════════════

class TestValidate:
    def test_clean_data_passes(self, no_null_data):
        validate_no_nulls(no_null_data)  # Không raise

    def test_data_with_null_raises(self, some_null_data):
        with pytest.raises(NullByteError):
            validate_no_nulls(some_null_data)

    def test_after_escape_passes(self, random_ciphertext):
        esc = choose_escape_byte(random_ciphertext)
        escaped = null_byte_escape(random_ciphertext, esc)
        validate_no_nulls(escaped)  # Không raise

    def test_error_includes_positions(self):
        data = b"\xAA\x00\xBB\x00"
        try:
            validate_no_nulls(data, context="test")
            assert False, "Should have raised"
        except NullByteError as e:
            assert e.context["positions"] == [1, 3]


# ══════════════════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════════════════

class TestHelpers:
    def test_has_null_bytes_true(self, some_null_data):
        assert has_null_bytes(some_null_data) is True

    def test_has_null_bytes_false(self, no_null_data):
        assert has_null_bytes(no_null_data) is False

    def test_has_null_bytes_empty(self):
        assert has_null_bytes(b"") is False

    def test_count_null_bytes(self, some_null_data):
        assert count_null_bytes(some_null_data) == 3

    def test_count_null_bytes_zero(self, no_null_data):
        assert count_null_bytes(no_null_data) == 0

    def test_count_all_nulls(self, all_null_data):
        assert count_null_bytes(all_null_data) == 32


# ══════════════════════════════════════════════════════════════════════════
# escape_nulls (high-level)
# ══════════════════════════════════════════════════════════════════════════

class TestEscapeNulls:
    def test_empty_data(self):
        result = escape_nulls(b"")
        assert result.data == b""
        assert result.null_count == 0
        assert result.escape_byte == 0x00

    def test_no_nulls_skip_escape(self, no_null_data):
        result = escape_nulls(no_null_data)
        assert result.data == no_null_data
        assert result.null_count == 0
        assert result.overhead_bytes == 0

    def test_some_nulls(self, some_null_data):
        result = escape_nulls(some_null_data)
        assert 0x00 not in result.data
        assert result.null_count == 3
        assert result.overhead_bytes > 0

    def test_all_nulls(self, all_null_data):
        with pytest.raises(NullByteError, match="overhead"):
            escape_nulls(all_null_data)

    def test_all_nulls_with_high_max_overhead(self, all_null_data):
        """Nếu user chủ động cho phép overhead cao → escape thành công."""
        result = escape_nulls(all_null_data, max_overhead_ratio=1.5)
        assert 0x00 not in result.data
        assert result.null_count == 32
        assert result.escaped_size == 64
        # Roundtrip
        recovered = null_byte_unescape(result.data, result.escape_byte)
        assert recovered == all_null_data


    def test_roundtrip(self, some_null_data):
        result = escape_nulls(some_null_data)
        recovered = null_byte_unescape(result.data, result.escape_byte)
        assert recovered == some_null_data

    def test_result_metadata(self, some_null_data):
        result = escape_nulls(some_null_data)
        assert isinstance(result, EscapedResult)
        assert result.original_size == len(some_null_data)
        assert result.escaped_size == len(result.data)

    def test_to_dict(self, some_null_data):
        result = escape_nulls(some_null_data)
        d = result.to_dict()
        assert "escape_byte" in d
        assert "null_count" in d
        assert "overhead_ratio" in d

    def test_overhead_exceeded_raises(self):
        """Data nhiều null → overhead > 50% → raise."""
        # 100 bytes: 60 null → 60 × 2 + 40 × 1 = 160 bytes → 60% overhead
        data = b"\x00" * 60 + b"\xAA" * 40
        with pytest.raises(NullByteError, match="overhead"):
            escape_nulls(data, max_overhead_ratio=0.5)

    def test_custom_max_overhead(self):
        # 60% overhead, max cho phép 70% → OK
        data = b"\x00" * 60 + b"\xAA" * 40
        result = escape_nulls(data, max_overhead_ratio=0.7)
        assert result.null_count == 60


# ══════════════════════════════════════════════════════════════════════════
# Property-based testing
# ══════════════════════════════════════════════════════════════════════════

class TestPropertyBased:
    """Property-based: verify invariants với random input."""

    @given(data=st.binary(min_size=1, max_size=2000))
    @settings(
        max_examples=100,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_roundtrip_always_works(self, data):
        """Roundtrip phải recover chính xác."""
        esc = choose_escape_byte(data)
        escaped = null_byte_escape(data, esc)
        recovered = null_byte_unescape(escaped, esc)
        assert recovered == data

    @given(data=st.binary(min_size=1, max_size=2000))
    @settings(max_examples=100)
    def test_escaped_never_has_null(self, data):
        """Output sau escape phải không có null."""
        esc = choose_escape_byte(data)
        escaped = null_byte_escape(data, esc)
        assert 0x00 not in escaped

    @given(data=st.binary(min_size=1, max_size=2000))
    @settings(max_examples=50)
    def test_escaped_size_is_bounded(self, data):
        """Size sau escape không được vượt 2x data gốc."""
        esc = choose_escape_byte(data)
        escaped = null_byte_escape(data, esc)
        # Worst case: mỗi byte là null hoặc ESC → 2x
        assert len(escaped) <= len(data) * 2

    @given(data=st.binary(min_size=1, max_size=500))
    @settings(max_examples=50)
    def test_escape_byte_valid(self, data):
        """ESC được chọn phải hợp lệ."""
        esc = choose_escape_byte(data)
        assert 0 <= esc <= 0xFF
        assert esc not in {0x00, MARKER_NULL, MARKER_SELF}


# ══════════════════════════════════════════════════════════════════════════
# Integration — 2-layer pipeline với encoders
# ══════════════════════════════════════════════════════════════════════════

class TestIntegrationWithEncoders:
    """Test nullbyte sau khi encode — pipeline M2 thực tế."""

    def test_after_xor(self):
        """XOR output thường không có null → skip escape."""
        from src.m2_transform.encoders import xor_rolling_encrypt

        plaintext = bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0]) * 20
        key = b"test_key_16byt"
        ciphertext = xor_rolling_encrypt(plaintext, key)

        result = escape_nulls(ciphertext)
        # Có thể có null hoặc không — chỉ verify nếu có null thì escape
        if 0x00 in ciphertext:
            assert 0x00 not in result.data
            assert result.null_count > 0
        else:
            assert result.data == ciphertext

    def test_after_aes_with_nulls(self):
        """AES output thường có ~0.4% null bytes."""
        from src.m2_transform.encoders import aes_cbc_encrypt

        # Tạo 1KB random plaintext → AES output có nhiều null
        plaintext = os.urandom(1024)
        key = os.urandom(32)
        iv = os.urandom(16)
        ciphertext, _ = aes_cbc_encrypt(plaintext, key, iv)

        # Escape
        result = escape_nulls(ciphertext)
        assert 0x00 not in result.data

        # Roundtrip
        recovered = null_byte_unescape(result.data, result.escape_byte)
        assert recovered == ciphertext

    def test_full_2layer_pipeline_with_escape(self):
        """XOR → AES → escape → unescape → decrypt AES → decrypt XOR."""
        from src.m2_transform.encoders import (
            aes_cbc_decrypt, aes_cbc_encrypt,
            xor_rolling_decrypt, xor_rolling_encrypt,
        )

        plaintext = b"FC4883E4F0" * 50  # 500 bytes
        xor_key = b"xor_key_16_bytes"
        aes_key = os.urandom(32)
        aes_iv = os.urandom(16)

        # Encode
        xor_ct = xor_rolling_encrypt(plaintext, xor_key)
        aes_ct, _ = aes_cbc_encrypt(xor_ct, aes_key, aes_iv)
        escaped = escape_nulls(aes_ct)

        # Verify no null
        assert 0x00 not in escaped.data

        # Decode ngược
        recovered_aes_ct = null_byte_unescape(escaped.data, escaped.escape_byte)
        assert recovered_aes_ct == aes_ct

        recovered_xor_ct = aes_cbc_decrypt(recovered_aes_ct, aes_key, aes_iv)
        recovered_plaintext = xor_rolling_decrypt(recovered_xor_ct, xor_key)
        assert recovered_plaintext == plaintext