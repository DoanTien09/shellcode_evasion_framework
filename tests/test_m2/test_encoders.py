"""
Unit tests for src/m2_transform/encoders.py.

Coverage:
- XOR Rolling: roundtrip, feedback, empty, edge cases
- AES-CBC: key lengths, IV handling, padding, roundtrip
- Factory: dispatch, alias, error handling
- Integration: 2-layer (XOR → AES) roundtrip
"""

from __future__ import annotations

import os

import pytest

from src.common.exceptions import EncodingError
from src.m2_transform.encoders import (
    AES_BLOCK_SIZE,
    AES_IV_LENGTH,
    AES_KEY_LENGTHS,
    ALGORITHM_AES_CBC,
    ALGORITHM_XOR,
    VALID_ALGORITHMS,
    EncodedResult,
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    decode,
    encode,
    get_supported_algorithms,
    is_valid_algorithm,
    xor_rolling_decrypt,
    xor_rolling_encrypt,
)


# ══════════════════════════════════════════════════════════════════════════
# FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def sample_plaintext() -> bytes:
    return b"Hello, shellcode! This is a test payload."


@pytest.fixture
def x64_shellcode_prologue() -> bytes:
    return bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0]) + b"\x90" * 100


@pytest.fixture
def xor_key_16() -> bytes:
    return b"0123456789ABCDEF"


@pytest.fixture
def xor_key_1() -> bytes:
    return b"K"


@pytest.fixture
def aes_key_16() -> bytes:
    return b"0123456789ABCDEF"


@pytest.fixture
def aes_key_24() -> bytes:
    return b"0123456789ABCDEF01234567"


@pytest.fixture
def aes_key_32() -> bytes:
    return b"0123456789ABCDEF0123456789ABCDEF"


@pytest.fixture
def aes_iv() -> bytes:
    return b"0123456789ABCDEF"


# ══════════════════════════════════════════════════════════════════════════
# XOR ROLLING
# ══════════════════════════════════════════════════════════════════════════

class TestXorRollingBasics:
    def test_roundtrip_simple(self, sample_plaintext, xor_key_16):
        ct = xor_rolling_encrypt(sample_plaintext, xor_key_16)
        pt = xor_rolling_decrypt(ct, xor_key_16)
        assert pt == sample_plaintext

    def test_roundtrip_single_byte(self, xor_key_16):
        ct = xor_rolling_encrypt(b"\xAA", xor_key_16)
        assert xor_rolling_decrypt(ct, xor_key_16) == b"\xAA"

    def test_roundtrip_empty(self, xor_key_16):
        assert xor_rolling_encrypt(b"", xor_key_16) == b""
        assert xor_rolling_decrypt(b"", xor_key_16) == b""

    def test_roundtrip_one_byte_key(self, sample_plaintext, xor_key_1):
        ct = xor_rolling_encrypt(sample_plaintext, xor_key_1)
        assert xor_rolling_decrypt(ct, xor_key_1) == sample_plaintext

    def test_roundtrip_shellcode(self, x64_shellcode_prologue, xor_key_16):
        ct = xor_rolling_encrypt(x64_shellcode_prologue, xor_key_16)
        assert xor_rolling_decrypt(ct, xor_key_16) == x64_shellcode_prologue

    def test_ciphertext_differs_from_plaintext(self, sample_plaintext, xor_key_16):
        ct = xor_rolling_encrypt(sample_plaintext, xor_key_16)
        assert ct != sample_plaintext

    def test_ciphertext_same_length_as_plaintext(self, sample_plaintext, xor_key_16):
        ct = xor_rolling_encrypt(sample_plaintext, xor_key_16)
        assert len(ct) == len(sample_plaintext)

    def test_deterministic(self, sample_plaintext, xor_key_16):
        """Cùng input + key → cùng output (không có random)."""
        ct1 = xor_rolling_encrypt(sample_plaintext, xor_key_16)
        ct2 = xor_rolling_encrypt(sample_plaintext, xor_key_16)
        assert ct1 == ct2


class TestXorRollingFeedback:
    def test_breaks_repetition_pattern(self):
        """Toàn byte 'A' nhưng ciphertext KHÔNG lặp lại."""
        plaintext = b"A" * 1000
        key = b"SHORTKEY"
        ct = xor_rolling_encrypt(plaintext, key)

        # Chia ct thành block 16 byte → phải > 90% unique
        blocks = [ct[i : i + 16] for i in range(0, len(ct), 16)]
        unique_ratio = len(set(blocks)) / len(blocks)
        assert unique_ratio > 0.9

    def test_sequential_dependency(self):
        """Byte thứ i phụ thuộc byte i-1 — sửa byte 0 → byte 1 hỏng."""
        key = b"K" * 16
        ct = xor_rolling_encrypt(b"ABCDEFGH", key)

        # Tamper byte đầu
        tampered = bytes([ct[0] ^ 0x01]) + ct[1:]
        pt = xor_rolling_decrypt(tampered, key)

        # Byte 0 hỏng (do tamper), byte 1 hỏng (do feedback lệch)
        assert pt[0] != ord("A")
        assert pt[1] != ord("B")
        # Nhưng byte cuối có thể vẫn hỏng vì cascade — toàn bộ hỏng

    def test_different_key_different_ciphertext(self, sample_plaintext):
        ct1 = xor_rolling_encrypt(sample_plaintext, b"KEY1")
        ct2 = xor_rolling_encrypt(sample_plaintext, b"KEY2")
        assert ct1 != ct2


class TestXorRollingErrors:
    def test_empty_key_raises_encrypt(self):
        with pytest.raises(EncodingError, match="key must not be empty"):
            xor_rolling_encrypt(b"data", b"")

    def test_empty_key_raises_decrypt(self):
        with pytest.raises(EncodingError, match="key must not be empty"):
            xor_rolling_decrypt(b"data", b"")


class TestXorRollingPropertyBased:
    """Property-based test — random input, verify roundtrip."""

    @pytest.mark.parametrize("size", [1, 5, 16, 100, 1000])
    def test_roundtrip_various_sizes(self, size):
        plaintext = os.urandom(size)
        key = os.urandom(16)
        ct = xor_rolling_encrypt(plaintext, key)
        assert xor_rolling_decrypt(ct, key) == plaintext

    @pytest.mark.parametrize("key_size", [1, 2, 8, 16, 32, 64])
    def test_roundtrip_various_key_sizes(self, key_size):
        plaintext = b"test data payload"
        key = os.urandom(key_size)
        ct = xor_rolling_encrypt(plaintext, key)
        assert xor_rolling_decrypt(ct, key) == plaintext


# ══════════════════════════════════════════════════════════════════════════
# AES-CBC
# ══════════════════════════════════════════════════════════════════════════

class TestAesCbcBasics:
    def test_roundtrip_aes128(self, sample_plaintext, aes_key_16, aes_iv):
        ct, _ = aes_cbc_encrypt(sample_plaintext, aes_key_16, aes_iv)
        pt = aes_cbc_decrypt(ct, aes_key_16, aes_iv)
        assert pt == sample_plaintext

    def test_roundtrip_aes192(self, sample_plaintext, aes_key_24, aes_iv):
        ct, _ = aes_cbc_encrypt(sample_plaintext, aes_key_24, aes_iv)
        pt = aes_cbc_decrypt(ct, aes_key_24, aes_iv)
        assert pt == sample_plaintext

    def test_roundtrip_aes256(self, sample_plaintext, aes_key_32, aes_iv):
        ct, _ = aes_cbc_encrypt(sample_plaintext, aes_key_32, aes_iv)
        pt = aes_cbc_decrypt(ct, aes_key_32, aes_iv)
        assert pt == sample_plaintext

    def test_roundtrip_empty_plaintext(self, aes_key_32, aes_iv):
        """AES-CBC padding empty → 16 byte ct → decrypt → empty."""
        ct, _ = aes_cbc_encrypt(b"", aes_key_32, aes_iv)
        assert len(ct) == AES_BLOCK_SIZE  # Padding block
        assert aes_cbc_decrypt(ct, aes_key_32, aes_iv) == b""

    def test_roundtrip_exact_block_size(self, aes_key_32, aes_iv):
        """Plaintext 16 bytes → ciphertext 32 bytes (16 data + 16 padding)."""
        plaintext = b"A" * 16
        ct, _ = aes_cbc_encrypt(plaintext, aes_key_32, aes_iv)
        assert len(ct) == 32
        assert aes_cbc_decrypt(ct, aes_key_32, aes_iv) == plaintext

    def test_ciphertext_multiple_of_block(self, sample_plaintext, aes_key_32, aes_iv):
        ct, _ = aes_cbc_encrypt(sample_plaintext, aes_key_32, aes_iv)
        assert len(ct) % AES_BLOCK_SIZE == 0

    def test_ciphertext_longer_than_plaintext(self, sample_plaintext, aes_key_32, aes_iv):
        """Do PKCS7 padding → ct ≥ pt + 1 block (tối đa 16 byte)."""
        ct, _ = aes_cbc_encrypt(sample_plaintext, aes_key_32, aes_iv)
        assert len(ct) > len(sample_plaintext)
        assert len(ct) <= len(sample_plaintext) + AES_BLOCK_SIZE


class TestAesCbcIV:
    def test_auto_generate_iv_when_none(self, aes_key_32):
        ct, iv = aes_cbc_encrypt(b"data", aes_key_32, iv=None)
        assert len(iv) == AES_IV_LENGTH
        assert aes_cbc_decrypt(ct, aes_key_32, iv) == b"data"

    def test_auto_iv_different_each_time(self, aes_key_32):
        """IV random → ciphertext khác nhau dù cùng plaintext + key."""
        ct1, iv1 = aes_cbc_encrypt(b"data", aes_key_32)
        ct2, iv2 = aes_cbc_encrypt(b"data", aes_key_32)
        assert iv1 != iv2
        assert ct1 != ct2

    def test_explicit_iv_deterministic(self, aes_key_32, aes_iv):
        """Cùng key + IV → ciphertext deterministic."""
        ct1, _ = aes_cbc_encrypt(b"data", aes_key_32, aes_iv)
        ct2, _ = aes_cbc_encrypt(b"data", aes_key_32, aes_iv)
        assert ct1 == ct2

    def test_different_iv_different_ct(self, aes_key_32):
        iv1 = b"IV_AAAAAAAAAAAAA"
        iv2 = b"IV_BBBBBBBBBBBBB"
        ct1, _ = aes_cbc_encrypt(b"data", aes_key_32, iv1)
        ct2, _ = aes_cbc_encrypt(b"data", aes_key_32, iv2)
        assert ct1 != ct2

    def test_wrong_iv_fails_decrypt(self, aes_key_32, aes_iv):
        """Decrypt với IV sai → padding invalid hoặc data rác."""
        ct, _ = aes_cbc_encrypt(b"data", aes_key_32, aes_iv)
        wrong_iv = b"WRONG_IV_16_BYT"
        # Không assert raise vì đôi khi padding tình cờ valid — chỉ check khác
        try:
            result = aes_cbc_decrypt(ct, aes_key_32, wrong_iv)
            assert result != b"data"
        except EncodingError:
            pass  # Cũng OK nếu raise


class TestAesCbcErrors:
    @pytest.mark.parametrize("key_len", [0, 1, 15, 17, 31, 33, 64])
    def test_invalid_key_length_encrypt(self, key_len, aes_iv):
        with pytest.raises(EncodingError, match="key must be"):
            aes_cbc_encrypt(b"data", b"K" * key_len, aes_iv)

    @pytest.mark.parametrize("key_len", [0, 1, 15, 17, 33])
    def test_invalid_key_length_decrypt(self, key_len, aes_iv):
        with pytest.raises(EncodingError, match="key must be"):
            aes_cbc_decrypt(b"A" * 16, b"K" * key_len, aes_iv)

    @pytest.mark.parametrize("iv_len", [0, 1, 8, 15, 17, 32])
    def test_invalid_iv_length_encrypt(self, iv_len, aes_key_32):
        with pytest.raises(EncodingError, match="iv must be"):
            aes_cbc_encrypt(b"data", aes_key_32, b"I" * iv_len)

    def test_invalid_iv_length_decrypt(self, aes_key_32):
        with pytest.raises(EncodingError, match="iv must be"):
            aes_cbc_decrypt(b"A" * 16, aes_key_32, b"short")

    def test_invalid_ct_length_decrypt(self, aes_key_32, aes_iv):
        with pytest.raises(EncodingError, match="multiple of"):
            aes_cbc_decrypt(b"A" * 15, aes_key_32, aes_iv)


# ══════════════════════════════════════════════════════════════════════════
# FACTORY — encode/decode dispatch
# ══════════════════════════════════════════════════════════════════════════

class TestEncodeDispatch:
    def test_encode_xor(self, sample_plaintext, xor_key_16):
        result = encode(sample_plaintext, "XOR", xor_key_16)
        assert isinstance(result, EncodedResult)
        assert result.algorithm == ALGORITHM_XOR
        assert result.iv is None
        assert result.ciphertext_len > 0

    def test_encode_aes_cbc(self, sample_plaintext, aes_key_32, aes_iv):
        result = encode(sample_plaintext, "AES-CBC", aes_key_32, aes_iv)
        assert result.algorithm == ALGORITHM_AES_CBC
        assert result.iv == aes_iv

    def test_encode_aes_auto_iv(self, sample_plaintext, aes_key_32):
        result = encode(sample_plaintext, "AES-CBC", aes_key_32)
        assert result.iv is not None
        assert len(result.iv) == AES_IV_LENGTH

    def test_encode_unknown_algorithm_raises(self, sample_plaintext, aes_key_32):
        with pytest.raises(EncodingError, match="unsupported"):
            encode(sample_plaintext, "RC4", aes_key_32)


class TestDecodeDispatch:
    def test_decode_xor(self, sample_plaintext, xor_key_16):
        result = encode(sample_plaintext, "XOR", xor_key_16)
        pt = decode(result.ciphertext, "XOR", xor_key_16)
        assert pt == sample_plaintext

    def test_decode_aes(self, sample_plaintext, aes_key_32, aes_iv):
        result = encode(sample_plaintext, "AES-CBC", aes_key_32, aes_iv)
        pt = decode(result.ciphertext, "AES-CBC", aes_key_32, result.iv)
        assert pt == sample_plaintext

    def test_decode_aes_without_iv_raises(self, sample_plaintext, aes_key_32):
        result = encode(sample_plaintext, "AES-CBC", aes_key_32)
        with pytest.raises(EncodingError, match="iv is required"):
            decode(result.ciphertext, "AES-CBC", aes_key_32, iv=None)


class TestAlgorithmNormalization:
    @pytest.mark.parametrize("alias", ["XOR", "xor", "Xor", "XOR_ROLLING", "xor-rolling"])
    def test_xor_aliases(self, sample_plaintext, xor_key_16, alias):
        result = encode(sample_plaintext, alias, xor_key_16)
        assert result.algorithm == ALGORITHM_XOR

    @pytest.mark.parametrize("alias", ["AES-CBC", "aes-cbc", "AES_CBC", "aes", "AESCBC"])
    def test_aes_aliases(self, sample_plaintext, aes_key_32, alias):
        result = encode(sample_plaintext, alias, aes_key_32)
        assert result.algorithm == ALGORITHM_AES_CBC

    def test_whitespace_stripped(self, sample_plaintext, xor_key_16):
        result = encode(sample_plaintext, "  XOR  ", xor_key_16)
        assert result.algorithm == ALGORITHM_XOR


class TestHelpers:
    def test_get_supported_algorithms(self):
        algos = get_supported_algorithms()
        assert ALGORITHM_XOR in algos
        assert ALGORITHM_AES_CBC in algos
        assert algos == sorted(algos)

    @pytest.mark.parametrize("algo", ["XOR", "xor", "AES-CBC", "aes", "XOR_ROLLING"])
    def test_is_valid_algorithm_true(self, algo):
        assert is_valid_algorithm(algo)

    @pytest.mark.parametrize("algo", ["RC4", "DES", "", "unknown"])
    def test_is_valid_algorithm_false(self, algo):
        assert not is_valid_algorithm(algo)


# ══════════════════════════════════════════════════════════════════════════
# EncodedResult dataclass
# ══════════════════════════════════════════════════════════════════════════

class TestEncodedResult:
    def test_to_dict_xor(self, sample_plaintext, xor_key_16):
        result = encode(sample_plaintext, "XOR", xor_key_16)
        d = result.to_dict()

        assert d["algorithm"] == ALGORITHM_XOR
        assert d["ciphertext_len"] == len(sample_plaintext)
        assert "ciphertext_hex" in d
        assert "key_hex" in d
        assert "iv_hex" not in d  # XOR không có IV

    def test_to_dict_aes(self, sample_plaintext, aes_key_32, aes_iv):
        result = encode(sample_plaintext, "AES-CBC", aes_key_32, aes_iv)
        d = result.to_dict()

        assert d["algorithm"] == ALGORITHM_AES_CBC
        assert d["iv_hex"] == aes_iv.hex()
        assert d["key_hex"] == aes_key_32.hex()

    def test_hex_fields_decode_back(self, sample_plaintext, aes_key_32, aes_iv):
        result = encode(sample_plaintext, "AES-CBC", aes_key_32, aes_iv)
        d = result.to_dict()

        assert bytes.fromhex(d["ciphertext_hex"]) == result.ciphertext
        assert bytes.fromhex(d["key_hex"]) == result.key
        assert bytes.fromhex(d["iv_hex"]) == result.iv


# ══════════════════════════════════════════════════════════════════════════
# INTEGRATION — 2-layer pipeline
# ══════════════════════════════════════════════════════════════════════════

class TestTwoLayerPipeline:
    def test_xor_then_aes_roundtrip(self, x64_shellcode_prologue, xor_key_16, aes_key_32, aes_iv):
        """
        Full 2-layer flow:
        ENCODE: plaintext → XOR → AES → ciphertext
        DECODE: ciphertext → AES decrypt → XOR decrypt → plaintext
        """
        # Encode
        xor_ct = xor_rolling_encrypt(x64_shellcode_prologue, xor_key_16)
        aes_ct, _ = aes_cbc_encrypt(xor_ct, aes_key_32, aes_iv)

        # Decode ngược thứ tự
        xor_ct_2 = aes_cbc_decrypt(aes_ct, aes_key_32, aes_iv)
        plaintext = xor_rolling_decrypt(xor_ct_2, xor_key_16)

        assert plaintext == x64_shellcode_prologue

    def test_2_layer_ct_differs_from_1_layer(self, x64_shellcode_prologue, xor_key_16, aes_key_32, aes_iv):
        """Ciphertext 2 tầng phải khác ciphertext 1 tầng."""
        xor_only = xor_rolling_encrypt(x64_shellcode_prologue, xor_key_16)
        xor_then_aes, _ = aes_cbc_encrypt(xor_only, aes_key_32, aes_iv)

        assert xor_only != xor_then_aes
        assert len(xor_then_aes) > len(xor_only)  # Do padding

    def test_2_layer_with_random_data(self):
        plaintext = os.urandom(512)
        xor_key = os.urandom(16)
        aes_key = os.urandom(32)
        aes_iv = os.urandom(16)

        xor_ct = xor_rolling_encrypt(plaintext, xor_key)
        aes_ct, _ = aes_cbc_encrypt(xor_ct, aes_key, aes_iv)

        xor_ct_2 = aes_cbc_decrypt(aes_ct, aes_key, aes_iv)
        result = xor_rolling_decrypt(xor_ct_2, xor_key)

        assert result == plaintext