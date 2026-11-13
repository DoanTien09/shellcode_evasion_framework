"""
Unit tests for src/m2_transform/chunking.py.
"""

from __future__ import annotations

import os

import pytest

from src.common.exceptions import ChunkingError
from src.m2_transform.chunking import (
    CHUNK_KEY_INFO_PREFIX,
    DEFAULT_CHUNK_KEY_LENGTH,
    STRATEGY_FIXED,
    STRATEGY_RANDOM,
    ChunkMetadata,
    EncryptedChunk,
    decrypt_chunks,
    derive_chunk_key,
    encrypt_chunks,
    split_chunks,
)


# ══════════════════════════════════════════════════════════════════════════
# FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def master_key() -> bytes:
    return b"\x42" * 32


@pytest.fixture
def sample_data() -> bytes:
    """512 bytes deterministic data."""
    return bytes((i * 7 + 13) % 256 for i in range(512))


@pytest.fixture
def small_data() -> bytes:
    return b"\xAA" * 30  # < min_size default 64


# ══════════════════════════════════════════════════════════════════════════
# split_chunks — FIXED
# ══════════════════════════════════════════════════════════════════════════

class TestSplitFixed:
    def test_fixed_chunk_size(self, sample_data):
        chunks = split_chunks(
            sample_data, strategy=STRATEGY_FIXED, chunk_size=128
        )
        assert len(chunks) == 4
        assert all(len(c) == 128 for c in chunks)
        assert b"".join(chunks) == sample_data

    def test_fixed_last_chunk_smaller(self):
        data = b"\xAA" * 300
        chunks = split_chunks(
            data, strategy=STRATEGY_FIXED, chunk_size=128
        )
        assert len(chunks) == 3
        assert len(chunks[0]) == 128
        assert len(chunks[1]) == 128
        assert len(chunks[2]) == 44  # 300 - 128*2
        assert b"".join(chunks) == data

    def test_fixed_target_count(self, sample_data):
        chunks = split_chunks(
            sample_data, strategy=STRATEGY_FIXED, target_count=4
        )
        assert len(chunks) == 4
        assert all(len(c) == 128 for c in chunks)

    def test_fixed_target_count_uneven(self):
        """300 bytes thành 4 chunks → sizes: 75, 75, 75, 75."""
        data = b"\xAA" * 300
        chunks = split_chunks(
            data, strategy=STRATEGY_FIXED, target_count=4
        )
        assert len(chunks) == 4
        assert sum(len(c) for c in chunks) == 300
        # Tất cả = 75 (300/4 = 75 exactly)
        assert all(len(c) == 75 for c in chunks)

    def test_fixed_target_count_remainder(self):
        """302 bytes / 4 = 75 dư 2 → 76, 76, 75, 75."""
        data = b"\xAA" * 302
        chunks = split_chunks(
            data, strategy=STRATEGY_FIXED, target_count=4
        )
        sizes = [len(c) for c in chunks]
        assert sizes == [76, 76, 75, 75]
        assert b"".join(chunks) == data

    def test_fixed_chunk_size_larger_than_data(self, sample_data):
        chunks = split_chunks(
            sample_data, strategy=STRATEGY_FIXED, chunk_size=1000
        )
        assert len(chunks) == 1
        assert chunks[0] == sample_data


# ══════════════════════════════════════════════════════════════════════════
# split_chunks — RANDOM
# ══════════════════════════════════════════════════════════════════════════

class TestSplitRandom:
    def test_random_sizes_in_range(self, sample_data):
        chunks = split_chunks(
            sample_data,
            strategy=STRATEGY_RANDOM,
            min_size=64,
            max_size=128,
            seed=42,
        )
        assert all(64 <= len(c) <= 128 for c in chunks)
        assert b"".join(chunks) == sample_data

    def test_random_deterministic_with_seed(self, sample_data):
        """Cùng seed → cùng kết quả."""
        c1 = split_chunks(sample_data, seed=42)
        c2 = split_chunks(sample_data, seed=42)
        assert [len(c) for c in c1] == [len(c) for c in c2]
        assert c1 == c2

    def test_random_different_with_different_seed(self):
        # Data 1024 bytes > max_size (512) → có nhiều chunks
        data = bytes((i * 7 + 13) % 256 for i in range(1024))
        c1 = split_chunks(data, seed=42)
        c2 = split_chunks(data, seed=43)
        assert [len(c) for c in c1] != [len(c) for c in c2] or c1 != c2

    def test_random_no_seed_uses_system_random(self):
        """Không có seed → mỗi lần chạy khác nhau (high probability)."""
        # Data lớn để có nhiều chunks
        data = bytes((i * 7 + 13) % 256 for i in range(2048))
        results = [tuple(len(c) for c in split_chunks(data))
                for _ in range(5)]
        assert len(set(results)) > 1

    def test_random_sum_equals_total(self, sample_data):
        chunks = split_chunks(sample_data, seed=42)
        assert sum(len(c) for c in chunks) == len(sample_data)

    def test_random_all_chunks_nonempty(self, sample_data):
        chunks = split_chunks(sample_data, seed=42)
        assert all(len(c) > 0 for c in chunks)


# ══════════════════════════════════════════════════════════════════════════
# split_chunks — EDGE CASES
# ══════════════════════════════════════════════════════════════════════════

class TestSplitEdgeCases:
    def test_empty_data(self):
        assert split_chunks(b"") == []

    def test_data_smaller_than_min(self, small_data):
        chunks = split_chunks(small_data, min_size=64)
        assert len(chunks) == 1
        assert chunks[0] == small_data

    def test_data_exactly_min(self):
        data = b"\xAA" * 64
        chunks = split_chunks(data, strategy=STRATEGY_RANDOM, seed=42)
        assert len(chunks) == 1

    def test_invalid_strategy(self):
        with pytest.raises(ChunkingError, match="unknown strategy"):
            split_chunks(b"\x00" * 100, strategy="weird")

    def test_max_less_than_min(self):
        with pytest.raises(ChunkingError, match="max_size"):
            split_chunks(b"\x00" * 100, min_size=200, max_size=100)

    def test_zero_min_size(self):
        with pytest.raises(ChunkingError, match="min_size"):
            split_chunks(b"\x00" * 100, min_size=0)

    def test_both_chunk_size_and_target_count(self):
        with pytest.raises(ChunkingError, match="both"):
            split_chunks(
                b"\x00" * 100,
                strategy=STRATEGY_FIXED,
                chunk_size=50,
                target_count=2,
            )

    def test_target_count_zero(self):
        with pytest.raises(ChunkingError, match="target_count"):
            split_chunks(
                b"\x00" * 100, strategy=STRATEGY_FIXED, target_count=0
            )

    def test_target_count_exceeds_data_size(self):
        with pytest.raises(ChunkingError, match="target_count"):
            split_chunks(
                b"\x00" * 10, strategy=STRATEGY_FIXED, target_count=20
            )

    def test_target_count_too_many_for_min_size(self):
        with pytest.raises(ChunkingError, match="min_size"):
            split_chunks(
                b"\x00" * 100,
                strategy=STRATEGY_FIXED,
                target_count=10,
                min_size=64,  # 10 * 64 = 640 > 100
            )


# ══════════════════════════════════════════════════════════════════════════
# derive_chunk_key
# ══════════════════════════════════════════════════════════════════════════

class TestDeriveChunkKey:
    def test_deterministic(self, master_key):
        iv = b"\x00" * 16
        k1 = derive_chunk_key(master_key, 0, iv)
        k2 = derive_chunk_key(master_key, 0, iv)
        assert k1 == k2

    def test_different_index_different_key(self, master_key):
        iv = b"\x00" * 16
        k0 = derive_chunk_key(master_key, 0, iv)
        k1 = derive_chunk_key(master_key, 1, iv)
        k2 = derive_chunk_key(master_key, 2, iv)
        assert len({k0, k1, k2}) == 3

    def test_different_iv_different_key(self, master_key):
        iv1 = b"\x00" * 16
        iv2 = b"\x01" * 16
        k1 = derive_chunk_key(master_key, 0, iv1)
        k2 = derive_chunk_key(master_key, 0, iv2)
        assert k1 != k2

    def test_different_master_different_key(self):
        iv = b"\x00" * 16
        k1 = derive_chunk_key(b"\x01" * 32, 0, iv)
        k2 = derive_chunk_key(b"\x02" * 32, 0, iv)
        assert k1 != k2

    def test_key_lengths(self, master_key):
        iv = b"\x00" * 16
        for length in [16, 24, 32]:
            k = derive_chunk_key(master_key, 0, iv, length)
            assert len(k) == length

    def test_empty_master_raises(self):
        with pytest.raises(ChunkingError, match="master_key"):
            derive_chunk_key(b"", 0, b"\x00" * 16)

    def test_wrong_iv_length_raises(self, master_key):
        with pytest.raises(ChunkingError, match="iv must be"):
            derive_chunk_key(master_key, 0, b"\x00" * 15)

    def test_invalid_key_length_raises(self, master_key):
        with pytest.raises(ChunkingError, match="key_length"):
            derive_chunk_key(master_key, 0, b"\x00" * 16, key_length=10)

    def test_negative_index_raises(self, master_key):
        with pytest.raises(ChunkingError, match="chunk_index"):
            derive_chunk_key(master_key, -1, b"\x00" * 16)


# ══════════════════════════════════════════════════════════════════════════
# encrypt_chunks / decrypt_chunks roundtrip
# ══════════════════════════════════════════════════════════════════════════

class TestEncryptDecrypt:
    def test_roundtrip_basic(self, sample_data, master_key):
        chunks, meta = encrypt_chunks(
            sample_data, master_key, seed=42
        )
        recovered = decrypt_chunks(chunks, master_key)
        assert recovered == sample_data

    def test_roundtrip_fixed(self, sample_data, master_key):
        chunks, meta = encrypt_chunks(
            sample_data,
            master_key,
            strategy=STRATEGY_FIXED,
            chunk_size=128,
        )
        assert meta.chunk_count == 4
        recovered = decrypt_chunks(chunks, master_key)
        assert recovered == sample_data

    def test_roundtrip_small_data(self, small_data, master_key):
        chunks, meta = encrypt_chunks(small_data, master_key)
        assert meta.chunk_count == 1
        recovered = decrypt_chunks(chunks, master_key)
        assert recovered == small_data

    def test_roundtrip_empty_data(self, master_key):
        chunks, meta = encrypt_chunks(b"", master_key)
        assert chunks == []
        assert meta.chunk_count == 0
        assert decrypt_chunks(chunks, master_key) == b""

    def test_roundtrip_various_sizes(self, master_key):
        for size in [30, 64, 100, 500, 1024, 5000]:
            data = os.urandom(size)
            chunks, _ = encrypt_chunks(data, master_key, seed=42)
            recovered = decrypt_chunks(chunks, master_key)
            assert recovered == data, f"Failed at size {size}"

    def test_roundtrip_aes_128(self, sample_data):
        master = b"\xAA" * 16
        chunks, _ = encrypt_chunks(
            sample_data, master, key_length=16, seed=42
        )
        recovered = decrypt_chunks(chunks, master, key_length=16)
        assert recovered == sample_data

    def test_roundtrip_aes_192(self, sample_data):
        master = b"\xAA" * 24
        chunks, _ = encrypt_chunks(
            sample_data, master, key_length=24, seed=42
        )
        recovered = decrypt_chunks(chunks, master, key_length=24)
        assert recovered == sample_data

    def test_wrong_master_key_fails(self, sample_data, master_key):
        chunks, _ = encrypt_chunks(sample_data, master_key, seed=42)
        wrong_key = b"\xFF" * 32
        with pytest.raises(ChunkingError):
            decrypt_chunks(chunks, wrong_key)


# ══════════════════════════════════════════════════════════════════════════
# EncryptedChunk / ChunkMetadata structure
# ══════════════════════════════════════════════════════════════════════════

class TestChunkStructure:
    def test_chunks_have_correct_metadata(self, sample_data, master_key):
        chunks, meta = encrypt_chunks(
            sample_data, master_key, seed=42
        )
        for i, chunk in enumerate(chunks):
            assert chunk.index == i
            assert len(chunk.iv) == 16
            assert chunk.original_size > 0
            assert chunk.encrypted_size >= chunk.original_size  # AES padding

    def test_offsets_correct(self, sample_data, master_key):
        chunks, meta = encrypt_chunks(
            sample_data, master_key, seed=42
        )
        expected = 0
        for chunk in chunks:
            assert chunk.offset == expected
            expected += chunk.original_size

    def test_metadata_total_sizes(self, sample_data, master_key):
        chunks, meta = encrypt_chunks(
            sample_data, master_key, seed=42
        )
        assert meta.total_original_size == len(sample_data)
        assert meta.total_encrypted_size == sum(len(c.data) for c in chunks)
        assert sum(meta.chunk_sizes) == len(sample_data)
        assert sum(meta.encrypted_sizes) == meta.total_encrypted_size

    def test_metadata_aes_padding_overhead(self, master_key):
        """AES padding thêm tối đa 16 bytes/chunk."""
        data = b"\xAA" * 500
        chunks, meta = encrypt_chunks(
            data, master_key,
            strategy=STRATEGY_FIXED, chunk_size=128,
        )
        # 4 chunks × 16 bytes padding max = 64
        assert 0 < meta.aes_padding_overhead <= 4 * 16

    def test_to_dict(self, sample_data, master_key):
        chunks, meta = encrypt_chunks(
            sample_data, master_key, seed=42
        )
        c_dict = chunks[0].to_dict()
        assert "data_hex" in c_dict
        assert "iv_hex" in c_dict
        assert c_dict["index"] == 0

        m_dict = meta.to_dict()
        assert "chunk_sizes" in m_dict
        assert "chunk_offsets" in m_dict
        assert m_dict["chunk_count"] == meta.chunk_count


# ══════════════════════════════════════════════════════════════════════════
# Validation errors
# ══════════════════════════════════════════════════════════════════════════

class TestValidationErrors:
    def test_encrypt_empty_master_raises(self, sample_data):
        with pytest.raises(ChunkingError, match="master_key"):
            encrypt_chunks(sample_data, b"")

    def test_encrypt_invalid_key_length(self, sample_data):
        with pytest.raises(ChunkingError, match="key_length"):
            encrypt_chunks(sample_data, b"\x00" * 32, key_length=10)

    def test_decrypt_empty_master_raises(self, sample_data, master_key):
        chunks, _ = encrypt_chunks(sample_data, master_key, seed=42)
        with pytest.raises(ChunkingError, match="master_key"):
            decrypt_chunks(chunks, b"")

    def test_decrypt_offset_mismatch(self, master_key):
        # Force fixed strategy → chắc chắn có nhiều chunks
        data = b"\xAA" * 512
        chunks, _ = encrypt_chunks(
            data,
            master_key,
            strategy=STRATEGY_FIXED,
            chunk_size=128,
        )
        assert len(chunks) == 4  # Phải có 4 chunks
        # Corrupt offset của chunk thứ 2
        chunks[1].offset = 999
        with pytest.raises(ChunkingError, match="Offset mismatch"):
            decrypt_chunks(chunks, master_key)


# ══════════════════════════════════════════════════════════════════════════
# Property-based testing
# ══════════════════════════════════════════════════════════════════════════

class TestPropertyBased:
    @pytest.mark.parametrize("size", [30, 64, 100, 256, 512, 1024, 4096])
    def test_roundtrip_all_sizes(self, size, master_key):
        data = os.urandom(size)
        chunks, _ = encrypt_chunks(data, master_key, seed=42)
        assert decrypt_chunks(chunks, master_key) == data

    @pytest.mark.parametrize("target_count", [1, 2, 3, 5, 10])
    def test_roundtrip_target_counts(self, target_count, master_key):
        data = os.urandom(1024)
        chunks, meta = encrypt_chunks(
            data, master_key,
            strategy=STRATEGY_FIXED,
            target_count=target_count,
        )
        assert meta.chunk_count == target_count
        assert decrypt_chunks(chunks, master_key) == data


# ══════════════════════════════════════════════════════════════════════════
# Integration — pipeline M2 simulation
# ══════════════════════════════════════════════════════════════════════════

class TestIntegrationWithEncoders:
    def test_full_m2_pipeline(self):
        """XOR → chunking → decrypt → XOR decrypt = original."""
        from src.m2_transform.encoders import (
            xor_rolling_decrypt,
            xor_rolling_encrypt,
        )

        plaintext = os.urandom(512)
        master_key = os.urandom(32)
        xor_key = os.urandom(16)

        # Layer 1: XOR
        xor_ct = xor_rolling_encrypt(plaintext, xor_key)
        assert xor_ct != plaintext

        # Layer 2: chunking + AES
        chunks, meta = encrypt_chunks(xor_ct, master_key, seed=42)
        assert meta.chunk_count >= 1
        assert meta.total_original_size == len(xor_ct)

        # Decode
        recovered_xor = decrypt_chunks(chunks, master_key)
        assert recovered_xor == xor_ct

        # Layer 1 decode
        recovered_plaintext = xor_rolling_decrypt(recovered_xor, xor_key)
        assert recovered_plaintext == plaintext

    def test_pipeline_with_fixed_strategy(self):
        """Pipeline với fixed strategy — verify chunk count chính xác."""
        from src.m2_transform.encoders import (
            xor_rolling_decrypt,
            xor_rolling_encrypt,
        )

        plaintext = os.urandom(1024)
        master_key = os.urandom(32)
        xor_key = os.urandom(16)

        # XOR
        xor_ct = xor_rolling_encrypt(plaintext, xor_key)

        # Chunk fixed 256 bytes → 4 chunks
        chunks, meta = encrypt_chunks(
            xor_ct,
            master_key,
            strategy=STRATEGY_FIXED,
            chunk_size=256,
        )
        assert meta.chunk_count == 4
        assert all(size == 256 for size in meta.chunk_sizes)

        # Roundtrip
        recovered_xor = decrypt_chunks(chunks, master_key)
        recovered = xor_rolling_decrypt(recovered_xor, xor_key)
        assert recovered == plaintext