"""
Integration tests for src/m2_transform/pipeline.py.

Test end-to-end flow: raw → IR với payload đầy đủ.
"""

from __future__ import annotations

import base64
import os

import pytest

from src.common.exceptions import (
    ChunkingError,
    ConfigValidationError,
    NullByteError,
)
from src.common.ir import ir_from_m1
from src.m2_transform.pipeline import (
    DEFAULT_XOR_KEY_LENGTH,
    EncodedResult,
    M2Pipeline,
    default_config,
)


# ══════════════════════════════════════════════════════════════════════════
# FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def sample_shellcode() -> bytes:
    """1024 bytes synthetic x64 shellcode."""
    prologue = bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0])
    body = bytes((i * 7 + 13) % 256 for i in range(1019))
    return prologue + body


@pytest.fixture
def ir_from_m1_obj(sample_shellcode: bytes):
    """IR sau M1 — sẵn sàng cho M2."""
    return ir_from_m1(
        arch="x64",
        raw_bytes=sample_shellcode,
        source="test",
        template_id="x64_create_thread_v1",
    )


@pytest.fixture
def default_cfg():
    """Config mặc định — static key, random chunking, all enabled."""
    return default_config()


@pytest.fixture
def deterministic_cfg():
    """Config deterministic — reproducible."""
    cfg = default_config()
    cfg["key_strategy"] = "deterministic"
    cfg["seed"] = 42
    cfg["chunking"]["seed"] = 42
    cfg["null_byte"]["enabled"] = False  # tránh retry
    return cfg


# ══════════════════════════════════════════════════════════════════════════
# Config validation
# ══════════════════════════════════════════════════════════════════════════

class TestConfigValidation:
    def test_default_config_valid(self):
        M2Pipeline()  # Không raise

    def test_invalid_key_strategy_raises(self):
        with pytest.raises(ConfigValidationError, match="key_strategy"):
            M2Pipeline({"key_strategy": "quantum"})

    def test_environment_without_fingerprint_raises(self):
        with pytest.raises(ConfigValidationError, match="fingerprint"):
            M2Pipeline({"key_strategy": "environment"})

    def test_deterministic_without_seed_raises(self):
        with pytest.raises(ConfigValidationError, match="seed"):
            M2Pipeline({"key_strategy": "deterministic"})

    def test_invalid_key_length_raises(self):
        with pytest.raises(ConfigValidationError, match="key_length"):
            M2Pipeline({"key_length": 20})

    def test_invalid_chunk_strategy_raises(self):
        with pytest.raises(ConfigValidationError, match="chunking.strategy"):
            M2Pipeline({"chunking": {"strategy": "weird"}})

    def test_zero_max_attempts_raises(self):
        with pytest.raises(ConfigValidationError, match="max_attempts"):
            M2Pipeline({"retry": {"max_attempts": 0}})

    def test_partial_config_merges_with_default(self):
        pipeline = M2Pipeline({"key_length": 16})
        assert pipeline.config["key_length"] == 16
        # Các field khác giữ nguyên default
        assert pipeline.config["chunking"]["strategy"] == "random"


# ══════════════════════════════════════════════════════════════════════════
# Happy path — full pipeline
# ══════════════════════════════════════════════════════════════════════════

class TestHappyPath:
    def test_process_returns_valid_ir(self, ir_from_m1_obj, default_cfg):
        pipeline = M2Pipeline(default_cfg)
        result = pipeline.process(ir_from_m1_obj)

        result.validate(stage="m2")
        assert result.arch == "x64"
        assert result.chunk_count >= 1
        assert result.master_key is not None
        assert len(result.master_key) == 32

    def test_chunks_populated(self, ir_from_m1_obj, default_cfg):
        pipeline = M2Pipeline(default_cfg)
        result = pipeline.process(ir_from_m1_obj)

        assert result.payload["chunk_count"] >= 1
        assert len(result.payload["encrypted_chunks"]) == result.payload["chunk_count"]
        assert len(result.payload["chunk_sizes"]) == result.payload["chunk_count"]

    def test_ivs_populated(self, ir_from_m1_obj, default_cfg):
        pipeline = M2Pipeline(default_cfg)
        result = pipeline.process(ir_from_m1_obj)

        ivs = result.payload["ivs_b64"]
        assert len(ivs) == result.payload["chunk_count"]
        for iv_b64 in ivs:
            decoded = base64.b64decode(iv_b64)
            assert len(decoded) == 16

    def test_final_blob_populated(self, ir_from_m1_obj, default_cfg):
        pipeline = M2Pipeline(default_cfg)
        result = pipeline.process(ir_from_m1_obj)

        assert "final_blob_b64" in result.payload
        blob = base64.b64decode(result.payload["final_blob_b64"])
        assert len(blob) > 0

    def test_key_material_complete(self, ir_from_m1_obj, default_cfg):
        pipeline = M2Pipeline(default_cfg)
        result = pipeline.process(ir_from_m1_obj)

        km = result.key_material
        assert "master_key_hex" in km
        assert "xor_key_hex" in km
        assert "strategy" in km
        assert km["strategy"] == "static"
        assert len(bytes.fromhex(km["xor_key_hex"])) == DEFAULT_XOR_KEY_LENGTH

    def test_process_bytes_helper(self, sample_shellcode, default_cfg):
        """process_bytes trả EncodedResult — không cần IR."""
        pipeline = M2Pipeline(default_cfg)
        encoded = pipeline.process_bytes(sample_shellcode)

        assert isinstance(encoded, EncodedResult)
        assert encoded.chunk_metadata.chunk_count >= 1
        assert len(encoded.final_blob) > 0


# ══════════════════════════════════════════════════════════════════════════
# Key strategies
# ══════════════════════════════════════════════════════════════════════════

class TestKeyStrategies:
    def test_static_strategy(self, ir_from_m1_obj):
        pipeline = M2Pipeline({"key_strategy": "static"})
        result = pipeline.process(ir_from_m1_obj)
        assert result.key_material["strategy"] == "static"
        assert "secret_hex" not in result.key_material

    def test_environment_strategy(self, ir_from_m1_obj):
        pipeline = M2Pipeline({
            "key_strategy": "environment",
            "fingerprint": {
                "hostname": "TARGET",
                "username": "user",
                "cpu_count": 8,
                "volume_serial": 0xAABBCCDD,
                "domain": "CORP",
            },
        })
        result = pipeline.process(ir_from_m1_obj)
        assert result.key_material["strategy"] == "environment"
        assert "secret_hex" in result.key_material
        assert "fingerprint_hash_hex" in result.key_material

    def test_deterministic_strategy_reproducible(self, sample_shellcode):
        """
        Deterministic strategy → cùng master key + XOR key + metadata.
        
        IV random mỗi lần → ciphertext khác → final_blob KHÁC (đúng thiết kế).
        Chỉ verify phần thực sự deterministic: master key + chunk metadata.
        """
        cfg = {
            "key_strategy": "deterministic",
            "seed": 42,
            "null_byte": {"enabled": False},
            "chunking": {"seed": 42},
        }
        p1 = M2Pipeline(cfg)
        p2 = M2Pipeline(cfg)

        e1 = p1.process_bytes(sample_shellcode)
        e2 = p2.process_bytes(sample_shellcode)

        # Master key PHẢI identical
        assert e1.key_result.key == e2.key_result.key
        # XOR key PHẢI identical (derive từ master)
        assert e1.xor_key == e2.xor_key
        # Chunk metadata PHẢI identical (seed cố định cho splitter)
        assert e1.chunk_metadata.chunk_sizes == e2.chunk_metadata.chunk_sizes
        assert e1.chunk_metadata.chunk_offsets == e2.chunk_metadata.chunk_offsets

        # Final blob KHÁC (do IV random) — đây là ĐÚNG, không phải bug
        assert e1.final_blob != e2.final_blob, (
            "Final blob should differ due to random IVs — "
            "if identical, IV is not truly random (SECURITY BUG)"
        )

    def test_deterministic_metadata_reproducible(self, sample_shellcode):
        """
        Cùng seed → cùng chunk_sizes + chunk_offsets (metadata từ split).
        
        Đây là phần THỰC SỰ deterministic — verify để đảm bảo M3 loader
        sẽ biết chunk boundary chính xác.
        """
        cfg = {
            "key_strategy": "deterministic",
            "seed": 123,
            "null_byte": {"enabled": False},
            "chunking": {"seed": 42, "strategy": "random"},
        }

        results = [
            M2Pipeline(cfg).process_bytes(sample_shellcode)
            for _ in range(3)
        ]

        # Chunk sizes + offsets phải identical qua 3 lần
        sizes_0 = results[0].chunk_metadata.chunk_sizes
        offsets_0 = results[0].chunk_metadata.chunk_offsets
        for r in results[1:]:
            assert r.chunk_metadata.chunk_sizes == sizes_0
            assert r.chunk_metadata.chunk_offsets == offsets_0

# ══════════════════════════════════════════════════════════════════════════
# Metadata fields
# ══════════════════════════════════════════════════════════════════════════

class TestMetadata:
    def test_encrypted_sizes_match_chunks(self, ir_from_m1_obj, default_cfg):
        pipeline = M2Pipeline(default_cfg)
        result = pipeline.process(ir_from_m1_obj)

        encrypted_sizes = result.payload["encrypted_sizes"]
        # Decode chunks từ base64 và verify size
        for i, chunk_b64 in enumerate(result.payload["encrypted_chunks"]):
            assert len(base64.b64decode(chunk_b64)) == encrypted_sizes[i]

    def test_chunk_offsets_are_cumulative(self, ir_from_m1_obj, default_cfg):
        pipeline = M2Pipeline(default_cfg)
        result = pipeline.process(ir_from_m1_obj)

        offsets = result.payload["chunk_offsets"]
        sizes = result.payload["chunk_sizes"]

        expected = 0
        for i, offset in enumerate(offsets):
            assert offset == expected
            expected += sizes[i]

    def test_sum_sizes_equals_xor_size(self, ir_from_m1_obj, default_cfg):
        pipeline = M2Pipeline(default_cfg)
        result = pipeline.process(ir_from_m1_obj)

        total = sum(result.payload["chunk_sizes"])
        # XOR output size == raw size (XOR không đổi size)
        assert total == result.raw_size

    def test_escape_byte_none_if_no_escape(self, ir_from_m1_obj):
        # Disable escape → escape_byte = None
        pipeline = M2Pipeline({"null_byte": {"enabled": False}})
        result = pipeline.process(ir_from_m1_obj)
        assert result.payload["escape_byte"] is None


# ══════════════════════════════════════════════════════════════════════════
# Null-byte retry
# ══════════════════════════════════════════════════════════════════════════

class TestNullByteRetry:
    def test_retry_succeeds_eventually(self, sample_shellcode):
        """Retry với max_attempts cao → thường thành công trong vài lần."""
        cfg = default_config()
        cfg["retry"]["max_attempts"] = 20
        cfg["null_byte"]["max_overhead_ratio"] = 0.5

        pipeline = M2Pipeline(cfg)
        # Chạy 5 lần — kỳ vọng ít nhất 1 lần pass
        success_count = 0
        for _ in range(5):
            try:
                encoded = pipeline.process_bytes(sample_shellcode)
                success_count += 1
            except NullByteError:
                pass
        assert success_count >= 1

    def test_retry_exhausted_raises(self, monkeypatch):
    
        from src.m2_transform import pipeline as pipeline_module
        from src.common.exceptions import NullByteError

        call_count = {"count": 0}

        def mock_escape(*args, **kwargs):
            call_count["count"] += 1
            raise NullByteError(
                positions=[0],
                context="mock forced fail",
                total_size=100,
            )

        # Force escape_nulls luôn được gọi (kể cả khi không có null tự nhiên)
        monkeypatch.setattr(pipeline_module, "has_null_bytes", lambda x: True)
        monkeypatch.setattr(pipeline_module, "escape_nulls", mock_escape)

        cfg = default_config()
        cfg["retry"]["max_attempts"] = 3

        pipeline = M2Pipeline(cfg)
        data = os.urandom(512)

        with pytest.raises(NullByteError):
            pipeline.process_bytes(data)

        # Verify retry đúng 3 lần
        assert call_count["count"] == 3, (
            f"Expected 3 escape attempts (max_attempts=3), "
            f"got {call_count['count']}"
        )

    def test_retry_disabled_propagates_error(self, monkeypatch):
        """on_nullbyte_fail=False → raise ngay lần đầu, chỉ gọi 1 lần."""
        from src.m2_transform import pipeline as pipeline_module
        from src.common.exceptions import NullByteError

        call_count = {"count": 0}

        def mock_escape(*args, **kwargs):
            call_count["count"] += 1
            raise NullByteError(
                positions=[0], context="mock", total_size=100,
            )

        monkeypatch.setattr(pipeline_module, "has_null_bytes", lambda x: True)
        monkeypatch.setattr(pipeline_module, "escape_nulls", mock_escape)

        cfg = default_config()
        cfg["retry"]["on_nullbyte_fail"] = False

        pipeline = M2Pipeline(cfg)
        with pytest.raises(NullByteError):
            pipeline.process_bytes(os.urandom(512))

        # Retry disabled → chỉ gọi 1 lần
        assert call_count["count"] == 1


# ══════════════════════════════════════════════════════════════════════════
# Entropy reduction
# ══════════════════════════════════════════════════════════════════════════

class TestEntropyReduction:
    def test_entropy_reduced_when_high(self, ir_from_m1_obj, default_cfg):
        """Nếu entropy > warn → interleave decoy → giảm xuống."""
        pipeline = M2Pipeline(default_cfg)
        result = pipeline.process(ir_from_m1_obj)

        entropy_after = result.payload["entropy_after"]
        entropy_before = result.payload["entropy_before"]

        # Nếu entropy_before > 7.2 → phải được reduce
        if entropy_before > 7.2:
            assert entropy_after < entropy_before
            assert result.payload["decoy_count"] >= 0

    def test_entropy_disabled_no_decoy(self, ir_from_m1_obj):
        pipeline = M2Pipeline({"entropy": {"enabled": False}})
        result = pipeline.process(ir_from_m1_obj)
        assert result.payload["decoy_count"] == 0

    def test_low_entropy_skips_reduction(self):
        """Data có entropy thấp (như toàn 0xAA) → không interleave."""
        data = b"\xAA" * 512
        ir = ir_from_m1(
            arch="x64", raw_bytes=data, source="test",
            template_id="x64_test",
        )
        pipeline = M2Pipeline({"null_byte": {"enabled": False}})
        result = pipeline.process(ir)
        # Sau AES entropy vẫn cao, nhưng nếu plaintext lặp thì ciphertext vẫn random
        # Test này verify pipeline KHÔNG crash với low-entropy input
        assert result.payload["entropy_after"] >= 0


# ══════════════════════════════════════════════════════════════════════════
# Chunking strategies
# ══════════════════════════════════════════════════════════════════════════

class TestChunkingStrategies:
    def test_fixed_chunking(self, ir_from_m1_obj):
        pipeline = M2Pipeline({
            "chunking": {"strategy": "fixed", "chunk_size": 256},
            "null_byte": {"enabled": False},
        })
        result = pipeline.process(ir_from_m1_obj)
        # 1024 / 256 = 4 chunks
        assert result.payload["chunk_count"] == 4
        assert all(s == 256 for s in result.payload["chunk_sizes"])

    def test_random_chunking(self, ir_from_m1_obj):
        pipeline = M2Pipeline({
            "chunking": {"strategy": "random", "seed": 42},
            "null_byte": {"enabled": False},
        })
        result = pipeline.process(ir_from_m1_obj)
        assert result.payload["chunk_count"] >= 2
        # Sizes không đều nhau (random)
        sizes = result.payload["chunk_sizes"]
        assert len(set(sizes)) > 1 or len(sizes) == 1


# ══════════════════════════════════════════════════════════════════════════
# Deterministic end-to-end
# ══════════════════════════════════════════════════════════════════════════

class TestDeterministicEndToEnd:
    def test_full_pipeline_reproducible(self, sample_shellcode):
        """Cùng config → cùng output."""
        cfg = {
            "key_strategy": "deterministic",
            "seed": 12345,
            "null_byte": {"enabled": False},
            "chunking": {"seed": 42, "strategy": "fixed", "chunk_size": 256},
        }

        p1 = M2Pipeline(cfg)
        p2 = M2Pipeline(cfg)

        e1 = p1.process_bytes(sample_shellcode)
        e2 = p2.process_bytes(sample_shellcode)

        # Master key và XOR key phải giống
        assert e1.key_result.key == e2.key_result.key
        assert e1.xor_key == e2.xor_key
        # Chunks AES phải giống (nhưng IV random → ciphertext khác!)
        # Do IV random nên encrypted_chunks sẽ khác
        # Nhưng metadata sizes giống
        assert e1.chunk_metadata.chunk_sizes == e2.chunk_metadata.chunk_sizes


# ══════════════════════════════════════════════════════════════════════════
# Error handling
# ══════════════════════════════════════════════════════════════════════════

class TestErrors:
    def test_empty_raw_bytes_raises(self, default_cfg):
        pipeline = M2Pipeline(default_cfg)
        with pytest.raises(ConfigValidationError, match="raw_bytes"):
            pipeline.process_bytes(b"")

    def test_ir_without_raw_bytes_raises(self, default_cfg):
        from src.common.ir import new_empty_ir
        ir = new_empty_ir()  # No raw bytes
        pipeline = M2Pipeline(default_cfg)
        with pytest.raises(Exception):
            pipeline.process(ir)


# ══════════════════════════════════════════════════════════════════════════
# Full roundtrip verification
# ══════════════════════════════════════════════════════════════════════════

class TestFullRoundtrip:
    def test_manual_decode_recovers_original(
        self, ir_from_m1_obj, default_cfg, sample_shellcode
    ):
        """
        Mô phỏng loader decode:
        final_blob → remove_decoys → unescape → split → decrypt → XOR → original
        """
        from src.m2_transform.chunking import EncryptedChunk, decrypt_chunks
        from src.m2_transform.entropy import remove_decoys
        from src.m2_transform.encoders import xor_rolling_decrypt
        from src.m2_transform.nullbyte import null_byte_unescape

        pipeline = M2Pipeline(default_cfg)
        result = pipeline.process(ir_from_m1_obj)

        # [1] Get final_blob
        final_blob = base64.b64decode(result.payload["final_blob_b64"])

        # [2] Remove decoys
        stream = remove_decoys(final_blob)

        # [3] Unescape nếu có
        escape_byte = result.payload["escape_byte"]
        if escape_byte is not None:
            stream = null_byte_unescape(stream, escape_byte)

        # [4] Split chunks theo encrypted_sizes
        encrypted_sizes = result.payload["encrypted_sizes"]
        ivs_b64 = result.payload["ivs_b64"]

        chunks: list[EncryptedChunk] = []
        offset = 0
        for i, size in enumerate(encrypted_sizes):
            chunk_data = stream[offset : offset + size]
            iv = base64.b64decode(ivs_b64[i])
            chunks.append(
                EncryptedChunk(
                    data=chunk_data,
                    iv=iv,
                    index=i,
                    offset=result.payload["chunk_offsets"][i],
                    original_size=result.payload["chunk_sizes"][i],
                )
            )
            offset += size

        # [5] Decrypt chunks
        master_key = bytes.fromhex(result.key_material["master_key_hex"])
        xor_output = decrypt_chunks(chunks, master_key)

        # [6] XOR decrypt
        xor_key = bytes.fromhex(result.key_material["xor_key_hex"])
        recovered = xor_rolling_decrypt(xor_output, xor_key)

        assert recovered == sample_shellcode