"""
Unit tests for src/common/ir.py.

Test các khía cạnh:
- Immutability (with_* không sửa object gốc)
- Chaining (gọi nhiều with_* liên tiếp)
- Serialization (to_json, from_json, save, load)
- Validation (validate từng stage)
- Properties (arch, raw_bytes, encrypted_chunks, master_key...)
- Factory functions (ir_from_m1, m2, m3, m4)
- Edge cases (empty, malformed, partial)
"""

import base64
import json
from pathlib import Path

import pytest

from src.common.ir import (
    IRObject,
    SCHEMA_VERSION,
    new_empty_ir,
    ir_from_m1,
    ir_from_m2,
    ir_from_m3,
    ir_from_m4,
)
from src.common.exceptions import IRValidationError

# FIXTURES

@pytest.fixture
def sample_shellcode() -> bytes:
    """Shellcode giả x64 — 512 bytes."""
    prologue = bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0])
    return prologue + bytes(i % 256 for i in range(507))


@pytest.fixture
def ir_after_m1(sample_shellcode: bytes) -> IRObject:
    """IR giả lập sau M1."""
    return ir_from_m1(
        arch="x64",
        raw_bytes=sample_shellcode,
        source="msfvenom",
        template_id="x64_create_thread_v1",
        extra_metadata={
            "baseline_entropy": 6.12,
            "null_byte_positions": [47, 203],
        },
    )


@pytest.fixture
def ir_after_m2(ir_after_m1: IRObject) -> IRObject:
    """IR giả lập sau M2."""
    # Chunk giả — chia 4 chunks
    chunks = [b"\xAA\xBB" * 32, b"\xCC\xDD" * 24, b"\xEE\xFF" * 16, b"\x11\x22" * 8]
    return ir_from_m2(
        base_ir=ir_after_m1,
        encrypted_chunks=chunks,
        algorithm="AES-CBC",
        master_key=b"\x01" * 32,
        iv=b"\x02" * 16,
        extra_key_material={
            "key_derivation": "rdtsc",
            "escape_byte": 0x01,
        },
    )


@pytest.fixture
def ir_after_m3(ir_after_m2: IRObject) -> IRObject:
    """IR giả lập sau M3."""
    return ir_from_m3(
        base_ir=ir_after_m2,
        injection="apc_injection",
        amsi_bypass=True,
        syscall_mode="indirect",
        sleep_ms=5000,
    )

# TEST: Empty IR

class TestNewEmptyIR:
    def test_creates_empty_ir(self):
        ir = new_empty_ir()
        assert ir.metadata == {}
        assert ir.payload == {}
        assert ir.key_material == {}
        assert ir.template == {}
        assert ir.verifier_results is None
        assert ir.schema_version == SCHEMA_VERSION

    def test_repr_shows_empty(self):
        ir = new_empty_ir()
        assert "empty IR" in repr(ir)

# TEST: Immutability

class TestImmutability:
    def test_with_metadata_does_not_mutate_original(self, ir_after_m1):
        original_arch = ir_after_m1.metadata["arch"]
        original_keys = set(ir_after_m1.metadata.keys())

        new_ir = ir_after_m1.with_metadata(extra_field="value")

        # Original không thay đổi
        assert ir_after_m1.metadata["arch"] == original_arch
        assert set(ir_after_m1.metadata.keys()) == original_keys
        assert "extra_field" not in ir_after_m1.metadata

        # New IR có field mới
        assert new_ir.metadata["extra_field"] == "value"

    def test_with_metadata_returns_new_object(self, ir_after_m1):
        new_ir = ir_after_m1.with_metadata(extra="x")
        assert new_ir is not ir_after_m1

    def test_with_payload_does_not_mutate(self, ir_after_m1):
        original_keys = set(ir_after_m1.payload.keys())
        new_ir = ir_after_m1.with_payload(new_field=123)
        assert set(ir_after_m1.payload.keys()) == original_keys
        assert new_ir.payload["new_field"] == 123

    def test_with_key_material_does_not_mutate(self, ir_after_m2):
        original_keys = set(ir_after_m2.key_material.keys())
        new_ir = ir_after_m2.with_key_material(new_key="value")
        assert set(ir_after_m2.key_material.keys()) == original_keys
        assert new_ir.key_material["new_key"] == "value"

    def test_with_template_does_not_mutate(self, ir_after_m1):
        original_keys = set(ir_after_m1.template.keys())
        new_ir = ir_after_m1.with_template(new_var=True)
        assert set(ir_after_m1.template.keys()) == original_keys
        assert new_ir.template["new_var"] is True

    def test_chaining_multiple_calls(self, ir_after_m1):
        result = (
            ir_after_m1
            .with_metadata(a=1)
            .with_metadata(b=2)
            .with_payload(c=3)
            .with_template(d=4)
        )
        assert result.metadata["a"] == 1
        assert result.metadata["b"] == 2
        assert result.payload["c"] == 3
        assert result.template["d"] == 4
        # Original vẫn sạch
        assert "a" not in ir_after_m1.metadata

# TEST: Properties

class TestProperties:
    def test_arch_property(self, ir_after_m1):
        assert ir_after_m1.arch == "x64"

    def test_arch_none_when_empty(self):
        assert new_empty_ir().arch is None

    def test_raw_size(self, ir_after_m1, sample_shellcode):
        assert ir_after_m1.raw_size == len(sample_shellcode)

    def test_raw_bytes_decode(self, ir_after_m1, sample_shellcode):
        assert ir_after_m1.raw_bytes == sample_shellcode

    def test_raw_bytes_none_when_empty(self):
        assert new_empty_ir().raw_bytes is None

    def test_raw_bytes_none_when_invalid_b64(self):
        ir = IRObject(payload={"raw_bytes_b64": "!!!invalid!!!"})
        assert ir.raw_bytes is None

    def test_encrypted_chunks_decode(self, ir_after_m2):
        chunks = ir_after_m2.encrypted_chunks
        assert len(chunks) == 4
        assert chunks[0] == b"\xAA\xBB" * 32

    def test_encrypted_chunks_empty_when_no_chunks(self, ir_after_m1):
        assert ir_after_m1.encrypted_chunks == []

    def test_master_key_decode(self, ir_after_m2):
        assert ir_after_m2.master_key == b"\x01" * 32

    def test_master_key_none_when_missing(self, ir_after_m1):
        assert ir_after_m1.master_key is None

    def test_chunk_count(self, ir_after_m2):
        assert ir_after_m2.chunk_count == 4

    def test_evasion_score_none_before_m4(self, ir_after_m3):
        assert ir_after_m3.evasion_score is None

# TEST: Serialization

class TestSerialization:
    def test_to_dict(self, ir_after_m1):
        d = ir_after_m1.to_dict()
        assert d["metadata"]["arch"] == "x64"
        assert "raw_bytes_b64" in d["payload"]
        assert d["schema_version"] == SCHEMA_VERSION

    def test_to_json_valid(self, ir_after_m1):
        s = ir_after_m1.to_json()
        parsed = json.loads(s)
        assert parsed["metadata"]["arch"] == "x64"

    def test_from_json_roundtrip(self, ir_after_m2):
        s = ir_after_m2.to_json()
        restored = IRObject.from_json(s)

        assert restored.metadata == ir_after_m2.metadata
        assert restored.payload == ir_after_m2.payload
        assert restored.key_material == ir_after_m2.key_material

    def test_save_and_load(self, ir_after_m2, tmp_path):
        path = tmp_path / "ir.json"
        ir_after_m2.save(path)

        assert path.exists()
        loaded = IRObject.load(path)
        assert loaded.metadata["arch"] == "x64"
        assert loaded.payload["chunk_count"] == 4

    def test_save_creates_parent_dir(self, ir_after_m1, tmp_path):
        path = tmp_path / "nested" / "deep" / "ir.json"
        ir_after_m1.save(path)
        assert path.exists()

    def test_from_dict_ignores_unknown_fields(self):
        data = {
            "metadata": {"arch": "x64"},
            "payload": {},
            "unknown_field": "should be ignored",
            "another_unknown": 123,
        }
        ir = IRObject.from_dict(data)
        assert ir.metadata == {"arch": "x64"}
        assert not hasattr(ir, "unknown_field")

# TEST: Validation

class TestValidation:
    def test_validate_m1_passes(self, ir_after_m1):
        ir_after_m1.validate(stage="m1")  # Không raise

    def test_validate_m1_fails_without_metadata(self):
        ir = IRObject(payload={"raw_bytes_b64": "abc"})
        with pytest.raises(IRValidationError) as exc_info:
            ir.validate(stage="m1")
        assert "metadata" in str(exc_info.value)

    def test_validate_m1_fails_without_arch(self):
        ir = IRObject(
            metadata={"raw_size_bytes": 100},
            payload={"raw_bytes_b64": "abc"},
        )
        with pytest.raises(IRValidationError):
            ir.validate(stage="m1")

    def test_validate_m1_fails_with_invalid_arch(self):
        ir = IRObject(
            metadata={"arch": "arm64", "raw_size_bytes": 100},
            payload={"raw_bytes_b64": "abc"},
        )
        with pytest.raises(IRValidationError) as exc:
            ir.validate(stage="m1")
        assert "Invalid arch" in str(exc.value)

    def test_validate_m2_passes(self, ir_after_m2):
        ir_after_m2.validate(stage="m2")

    def test_validate_m2_fails_without_chunks(self, ir_after_m1):
        with pytest.raises(IRValidationError):
            ir_after_m1.validate(stage="m2")

    def test_validate_m2_fails_with_empty_chunks(self, ir_after_m1):
        ir = ir_after_m1.with_payload(encrypted_chunks=[], chunk_count=0)
        with pytest.raises(IRValidationError) as exc:
            ir.validate(stage="m2")
        assert "empty" in str(exc.value).lower()

    def test_validate_m2_fails_chunk_count_mismatch(self, ir_after_m2):
        # Sửa chunk_count thành 5 nhưng chỉ có 4 chunks
        ir = ir_after_m2._copy()
        ir.payload["chunk_count"] = 5
        with pytest.raises(IRValidationError) as exc:
            ir.validate(stage="m2")
        assert "mismatch" in str(exc.value).lower()

    def test_validate_m2_fails_invalid_hex_key(self, ir_after_m1):
        ir = ir_after_m1.with_payload(
            encrypted_chunks=["Y2h1bms="],  # "chunk" base64
            chunk_count=1,
            chunk_sizes=[5],
        ).with_key_material(
            algorithm="AES-CBC",
            master_key_hex="NOT_HEX",
            iv_hex="00" * 16,
        )
        with pytest.raises(IRValidationError):
            ir.validate(stage="m2")

    def test_validate_m3_passes(self, ir_after_m3):
        ir_after_m3.validate(stage="m3")

    def test_validate_m3_fails_without_injection(self, ir_after_m2):
        with pytest.raises(IRValidationError):
            ir_after_m2.validate(stage="m3")

    def test_validate_m4_passes(self, ir_after_m3):
        ir = ir_from_m4(
            base_ir=ir_after_m3,
            evasion_score=82,
        )
        ir.validate(stage="m4")

    def test_validate_m4_fails_without_results(self, ir_after_m3):
        with pytest.raises(IRValidationError):
            ir_after_m3.validate(stage="m4")

    def test_validate_m4_fails_invalid_score(self, ir_after_m3):
        ir = ir_after_m3.with_verifier_results({"evasion_score": 150})
        with pytest.raises(IRValidationError) as exc:
            ir.validate(stage="m4")
        assert "0, 100" in str(exc.value)

    def test_validate_unknown_stage(self, ir_after_m1):
        with pytest.raises(IRValidationError):
            ir_after_m1.validate(stage="unknown_stage")

# TEST: Factory functions

class TestFactoryM1:
    def test_creates_valid_ir(self, sample_shellcode):
        ir = ir_from_m1(arch="x64", raw_bytes=sample_shellcode)
        ir.validate(stage="m1")
        assert ir.metadata["arch"] == "x64"
        assert ir.metadata["raw_size_bytes"] == len(sample_shellcode)
        assert ir.raw_bytes == sample_shellcode

    def test_with_extra_metadata(self, sample_shellcode):
        ir = ir_from_m1(
            arch="x64",
            raw_bytes=sample_shellcode,
            extra_metadata={"baseline_entropy": 7.1},
        )
        assert ir.metadata["baseline_entropy"] == 7.1

    def test_invalid_arch_raises(self, sample_shellcode):
        with pytest.raises(IRValidationError):
            ir_from_m1(arch="arm64", raw_bytes=sample_shellcode)


class TestFactoryM2:
    def test_creates_valid_ir(self, ir_after_m1):
        chunks = [b"chunk1", b"chunk2"]
        ir = ir_from_m2(
            base_ir=ir_after_m1,
            encrypted_chunks=chunks,
            algorithm="AES-CBC",
            master_key=b"\x00" * 32,
            iv=b"\x01" * 16,
        )
        ir.validate(stage="m2")
        assert ir.payload["chunk_count"] == 2
        assert ir.key_material["algorithm"] == "AES-CBC"

    def test_auto_chunk_sizes(self, ir_after_m1):
        chunks = [b"a" * 10, b"b" * 20, b"c" * 30]
        ir = ir_from_m2(
            base_ir=ir_after_m1,
            encrypted_chunks=chunks,
            algorithm="XOR",
            master_key=b"\x00" * 16,
            iv=b"\x01" * 16,
        )
        assert ir.payload["chunk_sizes"] == [10, 20, 30]

    def test_does_not_mutate_base_ir(self, ir_after_m1):
        original_payload_keys = set(ir_after_m1.payload.keys())
        ir_from_m2(
            base_ir=ir_after_m1,
            encrypted_chunks=[b"x"],
            algorithm="XOR",
            master_key=b"\x00" * 16,
            iv=b"\x01" * 16,
        )
        assert set(ir_after_m1.payload.keys()) == original_payload_keys


class TestFactoryM3:
    def test_creates_valid_ir(self, ir_after_m2):
        ir = ir_from_m3(
            base_ir=ir_after_m2,
            injection="apc_injection",
            amsi_bypass=True,
            syscall_mode="indirect",
            sleep_ms=5000,
        )
        ir.validate(stage="m3")
        assert ir.template["injection"] == "apc_injection"
        assert ir.template["sleep_ms"] == 5000


class TestFactoryM4:
    def test_creates_valid_ir(self, ir_after_m3):
        ir = ir_from_m4(
            base_ir=ir_after_m3,
            evasion_score=82,
            static_results={"entropy_flag": False},
            dynamic_results={"iocs": []},
            recommendation=["Consider increasing decoy blocks"],
        )
        ir.validate(stage="m4")
        assert ir.evasion_score == 82
        assert ir.verifier_results["static_results"]["entropy_flag"] is False
        assert len(ir.verifier_results["recommendation"]) == 1

# TEST: Full pipeline flow

class TestFullFlow:
    def test_full_pipeline_chain(self, sample_shellcode):
        """Test toàn bộ flow M1 → M2 → M3 → M4."""
        # M1
        ir = ir_from_m1(
            arch="x64",
            raw_bytes=sample_shellcode,
            source="msfvenom",
            template_id="x64_apc_v2",
        )

        # M2
        chunks = [b"\xAA" * 128, b"\xBB" * 128, b"\xCC" * 128]
        ir = ir_from_m2(
            base_ir=ir,
            encrypted_chunks=chunks,
            algorithm="AES-CBC",
            master_key=b"\x99" * 32,
            iv=b"\x88" * 16,
        )

        # M3
        ir = ir_from_m3(
            base_ir=ir,
            injection="apc_injection",
        )

        # M4
        ir = ir_from_m4(
            base_ir=ir,
            evasion_score=85,
        )

        # Verify tất cả
        assert ir.arch == "x64"
        assert ir.raw_bytes == sample_shellcode
        assert ir.chunk_count == 3
        assert ir.master_key == b"\x99" * 32
        assert ir.template["injection"] == "apc_injection"
        assert ir.evasion_score == 85

        # Cuối cùng vẫn validate được
        ir.validate(stage="m4")

        # Save + load lại → giống hệt
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "final_ir.json"
            ir.save(path)
            loaded = IRObject.load(path)
            assert loaded.evasion_score == 85
            assert loaded.arch == "x64"

# TEST: Summary and repr

class TestSummary:
    def test_summary_empty(self):
        assert new_empty_ir().summary() == "<empty IR>"

    def test_summary_partial(self, ir_after_m1):
        s = ir_after_m1.summary()
        assert "x64" in s
        assert "512 bytes" in s

    def test_summary_full(self, ir_after_m3):
        ir = ir_from_m4(base_ir=ir_after_m3, evasion_score=82)
        s = ir.summary()
        assert "x64" in s
        assert "4 chunks" in s
        assert "score=82" in s

    def test_repr(self, ir_after_m1):
        assert "IRObject" in repr(ir_after_m1)

    def test_str(self, ir_after_m1):
        assert "IR[" in str(ir_after_m1)