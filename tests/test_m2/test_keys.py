"""
Unit tests for src/m2_transform/keys.py.
"""

from __future__ import annotations

import os

import pytest

from src.common.exceptions import KeyDerivationError
from src.m2_transform.keys import (
    DEFAULT_KEY_LENGTH,
    FINGERPRINT_FORMAT,
    HKDF_INFO_SHELLCODE,
    STRATEGY_DETERMINISTIC,
    STRATEGY_ENVIRONMENT,
    STRATEGY_RDTSC,
    STRATEGY_STATIC,
    VALID_KEY_LENGTHS,
    EnvironmentFingerprint,
    KeyResult,
    Xoshiro256,
    derive_environment_key,
    derive_xor_key,
    generate_deterministic_key,
    generate_environment_key,
    generate_key,
    generate_static_key,
    verify_environment_key,
)


# ══════════════════════════════════════════════════════════════════════════
# FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def target_fingerprint() -> EnvironmentFingerprint:
    return EnvironmentFingerprint(
        hostname="WORKSTATION-01",
        username="jsmith",
        cpu_count=8,
        volume_serial="A1B2C3D4",
        domain="CORP",
    )


@pytest.fixture
def fingerprint_dict() -> dict:
    return {
        "hostname": "WORKSTATION-01",
        "username": "jsmith",
        "cpu_count": 8,
        "volume_serial": 0xA1B2C3D4,
        "domain": "CORP",
    }


@pytest.fixture
def fixed_secret() -> bytes:
    return b"\x42" * 32


# ══════════════════════════════════════════════════════════════════════════
# Xoshiro256** PRNG
# ══════════════════════════════════════════════════════════════════════════

class TestXoshiro256:
    def test_reference_vectors(self):
        """Reference test vectors từ paper xoshiro256**."""
        xs = Xoshiro256.from_state([1, 2, 3, 4])
        assert xs.next_u64() == 11520
        assert xs.next_u64() == 0
        assert xs.next_u64() == 1509978240
        assert xs.next_u64() == 1215971899390074240

    def test_deterministic_same_seed(self):
        """Cùng seed → cùng sequence."""
        xs1 = Xoshiro256(seed=42)
        xs2 = Xoshiro256(seed=42)
        for _ in range(100):
            assert xs1.next_u64() == xs2.next_u64()

    def test_different_seed_different_output(self):
        xs1 = Xoshiro256(seed=42)
        xs2 = Xoshiro256(seed=43)
        # Ít nhất phải khác ở 1 output đầu tiên
        assert xs1.next_u64() != xs2.next_u64()

    def test_next_bytes_length(self):
        xs = Xoshiro256(seed=42)
        assert len(xs.next_bytes(0)) == 0
        assert len(xs.next_bytes(1)) == 1
        assert len(xs.next_bytes(8)) == 8
        assert len(xs.next_bytes(32)) == 32
        assert len(xs.next_bytes(100)) == 100

    def test_next_bytes_negative_raises(self):
        xs = Xoshiro256(seed=42)
        with pytest.raises(ValueError, match="n must be"):
            xs.next_bytes(-1)

    def test_from_state_invalid_size(self):
        with pytest.raises(ValueError, match="4 elements"):
            Xoshiro256.from_state([1, 2, 3])

    def test_seed_negative_works(self):
        """Seed âm vẫn hoạt động (được mask)."""
        xs = Xoshiro256(seed=-1)
        assert len(xs.next_bytes(32)) == 32

    def test_seed_zero(self):
        xs = Xoshiro256(seed=0)
        # Seed=0 → state khác 0 (nhờ SplitMix64)
        assert any(s != 0 for s in xs.state)


# ══════════════════════════════════════════════════════════════════════════
# EnvironmentFingerprint
# ══════════════════════════════════════════════════════════════════════════

class TestEnvironmentFingerprint:
    def test_to_string_format(self, target_fingerprint):
        """Format phải match FINGERPRINT_FORMAT constant."""
        s = target_fingerprint.to_string()
        assert s == "WORKSTATION-01|jsmith|8|A1B2C3D4|CORP"

    def test_to_bytes_is_sha256(self, target_fingerprint):
        """to_bytes phải = SHA256(to_string)."""
        import hashlib
        expected = hashlib.sha256(
            target_fingerprint.to_string().encode()
        ).digest()
        assert target_fingerprint.to_bytes() == expected

    def test_to_bytes_length(self, target_fingerprint):
        assert len(target_fingerprint.to_bytes()) == 32

    def test_to_dict(self, target_fingerprint):
        d = target_fingerprint.to_dict()
        assert d["hostname"] == "WORKSTATION-01"
        assert d["volume_serial"] == "A1B2C3D4"

    def test_from_dict_with_int_serial(self, fingerprint_dict):
        """volume_serial = int → convert sang hex string."""
        fp = EnvironmentFingerprint.from_dict(fingerprint_dict)
        assert fp.volume_serial == "A1B2C3D4"

    def test_from_dict_with_str_serial(self):
        fp = EnvironmentFingerprint.from_dict({
            "hostname": "PC",
            "username": "user",
            "cpu_count": 4,
            "volume_serial": "deadbeef",
            "domain": "WORKGROUP",
        })
        assert fp.volume_serial == "DEADBEEF"

    def test_from_dict_roundtrip(self, target_fingerprint):
        """to_dict → from_dict → same object."""
        d = target_fingerprint.to_dict()
        fp2 = EnvironmentFingerprint.from_dict(d)
        assert fp2.to_string() == target_fingerprint.to_string()

    def test_from_dict_invalid_serial(self):
        with pytest.raises(KeyDerivationError):
            EnvironmentFingerprint.from_dict({
                "hostname": "PC", "username": "u",
                "cpu_count": 4, "volume_serial": 1.5,
                "domain": "D",
            })

    def test_from_local_host_works(self):
        """Auto-detect không raise trên bất kỳ platform nào."""
        fp = EnvironmentFingerprint.from_local_host()
        assert isinstance(fp, EnvironmentFingerprint)
        assert fp.hostname
        assert fp.username
        assert fp.cpu_count >= 0
        assert len(fp.volume_serial) == 8


# ══════════════════════════════════════════════════════════════════════════
# derive_environment_key
# ══════════════════════════════════════════════════════════════════════════

class TestDeriveEnvironmentKey:
    def test_deterministic(self, target_fingerprint, fixed_secret):
        """Cùng secret + fingerprint → cùng key."""
        k1 = derive_environment_key(fixed_secret, target_fingerprint)
        k2 = derive_environment_key(fixed_secret, target_fingerprint)
        assert k1 == k2

    def test_different_fingerprint_different_key(
        self, target_fingerprint, fixed_secret
    ):
        fp2 = EnvironmentFingerprint(
            hostname="OTHER-PC",
            username="jsmith",
            cpu_count=8,
            volume_serial="A1B2C3D4",
            domain="CORP",
        )
        k1 = derive_environment_key(fixed_secret, target_fingerprint)
        k2 = derive_environment_key(fixed_secret, fp2)
        assert k1 != k2

    def test_different_secret_different_key(self, target_fingerprint):
        k1 = derive_environment_key(b"\x01" * 32, target_fingerprint)
        k2 = derive_environment_key(b"\x02" * 32, target_fingerprint)
        assert k1 != k2

    def test_key_lengths(self, target_fingerprint):
        for length in [16, 24, 32]:
            key = derive_environment_key(
                b"\x42" * 32, target_fingerprint, length
            )
            assert len(key) == length

    def test_empty_secret_raises(self, target_fingerprint):
        with pytest.raises(KeyDerivationError, match="secret must not be empty"):
            derive_environment_key(b"", target_fingerprint)

    def test_invalid_key_length_raises(self, target_fingerprint):
        with pytest.raises(KeyDerivationError, match="key_length"):
            derive_environment_key(b"\x42" * 32, target_fingerprint, key_length=10)

    def test_custom_info(self, target_fingerprint):
        k1 = derive_environment_key(
            b"\x42" * 32, target_fingerprint, info=b"custom-info-1"
        )
        k2 = derive_environment_key(
            b"\x42" * 32, target_fingerprint, info=b"custom-info-2"
        )
        assert k1 != k2


# ══════════════════════════════════════════════════════════════════════════
# generate_static_key
# ══════════════════════════════════════════════════════════════════════════

class TestGenerateStaticKey:
    def test_returns_keyresult(self):
        result = generate_static_key()
        assert isinstance(result, KeyResult)
        assert result.strategy == STRATEGY_STATIC

    def test_correct_length(self):
        for length in [16, 24, 32]:
            result = generate_static_key(length)
            assert len(result.key) == length
            assert result.key_length == length

    def test_random_each_time(self):
        """Mỗi lần gọi → key khác."""
        keys = {generate_static_key().key for _ in range(20)}
        assert len(keys) == 20  # All distinct

    def test_no_secret_no_fingerprint(self):
        result = generate_static_key()
        assert result.secret is None
        assert result.fingerprint_hash is None
        assert result.seed is None

    def test_invalid_length_raises(self):
        with pytest.raises(KeyDerivationError, match="key_length"):
            generate_static_key(20)

    def test_to_dict(self):
        d = generate_static_key().to_dict()
        assert d["strategy"] == STRATEGY_STATIC
        assert "key_hex" in d


# ══════════════════════════════════════════════════════════════════════════
# generate_environment_key
# ══════════════════════════════════════════════════════════════════════════

class TestGenerateEnvironmentKey:
    def test_returns_keyresult(self, target_fingerprint):
        result = generate_environment_key(target_fingerprint)
        assert result.strategy == STRATEGY_ENVIRONMENT
        assert len(result.key) == DEFAULT_KEY_LENGTH

    def test_has_secret_and_fingerprint_hash(self, target_fingerprint):
        result = generate_environment_key(target_fingerprint)
        assert result.secret is not None
        assert len(result.secret) == 32
        assert result.fingerprint_hash is not None
        assert len(result.fingerprint_hash) == 32

    def test_accepts_dict_fingerprint(self, fingerprint_dict):
        result = generate_environment_key(fingerprint_dict)
        assert result.strategy == STRATEGY_ENVIRONMENT

    def test_provided_secret_reused(self, target_fingerprint, fixed_secret):
        """Cùng secret + fingerprint → cùng key."""
        r1 = generate_environment_key(
            target_fingerprint, secret=fixed_secret
        )
        r2 = generate_environment_key(
            target_fingerprint, secret=fixed_secret
        )
        assert r1.key == r2.key

    def test_auto_secret_different(self, target_fingerprint):
        """Không provide secret → mỗi lần secret khác → key khác."""
        r1 = generate_environment_key(target_fingerprint)
        r2 = generate_environment_key(target_fingerprint)
        assert r1.secret != r2.secret
        assert r1.key != r2.key

    def test_different_fingerprint_different_key(
        self, target_fingerprint, fixed_secret
    ):
        fp2 = EnvironmentFingerprint(
            hostname="SANDBOX-PC",
            username="sandbox",
            cpu_count=2,
            volume_serial="00000000",
            domain="WORKGROUP",
        )
        r1 = generate_environment_key(
            target_fingerprint, secret=fixed_secret
        )
        r2 = generate_environment_key(fp2, secret=fixed_secret)
        assert r1.key != r2.key

    def test_empty_secret_raises(self, target_fingerprint):
        with pytest.raises(KeyDerivationError):
            generate_environment_key(target_fingerprint, secret=b"")

    def test_invalid_length_raises(self, target_fingerprint):
        with pytest.raises(KeyDerivationError, match="key_length"):
            generate_environment_key(target_fingerprint, key_length=10)


# ══════════════════════════════════════════════════════════════════════════
# generate_deterministic_key
# ══════════════════════════════════════════════════════════════════════════

class TestGenerateDeterministicKey:
    def test_same_seed_same_key(self):
        """Cùng seed → cùng key — CRITICAL cho M2/M3 verification."""
        r1 = generate_deterministic_key(seed=42)
        r2 = generate_deterministic_key(seed=42)
        assert r1.key == r2.key

    def test_different_seed_different_key(self):
        r1 = generate_deterministic_key(seed=42)
        r2 = generate_deterministic_key(seed=43)
        assert r1.key != r2.key

    def test_correct_length(self):
        for length in [16, 24, 32]:
            r = generate_deterministic_key(seed=100, key_length=length)
            assert len(r.key) == length

    def test_has_seed_field(self):
        r = generate_deterministic_key(seed=42)
        assert r.seed == 42

    def test_non_int_seed_raises(self):
        with pytest.raises(KeyDerivationError, match="seed must be int"):
            generate_deterministic_key(seed="not_an_int")

    def test_invalid_length_raises(self):
        with pytest.raises(KeyDerivationError, match="key_length"):
            generate_deterministic_key(seed=42, key_length=10)

    def test_matches_xoshiro_directly(self):
        """Verify deterministic key = xoshiro256(seed).next_bytes()."""
        seed = 12345
        expected = Xoshiro256(seed).next_bytes(32)
        result = generate_deterministic_key(seed=seed)
        assert result.key == expected


# ══════════════════════════════════════════════════════════════════════════
# generate_key factory
# ══════════════════════════════════════════════════════════════════════════

class TestGenerateKeyFactory:
    def test_default_strategy_is_static(self):
        result = generate_key()
        assert result.strategy == STRATEGY_STATIC

    def test_dispatch_static(self):
        result = generate_key("static")
        assert result.strategy == STRATEGY_STATIC

    def test_dispatch_environment(self, target_fingerprint):
        result = generate_key("environment", fingerprint=target_fingerprint)
        assert result.strategy == STRATEGY_ENVIRONMENT

    def test_dispatch_deterministic(self):
        result = generate_key("deterministic", seed=42)
        assert result.strategy == STRATEGY_DETERMINISTIC

    def test_case_insensitive(self):
        r1 = generate_key("STATIC")
        r2 = generate_key("static")
        assert r1.strategy == r2.strategy

    def test_whitespace_stripped(self):
        result = generate_key("  static  ")
        assert result.strategy == STRATEGY_STATIC

    def test_environment_without_fingerprint_raises(self):
        with pytest.raises(KeyDerivationError, match="fingerprint is required"):
            generate_key("environment")

    def test_deterministic_without_seed_raises(self):
        with pytest.raises(KeyDerivationError, match="seed is required"):
            generate_key("deterministic")

    def test_rdtsc_raises(self):
        with pytest.raises(KeyDerivationError, match="runtime-only"):
            generate_key("rdtsc")

    def test_unknown_strategy_raises(self):
        with pytest.raises(KeyDerivationError, match="unknown strategy"):
            generate_key("rc4_super_secure")


# ══════════════════════════════════════════════════════════════════════════
# verify_environment_key
# ══════════════════════════════════════════════════════════════════════════

class TestVerifyEnvironmentKey:
    def test_verify_correct(self, target_fingerprint):
        result = generate_environment_key(target_fingerprint)
        assert verify_environment_key(result, target_fingerprint) is True

    def test_verify_from_dict(self, fingerprint_dict, target_fingerprint):
        result = generate_environment_key(target_fingerprint)
        assert verify_environment_key(result, fingerprint_dict) is True

    def test_verify_wrong_fingerprint(self, target_fingerprint):
        result = generate_environment_key(target_fingerprint)
        wrong_fp = EnvironmentFingerprint(
            hostname="WRONG",
            username="jsmith",
            cpu_count=8,
            volume_serial="A1B2C3D4",
            domain="CORP",
        )
        assert verify_environment_key(result, wrong_fp) is False

    def test_verify_wrong_strategy_raises(self):
        result = generate_static_key()
        with pytest.raises(KeyDerivationError, match="environment strategy"):
            verify_environment_key(result, {"hostname": "x", "username": "y",
                                             "cpu_count": 1, "volume_serial": 0,
                                             "domain": "z"})


# ══════════════════════════════════════════════════════════════════════════
# derive_xor_key
# ══════════════════════════════════════════════════════════════════════════

class TestDeriveXorKey:
    def test_correct_length(self):
        master = b"\x42" * 32
        for length in [8, 16, 32]:
            assert len(derive_xor_key(master, length)) == length

    def test_deterministic(self):
        master = b"\x42" * 32
        assert derive_xor_key(master) == derive_xor_key(master)

    def test_different_master_different_key(self):
        k1 = derive_xor_key(b"\x01" * 32)
        k2 = derive_xor_key(b"\x02" * 32)
        assert k1 != k2

    def test_different_from_master(self):
        """XOR key phải KHÁC master key."""
        master = b"\x42" * 32
        xor_key = derive_xor_key(master)
        # Không so sánh trực tiếp vì độ dài khác, nhưng phải không prefix của master
        assert xor_key[:16] != master[:16]

    def test_empty_master_raises(self):
        with pytest.raises(KeyDerivationError):
            derive_xor_key(b"")


# ══════════════════════════════════════════════════════════════════════════
# INTEGRATION — full M2 flow
# ══════════════════════════════════════════════════════════════════════════

class TestIntegration:
    def test_environment_key_matches_loader_derivation(self, target_fingerprint):
        """
        Mô phỏng: M2 sinh key → M3 loader derive lại từ secret + fingerprint.
        Phải khớp nhau.
        """
        # M2: sinh key với secret cố định
        secret = b"\x99" * 32
        result = generate_environment_key(
            target_fingerprint, secret=secret
        )

        # M3 loader mô phỏng: derive lại từ secret + fingerprint
        # (không cần Secret trong KeyResult — chỉ dùng để verify)
        loader_key = derive_environment_key(secret, target_fingerprint)

        assert loader_key == result.key

    def test_environment_key_fails_in_sandbox(self, target_fingerprint, fixed_secret):
        """
        Sandbox có fingerprint khác → derive key khác → decrypt fail.
        Đây là MỤC ĐÍCH của environment-keyed strategy.
        """
        # M2 sinh key cho target
        result = generate_environment_key(
            target_fingerprint, secret=fixed_secret
        )

        # Sandbox fingerprint (khác target)
        sandbox_fp = EnvironmentFingerprint(
            hostname="SANDBOX-VM",
            username="sandbox",
            cpu_count=2,
            volume_serial="00000000",
            domain="WORKGROUP",
        )

        # Loader chạy trong sandbox → derive key khác
        sandbox_key = derive_environment_key(fixed_secret, sandbox_fp)

        assert sandbox_key != result.key

    def test_static_key_embedded_works_anywhere(self):
        """Static key chạy ở đâu cũng được."""
        result = generate_static_key()
        # Loader đọc key trực tiếp → luôn decrypt được
        assert len(result.key) == 32

    def test_deterministic_key_m2_m3_match(self):
        """Verify M2 và M3 sẽ cùng sinh key từ cùng seed."""
        seed = 12345
        m2_result = generate_deterministic_key(seed)

        # M3 mô phỏng (C code sẽ dùng xoshiro256**(seed) same algorithm)
        m3_key = Xoshiro256(seed).next_bytes(32)
        assert m2_result.key == m3_key