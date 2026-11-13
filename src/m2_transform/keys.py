"""
Key generation cho Module 2 — 3 strategies.

- STATIC:         CSPRNG (secrets.token_bytes) — default, mọi kịch bản.
- ENVIRONMENT:    HKDF(secret, salt=SHA256(fingerprint)) — target-specific.
- DETERMINISTIC:  xoshiro256**(seed) — cho testing, match M3 loader C code.
- RDTSC:          KHÔNG support ở M2 (runtime-only, dùng cho C2 session).

Key từ ENVIRONMENT có 2 phần:
- secret:      random 32 bytes, EMBED trong loader (obfuscated).
- fingerprint: derive từ runtime env của target.

Loader tính lại key = HKDF(secret, SHA256(fingerprint)) tại runtime.
Sandbox có fingerprint khác → derive sai → decrypt rác → crash.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.common.exceptions import KeyDerivationError
from src.common.logger import get_m2_logger


_log = get_m2_logger()


# ══════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════

STRATEGY_STATIC = "static"
STRATEGY_ENVIRONMENT = "environment"
STRATEGY_DETERMINISTIC = "deterministic"
STRATEGY_RDTSC = "rdtsc"

VALID_STRATEGIES = frozenset({
    STRATEGY_STATIC,
    STRATEGY_ENVIRONMENT,
    STRATEGY_DETERMINISTIC,
})

DEFAULT_KEY_LENGTH = 32
VALID_KEY_LENGTHS = frozenset({16, 24, 32})

DEFAULT_SECRET_LENGTH = 32

# HKDF domain separation
HKDF_INFO_SHELLCODE = b"shellcode-key-v1"
HKDF_INFO_XOR = b"xor-key-v1"

# Fingerprint format — MUST match M3 loader C code
FINGERPRINT_FORMAT = "{hostname}|{username}|{cpu_count}|{volume_serial}|{domain}"


# ══════════════════════════════════════════════════════════════════════════
# ENVIRONMENT FINGERPRINT
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class EnvironmentFingerprint:
    """
    Fingerprint của target environment.

    Fields:
        hostname:      Tên máy.
        username:      Tên user đang login.
        cpu_count:     Số CPU core.
        volume_serial: 8-char hex string (Windows volume serial).
        domain:        Domain hoặc workgroup.

    Format khi serialize (MUST match M3 C code):
        hostname|username|cpu_count|volume_serial|domain
    """

    hostname: str
    username: str
    cpu_count: int
    volume_serial: str  # 8-char hex, uppercase
    domain: str

    @classmethod
    def from_local_host(cls) -> "EnvironmentFingerprint":
        """
        Auto-detect từ máy hiện tại (best effort).

        Trên Windows: dùng GetComputerNameW, GetUserNameW, GetVolumeInformationW.
        Trên Linux:   dùng socket.gethostname, getpass.getuser, fallback cho serial.

        CẢNH BÁO: trên Linux, volume_serial không có equivalent → dùng "00000000".
        Chỉ dùng method này cho test; production nên provide fingerprint manually.
        """
        import socket
        import getpass

        # Hostname — universal
        try:
            hostname = socket.gethostname() or "unknown"
        except Exception:
            hostname = "unknown"

        # Username — universal
        try:
            username = getpass.getuser() or "unknown"
        except Exception:
            username = "unknown"

        # CPU count — universal
        cpu_count = os.cpu_count() or 0

        # Volume serial — Windows only
        volume_serial = "00000000"
        if os.name == "nt":
            try:
                import ctypes
                kernel32 = ctypes.windll.kernel32
                serial = ctypes.c_ulong(0)
                # GetVolumeInformationW("C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0)
                result = kernel32.GetVolumeInformationW(
                    "C:\\", None, 0,
                    ctypes.byref(serial), None, None, None, 0,
                )
                if result:
                    volume_serial = f"{serial.value:08X}"
            except Exception:
                pass

        # Domain — Windows: USERDOMAIN, Linux: USER
        domain = (
            os.environ.get("USERDOMAIN")
            or os.environ.get("USER")
            or "unknown"
        )

        return cls(
            hostname=hostname,
            username=username,
            cpu_count=cpu_count,
            volume_serial=volume_serial.upper(),
            domain=domain,
        )

    def to_string(self) -> str:
        """Format thành string — MUST match M3 C code."""
        return FINGERPRINT_FORMAT.format(
            hostname=self.hostname,
            username=self.username,
            cpu_count=self.cpu_count,
            volume_serial=self.volume_serial,
            domain=self.domain,
        )

    def to_bytes(self) -> bytes:
        """SHA-256 hash của fingerprint string — dùng làm HKDF salt."""
        return hashlib.sha256(self.to_string().encode("utf-8")).digest()

    def to_dict(self) -> dict:
        return {
            "hostname": self.hostname,
            "username": self.username,
            "cpu_count": self.cpu_count,
            "volume_serial": self.volume_serial,
            "domain": self.domain,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "EnvironmentFingerprint":
        """Tạo từ dict — accept cả int và str cho volume_serial."""
        vs = data["volume_serial"]
        if isinstance(vs, int):
            vs = f"{vs:08X}"
        elif isinstance(vs, str):
            vs = vs.upper().lstrip("0x").lstrip("0X").zfill(8)
        else:
            raise KeyDerivationError(
                STRATEGY_ENVIRONMENT,
                f"volume_serial must be int or str, got {type(vs).__name__}",
            )

        return cls(
            hostname=str(data["hostname"]),
            username=str(data["username"]),
            cpu_count=int(data["cpu_count"]),
            volume_serial=vs,
            domain=str(data["domain"]),
        )


# ══════════════════════════════════════════════════════════════════════════
# XOSHIRO256** PRNG — match M3 loader C code
# ══════════════════════════════════════════════════════════════════════════

class Xoshiro256:
    """
    Pure Python xoshiro256** PRNG.

    Reference: https://prng.di.unimi.it/xoshiro256starstar.c

    Dùng cho DETERMINISTIC strategy — key được sinh từ seed phải match
    CHÍNH XÁC với key mà M3 loader (C code) sinh từ cùng seed.

    Không dùng cho security — chỉ cho reproducibility.
    """

    _MASK64 = 0xFFFFFFFFFFFFFFFF

    def __init__(self, seed: int) -> None:
        """
        Initialize từ integer seed (dùng SplitMix64 để expand).

        Args:
            seed: Số nguyên bất kỳ (âm hoặc dương).
        """
        self.state = self._splitmix64_init(seed & self._MASK64)

    @classmethod
    def from_state(cls, state: list[int]) -> "Xoshiro256":
        """
        Khởi tạo từ raw 4-element state — dùng cho reference test.

        Args:
            state: List 4 số 64-bit.
        """
        if len(state) != 4:
            raise ValueError(f"state must have 4 elements, got {len(state)}")
        inst = cls.__new__(cls)
        inst.state = [s & cls._MASK64 for s in state]
        return inst

    @classmethod
    def _splitmix64_init(cls, seed: int) -> list[int]:
        """SplitMix64 expansion cho initialization."""
        state = []
        z = seed
        for _ in range(4):
            z = (z + 0x9E3779B97F4A7C15) & cls._MASK64
            z2 = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & cls._MASK64
            z2 = ((z2 ^ (z2 >> 27)) * 0x94D049BB133111EB) & cls._MASK64
            z2 = z2 ^ (z2 >> 31)
            state.append(z2 & cls._MASK64)
        return state

    @staticmethod
    def _rotl(x: int, k: int) -> int:
        """Rotate left 64-bit."""
        return ((x << k) | (x >> (64 - k))) & Xoshiro256._MASK64

    def next_u64(self) -> int:
        """Sinh số 64-bit tiếp theo."""
        s = self.state
        result = (self._rotl((s[1] * 5) & self._MASK64, 7) * 9) & self._MASK64
        t = (s[1] << 17) & self._MASK64

        s[2] ^= s[0]
        s[3] ^= s[1]
        s[1] ^= s[2]
        s[0] ^= s[3]
        s[2] ^= t
        s[3] = self._rotl(s[3], 45)

        return result

    def next_bytes(self, n: int) -> bytes:
        """
        Sinh n bytes ngẫu nhiên (little-endian từ mỗi u64).

        Args:
            n: Số bytes cần sinh.

        Returns:
            Bytes dài n.
        """
        if n < 0:
            raise ValueError(f"n must be >= 0, got {n}")

        result = bytearray()
        while len(result) < n:
            result.extend(self.next_u64().to_bytes(8, "little"))
        return bytes(result[:n])


# ══════════════════════════════════════════════════════════════════════════
# KEY RESULT
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class KeyResult:
    """
    Kết quả generate_key — đủ thông tin để loader tái tạo key.

    Attributes:
        key:              Final key (dùng để encrypt/decrypt).
        strategy:         Strategy đã dùng.
        key_length:       Độ dài key.
        secret:           Secret (env-keyed) — embed vào loader.
        fingerprint_hash: SHA256 hash của fingerprint (env-keyed).
        seed:             Seed (deterministic) — cho reproducibility test.
        description:      Human-readable description.
    """

    key: bytes
    strategy: str
    key_length: int
    secret: Optional[bytes] = None
    fingerprint_hash: Optional[bytes] = None
    seed: Optional[int] = None
    description: str = ""

    def to_dict(self) -> dict:
        d = {
            "strategy": self.strategy,
            "key_length": self.key_length,
            "key_hex": self.key.hex(),
            "description": self.description,
        }
        if self.secret is not None:
            d["secret_hex"] = self.secret.hex()
        if self.fingerprint_hash is not None:
            d["fingerprint_hash_hex"] = self.fingerprint_hash.hex()
        if self.seed is not None:
            d["seed"] = self.seed
        return d


# ══════════════════════════════════════════════════════════════════════════
# CORE DERIVATION
# ══════════════════════════════════════════════════════════════════════════

def derive_environment_key(
    secret: bytes,
    fingerprint: EnvironmentFingerprint,
    key_length: int = DEFAULT_KEY_LENGTH,
    info: bytes = HKDF_INFO_SHELLCODE,
) -> bytes:
    """
    Derive key từ secret + fingerprint qua HKDF-SHA256.

    Đây là CORE function — M2 (Python) và M3 (loader C) phải match:
        salt = SHA256(fingerprint_string)
        prk  = HMAC-SHA256(salt, secret)
        key  = HKDF-Expand(prk, info, key_length)

    Args:
        secret:      Master secret (random, embed loader).
        fingerprint: Environment fingerprint (derive runtime).
        key_length:  Độ dài key cần.
        info:        HKDF info string (domain separation).

    Returns:
        Derived key.
    """
    if not secret:
        raise KeyDerivationError(
            STRATEGY_ENVIRONMENT, "secret must not be empty"
        )
    _validate_key_length(key_length)

    salt = fingerprint.to_bytes()

    try:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=key_length,
            salt=salt,
            info=info,
            backend=default_backend(),
        )
        return hkdf.derive(secret)
    except Exception as e:
        raise KeyDerivationError(
            STRATEGY_ENVIRONMENT, f"HKDF failed: {e}"
        ) from e


# ══════════════════════════════════════════════════════════════════════════
# STRATEGY: STATIC
# ══════════════════════════════════════════════════════════════════════════

def generate_static_key(
    key_length: int = DEFAULT_KEY_LENGTH,
) -> KeyResult:
    """
    Sinh random key bằng CSPRNG.

    Key EMBED vào loader. Loader đọc trực tiếp, decrypt shellcode.

    Ưu:  Đơn giản, luôn hoạt động, không phụ thuộc environment.
    Nhược: Sandbox có thể extract key từ loader binary (qua RE).

    Args:
        key_length: 16/24/32 bytes.

    Returns:
        KeyResult với strategy="static".
    """
    _validate_key_length(key_length)

    key = secrets.token_bytes(key_length)

    _log.debug("Generated static key: %d bytes", key_length)

    return KeyResult(
        key=key,
        strategy=STRATEGY_STATIC,
        key_length=key_length,
        description=f"Static CSPRNG key ({key_length} bytes)",
    )


# ══════════════════════════════════════════════════════════════════════════
# STRATEGY: ENVIRONMENT
# ══════════════════════════════════════════════════════════════════════════

def generate_environment_key(
    fingerprint: EnvironmentFingerprint | dict,
    key_length: int = DEFAULT_KEY_LENGTH,
    *,
    secret: Optional[bytes] = None,
) -> KeyResult:
    """
    Sinh key derive từ environment fingerprint.

    Key KHÔNG embed trực tiếp. Loader có 2 thứ:
    - secret (embedded, obfuscated)
    - code để derive fingerprint runtime

    Tại runtime, loader:
        fingerprint = compute_from_local_env()
        salt = SHA256(fingerprint.to_string())
        key = HKDF(secret, salt, info)

    Nếu chạy trong sandbox (fingerprint khác) → key khác → decrypt rác.

    Args:
        fingerprint: Target fingerprint (dict hoặc dataclass).
        key_length:  16/24/32 bytes.
        secret:      Secret bytes (auto-gen 32 bytes nếu None).

    Returns:
        KeyResult với strategy="environment".
    """
    if isinstance(fingerprint, dict):
        fingerprint = EnvironmentFingerprint.from_dict(fingerprint)

    _validate_key_length(key_length)

    if secret is None:
        secret = secrets.token_bytes(DEFAULT_SECRET_LENGTH)
    elif not secret:
        raise KeyDerivationError(
            STRATEGY_ENVIRONMENT, "secret must not be empty"
        )

    key = derive_environment_key(secret, fingerprint, key_length)

    _log.debug(
        "Generated environment key: %d bytes (target=%s@%s)",
        key_length, fingerprint.hostname, fingerprint.domain,
    )

    return KeyResult(
        key=key,
        strategy=STRATEGY_ENVIRONMENT,
        key_length=key_length,
        secret=secret,
        fingerprint_hash=fingerprint.to_bytes(),
        description=(
            f"Environment-keyed "
            f"({fingerprint.hostname}@{fingerprint.domain}, "
            f"{fingerprint.username})"
        ),
    )


# ══════════════════════════════════════════════════════════════════════════
# STRATEGY: DETERMINISTIC (testing only)
# ══════════════════════════════════════════════════════════════════════════

def generate_deterministic_key(
    seed: int,
    key_length: int = DEFAULT_KEY_LENGTH,
) -> KeyResult:
    """
    Sinh key deterministic từ seed — CHỈ DÙNG CHO TESTING.

    Dùng xoshiro256**(seed) → match CHÍNH XÁC với M3 loader C code.
    Cùng seed → cùng key → có thể verify M2 và M3 khớp nhau.

    KHÔNG dùng cho production (key có thể đoán được từ seed).

    Args:
        seed:       Integer seed.
        key_length: 16/24/32 bytes.

    Returns:
        KeyResult với strategy="deterministic".
    """
    _validate_key_length(key_length)

    if not isinstance(seed, int):
        raise KeyDerivationError(
            STRATEGY_DETERMINISTIC,
            f"seed must be int, got {type(seed).__name__}",
        )

    prng = Xoshiro256(seed)
    key = prng.next_bytes(key_length)

    _log.debug(
        "Generated deterministic key: %d bytes (seed=%d)",
        key_length, seed,
    )

    return KeyResult(
        key=key,
        strategy=STRATEGY_DETERMINISTIC,
        key_length=key_length,
        seed=seed,
        description=f"Deterministic xoshiro256**(seed={seed})",
    )


# ══════════════════════════════════════════════════════════════════════════
# FACTORY
# ══════════════════════════════════════════════════════════════════════════

def generate_key(
    strategy: str = STRATEGY_STATIC,
    key_length: int = DEFAULT_KEY_LENGTH,
    *,
    fingerprint: Optional[EnvironmentFingerprint | dict] = None,
    secret: Optional[bytes] = None,
    seed: Optional[int] = None,
) -> KeyResult:
    """
    Main entry point — dispatch theo strategy.

    Args:
        strategy:    "static" | "environment" | "deterministic" | "rdtsc"
        key_length:  16/24/32 bytes.
        fingerprint: Required cho "environment".
        secret:      Optional cho "environment".
        seed:        Required cho "deterministic".

    Returns:
        KeyResult.

    Raises:
        KeyDerivationError: Strategy invalid, thiếu param, hoặc RDTSC (không support).
    """
    strategy = strategy.strip().lower()

    if strategy == STRATEGY_RDTSC:
        raise KeyDerivationError(
            STRATEGY_RDTSC,
            "RDTSC strategy is runtime-only (M3 loader). "
            "M2 does not generate RDTSC keys — use static or environment.",
        )

    if strategy == STRATEGY_STATIC:
        return generate_static_key(key_length)

    if strategy == STRATEGY_ENVIRONMENT:
        if fingerprint is None:
            raise KeyDerivationError(
                STRATEGY_ENVIRONMENT,
                "fingerprint is required for environment strategy",
            )
        return generate_environment_key(fingerprint, key_length, secret=secret)

    if strategy == STRATEGY_DETERMINISTIC:
        if seed is None:
            raise KeyDerivationError(
                STRATEGY_DETERMINISTIC,
                "seed is required for deterministic strategy",
            )
        return generate_deterministic_key(seed, key_length)

    raise KeyDerivationError(
        strategy,
        f"unknown strategy. Valid: {sorted(VALID_STRATEGIES)}",
    )


# ══════════════════════════════════════════════════════════════════════════
# VERIFICATION
# ══════════════════════════════════════════════════════════════════════════

def verify_environment_key(
    key_result: KeyResult,
    fingerprint: EnvironmentFingerprint | dict,
) -> bool:
    """
    Verify lại key env từ secret + fingerprint — dùng cho testing.

    Mô phỏng bước loader sẽ làm tại runtime:
        key = HKDF(secret, salt=SHA256(fingerprint))

    Args:
        key_result:  KeyResult từ generate_environment_key.
        fingerprint: Fingerprint dùng để verify.

    Returns:
        True nếu key match.

    Raises:
        KeyDerivationError: key_result không phải environment strategy.
    """
    if key_result.strategy != STRATEGY_ENVIRONMENT:
        raise KeyDerivationError(
            key_result.strategy,
            "verify_environment_key only works with environment strategy",
        )
    if key_result.secret is None:
        raise KeyDerivationError(
            STRATEGY_ENVIRONMENT,
            "KeyResult has no secret — cannot verify",
        )

    if isinstance(fingerprint, dict):
        fingerprint = EnvironmentFingerprint.from_dict(fingerprint)

    derived = derive_environment_key(
        key_result.secret, fingerprint, key_result.key_length
    )
    return derived == key_result.key


# ══════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════

def derive_xor_key(master_key: bytes, length: int = 16) -> bytes:
    """
    Derive XOR key từ master key qua HKDF.

    XOR layer không cần key độc lập — derive từ master để tránh phải
    sinh thêm key riêng. Đây là domain separation.

    Args:
        master_key: Key gốc.
        length:     Độ dài XOR key (default 16).

    Returns:
        XOR key bytes.
    """
    if not master_key:
        raise KeyDerivationError("xor", "master_key must not be empty")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=HKDF_INFO_XOR,
        backend=default_backend(),
    )
    return hkdf.derive(master_key)


def _validate_key_length(key_length: int) -> None:
    """Validate độ dài key — 16/24/32."""
    if key_length not in VALID_KEY_LENGTHS:
        raise KeyDerivationError(
            "validation",
            f"key_length must be one of {sorted(VALID_KEY_LENGTHS)}, "
            f"got {key_length}",
        )


# ══════════════════════════════════════════════════════════════════════════
# EXPORTS
# ══════════════════════════════════════════════════════════════════════════

__all__ = [
    # Constants
    "STRATEGY_STATIC",
    "STRATEGY_ENVIRONMENT",
    "STRATEGY_DETERMINISTIC",
    "STRATEGY_RDTSC",
    "VALID_STRATEGIES",
    "DEFAULT_KEY_LENGTH",
    "VALID_KEY_LENGTHS",
    "HKDF_INFO_SHELLCODE",
    "HKDF_INFO_XOR",
    "FINGERPRINT_FORMAT",
    # Dataclasses
    "EnvironmentFingerprint",
    "KeyResult",
    # PRNG
    "Xoshiro256",
    # Core derivation
    "derive_environment_key",
    "derive_xor_key",
    # Per-strategy
    "generate_static_key",
    "generate_environment_key",
    "generate_deterministic_key",
    # Factory
    "generate_key",
    # Verification
    "verify_environment_key",
]