"""
Encoders for Module 2 — XOR Rolling và AES-CBC.

Cung cấp 2 thuật toán encode/decode + factory pattern để dispatch theo tên.
Đây là tầng đầu tiên của pipeline transform — file khác lo key gen, entropy,
null-byte escape, chunking.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from src.common.exceptions import EncodingError
from src.common.logger import get_m2_logger


_log = get_m2_logger()


# ══════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════

ALGORITHM_XOR = "XOR"
ALGORITHM_AES_CBC = "AES-CBC"

VALID_ALGORITHMS = frozenset({ALGORITHM_XOR, ALGORITHM_AES_CBC})

AES_KEY_LENGTHS = frozenset({16, 24, 32})
AES_IV_LENGTH = 16
AES_BLOCK_SIZE = 16

_ALGORITHM_ALIASES = {
    "XOR": ALGORITHM_XOR,
    "XOR-ROLLING": ALGORITHM_XOR,
    "XORROLLING": ALGORITHM_XOR,
    "XOR_ROLLING": ALGORITHM_XOR,
    "ROLLING-XOR": ALGORITHM_XOR,
    "AES": ALGORITHM_AES_CBC,
    "AES-CBC": ALGORITHM_AES_CBC,
    "AESCBC": ALGORITHM_AES_CBC,
    "AES_CBC": ALGORITHM_AES_CBC,
}


# ══════════════════════════════════════════════════════════════════════════
# RESULT DATACLASS
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class EncodedResult:
    """
    Kết quả sau khi encode — gói đủ thông tin để decode ngược lại.

    Attributes:
        ciphertext: Bytes đã mã hóa.
        algorithm:  Tên thuật toán đã dùng.
        key:        Key đã dùng (caller cần để decode).
        iv:         IV đã dùng (chỉ AES-CBC, XOR = None).
    """

    ciphertext: bytes
    algorithm: str
    key: bytes
    iv: Optional[bytes] = None

    @property
    def ciphertext_len(self) -> int:
        return len(self.ciphertext)

    def to_dict(self) -> dict:
        d = {
            "algorithm": self.algorithm,
            "ciphertext_len": len(self.ciphertext),
            "ciphertext_hex": self.ciphertext.hex(),
            "key_hex": self.key.hex(),
            "key_len": len(self.key),
        }
        if self.iv is not None:
            d["iv_hex"] = self.iv.hex()
        return d


# ══════════════════════════════════════════════════════════════════════════
# XOR ROLLING
# ══════════════════════════════════════════════════════════════════════════

def _position_mix(i: int) -> int:
    """
    Trộn 4 byte của counter i thành 1 byte position mix.

    XOR tất cả 4 byte của i (little-endian) → cycle = 2^32, đủ cho
    shellcode < 4GB. Trước đây dùng (i & 0xFF) chỉ cycle 256 → sinh
    pattern trùng sau 256 byte.

    Args:
        i: Vị trí byte (0-indexed).

    Returns:
        Byte 0-255.
    """
    i &= 0xFFFFFFFF  # Giới hạn 32-bit
    return (
        (i & 0xFF)
        ^ ((i >> 8) & 0xFF)
        ^ ((i >> 16) & 0xFF)
        ^ ((i >> 24) & 0xFF)
    )


def xor_rolling_encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    XOR Rolling encryption với feedback + 32-bit position counter.

    Công thức mỗi byte:
        mix           = _position_mix(i)             # Trộn 4 byte của i
        effective_key = key[i % key_len] ^ prev_cipher ^ mix
        cipher[i]     = plain[i] ^ effective_key

    Feedback (prev_cipher) phá repetition; position mix (4-byte) phá
    cycle ngắn → byte i phụ thuộc byte i-1 và vị trí i độc lập.

    Args:
        plaintext: Data cần encrypt.
        key:       Key bất kỳ độ dài >= 1.

    Returns:
        Ciphertext cùng độ dài plaintext.

    Raises:
        EncodingError: Key rỗng.
    """
    if not key:
        raise EncodingError(ALGORITHM_XOR, "key must not be empty")
    if not plaintext:
        return b""

    result = bytearray(len(plaintext))
    key_len = len(key)
    prev_cipher = key[0]

    for i, byte in enumerate(plaintext):
        key_byte = key[i % key_len]
        mix = _position_mix(i)
        effective_key = key_byte ^ prev_cipher ^ mix
        cipher_byte = byte ^ effective_key
        result[i] = cipher_byte
        prev_cipher = cipher_byte

    _log.debug(
        "XOR rolling encrypted: %d bytes (key_len=%d)",
        len(plaintext), key_len,
    )
    return bytes(result)


def xor_rolling_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """
    Decrypt XOR Rolling — phải dùng cùng key, cùng thứ tự.

    Args:
        ciphertext: Data đã encrypt.
        key:        Key đã dùng khi encrypt.

    Returns:
        Plaintext gốc.

    Raises:
        EncodingError: Key rỗng.
    """
    if not key:
        raise EncodingError(ALGORITHM_XOR, "key must not be empty")
    if not ciphertext:
        return b""

    result = bytearray(len(ciphertext))
    key_len = len(key)
    prev_cipher = key[0]

    for i, cipher_byte in enumerate(ciphertext):
        key_byte = key[i % key_len]
        mix = _position_mix(i)
        effective_key = key_byte ^ prev_cipher ^ mix
        plain_byte = cipher_byte ^ effective_key
        result[i] = plain_byte
        prev_cipher = cipher_byte

    return bytes(result)


# ══════════════════════════════════════════════════════════════════════════
# PKCS7 PADDING HELPERS
# ══════════════════════════════════════════════════════════════════════════

def _pkcs7_pad(data: bytes) -> bytes:
    """
    Thêm PKCS7 padding.

    Nếu len(data) = 16 → padding 16 byte đầy đủ (0x10 * 16).
    Nếu len(data) = 4  → padding 12 byte 0x0C.
    Nếu len(data) = 0  → padding 16 byte 0x10.
    """
    padder = sym_padding.PKCS7(AES_BLOCK_SIZE * 8).padder()
    return padder.update(data) + padder.finalize()


def _pkcs7_unpad(data: bytes) -> bytes:
    """Strip PKCS7 padding. Raise nếu padding invalid."""
    unpadder = sym_padding.PKCS7(AES_BLOCK_SIZE * 8).unpadder()
    return unpadder.update(data) + unpadder.finalize()


# ══════════════════════════════════════════════════════════════════════════
# AES-CBC
# ══════════════════════════════════════════════════════════════════════════

def aes_cbc_encrypt(
    plaintext: bytes,
    key: bytes,
    iv: Optional[bytes] = None,
) -> tuple[bytes, bytes]:
    """
    AES-CBC encryption với PKCS7 padding.

    Args:
        plaintext: Data cần encrypt (bất kỳ độ dài).
        key:       16/24/32 bytes (AES-128/192/256).
        iv:        16 bytes. Nếu None → sinh random (trả về kèm trong result).

    Returns:
        Tuple (ciphertext, iv_đã_dùng). Luôn trả IV để caller có thể decode.

    Raises:
        EncodingError: Key/IV sai độ dài hoặc lib fail.
    """
    _validate_aes_key(key)

    if iv is None:
        iv = os.urandom(AES_IV_LENGTH)
    _validate_aes_iv(iv)

    padded = _pkcs7_pad(plaintext)

    try:
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=default_backend(),
        )
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()
    except Exception as e:
        raise EncodingError(
            ALGORITHM_AES_CBC, f"encryption failed: {e}"
        ) from e

    _log.debug(
        "AES-CBC encrypted: %d → %d bytes (key_len=%d, padded=%d)",
        len(plaintext), len(ciphertext), len(key), len(padded),
    )
    return ciphertext, iv


def aes_cbc_decrypt(
    ciphertext: bytes,
    key: bytes,
    iv: bytes,
) -> bytes:
    """
    AES-CBC decryption + strip PKCS7 padding.

    Args:
        ciphertext: Data đã encrypt (length phải là bội số 16).
        key:        16/24/32 bytes.
        iv:         16 bytes (bắt buộc).

    Returns:
        Plaintext gốc (đã strip padding).

    Raises:
        EncodingError: Key/IV sai, CT không phải bội số 16, hoặc padding invalid.
    """
    _validate_aes_key(key)
    _validate_aes_iv(iv)

    if len(ciphertext) == 0 or len(ciphertext) % AES_BLOCK_SIZE != 0:
        raise EncodingError(
            ALGORITHM_AES_CBC,
            f"ciphertext length must be a positive multiple of "
            f"{AES_BLOCK_SIZE}, got {len(ciphertext)}",
        )

    try:
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=default_backend(),
        )
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
    except Exception as e:
        raise EncodingError(
            ALGORITHM_AES_CBC, f"decryption failed: {e}"
        ) from e

    try:
        return _pkcs7_unpad(padded)
    except Exception as e:
        raise EncodingError(
            ALGORITHM_AES_CBC,
            f"invalid padding (wrong key or IV?): {e}",
        ) from e


# ══════════════════════════════════════════════════════════════════════════
# FACTORY
# ══════════════════════════════════════════════════════════════════════════

def encode(
    plaintext: bytes,
    algorithm: str,
    key: bytes,
    iv: Optional[bytes] = None,
) -> EncodedResult:
    """
    Encode plaintext bằng thuật toán được chọn.

    Raises:
        EncodingError: Thuật toán không support hoặc key/iv sai.
    """
    algorithm = _normalize_algorithm(algorithm)

    if algorithm == ALGORITHM_XOR:
        return EncodedResult(
            ciphertext=xor_rolling_encrypt(plaintext, key),
            algorithm=algorithm,
            key=key,
            iv=None,
        )

    if algorithm == ALGORITHM_AES_CBC:
        ct, final_iv = aes_cbc_encrypt(plaintext, key, iv)
        return EncodedResult(
            ciphertext=ct,
            algorithm=algorithm,
            key=key,
            iv=final_iv,
        )

    raise EncodingError(algorithm, "unsupported")


def decode(
    ciphertext: bytes,
    algorithm: str,
    key: bytes,
    iv: Optional[bytes] = None,
) -> bytes:
    """
    Decode ciphertext bằng thuật toán tương ứng.

    Raises:
        EncodingError: Thuật toán không support hoặc thiếu IV.
    """
    algorithm = _normalize_algorithm(algorithm)

    if algorithm == ALGORITHM_XOR:
        return xor_rolling_decrypt(ciphertext, key)

    if algorithm == ALGORITHM_AES_CBC:
        if iv is None:
            raise EncodingError(
                ALGORITHM_AES_CBC, "iv is required for decryption"
            )
        return aes_cbc_decrypt(ciphertext, key, iv)

    raise EncodingError(algorithm, "unsupported")


def get_supported_algorithms() -> list[str]:
    return sorted(VALID_ALGORITHMS)


def is_valid_algorithm(algorithm: str) -> bool:
    try:
        _normalize_algorithm(algorithm)
        return True
    except EncodingError:
        return False


# ══════════════════════════════════════════════════════════════════════════
# INTERNAL
# ══════════════════════════════════════════════════════════════════════════

def _normalize_algorithm(algorithm: str) -> str:
    if not isinstance(algorithm, str):
        raise EncodingError(
            repr(algorithm), "algorithm must be a string"
        )
    normalized = algorithm.strip().upper().replace(" ", "-")
    canonical = _ALGORITHM_ALIASES.get(normalized)
    if canonical is None:
        raise EncodingError(
            algorithm,
            f"unsupported algorithm. Valid: {sorted(VALID_ALGORITHMS)}",
        )
    return canonical


def _validate_aes_key(key: bytes) -> None:
    if len(key) not in AES_KEY_LENGTHS:
        raise EncodingError(
            ALGORITHM_AES_CBC,
            f"key must be 16/24/32 bytes, got {len(key)}",
        )


def _validate_aes_iv(iv: bytes) -> None:
    if len(iv) != AES_IV_LENGTH:
        raise EncodingError(
            ALGORITHM_AES_CBC,
            f"iv must be {AES_IV_LENGTH} bytes, got {len(iv)}",
        )


__all__ = [
    "ALGORITHM_XOR",
    "ALGORITHM_AES_CBC",
    "VALID_ALGORITHMS",
    "AES_KEY_LENGTHS",
    "AES_IV_LENGTH",
    "AES_BLOCK_SIZE",
    "EncodedResult",
    "xor_rolling_encrypt",
    "xor_rolling_decrypt",
    "aes_cbc_encrypt",
    "aes_cbc_decrypt",
    "encode",
    "decode",
    "get_supported_algorithms",
    "is_valid_algorithm",
]