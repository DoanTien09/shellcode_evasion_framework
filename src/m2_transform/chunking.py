"""
Chunking — split data thành nhiều chunk + per-chunk AES encrypt.

Mỗi chunk có:
- Key riêng     : HKDF(master_key, salt=IV, info="chunk-key-{index}")
- IV riêng      : 16 bytes random
- Ciphertext    : AES-CBC(chunk_data, chunk_key, IV)

Metadata được lưu để loader M3 (C) biết cách reassemble + decrypt.
"""

from __future__ import annotations

import os
import random
import secrets
from dataclasses import dataclass, field
from typing import Optional

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.common.exceptions import ChunkingError
from src.common.logger import get_m2_logger
from src.m2_transform.encoders import (
    AES_IV_LENGTH,
    AES_KEY_LENGTHS,
    aes_cbc_decrypt,
    aes_cbc_encrypt,
)


_log = get_m2_logger()


# ══════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════

STRATEGY_FIXED = "fixed"
STRATEGY_RANDOM = "random"

VALID_STRATEGIES = frozenset({STRATEGY_FIXED, STRATEGY_RANDOM})

DEFAULT_MIN_CHUNK_SIZE = 64
DEFAULT_MAX_CHUNK_SIZE = 512
DEFAULT_CHUNK_KEY_LENGTH = 32

# Info prefix cho HKDF — MUST match M3 loader C code
CHUNK_KEY_INFO_PREFIX = "chunk-key-"


# ══════════════════════════════════════════════════════════════════════════
# DATA CLASSES
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class EncryptedChunk:
    """
    Một chunk đã AES encrypt + metadata cần để decrypt.

    Attributes:
        data:           AES ciphertext.
        iv:             16-byte IV dùng khi encrypt chunk này.
        index:          Vị trí chunk (0-indexed).
        offset:         Offset của raw chunk trong XOR output (pre-AES).
        original_size:  Size của raw chunk (trước AES).
    """

    data: bytes
    iv: bytes
    index: int
    offset: int
    original_size: int

    @property
    def encrypted_size(self) -> int:
        return len(self.data)

    def to_dict(self) -> dict:
        """Serialize để log/report — hex cho bytes."""
        return {
            "data_hex": self.data.hex(),
            "iv_hex": self.iv.hex(),
            "index": self.index,
            "offset": self.offset,
            "original_size": self.original_size,
            "encrypted_size": self.encrypted_size,
        }


@dataclass
class ChunkMetadata:
    """
    Metadata tổng hợp của toàn bộ quá trình chunking.

    Dùng cho:
    - Loader M3 biết chunk boundary + size
    - IR field `payload.chunk_sizes`, `payload.chunk_offsets`
    - Debug/report

    Attributes:
        strategy:              "fixed" | "random"
        chunk_count:           Số chunks.
        chunk_sizes:           Size từng chunk trước AES.
        encrypted_sizes:       Size từng chunk sau AES.
        chunk_offsets:         Offset tích lũy của từng chunk.
        total_original_size:   Tổng size trước AES = size của XOR output.
        total_encrypted_size:  Tổng size sau AES (bao gồm padding).
        min_chunk_size:        Config min.
        max_chunk_size:        Config max.
        key_length:            Độ dài per-chunk key.
        seed:                  Seed dùng (None = random).
    """

    strategy: str
    chunk_count: int
    chunk_sizes: list[int]
    encrypted_sizes: list[int]
    chunk_offsets: list[int]
    total_original_size: int
    total_encrypted_size: int
    min_chunk_size: int
    max_chunk_size: int
    key_length: int
    seed: Optional[int] = None

    @property
    def avg_chunk_size(self) -> float:
        if self.chunk_count == 0:
            return 0.0
        return self.total_original_size / self.chunk_count

    @property
    def aes_padding_overhead(self) -> int:
        """Bytes thêm từ AES PKCS7 padding."""
        return self.total_encrypted_size - self.total_original_size

    def to_dict(self) -> dict:
        return {
            "strategy": self.strategy,
            "chunk_count": self.chunk_count,
            "chunk_sizes": self.chunk_sizes,
            "encrypted_sizes": self.encrypted_sizes,
            "chunk_offsets": self.chunk_offsets,
            "total_original_size": self.total_original_size,
            "total_encrypted_size": self.total_encrypted_size,
            "min_chunk_size": self.min_chunk_size,
            "max_chunk_size": self.max_chunk_size,
            "key_length": self.key_length,
            "seed": self.seed,
            "avg_chunk_size": round(self.avg_chunk_size, 2),
            "aes_padding_overhead": self.aes_padding_overhead,
        }


# ══════════════════════════════════════════════════════════════════════════
# SPLIT
# ══════════════════════════════════════════════════════════════════════════

def split_chunks(
    data: bytes,
    strategy: str = STRATEGY_RANDOM,
    *,
    min_size: int = DEFAULT_MIN_CHUNK_SIZE,
    max_size: int = DEFAULT_MAX_CHUNK_SIZE,
    chunk_size: Optional[int] = None,
    target_count: Optional[int] = None,
    seed: Optional[int] = None,
) -> list[bytes]:
    """
    Chia data thành các chunk (không encrypt).

    Args:
        data:          Bytes cần chia.
        strategy:      "fixed" | "random".
        min_size:      Kích thước tối thiểu mỗi chunk.
        max_size:      Kích thước tối đa (dùng cho random).
        chunk_size:    (fixed only) Kích thước cố định.
        target_count:  (fixed only) Số chunk mong muốn.
        seed:          Seed cho random — nếu None dùng SystemRandom.

    Returns:
        List các chunk bytes. Tổng size = len(data).

    Raises:
        ChunkingError: Config invalid.
    """
    if not data:
        return []

    _validate_split_params(
        strategy=strategy,
        min_size=min_size,
        max_size=max_size,
        chunk_size=chunk_size,
        target_count=target_count,
        data_size=len(data),
    )

    # Data nhỏ hơn min_size → 1 chunk
    if len(data) < min_size:
        _log.debug(
            "Data size %d < min_size %d → single chunk",
            len(data), min_size,
        )
        return [data]

    if strategy == STRATEGY_FIXED:
        return _split_fixed(data, chunk_size, target_count, max_size)

    return _split_random(data, min_size, max_size, seed)


def _split_fixed(
    data: bytes,
    chunk_size: Optional[int],
    target_count: Optional[int],
    max_size: int,
) -> list[bytes]:
    """Fixed-size split — mỗi chunk cùng size, chunk cuối có thể nhỏ hơn."""
    if target_count is not None:
        # Chia đều thành target_count chunks
        return _split_into_n(data, target_count)

    # chunk_size hoặc fallback max_size
    size = chunk_size or max_size
    if size >= len(data):
        return [data]

    chunks: list[bytes] = []
    for offset in range(0, len(data), size):
        chunks.append(data[offset : offset + size])
    return chunks


def _split_into_n(data: bytes, n: int) -> list[bytes]:
    """Chia data thành n chunks gần bằng nhau."""
    base = len(data) // n
    remainder = len(data) % n

    chunks: list[bytes] = []
    offset = 0
    for i in range(n):
        size = base + (1 if i < remainder else 0)
        chunks.append(data[offset : offset + size])
        offset += size
    return chunks


def _split_random(
    data: bytes,
    min_size: int,
    max_size: int,
    seed: Optional[int],
) -> list[bytes]:
    """Random-size split — mỗi chunk có size ngẫu nhiên trong [min, max]."""
    rng = random.Random(seed) if seed is not None else secrets.SystemRandom()

    chunks: list[bytes] = []
    remaining = len(data)
    offset = 0

    while remaining > 0:
        # Chunk cuối — lấy hết phần còn lại
        if remaining <= max_size:
            chunks.append(data[offset : offset + remaining])
            break

        # Đảm bảo còn đủ cho chunk cuối >= min_size
        upper = min(max_size, remaining - min_size)
        if upper < min_size:
            upper = remaining  # Fallback (không nên xảy ra vì remaining > max >= min)

        size = rng.randint(min_size, upper)
        chunks.append(data[offset : offset + size])
        offset += size
        remaining -= size

    return chunks


# ══════════════════════════════════════════════════════════════════════════
# PER-CHUNK KEY DERIVATION
# ══════════════════════════════════════════════════════════════════════════

def derive_chunk_key(
    master_key: bytes,
    chunk_index: int,
    iv: bytes,
    key_length: int = DEFAULT_CHUNK_KEY_LENGTH,
) -> bytes:
    """
    Derive per-chunk key từ master key + index + IV.

    Công thức (MUST match M3 loader C code):
        key = HKDF-SHA256(
            ikm    = master_key,
            salt   = iv,
            info   = "chunk-key-{chunk_index}",
            length = key_length,
        )

    Args:
        master_key:   Master key (thường 32 bytes).
        chunk_index:  Vị trí chunk.
        iv:           IV của chunk (16 bytes) — làm salt.
        key_length:   16/24/32 bytes.

    Returns:
        Derived key.

    Raises:
        ChunkingError: Master key rỗng, IV sai độ dài, hoặc key_length invalid.
    """
    if not master_key:
        raise ChunkingError("master_key must not be empty")
    if len(iv) != AES_IV_LENGTH:
        raise ChunkingError(
            f"iv must be {AES_IV_LENGTH} bytes, got {len(iv)}",
        )
    if key_length not in AES_KEY_LENGTHS:
        raise ChunkingError(
            f"key_length must be one of {sorted(AES_KEY_LENGTHS)}, "
            f"got {key_length}",
        )
    if chunk_index < 0:
        raise ChunkingError(f"chunk_index must be >= 0, got {chunk_index}")

    info = f"{CHUNK_KEY_INFO_PREFIX}{chunk_index}".encode("utf-8")

    try:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=key_length,
            salt=iv,
            info=info,
            backend=default_backend(),
        )
        return hkdf.derive(master_key)
    except Exception as e:
        raise ChunkingError(f"HKDF failed for chunk {chunk_index}: {e}") from e


# ══════════════════════════════════════════════════════════════════════════
# ENCRYPT / DECRYPT
# ══════════════════════════════════════════════════════════════════════════

def encrypt_chunks(
    data: bytes,
    master_key: bytes,
    *,
    strategy: str = STRATEGY_RANDOM,
    min_size: int = DEFAULT_MIN_CHUNK_SIZE,
    max_size: int = DEFAULT_MAX_CHUNK_SIZE,
    chunk_size: Optional[int] = None,
    target_count: Optional[int] = None,
    key_length: int = DEFAULT_CHUNK_KEY_LENGTH,
    seed: Optional[int] = None,
) -> tuple[list[EncryptedChunk], ChunkMetadata]:
    """
    High-level: split data → derive key per chunk → AES encrypt.

    Args:
        data:          Bytes cần chunk + encrypt (thường là XOR output).
        master_key:    Master key dùng derive per-chunk keys.
        strategy:      "fixed" | "random".
        min_size:      Chunk size min.
        max_size:      Chunk size max.
        chunk_size:    (fixed only).
        target_count:  (fixed only).
        key_length:    Per-chunk key length (16/24/32).
        seed:          Seed cho random split.

    Returns:
        Tuple (list[EncryptedChunk], ChunkMetadata). Thứ tự chunks = thứ tự
        trong data gốc.

    Raises:
        ChunkingError: Config invalid hoặc encryption fail.
    """
    if not master_key:
        raise ChunkingError("master_key must not be empty")
    if key_length not in AES_KEY_LENGTHS:
        raise ChunkingError(
            f"key_length must be one of {sorted(AES_KEY_LENGTHS)}, "
            f"got {key_length}",
        )

    # Split
    raw_chunks = split_chunks(
        data,
        strategy=strategy,
        min_size=min_size,
        max_size=max_size,
        chunk_size=chunk_size,
        target_count=target_count,
        seed=seed,
    )

    if not raw_chunks:
        return [], ChunkMetadata(
            strategy=strategy,
            chunk_count=0,
            chunk_sizes=[],
            encrypted_sizes=[],
            chunk_offsets=[],
            total_original_size=0,
            total_encrypted_size=0,
            min_chunk_size=min_size,
            max_chunk_size=max_size,
            key_length=key_length,
            seed=seed,
        )

    # Encrypt từng chunk
    encrypted: list[EncryptedChunk] = []
    offset = 0

    for i, raw_chunk in enumerate(raw_chunks):
        iv = os.urandom(AES_IV_LENGTH)
        chunk_key = derive_chunk_key(master_key, i, iv, key_length)

        try:
            ct, _ = aes_cbc_encrypt(raw_chunk, chunk_key, iv)
        except Exception as e:
            raise ChunkingError(
                f"AES encrypt failed for chunk {i} (size={len(raw_chunk)}): {e}"
            ) from e

        encrypted.append(
            EncryptedChunk(
                data=ct,
                iv=iv,
                index=i,
                offset=offset,
                original_size=len(raw_chunk),
            )
        )
        offset += len(raw_chunk)

    # Metadata
    metadata = ChunkMetadata(
        strategy=strategy,
        chunk_count=len(encrypted),
        chunk_sizes=[len(c) for c in raw_chunks],
        encrypted_sizes=[len(e.data) for e in encrypted],
        chunk_offsets=[e.offset for e in encrypted],
        total_original_size=sum(len(c) for c in raw_chunks),
        total_encrypted_size=sum(len(e.data) for e in encrypted),
        min_chunk_size=min_size,
        max_chunk_size=max_size,
        key_length=key_length,
        seed=seed,
    )

    _log.info(
        "Encrypted %d bytes into %d chunks (%s strategy): "
        "%d → %d bytes (AES overhead: %d)",
        len(data), metadata.chunk_count, strategy,
        metadata.total_original_size, metadata.total_encrypted_size,
        metadata.aes_padding_overhead,
    )

    return encrypted, metadata


def decrypt_chunks(
    chunks: list[EncryptedChunk],
    master_key: bytes,
    key_length: int = DEFAULT_CHUNK_KEY_LENGTH,
) -> bytes:
    """
    AES decrypt tất cả chunks + reassemble theo offset.

    Args:
        chunks:      List EncryptedChunk từ encrypt_chunks.
        master_key:  Master key đã dùng để encrypt.
        key_length:  Per-chunk key length.

    Returns:
        Data gốc (thường là XOR output trước khi chunk).

    Raises:
        ChunkingError: Decrypt fail hoặc metadata inconsistent.
    """
    if not chunks:
        return b""

    if not master_key:
        raise ChunkingError("master_key must not be empty")

    # Sort theo index để đảm bảo thứ tự đúng
    sorted_chunks = sorted(chunks, key=lambda c: c.index)

    result = bytearray()
    expected_offset = 0

    for chunk in sorted_chunks:
        # Verify offset liên tục
        if chunk.offset != expected_offset:
            raise ChunkingError(
                f"Offset mismatch at chunk {chunk.index}: "
                f"expected {expected_offset}, got {chunk.offset}",
            )

        chunk_key = derive_chunk_key(
            master_key, chunk.index, chunk.iv, key_length
        )

        try:
            decrypted = aes_cbc_decrypt(chunk.data, chunk_key, chunk.iv)
        except Exception as e:
            raise ChunkingError(
                f"AES decrypt failed for chunk {chunk.index}: {e}"
            ) from e

        if len(decrypted) != chunk.original_size:
            raise ChunkingError(
                f"Chunk {chunk.index} size mismatch: "
                f"expected {chunk.original_size}, got {len(decrypted)}",
            )

        result.extend(decrypted)
        expected_offset += chunk.original_size

    return bytes(result)


# ══════════════════════════════════════════════════════════════════════════
# VALIDATION
# ══════════════════════════════════════════════════════════════════════════

def _validate_split_params(
    *,
    strategy: str,
    min_size: int,
    max_size: int,
    chunk_size: Optional[int],
    target_count: Optional[int],
    data_size: int,
) -> None:
    """Validate params cho split_chunks — fail-fast."""
    if strategy not in VALID_STRATEGIES:
        raise ChunkingError(
            f"unknown strategy: {strategy!r}. "
            f"Valid: {sorted(VALID_STRATEGIES)}",
        )

    if min_size <= 0:
        raise ChunkingError(f"min_size must be > 0, got {min_size}")
    if max_size < min_size:
        raise ChunkingError(
            f"max_size ({max_size}) must be >= min_size ({min_size})",
        )

    if chunk_size is not None and target_count is not None:
        raise ChunkingError(
            "Cannot specify both chunk_size and target_count",
        )

    if chunk_size is not None and chunk_size <= 0:
        raise ChunkingError(f"chunk_size must be > 0, got {chunk_size}")

    if target_count is not None:
        if target_count < 1:
            raise ChunkingError(
                f"target_count must be >= 1, got {target_count}",
            )
        if target_count > data_size:
            raise ChunkingError(
                f"target_count ({target_count}) > data_size ({data_size})",
            )
        if target_count * min_size > data_size:
            raise ChunkingError(
                f"target_count × min_size ({target_count * min_size}) "
                f"> data_size ({data_size})",
            )


# ══════════════════════════════════════════════════════════════════════════
# EXPORTS
# ══════════════════════════════════════════════════════════════════════════

__all__ = [
    # Constants
    "STRATEGY_FIXED",
    "STRATEGY_RANDOM",
    "VALID_STRATEGIES",
    "DEFAULT_MIN_CHUNK_SIZE",
    "DEFAULT_MAX_CHUNK_SIZE",
    "DEFAULT_CHUNK_KEY_LENGTH",
    "CHUNK_KEY_INFO_PREFIX",
    # Data classes
    "EncryptedChunk",
    "ChunkMetadata",
    # Split
    "split_chunks",
    # Key derivation
    "derive_chunk_key",
    # Encrypt/decrypt
    "encrypt_chunks",
    "decrypt_chunks",
]