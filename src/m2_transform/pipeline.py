"""
Module 2 Pipeline — orchestrate toàn bộ transform flow.

Luồng:
    raw shellcode
      → generate_key → derive_xor_key
      → XOR rolling
      → chunking + per-chunk AES
      → null-byte escape (retry nếu cần)
      → entropy reduction (nếu cần)
      → IR object

Không có logic crypto mới — chỉ kết nối 5 file:
encoders, entropy, nullbyte, keys, chunking.
"""

from __future__ import annotations

import base64
import copy
from dataclasses import dataclass, field
from typing import Any, Optional

from src.common.entropy import shannon_entropy
from src.common.exceptions import (
    ChunkingError,
    ConfigValidationError,
    EntropyTooHighError,
    KeyDerivationError,
    NullByteError,
)
from src.common.ir import IRObject, ir_from_m2
from src.common.logger import get_m2_logger
from src.m2_transform.chunking import (
    DEFAULT_CHUNK_KEY_LENGTH,
    DEFAULT_MAX_CHUNK_SIZE,
    DEFAULT_MIN_CHUNK_SIZE,
    STRATEGY_FIXED,
    STRATEGY_RANDOM,
    ChunkMetadata,
    EncryptedChunk,
    encrypt_chunks,
)
from src.m2_transform.encoders import (
    ALGORITHM_AES_CBC,
    AES_IV_LENGTH,
    xor_rolling_encrypt,
)
from src.m2_transform.entropy import (
    DEFAULT_CRITICAL_THRESHOLD,
    DEFAULT_MAX_DECOY_RATIO,
    DEFAULT_WARN_THRESHOLD,
    interleave_decoys,
)
from src.m2_transform.keys import (
    DEFAULT_KEY_LENGTH,
    STRATEGY_DETERMINISTIC,
    STRATEGY_ENVIRONMENT,
    STRATEGY_STATIC,
    EnvironmentFingerprint,
    KeyResult,
    derive_xor_key,
    generate_key,
)
from src.m2_transform.nullbyte import (
    DEFAULT_MAX_OVERHEAD_RATIO,
    EscapedResult,
    escape_nulls,
    has_null_bytes,
)


_log = get_m2_logger()


# ══════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════

DEFAULT_XOR_KEY_LENGTH = 16
DEFAULT_MAX_RETRY_ATTEMPTS = 5


# ══════════════════════════════════════════════════════════════════════════
# DEFAULT CONFIG
# ══════════════════════════════════════════════════════════════════════════

def default_config() -> dict[str, Any]:
    """Config mặc định cho M2 pipeline."""
    return {
        "key_strategy": STRATEGY_STATIC,
        "key_length": DEFAULT_KEY_LENGTH,
        "fingerprint": None,
        "seed": None,

        "chunking": {
            "strategy": STRATEGY_RANDOM,
            "min_size": DEFAULT_MIN_CHUNK_SIZE,
            "max_size": DEFAULT_MAX_CHUNK_SIZE,
            "chunk_size": None,
            "target_count": None,
            "seed": None,
        },

        "null_byte": {
            "enabled": True,
            "max_overhead_ratio": DEFAULT_MAX_OVERHEAD_RATIO,
        },

        "entropy": {
            "enabled": True,
            "warn_threshold": DEFAULT_WARN_THRESHOLD,
            "critical_threshold": DEFAULT_CRITICAL_THRESHOLD,
            "max_decoy_ratio": DEFAULT_MAX_DECOY_RATIO,
        },

        "retry": {
            "on_nullbyte_fail": True,
            "max_attempts": DEFAULT_MAX_RETRY_ATTEMPTS,
        },
    }


# ══════════════════════════════════════════════════════════════════════════
# ENCODED RESULT (internal — không expose ra IR)
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class EncodedResult:
    """
    Kết quả encode nội bộ — đủ info để populate IR hoặc debug.

    Attributes:
        key_result:         Kết quả từ keys.generate_key.
        xor_key:            XOR key derive từ master.
        xor_output:         XOR output (trước chunk).
        encrypted_chunks:   List EncryptedChunk (AES output + IV).
        chunk_metadata:     Metadata từ chunking.
        combined_aes:       Concatenation của tất cả AES chunks.
        escaped:            Kết quả nullbyte.escape (None nếu không escape).
        final_blob:         Data cuối cùng (escaped + decoy).
        decoy_count:        Số decoy blocks đã chèn (0 nếu không).
        entropy_before:     Entropy của escaped trước khi interleave.
        entropy_after:      Entropy của final_blob.
        retry_attempts:     Số lần đã retry (0 = lần đầu).
    """

    key_result: KeyResult
    xor_key: bytes
    xor_output: bytes
    encrypted_chunks: list[EncryptedChunk]
    chunk_metadata: ChunkMetadata
    combined_aes: bytes
    escaped: Optional[EscapedResult]
    final_blob: bytes
    decoy_count: int
    entropy_before: float
    entropy_after: float
    retry_attempts: int = 0

    def to_dict(self) -> dict:
        """Summary để log."""
        return {
            "key_strategy": self.key_result.strategy,
            "xor_output_size": len(self.xor_output),
            "chunk_count": self.chunk_metadata.chunk_count,
            "combined_aes_size": len(self.combined_aes),
            "escaped": self.escaped is not None,
            "decoy_count": self.decoy_count,
            "final_blob_size": len(self.final_blob),
            "entropy_before": round(self.entropy_before, 3),
            "entropy_after": round(self.entropy_after, 3),
            "retry_attempts": self.retry_attempts,
        }


# ══════════════════════════════════════════════════════════════════════════
# PIPELINE
# ══════════════════════════════════════════════════════════════════════════

class M2Pipeline:
    """
    Module 2 pipeline — entry point.

    Usage:
        pipeline = M2Pipeline(config=default_config())
        ir = pipeline.process(ir_from_m1)

    Hoặc:
        ir = pipeline.process_bytes(raw_bytes, source_name="<test>")

    Config keys (xem default_config()):
        - key_strategy:  "static" | "environment" | "deterministic"
        - key_length:    16/24/32
        - fingerprint:   dict (cho environment)
        - seed:          int (cho deterministic)
        - chunking:      dict (strategy, min_size, max_size, ...)
        - null_byte:     dict (enabled, max_overhead_ratio)
        - entropy:       dict (enabled, thresholds)
        - retry:         dict (on_nullbyte_fail, max_attempts)
    """

    def __init__(self, config: Optional[dict[str, Any]] = None) -> None:
        self.config = _merge_config(config or {})
        _validate_config(self.config)
        _log.info(
            "M2Pipeline initialized (key=%s, chunk=%s)",
            self.config["key_strategy"],
            self.config["chunking"]["strategy"],
        )

    # ══════════════════════════════════════════════════════════════════════
    # PUBLIC API
    # ══════════════════════════════════════════════════════════════════════

    def process(self, ir: IRObject) -> IRObject:
        """
        Xử lý IR từ M1 → IR mới với payload + key_material đầy đủ.

        Args:
            ir: IRObject từ M1 (phải có raw_bytes + metadata.arch).

        Returns:
            IRObject mới với stage="m2" validated.

        Raises:
            ConfigValidationError: Config invalid.
            KeyDerivationError: Key generation fail.
            ChunkingError: Chunking fail.
            NullByteError: Escape fail sau tất cả retry.
            EntropyTooHighError: Không thể giảm entropy.
        """
        ir.validate(stage="m1")
        raw_bytes = ir.raw_bytes
        if raw_bytes is None:
            raise ConfigValidationError(
                "IR missing raw bytes — did M1 run correctly?",
                field="payload.raw_bytes_b64",
            )

        _log.info("M2 processing: %s", ir.summary())

        encoded = self._run_encode_with_retry(raw_bytes)

        return self._populate_ir(ir, encoded)

    def process_bytes(
        self, raw_bytes: bytes, source_name: str = "<bytes>"
    ) -> EncodedResult:
        """
        Xử lý trực tiếp bytes — dùng cho testing, không cần IR.

        Args:
            raw_bytes:  Shellcode bytes.
            source_name: Label cho log.

        Returns:
            EncodedResult — caller tự populate IR nếu cần.
        """
        if not raw_bytes:
            raise ConfigValidationError(
                "raw_bytes must not be empty",
                field="raw_bytes",
            )
        return self._run_encode_with_retry(raw_bytes)

    # ══════════════════════════════════════════════════════════════════════
    # ENCODE + RETRY
    # ══════════════════════════════════════════════════════════════════════

    def _run_encode_with_retry(self, raw_bytes: bytes) -> EncodedResult:
        """
        Chạy encode một lần. Nếu null-byte fail và retry enabled → thử lại
        (chỉ regenerate IV, giữ nguyên master_key).
        """
        max_attempts = (
            self.config["retry"]["max_attempts"]
            if self.config["retry"]["on_nullbyte_fail"]
            else 1
        )

        # Generate master key MỘT LẦN — không đổi khi retry
        key_result = self._generate_key()

        last_error: Optional[Exception] = None

        for attempt in range(max_attempts):
            try:
                return self._encode_once(raw_bytes, key_result, attempt)
            except NullByteError as e:
                last_error = e
                _log.warning(
                    "Null-byte escape failed (attempt %d/%d): %s",
                    attempt + 1, max_attempts, e,
                )
                continue

        _log.error(
            "All %d attempts failed — last error: %s",
            max_attempts, last_error,
        )
        raise last_error  # type: ignore[misc]

    def _generate_key(self) -> KeyResult:
        """Generate master key theo config."""
        cfg = self.config
        strategy = cfg["key_strategy"]

        fingerprint = cfg.get("fingerprint")
        if strategy == STRATEGY_ENVIRONMENT and isinstance(fingerprint, dict):
            fingerprint = EnvironmentFingerprint.from_dict(fingerprint)

        return generate_key(
            strategy=strategy,
            key_length=cfg["key_length"],
            fingerprint=fingerprint,
            seed=cfg.get("seed"),
        )

    # ══════════════════════════════════════════════════════════════════════
    # ENCODE ONCE
    # ══════════════════════════════════════════════════════════════════════

    def _encode_once(
        self,
        raw_bytes: bytes,
        key_result: KeyResult,
        attempt: int,
    ) -> EncodedResult:
        """Một lần encode đầy đủ: XOR → chunk → escape → interleave."""
        cfg = self.config

        # [1] XOR Rolling
        xor_key = derive_xor_key(key_result.key, DEFAULT_XOR_KEY_LENGTH)
        xor_output = xor_rolling_encrypt(raw_bytes, xor_key)
        _log.debug("XOR: %d → %d bytes", len(raw_bytes), len(xor_output))

        # [2] Chunking + per-chunk AES
        chunk_cfg = cfg["chunking"]
        encrypted_chunks, chunk_meta = encrypt_chunks(
            xor_output,
            key_result.key,
            strategy=chunk_cfg["strategy"],
            min_size=chunk_cfg["min_size"],
            max_size=chunk_cfg["max_size"],
            chunk_size=chunk_cfg.get("chunk_size"),
            target_count=chunk_cfg.get("target_count"),
            key_length=cfg["key_length"],
            seed=chunk_cfg.get("seed"),
        )

        # [3] Flatten thành combined stream
        combined_aes = b"".join(c.data for c in encrypted_chunks)
        _log.debug(
            "Chunked: %d chunks → %d bytes combined",
            len(encrypted_chunks), len(combined_aes),
        )

        # [4] Null-byte escape (nếu enabled + có null)
        null_cfg = cfg["null_byte"]
        escaped: Optional[EscapedResult] = None
        if null_cfg["enabled"] and has_null_bytes(combined_aes):
            escaped = escape_nulls(
                combined_aes,
                max_overhead_ratio=null_cfg["max_overhead_ratio"],
                context=f"combined_aes(attempt={attempt})",
            )
            stream_after_escape = escaped.data
        else:
            stream_after_escape = combined_aes

        # [5] Entropy interleave (nếu enabled + entropy cao)
        entropy_cfg = cfg["entropy"]
        entropy_before = shannon_entropy(stream_after_escape)
        decoy_count = 0

        if entropy_cfg["enabled"] and entropy_before > entropy_cfg["warn_threshold"]:
            try:
                reduced = interleave_decoys(
                    stream_after_escape,
                    target_entropy=entropy_cfg["warn_threshold"],
                    max_ratio=entropy_cfg["max_decoy_ratio"],
                )
                decoy_count = (
                    len(reduced) - len(stream_after_escape)
                ) // 16  # DECOY_BLOCK_SIZE
                final_blob = reduced
            except EntropyTooHighError:
                _log.warning(
                    "Entropy %.3f cannot be reduced within max_ratio %.2f "
                    "— using original stream",
                    entropy_before, entropy_cfg["max_decoy_ratio"],
                )
                final_blob = stream_after_escape
        else:
            final_blob = stream_after_escape

        entropy_after = shannon_entropy(final_blob)

        result = EncodedResult(
            key_result=key_result,
            xor_key=xor_key,
            xor_output=xor_output,
            encrypted_chunks=encrypted_chunks,
            chunk_metadata=chunk_meta,
            combined_aes=combined_aes,
            escaped=escaped,
            final_blob=final_blob,
            decoy_count=decoy_count,
            entropy_before=entropy_before,
            entropy_after=entropy_after,
            retry_attempts=attempt,
        )

        _log.info("M2 encode done: %s", result.to_dict())
        return result

    # ══════════════════════════════════════════════════════════════════════
    # POPULATE IR
    # ══════════════════════════════════════════════════════════════════════

    def _populate_ir(
        self, base_ir: IRObject, encoded: EncodedResult
    ) -> IRObject:
        """
        Populate IR với kết quả encode.

        Layout:
        - payload.encrypted_chunks   : list AES chunks (base64)
        - payload.chunk_sizes        : raw chunk sizes
        - payload.encrypted_sizes    : AES chunk sizes
        - payload.chunk_offsets      : offsets trong XOR output
        - payload.ivs_b64            : per-chunk IVs
        - payload.final_blob_b64     : combined escaped + decoy
        - payload.escape_byte        : int hoặc None
        - payload.decoy_count        : int
        - key_material.*             : master_key, xor_key, strategy, ...
        """
        ivs_b64 = [
            base64.b64encode(c.iv).decode("ascii")
            for c in encoded.encrypted_chunks
        ]

        # IV đầu tiên — backward compat với IR schema cũ (single iv field)
        first_iv = (
            encoded.encrypted_chunks[0].iv
            if encoded.encrypted_chunks
            else b"\x00" * AES_IV_LENGTH
        )

        extra_payload = {
            "encrypted_sizes": encoded.chunk_metadata.encrypted_sizes,
            "chunk_offsets": encoded.chunk_metadata.chunk_offsets,
            "ivs_b64": ivs_b64,
            "final_blob_b64": base64.b64encode(encoded.final_blob).decode("ascii"),
            "escape_byte": encoded.escaped.escape_byte if encoded.escaped else None,
            "decoy_count": encoded.decoy_count,
            "entropy_before": round(encoded.entropy_before, 4),
            "entropy_after": round(encoded.entropy_after, 4),
            "retry_attempts": encoded.retry_attempts,
        }

        extra_key_material = {
            "strategy": encoded.key_result.strategy,
            "xor_key_hex": encoded.xor_key.hex(),
            "xor_key_length": len(encoded.xor_key),
        }
        if encoded.key_result.secret is not None:
            extra_key_material["secret_hex"] = encoded.key_result.secret.hex()
        if encoded.key_result.fingerprint_hash is not None:
            extra_key_material["fingerprint_hash_hex"] = (
                encoded.key_result.fingerprint_hash.hex()
            )
        if encoded.key_result.seed is not None:
            extra_key_material["seed"] = encoded.key_result.seed

        ir = ir_from_m2(
            base_ir=base_ir,
            encrypted_chunks=[c.data for c in encoded.encrypted_chunks],
            algorithm=ALGORITHM_AES_CBC,
            master_key=encoded.key_result.key,
            iv=first_iv,
            chunk_sizes=encoded.chunk_metadata.chunk_sizes,
            extra_key_material=extra_key_material,
            extra_payload=extra_payload,
        )
        ir.validate(stage="m2")
        _log.info("M2 complete: %s", ir.summary())
        return ir


# ══════════════════════════════════════════════════════════════════════════
# CONFIG HELPERS
# ══════════════════════════════════════════════════════════════════════════

def _merge_config(user_config: dict[str, Any]) -> dict[str, Any]:
    """Deep merge user config vào default — user override default."""
    merged = copy.deepcopy(default_config())

    for key, value in user_config.items():
        if key in ("chunking", "null_byte", "entropy", "retry") and isinstance(
            value, dict
        ):
            merged[key].update(value)
        else:
            merged[key] = value

    return merged


def _validate_config(config: dict[str, Any]) -> None:
    """Validate config — fail-fast."""
    strategy = config["key_strategy"]
    valid_strategies = {
        STRATEGY_STATIC,
        STRATEGY_ENVIRONMENT,
        STRATEGY_DETERMINISTIC,
    }
    if strategy not in valid_strategies:
        raise ConfigValidationError(
            f"invalid key_strategy: {strategy!r}. "
            f"Valid: {sorted(valid_strategies)}",
            field="key_strategy",
            value=strategy,
        )

    if strategy == STRATEGY_ENVIRONMENT and config.get("fingerprint") is None:
        raise ConfigValidationError(
            "fingerprint required for environment strategy",
            field="fingerprint",
        )

    if strategy == STRATEGY_DETERMINISTIC and config.get("seed") is None:
        raise ConfigValidationError(
            "seed required for deterministic strategy",
            field="seed",
        )

    if config["key_length"] not in (16, 24, 32):
        raise ConfigValidationError(
            f"key_length must be 16/24/32, got {config['key_length']}",
            field="key_length",
            value=config["key_length"],
        )

    chunk_cfg = config["chunking"]
    if chunk_cfg["strategy"] not in (STRATEGY_FIXED, STRATEGY_RANDOM):
        raise ConfigValidationError(
            f"invalid chunking.strategy: {chunk_cfg['strategy']!r}",
            field="chunking.strategy",
            value=chunk_cfg["strategy"],
        )

    if config["retry"]["max_attempts"] < 1:
        raise ConfigValidationError(
            "retry.max_attempts must be >= 1",
            field="retry.max_attempts",
        )


# ══════════════════════════════════════════════════════════════════════════
# EXPORTS
# ══════════════════════════════════════════════════════════════════════════

__all__ = [
    "M2Pipeline",
    "EncodedResult",
    "default_config",
]