"""
Module 1 orchestration — Template Engine.

Nhận raw shellcode từ file → parse → detect arch → build IR.
Đây là entry point của toàn pipeline.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.common.entropy import shannon_entropy
from src.common.exceptions import (
    ConfigValidationError,
    InvalidInputError,
)
from src.common.ir import IRObject, ir_from_m1
from src.common.logger import get_m1_logger
from src.m1_template.arch import (
    ARCH_UNKNOWN,
    detect_architecture,
    get_architecture_details,
    is_valid_architecture,
)
from src.m1_template.parser import parse_shellcode


_log = get_m1_logger()


# ══════════════════════════════════════════════════════════════════════════
# CONFIG DEFAULTS
# ══════════════════════════════════════════════════════════════════════════

_DEFAULT_CONFIG: dict[str, Any] = {
    "architecture": "auto",       # "auto" | "x64" | "x86"
    "input_format": "auto",       # Parser format hint
    "source": "unknown",          # "msfvenom" | "cobalt_strike" | "manual" | "unknown"
    "injection_technique": "create_thread",
    "template_id": None,          # Nếu None → auto-generate từ arch + injection
}

_VALID_ARCHITECTURES = frozenset({"auto", "x64", "x86"})
_VALID_INJECTION_TECHNIQUES = frozenset({"create_thread", "apc_injection"})


# ══════════════════════════════════════════════════════════════════════════
# M1 ENGINE
# ══════════════════════════════════════════════════════════════════════════

class M1Engine:
    """
    Template Engine — cửa vào của pipeline.

    Trách nhiệm:
    - Parse shellcode từ file (3 format).
    - Detect architecture x86/x64.
    - Tính baseline metadata (entropy, null byte positions).
    - Build IR object sẵn sàng cho M2.

    Usage:
        engine = M1Engine(config={...})
        ir = engine.process("path/to/shell.bin")
        ir.validate(stage="m1")
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        """
        Khởi tạo engine với config.

        Args:
            config: Config dict. Field thiếu sẽ dùng default.

        Raises:
            ConfigValidationError: Nếu config có field sai.
        """
        self.config = {**_DEFAULT_CONFIG, **(config or {})}
        self._validate_config()
        _log.info(
            "M1Engine initialized (arch=%s, injection=%s)",
            self.config["architecture"],
            self.config["injection_technique"],
        )

    # ══════════════════════════════════════════════════════════════════════
    # PUBLIC API
    # ══════════════════════════════════════════════════════════════════════

    def process(self, input_path: str | Path) -> IRObject:
        """
        Xử lý shellcode từ file → IR object.

        Args:
            input_path: Đường dẫn file shellcode.

        Returns:
            IRObject đã validate stage="m1".

        Raises:
            InvalidInputError: File không tồn tại, rỗng, hoặc parse fail.
            ConfigValidationError: Arch config mâu thuẫn với detected arch.
        """
        input_path = Path(input_path)
        _log.info("M1 processing: %s", input_path.name)

        # ─── Bước 1: Parse file ──────────────────────────────────────────
        raw_bytes = parse_shellcode(
            input_path,
            format=self.config["input_format"],
        )

        if not raw_bytes:
            raise InvalidInputError(
                str(input_path), "parser returned empty bytes"
            )

        _log.debug("Parsed %d bytes", len(raw_bytes))

        # ─── Bước 2: Detect architecture ─────────────────────────────────
        arch_details = get_architecture_details(raw_bytes)
        detected_arch = arch_details["arch"]
        _log.info(
            "Detected arch=%s (confidence=%s, indicator=%s)",
            detected_arch,
            arch_details["confidence"],
            arch_details["indicator"],
        )

        # ─── Bước 3: Apply config constraint ─────────────────────────────
        final_arch = self._resolve_architecture(detected_arch)

        # ─── Bước 4: Calculate metadata ──────────────────────────────────
        baseline_entropy = shannon_entropy(raw_bytes)
        null_positions = [i for i, b in enumerate(raw_bytes) if b == 0x00]

        _log.info(
            "Metadata: entropy=%.3f, null_bytes=%d",
            baseline_entropy,
            len(null_positions),
        )

        # ─── Bước 5: Build IR ────────────────────────────────────────────
        ir = ir_from_m1(
            arch=final_arch,
            raw_bytes=raw_bytes,
            source=self.config["source"],
            template_id=self._resolve_template_id(final_arch),
            extra_metadata={
                "baseline_entropy": round(baseline_entropy, 4),
                "null_byte_positions": null_positions,
                "arch_confidence": arch_details["confidence"],
                "arch_indicator": arch_details["indicator"],
                "original_filename": input_path.name,
            },
        )
        ir.validate(stage="m1")

        _log.info("M1 complete: %s", ir.summary())
        return ir

    def process_bytes(self, raw_bytes: bytes, source_name: str = "<bytes>") -> IRObject:
        """
        Xử lý trực tiếp bytes (dùng cho testing — không cần file).

        Args:
            raw_bytes: Shellcode bytes.
            source_name: Tên để ghi vào metadata.

        Returns:
            IRObject đã validate stage="m1".
        """
        if not raw_bytes:
            raise InvalidInputError(source_name, "empty bytes")

        arch_details = get_architecture_details(raw_bytes)
        final_arch = self._resolve_architecture(arch_details["arch"])
        baseline_entropy = shannon_entropy(raw_bytes)
        null_positions = [i for i, b in enumerate(raw_bytes) if b == 0x00]

        ir = ir_from_m1(
            arch=final_arch,
            raw_bytes=raw_bytes,
            source=self.config["source"],
            template_id=self._resolve_template_id(final_arch),
            extra_metadata={
                "baseline_entropy": round(baseline_entropy, 4),
                "null_byte_positions": null_positions,
                "arch_confidence": arch_details["confidence"],
                "arch_indicator": arch_details["indicator"],
                "original_filename": source_name,
            },
        )
        ir.validate(stage="m1")
        return ir

    # ══════════════════════════════════════════════════════════════════════
    # INTERNAL
    # ══════════════════════════════════════════════════════════════════════

    def _validate_config(self) -> None:
        arch = self.config["architecture"]
        if arch not in _VALID_ARCHITECTURES:
            raise ConfigValidationError(
                f"invalid architecture: {arch!r}. "
                f"Valid: {sorted(_VALID_ARCHITECTURES)}",
                field="architecture",
                value=arch,
            )

        injection = self.config["injection_technique"]
        if injection not in _VALID_INJECTION_TECHNIQUES:
            raise ConfigValidationError(
                f"invalid injection_technique: {injection!r}. "
                f"Valid: {sorted(_VALID_INJECTION_TECHNIQUES)}",
                field="injection_technique",
                value=injection,
            )

    def _resolve_architecture(self, detected_arch: str) -> str:
        """
        Hợp nhất detected_arch với config constraint.

        Rules:
        - Config="auto" → dùng detected_arch nguyên bản.
        - Config="x64"/"x86" và detected khớp → OK.
        - Config="x64"/"x86" và detected="unknown" → dùng config.
        - Config="x64"/"x86" và detected mâu thuẫn → raise.
        - x64_beacon coi như x64 nếu config="x64".
        """
        forced = self.config["architecture"]

        if forced == "auto":
            return detected_arch

        # Normalize beacon → x64 để so sánh
        normalized_detected = (
            "x64" if detected_arch == "x64_beacon" else detected_arch
        )

        if normalized_detected == "unknown":
            _log.warning(
                "Detection returned 'unknown' — using config arch=%s",
                forced,
            )
            return forced

        if normalized_detected != forced:
            raise ConfigValidationError(
                f"architecture mismatch: detected={detected_arch!r} "
                f"but config forced={forced!r}",
                field="architecture",
                value=forced,
            )

        # Detected == forced, giữ nguyên detected (kể cả "x64_beacon")
        return detected_arch

    def _resolve_template_id(self, arch: str) -> str:
        """Sinh template id từ arch + injection technique."""
        # User có thể override qua config
        if self.config["template_id"]:
            return self.config["template_id"]

        # Beacon cũng là x64 → dùng template x64
        arch_for_template = "x64" if arch == "x64_beacon" else arch
        injection = self.config["injection_technique"]

        return f"{arch_for_template}_{injection}_v1"


# ══════════════════════════════════════════════════════════════════════════
# EXPORTS
# ══════════════════════════════════════════════════════════════════════════

__all__ = ["M1Engine"]