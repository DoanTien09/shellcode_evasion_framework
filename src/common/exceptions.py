"""
Custom exception hierarchy for the Shellcode Evasion Framework.

Nguyên tắc thiết kế:
- Mọi exception kế thừa từ FrameworkError → caller chỉ cần catch 1 class
  để bắt toàn bộ lỗi của framework.
- Mỗi exception lưu context cần thiết (path, positions, values...) để
  khi debug biết chính xác lỗi xảy ra ở đâu.
- Có method to_dict() để serialize → dễ log JSON và báo cáo.
- Message rõ ràng, human-readable, không leak sensitive data.
"""

from __future__ import annotations

from typing import Any, Optional


# ══════════════════════════════════════════════════════════════════════════
# BASE CLASS
# ══════════════════════════════════════════════════════════════════════════

class FrameworkError(Exception):
    """
    Base class cho toàn bộ exception của framework.

    Attributes:
        message:  Human-readable message.
        context:  Dict chứa metadata lỗi (path, positions, values...).
    """

    # Tên ngắn gọn của error — dùng trong log/report.
    error_code: str = "FRAMEWORK_ERROR"

    def __init__(self, message: str, **context: Any) -> None:
        super().__init__(message)
        self.message = message
        self.context: dict[str, Any] = context

    def to_dict(self) -> dict[str, Any]:
        """Serialize exception thành dict để log hoặc báo cáo."""
        return {
            "error_code": self.error_code,
            "error_type": type(self).__name__,
            "message": self.message,
            "context": self.context,
        }

    def __str__(self) -> str:
        if not self.context:
            return self.message
        # Format context ngắn gọn để đọc được trên console.
        ctx = ", ".join(f"{k}={v!r}" for k, v in self.context.items())
        return f"{self.message} ({ctx})"


# ══════════════════════════════════════════════════════════════════════════
# CONFIG ERRORS
# ══════════════════════════════════════════════════════════════════════════

class ConfigError(FrameworkError):
    """Nhóm lỗi liên quan đến config."""
    error_code = "CONFIG_ERROR"


class ConfigNotFoundError(ConfigError):
    """Không tìm thấy file config."""

    error_code = "CONFIG_NOT_FOUND"

    def __init__(self, path: str) -> None:
        super().__init__(
            f"Configuration file not found: {path}",
            path=path,
        )


class ConfigValidationError(ConfigError):
    """Config không hợp lệ (thiếu field, sai type, giá trị ngoài range...)."""

    error_code = "CONFIG_VALIDATION_FAILED"

    def __init__(
        self,
        reason: str,
        *,
        field: Optional[str] = None,
        value: Any = None,
    ) -> None:
        super().__init__(
            f"Configuration validation failed: {reason}",
            field=field,
            value=value,
        )


# ══════════════════════════════════════════════════════════════════════════
# INPUT ERRORS (trước Module 1)
# ══════════════════════════════════════════════════════════════════════════

class InputError(FrameworkError):
    """Nhóm lỗi khi đọc/parse input."""
    error_code = "INPUT_ERROR"


class InvalidInputError(InputError):
    """Input shellcode sai format hoặc không đọc được."""

    error_code = "INVALID_INPUT"

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(
            f"Invalid shellcode input '{path}': {reason}",
            path=path,
            reason=reason,
        )


class UnknownArchitectureError(InputError):
    """Không detect được kiến trúc x86/x64/unknown."""

    error_code = "UNKNOWN_ARCHITECTURE"

    def __init__(self, prologue_hex: str, size: int) -> None:
        super().__init__(
            "Cannot detect shellcode architecture from prologue",
            prologue_hex=prologue_hex,
            size=size,
        )


class MalformedShellcodeError(InputError):
    """Shellcode có cấu trúc bất thường (quá nhỏ, chứa pattern lạ...)."""

    error_code = "MALFORMED_SHELLCODE"

    def __init__(self, reason: str, size: int) -> None:
        super().__init__(
            f"Malformed shellcode: {reason}",
            reason=reason,
            size=size,
        )


# ══════════════════════════════════════════════════════════════════════════
# MODULE 1 — TEMPLATE ENGINE ERRORS
# ══════════════════════════════════════════════════════════════════════════

class TemplateError(FrameworkError):
    """Nhóm lỗi của Module 1 (Template Engine)."""
    error_code = "TEMPLATE_ERROR"


class TemplateNotFoundError(TemplateError):
    """Không tìm thấy template skeleton."""

    error_code = "TEMPLATE_NOT_FOUND"

    def __init__(self, template_id: str) -> None:
        super().__init__(
            f"Template not found: {template_id}",
            template_id=template_id,
        )


class IncompleteTemplateError(TemplateError):
    """Template còn placeholder chưa được fill."""

    error_code = "INCOMPLETE_TEMPLATE"

    def __init__(self, unresolved: list[str]) -> None:
        super().__init__(
            f"Template has {len(unresolved)} unresolved placeholder(s)",
            unresolved=unresolved,
        )


class NullByteInTemplateError(TemplateError):
    """Template source chứa null byte — không được phép."""

    error_code = "NULL_BYTE_IN_TEMPLATE"

    def __init__(self, positions: list[int]) -> None:
        super().__init__(
            f"Null byte detected in template source at {len(positions)} position(s)",
            positions=positions[:20],  # Chỉ giữ 20 vị trí đầu để log gọn
        )


class VariableInjectionError(TemplateError):
    """Lỗi khi inject biến vào template."""

    error_code = "VARIABLE_INJECTION_FAILED"

    def __init__(self, variable: str, reason: str) -> None:
        super().__init__(
            f"Failed to inject variable '{variable}': {reason}",
            variable=variable,
            reason=reason,
        )


# ══════════════════════════════════════════════════════════════════════════
# MODULE 2 — TRANSFORM & OBFUSCATION ERRORS
# ══════════════════════════════════════════════════════════════════════════

class TransformError(FrameworkError):
    """Nhóm lỗi của Module 2 (Transform & Obfuscation)."""
    error_code = "TRANSFORM_ERROR"


class EncodingError(TransformError):
    """Lỗi trong quá trình encoding (XOR, AES...)."""

    error_code = "ENCODING_FAILED"

    def __init__(self, algorithm: str, reason: str) -> None:
        super().__init__(
            f"Encoding failed with {algorithm}: {reason}",
            algorithm=algorithm,
            reason=reason,
        )


class KeyDerivationError(TransformError):
    """Lỗi sinh/derive key."""

    error_code = "KEY_DERIVATION_FAILED"

    def __init__(self, strategy: str, reason: str) -> None:
        super().__init__(
            f"Key derivation failed ({strategy}): {reason}",
            strategy=strategy,
            reason=reason,
        )


class NullByteError(TransformError):
    """Null byte xuất hiện trong output — không được phép."""

    error_code = "NULL_BYTE_DETECTED"

    def __init__(
        self,
        positions: list[int],
        *,
        context: str = "",
        total_size: int = 0,
    ) -> None:
        super().__init__(
            f"Null byte detected at {len(positions)} position(s) in {context or 'output'}",
            positions=positions[:20],
            context=context,
            total_size=total_size,
        )


class EntropyTooHighError(TransformError):
    """Entropy vượt ngưỡng critical — cần entropy reduction."""

    error_code = "ENTROPY_TOO_HIGH"

    def __init__(self, entropy: float, threshold: float) -> None:
        super().__init__(
            f"Entropy {entropy:.4f} exceeds threshold {threshold:.4f}",
            entropy=entropy,
            threshold=threshold,
            excess=entropy - threshold,
        )


class ChunkingError(TransformError):
    """Lỗi trong quá trình chunk splitting."""

    error_code = "CHUNKING_FAILED"

    def __init__(self, reason: str, **context: Any) -> None:
        super().__init__(
            f"Chunking failed: {reason}",
            reason=reason,
            **context,
        )


# ══════════════════════════════════════════════════════════════════════════
# MODULE 3 — LOADER GENERATOR ERRORS
# ══════════════════════════════════════════════════════════════════════════

class LoaderError(FrameworkError):
    """Nhóm lỗi của Module 3 (Loader Generator)."""
    error_code = "LOADER_ERROR"


class TemplateRenderError(LoaderError):
    """Lỗi render C/C++ template."""

    error_code = "TEMPLATE_RENDER_FAILED"

    def __init__(self, template_id: str, reason: str) -> None:
        super().__init__(
            f"Failed to render template '{template_id}': {reason}",
            template_id=template_id,
            reason=reason,
        )


class BuildError(LoaderError):
    """Compile loader binary thất bại."""

    error_code = "BUILD_FAILED"

    def __init__(
        self,
        compiler: str,
        exit_code: int,
        stderr: str,
        *,
        cmd: Optional[list[str]] = None,
    ) -> None:
        # Cắt stderr ngắn gọn để không spam log.
        stderr_short = stderr[:500] + ("..." if len(stderr) > 500 else "")
        super().__init__(
            f"Build failed using {compiler} (exit code {exit_code})",
            compiler=compiler,
            exit_code=exit_code,
            stderr=stderr_short,
            cmd=cmd,
        )


class AmsiBypassError(LoaderError):
    """Lỗi sinh AMSI bypass stub."""

    error_code = "AMSI_BYPASS_FAILED"

    def __init__(self, reason: str) -> None:
        super().__init__(
            f"AMSI bypass stub generation failed: {reason}",
            reason=reason,
        )


class SyscallResolutionError(LoaderError):
    """Lỗi resolve syscall number từ ntdll.dll."""

    error_code = "SYSCALL_RESOLUTION_FAILED"

    def __init__(self, function_name: str, reason: str) -> None:
        super().__init__(
            f"Failed to resolve syscall for '{function_name}': {reason}",
            function_name=function_name,
            reason=reason,
        )


class MemoryExecutionError(LoaderError):
    """Lỗi trong quá trình memory execution."""

    error_code = "MEMORY_EXECUTION_FAILED"

    def __init__(self, reason: str, technique: str = "") -> None:
        super().__init__(
            f"Memory execution failed ({technique or 'unknown'}): {reason}",
            technique=technique,
            reason=reason,
        )


class CleanupError(LoaderError):
    """Lỗi trong quá trình cleanup."""

    error_code = "CLEANUP_FAILED"

    def __init__(self, reason: str) -> None:
        super().__init__(
            f"Cleanup failed: {reason}",
            reason=reason,
        )


# ══════════════════════════════════════════════════════════════════════════
# MODULE 4 — VERIFIER ERRORS
# ══════════════════════════════════════════════════════════════════════════

class VerifierError(FrameworkError):
    """Nhóm lỗi của Module 4 (Verifier)."""
    error_code = "VERIFIER_ERROR"


class StaticCheckError(VerifierError):
    """Lỗi trong static analysis."""

    error_code = "STATIC_CHECK_FAILED"

    def __init__(self, check_name: str, reason: str) -> None:
        super().__init__(
            f"Static check '{check_name}' failed: {reason}",
            check_name=check_name,
            reason=reason,
        )


class YaraCompileError(VerifierError):
    """Compile YARA ruleset thất bại."""

    error_code = "YARA_COMPILE_FAILED"

    def __init__(self, rule_file: str, reason: str) -> None:
        super().__init__(
            f"YARA compilation failed for '{rule_file}': {reason}",
            rule_file=rule_file,
            reason=reason,
        )


class SandboxError(VerifierError):
    """Lỗi chạy loader trong sandbox (VM)."""

    error_code = "SANDBOX_ERROR"

    def __init__(self, reason: str, **context: Any) -> None:
        super().__init__(
            f"Sandbox execution failed: {reason}",
            reason=reason,
            **context,
        )


class VerifyFailedError(VerifierError):
    """Loader không đạt threshold sau max_iterations."""

    error_code = "VERIFY_FAILED"

    def __init__(
        self,
        best_score: int,
        threshold: int,
        iterations: int,
        *,
        reason: str = "",
    ) -> None:
        super().__init__(
            f"Evasion score {best_score} below threshold {threshold} "
            f"after {iterations} iteration(s)",
            best_score=best_score,
            threshold=threshold,
            iterations=iterations,
            reason=reason,
        )


# ══════════════════════════════════════════════════════════════════════════
# PIPELINE ERRORS
# ══════════════════════════════════════════════════════════════════════════

class PipelineError(FrameworkError):
    """Nhóm lỗi của pipeline orchestrator."""
    error_code = "PIPELINE_ERROR"


class StageSkippedError(PipelineError):
    """Stage trong pipeline bị skip vì điều kiện không thỏa."""

    error_code = "STAGE_SKIPPED"

    def __init__(self, stage_name: str, reason: str) -> None:
        super().__init__(
            f"Pipeline stage '{stage_name}' skipped: {reason}",
            stage_name=stage_name,
            reason=reason,
        )


class IRValidationError(PipelineError):
    """IR object không hợp lệ giữa các stage."""

    error_code = "IR_VALIDATION_FAILED"

    def __init__(self, reason: str, missing_fields: Optional[list[str]] = None) -> None:
        super().__init__(
            f"IR validation failed: {reason}",
            reason=reason,
            missing_fields=missing_fields or [],
        )


# ══════════════════════════════════════════════════════════════════════════
# EXPORTS
# ══════════════════════════════════════════════════════════════════════════

__all__ = [
    # Base
    "FrameworkError",
    # Config
    "ConfigError",
    "ConfigNotFoundError",
    "ConfigValidationError",
    # Input
    "InputError",
    "InvalidInputError",
    "UnknownArchitectureError",
    "MalformedShellcodeError",
    # Module 1
    "TemplateError",
    "TemplateNotFoundError",
    "IncompleteTemplateError",
    "NullByteInTemplateError",
    "VariableInjectionError",
    # Module 2
    "TransformError",
    "EncodingError",
    "KeyDerivationError",
    "NullByteError",
    "EntropyTooHighError",
    "ChunkingError",
    # Module 3
    "LoaderError",
    "TemplateRenderError",
    "BuildError",
    "AmsiBypassError",
    "SyscallResolutionError",
    "MemoryExecutionError",
    "CleanupError",
    # Module 4
    "VerifierError",
    "StaticCheckError",
    "YaraCompileError",
    "SandboxError",
    "VerifyFailedError",
    # Pipeline
    "PipelineError",
    "StageSkippedError",
    "IRValidationError",
]