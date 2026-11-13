"""
Architecture detection cho shellcode — x86 vs x64.

Heuristic dựa vào prologue đặc trưng của shellcode:
- x64 thường bắt đầu bằng CLD + REX prefix hoặc stack alignment.
- x86 thường bắt đầu bằng CLD + MOV EBP,ESP hoặc XOR ECX,ECX.
- Cobalt Strike Beacon có magic bytes riêng (E8 89 00 00).
"""

from __future__ import annotations

from src.common.logger import get_m1_logger


_log = get_m1_logger()


# ══════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════

ARCH_X64 = "x64"
ARCH_X86 = "x86"
ARCH_X64_BEACON = "x64_beacon"
ARCH_UNKNOWN = "unknown"

_VALID_ARCHS = frozenset({ARCH_X64, ARCH_X86, ARCH_X64_BEACON, ARCH_UNKNOWN})

# Số byte tối thiểu để detect (cần ít nhất CLD + 1 byte opcode)
_MIN_BYTES_FOR_DETECTION = 2

# Số byte đầu để scan sequence
_SCAN_PREFIX_LEN = 32

# Số byte đầu để đếm REX prefix density
_REX_SCAN_LEN = 64

# Ngưỡng REX density: nếu > 8 trong 64 byte đầu → x64
_REX_DENSITY_THRESHOLD = 8

# Magic bytes của Cobalt Strike Beacon
_CS_BEACON_MAGIC = bytes([0xE8, 0x89, 0x00, 0x00])

# Prologue patterns (theo thứ tự ưu tiên)
_PATTERN_X64_CLD_REX = bytes([0xFC, 0x48])
_PATTERN_X64_STACK_ALIGN = bytes([0x48, 0x83, 0xE4, 0xF0])
_PATTERN_X86_CLD_MOV_EBP = bytes([0xFC, 0x89, 0xE5])
_PATTERN_X86_CLD_XOR_ECX = bytes([0xFC, 0x31, 0xC9])
_PATTERN_X86_CLD_JMP_SHORT = bytes([0xFC, 0xEB])


# ══════════════════════════════════════════════════════════════════════════
# PUBLIC API
# ══════════════════════════════════════════════════════════════════════════

def detect_architecture(raw_bytes: bytes) -> str:
    """
    Detect architecture từ raw shellcode bytes.

    Args:
        raw_bytes: Shellcode bytes.

    Returns:
        "x64" | "x86" | "x64_beacon" | "unknown".
    """
    details = get_architecture_details(raw_bytes)
    return details["arch"]


def get_architecture_details(raw_bytes: bytes) -> dict:
    """
    Trả về chi tiết detection — dùng để debug và log.

    Returns:
        Dict với các key:
        - arch:        Architecture string.
        - confidence:  "high" | "medium" | "low" | "none".
        - indicator:   Tên heuristic đã match.
        - rex_density: Tỷ lệ REX prefix trong 64 byte đầu (nếu tính được).
    """
    result = _empty_result()

    # Edge cases
    if not raw_bytes:
        return _finalize(result, "empty_input")
    if len(raw_bytes) < _MIN_BYTES_FOR_DETECTION:
        return _finalize(result, "too_short")

    # ─── Priority 1: Cobalt Strike Beacon (rất đặc trưng) ─────────────
    if raw_bytes[:4] == _CS_BEACON_MAGIC:
        result["arch"] = ARCH_X64_BEACON
        return _finalize(result, "cs_beacon_magic", confidence="high")

    # ─── Priority 2: x64 — CLD + REX.W prefix ─────────────────────────
    if raw_bytes[:2] == _PATTERN_X64_CLD_REX:
        result["arch"] = ARCH_X64
        return _finalize(result, "x64_cld_rex", confidence="high")

    # ─── Priority 3: x64 — stack alignment trong 32 byte đầu ─────────
    prefix = raw_bytes[:_SCAN_PREFIX_LEN]
    if _PATTERN_X64_STACK_ALIGN in prefix:
        result["arch"] = ARCH_X64
        return _finalize(result, "x64_stack_alignment", confidence="high")

    # ─── Priority 4: x86 — CLD + MOV EBP, ESP ─────────────────────────
    if raw_bytes[:3] == _PATTERN_X86_CLD_MOV_EBP:
        result["arch"] = ARCH_X86
        return _finalize(result, "x86_cld_mov_ebp", confidence="high")

    # ─── Priority 5: x86 — CLD + XOR ECX, ECX ─────────────────────────
    if raw_bytes[:3] == _PATTERN_X86_CLD_XOR_ECX:
        result["arch"] = ARCH_X86
        return _finalize(result, "x86_cld_xor_ecx", confidence="high")

    # ─── Priority 6: REX density fallback ─────────────────────────────
    if len(raw_bytes) >= _REX_SCAN_LEN:
        rex_count = sum(
            1 for b in raw_bytes[:_REX_SCAN_LEN] if 0x40 <= b <= 0x4F
        )
        result["rex_density"] = rex_count / _REX_SCAN_LEN
        if rex_count > _REX_DENSITY_THRESHOLD:
            result["arch"] = ARCH_X64
            return _finalize(result, "x64_rex_density", confidence="medium")

    # ─── Priority 7: x86 — CLD + JMP short ────────────────────────────
    if raw_bytes[:2] == _PATTERN_X86_CLD_JMP_SHORT:
        result["arch"] = ARCH_X86
        return _finalize(result, "x86_cld_jmp_short", confidence="low")

    # ─── Fallback ─────────────────────────────────────────────────────
    return _finalize(result, "no_match", confidence="none")


def is_valid_architecture(arch: str) -> bool:
    """Check xem string có phải arch hợp lệ không."""
    return arch in _VALID_ARCHS


# ══════════════════════════════════════════════════════════════════════════
# INTERNAL
# ══════════════════════════════════════════════════════════════════════════

def _empty_result() -> dict:
    return {
        "arch": ARCH_UNKNOWN,
        "confidence": "none",
        "indicator": "",
        "rex_density": 0.0,
    }


def _finalize(
    result: dict,
    indicator: str,
    *,
    confidence: str | None = None,
) -> dict:
    result["indicator"] = indicator
    if confidence is not None:
        result["confidence"] = confidence
    _log.debug(
        "Architecture detection: %s (indicator=%s, confidence=%s)",
        result["arch"], result["indicator"], result["confidence"],
    )
    return result


__all__ = [
    "ARCH_X64",
    "ARCH_X86",
    "ARCH_X64_BEACON",
    "ARCH_UNKNOWN",
    "detect_architecture",
    "get_architecture_details",
    "is_valid_architecture",
]