"""
Null-byte escape scheme cho Module 2.

Escape null bytes (0x00) trong ciphertext để tránh bị cắt khi đi qua
C string functions, VBA macro, HTTP body parser, commandline arguments.

Scheme (giống UTF-8 multi-byte):
    MARKER_NULL = 0x01   0x00 → ESC 0x01
    MARKER_SELF = 0x02   ESC  → ESC 0x02
    byte khác             giữ nguyên

ESC byte được chọn động = byte có tần suất thấp nhất trong data
(không phải 0x00/0x01/0x02) để overhead tối thiểu.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.common.exceptions import NullByteError
from src.common.logger import get_m2_logger


_log = get_m2_logger()


# ══════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════

MARKER_NULL = 0x01
MARKER_SELF = 0x02

# Byte KHÔNG được chọn làm ESC
_FORBIDDEN_ESCAPE = frozenset({0x00, MARKER_NULL, MARKER_SELF})

# Fallback ESC nếu data không cho phép chọn byte freq=0
_FALLBACK_ESCAPE = 0xFF

# Overhead tối đa chấp nhận được (so với data gốc)
# 50% nghĩa là: data 512 bytes → tối đa 768 bytes sau escape
DEFAULT_MAX_OVERHEAD_RATIO = 0.5

# Số vị trí null giữ lại trong exception message
_MAX_POSITIONS_IN_ERROR = 20


# ══════════════════════════════════════════════════════════════════════════
# RESULT DATACLASS
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class EscapedResult:
    """
    Kết quả của escape scheme.

    Attributes:
        data:                 Data đã escape (không còn null byte).
        escape_byte:          ESC byte đã chọn.
        original_size:        Kích thước data gốc.
        escaped_size:         Kích thước data sau escape.
        null_count:           Số null byte ban đầu.
        self_escape_count:    Số ESC byte phải tự escape.
    """

    data: bytes
    escape_byte: int
    original_size: int
    escaped_size: int
    null_count: int
    self_escape_count: int

    @property
    def overhead_bytes(self) -> int:
        return self.escaped_size - self.original_size

    @property
    def overhead_ratio(self) -> float:
        if self.original_size == 0:
            return 0.0
        return self.overhead_bytes / self.original_size

    def to_dict(self) -> dict:
        return {
            "escape_byte": f"0x{self.escape_byte:02X}",
            "original_size": self.original_size,
            "escaped_size": self.escaped_size,
            "null_count": self.null_count,
            "self_escape_count": self.self_escape_count,
            "overhead_bytes": self.overhead_bytes,
            "overhead_ratio": round(self.overhead_ratio, 4),
        }


# ══════════════════════════════════════════════════════════════════════════
# ESCAPE BYTE SELECTION
# ══════════════════════════════════════════════════════════════════════════

def choose_escape_byte(data: bytes) -> int:
    """
    Chọn byte làm ESC = byte có tần suất thấp nhất trong data.

    Bỏ qua các byte:
    - 0x00 (chính là byte cần escape)
    - 0x01 (marker null)
    - 0x02 (marker self)

    Args:
        data: Bytes cần escape.

    Returns:
        ESC byte (int trong [0, 255]).

    Note:
        Nếu data không có byte nào freq=0 (data chứa >=253 distinct values),
        chọn byte freq thấp nhất. Nếu tất cả forbidden → dùng fallback 0xFF.
    """
    freq = [0] * 256
    for b in data:
        freq[b] += 1

    min_freq = float("inf")
    escape = _FALLBACK_ESCAPE

    for val in range(256):
        if val in _FORBIDDEN_ESCAPE:
            continue
        if freq[val] < min_freq:
            min_freq = freq[val]
            escape = val
            if min_freq == 0:
                break  # Tối ưu: tìm được byte không xuất hiện → dừng

    _log.debug(
        "Chose ESC byte 0x%02X (freq=%d) for data size %d",
        escape, min_freq if min_freq != float("inf") else -1, len(data),
    )
    return escape


# ══════════════════════════════════════════════════════════════════════════
# ESCAPE / UNESCAPE
# ══════════════════════════════════════════════════════════════════════════

def null_byte_escape(data: bytes, escape_byte: int) -> bytes:
    """
    Escape null bytes và ESC byte trong data.

    Args:
        data:         Data cần escape.
        escape_byte:  ESC byte (phải khác 0x00/0x01/0x02).

    Returns:
        Data đã escape — KHÔNG còn byte 0x00 nào.

    Raises:
        NullByteError: Nếu escape_byte không hợp lệ.
    """
    if not (0 <= escape_byte <= 0xFF):
        raise NullByteError(
            positions=[], context=f"invalid ESC byte {escape_byte}",
            total_size=len(data),
        )
    if escape_byte in _FORBIDDEN_ESCAPE:
        raise NullByteError(
            positions=[],
            context=f"ESC byte 0x{escape_byte:02X} conflicts with marker",
            total_size=len(data),
        )

    result = bytearray()
    for byte in data:
        if byte == 0x00:
            result.append(escape_byte)
            result.append(MARKER_NULL)
        elif byte == escape_byte:
            result.append(escape_byte)
            result.append(MARKER_SELF)
        else:
            result.append(byte)

    return bytes(result)


def null_byte_unescape(data: bytes, escape_byte: int) -> bytes:
    """
    Reverse của `null_byte_escape`.

    Args:
        data:         Data đã escape.
        escape_byte:  ESC byte đã dùng khi escape.

    Returns:
        Data gốc.

    Raises:
        NullByteError: Nếu gặp ESC + marker không hợp lệ, hoặc ESC ở cuối.
    """
    if escape_byte in _FORBIDDEN_ESCAPE:
        raise NullByteError(
            positions=[],
            context=f"invalid ESC byte 0x{escape_byte:02X}",
            total_size=len(data),
        )

    result = bytearray()
    i = 0
    n = len(data)

    while i < n:
        byte = data[i]
        if byte == escape_byte:
            if i + 1 >= n:
                raise NullByteError(
                    positions=[i],
                    context="trailing ESC byte at end of data",
                    total_size=n,
                )
            marker = data[i + 1]
            if marker == MARKER_NULL:
                result.append(0x00)
                i += 2
            elif marker == MARKER_SELF:
                result.append(escape_byte)
                i += 2
            else:
                raise NullByteError(
                    positions=[i, i + 1],
                    context=(
                        f"invalid marker 0x{marker:02X} after ESC "
                        f"at position {i}"
                    ),
                    total_size=n,
                )
        else:
            result.append(byte)
            i += 1

    return bytes(result)


# ══════════════════════════════════════════════════════════════════════════
# VALIDATION
# ══════════════════════════════════════════════════════════════════════════

def validate_no_nulls(data: bytes, context: str = "output") -> None:
    """
    Verify data không chứa byte 0x00 nào.

    Args:
        data:    Data cần check.
        context: Chuỗi mô tả (dùng trong error message).

    Raises:
        NullByteError: Nếu có null byte.
    """
    positions = [i for i, b in enumerate(data) if b == 0x00]
    if positions:
        raise NullByteError(
            positions=positions[:_MAX_POSITIONS_IN_ERROR],
            context=context,
            total_size=len(data),
        )


def has_null_bytes(data: bytes) -> bool:
    """Quick check — data có null byte không."""
    return 0x00 in data


def count_null_bytes(data: bytes) -> int:
    """Đếm số null bytes."""
    return data.count(0x00)


# ══════════════════════════════════════════════════════════════════════════
# HIGH-LEVEL API
# ══════════════════════════════════════════════════════════════════════════

def escape_nulls(
    data: bytes,
    max_overhead_ratio: float = DEFAULT_MAX_OVERHEAD_RATIO,
    *,
    context: str = "",
) -> EscapedResult:
    """
    High-level wrapper: chọn ESC, escape, validate, check overhead.

    Args:
        data:               Data cần escape.
        max_overhead_ratio: Overhead tối đa chấp nhận (0.5 = 50%).
        context:            Mô tả (dùng cho logging).

    Returns:
        EscapedResult chứa data đã escape + metadata.

    Raises:
        NullByteError: Nếu escape fail, hoặc overhead > max.
    """
    if not data:
        return EscapedResult(
            data=b"",
            escape_byte=0x00,
            original_size=0,
            escaped_size=0,
            null_count=0,
            self_escape_count=0,
        )

    null_count = count_null_bytes(data)
    if null_count == 0:
        # Không có null → không cần escape
        _log.debug(
            "No null bytes in %s (%d bytes) → skip escape",
            context or "data", len(data),
        )
        return EscapedResult(
            data=data,
            escape_byte=0x00,
            original_size=len(data),
            escaped_size=len(data),
            null_count=0,
            self_escape_count=0,
        )

    escape = choose_escape_byte(data)
    self_count = data.count(escape)
    escaped = null_byte_escape(data, escape)

    # Validate: output không được có null
    validate_no_nulls(escaped, context=f"escaped({context})")

    # Check overhead
    overhead_ratio = (len(escaped) - len(data)) / len(data)
    if overhead_ratio > max_overhead_ratio:
        raise NullByteError(
            positions=[],
            context=(
                f"overhead {overhead_ratio:.2%} exceeds max "
                f"{max_overhead_ratio:.2%} for {context}"
            ),
            total_size=len(data),
        )

    result = EscapedResult(
        data=escaped,
        escape_byte=escape,
        original_size=len(data),
        escaped_size=len(escaped),
        null_count=null_count,
        self_escape_count=self_count,
    )

    _log.info(
        "Escaped %s: %d → %d bytes (null=%d, self=%d, overhead=%.2f%%)",
        context or "data", len(data), len(escaped),
        null_count, self_count, overhead_ratio * 100,
    )

    return result


# ══════════════════════════════════════════════════════════════════════════
# EXPORTS
# ══════════════════════════════════════════════════════════════════════════

__all__ = [
    "MARKER_NULL",
    "MARKER_SELF",
    "DEFAULT_MAX_OVERHEAD_RATIO",
    "EscapedResult",
    "choose_escape_byte",
    "null_byte_escape",
    "null_byte_unescape",
    "validate_no_nulls",
    "has_null_bytes",
    "count_null_bytes",
    "escape_nulls",
]