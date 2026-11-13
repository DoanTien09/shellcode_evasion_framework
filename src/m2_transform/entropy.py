"""
Entropy monitoring và reduction cho Module 2.

Hai chức năng:
- MONITOR: tính entropy sau encode, cảnh báo khi vượt ngưỡng.
- REDUCE:  chèn decoy blocks để kéo entropy trung bình xuống.

Decoy block 16 bytes: 4-byte magic + 12-byte pattern low-entropy.
Decode stub (M3) nhận diện decoy qua magic + pattern và bỏ qua khi reassemble.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.common.entropy import shannon_entropy
from src.common.exceptions import EntropyTooHighError
from src.common.logger import get_m2_logger


_log = get_m2_logger()


# ══════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════

DEFAULT_WARN_THRESHOLD = 7.2
DEFAULT_CRITICAL_THRESHOLD = 7.5
DEFAULT_MAX_DECOY_RATIO = 0.5

DECOY_BLOCK_SIZE = 16
DECOY_MAGIC = b"\xCC\xCC\xCC\xCC"
DECOY_PATTERN = b"\xAA\xBB" * 6  # 12 bytes
DECOY_BLOCK_BYTES = DECOY_MAGIC + DECOY_PATTERN  # 16 bytes, immutable

# Entropy lý thuyết của 1 decoy block (chỉ dùng để estimate — không chính xác
# tuyệt đối vì Shannon entropy phi tuyến khi trộn distributions)
DECOY_BLOCK_ENTROPY = 1.56


# ══════════════════════════════════════════════════════════════════════════
# ENTROPY REPORT
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class EntropyReport:
    """
    Kết quả check entropy — dùng cho logging và quyết định.

    Attributes:
        entropy:            Entropy Shannon (bits/byte).
        warn_threshold:     Ngưỡng cảnh báo.
        critical_threshold: Ngưỡng critical.
        is_warning:         entropy > warn.
        is_critical:        entropy > critical.
        size:               Số byte.
        unique_bytes:       Số byte value khác nhau.
    """

    entropy: float
    warn_threshold: float
    critical_threshold: float
    is_warning: bool
    is_critical: bool
    size: int
    unique_bytes: int

    def to_dict(self) -> dict:
        return {
            "entropy": round(self.entropy, 4),
            "warn_threshold": self.warn_threshold,
            "critical_threshold": self.critical_threshold,
            "is_warning": self.is_warning,
            "is_critical": self.is_critical,
            "size": self.size,
            "unique_bytes": self.unique_bytes,
        }


# ══════════════════════════════════════════════════════════════════════════
# MONITOR API
# ══════════════════════════════════════════════════════════════════════════

def calculate_entropy(data: bytes) -> float:
    """Wrapper — tính Shannon entropy qua common module."""
    return shannon_entropy(data)


def check_entropy(
    data: bytes,
    warn_threshold: float = DEFAULT_WARN_THRESHOLD,
    critical_threshold: float = DEFAULT_CRITICAL_THRESHOLD,
) -> EntropyReport:
    """
    Tính entropy và trả về report chi tiết.

    Raises:
        ValueError: Nếu warn_threshold > critical_threshold.
    """
    if warn_threshold > critical_threshold:
        raise ValueError(
            f"warn_threshold ({warn_threshold}) must be <= "
            f"critical_threshold ({critical_threshold})"
        )

    entropy = shannon_entropy(data)
    unique_bytes = len(set(data)) if data else 0

    report = EntropyReport(
        entropy=entropy,
        warn_threshold=warn_threshold,
        critical_threshold=critical_threshold,
        is_warning=entropy > warn_threshold,
        is_critical=entropy > critical_threshold,
        size=len(data),
        unique_bytes=unique_bytes,
    )

    if report.is_critical:
        _log.warning(
            "Entropy %.3f EXCEEDS critical threshold %.3f (size=%d)",
            entropy, critical_threshold, len(data),
        )
    elif report.is_warning:
        _log.info(
            "Entropy %.3f exceeds warn threshold %.3f (size=%d)",
            entropy, warn_threshold, len(data),
        )
    else:
        _log.debug(
            "Entropy %.3f OK (below warn %.3f)",
            entropy, warn_threshold,
        )

    return report


# ══════════════════════════════════════════════════════════════════════════
# DECOY BLOCK
# ══════════════════════════════════════════════════════════════════════════

def make_decoy_block() -> bytes:
    """
    Tạo 1 decoy block 16 bytes với entropy thấp.

    Format:
        [CC CC CC CC] [AA BB AA BB AA BB AA BB AA BB AA BB]
         magic 4 byte    pattern 12 byte (6 cặp AA BB)
    """
    return DECOY_BLOCK_BYTES


def is_decoy_block(block: bytes) -> bool:
    """
    Check block có phải decoy không (verify TOÀN BỘ 16 byte).

    Kiểm tra magic + pattern để giảm false positive xuống 1/2^128.
    (Nếu chỉ check magic 4-byte, xác suất ciphertext ngẫu nhiên có
    CC CC CC CC là 1/2^32 — vẫn có thể xảy ra với data lớn.)
    """
    if len(block) < DECOY_BLOCK_SIZE:
        return False
    return block[:DECOY_BLOCK_SIZE] == DECOY_BLOCK_BYTES


# ══════════════════════════════════════════════════════════════════════════
# DECOY CALCULATION
# ══════════════════════════════════════════════════════════════════════════

def required_decoy_ratio(
    current_entropy: float,
    target_entropy: float,
    decoy_entropy: float = DECOY_BLOCK_ENTROPY,
) -> float:
    """
    Ước lượng tỷ lệ decoy bytes cần thiết (dùng làm starting point).

    CẢNH BÁO: Công thức tuyến tính chỉ là LOWER BOUND — do Shannon
    entropy phi tuyến, thực tế cần NHIỀU decoy hơn. Hàm `interleave_decoys`
    sẽ iterate để tìm số chính xác.

    Args:
        current_entropy: Entropy hiện tại.
        target_entropy:  Entropy mong muốn.
        decoy_entropy:   Entropy của 1 decoy block.

    Returns:
        Ratio N_decoy/N_data (lower bound). 0.0 nếu current <= target.

    Raises:
        ValueError: Nếu target <= decoy_entropy.
    """
    if current_entropy <= target_entropy:
        return 0.0
    if target_entropy <= decoy_entropy:
        raise ValueError(
            f"target_entropy ({target_entropy}) must be > "
            f"decoy_entropy ({decoy_entropy})"
        )
    return (current_entropy - target_entropy) / (target_entropy - decoy_entropy)


# ══════════════════════════════════════════════════════════════════════════
# INTERNAL: interleave N decoys
# ══════════════════════════════════════════════════════════════════════════

def _interleave_with_n(data: bytes, n_decoys: int) -> bytes:
    """
    Chèn CHÍNH XÁC n_decoys decoy blocks giữa data.

    Thuật toán:
    - Chia data thành (n_decoys + 1) segments đều nhau.
    - Xen kẽ: seg[0] + decoy + seg[1] + decoy + ... + seg[n].
    """
    if n_decoys <= 0:
        return data

    n_segments = n_decoys + 1
    seg_size = len(data) // n_segments

    # Data quá nhỏ → chỉ append decoy vào cuối
    if seg_size == 0:
        return data + DECOY_BLOCK_BYTES * n_decoys

    result = bytearray()
    decoy = DECOY_BLOCK_BYTES

    for i in range(n_segments):
        start = i * seg_size
        end = start + seg_size if i < n_segments - 1 else len(data)
        result.extend(data[start:end])
        if i < n_segments - 1:
            result.extend(decoy)

    return bytes(result)


# ══════════════════════════════════════════════════════════════════════════
# INTERLEAVE (public API — dùng binary search)
# ══════════════════════════════════════════════════════════════════════════

def interleave_decoys(
    data: bytes,
    target_entropy: float = DEFAULT_WARN_THRESHOLD,
    max_ratio: float = DEFAULT_MAX_DECOY_RATIO,
) -> bytes:
    """
    Chèn decoy blocks để giảm entropy trung bình xuống <= target_entropy.

    Thuật toán:
    1. Nếu H <= target → trả nguyên data.
    2. Tính max_decoys từ max_ratio.
    3. Binary search số decoy tối thiểu cần để H <= target.
    4. Nếu max_decoys không đủ → raise EntropyTooHighError.

    Args:
        data:           Bytes cần giảm entropy.
        target_entropy: Entropy mong muốn (thường 7.2).
        max_ratio:      Cap tỷ lệ decoy so với data (mặc định 0.5 = 50%).

    Returns:
        Bytes đã interleave. Nếu không cần → trả nguyên data.

    Raises:
        EntropyTooHighError: Nếu không thể đạt target với max_ratio.
        ValueError: Nếu target_entropy <= DECOY_BLOCK_ENTROPY.
    """
    if not data:
        return b""

    current = shannon_entropy(data)
    if current <= target_entropy:
        _log.debug(
            "Entropy %.3f <= target %.3f → no decoys needed",
            current, target_entropy,
        )
        return data

    if target_entropy <= DECOY_BLOCK_ENTROPY:
        raise ValueError(
            f"target_entropy ({target_entropy}) must be > "
            f"decoy_entropy ({DECOY_BLOCK_ENTROPY})"
        )

    max_decoy_bytes = int(len(data) * max_ratio)
    max_decoys = max(1, max_decoy_bytes // DECOY_BLOCK_SIZE)

    # Check nếu max_decoys đủ — nếu không, raise sớm
    result_at_max = _interleave_with_n(data, max_decoys)
    entropy_at_max = shannon_entropy(result_at_max)

    if entropy_at_max > target_entropy:
        _log.error(
            "Cannot reach target %.3f with max_ratio %.2f "
            "(best: %.3f with %d decoys)",
            target_entropy, max_ratio, entropy_at_max, max_decoys,
        )
        raise EntropyTooHighError(
            entropy=entropy_at_max,
            threshold=target_entropy,
        )

    # Binary search số decoy tối thiểu cần
    # lo = known to FAIL (H > target), hi = known to SUCCEED
    lo = 0
    hi = max_decoys

    while lo + 1 < hi:
        mid = (lo + hi) // 2
        result = _interleave_with_n(data, mid)
        if shannon_entropy(result) <= target_entropy:
            hi = mid  # Có thể giảm thêm
        else:
            lo = mid  # Cần thêm decoy

    result = _interleave_with_n(data, hi)
    final_entropy = shannon_entropy(result)

    _log.info(
        "Interleaved %d decoy blocks: %d → %d bytes, entropy %.3f → %.3f",
        hi, len(data), len(result), current, final_entropy,
    )

    return result


def estimate_decoy_overhead(
    data: bytes,
    target_entropy: float = DEFAULT_WARN_THRESHOLD,
    max_ratio: float = DEFAULT_MAX_DECOY_RATIO,
) -> float:
    """
    Ước lượng CHÍNH XÁC % size tăng thêm khi interleave.

    Chạy interleave thực sự để đo (không dùng công thức tuyến tính).

    Returns:
        Ratio overhead (0.0 = không tăng). Nếu không thể đạt target
        trong max_ratio → trả max_ratio.
    """
    if not data:
        return 0.0
    if shannon_entropy(data) <= target_entropy:
        return 0.0

    try:
        reduced = interleave_decoys(data, target_entropy, max_ratio)
        return (len(reduced) - len(data)) / len(data)
    except EntropyTooHighError:
        return max_ratio


# ══════════════════════════════════════════════════════════════════════════
# REMOVE DECOYS
# ══════════════════════════════════════════════════════════════════════════

def remove_decoys(data: bytes) -> bytes:
    """
    Loại bỏ tất cả decoy blocks khỏi data (reverse của interleave).

    Kiểm tra TOÀN BỘ 16-byte pattern (không chỉ magic) để tránh xoá nhầm
    data thật có chứa CC CC CC CC tự nhiên.

    Chỉ dùng cho testing / debug. Trong production, M3 decode stub (C)
    filter decoy trong quá trình reassemble.
    """
    if not data:
        return b""

    result = bytearray()
    i = 0
    n = len(data)

    while i < n:
        # Cần đủ 16 bytes để check full pattern
        if i + DECOY_BLOCK_SIZE <= n:
            if data[i:i + DECOY_BLOCK_SIZE] == DECOY_BLOCK_BYTES:
                i += DECOY_BLOCK_SIZE
                continue
        result.append(data[i])
        i += 1

    return bytes(result)


# ══════════════════════════════════════════════════════════════════════════
# EXPORTS
# ══════════════════════════════════════════════════════════════════════════

__all__ = [
    "DEFAULT_WARN_THRESHOLD",
    "DEFAULT_CRITICAL_THRESHOLD",
    "DEFAULT_MAX_DECOY_RATIO",
    "DECOY_BLOCK_SIZE",
    "DECOY_MAGIC",
    "DECOY_PATTERN",
    "DECOY_BLOCK_BYTES",
    "DECOY_BLOCK_ENTROPY",
    "EntropyReport",
    "calculate_entropy",
    "check_entropy",
    "make_decoy_block",
    "is_decoy_block",
    "required_decoy_ratio",
    "estimate_decoy_overhead",
    "interleave_decoys",
    "remove_decoys",
]