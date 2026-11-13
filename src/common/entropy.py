"""
Shannon entropy utility — dùng chung cho M1, M2, M4.

Entropy (bits/byte) đo mức độ ngẫu nhiên của data:
- 0.0 → toàn 1 byte giống nhau (all zeros, all 0xFF)
- 8.0 → phân phối đều hoàn hảo (uniform random)

Dùng để:
- Baseline entropy của raw shellcode (M1).
- Monitor sau mỗi bước encoding (M2).
- Detect section đáng ngờ trong loader (M4).
"""

from __future__ import annotations

import math


def shannon_entropy(data: bytes) -> float:
    """
    Tính Shannon entropy (bits/byte) của data.

    Args:
        data: Bytes cần tính.

    Returns:
        Entropy trong khoảng [0.0, 8.0].
        Trả về 0.0 nếu data rỗng.
    """
    if not data:
        return 0.0

    # Đếm tần suất từng byte value
    freq: dict[int, int] = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1

    n = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / n
        entropy -= p * math.log2(p)

    return entropy


def entropy_per_section(sections: dict[str, bytes]) -> dict[str, float]:
    """
    Tính entropy cho nhiều section (dùng cho M4 PE analysis).

    Args:
        sections: Dict {section_name: bytes}.

    Returns:
        Dict {section_name: entropy}.
    """
    return {name: shannon_entropy(data) for name, data in sections.items()}


__all__ = [
    "shannon_entropy",
    "entropy_per_section",
]