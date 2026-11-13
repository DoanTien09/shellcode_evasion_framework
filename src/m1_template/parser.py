"""
Shellcode parser — đọc raw shellcode từ nhiều định dạng.

Hỗ trợ:
- Binary raw (.bin)      : msfvenom -f raw, Cobalt Strike raw
- C escape format (.c)   : msfvenom -f c → "\\xfc\\x48\\x83"
- Hex array format (.cs) : msfvenom -f csharp → { 0xfc, 0x48, 0x83 }
"""

from __future__ import annotations

import re
from pathlib import Path

from src.common.exceptions import InvalidInputError
from src.common.logger import get_m1_logger


_log = get_m1_logger()


# ══════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════

FORMAT_AUTO = "auto"
FORMAT_BIN = "bin"
FORMAT_C_ESCAPE = "c"
FORMAT_HEX_ARRAY = "hex"

_VALID_FORMATS = frozenset(
    {FORMAT_AUTO, FORMAT_BIN, FORMAT_C_ESCAPE, FORMAT_HEX_ARRAY}
)

_MIN_SHELLCODE_SIZE = 1

_EXT_TO_FORMAT = {
    ".bin": FORMAT_BIN,
    ".raw": FORMAT_BIN,
    ".c": FORMAT_C_ESCAPE,
    ".h": FORMAT_C_ESCAPE,
    ".cs": FORMAT_HEX_ARRAY,
    ".txt": FORMAT_AUTO,
    ".text": FORMAT_AUTO,
}

# Khớp "unsigned char buf[] =" hoặc "byte[] name = new byte[] {"
_C_DECL_RE = re.compile(
    r"(?:unsigned\s+char|byte|uint8_t)\s+\w+\s*\[\s*\]\s*=",
    re.IGNORECASE,
)

# Khớp string literal "..."
_STRING_LITERAL_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')

# Khớp giá trị hex 0xHH
_HEX_VALUE_RE = re.compile(r"0[xX]([0-9a-fA-F]{1,2})")

# Khớp comment C (line + block)
_C_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)


# ══════════════════════════════════════════════════════════════════════════
# PUBLIC API
# ══════════════════════════════════════════════════════════════════════════

def parse_shellcode(
    path: str | Path,
    format: str | None = None,
) -> bytes:
    """
    Parse shellcode từ file — main entry point của Module 1.

    Args:
        path:   Đường dẫn file shellcode.
        format: None/"auto" để auto-detect, hoặc force "bin"/"c"/"hex".

    Returns:
        Raw shellcode bytes (đã normalize, sẵn sàng cho M2).

    Raises:
        InvalidInputError: File không tồn tại, rỗng, hoặc parse fail.
    """
    path = Path(path)

    if not path.exists():
        raise InvalidInputError(str(path), "file does not exist")
    if not path.is_file():
        raise InvalidInputError(str(path), "not a regular file")

    requested = (format or FORMAT_AUTO).lower()
    if requested not in _VALID_FORMATS:
        raise InvalidInputError(
            str(path),
            f"unknown format '{requested}'. "
            f"Valid: {sorted(_VALID_FORMATS - {FORMAT_AUTO})}",
        )

    resolved = requested if requested != FORMAT_AUTO else detect_format(path)
    _log.info("Parsing shellcode: %s (format=%s)", path.name, resolved)

    if resolved == FORMAT_BIN:
        return parse_bin(path)
    if resolved == FORMAT_C_ESCAPE:
        return parse_c_array(path)
    if resolved == FORMAT_HEX_ARRAY:
        return parse_hex_array(path)

    raise InvalidInputError(
        str(path),
        f"format '{resolved}' cannot be parsed. "
        f"File may be in unsupported format.",
    )


def detect_format(path: str | Path) -> str:
    """
    Auto-detect format từ extension và content.

    Returns: FORMAT_BIN | FORMAT_C_ESCAPE | FORMAT_HEX_ARRAY | "unknown"
    """
    path = Path(path)
    ext = path.suffix.lower()

    if ext in _EXT_TO_FORMAT and _EXT_TO_FORMAT[ext] != FORMAT_AUTO:
        return _EXT_TO_FORMAT[ext]

    # Fallback: đọc 512 bytes đầu để đoán content
    try:
        head = path.read_bytes()[:512]
    except OSError:
        return "unknown"

    if not head:
        return "unknown"

    # Check binary: có byte không printable
    printable = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}
    if any(b not in printable for b in head):
        return FORMAT_BIN

    # Text: check patterns
    try:
        text = head.decode("utf-8", errors="ignore")
    except UnicodeDecodeError:
        return FORMAT_BIN

    if _C_DECL_RE.search(text):
        # Phân biệt C escape vs hex array
        if "{" in text and re.search(r"0[xX][0-9a-fA-F]", text):
            return FORMAT_HEX_ARRAY
        if "\\x" in text or '\\0' in text:
            return FORMAT_C_ESCAPE

    if "{" in text and _HEX_VALUE_RE.search(text):
        return FORMAT_HEX_ARRAY

    if "\\x" in text:
        return FORMAT_C_ESCAPE

    return "unknown"


def parse_bin(path: str | Path) -> bytes:
    """
    Đọc binary raw shellcode.

    Raises:
        InvalidInputError: File rỗng hoặc đọc thất bại.
    """
    path = Path(path)
    try:
        data = path.read_bytes()
    except OSError as e:
        raise InvalidInputError(str(path), f"read error: {e}") from e

    if len(data) < _MIN_SHELLCODE_SIZE:
        raise InvalidInputError(str(path), "file is empty")

    _log.debug("Parsed binary: %d bytes", len(data))
    return data


def parse_c_array(path: str | Path) -> bytes:
    """
    Parse C escape format: `unsigned char buf[] = "\\xfc\\x48...";`

    Raises:
        InvalidInputError: Không tìm thấy declaration hoặc escape sai.
    """
    path = Path(path)
    text = _load_text(path)
    return _parse_c_array_from_text(text, source=str(path))


def parse_c_array_from_string(content: str) -> bytes:
    """Parse C array từ string — dùng cho testing."""
    return _parse_c_array_from_text(content, source="<string>")


def parse_hex_array(path: str | Path) -> bytes:
    """
    Parse hex array format: `byte[] buf = { 0xfc, 0x48, 0x83 };`

    Raises:
        InvalidInputError: Không tìm thấy `{...}` hoặc array rỗng.
    """
    path = Path(path)
    text = _load_text(path)
    return _parse_hex_array_from_text(text, source=str(path))


def parse_hex_array_from_string(content: str) -> bytes:
    """Parse hex array từ string — dùng cho testing."""
    return _parse_hex_array_from_text(content, source="<string>")


# ══════════════════════════════════════════════════════════════════════════
# INTERNAL — IO
# ══════════════════════════════════════════════════════════════════════════

def _load_text(path: Path) -> str:
    """Đọc file text, tự strip BOM (Windows hay thêm UTF-8 BOM)."""
    try:
        return path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as e:
        raise InvalidInputError(str(path), f"read error: {e}") from e


# ══════════════════════════════════════════════════════════════════════════
# INTERNAL — C ARRAY PARSING
# ══════════════════════════════════════════════════════════════════════════

def _parse_c_array_from_text(text: str, *, source: str) -> bytes:
    if not text.strip():
        raise InvalidInputError(source, "file is empty")

    match = _C_DECL_RE.search(text)
    if not match:
        raise InvalidInputError(
            source,
            "no C array declaration found "
            "(expected 'unsigned char buf[] = ...')",
        )

    # Chỉ parse phần sau dấu '='
    rest = text[match.end():]

    # Strip C comment (// và /* */) — nhưng bảo vệ string literals
    rest = _strip_comments_preserving_strings(rest)

    literals = _extract_string_literals(rest)
    if not literals:
        raise InvalidInputError(
            source, "no string literals found after declaration"
        )

    # Concat tất cả literals rồi decode escape
    result = b"".join(_parse_c_escape_string(lit) for lit in literals)

    if len(result) < _MIN_SHELLCODE_SIZE:
        raise InvalidInputError(source, "parsed shellcode is empty")

    _log.debug(
        "Parsed C array: %d bytes from %d literal(s)",
        len(result), len(literals),
    )
    return result


def _extract_string_literals(text: str) -> list[str]:
    """
    Extract các string literals liền nhau sau dấu '='.

    Cho phép:
        "abc" "def"           → ["abc", "def"]
        "abc"  // comment
        "def"                 → ["abc", "def"] (comment đã strip trước)

    Dừng khi gặp ';' hoặc token khác không phải string.
    """
    literals: list[str] = []
    pos = 0
    n = len(text)

    while pos < n:
        # Skip whitespace
        while pos < n and text[pos].isspace():
            pos += 1
        if pos >= n or text[pos] == ";":
            break

        if text[pos] == '"':
            m = _STRING_LITERAL_RE.match(text, pos)
            if m:
                literals.append(m.group(1))
                pos = m.end()
                continue
            break  # Malformed string

        # Token khác → không phải string concat, dừng
        break

    return literals


def _parse_c_escape_string(s: str) -> bytes:
    """
    Decode C escape sequences trong một string literal.

    Hỗ trợ: \\xHH, \\0, \\n, \\t, \\r, \\a, \\b, \\f, \\v, \\\\, \\", \\', \\NNN (octal)
    """
    result = bytearray()
    i = 0
    n = len(s)

    while i < n:
        ch = s[i]
        if ch != "\\":
            result.append(ord(ch) & 0xFF)
            i += 1
            continue

        if i + 1 >= n:
            raise InvalidInputError(
                "<string>", f"trailing backslash at position {i}"
            )

        nxt = s[i + 1]

        # \xHH
        if nxt in ("x", "X"):
            if i + 3 >= n:
                raise InvalidInputError(
                    "<string>", f"incomplete \\x at position {i}"
                )
            try:
                result.append(int(s[i + 2 : i + 4], 16))
            except ValueError as e:
                raise InvalidInputError(
                    "<string>",
                    f"invalid hex escape '\\x{s[i+2:i+4]}' at position {i}",
                ) from e
            i += 4
            continue

        # \NNN — octal
        if nxt.isdigit() and nxt < "8":
            j = i + 1
            while j < n and j < i + 4 and s[j].isdigit() and s[j] < "8":
                j += 1
            result.append(int(s[i + 1 : j], 8) & 0xFF)
            i = j
            continue

        # Named escapes
        escapes = {
            "0": 0x00, "n": 0x0A, "r": 0x0D, "t": 0x09,
            "a": 0x07, "b": 0x08, "f": 0x0C, "v": 0x0B,
            "\\": 0x5C, '"': 0x22, "'": 0x27, "?": 0x3F,
        }
        if nxt in escapes:
            result.append(escapes[nxt])
            i += 2
            continue

        # Unknown escape → giữ nguyên ký tự
        result.append(ord(nxt) & 0xFF)
        i += 2

    return bytes(result)


def _strip_comments_preserving_strings(text: str) -> str:
    """Xoá C comment nhưng giữ nguyên nội dung trong string literals."""
    result: list[str] = []
    i = 0
    n = len(text)
    in_string = False

    while i < n:
        ch = text[i]

        if ch == '"' and (i == 0 or text[i - 1] != "\\"):
            in_string = not in_string
            result.append(ch)
            i += 1
            continue

        if not in_string:
            # Line comment
            if text[i : i + 2] == "//":
                while i < n and text[i] != "\n":
                    i += 1
                continue
            # Block comment
            if text[i : i + 2] == "/*":
                end = text.find("*/", i + 2)
                i = end + 2 if end != -1 else n
                continue

        result.append(ch)
        i += 1

    return "".join(result)


# ══════════════════════════════════════════════════════════════════════════
# INTERNAL — HEX ARRAY PARSING
# ══════════════════════════════════════════════════════════════════════════

def _parse_hex_array_from_text(text: str, *, source: str) -> bytes:
    if not text.strip():
        raise InvalidInputError(source, "file is empty")

    # Tìm '{' đầu tiên sau dấu '='
    eq_idx = text.find("=")
    start = eq_idx if eq_idx >= 0 else 0

    brace_start = text.find("{", start)
    if brace_start == -1:
        raise InvalidInputError(
            source,
            "no '{' found (expected hex array like '{ 0xfc, 0x48 }')",
        )

    brace_end = _find_matching_brace(text, brace_start)
    if brace_end == -1:
        raise InvalidInputError(source, "unmatched '{' in hex array")

    body = text[brace_start + 1 : brace_end]
    hex_values = _HEX_VALUE_RE.findall(body)

    if not hex_values:
        raise InvalidInputError(source, "no hex values found in array")

    result = bytes(int(h, 16) for h in hex_values)

    if len(result) < _MIN_SHELLCODE_SIZE:
        raise InvalidInputError(source, "parsed shellcode is empty")

    _log.debug("Parsed hex array: %d bytes", len(result))
    return result


def _find_matching_brace(text: str, start: int) -> int:
    """Tìm vị trí '{' đóng tương ứng với '{' mở tại start."""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


# ══════════════════════════════════════════════════════════════════════════
# EXPORTS
# ══════════════════════════════════════════════════════════════════════════

__all__ = [
    # Constants
    "FORMAT_AUTO",
    "FORMAT_BIN",
    "FORMAT_C_ESCAPE",
    "FORMAT_HEX_ARRAY",
    # Public API
    "parse_shellcode",
    "detect_format",
    "parse_bin",
    "parse_c_array",
    "parse_c_array_from_string",
    "parse_hex_array",
    "parse_hex_array_from_string",
]