"""
Unit tests for src/m1_template/parser.py.

Coverage:
- parse_bin: valid, empty, missing, large
- parse_c_array: escape format, multiline, concat, null bytes, special escapes
- parse_hex_array: basic, multiline, 1-digit hex
- parse_shellcode: auto-detect, explicit format, error cases
- detect_format: extension-based, content-based
- edge cases: comment xen kẽ, malformed input
"""

from __future__ import annotations

import pytest

from src.m1_template.parser import (
    FORMAT_AUTO,
    FORMAT_BIN,
    FORMAT_C_ESCAPE,
    FORMAT_HEX_ARRAY,
    detect_format,
    parse_bin,
    parse_c_array,
    parse_c_array_from_string,
    parse_hex_array,
    parse_hex_array_from_string,
    parse_shellcode,
)
from src.common.exceptions import InvalidInputError


# ══════════════════════════════════════════════════════════════════════════
# FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def sample_bytes() -> bytes:
    """Shellcode mẫu 8 bytes."""
    return bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0, 0xE8, 0xCC, 0x00])


@pytest.fixture
def bin_file(tmp_path, sample_bytes):
    path = tmp_path / "shell.bin"
    path.write_bytes(sample_bytes)
    return path


@pytest.fixture
def c_file(tmp_path):
    path = tmp_path / "shell.c"
    path.write_text(
        r'unsigned char buf[] = "\xfc\x48\x83\xe4\xf0\xe8\xcc\x00";',
        encoding="utf-8",
    )
    return path


@pytest.fixture
def hex_file(tmp_path):
    path = tmp_path / "shell.cs"
    path.write_text(
        "byte[] buf = { 0xfc, 0x48, 0x83, 0xe4, 0xf0, 0xe8, 0xcc, 0x00 };",
        encoding="utf-8",
    )
    return path


# ══════════════════════════════════════════════════════════════════════════
# parse_bin
# ══════════════════════════════════════════════════════════════════════════

class TestParseBin:
    def test_returns_file_content(self, bin_file, sample_bytes):
        assert parse_bin(bin_file) == sample_bytes

    def test_empty_file_raises(self, tmp_path):
        path = tmp_path / "empty.bin"
        path.write_bytes(b"")
        with pytest.raises(InvalidInputError, match="empty"):
            parse_bin(path)

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(InvalidInputError, match="read error"):
            parse_bin(tmp_path / "nonexistent.bin")

    def test_large_file(self, tmp_path):
        data = bytes(range(256)) * 100  # 25600 bytes
        path = tmp_path / "large.bin"
        path.write_bytes(data)
        assert parse_bin(path) == data


# ══════════════════════════════════════════════════════════════════════════
# parse_c_array
# ══════════════════════════════════════════════════════════════════════════

class TestParseCArray:
    def test_single_line(self, tmp_path):
        path = tmp_path / "x.c"
        path.write_text(r'unsigned char buf[] = "\xfc\x48\x83";')
        assert parse_c_array(path) == bytes([0xFC, 0x48, 0x83])

    def test_multiline_concatenation(self, tmp_path):
        path = tmp_path / "x.c"
        path.write_text(
            'unsigned char buf[] =\n'
            '"\\xfc\\x48\\x83"\n'
            '"\\xe4\\xf0\\xe8";\n'
        )
        assert parse_c_array(path) == bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0, 0xE8])

    def test_uppercase_hex(self, tmp_path):
        path = tmp_path / "x.c"
        path.write_text(r'unsigned char buf[] = "\xFC\x48\xAB";')
        assert parse_c_array(path) == bytes([0xFC, 0x48, 0xAB])

    def test_null_bytes(self, tmp_path):
        path = tmp_path / "x.c"
        path.write_text(r'unsigned char buf[] = "\x00\x00\xfc";')
        assert parse_c_array(path) == bytes([0x00, 0x00, 0xFC])

    def test_named_escapes(self, tmp_path):
        path = tmp_path / "x.c"
        path.write_text(r'unsigned char buf[] = "\xfc\n\t\r";')
        assert parse_c_array(path) == bytes([0xFC, 0x0A, 0x09, 0x0D])

    def test_escaped_quote_and_backslash(self, tmp_path):
        path = tmp_path / "x.c"
        path.write_text(r'unsigned char buf[] = "\"\\\x41";')
        # \" → 0x22, \\ → 0x5C, A → 0x41
        assert parse_c_array(path) == bytes([0x22, 0x5C, 0x41])

    def test_comment_between_literals(self, tmp_path):
        path = tmp_path / "x.c"
        path.write_text(
            'unsigned char buf[] =\n'
            '"\\xfc\\x48"  // first part\n'
            '"\\x83";     // second part\n'
        )
        assert parse_c_array(path) == bytes([0xFC, 0x48, 0x83])

    def test_block_comment_around(self, tmp_path):
        path = tmp_path / "x.c"
        path.write_text(
            '/* header */\n'
            'unsigned char buf[] = "\\xfc\\x48";\n'
            '/* footer */\n'
        )
        assert parse_c_array(path) == bytes([0xFC, 0x48])

    def test_no_declaration_raises(self, tmp_path):
        path = tmp_path / "x.c"
        path.write_text('int main() { return 0; }')
        with pytest.raises(InvalidInputError, match="no C array declaration"):
            parse_c_array(path)

    def test_empty_file_raises(self, tmp_path):
        path = tmp_path / "x.c"
        path.write_text("")
        with pytest.raises(InvalidInputError, match="empty"):
            parse_c_array(path)

    def test_incomplete_hex_escape_raises(self):
        with pytest.raises(InvalidInputError, match="incomplete"):
            parse_c_array_from_string(r'unsigned char buf[] = "\x4";')

    def test_invalid_hex_escape_raises(self):
        with pytest.raises(InvalidInputError, match="invalid hex"):
            parse_c_array_from_string(r'unsigned char buf[] = "\xZZ";')

    def test_from_string_helper(self):
        result = parse_c_array_from_string(r'unsigned char buf[] = "\xAA\xBB";')
        assert result == bytes([0xAA, 0xBB])


# ══════════════════════════════════════════════════════════════════════════
# parse_hex_array
# ══════════════════════════════════════════════════════════════════════════

class TestParseHexArray:
    def test_basic(self, hex_file):
        assert parse_hex_array(hex_file) == bytes(
            [0xFC, 0x48, 0x83, 0xE4, 0xF0, 0xE8, 0xCC, 0x00]
        )

    def test_uppercase_hex(self, tmp_path):
        path = tmp_path / "x.cs"
        path.write_text("byte[] buf = { 0xFC, 0xAB };")
        assert parse_hex_array(path) == bytes([0xFC, 0xAB])

    def test_multiline(self, tmp_path):
        path = tmp_path / "x.cs"
        path.write_text(
            "byte[] buf = {\n"
            "    0xfc, 0x48,\n"
            "    0x83, 0xe4\n"
            "};"
        )
        assert parse_hex_array(path) == bytes([0xFC, 0x48, 0x83, 0xE4])

    def test_with_type_annotation(self, tmp_path):
        path = tmp_path / "x.cs"
        path.write_text("byte[] buf = new byte[2] { 0x11, 0x22 };")
        assert parse_hex_array(path) == bytes([0x11, 0x22])

    def test_no_braces_raises(self, tmp_path):
        path = tmp_path / "x.cs"
        path.write_text("int x = 5;")
        with pytest.raises(InvalidInputError, match="no '{'"):
            parse_hex_array(path)

    def test_empty_array_raises(self, tmp_path):
        path = tmp_path / "x.cs"
        path.write_text("byte[] buf = { };")
        with pytest.raises(InvalidInputError, match="no hex values"):
            parse_hex_array(path)

    def test_unmatched_brace_raises(self, tmp_path):
        path = tmp_path / "x.cs"
        path.write_text("byte[] buf = { 0xFC, 0x48;")
        with pytest.raises(InvalidInputError, match="unmatched"):
            parse_hex_array(path)


# ══════════════════════════════════════════════════════════════════════════
# detect_format
# ══════════════════════════════════════════════════════════════════════════

class TestDetectFormat:
    def test_bin_extension(self, bin_file):
        assert detect_format(bin_file) == FORMAT_BIN

    def test_c_extension(self, c_file):
        assert detect_format(c_file) == FORMAT_C_ESCAPE

    def test_cs_extension(self, hex_file):
        assert detect_format(hex_file) == FORMAT_HEX_ARRAY

    def test_txt_with_escape_content(self, tmp_path):
        path = tmp_path / "x.txt"
        path.write_text(r'unsigned char buf[] = "\xfc\x48";')
        assert detect_format(path) == FORMAT_C_ESCAPE

    def test_txt_with_hex_content(self, tmp_path):
        path = tmp_path / "x.txt"
        path.write_text("byte[] buf = { 0xfc, 0x48 };")
        assert detect_format(path) == FORMAT_HEX_ARRAY

    def test_txt_with_binary_content(self, tmp_path):
        path = tmp_path / "x.txt"
        path.write_bytes(b"\xfc\x48\x83\xe4\xf0\x00\x00")
        assert detect_format(path) == FORMAT_BIN

    def test_unknown_content(self, tmp_path):
        path = tmp_path / "x.txt"
        path.write_text("hello world, nothing here")
        assert detect_format(path) == "unknown"


# ══════════════════════════════════════════════════════════════════════════
# parse_shellcode — orchestration
# ══════════════════════════════════════════════════════════════════════════

class TestParseShellcode:
    def test_auto_detect_bin(self, bin_file, sample_bytes):
        assert parse_shellcode(bin_file) == sample_bytes

    def test_auto_detect_c(self, c_file):
        assert parse_shellcode(c_file) == bytes(
            [0xFC, 0x48, 0x83, 0xE4, 0xF0, 0xE8, 0xCC, 0x00]
        )

    def test_auto_detect_hex(self, hex_file):
        assert parse_shellcode(hex_file) == bytes(
            [0xFC, 0x48, 0x83, 0xE4, 0xF0, 0xE8, 0xCC, 0x00]
        )

    def test_explicit_format_overrides_extension(self, tmp_path, sample_bytes):
        # File .txt chứa binary nhưng force format "bin"
        path = tmp_path / "ambiguous.txt"
        path.write_bytes(sample_bytes)
        assert parse_shellcode(path, format=FORMAT_BIN) == sample_bytes

    def test_unknown_format_raises(self, tmp_path):
        path = tmp_path / "x.txt"
        path.write_text("nothing useful here")
        with pytest.raises(InvalidInputError, match="cannot be parsed"):
            parse_shellcode(path)

    def test_invalid_format_arg_raises(self, bin_file):
        with pytest.raises(InvalidInputError, match="unknown format"):
            parse_shellcode(bin_file, format="nonsense")

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(InvalidInputError, match="does not exist"):
            parse_shellcode(tmp_path / "missing.bin")

    def test_directory_path_raises(self, tmp_path):
        with pytest.raises(InvalidInputError, match="not a regular file"):
            parse_shellcode(tmp_path)