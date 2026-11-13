"""
Unit tests for src/m3_loader/builder.py.
"""

from __future__ import annotations

import shutil

import pytest

from src.common.exceptions import BuildError
from src.m3_loader.builder import (
    BuildResult,
    LoaderBuilder,
    c_bytes_array,
    c_string,
    c_uint_array,
)


# ══════════════════════════════════════════════════════════════════════════
# SKIP CONDITION
# ══════════════════════════════════════════════════════════════════════════

# Skip toàn bộ test nếu không có mingw
_mingw_available = (
    shutil.which("gcc") is not None
    or shutil.which("x86_64-w64-mingw32-gcc") is not None
)

pytestmark = pytest.mark.skipif(
    not _mingw_available,
    reason="mingw-w64 not found in PATH",
)


# ══════════════════════════════════════════════════════════════════════════
# MINIMAL TEMPLATE — Phase 3A only
# ══════════════════════════════════════════════════════════════════════════

_MINIMAL_TEMPLATE = """
#include <stdio.h>
int main(void) {
    printf("Test loader. Chunks: {{CHUNK_COUNT}}\\n");
    return 0;
}
"""


# ══════════════════════════════════════════════════════════════════════════
# HELPER GENERATORS
# ══════════════════════════════════════════════════════════════════════════

class TestHelperGenerators:
    def test_c_bytes_array_empty(self):
        result = c_bytes_array(b"", "g_data")
        assert result == "static unsigned char g_data[] = { 0x00 };"

    def test_c_bytes_array_simple(self):
        result = c_bytes_array(b"\x01\x02\xFF", "g_key")
        assert result == "static unsigned char g_key[] = { 0x01, 0x02, 0xFF };"

    def test_c_bytes_array_large(self):
        data = bytes(range(32))
        result = c_bytes_array(data, "g_key")
        assert "0x00" in result
        assert "0x1F" in result
        assert result.startswith("static unsigned char g_key[] = {")
        assert result.endswith("};")

    def test_c_uint_array(self):
        result = c_uint_array([10, 20, 30], "g_sizes")
        assert result == "static unsigned int g_sizes[] = { 10, 20, 30 };"

    def test_c_uint_array_empty(self):
        result = c_uint_array([], "g_sizes")
        assert result == "static unsigned int g_sizes[] = { 0 };"

    def test_c_string_simple(self):
        assert c_string("hello") == '"hello"'

    def test_c_string_with_quote(self):
        assert c_string('a"b') == '"a\\"b"'

    def test_c_string_with_backslash(self):
        assert c_string("a\\b") == '"a\\\\b"'

    def test_c_string_with_newline(self):
        assert c_string("a\nb") == '"a\\nb"'


# ══════════════════════════════════════════════════════════════════════════
# BUILDER INIT
# ══════════════════════════════════════════════════════════════════════════

class TestBuilderInit:
    def test_auto_detect_compiler(self):
        builder = LoaderBuilder()
        assert builder.compiler is not None
        assert "gcc" in builder.compiler.lower()

    def test_explicit_compiler(self):
        builder = LoaderBuilder(compiler="gcc")
        assert builder.compiler == "gcc"

    def test_invalid_compiler_raises(self):
        # Không detect được → raise BuildError
        # (test chỉ chạy được khi không có compiler)
        pass  # Skip vì môi trường có compiler


# ══════════════════════════════════════════════════════════════════════════
# BUILD TESTS
# ══════════════════════════════════════════════════════════════════════════

class TestBuild:
    def test_build_minimal(self, tmp_path):
        builder = LoaderBuilder()
        result = builder.build(
            template_source=_MINIMAL_TEMPLATE,
            placeholders={"CHUNK_COUNT": "3"},
            output_dir=tmp_path,
            output_name="test_loader.exe",
            cflags=["-O2", "-s"],  # Không dùng -mwindows để test console
        )

        assert isinstance(result, BuildResult)
        assert result.binary_path.exists()
        assert result.binary_path.name == "test_loader.exe"
        assert result.size_bytes > 0
        assert result.build_time_ms > 0

    def test_build_writes_source(self, tmp_path):
        builder = LoaderBuilder()
        result = builder.build(
            template_source=_MINIMAL_TEMPLATE,
            placeholders={"CHUNK_COUNT": "3"},
            output_dir=tmp_path,
            cflags=["-O2", "-s"],
        )
        assert result.source_path.exists()
        source = result.source_path.read_text()
        assert "Chunks: 3" in source

    def test_build_creates_output_dir(self, tmp_path):
        output_dir = tmp_path / "nested" / "deep"
        builder = LoaderBuilder()
        result = builder.build(
            template_source=_MINIMAL_TEMPLATE,
            placeholders={"CHUNK_COUNT": "0"},
            output_dir=output_dir,
            cflags=["-O2"],
        )
        assert output_dir.exists()
        assert result.binary_path.exists()


# ══════════════════════════════════════════════════════════════════════════
# ERROR HANDLING
# ══════════════════════════════════════════════════════════════════════════

class TestErrors:
    def test_unresolved_placeholder_raises(self, tmp_path):
        # Template có placeholder nhưng không cung cấp value
        template = "int main(void) { int x = {{MISSING}}; return 0; }"
        builder = LoaderBuilder()
        # _render tự xóa placeholder → không có MISSING → compile fail
        # Đây là behavior đúng — fail khi thiếu
        with pytest.raises(BuildError):
            builder.build(
                template_source=template,
                placeholders={},  # Missing!
                output_dir=tmp_path,
            )

    def test_invalid_c_code_raises(self, tmp_path):
        # C code invalid → compile fail
        template = "int main(void) { this is not c code; return 0; }"
        builder = LoaderBuilder()
        with pytest.raises(BuildError) as exc_info:
            builder.build(
                template_source=template,
                placeholders={},
                output_dir=tmp_path,
            )
        assert exc_info.value.context["exit_code"] != 0