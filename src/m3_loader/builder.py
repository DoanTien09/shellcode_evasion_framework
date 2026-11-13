"""
Loader builder — render C template và compile với mingw-w64.

Đây là file QUAN TRỌNG NHẤT của M3 vì tất cả các stub khác đều phụ thuộc
vào khả năng compile thành công.

Flow:
    template (str) → render placeholders → C source → compile → .exe
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import platform
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from src.common.exceptions import BuildError
from src.common.logger import get_m3_logger


_log = get_m3_logger()


# ══════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════

# Patterns để tìm mingw compiler (theo thứ tự ưu tiên)
_MINGW_CANDIDATES = [
    "x86_64-w64-mingw32-gcc",  # Cross-compiler từ Linux/MSYS2
    "gcc",                      # MinGW gcc trực tiếp
]

# Flags compile mặc định
_DEFAULT_CFLAGS = [
    "-O2",              # Optimization level 2
    "-s",               # Strip symbols (giảm size)
    "-mwindows",        # Windows subsystem (không hiện console khi chạy .exe)
                        # Note: Phase 3A dùng -mconsole để debug, Phase 3F đổi lại
]

_DEFAULT_LDFLAGS = [
    "-lbcrypt",         # BCrypt library (dùng cho SHA256, HMAC nếu cần)
    "-lws2_32",         # Winsock (cho shellcode C2)
]

# Timeout compile — tránh treo vô hạn
_COMPILE_TIMEOUT_SECONDS = 120

# Placeholder regex — match {{NAME}}
_PLACEHOLDER_RE = re.compile(r"\{\{([A-Z_][A-Z0-9_]*)\}\}")


# ══════════════════════════════════════════════════════════════════════════
# BUILD RESULT
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class BuildResult:
    """
    Kết quả build loader.

    Attributes:
        binary_path:    Path đến file .exe đã compile.
        source_path:    Path đến file .c source.
        compiler:       Compiler đã dùng.
        cflags:         Flags đã dùng.
        size_bytes:     Size của .exe (bytes).
        build_time_ms:  Thời gian compile (milliseconds).
    """

    binary_path: Path
    source_path: Path
    compiler: str
    cflags: list[str]
    size_bytes: int
    build_time_ms: float

    def to_dict(self) -> dict:
        return {
            "binary": str(self.binary_path),
            "source": str(self.source_path),
            "compiler": self.compiler,
            "cflags": self.cflags,
            "size_bytes": self.size_bytes,
            "build_time_ms": round(self.build_time_ms, 1),
        }


# ══════════════════════════════════════════════════════════════════════════
# BUILDER
# ══════════════════════════════════════════════════════════════════════════

class LoaderBuilder:
    """
    Compile C template → Windows .exe.

    Usage:
        builder = LoaderBuilder()
        result = builder.build(
            template_source=open("template.c.tpl").read(),
            placeholders={
                "KEY_BYTES": "static unsigned char g_key[] = { 0x01, 0x02 };",
                "CHUNK_COUNT": "3",
                # ... etc
            },
            output_dir="output/loaders/",
        )
    """

    def __init__(self, compiler: Optional[str] = None) -> None:
        """
        Initialize builder.

        Args:
            compiler: Đường dẫn compiler. Nếu None → auto-detect.

        Raises:
            BuildError: Không tìm thấy compiler.
        """
        self.compiler = compiler or self._detect_compiler()
        _log.info("LoaderBuilder initialized (compiler=%s)", self.compiler)

    # ══════════════════════════════════════════════════════════════════════
    # PUBLIC API
    # ══════════════════════════════════════════════════════════════════════

    def build(
        self,
        template_source: str,
        placeholders: dict[str, str],
        output_dir: str | Path = "output/loaders",
        output_name: Optional[str] = None,
        cflags: Optional[list[str]] = None,
        ldflags: Optional[list[str]] = None,
    ) -> BuildResult:
        """
        Render template → compile → trả về kết quả.

        Args:
            template_source:  Nội dung template (đã đọc từ .tpl).
            placeholders:     Dict {name: value} để thay `{{name}}`.
            output_dir:       Thư mục chứa output.
            output_name:      Tên file .exe. Nếu None → auto-generate.
            cflags:           Override CFLAGS default.
            ldflags:          Override LDFLAGS default.

        Returns:
            BuildResult với path đến .exe và metadata.

        Raises:
            BuildError: Placeholder thiếu, compile fail, hoặc timeout.
        """
        import time

        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        # 1. Render template
        rendered = self._render(template_source, placeholders)
        self._validate_no_unresolved(rendered)

        # 2. Generate output paths
        if output_name is None:
            output_name = "loader.exe"
        binary_path = output_dir / output_name
        source_path = output_dir / output_name.replace(".exe", ".c")

        # 3. Write source
        source_path.write_text(rendered, encoding="utf-8")
        _log.debug("Wrote C source: %s (%d bytes)", source_path, len(rendered))

        # 4. Compile
        cflags = cflags or _DEFAULT_CFLAGS
        ldflags = ldflags or _DEFAULT_LDFLAGS

        cmd = [self.compiler, *cflags, str(source_path), "-o", str(binary_path), *ldflags]
        _log.info("Compiling: %s", " ".join(cmd))

        start = time.perf_counter()
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                timeout=_COMPILE_TIMEOUT_SECONDS,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        except subprocess.TimeoutExpired as e:
            raise BuildError(
                compiler=self.compiler,
                exit_code=-1,
                stderr=f"Compile timeout after {_COMPILE_TIMEOUT_SECONDS}s",
                cmd=cmd,
            ) from e
        except FileNotFoundError as e:
            raise BuildError(
                compiler=self.compiler,
                exit_code=-1,
                stderr=f"Compiler not found: {e}",
                cmd=cmd,
            ) from e

        elapsed_ms = (time.perf_counter() - start) * 1000

        # 5. Check result
        if proc.returncode != 0:
            raise BuildError(
                compiler=self.compiler,
                exit_code=proc.returncode,
                stderr=proc.stderr or proc.stdout or "(no output)",
                cmd=cmd,
            )

        if not binary_path.exists():
            raise BuildError(
                compiler=self.compiler,
                exit_code=proc.returncode,
                stderr="Compile reported success but binary not found",
                cmd=cmd,
            )

        size = binary_path.stat().st_size
        _log.info(
            "Build OK: %s (%d bytes, %.0fms)",
            binary_path.name, size, elapsed_ms,
        )

        return BuildResult(
            binary_path=binary_path,
            source_path=source_path,
            compiler=self.compiler,
            cflags=cflags,
            size_bytes=size,
            build_time_ms=elapsed_ms,
        )

    # ══════════════════════════════════════════════════════════════════════
    # TEMPLATE RENDERING
    # ══════════════════════════════════════════════════════════════════════

    def _render(
        self, template: str, placeholders: dict[str, str]
    ) -> str:
        """
        Thay `{{NAME}}` bằng value.

        Placeholder không có trong dict → thay bằng empty string.
        Đây là intentional: cho phép template dùng placeholder optional.
        """
        result = template
        for name, value in placeholders.items():
            result = result.replace(f"{{{{{name}}}}}", value)

        # Optional placeholders → empty
        result = _PLACEHOLDER_RE.sub("", result)
        return result

    def _validate_no_unresolved(self, rendered: str) -> None:
        """Verify không còn `{{NAME}}` nào trong output."""
        leftover = _PLACEHOLDER_RE.findall(rendered)
        if leftover:
            raise BuildError(
                compiler=self.compiler,
                exit_code=-1,
                stderr=f"Unresolved placeholders after render: {leftover}",
            )

    # ══════════════════════════════════════════════════════════════════════
    # COMPILER DETECTION
    # ══════════════════════════════════════════════════════════════════════

    def _detect_compiler(self) -> str:
        """Auto-detect compiler từ PATH."""
        if platform.system() == "Windows":
            candidates = ["x86_64-w64-mingw32-gcc", "gcc"]
        else:
            # Trên Linux/Kali, BẮT BUỘC dùng cross-compiler, không dùng gcc mặc định
            candidates = ["x86_64-w64-mingw32-gcc"]

        for candidate in candidates:
            path = shutil.which(candidate)
            if path:
                _log.info("Auto-detected compiler: %s", path)
                return path

        raise BuildError(
            compiler="<auto-detect>",
            exit_code=-1,
            stderr=(
                f"No suitable mingw compiler found in PATH (OS={platform.system()}). "
                f"Tried: {', '.join(candidates)}. "
                "On Linux: run 'sudo apt install mingw-w64'."
            ),
        )


# ══════════════════════════════════════════════════════════════════════════
# HELPERS — Sinh C source từ Python values
# ══════════════════════════════════════════════════════════════════════════

def c_bytes_array(
    data: bytes, name: str, prefix: str = "static unsigned char"
) -> str:
    """
    Sinh C array declaration từ bytes.

    Args:
        data:   Bytes cần encode.
        name:   Tên C variable.
        prefix: Type prefix (mặc định "static unsigned char").

    Returns:
        C declaration string. Ví dụ:
        `static unsigned char g_key[] = { 0x01, 0x02, 0x03 };`
    """
    if not data:
        return f"{prefix} {name}[] = {{ 0x00 }};"
    hex_values = ", ".join(f"0x{b:02X}" for b in data)
    return f"{prefix} {name}[] = {{ {hex_values} }};"


def c_uint_array(values: list[int], name: str) -> str:
    """Sinh C array declaration từ list int."""
    if not values:
        return f"static unsigned int {name}[] = {{ 0 }};"
    return (
        f"static unsigned int {name}[] = "
        f"{{ {', '.join(str(v) for v in values)} }};"
    )


def c_string(value: str) -> str:
    """Sinh C string literal, escape ký tự đặc biệt."""
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


__all__ = [
    "LoaderBuilder",
    "BuildResult",
    "c_bytes_array",
    "c_uint_array",
    "c_string",
]