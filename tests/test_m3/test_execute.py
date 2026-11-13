"""Unit tests for src/m3_loader/execute.py."""

from __future__ import annotations

import shutil

import pytest

from src.m3_loader.execute import (
    generate_execute_stub_createthread,
    generate_full_execute_source,
    generate_main_body_execute,
)


_mingw_available = (
    shutil.which("gcc") is not None
    or shutil.which("x86_64-w64-mingw32-gcc") is not None
)


class TestExecuteStubGeneration:
    def test_stub_has_all_functions(self):
        code = generate_execute_stub_createthread()
        
        # Phải dùng Syscall wrappers
        assert "sys_NtAllocateVirtualMemory" in code
        assert "sys_NtProtectVirtualMemory" in code
        
        # Vẫn dùng CreateThread và Wait
        assert "CreateThread" in code
        assert "WaitForSingleObject" in code
        
        # Các cờ cấp phát bộ nhớ
        assert "PAGE_READWRITE" in code
        assert "PAGE_EXECUTE_READ" in code

        # KHÔNG ĐƯỢC phép có các hàm Win32 cũ này nữa (đã bị bypass)
        assert "VirtualAlloc" not in code
        assert "VirtualProtect" not in code

    def test_stub_no_rwx(self):
        """KHÔNG được dùng PAGE_EXECUTE_READWRITE (RWX pattern)."""
        code = generate_execute_stub_createthread()
        assert "PAGE_EXECUTE_READWRITE" not in code

    def test_main_body_prints(self):
        code = generate_main_body_execute()
        assert "executing" in code.lower()
        assert "execute_shellcode_createthread" in code


class TestFullSourceGeneration:
    def test_basic_source(self):
        shellcode = b"\x90\x90\xC3"  # NOP NOP RET
        source = generate_full_execute_source(shellcode)
        assert "g_shellcode[]" in source
        assert "g_shellcode_len = 3" in source
        assert "int main(void)" in source
        assert "execute_shellcode_createthread" in source

    def test_source_has_correct_size(self):
        shellcode = b"\x90" * 100
        source = generate_full_execute_source(shellcode)
        assert "g_shellcode_len = 100" in source

    @pytest.mark.parametrize("invalid_phase", [
        "3c3",          # beyond valid range
        "3c0",          # before valid range
        "3C1",          # uppercase (case-sensitive)
        "createthread", # word
        "",             # empty
        "apc",          # partial match
    ])
    def test_invalid_phase_raises(self, invalid_phase):
        """Phase phải là '3c1' hoặc '3c2' — giá trị khác raise ValueError."""
        with pytest.raises(ValueError, match="phase must be"):
            generate_full_execute_source(b"\x90", phase=invalid_phase)

    def test_source_includes_windows_h(self):
        source = generate_full_execute_source(b"\xC3")
        assert "#include <windows.h>" in source

class TestApсStub:
    def test_apc_has_all_functions(self):
        from src.m3_loader.execute import generate_execute_stub_apc
        code = generate_execute_stub_apc()
        assert "QueueUserAPC" in code
        assert "SleepEx" in code
        assert "apc_shellcode_callback" in code

    def test_apc_no_createthread(self):
        """APC KHÔNG được gọi CreateThread."""
        from src.m3_loader.execute import generate_execute_stub_apc
        code = generate_execute_stub_apc()
        assert "CreateThread" not in code

    def test_apc_no_rwx(self):
        from src.m3_loader.execute import generate_execute_stub_apc
        code = generate_execute_stub_apc()
        assert "PAGE_EXECUTE_READWRITE" not in code

    def test_full_source_3c2(self):
        from src.m3_loader.execute import generate_full_execute_source
        source = generate_full_execute_source(b"\xC3", phase="3c2")
        assert "execute_shellcode_apc" in source
        assert "QueueUserAPC" in source
        assert "APC Injection" in source

    def test_full_source_3c2_has_shellcode(self):
        from src.m3_loader.execute import generate_full_execute_source
        shellcode = b"\x90" * 64
        source = generate_full_execute_source(shellcode, phase="3c2")
        assert "g_shellcode_len = 64" in source