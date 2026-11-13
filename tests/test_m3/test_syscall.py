"""Unit tests for src/m3_loader/syscall.py."""

from __future__ import annotations

import shutil

import pytest

from src.m3_loader.syscall import generate_syscall_stub


class TestSyscallStub:
    def test_has_resolve_function(self):
        code = generate_syscall_stub()
        assert "resolve_ssn" in code
        assert "GetModuleHandleA" in code
        assert "GetProcAddress" in code

    def test_has_syscall_asm(self):
        code = generate_syscall_stub()
        assert "syscall\\n" in code or "syscall\n" in code
        assert "mov r10, rdx" in code
        assert "mov eax, ecx" in code

    def test_has_wrappers(self):
        code = generate_syscall_stub()
        assert "sys_NtAllocateVirtualMemory" in code
        assert "sys_NtProtectVirtualMemory" in code
        assert "sys_NtCreateThreadEx" in code

    def test_uses_ntdll(self):
        code = generate_syscall_stub()
        assert "ntdll.dll" in code