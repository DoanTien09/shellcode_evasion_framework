from __future__ import annotations

from src.common.logger import get_m3_logger

_log = get_m3_logger()

def generate_cleanup_stub() -> str:
    return r"""

static void secure_zero_memory(void* ptr, size_t size) {
    volatile char* vptr = (volatile char*)ptr;
    while (size--) {
        *vptr++ = 0;
    }
}

void cleanup_traces(void* exec_mem, size_t mem_size) {
    if (exec_mem && mem_size > 0) {
        // Xóa rỗng vùng nhớ chứa shellcode
        secure_zero_memory(exec_mem, mem_size);
        
        // Giải phóng vùng nhớ
        VirtualFree(exec_mem, 0, MEM_RELEASE);
    }
}
"""