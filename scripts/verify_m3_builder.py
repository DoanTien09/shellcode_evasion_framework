"""
Manual verification cho src/m3_loader/builder.py.

Test end-to-end: template → render → compile → chạy .exe → verify output.
"""

import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.m3_loader.builder import (
    LoaderBuilder,
    c_bytes_array,
    c_string,
    c_uint_array,
)


TEMPLATE = """
#include <stdio.h>
#include <stdint.h>

// Injected by M2 — array declarations only
{{KEY_BYTES}}
{{IVS}}
{{CHUNK_SIZES}}

int main(void) {
    // Auto-compute từ array size — không cần placeholder
    unsigned int chunk_count = sizeof(g_chunk_sizes) / sizeof(g_chunk_sizes[0]);
    unsigned int total_size = 0;
    for (unsigned int i = 0; i < chunk_count; i++) {
        total_size += g_chunk_sizes[i];
    }

    printf("[+] Loader running\\n");
    printf("[+] Chunks: %u\\n", chunk_count);
    printf("[+] Total size: %u\\n", total_size);
    printf("[+] Key[0]: 0x%02X\\n", g_key[0]);
    printf("[+] Chunk[0] size: %u\\n", g_chunk_sizes[0]);
    return 0;
}
"""


def main() -> None:
    print("=" * 60)
    print("MANUAL VERIFICATION — M3 Builder")
    print("=" * 60)

    # Chuẩn bị placeholders (giả lập M2 output)
    key = b"\xAA\xBB\xCC\xDD" + bytes(28)  # 32 bytes
    ivs = [
        b"\x01\x02\x03\x04" * 4,  # 16 bytes
        b"\x05\x06\x07\x08" * 4,
    ]
    chunk_sizes = [128, 200]

    placeholders = {
        "KEY_BYTES": c_bytes_array(key, "g_key"),
        "IVS": (
            "static unsigned char g_ivs[][16] = {\n"
            '    { 0x01, 0x02, 0x03, 0x04, /* ... */ },\n'
            '    { 0x05, 0x06, 0x07, 0x08, /* ... */ },\n'
            "};"
        ),
        "CHUNK_SIZES": c_uint_array(chunk_sizes, "g_chunk_sizes"),
    }

    # Build
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        builder = LoaderBuilder()
        result = builder.build(
            template_source=TEMPLATE,
            placeholders=placeholders,
            output_dir=tmp,
            output_name="verify_loader.exe",
            cflags=["-O2", "-s"],  # Console subsystem để chạy thấy output
        )

        print(f"\n[Build Result]")
        print(f"  Binary: {result.binary_path}")
        print(f"  Size: {result.size_bytes} bytes")
        print(f"  Build time: {result.build_time_ms:.0f}ms")
        print(f"  Compiler: {result.compiler}")

        # Verify source
        print(f"\n[Source Preview]")
        source = result.source_path.read_text()
        for line in source.split("\n")[:20]:
            print(f"  {line}")

        # Chạy .exe
        print(f"\n[Running .exe]")
        proc = subprocess.run(
            [str(result.binary_path)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        print(f"  Exit code: {proc.returncode}")
        print(f"  Stdout:")
        for line in proc.stdout.split("\n"):
            if line:
                print(f"    {line}")

        assert proc.returncode == 0
        assert "Loader running" in proc.stdout
        assert "Chunks: 2" in proc.stdout
        assert "Key[0]: 0xAA" in proc.stdout

    print("\n" + "=" * 60)
    print("✅ M3 BUILDER VERIFICATION PASSED")
    print("=" * 60)


if __name__ == "__main__":
    main()