"""
Manual verification cho src/m2_transform/nullbyte.py.
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.m2_transform.encoders import aes_cbc_encrypt
from src.m2_transform.nullbyte import (
    choose_escape_byte,
    count_null_bytes,
    escape_nulls,
    null_byte_escape,
    null_byte_unescape,
)


def main() -> None:
    print("=" * 60)
    print("MANUAL VERIFICATION — nullbyte.py")
    print("=" * 60)

    # ─── Test 1: Basic escape ────────────────────────────
    print("\n[1/5] Basic escape with known data...")
    data = b"\xAA\x00\xBB\x00\xCC\x00"
    esc = choose_escape_byte(data)
    print(f"  Input: {data.hex()}")
    print(f"  ESC byte: 0x{esc:02X}")
    escaped = null_byte_escape(data, esc)
    print(f"  Escaped: {escaped.hex()}")
    print(f"  Null in output: {0x00 in escaped}")
    recovered = null_byte_unescape(escaped, esc)
    assert recovered == data
    print(f"  ✓ Roundtrip OK")

    # ─── Test 2: Real AES output ─────────────────────────
    print("\n[2/5] Real AES output (simulating pipeline)...")
    plaintext = os.urandom(1024)
    key = os.urandom(32)
    iv = os.urandom(16)
    ciphertext, _ = aes_cbc_encrypt(plaintext, key, iv)

    null_count = count_null_bytes(ciphertext)
    print(f"  Ciphertext: {len(ciphertext)} bytes")
    print(f"  Null bytes: {null_count} ({null_count/len(ciphertext)*100:.2f}%)")

    # ─── Test 3: Escape high-level ────────────────────────
    print("\n[3/5] High-level escape...")
    result = escape_nulls(ciphertext)
    print(f"  ESC byte: 0x{result.escape_byte:02X}")
    print(f"  Original: {result.original_size} bytes")
    print(f"  Escaped: {result.escaped_size} bytes")
    print(f"  Overhead: {result.overhead_bytes} bytes ({result.overhead_ratio*100:.2f}%)")
    print(f"  Nulls escaped: {result.null_count}")
    print(f"  Self-escapes: {result.self_escape_count}")
    print(f"  Null in output: {0x00 in result.data}")
    assert 0x00 not in result.data
    print(f"  ✓ No null bytes in output")

    # ─── Test 4: Roundtrip ────────────────────────────────
    print("\n[4/5] Roundtrip...")
    recovered = null_byte_unescape(result.data, result.escape_byte)
    assert recovered == ciphertext
    print(f"  ✓ Original recovered exactly ({len(recovered)} bytes)")

    # ─── Test 5: Full 2-layer pipeline ────────────────────
    print("\n[5/5] Full 2-layer pipeline (XOR → AES → escape)...")
    from src.m2_transform.encoders import xor_rolling_encrypt

    xor_key = b"xor_key_16_bytes"
    xor_ct = xor_rolling_encrypt(plaintext, xor_key)
    aes_ct, _ = aes_cbc_encrypt(xor_ct, key, iv)
    escaped = escape_nulls(aes_ct)
    assert 0x00 not in escaped.data
    print(f"  Pipeline: {len(plaintext)} → {len(aes_ct)} → {len(escaped.data)} bytes")
    print(f"  ✓ No null in final output")

    print("\n" + "=" * 60)
    print("✅ ALL NULLBYTE VERIFICATIONS PASSED")
    print("=" * 60)


if __name__ == "__main__":
    main()