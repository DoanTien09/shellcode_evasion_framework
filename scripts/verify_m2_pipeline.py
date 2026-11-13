"""
Manual verification cho Module 2 pipeline (end-to-end).
"""

import base64
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.common.ir import ir_from_m1
from src.m2_transform.pipeline import M2Pipeline, default_config


def main() -> None:
    print("=" * 60)
    print("MANUAL VERIFICATION — M2 Pipeline end-to-end")
    print("=" * 60)

    # Tạo shellcode giả
    shellcode = bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0]) + os.urandom(1019)
    print(f"\nInput: {len(shellcode)} bytes")

    # Tạo IR
    ir = ir_from_m1(
        arch="x64", raw_bytes=shellcode,
        source="verify", template_id="x64_test",
    )

    # Config
    cfg = default_config()
    cfg["retry"]["max_attempts"] = 10
    cfg["chunking"]["seed"] = 42
    cfg["chunking"]["strategy"] = "fixed"
    cfg["chunking"]["chunk_size"] = 256

    # Run
    pipeline = M2Pipeline(cfg)
    result = pipeline.process(ir)

    # In metadata
    print(f"\n[Output IR]")
    print(f"  Chunk count: {result.payload['chunk_count']}")
    print(f"  Chunk sizes: {result.payload['chunk_sizes']}")
    print(f"  Encrypted sizes: {result.payload['encrypted_sizes']}")
    print(f"  Escape byte: {result.payload['escape_byte']}")
    print(f"  Decoy count: {result.payload['decoy_count']}")
    print(f"  Entropy: {result.payload['entropy_before']:.3f} → {result.payload['entropy_after']:.3f}")
    print(f"  Retry attempts: {result.payload['retry_attempts']}")

    print(f"\n[Key Material]")
    print(f"  Strategy: {result.key_material['strategy']}")
    print(f"  Master key: {result.key_material['master_key_hex'][:16]}...")
    print(f"  XOR key: {result.key_material['xor_key_hex']}")

    final_blob = base64.b64decode(result.payload["final_blob_b64"])
    print(f"\n[Final Blob]")
    print(f"  Size: {len(final_blob)} bytes")
    print(f"  First 16: {final_blob[:16].hex()}")
    print(f"  Contains null: {0x00 in final_blob}")

    # Full roundtrip
    print(f"\n[Roundtrip Decode]")
    from src.m2_transform.chunking import EncryptedChunk, decrypt_chunks
    from src.m2_transform.encoders import xor_rolling_decrypt
    from src.m2_transform.entropy import remove_decoys
    from src.m2_transform.nullbyte import null_byte_unescape

    stream = remove_decoys(final_blob)
    if result.payload["escape_byte"] is not None:
        stream = null_byte_unescape(stream, result.payload["escape_byte"])

    ivs = [base64.b64decode(x) for x in result.payload["ivs_b64"]]
    offsets = result.payload["chunk_offsets"]
    sizes = result.payload["chunk_sizes"]
    esizes = result.payload["encrypted_sizes"]

    chunks = []
    off = 0
    for i, esize in enumerate(esizes):
        chunks.append(EncryptedChunk(
            data=stream[off:off+esize],
            iv=ivs[i], index=i,
            offset=offsets[i],
            original_size=sizes[i],
        ))
        off += esize

    master = bytes.fromhex(result.key_material["master_key_hex"])
    xor_ct = decrypt_chunks(chunks, master)
    xor_key = bytes.fromhex(result.key_material["xor_key_hex"])
    recovered = xor_rolling_decrypt(xor_ct, xor_key)

    print(f"  Recovered: {len(recovered)} bytes")
    print(f"  Match original: {recovered == shellcode}")
    assert recovered == shellcode

    print("\n" + "=" * 60)
    print("✅ ALL M2 PIPELINE VERIFICATIONS PASSED")
    print("=" * 60)


if __name__ == "__main__":
    main()