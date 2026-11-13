"""
Pytest configuration and shared fixtures for the framework test suite.

File này được pytest tự động load TRƯỚC khi chạy bất kỳ test nào.
Fixtures định nghĩa ở đây dùng được cho:
    - Mọi test trong cùng folder (tests/)
    - Mọi test trong sub-folder (tests/test_m1/, tests/test_m2/, ...)

Nguyên tắc thiết kế:
    - DETERMINISTIC: fixtures sinh data với seed cố định → test reproducible.
    - SESSION-SCOPED cho data nặng (load file 1 lần, dùng nhiều test).
    - FUNCTION-SCOPED cho data nhẹ (sinh mới mỗi test để tránh side-effect).
    - SKIP-WITH-MESSAGE khi thiếu file thay vì FAIL cứng.
    - TYPE-HINTED đầy đủ để IDE autocomplete tốt.
"""

from __future__ import annotations

import base64
import random
from pathlib import Path
from typing import Any

import pytest

from src.common.ir import IRObject, new_empty_ir


# ══════════════════════════════════════════════════════════════════════════
# PATHS
# ══════════════════════════════════════════════════════════════════════════

# Thư mục gốc của project (parent của tests/).
PROJECT_ROOT = Path(__file__).parent.parent

# Thư mục chứa fixtures (test data).
FIXTURES_DIR = Path(__file__).parent / "fixtures"


# ══════════════════════════════════════════════════════════════════════════
# SYNTHETIC SHELLCODE GENERATORS
# ══════════════════════════════════════════════════════════════════════════

def _make_synthetic_x64_shellcode(size: int = 512, seed: int = 42) -> bytes:
    """
    Sinh shellcode giả x64 với prologue đúng format.

    Prologue thật của shellcode x64 thường bắt đầu bằng:
        FC              CLD              (clear direction flag)
        48 83 E4 F0     AND RSP, -0x10   (stack alignment 16-byte)

    Đây là pattern đặc trưng để heuristic fingerprint nhận diện x64.

    Args:
        size: Tổng kích thước (bao gồm prologue).
        seed: Seed cho PRNG — cố định để reproducible.

    Returns:
        bytes với prologue x64 + body random deterministic.
    """
    if size < 5:
        raise ValueError(f"size must be >= 5, got {size}")

    rng = random.Random(seed)

    # Prologue x64 đặc trưng — 5 bytes.
    prologue = bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0])

    # Body — random nhưng deterministic theo seed.
    body_size = size - len(prologue)
    body = bytes(rng.randrange(256) for _ in range(body_size))

    return prologue + body


def _make_synthetic_x86_shellcode(size: int = 256, seed: int = 42) -> bytes:
    """
    Sinh shellcode giả x86 với prologue đúng format.

    Prologue thật của shellcode x86 thường bắt đầu bằng:
        FC              CLD              (clear direction flag)
        89 E5           MOV EBP, ESP     (setup stack frame)

    Hoặc: 31 C9       XOR ECX, ECX     (zero-out ECX trước PEB traversal)

    Args:
        size: Tổng kích thước (bao gồm prologue).
        seed: Seed cho PRNG — cố định để reproducible.

    Returns:
        bytes với prologue x86 + body random deterministic.
    """
    if size < 3:
        raise ValueError(f"size must be >= 3, got {size}")

    rng = random.Random(seed)

    # Prologue x86 đặc trưng — 3 bytes.
    prologue = bytes([0xFC, 0x89, 0xE5])

    # Body — random nhưng deterministic theo seed.
    body_size = size - len(prologue)
    body = bytes(rng.randrange(256) for _ in range(body_size))

    return prologue + body


def _make_malformed_shellcode(size: int = 128) -> bytes:
    """
    Sinh bytes không match prologue nào — dùng cho test edge case.

    Args:
        size: Kích thước bytes cần sinh.

    Returns:
        bytes bắt đầu bằng pattern vô nghĩa.
    """
    # Pattern lặp lại, không có CLD, không có REX prefix.
    pattern = bytes([0x11, 0x22, 0x33, 0x44])
    full = (pattern * (size // 4 + 1))[:size]
    return full


# ══════════════════════════════════════════════════════════════════════════
# PATH FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture(scope="session")
def project_root() -> Path:
    """
    Path đến thư mục gốc project.

    Scope=session vì đường dẫn không thay đổi trong session.
    """
    return PROJECT_ROOT


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    """
    Path đến thư mục tests/fixtures/.

    Scope=session vì dùng nhiều test, không cần tạo lại.

    Returns:
        Path object trỏ đến tests/fixtures/.
    """
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    return FIXTURES_DIR


@pytest.fixture
def tmp_output_dir(tmp_path: Path) -> Path:
    """
    Thư mục output tạm cho test (dùng pytest tmp_path).

    Tự động clean sau mỗi test — không để lại rác.

    Args:
        tmp_path: Fixture built-in của pytest — unique temp dir.

    Returns:
        Path object trỏ đến tmp/output/.
    """
    out = tmp_path / "output"
    out.mkdir(parents=True, exist_ok=True)
    return out


# ══════════════════════════════════════════════════════════════════════════
# SHELLCODE FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def synthetic_x64_bytes() -> bytes:
    """
    Shellcode giả x64 — 512 bytes, deterministic.

    Scope=function vì data nhỏ, sinh nhanh (< 1ms).
    Sinh mới mỗi test để tránh side-effect nếu test mutate.

    Returns:
        512 bytes với prologue x64 đúng format.
    """
    return _make_synthetic_x64_shellcode(size=512, seed=42)


@pytest.fixture
def synthetic_x86_bytes() -> bytes:
    """
    Shellcode giả x86 — 256 bytes, deterministic.

    Scope=function vì data nhỏ.

    Returns:
        256 bytes với prologue x86 đúng format.
    """
    return _make_synthetic_x86_shellcode(size=256, seed=42)


@pytest.fixture(scope="session")
def benign_x64_bytes(fixtures_dir: Path) -> bytes:
    """
    Shellcode benign thực (calc.exe) — sinh bằng msfvenom.

    Scope=session vì đọc file 1 lần, dùng nhiều test.
    Skip (không fail) nếu file chưa tồn tại → developer tự sinh.

    Cách sinh file:
        bash scripts/generate_fixtures.sh

    Returns:
        bytes nội dung file benign_calc_x64.bin.
    """
    path = fixtures_dir / "benign_calc_x64.bin"
    if not path.exists():
        pytest.skip(
            f"Benign shellcode not found at {path}. "
            f"Run 'bash scripts/generate_fixtures.sh' first."
        )
    return path.read_bytes()


@pytest.fixture(scope="session")
def benign_x86_bytes(fixtures_dir: Path) -> bytes:
    """
    Shellcode benign thực (calc.exe x86).

    Scope=session, skip nếu chưa sinh.
    """
    path = fixtures_dir / "benign_calc_x86.bin"
    if not path.exists():
        pytest.skip(
            f"Benign x86 shellcode not found at {path}. "
            f"Run 'bash scripts/generate_fixtures.sh' first."
        )
    return path.read_bytes()


@pytest.fixture
def malformed_bytes() -> bytes:
    """
    Bytes không match prologue nào — test edge case.

    Returns:
        128 bytes pattern vô nghĩa (0x11, 0x22, 0x33, 0x44).
    """
    return _make_malformed_shellcode(size=128)


@pytest.fixture
def empty_bytes() -> bytes:
    """Bytes rỗng — test edge case quan trọng."""
    return b""


@pytest.fixture
def single_byte() -> bytes:
    """Chỉ 1 byte — test off-by-one."""
    return b"\xFC"


@pytest.fixture
def all_nulls() -> bytes:
    """Toàn null byte — test null byte handling."""
    return b"\x00" * 64


@pytest.fixture
def bytes_with_nulls() -> bytes:
    """
    Shellcode x64 prologue nhưng body có null bytes rải rác.

    Dùng để test null-byte detector và escape scheme.
    """
    prologue = bytes([0xFC, 0x48, 0x83, 0xE4, 0xF0])
    body = bytes([0xAA, 0x00, 0xBB, 0x00, 0xCC, 0x00, 0xDD, 0x00])
    return prologue + body * 10  # 85 bytes với nhiều null


# ══════════════════════════════════════════════════════════════════════════
# CONFIG FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def clean_config() -> dict[str, Any]:
    """
    Config chuẩn cho test — mọi giá trị deterministic.

    Dùng làm base config cho mọi test cần config.
    Test có thể override từng field: config["seed"] = 999.

    Returns:
        Dict config với đầy đủ field cho cả 4 module.
    """
    return {
        # Architecture
        "architecture": "x64",
        "source": "synthetic",

        # Encoding (Module 2)
        "encoding_scheme": "AES-CBC",
        "enable_xor_rolling": True,
        "key_length": 32,
        "key_derivation": "rdtsc",

        # Chunking (Module 2)
        "chunk_strategy": "random",
        "chunk_size_range": [64, 256],
        "target_chunk_count": None,

        # Entropy (Module 2)
        "entropy_warn_threshold": 7.2,
        "entropy_reduce_threshold": 7.5,
        "enable_decoy_interleaving": True,

        # Null-byte (Module 2)
        "null_byte_escape_mode": "auto",
        "null_byte_max_retry": 10,

        # Loader (Module 3)
        "injection_technique": "create_thread",
        "amsi_bypass": True,
        "syscall_mode": "indirect",
        "use_w_xor_x": True,
        "enable_cleanup": True,
        "sleep_ms_between_chunks": 0,  # 0 cho test — không sleep thật

        # Verifier (Module 4)
        "verifier_threshold": 70,
        "max_feedback_iterations": 5,
        "enable_static_check": True,
        "enable_dynamic_check": False,  # Cần VM — tắt trong CI

        # Output
        "output_dir": "output",

        # Deterministic seed cho test.
        "seed": 42,
    }


@pytest.fixture
def deterministic_config() -> dict[str, Any]:
    """
    Config tối giản với seed cố định — cho test reproducibility.

    Chỉ chứa field cần thiết, dùng khi test không cần full config.
    """
    return {
        "encoding_scheme": "XOR",
        "key_length": 32,
        "seed": 12345,
    }


@pytest.fixture
def x86_config(clean_config: dict[str, Any]) -> dict[str, Any]:
    """Config cho x86 — copy từ clean_config và đổi architecture."""
    config = clean_config.copy()
    config["architecture"] = "x86"
    return config


# ══════════════════════════════════════════════════════════════════════════
# IR FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def tmp_ir() -> IRObject:
    """
    IR object rỗng — bắt đầu pipeline từ đầu.

    Returns:
        IRObject mới, chưa có data gì.
    """
    return new_empty_ir()


@pytest.fixture
def ir_after_m1(synthetic_x64_bytes: bytes) -> IRObject:
    """
    IR giả lập sau khi Module 1 xử lý xong.

    Dùng để test Module 2 mà không cần chạy Module 1 thật.
    Cho phép test isolated — nhanh hơn, dễ debug hơn.

    Args:
        synthetic_x64_bytes: Fixture tự động inject.

    Returns:
        IRObject đã có metadata + payload.raw_bytes.
    """
    from src.common.ir import ir_from_m1

    return ir_from_m1(
        arch="x64",
        raw_bytes=synthetic_x64_bytes,
        source="synthetic",
        template_id="x64_create_thread_v1",
        extra_metadata={
            "baseline_entropy": 6.12,
            "null_byte_positions": [],
        },
    )


@pytest.fixture
def ir_after_m2(ir_after_m1: IRObject) -> IRObject:
    """
    IR giả lập sau khi Module 2 xử lý xong.

    Dùng để test Module 3 mà không cần chạy Module 2 thật.

    Returns:
        IRObject đã có encrypted_chunks + key_material.
    """
    from src.common.ir import ir_from_m2

    # Chia thành 4 chunks giả
    chunks = [
        b"\xAA\xBB\xCC\xDD" * 32,  # 128 bytes
        b"\x11\x22\x33\x44" * 32,  # 128 bytes
        b"\x55\x66\x77\x88" * 32,  # 128 bytes
        b"\x99\xAA\xBB\xCC" * 32,  # 128 bytes
    ]

    return ir_from_m2(
        base_ir=ir_after_m1,
        encrypted_chunks=chunks,
        algorithm="AES-CBC",
        master_key=b"\x01" * 32,
        iv=b"\x02" * 16,
        extra_key_material={
            "key_derivation": "rdtsc",
            "escape_byte": 0x01,
        },
    )


@pytest.fixture
def ir_after_m3(ir_after_m2: IRObject) -> IRObject:
    """
    IR giả lập sau khi Module 3 build loader.

    Dùng để test Module 4 mà không cần chạy Module 3 thật.
    """
    from src.common.ir import ir_from_m3

    return ir_from_m3(
        base_ir=ir_after_m2,
        injection="apc_injection",
        amsi_bypass=True,
        syscall_mode="indirect",
        sleep_ms=0,
    )


# ══════════════════════════════════════════════════════════════════════════
# HELPER FIXTURES
# ══════════════════════════════════════════════════════════════════════════

@pytest.fixture
def temp_shellcode_file(tmp_path: Path, synthetic_x64_bytes: bytes) -> Path:
    """
    Ghi shellcode ra file tạm — dùng cho test parser.

    File tự động clean sau test (nhờ tmp_path).

    Returns:
        Path đến file .bin tạm.
    """
    path = tmp_path / "temp_shellcode.bin"
    path.write_bytes(synthetic_x64_bytes)
    return path


@pytest.fixture
def temp_config_file(tmp_path: Path, clean_config: dict[str, Any]) -> Path:
    """
    Ghi config ra file JSON tạm — dùng cho test load_config.

    Returns:
        Path đến file .json tạm.
    """
    import json

    path = tmp_path / "temp_config.json"
    path.write_text(json.dumps(clean_config, indent=2), encoding="utf-8")
    return path


@pytest.fixture
def base64_x64() -> str:
    """
    Shellcode x64 đã encode base64 — test decoder.

    Returns:
        Base64 string của synthetic_x64 (512 bytes).
    """
    data = _make_synthetic_x64_shellcode(size=512, seed=42)
    return base64.b64encode(data).decode("ascii")


# ══════════════════════════════════════════════════════════════════════════
# PYTEST CONFIGURATION HOOKS
# ══════════════════════════════════════════════════════════════════════════

def pytest_configure(config: pytest.Config) -> None:
    """
    Hook chạy 1 lần khi pytest khởi động.

    Dùng để:
    - Đăng ký markers (khai báo ở pytest.ini cũng được).
    - Log thông tin môi trường.
    - Setup global state nếu cần.
    """
    config.addinivalue_line(
        "markers",
        "unit: Unit test - fast, no VM needed",
    )
    config.addinivalue_line(
        "markers",
        "integration: Integration test - needs compiled artifacts",
    )
    config.addinivalue_line(
        "markers",
        "system: System test - needs Windows VM",
    )
    config.addinivalue_line(
        "markers",
        "slow: Slow test (> 5 seconds)",
    )


def pytest_collection_modifyitems(
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """
    Hook sửa list test items trước khi chạy.

    Dùng để:
    - Tự động thêm marker cho test dựa vào tên file.
    - Skip test dựa vào điều kiện (ví dụ: OS, env vars).
    """
    for item in items:
        # Đánh dấu test trong folder có tên chứa "integration" là integration test.
        if "integration" in str(item.fspath):
            item.add_marker(pytest.mark.integration)

        # Đánh dấu test trong folder "system" là system test.
        if "system" in str(item.fspath).split("\\")[-2:]:
            item.add_marker(pytest.mark.system)