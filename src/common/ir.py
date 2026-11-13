"""
Intermediate Representation (IR) for the Shellcode Evasion Framework.

Đây là data structure trung tâm chở dữ liệu qua 4 module:
    M1 (Template Engine)   →  IR  →  M2 (Transform)  →  IR
                                       ↓
                                   M3 (Loader Generator)  →  IR
                                       ↓
                                   M4 (Verifier)  →  IR (with results)

Nguyên tắc thiết kế:
- IMMUTABLE: mỗi module trả về IR MỚI, không sửa object cũ.
  → Không có side-effect, dễ test, dễ debug, có thể retry.
- ADD-ONLY: module chỉ THÊM field, không XÓA field của module trước.
  → Module sau luôn có đủ context từ module trước.
- JSON-SERIALIZABLE: có thể save/load để debug từng bước.
- SCHEMA-VERSIONED: khi cần đổi schema, có cơ chế migrate.
- FAIL-FAST: validate() bắt lỗi sớm, không để pipeline chạy sai.
"""

from __future__ import annotations

import base64
import copy
import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Optional

from src.common.exceptions import IRValidationError


# ══════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════

# Version của IR schema. Bump khi thay đổi cấu trúc.
# v1.0 — schema ban đầu
SCHEMA_VERSION = "1.0"


# ══════════════════════════════════════════════════════════════════════════
# MAIN IR CLASS
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class IRObject:
    """
    Intermediate Representation — object chở dữ liệu qua pipeline.

    Cấu trúc:
        metadata:         Từ M1 — thông tin về shellcode đầu vào.
        payload:          Từ M1 + M2 — raw bytes và encrypted chunks.
        key_material:     Từ M2 — key, IV, algorithm info.
        template:         Từ M1 + M3 — template info và resolved vars.
        verifier_results: Từ M4 — evasion score và report (optional).

    Cách dùng:
        # M1 tạo IR ban đầu
        ir = ir_from_m1(metadata={...}, payload={...}, template={...})

        # M2 bổ sung key_material và encrypted chunks
        ir = ir.with_key_material(algorithm="AES-CBC", ...)
        ir = ir.with_payload(encrypted_chunks=[...], ...)

        # M3 bổ sung thông tin injection
        ir = ir.with_template(injection="apc_injection", ...)

        # M4 gắn kết quả verifier
        ir = ir.with_verifier_results({...})

        # Debug: save từng bước
        ir.save("output/ir_after_m2.json")
    """

    # ─── Từ M1: Thông tin về shellcode đầu vào ────────────────────────────
    metadata: dict[str, Any] = field(default_factory=dict)

    # ─── Từ M1 + M2: Payload data ─────────────────────────────────────────
    payload: dict[str, Any] = field(default_factory=dict)

    # ─── Từ M2: Key material ──────────────────────────────────────────────
    key_material: dict[str, Any] = field(default_factory=dict)

    # ─── Từ M1 + M3: Template info ────────────────────────────────────────
    template: dict[str, Any] = field(default_factory=dict)

    # ─── Từ M4: Verifier results (optional) ───────────────────────────────
    verifier_results: Optional[dict[str, Any]] = None

    # ─── Schema version (để migrate sau này) ──────────────────────────────
    schema_version: str = SCHEMA_VERSION

    # ══════════════════════════════════════════════════════════════════════
    # IMMUTABLE CHAINING METHODS
    # ══════════════════════════════════════════════════════════════════════

    def with_metadata(self, **kwargs: Any) -> "IRObject":
        """
        Trả về IR MỚI với metadata bổ sung.

        Không sửa object gốc → an toàn khi retry/rollback.
        """
        new = self._copy()
        new.metadata.update(kwargs)
        return new

    def with_payload(self, **kwargs: Any) -> "IRObject":
        """Trả về IR MỚI với payload bổ sung."""
        new = self._copy()
        new.payload.update(kwargs)
        return new

    def with_key_material(self, **kwargs: Any) -> "IRObject":
        """Trả về IR MỚI với key_material bổ sung."""
        new = self._copy()
        new.key_material.update(kwargs)
        return new

    def with_template(self, **kwargs: Any) -> "IRObject":
        """Trả về IR MỚI với template bổ sung."""
        new = self._copy()
        new.template.update(kwargs)
        return new

    def with_verifier_results(self, results: dict[str, Any]) -> "IRObject":
        """Trả về IR MỚI với verifier_results (thay thế toàn bộ)."""
        new = self._copy()
        new.verifier_results = results
        return new

    # ══════════════════════════════════════════════════════════════════════
    # CONVENIENCE PROPERTIES
    # ══════════════════════════════════════════════════════════════════════

    @property
    def arch(self) -> Optional[str]:
        """Kiến trúc: 'x64' | 'x86' | None."""
        return self.metadata.get("arch")

    @property
    def raw_size(self) -> Optional[int]:
        """Kích thước shellcode gốc (bytes)."""
        return self.metadata.get("raw_size_bytes")

    @property
    def raw_bytes(self) -> Optional[bytes]:
        """
        Decode raw shellcode từ base64.
        Trả về None nếu chưa có.
        """
        b64 = self.payload.get("raw_bytes_b64")
        if b64 is None:
            return None
        try:
            return base64.b64decode(b64)
        except Exception:
            return None

    @property
    def encrypted_chunks(self) -> list[bytes]:
        """
        Decode danh sách chunks từ base64.
        Trả về [] nếu chưa có chunks (chưa qua M2).
        """
        chunks_b64 = self.payload.get("encrypted_chunks", [])
        result: list[bytes] = []
        for chunk_b64 in chunks_b64:
            try:
                result.append(base64.b64decode(chunk_b64))
            except Exception:
                # Bỏ qua chunk lỗi — caller check len() để biết.
                continue
        return result

    @property
    def master_key(self) -> Optional[bytes]:
        """Decode master key từ hex string."""
        hex_str = self.key_material.get("master_key_hex")
        if hex_str is None:
            return None
        try:
            return bytes.fromhex(hex_str)
        except Exception:
            return None

    @property
    def chunk_count(self) -> int:
        """Số chunk đã chia."""
        return int(self.payload.get("chunk_count", 0))

    @property
    def evasion_score(self) -> Optional[int]:
        """Evasion score từ M4 (nếu đã verify)."""
        if self.verifier_results is None:
            return None
        return self.verifier_results.get("evasion_score")

    # ══════════════════════════════════════════════════════════════════════
    # SERIALIZATION
    # ══════════════════════════════════════════════════════════════════════

    def to_dict(self) -> dict[str, Any]:
        """Convert sang dict, sẵn sàng cho JSON."""
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        """
        Serialize sang JSON string.
        Dùng default=str để xử lý bytes nếu có.
        """
        return json.dumps(
            self.to_dict(),
            indent=indent,
            ensure_ascii=False,
            default=str,
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IRObject":
        """
        Tạo IR từ dict.
        Chỉ lấy các key được định nghĩa trong dataclass.
        """
        allowed_fields = {
            "metadata",
            "payload",
            "key_material",
            "template",
            "verifier_results",
            "schema_version",
        }
        filtered = {k: v for k, v in data.items() if k in allowed_fields}
        return cls(**filtered)

    @classmethod
    def from_json(cls, json_str: str) -> "IRObject":
        """Deserialize từ JSON string."""
        return cls.from_dict(json.loads(json_str))

    def save(self, path: str | Path) -> None:
        """
        Save IR ra file JSON.
        Tạo folder cha nếu chưa có.
        """
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json(), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "IRObject":
        """Load IR từ file JSON."""
        return cls.from_json(Path(path).read_text(encoding="utf-8"))

    # ══════════════════════════════════════════════════════════════════════
    # VALIDATION
    # ══════════════════════════════════════════════════════════════════════

    def validate(self, stage: str = "any") -> None:
        """
        Validate IR có đủ field cho stage yêu cầu.

        Args:
            stage: 'm1' | 'm2' | 'm3' | 'm4' | 'any'

        Raises:
            IRValidationError: Nếu thiếu field bắt buộc.

        Ví dụ:
            ir.validate(stage="m2")  # Kiểm tra sau M2
        """
        validators = {
            "m1": self._validate_m1,
            "m2": self._validate_m2,
            "m3": self._validate_m3,
            "m4": self._validate_m4,
            "any": self._validate_any,
        }

        if stage not in validators:
            raise IRValidationError(
                f"Unknown stage '{stage}'. "
                f"Valid: {list(validators.keys())}",
            )

        validators[stage]()

    def _validate_any(self) -> None:
        """Validate cơ bản — IR phải là object hợp lệ."""
        if self.schema_version != SCHEMA_VERSION:
            raise IRValidationError(
                f"Schema version mismatch: "
                f"got '{self.schema_version}', expected '{SCHEMA_VERSION}'",
            )

    def _validate_m1(self) -> None:
        """Validate sau M1: cần metadata + payload.raw_bytes."""
        missing: list[str] = []

        if not self.metadata:
            missing.append("metadata")
        else:
            if "arch" not in self.metadata:
                missing.append("metadata.arch")
            if "raw_size_bytes" not in self.metadata:
                missing.append("metadata.raw_size_bytes")

        if not self.payload:
            missing.append("payload")
        elif "raw_bytes_b64" not in self.payload:
            missing.append("payload.raw_bytes_b64")

        if missing:
            raise IRValidationError(
                "IR invalid after M1 — missing fields",
                missing_fields=missing,
            )

        # Validate arch value
        if self.metadata.get("arch") not in ("x64", "x86", "x64_beacon", "unknown"):
            raise IRValidationError(
                f"Invalid arch value: {self.metadata.get('arch')!r}. "
                f"Expected: x64, x86, x64_beacon, unknown",
            )

    def _validate_m2(self) -> None:
        """Validate sau M2: cần encrypted_chunks + key_material."""
        # Đầu tiên phải pass M1
        self._validate_m1()

        missing: list[str] = []

        if "encrypted_chunks" not in self.payload:
            missing.append("payload.encrypted_chunks")
        elif not self.payload["encrypted_chunks"]:
            raise IRValidationError(
                "IR invalid after M2 — encrypted_chunks is empty",
                missing_fields=["payload.encrypted_chunks (empty)"],
            )

        if "chunk_count" not in self.payload:
            missing.append("payload.chunk_count")
        if "chunk_sizes" not in self.payload:
            missing.append("payload.chunk_sizes")

        if not self.key_material:
            missing.append("key_material")
        else:
            if "algorithm" not in self.key_material:
                missing.append("key_material.algorithm")
            if "master_key_hex" not in self.key_material:
                missing.append("key_material.master_key_hex")
            if "iv_hex" not in self.key_material:
                missing.append("key_material.iv_hex")

        if missing:
            raise IRValidationError(
                "IR invalid after M2 — missing fields",
                missing_fields=missing,
            )

        # Validate: chunk_count phải khớp với len(encrypted_chunks)
        actual_chunks = len(self.payload["encrypted_chunks"])
        declared_count = self.payload["chunk_count"]
        if actual_chunks != declared_count:
            raise IRValidationError(
                f"Chunk count mismatch: "
                f"declared {declared_count}, actual {actual_chunks}",
            )

        # Validate: chunk_sizes phải khớp len(chunks)
        chunk_sizes = self.payload["chunk_sizes"]
        if len(chunk_sizes) != actual_chunks:
            raise IRValidationError(
                f"chunk_sizes length ({len(chunk_sizes)}) "
                f"does not match encrypted_chunks ({actual_chunks})",
            )

        # Validate: master_key_hex phải decode được
        try:
            bytes.fromhex(self.key_material["master_key_hex"])
        except (ValueError, TypeError) as e:
            raise IRValidationError(
                f"master_key_hex is not valid hex: {e}",
            )

    def _validate_m3(self) -> None:
        """Validate sau M3: cần template.injection."""
        self._validate_m2()

        if "injection" not in self.template:
            raise IRValidationError(
                "IR invalid after M3 — missing template.injection",
                missing_fields=["template.injection"],
            )

    def _validate_m4(self) -> None:
        """Validate sau M4: cần verifier_results.evasion_score."""
        self._validate_m3()

        if self.verifier_results is None:
            raise IRValidationError(
                "IR invalid after M4 — verifier_results is None",
                missing_fields=["verifier_results"],
            )

        if "evasion_score" not in self.verifier_results:
            raise IRValidationError(
                "IR invalid after M4 — missing evasion_score",
                missing_fields=["verifier_results.evasion_score"],
            )

        score = self.verifier_results["evasion_score"]
        if not isinstance(score, int) or not (0 <= score <= 100):
            raise IRValidationError(
                f"evasion_score must be int in [0, 100], got {score!r}",
            )

    # ══════════════════════════════════════════════════════════════════════
    # HELPERS
    # ══════════════════════════════════════════════════════════════════════

    def _copy(self) -> "IRObject":
        """
        Shallow copy — dict bên trong được copy mới nhưng value
        bên trong dict giữ nguyên (đủ an toàn vì value là primitives/list).
        """
        return IRObject(
            metadata=copy.copy(self.metadata),
            payload=copy.copy(self.payload),
            key_material=copy.copy(self.key_material),
            template=copy.copy(self.template),
            verifier_results=(
                copy.copy(self.verifier_results)
                if self.verifier_results is not None
                else None
            ),
            schema_version=self.schema_version,
        )

    def summary(self) -> str:
        """
        Trả về summary ngắn gọn để log.
        Ví dụ: "x64 | 512 bytes | 4 chunks | score=82"
        """
        parts: list[str] = []

        if self.arch:
            parts.append(self.arch)
        if self.raw_size is not None:
            parts.append(f"{self.raw_size} bytes")
        if self.chunk_count:
            parts.append(f"{self.chunk_count} chunks")
        if self.evasion_score is not None:
            parts.append(f"score={self.evasion_score}")

        return " | ".join(parts) if parts else "<empty IR>"

    def __repr__(self) -> str:
        """Repr ngắn gọn cho debug."""
        return f"IRObject({self.summary()})"

    def __str__(self) -> str:
        """Str cho print()."""
        return f"IR[{self.summary()}]"


# ══════════════════════════════════════════════════════════════════════════
# FACTORY FUNCTIONS — Tạo IR ở từng giai đoạn
# ══════════════════════════════════════════════════════════════════════════

def new_empty_ir() -> IRObject:
    """
    Tạo IR rỗng để bắt đầu pipeline.
    Dùng khi cần khởi tạo IR mà chưa có data.
    """
    return IRObject(schema_version=SCHEMA_VERSION)


def ir_from_m1(
    *,
    arch: str,
    raw_bytes: bytes,
    source: str = "unknown",
    template_id: str = "",
    extra_metadata: Optional[dict[str, Any]] = None,
) -> IRObject:
    """
    Tạo IR sau khi Module 1 xử lý xong.

    Args:
        arch:            'x64' hoặc 'x86'.
        raw_bytes:       Raw shellcode bytes (đã normalize).
        source:          'msfvenom' | 'cobalt_strike' | 'manual'.
        template_id:     ID của template loader được chọn.
        extra_metadata:  Metadata bổ sung (entropy, null positions...).

    Returns:
        IRObject đã validate stage M1.
    """
    metadata: dict[str, Any] = {
        "arch": arch,
        "source": source,
        "raw_size_bytes": len(raw_bytes),
    }
    if extra_metadata:
        metadata.update(extra_metadata)

    payload = {
        "raw_bytes_b64": base64.b64encode(raw_bytes).decode("ascii"),
    }

    template = {
        "id": template_id,
        "resolved_vars": {},
    }

    ir = IRObject(
        metadata=metadata,
        payload=payload,
        template=template,
        schema_version=SCHEMA_VERSION,
    )
    ir.validate(stage="m1")
    return ir


def ir_from_m2(
    *,
    base_ir: IRObject,
    encrypted_chunks: list[bytes],
    algorithm: str,
    master_key: bytes,
    iv: bytes,
    chunk_sizes: Optional[list[int]] = None,
    extra_key_material: Optional[dict[str, Any]] = None,
    extra_payload: Optional[dict[str, Any]] = None,
) -> IRObject:
    """
    Tạo IR mới sau khi Module 2 xử lý xong.

    Args:
        base_ir:             IR từ M1 (sẽ được copy, không sửa).
        encrypted_chunks:    Danh sách chunks đã mã hóa.
        algorithm:           'AES-CBC' | 'XOR' | ...
        master_key:          Master key dạng bytes.
        iv:                  IV dạng bytes.
        chunk_sizes:         Size từng chunk. Mặc định = len(chunk).
        extra_key_material:  Thông tin bổ sung cho key.
        extra_payload:       Thông tin bổ sung cho payload.

    Returns:
        IRObject đã validate stage M2.
    """
    if chunk_sizes is None:
        chunk_sizes = [len(c) for c in encrypted_chunks]

    # Copy IR gốc — không sửa object gốc của caller.
    ir = base_ir._copy()

    # Cập nhật payload
    ir.payload.update({
        "encrypted_chunks": [
            base64.b64encode(c).decode("ascii") for c in encrypted_chunks
        ],
        "chunk_count": len(encrypted_chunks),
        "chunk_sizes": chunk_sizes,
    })
    if extra_payload:
        ir.payload.update(extra_payload)

    # Cập nhật key_material
    ir.key_material.update({
        "algorithm": algorithm,
        "master_key_hex": master_key.hex(),
        "iv_hex": iv.hex(),
    })
    if extra_key_material:
        ir.key_material.update(extra_key_material)

    ir.validate(stage="m2")
    return ir


def ir_from_m3(
    *,
    base_ir: IRObject,
    injection: str,
    amsi_bypass: bool = True,
    syscall_mode: str = "indirect",
    sleep_ms: int = 0,
    extra_template: Optional[dict[str, Any]] = None,
) -> IRObject:
    """
    Cập nhật IR sau khi Module 3 build loader.

    Args:
        base_ir:          IR từ M2.
        injection:        'create_thread' | 'apc_injection'.
        amsi_bypass:      Có bật AMSI bypass không.
        syscall_mode:     'direct' | 'indirect' | 'none'.
        sleep_ms:         Delay giữa chunks.
        extra_template:   Thông tin template bổ sung.

    Returns:
        IRObject đã validate stage M3.
    """
    ir = base_ir._copy()
    ir.template.update({
        "injection": injection,
        "amsi_bypass": amsi_bypass,
        "syscall_mode": syscall_mode,
        "sleep_ms": sleep_ms,
    })
    if extra_template:
        ir.template.update(extra_template)

    ir.validate(stage="m3")
    return ir


def ir_from_m4(
    *,
    base_ir: IRObject,
    evasion_score: int,
    static_results: Optional[dict[str, Any]] = None,
    dynamic_results: Optional[dict[str, Any]] = None,
    recommendation: Optional[list[str]] = None,
    extra: Optional[dict[str, Any]] = None,
) -> IRObject:
    """
    Gắn kết quả verifier vào IR.

    Args:
        base_ir:           IR từ M3.
        evasion_score:     Score 0-100.
        static_results:    Chi tiết static check.
        dynamic_results:   Chi tiết dynamic check.
        recommendation:    Danh sách gợi ý cải thiện.
        extra:             Field bổ sung.

    Returns:
        IRObject đã validate stage M4.
    """
    ir = base_ir._copy()

    verifier_results: dict[str, Any] = {
        "evasion_score": evasion_score,
        "static_results": static_results or {},
        "dynamic_results": dynamic_results or {},
        "recommendation": recommendation or [],
    }
    if extra:
        verifier_results.update(extra)

    ir.verifier_results = verifier_results
    ir.validate(stage="m4")
    return ir


# ══════════════════════════════════════════════════════════════════════════
# EXPORTS
# ══════════════════════════════════════════════════════════════════════════

__all__ = [
    "IRObject",
    "SCHEMA_VERSION",
    # Factory functions
    "new_empty_ir",
    "ir_from_m1",
    "ir_from_m2",
    "ir_from_m3",
    "ir_from_m4",
]