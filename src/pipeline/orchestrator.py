"""
Pipeline Orchestrator — Kết nối M1 -> M2 -> M3 -> M4.
"""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path

from src.common.ir import IRObject
from src.common.logger import get_pipeline_logger
from src.m1_template.engine import M1Engine
from src.m2_transform.pipeline import M2Pipeline, default_config as m2_default_config
from src.m3_loader.generator import build_loader_from_ir
from src.m4_verifier.verifier import run_single_verification

_log = get_pipeline_logger()

@dataclass
class PipelineResult:
    ir: IRObject
    loader_path: Path
    evasion_score: int
    report: dict

class Orchestrator:
    def __init__(self, m1_config=None, m2_config=None):
        self.m1 = M1Engine(m1_config)
        self.m2 = M2Pipeline(m2_config or m2_default_config())

    def run(self, shellcode_path: str | Path) -> PipelineResult:
        """Chạy toàn bộ luồng."""
        _log.info("=== PIPELINE START ===")
        
        # 1. M1
        ir = self.m1.process(shellcode_path)
        
        # 2. M2
        ir = self.m2.process(ir)
        
        # 3. M3
        _log.info("Building loader from IR...")
        build_result = build_loader_from_ir(ir)
        
        # 4. M4
        _log.info("Verifying loader...")
        verify_result = run_single_verification(build_result.binary_path)
        
        _log.info("=== PIPELINE END (Score: %d) ===", verify_result["score"])
        
        return PipelineResult(
            ir=ir,
            loader_path=build_result.binary_path,
            evasion_score=verify_result["score"],
            report=verify_result["static_results"]
        )