"""
Unit tests for src/common/logger.py.
"""

import json
import logging
import pytest
from pathlib import Path

from src.common.logger import (
    configure_logging,
    get_logger,
    get_m1_logger,
    get_m2_logger,
    with_context,
    log_exception,
    _registry,
)
from src.common.exceptions import NullByteError


@pytest.fixture(autouse=True)
def reset_logging(tmp_path):
    """Reset registry giữa các test để tránh leak state."""
    yield
    # Cleanup sau mỗi test
    _registry.reset()
    for name in ["test_logger", "m1.template", "m2.transform"]:
        logger = logging.getLogger(name)
        logger.handlers.clear()


class TestGetLogger:
    def test_get_logger_returns_logger(self, tmp_path):
        configure_logging(log_dir=tmp_path)
        log = get_logger("test_logger")
        assert isinstance(log, logging.Logger)
        assert log.name == "test_logger"

    def test_get_logger_idempotent(self, tmp_path):
        """Gọi nhiều lần → không add handler trùng."""
        configure_logging(log_dir=tmp_path)
        log1 = get_logger("test_logger")
        log2 = get_logger("test_logger")
        assert log1 is log2
        # Console + file = 2 handlers
        assert len(log1.handlers) == 2

    def test_logger_no_propagate(self, tmp_path):
        """Logger không propagate lên root — tránh log trùng."""
        configure_logging(log_dir=tmp_path)
        log = get_logger("test_logger")
        assert log.propagate is False


class TestModuleLoggers:
    def test_module_specific_loggers(self, tmp_path):
        configure_logging(log_dir=tmp_path)
        m1 = get_m1_logger()
        m2 = get_m2_logger()
        assert m1.name == "m1.template"
        assert m2.name == "m2.transform"


class TestFileOutput:
    def test_log_writes_to_file(self, tmp_path):
        configure_logging(log_dir=tmp_path, console_level=logging.CRITICAL)
        log = get_logger("test_logger")
        log.warning("Test warning message")

        # Flush handlers
        for h in log.handlers:
            h.flush()

        log_file = tmp_path / "test_logger.log"
        assert log_file.exists()
        content = log_file.read_text(encoding="utf-8")
        assert "Test warning message" in content


class TestContextAdapter:
    def test_with_context_injects_fields(self, tmp_path):
        configure_logging(log_dir=tmp_path, console_level=logging.CRITICAL)
        log = with_context(get_m2_logger(), session_id="abc123", run_id=42)
        log.info("Test with context")

        # Verify via file log
        for h in log.logger.handlers:
            h.flush()

        log_file = tmp_path / "m2_transform.log"
        content = log_file.read_text(encoding="utf-8")
        assert "Test with context" in content


class TestExceptionLogging:
    def test_log_exception_includes_context(self, tmp_path):
        configure_logging(log_dir=tmp_path, console_level=logging.CRITICAL)
        log = get_logger("test_logger")
        exc = NullByteError([1, 2, 3], context="test", total_size=100)

        log_exception(log, exc)

        for h in log.handlers:
            h.flush()

        log_file = tmp_path / "test_logger.log"
        content = log_file.read_text(encoding="utf-8")
        assert "NullByteError" in content
        assert "Null byte detected" in content


class TestJSONLogging:
    def test_json_log_written(self, tmp_path):
        configure_logging(
            log_dir=tmp_path,
            console_level=logging.CRITICAL,
            enable_json=True,
        )
        log = get_logger("test_logger")
        log.info("JSON test message")

        for h in log.handlers:
            h.flush()

        json_file = tmp_path / "test_logger.jsonl"
        assert json_file.exists()

        content = json_file.read_text(encoding="utf-8").strip()
        record = json.loads(content)
        assert record["level"] == "INFO"
        assert record["logger"] == "test_logger"
        assert record["message"] == "JSON test message"
        assert "timestamp" in record