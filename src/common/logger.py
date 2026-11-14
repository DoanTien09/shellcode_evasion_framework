"""
Logging subsystem for the Shellcode Evasion Framework.

Tính năng:
- Colored console output với ANSI escape codes.
- Rotating file handler (10MB/file, 5 backups).
- Optional JSON structured logging để integrate với tooling.
- Per-module logger registry — không tạo handler trùng.
- Context injection qua LoggerAdapter (session_id, run_id, module...).
- Exception logging với traceback đẹp.
- Thread-safe.
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


# ══════════════════════════════════════════════════════════════════════════
# ANSI COLOR CODES
# ══════════════════════════════════════════════════════════════════════════

class _Colors:
    """ANSI escape codes cho colored console output."""
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"

    # Foreground
    BLACK = "\033[30m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"

    # Bright foreground
    BRIGHT_RED = "\033[91m"
    BRIGHT_YELLOW = "\033[93m"
    BRIGHT_CYAN = "\033[96m"


# Map level name → color
_LEVEL_COLORS: dict[int, str] = {
    logging.DEBUG:    _Colors.DIM + _Colors.CYAN,
    logging.INFO:     _Colors.GREEN,
    logging.WARNING:  _Colors.YELLOW,
    logging.ERROR:    _Colors.RED,
    logging.CRITICAL: _Colors.BOLD + _Colors.BRIGHT_RED,
}


def _enable_ansi_on_windows() -> None:
    """
    Enable ANSI escape codes trên Windows console.

    Trên Windows 10+ cần enable virtual terminal processing.
    Trên OS khác thì hàm này no-op.
    """
    if os.name != "nt":
        return
    try:
        # Cách 1: dùng colorama nếu có
        import colorama  # type: ignore
        colorama.just_fix_windows_console()
    except ImportError:
        # Cách 2: enable qua ctypes
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
            kernel32.SetConsoleMode(
                kernel32.GetStdHandle(-11),  # STD_OUTPUT_HANDLE
                7,  # ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT | VT
            )
        except Exception:
            pass  # Fallback: không có màu


# ══════════════════════════════════════════════════════════════════════════
# FORMATTERS
# ══════════════════════════════════════════════════════════════════════════

class ColoredConsoleFormatter(logging.Formatter):
    """
    Formatter cho console: có màu theo level, format gọn.

    Output mẫu:
        12:34:56 [INFO   ] m2.transform        | Message here
        12:34:56 [WARNING] m2.transform        | Message here
    """

    def __init__(self) -> None:
        super().__init__(
            fmt="%(asctime)s [%(levelname)-8s] %(name)-22s | %(message)s",
            datefmt="%H:%M:%S",
        )

    def format(self, record: logging.LogRecord) -> str:
        # Copy record để không ảnh hưởng formatter khác.
        record = logging.makeLogRecord(record.__dict__)

        # Tô màu level name.
        color = _LEVEL_COLORS.get(record.levelno, "")
        if color:
            record.levelname = f"{color}{record.levelname}{_Colors.RESET}"

        # Tô màu module name.
        record.name = f"{_Colors.BRIGHT_CYAN}{record.name}{_Colors.RESET}"

        return super().format(record)


class DetailedFileFormatter(logging.Formatter):
    """
    Formatter cho file: không màu, có line number, có process/thread id.
    """

    def __init__(self) -> None:
        super().__init__(
            fmt=(
                "%(asctime)s.%(msecs)03d "
                "[%(levelname)-8s] "
                "pid=%(process)d tid=%(threadName)s "
                "%(name)s:%(lineno)d | %(message)s"
            ),
            datefmt="%Y-%m-%d %H:%M:%S",
        )


class JSONFormatter(logging.Formatter):
    """
    Formatter cho file JSON — structured logging.

    Mỗi dòng là 1 JSON object, dễ parse bằng jq hoặc ELK.
    """

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(
                record.created, tz=timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
            "process": record.process,
            "thread": record.threadName,
            "message": record.getMessage(),
        }

        # Bổ sung exception info nếu có.
        if record.exc_info:
            payload["exception"] = {
                "type": record.exc_info[0].__name__ if record.exc_info[0] else None,
                "message": str(record.exc_info[1]) if record.exc_info[1] else None,
                "traceback": self.formatException(record.exc_info),
            }

        # Bổ sung extra fields (nếu caller truyền extra={...}).
        for key, value in record.__dict__.items():
            if key.startswith("_") or key in payload:
                continue
            if key in {
                "name", "msg", "args", "levelname", "levelno", "pathname",
                "filename", "module", "exc_info", "exc_text", "stack_info",
                "lineno", "funcName", "created", "msecs", "relativeCreated",
                "thread", "threadName", "processName", "process", "message",
                "asctime",
            }:
                continue
            payload[key] = self._safe_value(value)

        return json.dumps(payload, ensure_ascii=False, default=str)

    @staticmethod
    def _safe_value(value: Any) -> Any:
        """Chuyển value thành JSON-safe."""
        if isinstance(value, (str, int, float, bool, type(None))):
            return value
        if isinstance(value, (list, tuple)):
            return [JSONFormatter._safe_value(v) for v in value]
        if isinstance(value, dict):
            return {str(k): JSONFormatter._safe_value(v) for k, v in value.items()}
        return str(value)


# ══════════════════════════════════════════════════════════════════════════
# LOGGER REGISTRY — tránh tạo handler trùng
# ══════════════════════════════════════════════════════════════════════════

class _LoggerRegistry:
    """Thread-safe registry để quản lý logger đã cấu hình."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._configured: set[str] = set()
        self._log_dir: Path = Path("output/logs")
        self._console_level: int = logging.INFO
        self._file_level: int = logging.DEBUG
        self._enable_json: bool = False
        self._max_bytes: int = 10 * 1024 * 1024  # 10MB
        self._backup_count: int = 5

    # ─── Cấu hình global ────────────────────────────────────────────────

    def configure(
        self,
        log_dir: str | Path = "output/logs",
        console_level: int = logging.INFO,
        file_level: int = logging.DEBUG,
        enable_json: bool = False,
        max_bytes: int = 10 * 1024 * 1024,
        backup_count: int = 5,
    ) -> None:
        """
        Cấu hình toàn cục cho logging subsystem.
        Gọi 1 lần duy nhất trước khi get_logger() lần đầu.
        """
        with self._lock:
            self._log_dir = Path(log_dir)
            self._log_dir.mkdir(parents=True, exist_ok=True)
            self._console_level = console_level
            self._file_level = file_level
            self._enable_json = enable_json
            self._max_bytes = max_bytes
            self._backup_count = backup_count

    # ─── Logger factory ─────────────────────────────────────────────────

    def get_logger(self, name: str) -> logging.Logger:
        """Lấy (hoặc tạo) logger theo tên module."""
        with self._lock:
            logger = logging.getLogger(name)

            # Nếu đã cấu hình → trả luôn, không add handler trùng.
            if name in self._configured:
                return logger

            # Tránh propagate lên root → log không bị in trùng.
            logger.propagate = False
            logger.setLevel(logging.DEBUG)  # Level thấp nhất, để handler filter.

            # Xoá handler cũ (nếu có) — phòng trường hợp module reload.
            logger.handlers.clear()

            # Console handler
            console = logging.StreamHandler(stream=sys.stdout)
            console.setLevel(self._console_level)
            console.setFormatter(ColoredConsoleFormatter())
            logger.addHandler(console)

            # Rotating file handler (text)
            safe_name = name.replace(".", "_").replace("/", "_")
            text_file = self._log_dir / f"{safe_name}.log"
            text_file.parent.mkdir(parents=True, exist_ok=True) 
            file_handler = logging.handlers.RotatingFileHandler(
                filename=str(text_file),
                maxBytes=self._max_bytes,
                backupCount=self._backup_count,
                encoding="utf-8",
            )
            file_handler.setLevel(self._file_level)
            file_handler.setFormatter(DetailedFileFormatter())
            logger.addHandler(file_handler)

            # Optional JSON handler
            if self._enable_json:
                json_file = self._log_dir / f"{safe_name}.jsonl"
                json_handler = logging.handlers.RotatingFileHandler(
                    filename=str(json_file),
                    maxBytes=self._max_bytes,
                    backupCount=self._backup_count,
                    encoding="utf-8",
                )
                json_handler.setLevel(self._file_level)
                json_handler.setFormatter(JSONFormatter())
                logger.addHandler(json_handler)

            self._configured.add(name)
            return logger

    # ─── Tiện ích ───────────────────────────────────────────────────────

    def list_configured(self) -> list[str]:
        """Trả về danh sách các logger đã cấu hình (để debug)."""
        with self._lock:
            return sorted(self._configured)

    def reset(self) -> None:
        """Xoá toàn bộ registry — chỉ dùng trong test."""
        with self._lock:
            for name in list(self._configured):
                logger = logging.getLogger(name)
                logger.handlers.clear()
            self._configured.clear()


# Instance global — chỉ có 1 duy nhất trong process.
_registry = _LoggerRegistry()


# ══════════════════════════════════════════════════════════════════════════
# PUBLIC API
# ══════════════════════════════════════════════════════════════════════════

def configure_logging(
    log_dir: str | Path = "output/logs",
    console_level: int = logging.INFO,
    file_level: int = logging.DEBUG,
    enable_json: bool = False,
    max_bytes: int = 10 * 1024 * 1024,
    backup_count: int = 5,
) -> None:
    """
    Cấu hình logging subsystem. Gọi 1 lần ở entry point (CLI).

    Args:
        log_dir:       Thư mục chứa log file.
        console_level: Level tối thiểu để in ra console.
        file_level:    Level tối thiểu để ghi vào file.
        enable_json:   Bật JSON structured logging.
        max_bytes:     Kích thước tối đa mỗi file log.
        backup_count:  Số file backup giữ lại.
    """
    _enable_ansi_on_windows()
    _registry.configure(
        log_dir=log_dir,
        console_level=console_level,
        file_level=file_level,
        enable_json=enable_json,
        max_bytes=max_bytes,
        backup_count=backup_count,
    )


def get_logger(name: str) -> logging.Logger:
    """
    Lấy logger theo tên module.

    Args:
        name: Tên module, ví dụ "m2.encoders", "pipeline".

    Returns:
        Logger đã cấu hình với console + file handlers.
    """
    return _registry.get_logger(name)


# ─── Convenience — logger cho từng module ───────────────────────────────

def get_m1_logger() -> logging.Logger:
    """Logger cho Module 1 (Template Engine)."""
    return get_logger("m1.template")


def get_m2_logger() -> logging.Logger:
    """Logger cho Module 2 (Transform & Obfuscation)."""
    return get_logger("m2.transform")


def get_m3_logger() -> logging.Logger:
    """Logger cho Module 3 (Loader Generator)."""
    return get_logger("m3.loader")


def get_m4_logger() -> logging.Logger:
    """Logger cho Module 4 (Verifier)."""
    return get_logger("m4.verifier")


def get_pipeline_logger() -> logging.Logger:
    """Logger cho pipeline orchestrator."""
    return get_logger("pipeline")


def get_cli_logger() -> logging.Logger:
    """Logger cho CLI."""
    return get_logger("cli")


# ══════════════════════════════════════════════════════════════════════════
# CONTEXT INJECTION
# ══════════════════════════════════════════════════════════════════════════

class ContextAdapter(logging.LoggerAdapter):
    """
    LoggerAdapter cho phép inject context cố định vào mọi log record.

    Ví dụ:
        log = ContextAdapter(get_m2_logger(), {"session_id": "abc123"})
        log.info("Starting encode")  # → log có session_id=abc123
    """

    def process(
        self,
        msg: Any,
        kwargs: dict[str, Any],
    ) -> tuple[Any, dict[str, Any]]:
        # Merge context vào extra.
        extra = kwargs.get("extra", {})
        extra.update(self.extra or {})
        kwargs["extra"] = extra
        return msg, kwargs


def with_context(
    logger: logging.Logger,
    **context: Any,
) -> ContextAdapter:
    """
    Wrap logger với context cố định.

    Args:
        logger:  Logger gốc.
        context: Các key-value cần inject.

    Returns:
        ContextAdapter.
    """
    return ContextAdapter(logger, context)


# ══════════════════════════════════════════════════════════════════════════
# EXCEPTION LOGGING HELPER
# ══════════════════════════════════════════════════════════════════════════

def log_exception(
    logger: logging.Logger,
    exc: BaseException,
    *,
    message: Optional[str] = None,
    level: int = logging.ERROR,
) -> None:
    """
    Log exception với format đẹp, kèm context nếu là FrameworkError.

    Args:
        logger:  Logger để log.
        exc:     Exception object.
        message: Override message (mặc định dùng str(exc)).
        level:   Log level (mặc định ERROR).
    """
    if message is None:
        message = f"{type(exc).__name__}: {exc}"

    # Nếu là FrameworkError → đính kèm context vào log.
    extra: dict[str, Any] = {}
    if hasattr(exc, "error_code") and hasattr(exc, "context"):
        extra["error_code"] = exc.error_code
        extra["error_context"] = exc.context

    logger.log(level, message, exc_info=exc, extra=extra)


def log_and_raise(
    logger: logging.Logger,
    exc: BaseException,
    *,
    message: Optional[str] = None,
) -> None:
    """
    Log exception rồi re-raise. Dùng để giữ stack trace gốc.
    """
    log_exception(logger, exc, message=message)
    raise exc


# ══════════════════════════════════════════════════════════════════════════
# EXPORTS
# ══════════════════════════════════════════════════════════════════════════

__all__ = [
    # Configuration
    "configure_logging",
    "get_logger",
    # Module-specific loggers
    "get_m1_logger",
    "get_m2_logger",
    "get_m3_logger",
    "get_m4_logger",
    "get_pipeline_logger",
    "get_cli_logger",
    # Context
    "with_context",
    "ContextAdapter",
    # Exception helpers
    "log_exception",
    "log_and_raise",
]