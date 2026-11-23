"""Logging setup and formatting helpers."""

import logging
import os
import sys


class ColorFormatter(logging.Formatter):
    """Add ANSI colors to log output when writing to an interactive terminal."""

    COLORS = {
        logging.DEBUG: "\033[36m",      # Cyan
        logging.INFO: "\033[32m",       # Green
        logging.WARNING: "\033[33m",    # Yellow
        logging.ERROR: "\033[31m",      # Red
        logging.CRITICAL: "\033[1;31m", # Bold Red
    }
    RESET = "\033[0m"

    def format(self, record: logging.LogRecord) -> str:
        msg = super().format(record)
        use_color = sys.stderr.isatty()
        if use_color and record.levelno in self.COLORS:
            return f"{self.COLORS[record.levelno]}{msg}{self.RESET}"
        return msg


class StderrHandler(logging.StreamHandler):
    """StreamHandler that always follows the current sys.stderr."""

    def emit(self, record: logging.LogRecord) -> None:
        self.stream = sys.stderr
        super().emit(record)


def get_logger(name: str = "cpanel_ssl") -> logging.Logger:
    """Write to CPANEL_SSL_LOG_FILE when set; otherwise write to stderr."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        log_format = "[%(asctime)s] %(levelname)s %(name)s: %(message)s"
        date_format = "%Y-%m-%d %H:%M:%S"
        log_file = os.environ.get("CPANEL_SSL_LOG_FILE", "").strip()
        if log_file:
            handler = logging.FileHandler(log_file, encoding="utf-8")
            formatter = logging.Formatter(log_format, datefmt=date_format)
        else:
            handler = StderrHandler()
            formatter = ColorFormatter(log_format, datefmt=date_format)
        handler.setFormatter(formatter)
        logger.addHandler(handler)

        level_name = os.environ.get("LOG_LEVEL", "INFO").upper()
        logger.setLevel(getattr(logging, level_name, logging.INFO))
        logger.propagate = False
    return logger
