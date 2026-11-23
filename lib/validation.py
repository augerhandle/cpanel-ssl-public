"""Runtime validation helpers."""

from lib.logging_utils import get_logger


def require(condition: bool, message: str, logger_name: str = "cpanel_ssl") -> None:
    """Verify a runtime condition, logging an error before raising ValueError."""
    if not condition:
        get_logger(logger_name).error(message)
        raise ValueError(message)
