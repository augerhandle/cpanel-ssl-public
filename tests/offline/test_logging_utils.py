import io
import logging
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from lib.logging_utils import get_logger

SUITE_BANNER = "Logging Utilities"


class TestLoggingUtils(unittest.TestCase):
    def tearDown(self) -> None:
        for name in list(logging.Logger.manager.loggerDict):
            if name.startswith("test_"):
                logger = logging.getLogger(name)
                for handler in logger.handlers:
                    handler.close()
                logger.handlers.clear()

    def test_logger_writes_only_to_stderr(self) -> None:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            log = get_logger("test_stream")
            log.info("Hello stderr")

        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertIn("INFO test_stream: Hello stderr", stderr_buf.getvalue())

    def test_logger_does_not_duplicate_handlers(self) -> None:
        log1 = get_logger("test_dedup")
        log2 = get_logger("test_dedup")
        self.assertIs(log1, log2)
        self.assertEqual(len(log1.handlers), 1)

    def test_logger_respects_log_level_env_var(self) -> None:
        with patch.dict(os.environ, {"LOG_LEVEL": "DEBUG"}):
            log = get_logger("test_debug_level")
            self.assertEqual(log.level, logging.DEBUG)

    def test_logger_writes_to_configured_file_instead_of_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = Path(temp_dir) / "hook.log"
            stderr_buf = io.StringIO()
            with (
                patch.dict(os.environ, {"CPANEL_SSL_LOG_FILE": str(log_path)}),
                redirect_stderr(stderr_buf),
            ):
                get_logger("test_file_log").info("Hook progress")

            self.assertEqual(stderr_buf.getvalue(), "")
            logged_text = log_path.read_text()
            self.assertIn("INFO test_file_log: Hook progress", logged_text)
            self.assertNotIn("\033", logged_text)


if __name__ == "__main__":
    unittest.main()
