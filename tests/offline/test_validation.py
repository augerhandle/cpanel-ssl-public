import io
import logging
import unittest
from contextlib import redirect_stderr, redirect_stdout

from lib.validation import require

SUITE_BANNER = "Runtime Validation"


class TestValidation(unittest.TestCase):
    def tearDown(self) -> None:
        logging.getLogger("test_require_fail").handlers.clear()

    def test_require_passes_when_true(self) -> None:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            require(True, "Should not fail", logger_name="test_require_pass")

        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertEqual(stderr_buf.getvalue(), "")

    def test_require_raises_and_logs_to_stderr_when_false(self) -> None:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            with self.assertRaisesRegex(ValueError, "Invalid port"):
                require(False, "Invalid port", logger_name="test_require_fail")

        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertIn("ERROR test_require_fail: Invalid port", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
