"""Tests for the public request builder API."""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout

from lib.logging_utils import get_logger
from lib.request_builder import HttpMethod, HttpRequest, build_request

SUITE_BANNER = "HTTP Request Builder"


class TestRequestBuilder(unittest.TestCase):
    def test_build_request_end_to_end_and_stdout_clean(self) -> None:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            http_request = build_request(
                base_url="https://httpbin.org",
                path="/post",
                method="post",
                params={"source": "test"},
                form_data={"hello": "world"},
                headers={"X-Custom": "abc"},
            )

        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertIs(http_request.method, HttpMethod.POST)
        self.assertEqual(http_request.url, "https://httpbin.org/post?source=test")
        self.assertEqual(http_request.headers["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual(http_request.headers["X-Custom"], "abc")
        self.assertEqual(http_request.body, b"hello=world")

    def test_build_request_encodes_json_body_and_content_type(self) -> None:
        http_request = build_request(
            base_url="https://example.com",
            path="/items",
            method="POST",
            json_data={"ok": True, "count": 2},
        )

        self.assertEqual(http_request.headers["Content-Type"], "application/json")
        self.assertEqual(http_request.body, b'{"ok":true,"count":2}')

    def test_build_request_can_encode_json_null(self) -> None:
        http_request = build_request(
            base_url="https://example.com",
            path="/items",
            method="POST",
            json_data=None,
        )

        self.assertEqual(http_request.headers["Content-Type"], "application/json")
        self.assertEqual(http_request.body, b"null")

    def test_build_request_without_body_has_no_content_type(self) -> None:
        http_request = build_request("https://example.com", "/items")

        self.assertIs(http_request.method, HttpMethod.GET)
        self.assertIsNone(http_request.body)
        self.assertNotIn("Content-Type", http_request.headers)

    def test_http_request_headers_are_immutable_and_copied(self) -> None:
        original_headers = {"X-Test": "original"}
        http_request = HttpRequest(
            method=HttpMethod.GET,
            url="https://example.com",
            headers=original_headers,
        )
        original_headers["X-Test"] = "changed"

        self.assertEqual(http_request.headers["X-Test"], "original")
        with self.assertRaises(TypeError):
            http_request.headers["X-Test"] = "changed"  # type: ignore[index]

    def test_debug_logs_trace_request_stages_without_logging_values(self) -> None:
        logger = get_logger("request_builder")
        previous_level = logger.level
        logger.setLevel("DEBUG")
        stderr_buf = io.StringIO()
        try:
            with redirect_stderr(stderr_buf):
                build_request(
                    base_url="https://example.com",
                    path="/items",
                    method="POST",
                    params={"lookup": "query-secret"},
                    json_data={"token": "body-secret"},
                    headers={"X-Trace": "header-secret"},
                )
        finally:
            logger.setLevel(previous_level)

        logs = stderr_buf.getvalue()
        self.assertIn("Starting request construction (method=POST)", logs)
        self.assertIn("host='example.com'", logs)
        self.assertIn("path='/items'", logs)
        self.assertIn("query_keys=['lookup']", logs)
        self.assertIn("kind='JSON'", logs)
        self.assertIn("content_type='application/json'", logs)
        self.assertIn("names=['Content-Type', 'X-Trace']", logs)
        self.assertIn("Completed request construction (method=POST)", logs)
        for secret in ("query-secret", "body-secret", "header-secret"):
            self.assertNotIn(secret, logs)

    def test_build_request_rejects_unsupported_method(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "Unsupported HTTP method"):
                build_request("https://httpbin.org", "/get", method="TRACE")

    def test_to_curl_redacts_authorization_by_default(self) -> None:
        http_request = build_request(
            base_url="https://example.com:2083",
            path="/execute/SSL/install_ssl",
            method="POST",
            form_data={"domain": "example.com"},
            headers={"Authorization": "cpanel admin:SUPER_SECRET_TOKEN"},
        )
        redacted = http_request.to_curl()
        self.assertIn("Authorization: [REDACTED]", redacted)
        self.assertNotIn("SUPER_SECRET_TOKEN", redacted)

        unredacted = http_request.to_curl(redact_auth=False)
        self.assertIn("Authorization: cpanel admin:SUPER_SECRET_TOKEN", unredacted)


if __name__ == "__main__":
    unittest.main()
