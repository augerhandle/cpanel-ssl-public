import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
from http.client import IncompleteRead
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError
from urllib.request import Request

from lib.http_client import HttpClientError, HttpResponse, _NoRedirectHandler, send_request
from lib.request_builder import build_request

SUITE_BANNER = "HTTP Client (Unit Tests)"


def _fake_http_response(
    body: str,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> MagicMock:
    resp = MagicMock()
    resp.status = status
    resp.headers = headers or {"Content-Type": "application/json"}
    resp.read.return_value = body.encode("utf-8")
    cm = MagicMock()
    cm.__enter__.return_value = resp
    cm.__exit__.return_value = False
    return cm


class TestHttpClient(unittest.TestCase):
    def test_send_request_success_and_clean_stdout(self) -> None:
        http_request = build_request("https://httpbin.org", "/get", params={"k": "v"})
        fake_cm = _fake_http_response('{"args": {"k": "v"}}', status=200)

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            patch("lib.http_client.build_opener") as mock_build_opener,
            redirect_stdout(stdout_buf),
            redirect_stderr(stderr_buf),
        ):
            mock_build_opener.return_value.open.return_value = fake_cm
            resp = send_request(http_request, timeout=10)

        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertIn(
            "Sending HTTP request (method=GET, host='httpbin.org', path='/get', query_keys=['k'])",
            stderr_buf.getvalue(),
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), {"args": {"k": "v"}})

        sent_req = mock_build_opener.return_value.open.call_args[0][0]
        self.assertEqual(sent_req.full_url, "https://httpbin.org/get?k=v")
        self.assertEqual(sent_req.get_method(), "GET")
        self.assertEqual(len(mock_build_opener.call_args.args), 1)
        self.assertIsInstance(mock_build_opener.call_args.args[0], _NoRedirectHandler)

    def test_send_request_logs_duration_on_success(self) -> None:
        http_request = build_request("https://httpbin.org", "/get")
        fake_cm = _fake_http_response("{}", status=200)
        mock_logger = MagicMock()

        with (
            patch("lib.http_client.build_opener") as mock_build_opener,
            patch("lib.http_client.get_logger", return_value=mock_logger),
            patch("lib.http_client.time.monotonic", side_effect=[10.0, 10.125]),
        ):
            mock_build_opener.return_value.open.return_value = fake_cm
            send_request(http_request)

        mock_logger.debug.assert_called_once_with(
            "Received HTTP 200 (2 chars, duration_ms=125.0)"
        )

    def test_request_logs_do_not_include_query_values(self) -> None:
        http_request = build_request(
            "https://httpbin.org",
            "/get",
            params={"token": "query-secret"},
        )
        fake_cm = _fake_http_response("{}")
        stderr_buf = io.StringIO()

        with (
            patch("lib.http_client.build_opener") as mock_build_opener,
            redirect_stderr(stderr_buf),
        ):
            mock_build_opener.return_value.open.return_value = fake_cm
            send_request(http_request)

        self.assertIn("query_keys=['token']", stderr_buf.getvalue())
        self.assertNotIn("query-secret", stderr_buf.getvalue())

    def test_send_request_raises_http_client_error_on_http_error(self) -> None:
        http_request = build_request("https://httpbin.org", "/status/404")
        error_body = '{"detail": "server-secret"}'
        http_err = HTTPError(
            url=http_request.url,
            code=404,
            msg="Not Found",
            hdrs=Message(),
            fp=io.BytesIO(error_body.encode("utf-8")),
        )
        stderr_buf = io.StringIO()

        with (
            patch("lib.http_client.build_opener") as mock_build_opener,
            patch("lib.http_client.time.monotonic", side_effect=[10.0, 10.25]),
            redirect_stderr(stderr_buf),
        ):
            mock_build_opener.return_value.open.side_effect = http_err
            with self.assertRaises(HttpClientError) as ctx:
                send_request(http_request)

        self.assertEqual(ctx.exception.status_code, 404)
        self.assertEqual(ctx.exception.response_body, error_body)
        self.assertIn("duration_ms=250.0", stderr_buf.getvalue())
        self.assertIn(f"response body omitted, {len(error_body)} characters", stderr_buf.getvalue())
        self.assertNotIn("server-secret", stderr_buf.getvalue())

    def test_redirect_is_logged_and_rejected_without_following(self) -> None:
        http_request = build_request("https://httpbin.org", "/redirect")
        response_headers = Message()
        response_headers["Location"] = "https://other.example/target?token=secret"
        redirect_error = HTTPError(
            url=http_request.url,
            code=302,
            msg="Found",
            hdrs=response_headers,
            fp=io.BytesIO(b"redirect response"),
        )
        stderr_buf = io.StringIO()

        with (
            patch("lib.http_client.build_opener") as mock_build_opener,
            redirect_stderr(stderr_buf),
        ):
            mock_build_opener.return_value.open.side_effect = redirect_error
            with self.assertRaises(HttpClientError) as ctx:
                send_request(http_request)

        self.assertEqual(ctx.exception.status_code, 302)
        self.assertEqual(ctx.exception.response_body, "redirect response")
        self.assertIn("HTTP redirect refused", str(ctx.exception))
        self.assertIn("automatic redirects are disabled", stderr_buf.getvalue())
        self.assertNotIn("other.example", stderr_buf.getvalue())
        self.assertNotIn("token=secret", stderr_buf.getvalue())
        mock_build_opener.return_value.open.assert_called_once()

    def test_no_redirect_handler_does_not_create_redirect_request(self) -> None:
        handler = _NoRedirectHandler()
        request = Request("https://example.com/start")
        headers = Message()
        headers["Location"] = "https://other.example/target"
        redirect_request = handler.redirect_request(
            request,
            io.BytesIO(),
            302,
            "Found",
            headers,
            "https://other.example/target",
        )

        self.assertIsNone(redirect_request)

    def test_send_request_raises_http_client_error_on_url_error(self) -> None:
        http_request = build_request("https://unreachable.invalid", "/ping")
        stderr_buf = io.StringIO()
        with (
            patch("lib.http_client.build_opener") as mock_build_opener,
            patch("lib.http_client.time.monotonic", side_effect=[10.0, 10.5]),
            redirect_stderr(stderr_buf),
        ):
            mock_build_opener.return_value.open.side_effect = URLError("Name or service not known")
            with self.assertRaises(HttpClientError) as ctx:
                send_request(http_request)

        self.assertIsNone(ctx.exception.status_code)
        self.assertIn("Name or service not known", str(ctx.exception))
        self.assertIn("duration_ms=500.0", stderr_buf.getvalue())

    def test_send_request_normalizes_success_response_read_error(self) -> None:
        http_request = build_request("https://httpbin.org", "/get")
        fake_cm = _fake_http_response("{}")
        fake_cm.__enter__.return_value.read.side_effect = IncompleteRead(b"partial")
        stderr_buf = io.StringIO()

        with (
            patch("lib.http_client.build_opener") as mock_build_opener,
            redirect_stderr(stderr_buf),
        ):
            mock_build_opener.return_value.open.return_value = fake_cm
            with self.assertRaises(HttpClientError) as ctx:
                send_request(http_request)

        self.assertIsNone(ctx.exception.status_code)
        self.assertIn("Network error", str(ctx.exception))
        self.assertIsInstance(ctx.exception.__cause__, IncompleteRead)

    def test_send_request_normalizes_http_error_body_read_error(self) -> None:
        http_request = build_request("https://httpbin.org", "/status/404")
        error_fp = MagicMock()
        error_fp.read.side_effect = TimeoutError("timed out")
        http_err = HTTPError(
            url=http_request.url,
            code=404,
            msg="Not Found",
            hdrs=Message(),
            fp=error_fp,
        )

        with patch("lib.http_client.build_opener") as mock_build_opener:
            mock_build_opener.return_value.open.side_effect = http_err
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(HttpClientError) as ctx:
                    send_request(http_request)

        self.assertEqual(ctx.exception.status_code, 404)
        self.assertIn("Failed reading HTTP 404 Not Found response", str(ctx.exception))
        self.assertIsInstance(ctx.exception.__cause__, TimeoutError)

    def test_send_request_rejects_non_positive_or_non_integer_timeout(self) -> None:
        http_request = build_request("https://httpbin.org", "/get")
        invalid_timeouts = (0, -1, 0.5, True, "30")
        for timeout in invalid_timeouts:
            with self.subTest(timeout=timeout), redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "positive integer number of seconds"):
                    send_request(http_request, timeout=timeout)

    def test_http_response_headers_are_immutable_and_copied(self) -> None:
        original_headers = {"Content-Type": "application/json"}
        response = HttpResponse(status_code=200, body="{}", headers=original_headers)
        original_headers["Content-Type"] = "text/plain"

        self.assertEqual(response.headers["Content-Type"], "application/json")
        with self.assertRaises(TypeError):
            response.headers["Content-Type"] = "text/plain"  # type: ignore[index]

    def test_http_response_invalid_json_raises_value_error(self) -> None:
        resp = HttpResponse(status_code=200, body="<html>not json</html>")
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "Invalid JSON response"):
                resp.json()

    def test_send_request_with_form_body(self) -> None:
        fake_cm = _fake_http_response('{"form": {"domain": "example.com"}}', status=200)
        http_request = build_request(
            "https://httpbin.org",
            "/post",
            method="POST",
            form_data={"domain": "example.com"},
        )
        with (
            patch("lib.http_client.build_opener") as mock_build_opener,
            redirect_stderr(io.StringIO()),
        ):
            mock_build_opener.return_value.open.return_value = fake_cm
            resp = send_request(http_request)

        self.assertEqual(resp.json()["form"]["domain"], "example.com")
        sent_req = mock_build_opener.return_value.open.call_args[0][0]
        self.assertEqual(sent_req.data, b"domain=example.com")

    def test_send_request_with_json_null_body(self) -> None:
        fake_cm = _fake_http_response("null")
        http_request = build_request(
            "https://httpbin.org",
            "/post",
            method="POST",
            json_data=None,
        )
        with (
            patch("lib.http_client.build_opener") as mock_build_opener,
            redirect_stderr(io.StringIO()),
        ):
            mock_build_opener.return_value.open.return_value = fake_cm
            resp = send_request(http_request)

        self.assertIsNone(resp.json())
        sent_req = mock_build_opener.return_value.open.call_args[0][0]
        self.assertEqual(sent_req.data, b"null")
        self.assertEqual(sent_req.get_header("Content-type"), "application/json")


if __name__ == "__main__":
    unittest.main()