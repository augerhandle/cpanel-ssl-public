import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from lib.http_client import HttpResponse
from lib.uapi import CpanelApiError, UapiTransport, parse_uapi_response

SUITE_BANNER = "cPanel UAPI Transport"


class TestUapi(unittest.TestCase):
    def test_transport_builds_authenticated_request_and_parses_response(self) -> None:
        transport = UapiTransport(
            host="cpanel.example.com",
            username="alice",
            api_token="SECRET_TOKEN",
        )
        response = HttpResponse(
            200,
            json.dumps({"result": {"status": 1, "data": {"ok": True}}}),
        )

        with patch("lib.uapi.send_request", return_value=response) as mock_send:
            data = transport.call(
                "/DomainInfo/",
                "/list_domains/",
                params={"include_subdomains": 1},
            )

        request = mock_send.call_args.args[0]
        self.assertEqual(request.method, "GET")
        self.assertEqual(
            request.url,
            "https://cpanel.example.com:2083/execute/DomainInfo/list_domains?include_subdomains=1",
        )
        self.assertEqual(request.headers["Authorization"], "cpanel alice:SECRET_TOKEN")
        self.assertEqual(data, {"ok": True})
        mock_send.assert_called_once_with(request, timeout=30)

    def test_parse_uapi_response_success_logs_warnings_and_messages_to_stderr(self) -> None:
        envelope = {
            "apiversion": 3,
            "module": "DomainInfo",
            "func": "list_domains",
            "result": {
                "status": 1,
                "errors": None,
                "warnings": ["Deprecated alias format"],
                "messages": ["Loaded 2 domains"],
                "data": {"main_domain": "example.com"},
            },
        }
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            data = parse_uapi_response(envelope, module="DomainInfo", func="list_domains")

        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertEqual(data, {"main_domain": "example.com"})
        self.assertIn(
            "WARNING cpanel_api: UAPI DomainInfo/list_domains warning: Deprecated alias format",
            stderr_buf.getvalue(),
        )
        self.assertIn(
            "INFO cpanel_api: UAPI DomainInfo/list_domains message: Loaded 2 domains",
            stderr_buf.getvalue(),
        )

    def test_parse_uapi_response_raises_on_status_zero(self) -> None:
        envelope = {
            "apiversion": 3,
            "module": "DNS",
            "func": "parse_zone",
            "result": {
                "status": 0,
                "errors": ["You do not control the domain 'other.com'."],
                "messages": None,
                "data": None,
            },
        }
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(CpanelApiError) as ctx:
                parse_uapi_response(envelope, module="DNS", func="parse_zone")

        self.assertEqual(ctx.exception.module, "DNS")
        self.assertEqual(ctx.exception.func, "parse_zone")
        self.assertEqual(ctx.exception.errors, ["You do not control the domain 'other.com'."])

    def test_parse_uapi_response_rejects_malformed_envelope(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(CpanelApiError, "missing 'result' object"):
                parse_uapi_response({"unexpected": True}, module="DomainInfo", func="list_domains")


if __name__ == "__main__":
    unittest.main()
