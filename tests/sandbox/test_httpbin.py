import unittest
from urllib.parse import urlsplit

from lib.cpanel_api import CpanelClient
from lib.http_client import HttpClientError, send_request
from lib.request_builder import build_request

SUITE_BANNER = "Sandbox: httpbin.org"
BASE_URL = "https://httpbin.org"


class TestHttpbinLive(unittest.TestCase):
    def test_cpanel_client_connects_to_httpbin_over_tls(self) -> None:
        client = CpanelClient(
            host="https://httpbin.org:443",
            username="live-test",
            api_token="unused",
        )
        http_request = build_request(base_url=client.credentials.base_url, path="/get")
        response = send_request(http_request)

        self.assertEqual(response.status_code, 200)
        url = urlsplit(response.json()["url"])
        self.assertEqual(url.scheme, "https")
        self.assertEqual(url.hostname, "httpbin.org")
        self.assertEqual(url.path, "/get")

    def test_get_with_query_params_and_headers(self) -> None:
        http_request = build_request(
            base_url=BASE_URL,
            path="/get",
            params={"stage": "3", "tool": "urllib"},
            headers={"X-Client-Check": "cpanel-ssl"},
        )
        resp = send_request(http_request)
        self.assertEqual(resp.status_code, 200)

        data = resp.json()
        self.assertEqual(data["args"], {"stage": "3", "tool": "urllib"})
        self.assertEqual(data["headers"].get("X-Client-Check"), "cpanel-ssl")

    def test_post_form_urlencoded_payload(self) -> None:
        http_request = build_request(
            base_url=BASE_URL,
            path="/post",
            method="POST",
            form_data={"domain": "example.com", "type": "TXT"},
        )
        resp = send_request(http_request)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["form"], {"domain": "example.com", "type": "TXT"})

    def test_post_json_payload(self) -> None:
        http_request = build_request(
            base_url=BASE_URL,
            path="/post",
            method="POST",
            json_data={"nested": {"ok": True}},
        )
        resp = send_request(http_request)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["json"], {"nested": {"ok": True}})

    def test_non_2xx_status_raises_http_client_error(self) -> None:
        with self.assertRaises(HttpClientError) as ctx:
            send_request(build_request(base_url=BASE_URL, path="/status/418"))
        self.assertEqual(ctx.exception.status_code, 418)


if __name__ == "__main__":
    unittest.main()