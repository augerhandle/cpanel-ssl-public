import base64
import io
import json
import logging
import os
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from urllib.parse import parse_qs
from unittest.mock import patch

from lib.logging_utils import get_logger
from lib.cpanel_api import CpanelClient
from lib.uapi import CpanelApiError
from lib.ssl_bundle import load_ssl_bundle_from_dir, parse_pem_bundle
from lib.http_client import HttpResponse, HttpClientError
from tests.offline._ssl_fixtures import (
    SAMPLE_DIRECT_CERT,
    SAMPLE_DIRECT_PRIVATE_KEY,
    SAMPLE_INTERMEDIATE_1,
    SAMPLE_LEAF_CERT,
    SAMPLE_PRIVATE_KEY,
    SAMPLE_WILDCARD_CERT,
    SAMPLE_WILDCARD_PRIVATE_KEY,
    SAMPLE_WRONG_DOMAIN_CERT,
    TEST_NOW,
    TEST_ROOT_CERT,
)

SUITE_BANNER = "Stage 4: cPanel UAPI Client & Race-Safe DNS"

def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _zone_payload(serial: str, records: list[dict]) -> HttpResponse:
    soa = {
        "line_index": 1,
        "type": "record",
        "record_type": "SOA",
        "data_b64": [_b64("ns1.example.com."), _b64("admin.example.com."), _b64(serial)],
    }
    return HttpResponse(200, json.dumps({"result": {"status": 1, "data": [soa, *records]}}))


class TestCpanelApi(unittest.TestCase):
    def setUp(self) -> None:
        trust_patcher = patch(
            "lib.ssl_bundle._load_system_trust_roots",
            return_value=(TEST_ROOT_CERT,),
        )
        time_patcher = patch("lib.ssl_bundle._utc_now", return_value=TEST_NOW)
        trust_patcher.start()
        time_patcher.start()
        self.addCleanup(trust_patcher.stop)
        self.addCleanup(time_patcher.stop)

    def test_client_normalizes_host_and_hides_token_in_repr(self) -> None:
        client = CpanelClient(
            host="cpanel.example.com",
            username="alice",
            api_token="SUPER_SECRET_TOKEN_123",
        )
        self.assertEqual(client.credentials.base_url, "https://cpanel.example.com:2083")
        self.assertEqual(client.timeout, 30)
        self.assertEqual(client.credentials.auth_header, "cpanel alice:SUPER_SECRET_TOKEN_123")
        self.assertNotIn("SUPER_SECRET_TOKEN_123", repr(client))
        self.assertNotIn("SUPER_SECRET_TOKEN_123", repr(client.credentials))

        custom_url_client = CpanelClient(
            host="https://box.example.com:2096/",
            username="alice",
            api_token="TOK",
        )
        self.assertEqual(custom_url_client.credentials.base_url, "https://box.example.com:2096")

    def test_client_requires_positive_integer_timeout_seconds(self) -> None:
        invalid_timeouts = (0, -1, 0.5, True, "30")
        for timeout in invalid_timeouts:
            with self.subTest(timeout=timeout), redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "positive integer number of seconds"):
                    CpanelClient(
                        host="cpanel.example.com",
                        username="alice",
                        api_token="TOKEN",
                        timeout=timeout,
                    )

    def test_client_rejects_http_before_sending_a_request(self) -> None:
        with (
            patch("lib.uapi.send_request") as mock_send,
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(ValueError, "cPanel URL must use https"):
                CpanelClient(
                    host="http://cpanel.example.com",
                    username="alice",
                    api_token="TOKEN",
                )

        mock_send.assert_not_called()

    def test_from_env_loads_credentials_and_validates_missing(self) -> None:
        env = {
            "CPANEL_HOST": "server.example.com",
            "CPANEL_USER": "bob",
            "CPANEL_TOKEN": "ENV_TOKEN_999",
            "CPANEL_PORT": "2083",
        }
        with patch.dict(os.environ, env, clear=True):
            client = CpanelClient.from_env()
            self.assertEqual(client.credentials.base_url, "https://server.example.com:2083")
            self.assertEqual(client.credentials.username, "bob")

        with patch.dict(os.environ, {"CPANEL_HOST": "server.example.com"}, clear=True):
            with redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "CPANEL_USER"):
                    CpanelClient.from_env()

    def test_list_domains_sends_auth_header_and_parses_result(self) -> None:
        client = CpanelClient(
            host="cpanel.example.com",
            username="alice",
            api_token="SECRET_TOKEN",
        )
        fake_body = json.dumps(
            {
                "apiversion": 3,
                "module": "DomainInfo",
                "func": "list_domains",
                "result": {
                    "status": 1,
                    "errors": None,
                    "messages": None,
                    "data": {
                        "main_domain": "example.com",
                        "addon_domains": ["shop.example.org"],
                        "sub_domains": ["api.example.com"],
                        "parked_domains": [],
                    },
                },
            }
        )
        fake_resp = HttpResponse(status_code=200, body=fake_body)

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            patch("lib.uapi.send_request", return_value=fake_resp) as mock_send,
            redirect_stdout(stdout_buf),
            redirect_stderr(stderr_buf),
        ):
            domains = client.list_domains()

        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertEqual(domains["main_domain"], "example.com")
        self.assertEqual(domains["addon_domains"], ["shop.example.org"])
        self.assertEqual(domains["sub_domains"], ["api.example.com"])
        self.assertEqual(domains["parked_domains"], [])

        sent_request = mock_send.call_args[0][0]
        self.assertEqual(sent_request.method, "GET")
        self.assertEqual(sent_request.url, "https://cpanel.example.com:2083/execute/DomainInfo/list_domains")
        self.assertEqual(sent_request.headers["Authorization"], "cpanel alice:SECRET_TOKEN")

    def test_http_auth_failure_propagates_cleanly(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "BAD_TOKEN")
        with (
            patch(
                "lib.uapi.send_request",
                side_effect=HttpClientError("HTTP 403 Forbidden", status_code=403),
            ),
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(HttpClientError) as ctx:
                client.list_domains()

        self.assertEqual(ctx.exception.status_code, 403)

    def test_list_installed_ssl_parses_hosts_and_formats_timestamps(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        ssl_hosts_resp = HttpResponse(
            200,
            json.dumps(
                {
                    "result": {
                        "status": 1,
                        "data": [
                            {
                                "servername": "Example.COM",
                                "domains": ["example.com", "www.example.com"],
                                "certificate": {
                                    "id": "example_com_cert_1",
                                    "subject_commonName": "example.com",
                                    "issuer_organizationName": "Let's Encrypt",
                                    "issuer_commonName": "R11",
                                    "not_before": 1763596800,
                                    "not_after": 1771372800,
                                    "is_self_signed": 0,
                                },
                            },
                            {
                                "servername": "dev.example.com",
                                "domains": ["dev.example.com"],
                                "certificate": {
                                    "id": "dev_self_signed",
                                    "subject_commonName": "dev.example.com",
                                    "issuer_commonName": "dev.example.com",
                                    "not_before": 1763596800,
                                    "not_after": 1795132800,
                                    "is_self_signed": 1,
                                },
                            },
                        ],
                    }
                }
            ),
        )

        logger = get_logger("cpanel_api")
        previous_level = logger.level
        logger.setLevel(logging.DEBUG)
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        try:
            with (
                patch("lib.uapi.send_request", return_value=ssl_hosts_resp) as mock_send,
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                hosts = client.list_installed_ssl()
        finally:
            logger.setLevel(previous_level)

        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertEqual(len(hosts), 2)
        self.assertEqual(hosts[0]["servername"], "example.com")
        self.assertEqual(hosts[0]["domains"], ["example.com", "www.example.com"])
        self.assertEqual(hosts[0]["issuer"], "Let's Encrypt")
        self.assertEqual(hosts[0]["not_before_utc"], "2025-11-20 00:00:00 UTC")
        self.assertEqual(hosts[0]["not_after_utc"], "2026-02-18 00:00:00 UTC")
        self.assertFalse(hosts[0]["is_self_signed"])
        self.assertTrue(hosts[1]["is_self_signed"])

        sent_request = mock_send.call_args[0][0]
        self.assertEqual(sent_request.url, "https://cpanel.example.com:2083/execute/SSL/installed_hosts")
        self.assertIn("DEBUG cpanel_api: Parsed SSL host servername='example.com'", stderr_buf.getvalue())

    def test_list_installed_ssl_rejects_non_list_payload(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        bad_resp = HttpResponse(200, json.dumps({"result": {"status": 1, "data": {"unexpected": 1}}}))
        with (
            patch("lib.uapi.send_request", return_value=bad_resp),
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(CpanelApiError, "expected list of virtual hosts"):
                client.list_installed_ssl()

    def test_get_installed_ssl_matches_servername_and_san_entries(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        ssl_hosts_resp = HttpResponse(
            200,
            json.dumps(
                {
                    "result": {
                        "status": 1,
                        "data": [
                            {
                                "servername": "example.com",
                                "domains": ["example.com", "www.example.com", "api.example.com"],
                                "certificate": {"id": "san_cert", "issuer_organizationName": "Let's Encrypt"},
                            },
                            {
                                "servername": "api.example.com",
                                "domains": ["api.example.com"],
                                "certificate": {"id": "dedicated_api_cert", "issuer_organizationName": "Let's Encrypt"},
                            },
                        ],
                    }
                }
            ),
        )

        with (
            patch("lib.uapi.send_request", return_value=ssl_hosts_resp),
            redirect_stderr(io.StringIO()),
        ):
            api_hosts = client.get_installed_ssl("API.example.com.")
            www_with_san = client.get_installed_ssl("www.example.com", include_san_matches=True)
            www_exact_only = client.get_installed_ssl("www.example.com", include_san_matches=False)
            missing = client.get_installed_ssl("unconfigured.example.com")

        self.assertEqual([h["certificate_id"] for h in api_hosts], ["dedicated_api_cert", "san_cert"])
        self.assertEqual([h["certificate_id"] for h in www_with_san], ["san_cert"])
        self.assertEqual(www_exact_only, [])
        self.assertEqual(missing, [])

    def test_install_ssl_certificate_rejects_domain_not_in_sans_before_request(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        bundle = parse_pem_bundle(
            cert_pem=SAMPLE_WRONG_DOMAIN_CERT,
            key_pem=SAMPLE_PRIVATE_KEY,
            chain_pem=SAMPLE_INTERMEDIATE_1,
        )

        with (
            patch("lib.uapi.send_request") as mock_send,
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(ValueError, "SANs do not cover requested domain"):
                client.install_ssl_certificate("example.com", bundle)

        mock_send.assert_not_called()

    def test_install_ssl_certificate_enforces_wildcard_san_label_rules(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        bundle = parse_pem_bundle(
            cert_pem=SAMPLE_WILDCARD_CERT,
            key_pem=SAMPLE_WILDCARD_PRIVATE_KEY,
            chain_pem=SAMPLE_INTERMEDIATE_1,
        )
        install_resp = HttpResponse(
            200,
            json.dumps({"result": {"status": 1, "data": {"domain": "www.example.com"}}}),
        )

        with (
            patch("lib.uapi.send_request", return_value=install_resp) as mock_send,
            redirect_stderr(io.StringIO()),
        ):
            client.install_ssl_certificate("www.example.com", bundle)
        self.assertEqual(mock_send.call_count, 1)

        with (
            patch("lib.uapi.send_request") as mock_send,
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(ValueError, "SANs do not cover requested domain"):
                client.install_ssl_certificate("example.com", bundle)
            with self.assertRaisesRegex(ValueError, "SANs do not cover requested domain"):
                client.install_ssl_certificate("a.b.example.com", bundle)
        mock_send.assert_not_called()

    def test_install_ssl_certificate_sends_cert_key_cabundle_and_returns_uapi_result(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "SECRET_TOKEN")
        bundle = parse_pem_bundle(
            cert_pem=SAMPLE_LEAF_CERT,
            key_pem=SAMPLE_PRIVATE_KEY,
            chain_pem=SAMPLE_INTERMEDIATE_1,
        )

        install_resp = HttpResponse(
            200,
            json.dumps(
                {
                    "result": {
                        "status": 1,
                        "messages": ["Certificate installed on example.com"],
                        "data": {"domain": "example.com", "cert_id": "new_cert_2026"},
                    }
                }
            ),
        )

        logger = get_logger("cpanel_api")
        previous_level = logger.level
        logger.setLevel(logging.DEBUG)
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        try:
            with (
                patch(
                    "lib.uapi.send_request",
                    return_value=install_resp,
                ) as mock_send,
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                result = client.install_ssl_certificate("Example.COM.", bundle)
        finally:
            logger.setLevel(previous_level)

        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertEqual(result["domain"], "example.com")
        self.assertTrue(result["installed"])
        self.assertEqual(result["certificate_id"], "new_cert_2026")

        self.assertEqual(mock_send.call_count, 1)
        post_request = mock_send.call_args_list[0][0][0]
        self.assertEqual(post_request.method, "POST")
        self.assertEqual(post_request.url, "https://cpanel.example.com:2083/execute/SSL/install_ssl")

        form = parse_qs(post_request.body.decode("utf-8"))
        self.assertEqual(form["domain"], ["example.com"])
        self.assertEqual(form["cert"], [SAMPLE_LEAF_CERT])
        self.assertEqual(form["key"], [SAMPLE_PRIVATE_KEY])
        self.assertEqual(form["cabundle"], [SAMPLE_INTERMEDIATE_1])

        self.assertNotIn(SAMPLE_PRIVATE_KEY.splitlines()[1], stderr_buf.getvalue())
        self.assertIn("key='[REDACTED]'", stderr_buf.getvalue())

    def test_install_ssl_certificate_omits_cabundle_when_empty(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        bundle = parse_pem_bundle(cert_pem=SAMPLE_DIRECT_CERT, key_pem=SAMPLE_DIRECT_PRIVATE_KEY)
        install_resp = HttpResponse(
            200,
            json.dumps({"result": {"status": 1, "data": {"domain": "example.com", "cert_id": "c1"}}}),
        )

        with (
            patch("lib.uapi.send_request", return_value=install_resp) as mock_send,
            redirect_stderr(io.StringIO()),
        ):
            result = client.install_ssl_certificate("example.com", bundle)

        self.assertEqual(mock_send.call_count, 1)
        self.assertTrue(result["installed"])
        self.assertEqual(result["certificate_id"], "c1")

        form = parse_qs(mock_send.call_args[0][0].body.decode("utf-8"))
        self.assertNotIn("cabundle", form)

    def test_install_ssl_certificate_from_loaded_certbot_directory(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        install_resp = HttpResponse(
            200,
            json.dumps({"result": {"status": 1, "data": {"domain": "example.com", "cert_id": "dir_cert"}}}),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "cert.pem"), "w", encoding="utf-8") as f:
                f.write(f"{SAMPLE_LEAF_CERT}\n")
            with open(os.path.join(tmpdir, "chain.pem"), "w", encoding="utf-8") as f:
                f.write(f"{SAMPLE_INTERMEDIATE_1}\n")
            with open(os.path.join(tmpdir, "privkey.pem"), "w", encoding="utf-8") as f:
                f.write(f"{SAMPLE_PRIVATE_KEY}\n")

            with redirect_stderr(io.StringIO()):
                bundle = load_ssl_bundle_from_dir(tmpdir)
                with patch("lib.uapi.send_request", return_value=install_resp) as mock_send:
                    result = client.install_ssl_certificate("example.com", bundle)

        self.assertTrue(result["installed"])
        form = parse_qs(mock_send.call_args[0][0].body.decode("utf-8"))
        self.assertEqual(form["cert"], [SAMPLE_LEAF_CERT])
        self.assertEqual(form["cabundle"], [SAMPLE_INTERMEDIATE_1])
        self.assertEqual(form["key"], [SAMPLE_PRIVATE_KEY])

    def test_install_ssl_certificate_redacts_private_key_if_echoed_in_uapi_error(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        bundle = parse_pem_bundle(
            cert_pem=SAMPLE_LEAF_CERT,
            key_pem=SAMPLE_PRIVATE_KEY,
            chain_pem=SAMPLE_INTERMEDIATE_1,
        )
        error_resp = HttpResponse(
            200,
            json.dumps(
                {
                    "result": {
                        "status": 0,
                        "errors": [f"Invalid key material: {SAMPLE_PRIVATE_KEY}"],
                    }
                }
            ),
        )

        stderr_buf = io.StringIO()
        with (
            patch("lib.uapi.send_request", return_value=error_resp),
            redirect_stderr(stderr_buf),
        ):
            with self.assertRaises(CpanelApiError) as ctx:
                client.install_ssl_certificate("example.com", bundle)

        key_body = SAMPLE_PRIVATE_KEY.splitlines()[1]
        self.assertNotIn(key_body, str(ctx.exception))
        self.assertNotIn(key_body, stderr_buf.getvalue())
        self.assertIn("[REDACTED PRIVATE KEY]", str(ctx.exception))

    def test_install_ssl_certificate_rejects_invalid_bundle_type(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "SslBundle"):
                client.install_ssl_certificate("example.com", "not-a-bundle")  # type: ignore[arg-type]

    def test_get_zone_serial_decodes_soa_record(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        parse_zone_resp = _zone_payload("2026112001", [{"line_index": 2, "type": "comment"}])
        with (
            patch("lib.uapi.send_request", return_value=parse_zone_resp) as mock_send,
            redirect_stderr(io.StringIO()),
        ):
            serial = client.get_zone_serial("Example.COM.")

        self.assertEqual(serial, "2026112001")
        sent_request = mock_send.call_args[0][0]
        self.assertEqual(
            sent_request.url,
            "https://cpanel.example.com:2083/execute/DNS/parse_zone?zone=example.com",
        )

    def test_get_zone_serial_raises_when_soa_missing(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        no_soa_body = json.dumps({"result": {"status": 1, "data": [{"record_type": "A"}]}})
        with (
            patch("lib.uapi.send_request", return_value=HttpResponse(200, no_soa_body)),
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(CpanelApiError, "No SOA record found"):
                client.get_zone_serial("example.com")

    def test_list_txt_records_decodes_b64_and_joins_multi_chunk_values(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        parse_zone_resp = _zone_payload(
            "2026112002",
            [
                {
                    "line_index": 4,
                    "record_type": "A",
                    "dname_b64": _b64("example.com."),
                    "data_b64": [_b64("192.0.2.10")],
                },
                {
                    "line_index": 12,
                    "record_type": "TXT",
                    "ttl": 300,
                    "dname_b64": _b64("_acme-challenge"),
                    "data_b64": [_b64("chunk-one-"), _b64("chunk-two")],
                },
                {
                    "line_index": 15,
                    "record_type": "TXT",
                    "ttl": 14400,
                    "dname_b64": _b64("example.com."),
                    "data_b64": [_b64("v=spf1 include:_spf.example.com ~all")],
                },
            ],
        )

        logger = get_logger("cpanel_api")
        previous_level = logger.level
        logger.setLevel(logging.DEBUG)
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        try:
            with (
                patch("lib.uapi.send_request", return_value=parse_zone_resp),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                txt_records = client.list_txt_records("Example.COM.")
        finally:
            logger.setLevel(previous_level)

        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertEqual(len(txt_records), 2)
        self.assertEqual(
            txt_records[0],
            {
                "line_index": 12,
                "dname": "_acme-challenge",
                "fqdn": "_acme-challenge.example.com",
                "ttl": 300,
                "value": "chunk-one-chunk-two",
                "chunks": ["chunk-one-", "chunk-two"],
            },
        )
        self.assertIn("DEBUG cpanel_api: Parsed TXT line_index=12", stderr_buf.getvalue())
        self.assertNotIn("chunk-one-chunk-two", stderr_buf.getvalue())
        self.assertNotIn("v=spf1 include:_spf.example.com", stderr_buf.getvalue())

    def test_find_txt_records_matches_relative_fqdn_apex_and_optional_value(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        parse_zone_resp = _zone_payload(
            "2026112003",
            [
                {
                    "line_index": 20,
                    "record_type": "TXT",
                    "ttl": 300,
                    "dname_b64": _b64("_acme-challenge"),
                    "data_b64": [_b64("token-alpha")],
                },
                {
                    "line_index": 21,
                    "record_type": "TXT",
                    "ttl": 300,
                    "dname_b64": _b64("_acme-challenge.example.com."),
                    "data_b64": [_b64("token-beta")],
                },
                {
                    "line_index": 22,
                    "record_type": "TXT",
                    "ttl": 3600,
                    "dname_b64": _b64("example.com."),
                    "data_b64": [_b64("apex-verification")],
                },
            ],
        )

        logger = get_logger("cpanel_api")
        previous_level = logger.level
        logger.setLevel(logging.DEBUG)
        stderr_buf = io.StringIO()
        try:
            with (
                patch("lib.uapi.send_request", return_value=parse_zone_resp),
                redirect_stderr(stderr_buf),
            ):
                all_acme = client.find_txt_records("example.com", "_acme-challenge.example.com.")
                exact_acme = client.find_txt_records(
                    "example.com", "_acme-challenge", value="token-beta"
                )
                apex = client.find_txt_records("example.com", "@")
                missing = client.find_txt_records(
                    "example.com", "_acme-challenge", value="nonexistent"
                )
        finally:
            logger.setLevel(previous_level)

        self.assertEqual([r["line_index"] for r in all_acme], [20, 21])
        self.assertEqual([r["line_index"] for r in exact_acme], [21])
        self.assertEqual([r["line_index"] for r in apex], [22])
        self.assertEqual(missing, [])
        self.assertIn("has_value_filter=True", stderr_buf.getvalue())
        self.assertNotIn("token-alpha", stderr_buf.getvalue())
        self.assertNotIn("token-beta", stderr_buf.getvalue())
        self.assertNotIn("apex-verification", stderr_buf.getvalue())
        self.assertNotIn("nonexistent", stderr_buf.getvalue())

    def test_add_txt_record_sends_serial_and_encoded_json_payload(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "SECRET_TOKEN")
        parse_zone_resp = _zone_payload("2026112005", [])
        mass_edit_resp = HttpResponse(
            200,
            json.dumps({"result": {"status": 1, "data": {"new_serial": 2026112006}}}),
        )

        logger = get_logger("request_builder")
        previous_level = logger.level
        logger.setLevel(logging.DEBUG)
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        try:
            with (
                patch("lib.uapi.send_request", side_effect=[parse_zone_resp, mass_edit_resp]) as mock_send,
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                result = client.add_txt_record(
                    zone="example.com",
                    name="_acme-challenge",
                    value="validation-token-xyz",
                    ttl=120,
                )
        finally:
            logger.setLevel(previous_level)

        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertEqual(result["zone"], "example.com")
        self.assertEqual(result["dname"], "_acme-challenge")
        self.assertEqual(result["previous_serial"], "2026112005")
        self.assertEqual(result["new_serial"], "2026112006")

        edit_request = mock_send.call_args_list[1][0][0]
        self.assertEqual(edit_request.method, "POST")
        self.assertEqual(edit_request.url, "https://cpanel.example.com:2083/execute/DNS/mass_edit_zone")

        form = parse_qs(edit_request.body.decode("utf-8"))
        self.assertEqual(form["zone"], ["example.com"])
        self.assertEqual(form["serial"], ["2026112005"])
        self.assertEqual(
            json.loads(form["add"][0]),
            {
                "dname": "_acme-challenge",
                "ttl": 120,
                "record_type": "TXT",
                "data": ["validation-token-xyz"],
            },
        )
        self.assertIn("kind='form'", stderr_buf.getvalue())
        self.assertIn("'Content-Type'", stderr_buf.getvalue())
        self.assertNotIn("validation-token-xyz", stderr_buf.getvalue())

    def test_add_txt_record_normalizes_fqdn_with_trailing_dot(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        parse_zone_resp = _zone_payload("100", [])
        mass_edit_resp = HttpResponse(200, json.dumps({"result": {"status": 1, "data": {"new_serial": 101}}}))

        with (
            patch("lib.uapi.send_request", side_effect=[parse_zone_resp, mass_edit_resp]) as mock_send,
            redirect_stderr(io.StringIO()),
        ):
            res = client.add_txt_record(
                zone="example.com",
                name="_acme-challenge.example.com",
                value="tok",
            )

        self.assertEqual(res["dname"], "_acme-challenge.example.com.")
        form = parse_qs(mock_send.call_args_list[1][0][0].body.decode("utf-8"))
        self.assertEqual(json.loads(form["add"][0])["dname"], "_acme-challenge.example.com.")

    def test_remove_txt_record_deletes_exact_value_match_only(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        parse_zone_resp = _zone_payload(
            "2026112010",
            [
                {
                    "line_index": 30,
                    "record_type": "TXT",
                    "dname_b64": _b64("_acme-challenge"),
                    "data_b64": [_b64("token-apex")],
                },
                {
                    "line_index": 31,
                    "record_type": "TXT",
                    "dname_b64": _b64("_acme-challenge"),
                    "data_b64": [_b64("token-wildcard")],
                },
            ],
        )
        mass_edit_resp = HttpResponse(
            200,
            json.dumps({"result": {"status": 1, "data": {"new_serial": 2026112011}}}),
        )

        logger = get_logger("cpanel_api")
        previous_level = logger.level
        logger.setLevel(logging.DEBUG)
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        try:
            with (
                patch("lib.uapi.send_request", side_effect=[parse_zone_resp, mass_edit_resp]) as mock_send,
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                result = client.remove_txt_record(
                    zone="example.com",
                    name="_acme-challenge",
                    value="token-apex",
                )
        finally:
            logger.setLevel(previous_level)

        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertEqual(result["removed_count"], 1)
        self.assertEqual(result["removed"][0]["line_index"], 30)
        self.assertEqual(result["removed"][0]["value"], "token-apex")
        self.assertEqual(result["removed"][0]["new_serial"], "2026112011")

        self.assertEqual(mock_send.call_count, 2)
        edit_request = mock_send.call_args_list[1][0][0]
        form = parse_qs(edit_request.body.decode("utf-8"))
        self.assertEqual(form["zone"], ["example.com"])
        self.assertEqual(form["serial"], ["2026112010"])
        self.assertEqual(form["remove"], ["30"])
        self.assertIn("Attempting removal of TXT line_index=30", stderr_buf.getvalue())
        self.assertNotIn("token-apex", stderr_buf.getvalue())
        self.assertNotIn("token-wildcard", stderr_buf.getvalue())

    def test_remove_txt_record_retries_on_serial_conflict_and_recalculates_line_index(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")

        parse_attempt_1 = _zone_payload(
            "100",
            [
                {
                    "line_index": 42,
                    "record_type": "TXT",
                    "dname_b64": _b64("_acme-challenge"),
                    "data_b64": [_b64("my-challenge-token")],
                }
            ],
        )
        serial_conflict_resp = HttpResponse(
            200,
            json.dumps(
                {
                    "result": {
                        "status": 0,
                        "errors": [
                            "The serial number “100” does not match the current serial number “101”."
                        ],
                    }
                }
            ),
        )
        parse_attempt_2 = _zone_payload(
            "101",
            [
                {
                    "line_index": 42,
                    "record_type": "MX",
                    "dname_b64": _b64("example.com."),
                    "data_b64": [_b64("10"), _b64("mail.example.com.")],
                },
                {
                    "line_index": 45,
                    "record_type": "TXT",
                    "dname_b64": _b64("_acme-challenge"),
                    "data_b64": [_b64("my-challenge-token")],
                },
            ],
        )
        edit_success_resp = HttpResponse(
            200,
            json.dumps({"result": {"status": 1, "data": {"new_serial": 102}}}),
        )

        stderr_buf = io.StringIO()
        with (
            patch(
                "lib.uapi.send_request",
                side_effect=[
                    parse_attempt_1,
                    serial_conflict_resp,
                    parse_attempt_2,
                    edit_success_resp,
                ],
            ) as mock_send,
            redirect_stderr(stderr_buf),
        ):
            result = client.remove_txt_record(
                zone="example.com",
                name="_acme-challenge",
                value="my-challenge-token",
                retry_delay=0.0,
            )

        self.assertEqual(result["removed_count"], 1)
        self.assertEqual(result["removed"][0]["line_index"], 45)
        self.assertEqual(result["removed"][0]["previous_serial"], "101")
        self.assertEqual(result["removed"][0]["new_serial"], "102")
        self.assertIn("Serial conflict removing TXT", stderr_buf.getvalue())

        second_edit_form = parse_qs(mock_send.call_args_list[3][0][0].body.decode("utf-8"))
        self.assertEqual(second_edit_form["serial"], ["101"])
        self.assertEqual(second_edit_form["remove"], ["45"])

    def test_remove_txt_record_raises_after_exhausting_serial_retries(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        parse_resp = _zone_payload(
            "100",
            [
                {
                    "line_index": 10,
                    "record_type": "TXT",
                    "dname_b64": _b64("_acme-challenge"),
                    "data_b64": [_b64("tok")],
                }
            ],
        )
        conflict_resp = HttpResponse(
            200,
            json.dumps({"result": {"status": 0, "errors": ["Serial mismatch"]}}),
        )

        with (
            patch(
                "lib.uapi.send_request",
                side_effect=[parse_resp, conflict_resp, parse_resp, conflict_resp],
            ) as mock_send,
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(CpanelApiError):
                client.remove_txt_record(
                    zone="example.com",
                    name="_acme-challenge",
                    value="tok",
                    max_retries=2,
                    retry_delay=0.0,
                )

        self.assertEqual(mock_send.call_count, 4)

    def test_remove_txt_record_does_not_retry_non_serial_errors(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        parse_resp = _zone_payload(
            "100",
            [
                {
                    "line_index": 10,
                    "record_type": "TXT",
                    "dname_b64": _b64("_acme-challenge"),
                    "data_b64": [_b64("tok")],
                }
            ],
        )
        perm_error_resp = HttpResponse(
            200,
            json.dumps({"result": {"status": 0, "errors": ["Permission denied for zone."]}}),
        )

        with (
            patch(
                "lib.uapi.send_request",
                side_effect=[parse_resp, perm_error_resp],
            ) as mock_send,
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(CpanelApiError, "Permission denied"):
                client.remove_txt_record(
                    zone="example.com",
                    name="_acme-challenge",
                    value="tok",
                    max_retries=4,
                    retry_delay=0.0,
                )

        self.assertEqual(mock_send.call_count, 2)

    def test_remove_txt_record_is_idempotent_when_record_missing(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        parse_resp = _zone_payload("2026112020", [])

        with (
            patch("lib.uapi.send_request", return_value=parse_resp) as mock_send,
            redirect_stderr(io.StringIO()),
        ):
            result = client.remove_txt_record(
                zone="example.com",
                name="_acme-challenge",
                value="already-gone",
            )

        self.assertEqual(result["removed_count"], 0)
        self.assertEqual(result["removed"], [])
        self.assertEqual(mock_send.call_count, 1)

    def test_remove_txt_record_removes_multiple_duplicates_with_recalculated_indices(self) -> None:
        client = CpanelClient("cpanel.example.com", "alice", "TOKEN")
        parse_first = _zone_payload(
            "500",
            [
                {
                    "line_index": 10,
                    "record_type": "TXT",
                    "dname_b64": _b64("_acme-challenge"),
                    "data_b64": [_b64("old-1")],
                },
                {
                    "line_index": 11,
                    "record_type": "TXT",
                    "dname_b64": _b64("_acme-challenge"),
                    "data_b64": [_b64("old-2")],
                },
            ],
        )
        edit_first = HttpResponse(200, json.dumps({"result": {"status": 1, "data": {"new_serial": 501}}}))
        parse_second = _zone_payload(
            "501",
            [
                {
                    "line_index": 10,
                    "record_type": "TXT",
                    "dname_b64": _b64("_acme-challenge"),
                    "data_b64": [_b64("old-2")],
                }
            ],
        )
        edit_second = HttpResponse(200, json.dumps({"result": {"status": 1, "data": {"new_serial": 502}}}))

        with (
            patch(
                "lib.uapi.send_request",
                side_effect=[parse_first, edit_first, parse_second, edit_second],
            ) as mock_send,
            redirect_stderr(io.StringIO()),
        ):
            result = client.remove_txt_record(zone="example.com", name="_acme-challenge")

        self.assertEqual(result["removed_count"], 2)
        self.assertEqual([r["value"] for r in result["removed"]], ["old-1", "old-2"])
        self.assertEqual(mock_send.call_count, 4)

    def test_zone_lock_serializes_concurrent_threads_on_same_zone(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            client = CpanelClient("cpanel.example.com", "alice", "TOKEN", lock_dir=tmpdir)
            events: list[str] = []
            events_lock = threading.Lock()
            active_in_zone = 0

            def fake_send(http_request, timeout=30):
                nonlocal active_in_zone
                with events_lock:
                    active_in_zone += 1
                    self.assertEqual(active_in_zone, 1)
                    events.append(f"enter:{threading.current_thread().name}")
                time.sleep(0.03)
                with events_lock:
                    events.append(f"exit:{threading.current_thread().name}")
                    active_in_zone -= 1
                return _zone_payload("900", [])

            def worker(name: str) -> None:
                threading.current_thread().name = name
                client.remove_txt_record("example.com", "_acme-challenge", value="missing")

            with (
                patch("lib.uapi.send_request", side_effect=fake_send),
                redirect_stderr(io.StringIO()),
            ):
                t1 = threading.Thread(target=worker, args=("hook-1",))
                t2 = threading.Thread(target=worker, args=("hook-2",))
                t1.start()
                t2.start()
                t1.join(timeout=2.0)
                t2.join(timeout=2.0)

            self.assertEqual(len(events), 4)
            self.assertEqual(events[0].split(":")[1], events[1].split(":")[1])
            self.assertEqual(events[2].split(":")[1], events[3].split(":")[1])


if __name__ == "__main__":
    unittest.main()
