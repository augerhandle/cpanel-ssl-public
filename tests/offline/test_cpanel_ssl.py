import io
import unittest
from contextlib import redirect_stderr
from unittest.mock import Mock

from lib.cpanel_ssl import CpanelSslService
from lib.ssl_bundle import SslBundle
from lib.uapi import CpanelApiError, UapiTransport

SUITE_BANNER = "cPanel SSL Service"


class TestCpanelSslService(unittest.TestCase):
    def setUp(self) -> None:
        self.uapi = Mock(spec=UapiTransport)
        self.service = CpanelSslService(self.uapi)

    def test_list_installed_ssl_normalizes_hosts_and_timestamps(self) -> None:
        self.uapi.call.return_value = [
            {
                "servername": "Example.COM.",
                "domains": ["example.com", "www.example.com."],
                "certificate": {
                    "id": "example_cert",
                    "subject_commonName": "example.com",
                    "issuer_organizationName": "Let's Encrypt",
                    "not_before": "1763596800",
                    "not_after": 1771372800,
                    "is_self_signed": 0,
                },
            },
            "malformed entry",
        ]

        with redirect_stderr(io.StringIO()):
            hosts = self.service.list_installed_ssl()

        self.uapi.call.assert_called_once_with("SSL", "installed_hosts", method="GET")
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]["servername"], "example.com")
        self.assertEqual(hosts[0]["domains"], ["example.com", "www.example.com"])
        self.assertEqual(hosts[0]["issuer"], "Let's Encrypt")
        self.assertEqual(hosts[0]["not_before_utc"], "2025-11-20 00:00:00 UTC")
        self.assertEqual(hosts[0]["not_after_utc"], "2026-02-18 00:00:00 UTC")
        self.assertFalse(hosts[0]["is_self_signed"])

    def test_list_installed_ssl_rejects_non_list_payload(self) -> None:
        self.uapi.call.return_value = {"unexpected": True}

        with self.assertRaisesRegex(CpanelApiError, "expected list of virtual hosts") as ctx:
            self.service.list_installed_ssl()

        self.assertEqual(ctx.exception.module, "SSL")
        self.assertEqual(ctx.exception.func, "installed_hosts")

    def test_get_installed_ssl_prefers_exact_servername_and_can_match_sans(self) -> None:
        self.uapi.call.return_value = [
            {
                "servername": "example.com",
                "domains": ["example.com", "www.example.com"],
                "certificate": {"id": "san_cert"},
            },
            {
                "servername": "www.example.com",
                "domains": ["www.example.com"],
                "certificate": {"id": "exact_cert"},
            },
        ]

        with redirect_stderr(io.StringIO()):
            matches = self.service.get_installed_ssl("WWW.EXAMPLE.COM.")
            exact_only = self.service.get_installed_ssl(
                "www.example.com",
                include_san_matches=False,
            )

        self.assertEqual([host["certificate_id"] for host in matches], ["exact_cert", "san_cert"])
        self.assertEqual([host["certificate_id"] for host in exact_only], ["exact_cert"])
        self.assertEqual(self.uapi.call.call_count, 2)

    def test_install_ssl_certificate_submits_bundle_and_returns_result(self) -> None:
        bundle = SslBundle(
            cert="CERTIFICATE",
            key="PRIVATE KEY",
            cabundle="CA BUNDLE",
            key_type="RSA",
            chain_count=1,
            dns_names=("example.com",),
        )
        self.uapi.call.return_value = {"cert_id": "new_cert"}

        with redirect_stderr(io.StringIO()):
            result = self.service.install_ssl_certificate("Example.COM.", bundle)

        self.uapi.call.assert_called_once_with(
            "SSL",
            "install_ssl",
            method="POST",
            form_data={
                "domain": "example.com",
                "cert": "CERTIFICATE",
                "key": "PRIVATE KEY",
                "cabundle": "CA BUNDLE",
            },
        )
        self.assertEqual(result["domain"], "example.com")
        self.assertTrue(result["installed"])
        self.assertEqual(result["certificate_id"], "new_cert")
        self.assertEqual(result["raw_data"], {"cert_id": "new_cert"})

    def test_install_ssl_certificate_rejects_nonmatching_domain_before_request(self) -> None:
        bundle = SslBundle(
            cert="CERTIFICATE",
            key="PRIVATE KEY",
            dns_names=("other.example.com",),
        )

        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "SANs do not cover requested domain"):
                self.service.install_ssl_certificate("example.com", bundle)

        self.uapi.call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
