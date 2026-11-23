import io
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

from hooks._dns_challenge import dns_challenge_from_environment
from hooks._dns_propagation import DnsPropagationError
from hooks.manual_auth_hook import main as manual_auth_main
from hooks.manual_cleanup_hook import main as manual_cleanup_main


class TestCertbotDnsChallengeContext(unittest.TestCase):
    def test_wildcard_identifier_maps_to_apex_dns_challenge_name(self) -> None:
        with patch.dict(
            os.environ,
            {
                "CERTBOT_IDENTIFIER": "*.augerhandle.net",
                "CERTBOT_VALIDATION": "validation-token",
                "CPANEL_DOMAIN": "augerhandle.net",
            },
            clear=True,
        ):
            challenge = dns_challenge_from_environment()

        self.assertEqual(
            challenge,
            ("augerhandle.net", "_acme-challenge.augerhandle.net", "validation-token"),
        )

    def test_certbot_domain_alias_maps_subdomain_challenge(self) -> None:
        with patch.dict(
            os.environ,
            {
                "CERTBOT_DOMAIN": "www.augerhandle.net.",
                "CERTBOT_VALIDATION": "validation-token",
                "CPANEL_DOMAIN": "AUGERHANDLE.NET.",
            },
            clear=True,
        ):
            challenge = dns_challenge_from_environment()

        self.assertEqual(
            challenge,
            ("AUGERHANDLE.NET.", "_acme-challenge.www.augerhandle.net", "validation-token"),
        )

    def test_rejects_identifier_outside_configured_dns_zone(self) -> None:
        with (
            patch.dict(
                os.environ,
                {
                    "CERTBOT_IDENTIFIER": "example.org",
                    "CERTBOT_VALIDATION": "validation-token",
                    "CPANEL_DOMAIN": "augerhandle.net",
                },
                clear=True,
            ),
            self.assertRaisesRegex(ValueError, "outside CPANEL_DOMAIN zone"),
        ):
            dns_challenge_from_environment()


class TestCertbotDnsHooks(unittest.TestCase):
    def test_auth_hook_calls_shared_cpanel_client_without_stdout(self) -> None:
        client = Mock()
        client.add_txt_record.return_value = {
            "zone": "augerhandle.net",
            "dname": "_acme-challenge.augerhandle.net.",
            "ttl": 300,
        }
        stderr = io.StringIO()
        stdout = io.StringIO()

        with (
            patch.dict(
                os.environ,
                {
                    "CERTBOT_IDENTIFIER": "*.augerhandle.net",
                    "CERTBOT_VALIDATION": "auth-token",
                    "CPANEL_DOMAIN": "augerhandle.net",
                },
                clear=True,
            ),
            patch("hooks.manual_auth_hook.CpanelClient.from_env", return_value=client),
            patch("hooks.manual_auth_hook.wait_for_txt_record") as wait_for_txt_record,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            exit_code = manual_auth_main()

        self.assertEqual(exit_code, 0)
        client.add_txt_record.assert_called_once_with(
            zone="augerhandle.net",
            name="_acme-challenge.augerhandle.net",
            value="auth-token",
            ttl=300,
        )
        wait_for_txt_record.assert_called_once_with(
            zone="augerhandle.net",
            name="_acme-challenge.augerhandle.net",
            value="auth-token",
        )
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("Added Certbot TXT challenge record", stderr.getvalue())

    def test_auth_hook_fails_if_challenge_does_not_propagate(self) -> None:
        client = Mock()
        client.add_txt_record.return_value = {
            "zone": "augerhandle.net",
            "dname": "_acme-challenge.augerhandle.net.",
            "ttl": 300,
        }
        stderr = io.StringIO()
        stdout = io.StringIO()

        with (
            patch.dict(
                os.environ,
                {
                    "CERTBOT_IDENTIFIER": "augerhandle.net",
                    "CERTBOT_VALIDATION": "auth-token",
                    "CPANEL_DOMAIN": "augerhandle.net",
                },
                clear=True,
            ),
            patch("hooks.manual_auth_hook.CpanelClient.from_env", return_value=client),
            patch(
                "hooks.manual_auth_hook.wait_for_txt_record",
                side_effect=DnsPropagationError("DNS visibility timeout"),
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            exit_code = manual_auth_main()

        self.assertEqual(exit_code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("DNS visibility timeout", stderr.getvalue())

    def test_cleanup_hook_removes_only_matching_challenge_value(self) -> None:
        client = Mock()
        client.remove_txt_record.return_value = {
            "zone": "augerhandle.net",
            "fqdn": "_acme-challenge.augerhandle.net",
            "removed_count": 1,
        }
        stdout = io.StringIO()

        with (
            patch.dict(
                os.environ,
                {
                    "CERTBOT_IDENTIFIER": "augerhandle.net",
                    "CERTBOT_VALIDATION": "cleanup-token",
                    "CPANEL_DOMAIN": "augerhandle.net",
                },
                clear=True,
            ),
            patch("hooks.manual_cleanup_hook.CpanelClient.from_env", return_value=client),
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            exit_code = manual_cleanup_main()

        self.assertEqual(exit_code, 0)
        client.remove_txt_record.assert_called_once_with(
            zone="augerhandle.net",
            name="_acme-challenge.augerhandle.net",
            value="cleanup-token",
        )
        self.assertEqual(stdout.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
