import io
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

from hooks.deploy_hook import main as deploy_main


class TestCertbotDeployHook(unittest.TestCase):
    def test_installs_certbot_lineage_to_configured_cpanel_domain(self) -> None:
        client = Mock()
        result = {"domain": "augerhandle.net", "certificate_id": "cert-123"}
        stdout = io.StringIO()
        stderr = io.StringIO()

        with (
            patch.dict(
                os.environ,
                {
                    "RENEWED_LINEAGE": "/tmp/certbot/live/augerhandle-production",
                    "CPANEL_DOMAIN": "augerhandle.net",
                },
                clear=True,
            ),
            patch("hooks.deploy_hook.CpanelClient.from_env", return_value=client),
            patch(
                "hooks.deploy_hook.install_ssl_from_lineage",
                return_value=result,
            ) as install,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            exit_code = deploy_main()

        self.assertEqual(exit_code, 0)
        install.assert_called_once_with(
            client=client,
            domain="augerhandle.net",
            lineage_dir="/tmp/certbot/live/augerhandle-production",
        )
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("SSL installation completed", stderr.getvalue())

    def test_fails_when_certbot_does_not_supply_lineage(self) -> None:
        with (
            patch.dict(os.environ, {"CPANEL_DOMAIN": "augerhandle.net"}, clear=True),
            patch("hooks.deploy_hook.CpanelClient.from_env") as client_from_env,
            redirect_stderr(io.StringIO()) as stderr,
        ):
            exit_code = deploy_main()

        self.assertEqual(exit_code, 1)
        self.assertIn("RENEWED_LINEAGE is required", stderr.getvalue())
        client_from_env.assert_not_called()


if __name__ == "__main__":
    unittest.main()
