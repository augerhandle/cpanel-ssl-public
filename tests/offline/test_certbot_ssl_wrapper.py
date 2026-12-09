import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
WRAPPER = PROJECT_ROOT / "bin" / "certbot_ssl.sh"
MANUAL_ISSUER = PROJECT_ROOT / "bin" / "certbot_issue_new_cert.sh"
CERT_NAME = "augerhandle-production"
DOMAIN = "augerhandle.net"


class TestCertbotSslWrapper(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.temp_path = Path(self.temp_dir.name)
        self.bin_dir = self.temp_path / "bin"
        self.bin_dir.mkdir()
        self.args_path = self.temp_path / "certbot-args.jsonl"

        certbot = self.bin_dir / "certbot"
        certbot.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "if sys.argv[1:] == ['certificates']:\n"
            "    print(os.environ.get('FAKE_CERTIFICATES_OUTPUT', 'No certificates found.'))\n"
            "else:\n"
            "    with open(os.environ['FAKE_CERTBOT_ARGS'], 'a') as output:\n"
            "        output.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        )
        certbot.chmod(0o755)
        dig = self.bin_dir / "dig"
        dig.write_text("#!/bin/sh\nexit 0\n")
        dig.chmod(0o755)

        self.environment = os.environ.copy()
        self.environment.update(
            {
                "PATH": f"{self.bin_dir}{os.pathsep}{os.environ['PATH']}",
                "FAKE_CERTBOT_ARGS": str(self.args_path),
                "CPANEL_HOST": "cpanel.example.net",
                "CPANEL_USER": "test-user",
                "CPANEL_TOKEN": "test-token",
                "CPANEL_DOMAIN": DOMAIN,
                "CERTBOT_EMAIL": "test@example.net",
                "CPANEL_SSL_LOG_FILE": str(self.temp_path / "hooks.log"),
            }
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _run(self, command: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(WRAPPER), command],
            cwd=self.temp_path,
            env=self.environment,
            text=True,
            capture_output=True,
            check=False,
        )

    def _certbot_args(self) -> list[str]:
        return json.loads(self.args_path.read_text().splitlines()[-1])

    def _run_manual_issuer(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(MANUAL_ISSUER), *args],
            cwd=self.temp_path,
            env=self.environment,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_manual_issuer_requires_one_nonempty_lineage_name(self) -> None:
        for args in ((), ("",), ("first", "second"), ("name\nother",)):
            with self.subTest(args=args):
                result = self._run_manual_issuer(*args)
                self.assertEqual(result.returncode, 2)
                self.assertIn("Usage:", result.stderr)
                self.assertFalse(self.args_path.exists())

    @unittest.skipUnless(os.geteuid() == 0, "manual issuer requires root")
    def test_manual_issuer_passes_selected_lineage_to_certbot(self) -> None:
        result = self._run_manual_issuer("new lineage")

        self.assertEqual(result.returncode, 0, result.stderr)
        args = self._certbot_args()
        self.assertEqual(args[args.index("--cert-name") + 1], "new lineage")
        self.assertEqual(args[args.index("--elliptic-curve") + 1], "secp384r1")
        self.assertNotIn("--deploy-hook", args)

    @unittest.skipUnless(os.geteuid() == 0, "manual issuer requires root")
    def test_manual_issuer_refuses_selected_existing_lineage(self) -> None:
        self.environment["FAKE_CERTIFICATES_OUTPUT"] = (
            "  Certificate Name: new lineage\n"
        )
        result = self._run_manual_issuer("new lineage")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already exists", result.stderr)
        self.assertFalse(self.args_path.exists())

    def test_issue_uses_production_dns_hooks_and_named_lineage(self) -> None:
        self.environment["FAKE_CERTIFICATES_OUTPUT"] = (
            "  Certificate Name: augerhandle.net\n"
            "  Certificate Name: augerhandle.net-0001\n"
            "  Certificate Name: augerhandle.net-0002\n"
        )

        result = self._run("issue")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(str(self.temp_path / "hooks.log"), result.stdout)
        self.assertTrue((self.temp_path / "hooks.log").is_file())
        args = self._certbot_args()
        self.assertEqual(args[0], "certonly")
        self.assertEqual(args[args.index("--cert-name") + 1], CERT_NAME)
        self.assertEqual(
            [
                args[index + 1]
                for index, value in enumerate(args[:-1])
                if value == "-d"
            ],
            [DOMAIN, f"*.{DOMAIN}"],
        )
        self.assertIn("https://acme-v02.api.letsencrypt.org/directory", args)
        self.assertIn("--manual-auth-hook", args)
        self.assertIn("--manual-cleanup-hook", args)
        self.assertIn("--deploy-hook", args)
        self.assertNotIn("--dry-run", args)
        self.assertNotIn("--force-renewal", args)

    def test_issue_refuses_to_reuse_an_existing_lineage(self) -> None:
        self.environment["FAKE_CERTIFICATES_OUTPUT"] = (
            "  Certificate Name: augerhandle.net\n"
            "  Certificate Name: augerhandle-production\n"
        )

        result = self._run("issue")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already exists", result.stderr)
        self.assertFalse(self.args_path.exists())

    def test_issue_rejects_a_different_configured_domain(self) -> None:
        self.environment["CPANEL_DOMAIN"] = "example.net"

        result = self._run("issue")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CPANEL_DOMAIN must be", result.stderr)
        self.assertFalse(self.args_path.exists())

    def test_renew_targets_only_the_configured_lineage(self) -> None:
        self.environment["FAKE_CERTIFICATES_OUTPUT"] = (
            "  Certificate Name: augerhandle.net\n"
            "  Certificate Name: augerhandle.net-0001\n"
            "  Certificate Name: augerhandle.net-0002\n"
            "  Certificate Name: augerhandle-production\n"
        )

        result = self._run("renew")

        self.assertEqual(result.returncode, 0, result.stderr)
        args = self._certbot_args()
        self.assertEqual(args[0], "renew")
        self.assertEqual(args[args.index("--cert-name") + 1], CERT_NAME)
        self.assertIn("--manual-auth-hook", args)
        self.assertIn("--manual-cleanup-hook", args)
        self.assertIn("--deploy-hook", args)

    def test_renew_refuses_when_the_configured_lineage_is_missing(self) -> None:
        result = self._run("renew")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not exist", result.stderr)
        self.assertFalse(self.args_path.exists())


if __name__ == "__main__":
    unittest.main()
