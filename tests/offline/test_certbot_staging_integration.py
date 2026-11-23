import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from tests.offline._ssl_fixtures import (
    SAMPLE_INTERMEDIATE_1,
    SAMPLE_INTERMEDIATE_2,
    TEST_INTERMEDIATE_CERT,
    TEST_INTERMEDIATE_KEY,
    _build_leaf,
    _certificate_pem,
    _key_pem,
)
from tests.sandbox.certbot_staging_integration import (
    CERT_NAME,
    DOMAIN,
    STAGING_SERVER,
    WILDCARD_DOMAIN,
    _certbot_command,
    _verify_certificate,
)


class TestCertbotStagingIntegration(unittest.TestCase):
    def _write_certificate_files(
        self,
        config_dir: Path,
        key: ec.EllipticCurvePrivateKey,
    ) -> None:
        certificate = _build_leaf(
            key,
            TEST_INTERMEDIATE_CERT,
            TEST_INTERMEDIATE_KEY,
            [DOMAIN, WILDCARD_DOMAIN],
        )
        cert_pem = _certificate_pem(certificate)
        lineage_dir = config_dir / "live" / CERT_NAME
        lineage_dir.mkdir(parents=True)
        (lineage_dir / "cert.pem").write_text(cert_pem)
        (lineage_dir / "fullchain.pem").write_text(
            "\n".join((cert_pem, SAMPLE_INTERMEDIATE_1, SAMPLE_INTERMEDIATE_2))
        )
        (lineage_dir / "chain.pem").write_text(
            "\n".join((SAMPLE_INTERMEDIATE_1, SAMPLE_INTERMEDIATE_2))
        )
        (lineage_dir / "privkey.pem").write_text(_key_pem(key))

    def test_verifies_staging_certificate_names_dates_and_matching_key(self) -> None:
        key = ec.generate_private_key(ec.SECP256R1())
        with tempfile.TemporaryDirectory() as temp_dir:
            config_dir = Path(temp_dir)
            self._write_certificate_files(config_dir, key)
            with redirect_stdout(io.StringIO()):
                _verify_certificate(config_dir)

    def test_rejects_certificate_with_a_different_private_key(self) -> None:
        key = ec.generate_private_key(ec.SECP256R1())
        with tempfile.TemporaryDirectory() as temp_dir:
            config_dir = Path(temp_dir)
            self._write_certificate_files(config_dir, key)
            wrong_key_path = config_dir / "live" / CERT_NAME / "privkey.pem"
            wrong_key_path.write_text(_key_pem(ec.generate_private_key(ec.SECP256R1())))

            with self.assertRaisesRegex(ValueError, "certificate and private key do not match"):
                _verify_certificate(config_dir)

    def test_certbot_command_targets_staging_without_dry_run_or_deploy_hook(self) -> None:
        command = _certbot_command(
            "/usr/local/bin/certbot",
            "test@example.net",
            Path("/tmp/config"),
            Path("/tmp/work"),
            Path("/tmp/logs"),
        )

        self.assertEqual(command[1], "certonly")
        self.assertEqual(command[command.index("--server") + 1], STAGING_SERVER)
        self.assertNotIn("--dry-run", command)
        self.assertNotIn("--deploy-hook", command)
        self.assertNotIn("--manual-public-ip-logging-ok", command)
        self.assertEqual(command[command.index("--email") + 1], "test@example.net")
        domains = [
            command[index + 1]
            for index, argument in enumerate(command[:-1])
            if argument == "-d"
        ]
        self.assertEqual(domains, [DOMAIN, WILDCARD_DOMAIN])


if __name__ == "__main__":
    unittest.main()
