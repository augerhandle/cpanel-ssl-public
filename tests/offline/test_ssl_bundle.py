import io
import logging
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.serialization import Encoding

from lib.logging_utils import get_logger
from lib.ssl_bundle import (
    _load_system_trust_roots,
    load_ssl_bundle,
    load_ssl_bundle_from_dir,
    parse_pem_bundle,
    redact_pem_secrets,
)
from tests.offline._ssl_fixtures import (
    SAMPLE_DIRECT_CERT,
    SAMPLE_DIRECT_PRIVATE_KEY,
    SAMPLE_EXPIRED_CERT,
    SAMPLE_INVALID_WILDCARD_CERT,
    SAMPLE_INTERMEDIATE_1,
    SAMPLE_INTERMEDIATE_2,
    SAMPLE_IP_ONLY_CERT,
    SAMPLE_LEAF_CERT,
    SAMPLE_NOT_YET_VALID_CERT,
    SAMPLE_P384_CERT,
    SAMPLE_P384_OTHER_PRIVATE_KEY,
    SAMPLE_P384_PRIVATE_KEY,
    SAMPLE_PRIVATE_KEY,
    UNTRUSTED_ROOT_CERT,
    TEST_NOW,
    TEST_ROOT_CERT,
)

SUITE_BANNER = "SSL Certificate Bundle"


class TestSslBundle(unittest.TestCase):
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

    def test_parse_pem_bundle_with_cert_key_and_chain(self) -> None:
        chain_pem = f"{SAMPLE_INTERMEDIATE_1}\n{SAMPLE_INTERMEDIATE_2}\n"
        bundle = parse_pem_bundle(
            cert_pem=f"\n{SAMPLE_LEAF_CERT}\r\n",
            key_pem=SAMPLE_PRIVATE_KEY,
            chain_pem=chain_pem,
            source="certbot-files",
        )
        self.assertEqual(bundle.cert, SAMPLE_LEAF_CERT)
        self.assertEqual(bundle.key, SAMPLE_PRIVATE_KEY)
        self.assertEqual(bundle.cabundle, f"{SAMPLE_INTERMEDIATE_1}\n{SAMPLE_INTERMEDIATE_2}")
        self.assertEqual(bundle.chain_count, 2)
        self.assertEqual(bundle.key_type, "PRIVATE KEY")
        self.assertEqual(bundle.source, "certbot-files")

    def test_parse_pem_bundle_splits_fullchain_when_chain_omitted(self) -> None:
        fullchain_pem = f"{SAMPLE_LEAF_CERT}\n{SAMPLE_INTERMEDIATE_1}\n"
        bundle = parse_pem_bundle(cert_pem=fullchain_pem, key_pem=SAMPLE_PRIVATE_KEY)
        self.assertEqual(bundle.cert, SAMPLE_LEAF_CERT)
        self.assertEqual(bundle.cabundle, SAMPLE_INTERMEDIATE_1)
        self.assertEqual(bundle.chain_count, 1)

    def test_parse_pem_bundle_accepts_p384_certificate_and_matching_key(self) -> None:
        bundle = parse_pem_bundle(
            cert_pem=SAMPLE_P384_CERT,
            key_pem=SAMPLE_P384_PRIVATE_KEY,
            chain_pem=SAMPLE_INTERMEDIATE_1,
        )
        self.assertEqual(bundle.cert, SAMPLE_P384_CERT)
        self.assertEqual(bundle.key, SAMPLE_P384_PRIVATE_KEY)
        self.assertEqual(bundle.dns_names, ("example.com", "*.example.com"))

    def test_parse_pem_bundle_rejects_mismatched_p384_private_key(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "does not match the leaf certificate"):
                parse_pem_bundle(
                    cert_pem=SAMPLE_P384_CERT,
                    key_pem=SAMPLE_P384_OTHER_PRIVATE_KEY,
                    chain_pem=SAMPLE_INTERMEDIATE_1,
                )

    def test_parse_pem_bundle_rejects_mismatched_private_key(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "does not match the leaf certificate"):
                parse_pem_bundle(
                    cert_pem=SAMPLE_LEAF_CERT,
                    key_pem=SAMPLE_DIRECT_PRIVATE_KEY,
                    chain_pem=SAMPLE_INTERMEDIATE_1,
                )

    def test_parse_pem_bundle_rejects_expired_and_not_yet_valid_certificates(self) -> None:
        with redirect_stderr(io.StringIO()):
            for certificate in (SAMPLE_EXPIRED_CERT, SAMPLE_NOT_YET_VALID_CERT):
                with self.subTest(certificate=certificate[:40]):
                    with self.assertRaisesRegex(ValueError, "validity validation failed"):
                        parse_pem_bundle(
                            cert_pem=certificate,
                            key_pem=SAMPLE_PRIVATE_KEY,
                            chain_pem=SAMPLE_INTERMEDIATE_1,
                        )

    def test_parse_pem_bundle_rejects_incomplete_chain(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "chain or validity validation failed"):
                parse_pem_bundle(
                    cert_pem=SAMPLE_LEAF_CERT,
                    key_pem=SAMPLE_PRIVATE_KEY,
                    chain_pem=SAMPLE_INTERMEDIATE_2,
                )

    def test_parse_pem_bundle_rejects_chain_with_untrusted_root(self) -> None:
        with (
            patch(
                "lib.ssl_bundle._load_system_trust_roots",
                return_value=(UNTRUSTED_ROOT_CERT,),
            ),
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(ValueError, "chain or validity validation failed"):
                parse_pem_bundle(
                    cert_pem=SAMPLE_LEAF_CERT,
                    key_pem=SAMPLE_PRIVATE_KEY,
                    chain_pem=f"{SAMPLE_INTERMEDIATE_1}\n{SAMPLE_INTERMEDIATE_2}",
                )

    def test_parse_pem_bundle_allows_single_cert_directly_trusted_by_system(self) -> None:
        bundle = parse_pem_bundle(
            cert_pem=SAMPLE_DIRECT_CERT,
            key_pem=SAMPLE_DIRECT_PRIVATE_KEY,
        )
        self.assertEqual(bundle.cert, SAMPLE_DIRECT_CERT)
        self.assertEqual(bundle.cabundle, "")
        self.assertEqual(bundle.chain_count, 0)
        self.assertEqual(bundle.dns_names, ("example.com",))

    def test_parse_pem_bundle_rejects_ambiguous_multi_cert_with_explicit_chain(self) -> None:
        fullchain_pem = f"{SAMPLE_LEAF_CERT}\n{SAMPLE_INTERMEDIATE_1}"
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "multiple certificates"):
                parse_pem_bundle(
                    cert_pem=fullchain_pem,
                    key_pem=SAMPLE_PRIVATE_KEY,
                    chain_pem=SAMPLE_INTERMEDIATE_2,
                )

    def test_parse_pem_bundle_rejects_swapped_cert_and_key(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "Expected CERTIFICATE PEM block"):
                parse_pem_bundle(cert_pem=SAMPLE_PRIVATE_KEY, key_pem=SAMPLE_LEAF_CERT)

            with self.assertRaisesRegex(ValueError, "Expected private key PEM block"):
                parse_pem_bundle(cert_pem=SAMPLE_LEAF_CERT, key_pem=SAMPLE_LEAF_CERT)

    def test_parse_pem_bundle_rejects_malformed_certificate_and_private_key(self) -> None:
        malformed_cert = (
            "-----BEGIN CERTIFICATE-----\n"
            "not a valid certificate\n"
            "-----END CERTIFICATE-----"
        )
        malformed_key = (
            "-----BEGIN PRIVATE KEY-----\n"
            "not a valid private key\n"
            "-----END PRIVATE KEY-----"
        )
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "Leaf certificate PEM is not a valid X.509 certificate"):
                parse_pem_bundle(cert_pem=malformed_cert, key_pem=SAMPLE_PRIVATE_KEY)

            with self.assertRaisesRegex(ValueError, "Private key PEM could not be parsed"):
                parse_pem_bundle(
                    cert_pem=SAMPLE_LEAF_CERT,
                    key_pem=malformed_key,
                    chain_pem=SAMPLE_INTERMEDIATE_1,
                )

    def test_parse_pem_bundle_rejects_leaf_without_dns_sans_or_invalid_wildcard(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "at least one DNS subject alternative name"):
                parse_pem_bundle(
                    cert_pem=SAMPLE_IP_ONLY_CERT,
                    key_pem=SAMPLE_PRIVATE_KEY,
                    chain_pem=SAMPLE_INTERMEDIATE_1,
                )

            with self.assertRaisesRegex(ValueError, "Unsupported wildcard format"):
                parse_pem_bundle(
                    cert_pem=SAMPLE_INVALID_WILDCARD_CERT,
                    key_pem=SAMPLE_PRIVATE_KEY,
                    chain_pem=SAMPLE_INTERMEDIATE_1,
                )

    def test_parse_pem_bundle_rejects_encrypted_private_key(self) -> None:
        encrypted_pkcs8 = (
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
            "MIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQwwDgQI1234567890ABCDEF\n"
            "-----END ENCRYPTED PRIVATE KEY-----"
        )
        encrypted_rsa = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "Proc-Type: 4,ENCRYPTED\n"
            "DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n"
            "MIIEpAIBAAKCAQEAvFakeEncryptedKeyMaterial\n"
            "-----END RSA PRIVATE KEY-----"
        )
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "Encrypted private keys are not supported"):
                parse_pem_bundle(cert_pem=SAMPLE_LEAF_CERT, key_pem=encrypted_pkcs8)

            with self.assertRaisesRegex(ValueError, "Encrypted private keys are not supported"):
                parse_pem_bundle(cert_pem=SAMPLE_LEAF_CERT, key_pem=encrypted_rsa)

    def test_ssl_bundle_hides_private_key_in_repr_and_debug_logs(self) -> None:
        logger = get_logger("ssl_bundle")
        previous_level = logger.level
        logger.setLevel(logging.DEBUG)
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        try:
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                bundle = parse_pem_bundle(
                    cert_pem=SAMPLE_LEAF_CERT,
                    key_pem=SAMPLE_PRIVATE_KEY,
                    chain_pem=SAMPLE_INTERMEDIATE_1,
                )
        finally:
            logger.setLevel(previous_level)

        self.assertEqual(stdout_buf.getvalue(), "")
        key_body = SAMPLE_PRIVATE_KEY.splitlines()[1]
        self.assertNotIn(key_body, repr(bundle))
        self.assertNotIn(key_body, stderr_buf.getvalue())
        self.assertIn("key='[REDACTED]'", stderr_buf.getvalue())

        scrubbed = redact_pem_secrets(f"Payload key={SAMPLE_PRIVATE_KEY} done")
        self.assertEqual(scrubbed, "Payload key=[REDACTED PRIVATE KEY] done")

    def test_load_ssl_bundle_from_dir_prefers_cert_and_chain_and_falls_back_to_fullchain(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "Neither cert.pem nor fullchain.pem"):
                    load_ssl_bundle_from_dir(tmpdir)

            fullchain_file = os.path.join(tmpdir, "fullchain.pem")
            key_file = os.path.join(tmpdir, "privkey.pem")
            with open(fullchain_file, "w", encoding="utf-8") as handle:
                handle.write(f"{SAMPLE_LEAF_CERT}\n{SAMPLE_INTERMEDIATE_1}\n")
            with open(key_file, "w", encoding="utf-8") as handle:
                handle.write(f"{SAMPLE_PRIVATE_KEY}\n")

            with redirect_stderr(io.StringIO()):
                from_fullchain = load_ssl_bundle_from_dir(tmpdir)
            self.assertEqual(from_fullchain.cert, SAMPLE_LEAF_CERT)
            self.assertEqual(from_fullchain.cabundle, SAMPLE_INTERMEDIATE_1)
            self.assertEqual(from_fullchain.chain_count, 1)

            cert_file = os.path.join(tmpdir, "cert.pem")
            chain_file = os.path.join(tmpdir, "chain.pem")
            with open(cert_file, "w", encoding="utf-8") as handle:
                handle.write(f"{SAMPLE_LEAF_CERT}\n")
            with open(chain_file, "w", encoding="utf-8") as handle:
                handle.write(f"{SAMPLE_INTERMEDIATE_1}\n{SAMPLE_INTERMEDIATE_2}\n")

            with redirect_stderr(io.StringIO()):
                from_split = load_ssl_bundle_from_dir(tmpdir)
                from_files = load_ssl_bundle(cert_file, key_file, chain_file)
            self.assertEqual(from_split.chain_count, 2)
            self.assertEqual(from_files.chain_count, 2)

    def test_load_ssl_bundle_reports_missing_and_unreadable_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_cert = os.path.join(tmpdir, "missing-cert.pem")
            with redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "Certificate file not found"):
                    load_ssl_bundle(missing_cert, os.path.join(tmpdir, "privkey.pem"))

            invalid_cert = os.path.join(tmpdir, "invalid-cert.pem")
            with open(invalid_cert, "wb") as handle:
                handle.write(b"\xff")
            with redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "Failed to read Certificate file"):
                    load_ssl_bundle(invalid_cert, os.path.join(tmpdir, "privkey.pem"))

    def test_load_system_trust_roots_parses_der_and_rejects_empty_store(self) -> None:
        _load_system_trust_roots.cache_clear()
        self.addCleanup(_load_system_trust_roots.cache_clear)

        context = Mock()
        context.get_ca_certs.return_value = [TEST_ROOT_CERT.public_bytes(Encoding.DER)]
        with patch("lib.ssl_bundle.ssl.create_default_context", return_value=context) as create_context:
            roots = _load_system_trust_roots()
            self.assertEqual(len(roots), 1)
            self.assertEqual(roots[0].public_bytes(Encoding.DER), TEST_ROOT_CERT.public_bytes(Encoding.DER))
            self.assertIs(_load_system_trust_roots(), roots)

        create_context.assert_called_once_with()
        context.get_ca_certs.assert_called_once_with(binary_form=True)

        _load_system_trust_roots.cache_clear()
        empty_context = Mock()
        empty_context.get_ca_certs.return_value = []
        with (
            patch("lib.ssl_bundle.ssl.create_default_context", return_value=empty_context),
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(ValueError, "No trusted CA certificates"):
                _load_system_trust_roots()


if __name__ == "__main__":
    unittest.main()
