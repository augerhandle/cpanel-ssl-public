from datetime import datetime, timezone
from ipaddress import ip_address

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

TEST_NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
CERT_VALID_FROM = datetime(2025, 1, 1)
CERT_VALID_UNTIL = datetime(2035, 1, 1)


def _key_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii").strip()


def _certificate_pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii").strip()


def _build_ca(
    common_name: str,
    key: ec.EllipticCurvePrivateKey,
    issuer: x509.Certificate | None = None,
    issuer_key: ec.EllipticCurvePrivateKey | None = None,
    path_length: int | None = None,
) -> x509.Certificate:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    signing_key = issuer_key or key
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2020, 1, 1))
        .not_valid_after(datetime(2040, 1, 1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()),
            critical=False,
        )
    )
    return builder.sign(signing_key, hashes.SHA256())


def _build_leaf(
    key: ec.EllipticCurvePrivateKey,
    issuer: x509.Certificate,
    issuer_key: ec.EllipticCurvePrivateKey,
    dns_names: list[str],
    not_before: datetime = CERT_VALID_FROM,
    not_after: datetime = CERT_VALID_UNTIL,
    san_entries: list[x509.GeneralName] | None = None,
) -> x509.Certificate:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0])])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                san_entries if san_entries is not None else [x509.DNSName(name) for name in dns_names]
            ),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )
    return builder.sign(issuer_key, hashes.SHA256())


TEST_ROOT_KEY = ec.generate_private_key(ec.SECP256R1())
TEST_ROOT_CERT = _build_ca("Offline Test Root", TEST_ROOT_KEY, path_length=1)
UNTRUSTED_ROOT_KEY = ec.generate_private_key(ec.SECP256R1())
UNTRUSTED_ROOT_CERT = _build_ca("Untrusted Offline Root", UNTRUSTED_ROOT_KEY, path_length=1)
TEST_INTERMEDIATE_KEY = ec.generate_private_key(ec.SECP256R1())
TEST_INTERMEDIATE_CERT = _build_ca(
    "Offline Test Intermediate",
    TEST_INTERMEDIATE_KEY,
    issuer=TEST_ROOT_CERT,
    issuer_key=TEST_ROOT_KEY,
    path_length=0,
)
SAMPLE_LEAF_KEY = ec.generate_private_key(ec.SECP256R1())
SAMPLE_LEAF_CERT = _certificate_pem(
    _build_leaf(
        SAMPLE_LEAF_KEY,
        TEST_INTERMEDIATE_CERT,
        TEST_INTERMEDIATE_KEY,
        ["example.com", "*.example.com"],
    )
)
SAMPLE_PRIVATE_KEY = _key_pem(SAMPLE_LEAF_KEY)
SAMPLE_INTERMEDIATE_1 = _certificate_pem(TEST_INTERMEDIATE_CERT)
SAMPLE_INTERMEDIATE_2 = _certificate_pem(TEST_ROOT_CERT)

SAMPLE_P384_KEY = ec.generate_private_key(ec.SECP384R1())
SAMPLE_P384_CERT = _certificate_pem(
    _build_leaf(
        SAMPLE_P384_KEY,
        TEST_INTERMEDIATE_CERT,
        TEST_INTERMEDIATE_KEY,
        ["example.com", "*.example.com"],
    )
)
SAMPLE_P384_PRIVATE_KEY = _key_pem(SAMPLE_P384_KEY)
SAMPLE_P384_OTHER_PRIVATE_KEY = _key_pem(ec.generate_private_key(ec.SECP384R1()))

SAMPLE_DIRECT_KEY = ec.generate_private_key(ec.SECP256R1())
SAMPLE_DIRECT_CERT = _certificate_pem(
    _build_leaf(SAMPLE_DIRECT_KEY, TEST_ROOT_CERT, TEST_ROOT_KEY, ["example.com"])
)
SAMPLE_DIRECT_PRIVATE_KEY = _key_pem(SAMPLE_DIRECT_KEY)
SAMPLE_EXPIRED_CERT = _certificate_pem(
    _build_leaf(
        SAMPLE_LEAF_KEY,
        TEST_INTERMEDIATE_CERT,
        TEST_INTERMEDIATE_KEY,
        ["example.com"],
        not_before=datetime(2020, 1, 1),
        not_after=datetime(2021, 1, 1),
    )
)
SAMPLE_NOT_YET_VALID_CERT = _certificate_pem(
    _build_leaf(
        SAMPLE_LEAF_KEY,
        TEST_INTERMEDIATE_CERT,
        TEST_INTERMEDIATE_KEY,
        ["example.com"],
        not_before=datetime(2030, 1, 1),
        not_after=datetime(2035, 1, 1),
    )
)
SAMPLE_IP_ONLY_CERT = _certificate_pem(
    _build_leaf(
        SAMPLE_LEAF_KEY,
        TEST_INTERMEDIATE_CERT,
        TEST_INTERMEDIATE_KEY,
        ["example.com"],
        san_entries=[x509.IPAddress(ip_address("192.0.2.1"))],
    )
)
SAMPLE_INVALID_WILDCARD_CERT = _certificate_pem(
    _build_leaf(
        SAMPLE_LEAF_KEY,
        TEST_INTERMEDIATE_CERT,
        TEST_INTERMEDIATE_KEY,
        ["bad*example.com"],
    )
)
SAMPLE_WRONG_DOMAIN_CERT = _certificate_pem(
    _build_leaf(
        SAMPLE_LEAF_KEY,
        TEST_INTERMEDIATE_CERT,
        TEST_INTERMEDIATE_KEY,
        ["other.example.net"],
    )
)
SAMPLE_WILDCARD_KEY = ec.generate_private_key(ec.SECP256R1())
SAMPLE_WILDCARD_CERT = _certificate_pem(
    _build_leaf(
        SAMPLE_WILDCARD_KEY,
        TEST_INTERMEDIATE_CERT,
        TEST_INTERMEDIATE_KEY,
        ["*.example.com"],
    )
)
SAMPLE_WILDCARD_PRIVATE_KEY = _key_pem(SAMPLE_WILDCARD_KEY)
