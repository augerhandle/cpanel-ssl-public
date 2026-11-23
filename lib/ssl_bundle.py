"""Load, parse, and validate certificate bundles used for cPanel SSL installs."""

import os
import re
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.verification import DNSName, PolicyBuilder, Store, VerificationError

from lib.logging_utils import get_logger
from lib.pem_secrets import redact_pem_secrets
from lib.validation import require

PEM_BLOCK_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 -]+)-----\r?\n(.*?)\r?\n-----END \1-----",
    re.DOTALL,
)
ALLOWED_PRIVATE_KEY_LABELS = {
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
}


@dataclass(frozen=True)
class SslBundle:
    """Validated leaf certificate, private key, and optional CA chain."""

    cert: str
    key: str = field(repr=False)
    cabundle: str = ""
    key_type: str = ""
    chain_count: int = 0
    source: str = ""
    dns_names: tuple[str, ...] = ()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@lru_cache(maxsize=1)
def _load_system_trust_roots() -> tuple[x509.Certificate, ...]:
    """Load trust anchors from Python's configured system TLS store."""
    roots_der = ssl.create_default_context().get_ca_certs(binary_form=True)
    require(
        bool(roots_der),
        "No trusted CA certificates found in the system trust store",
        "ssl_bundle",
    )
    return tuple(x509.load_der_x509_certificate(cert) for cert in roots_der)


def _parse_x509_certificate(pem: str, description: str) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(pem.encode("ascii"))
    except (UnicodeEncodeError, UnsupportedAlgorithm, ValueError, TypeError) as exc:
        raise ValueError(f"{description} PEM is not a valid X.509 certificate") from exc


def _canonical_dns_name(name: str) -> str:
    clean_name = name.strip().rstrip(".").lower()
    try:
        if clean_name.startswith("*."):
            return f"*.{clean_name[2:].encode('idna').decode('ascii').lower()}"
        return clean_name.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"Invalid DNS name in certificate: {name!r}") from exc


def _dns_name_covers(domain: str, certificate_name: str) -> bool:
    target = _canonical_dns_name(domain)
    pattern = _canonical_dns_name(certificate_name)
    if target == pattern:
        return True
    if target.startswith("*.") or not pattern.startswith("*."):
        return False

    suffix = pattern[2:]
    return target.endswith(f".{suffix}") and target.count(".") == suffix.count(".") + 1


def _validate_certificate_chain(
    leaf_cert: x509.Certificate,
    intermediates: list[x509.Certificate],
    dns_names: tuple[str, ...],
) -> None:
    roots = _load_system_trust_roots()
    verification_name = next(
        (
            f"bundle-validation.{name[2:]}" if name.startswith("*.") else name
            for name in dns_names
        ),
        "",
    )
    try:
        verifier = (
            PolicyBuilder()
            .store(Store(list(roots)))
            .time(_utc_now())
            .build_server_verifier(DNSName(_canonical_dns_name(verification_name)))
        )
        verifier.verify(leaf_cert, intermediates)
    except (TypeError, ValueError, VerificationError) as exc:
        raise ValueError(f"Certificate chain or validity validation failed: {exc}") from exc


def _extract_pem_blocks(pem_text: str, context_label: str) -> list[tuple[str, str]]:
    """Extract and canonicalize all PEM blocks from text."""
    require(bool(pem_text and pem_text.strip()), f"{context_label} PEM must not be empty", "ssl_bundle")
    normalized = pem_text.replace("\r\n", "\n")

    blocks: list[tuple[str, str]] = []
    for match in PEM_BLOCK_RE.finditer(normalized):
        label = match.group(1).strip()
        body_lines = [line.strip() for line in match.group(2).strip().splitlines() if line.strip()]
        require(bool(body_lines), f"Empty PEM body in {context_label} ({label})", "ssl_bundle")
        canonical = f"-----BEGIN {label}-----\n" + "\n".join(body_lines) + f"\n-----END {label}-----"
        blocks.append((label, canonical))

    require(
        bool(blocks),
        f"{context_label} does not contain a valid PEM block (-----BEGIN ...-----)",
        "ssl_bundle",
    )
    return blocks


def parse_pem_bundle(
    cert_pem: str,
    key_pem: str,
    chain_pem: str | None = None,
    source: str = "",
) -> SslBundle:
    """Parse and validate PEM certificate, private key, and optional intermediate CA chain."""
    log = get_logger("ssl_bundle")

    cert_blocks = _extract_pem_blocks(cert_pem, "Certificate")
    for label, _ in cert_blocks:
        require(
            label == "CERTIFICATE",
            f"Expected CERTIFICATE PEM block in certificate input, got {label!r}",
            "ssl_bundle",
        )

    leaf_cert = cert_blocks[0][1]
    has_explicit_chain = bool(chain_pem and chain_pem.strip())
    chain_cert_pems: list[str] = []

    if has_explicit_chain:
        require(
            len(cert_blocks) == 1,
            "Certificate input contains multiple certificates while an explicit CA chain was also provided",
            "ssl_bundle",
        )
        chain_blocks = _extract_pem_blocks(chain_pem or "", "CA chain")
        for label, _ in chain_blocks:
            require(
                label == "CERTIFICATE",
                f"Expected CERTIFICATE PEM block in CA chain input, got {label!r}",
                "ssl_bundle",
            )
        chain_cert_pems = [block for _, block in chain_blocks]
        cabundle = "\n".join(block for _, block in chain_blocks)
        chain_count = len(chain_blocks)
    elif len(cert_blocks) > 1:
        chain_cert_pems = [block for _, block in cert_blocks[1:]]
        cabundle = "\n".join(block for block in chain_cert_pems)
        chain_count = len(cert_blocks) - 1
    else:
        cabundle = ""
        chain_count = 0

    key_blocks = _extract_pem_blocks(key_pem, "Private key")
    require(
        len(key_blocks) == 1,
        f"Expected exactly 1 private key PEM block, found {len(key_blocks)}",
        "ssl_bundle",
    )
    key_label, canonical_key = key_blocks[0]
    require(
        "ENCRYPTED" not in key_label and "PROC-TYPE: 4,ENCRYPTED" not in canonical_key.upper(),
        "Encrypted private keys are not supported by cPanel UAPI; provide an unencrypted PEM private key",
        "ssl_bundle",
    )
    require(
        key_label in ALLOWED_PRIVATE_KEY_LABELS,
        f"Expected private key PEM block ({', '.join(sorted(ALLOWED_PRIVATE_KEY_LABELS))}), got {key_label!r}",
        "ssl_bundle",
    )

    parsed_leaf = _parse_x509_certificate(leaf_cert, "Leaf certificate")
    parsed_chain = [
        _parse_x509_certificate(cert_pem, "CA chain certificate")
        for cert_pem in chain_cert_pems
    ]
    try:
        private_key = serialization.load_pem_private_key(canonical_key.encode("ascii"), password=None)
    except (UnicodeEncodeError, UnsupportedAlgorithm, TypeError, ValueError) as exc:
        raise ValueError("Private key PEM could not be parsed") from exc

    leaf_public_key = parsed_leaf.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    private_public_key = private_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    require(
        leaf_public_key == private_public_key,
        "Private key does not match the leaf certificate",
        "ssl_bundle",
    )

    try:
        san_extension = parsed_leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound as exc:
        raise ValueError("Leaf certificate must contain DNS subject alternative names") from exc
    dns_names = tuple(san_extension.value.get_values_for_type(x509.DNSName))
    require(bool(dns_names), "Leaf certificate must contain at least one DNS subject alternative name")
    for dns_name in dns_names:
        normalized_name = _canonical_dns_name(dns_name)
        require(
            "*" not in normalized_name or normalized_name.startswith("*.") and "*" not in normalized_name[2:],
            f"Unsupported wildcard format in certificate SAN: {dns_name!r}",
            "ssl_bundle",
        )

    _validate_certificate_chain(parsed_leaf, parsed_chain, dns_names)

    bundle = SslBundle(
        cert=leaf_cert,
        key=canonical_key,
        cabundle=cabundle,
        key_type=key_label,
        chain_count=chain_count,
        source=source,
        dns_names=dns_names,
    )
    log.debug(
        f"Parsed SSL PEM bundle (source={source or 'in-memory'!r}, "
        f"chain_certs={chain_count}, key_type={key_label!r}, key='[REDACTED]')"
    )
    return bundle


def _read_pem_file(path: str, description: str) -> str:
    """Read a UTF-8 PEM file, raising ValueError if missing or unreadable."""
    require(bool(path and path.strip()), f"{description} path must not be empty", "ssl_bundle")
    clean_path = path.strip()
    require(os.path.isfile(clean_path), f"{description} file not found: {clean_path}", "ssl_bundle")
    try:
        with open(clean_path, "r", encoding="utf-8") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Failed to read {description} file '{clean_path}': {exc}") from exc


def load_ssl_bundle(
    cert_path: str,
    key_path: str,
    chain_path: str | None = None,
) -> SslBundle:
    """Load and validate PEM certificate, private key, and optional CA chain files."""
    cert_pem = _read_pem_file(cert_path, "Certificate")
    key_pem = _read_pem_file(key_path, "Private key")
    chain_pem: str | None = None
    if chain_path is not None and chain_path.strip():
        chain_pem = _read_pem_file(chain_path, "CA chain")

    source = f"cert={cert_path.strip()}, key={key_path.strip()}"
    if chain_path is not None and chain_path.strip():
        source += f", chain={chain_path.strip()}"

    return parse_pem_bundle(
        cert_pem=cert_pem,
        key_pem=key_pem,
        chain_pem=chain_pem,
        source=source,
    )


def load_ssl_bundle_from_dir(lineage_dir: str) -> SslBundle:
    """Load a Certbot directory, preferring cert.pem + chain.pem + privkey.pem."""
    require(
        bool(lineage_dir and lineage_dir.strip()),
        "Certificate directory path must not be empty",
        "ssl_bundle",
    )
    clean_dir = lineage_dir.strip()
    require(os.path.isdir(clean_dir), f"Certificate directory not found: {clean_dir}", "ssl_bundle")

    key_path = os.path.join(clean_dir, "privkey.pem")
    cert_path = os.path.join(clean_dir, "cert.pem")
    chain_path = os.path.join(clean_dir, "chain.pem")
    fullchain_path = os.path.join(clean_dir, "fullchain.pem")

    if os.path.isfile(cert_path):
        effective_chain = chain_path if os.path.isfile(chain_path) else None
        return load_ssl_bundle(cert_path=cert_path, key_path=key_path, chain_path=effective_chain)

    if os.path.isfile(fullchain_path):
        return load_ssl_bundle(cert_path=fullchain_path, key_path=key_path, chain_path=None)

    raise ValueError(
        f"Neither cert.pem nor fullchain.pem found in certificate directory: {clean_dir}"
    )
