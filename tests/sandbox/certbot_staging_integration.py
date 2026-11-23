#!/usr/bin/env python3
"""Opt-in Certbot staging test for the augerhandle.net DNS-01 hooks.

Run explicitly with:
    CERTBOT_EMAIL=you@example.net ./.venv/bin/python \
        tests/sandbox/certbot_staging_integration.py --confirm-live-dns

The test uses the real cPanel DNS zone and Let's Encrypt's staging CA. It saves
Certbot state and the untrusted staging certificate under a private /tmp
directory, removing that directory only after all checks pass. Project and hook
logs are routed into that directory and retained if a check fails.
"""

import argparse
import logging
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from lib.cpanel_api import CpanelApiError, CpanelClient
from lib.http_client import HttpClientError

DOMAIN = "augerhandle.net"
WILDCARD_DOMAIN = f"*.{DOMAIN}"
CHALLENGE_NAME = f"_acme-challenge.{DOMAIN}"
STAGING_SERVER = "https://acme-staging-v02.api.letsencrypt.org/directory"
CERT_NAME = "augerhandle-staging"
HOOKS_DIR = PROJECT_ROOT / "hooks"
AUTH_HOOK = HOOKS_DIR / "manual_auth_hook.py"
CLEANUP_HOOK = HOOKS_DIR / "manual_cleanup_hook.py"
REQUIRED_ENV = (
    "CPANEL_HOST",
    "CPANEL_USER",
    "CPANEL_TOKEN",
    "CPANEL_DOMAIN",
    "CERTBOT_EMAIL",
)


def _validate_environment() -> tuple[str, str, str]:
    missing = [name for name in REQUIRED_ENV if not os.environ.get(name, "").strip()]
    if missing:
        raise ValueError(
            "Missing required environment variables: " + ", ".join(missing)
        )

    configured_zone = os.environ["CPANEL_DOMAIN"].strip().rstrip(".").lower()
    if configured_zone != DOMAIN:
        raise ValueError(f"CPANEL_DOMAIN must be '{DOMAIN}' for this test")

    certbot = shutil.which("certbot")
    if certbot is None:
        raise ValueError("Certbot was not found on PATH")
    if shutil.which("dig") is None:
        raise ValueError("'dig' was not found on PATH; the auth hook needs it for DNS checks")
    if not os.access(AUTH_HOOK, os.X_OK) or not os.access(CLEANUP_HOOK, os.X_OK):
        raise ValueError("Both Certbot hook scripts must be executable")

    return certbot, configured_zone, os.environ["CERTBOT_EMAIL"].strip()


def _challenge_values(client: CpanelClient, zone: str) -> Counter[str]:
    records = client.find_txt_records(zone=zone, name=CHALLENGE_NAME)
    return Counter(record["value"] for record in records)


def _verify_challenge_records_unchanged(
    client: CpanelClient,
    zone: str,
    baseline: Counter[str],
) -> None:
    current = _challenge_values(client, zone)
    if current != baseline:
        added = sum((current - baseline).values())
        removed = sum((baseline - current).values())
        raise ValueError(
            "The cPanel TXT records at "
            f"'{CHALLENGE_NAME}' differ from their pre-test state "
            f"(added={added}, removed={removed}). Inspect with "
            f"'./bin/find_TXT.py {CHALLENGE_NAME}'."
        )


def _verify_certificate(config_dir: Path) -> None:
    lineage_dir = config_dir / "live" / CERT_NAME
    cert_path = lineage_dir / "cert.pem"
    fullchain_path = lineage_dir / "fullchain.pem"
    chain_path = lineage_dir / "chain.pem"
    key_path = lineage_dir / "privkey.pem"

    for path in (cert_path, fullchain_path, chain_path, key_path):
        if not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"Certbot did not create a non-empty {path.name}")

    try:
        cert_pem = cert_path.read_bytes()
        certificate = x509.load_pem_x509_certificate(cert_pem)
        fullchain_leaf = x509.load_pem_x509_certificate(fullchain_path.read_bytes())
        private_key = serialization.load_pem_private_key(
            key_path.read_bytes(),
            password=None,
        )
        san_extension = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
    except (
        OSError,
        TypeError,
        ValueError,
        UnsupportedAlgorithm,
        x509.ExtensionNotFound,
    ) as exc:
        raise ValueError(f"Could not validate the generated certificate files: {exc}") from exc

    expected_names = {DOMAIN, WILDCARD_DOMAIN}
    actual_names = set(san_extension.value.get_values_for_type(x509.DNSName))
    if actual_names != expected_names:
        raise ValueError(
            f"Certificate SANs were {sorted(actual_names)!r}; "
            f"expected {sorted(expected_names)!r}"
        )

    now = datetime.now(timezone.utc)
    if certificate.not_valid_before_utc > now or certificate.not_valid_after_utc <= now:
        raise ValueError("The generated certificate is not currently within its validity period")

    if certificate.fingerprint(hashes.SHA256()) != fullchain_leaf.fingerprint(hashes.SHA256()):
        raise ValueError("The leaf certificate in fullchain.pem does not match cert.pem")

    cert_public_key = certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_public_key = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if cert_public_key != key_public_key:
        raise ValueError("The generated certificate and private key do not match")
    print(
        f"Verified SANs {sorted(actual_names)!r}; certificate is valid from "
        f"{certificate.not_valid_before_utc.isoformat()} through "
        f"{certificate.not_valid_after_utc.isoformat()}."
    )


def _certbot_command(
    certbot: str,
    email: str,
    config_dir: Path,
    work_dir: Path,
    logs_dir: Path,
) -> list[str]:
    return [
        certbot,
        "certonly",
        "--server",
        STAGING_SERVER,
        "--manual",
        "--preferred-challenges",
        "dns",
        "--manual-auth-hook",
        shlex.join([sys.executable, str(AUTH_HOOK)]),
        "--manual-cleanup-hook",
        shlex.join([sys.executable, str(CLEANUP_HOOK)]),
        "--non-interactive",
        "--agree-tos",
        "--email",
        email,
        "--no-eff-email",
        "--config-dir",
        str(config_dir),
        "--work-dir",
        str(work_dir),
        "--logs-dir",
        str(logs_dir),
        "--cert-name",
        CERT_NAME,
        "-d",
        DOMAIN,
        "-d",
        WILDCARD_DOMAIN,
    ]


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Issue a temporary Let's Encrypt staging certificate using the live "
            "cPanel DNS zone."
        )
    )
    parser.add_argument(
        "--confirm-live-dns",
        action="store_true",
        help="confirm that the test may temporarily modify public DNS",
    )
    args = parser.parse_args()
    if not args.confirm_live_dns:
        parser.error("this live-DNS test requires --confirm-live-dns")

    try:
        certbot, zone, email = _validate_environment()
    except ValueError as exc:
        print(f"Preflight failed: {exc}", file=sys.stderr)
        return 2

    run_dir = Path(tempfile.mkdtemp(prefix="cpanel-ssl-certbot-staging-", dir="/tmp"))
    config_dir = run_dir / "config"
    work_dir = run_dir / "work"
    logs_dir = run_dir / "logs"
    for directory in (config_dir, work_dir, logs_dir):
        directory.mkdir()
    os.environ["CPANEL_SSL_LOG_FILE"] = str(logs_dir / "cpanel-ssl.log")

    try:
        client = CpanelClient.from_env()
        baseline = _challenge_values(client, zone)
    except (CpanelApiError, HttpClientError, OSError, ValueError) as exc:
        print(f"Preflight failed: {exc}", file=sys.stderr)
        print(f"Test logs retained at: {logs_dir}", file=sys.stderr)
        print(f"Test artifacts retained at: {run_dir}", file=sys.stderr)
        return 2

    command = _certbot_command(certbot, email, config_dir, work_dir, logs_dir)
    failures: list[str] = []
    print(
        "Requesting a staging certificate; this will temporarily modify public DNS. "
        "Certbot may take a minute or two to validate the challenges. "
        f"Hook and cPanel logs: {logs_dir / 'cpanel-ssl.log'}"
    )
    try:
        certbot_result = subprocess.run(command, check=False)
    except OSError as exc:
        certbot_result = None
        failures.append(f"Could not run Certbot: {exc}")

    if certbot_result is None or certbot_result.returncode != 0:
        status = "could not be started" if certbot_result is None else (
            f"exited with status {certbot_result.returncode}"
        )
        failures.append(f"Certbot {status}; see logs under {logs_dir}")
    else:
        try:
            _verify_certificate(config_dir)
        except (OSError, ValueError) as exc:
            failures.append(f"Certificate verification failed: {exc}")

    try:
        _verify_challenge_records_unchanged(client, zone, baseline)
        print("cPanel challenge TXT records match their pre-test state.")
    except (CpanelApiError, HttpClientError, OSError, ValueError) as exc:
        failures.append(f"DNS cleanup verification failed: {exc}")

    if failures:
        for failure in failures:
            print(f"FAILED: {failure}", file=sys.stderr)
        print(f"cPanel and hook logs: {logs_dir / 'cpanel-ssl.log'}", file=sys.stderr)
        print(f"Test artifacts retained at: {run_dir}", file=sys.stderr)
        return 1

    logging.shutdown()
    try:
        shutil.rmtree(run_dir)
    except OSError as exc:
        print(
            f"All checks passed, but could not remove temporary test files at "
            f"{run_dir}: {exc}",
            file=sys.stderr,
        )
        return 1

    print("All staging checks passed; temporary certificate and Certbot files removed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
