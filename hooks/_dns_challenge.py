"""Translate Certbot DNS-01 environment variables into a cPanel TXT challenge."""

import os


def dns_challenge_from_environment() -> tuple[str, str, str]:
    """Return the configured DNS zone, challenge record name, and validation value."""
    identifier = (
        os.environ.get("CERTBOT_IDENTIFIER")
        or os.environ.get("CERTBOT_DOMAIN")
        or ""
    ).strip()
    validation = os.environ.get("CERTBOT_VALIDATION", "")
    zone = os.environ.get("CPANEL_DOMAIN", "").strip()

    if not identifier or not validation.strip():
        raise ValueError(
            "CERTBOT_IDENTIFIER (or CERTBOT_DOMAIN) and CERTBOT_VALIDATION are required"
        )
    if not zone or not zone.rstrip("."):
        raise ValueError("CPANEL_DOMAIN must identify the cPanel DNS zone")

    if identifier.startswith("*."):
        identifier = identifier[2:]
    identifier = identifier.rstrip(".")
    normalized_identifier = identifier.lower()
    normalized_zone = zone.rstrip(".").lower()
    if not identifier or not (
        normalized_identifier == normalized_zone
        or normalized_identifier.endswith(f".{normalized_zone}")
    ):
        raise ValueError(
            f"Certbot identifier '{identifier}' is outside CPANEL_DOMAIN zone '{zone}'"
        )

    return zone, f"_acme-challenge.{identifier}", validation
