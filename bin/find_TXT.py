#!/usr/bin/env python3

# ==============================================================================
# find_TXT.py (Stage 4c)
#
# Read-only lookup that parses a cPanel DNS zone (DNS/parse_zone), base64-decodes
# TXT records, and prints matching line_index, FQDN, TTL, and value fields.
#
# Usage:
#   ./bin/find_TXT.py                 # List all TXT records in the zone
#   ./bin/find_TXT.py <name>          # Match by record name (relative, @, or FQDN)
#   ./bin/find_TXT.py <name> <value>  # Match by both record name and exact value
#
# Required Environment Variables:
#   CPANEL_HOST    Hosting server hostname or URL
#   CPANEL_USER    cPanel account username
#   CPANEL_TOKEN   cPanel UAPI API token
#   CPANEL_DOMAIN  Target DNS zone (or CERTBOT_DOMAIN)
#
# Optional Environment Variables:
#   CPANEL_PORT    cPanel HTTPS port (default: 2083)
#   LOG_LEVEL      Set to DEBUG for verbose, value-redacted request/filter logs on stderr
#
# Examples:
#   ./bin/find_TXT.py
#   ./bin/find_TXT.py _acme-challenge
#   ./bin/find_TXT.py _acme-challenge "validation-token-123"
# ==============================================================================

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from lib.logging_utils import get_logger
from lib.cpanel_api import CpanelApiError, CpanelClient
from lib.http_client import HttpClientError


def usage() -> None:
    print("Usage: find_TXT.py [name] [value]", file=sys.stderr)
    print("  With no arguments, lists all TXT records in CPANEL_DOMAIN.", file=sys.stderr)
    print("Requires: CPANEL_HOST, CPANEL_USER, CPANEL_TOKEN, CPANEL_DOMAIN", file=sys.stderr)


def main() -> int:
    log = get_logger("find_TXT")
    args = sys.argv[1:]

    if args and args[0] in {"-h", "--help"}:
        usage()
        return 0
    if len(args) > 2:
        usage()
        return 2

    zone = (os.environ.get("CPANEL_DOMAIN") or os.environ.get("CERTBOT_DOMAIN") or "").strip()
    if not zone:
        log.error("Missing required environment variable: CPANEL_DOMAIN (or CERTBOT_DOMAIN)")
        usage()
        return 2

    name = args[0] if len(args) >= 1 else None
    value = args[1] if len(args) == 2 else None

    try:
        log.debug("Loading cPanel client from environment")
        client = CpanelClient.from_env()
        log.info(
            f"Looking up TXT records in zone={zone!r} "
            f"for cPanel user={client.credentials.username} "
            f"host={client.credentials.base_url}"
        )
        if name is None:
            log.debug("Listing all TXT records")
            records = client.list_txt_records(zone=zone)
        else:
            log.debug(
                f"Filtering TXT records by name={name!r}, "
                f"exact_value_filter={'enabled' if value is not None else 'disabled'}"
            )
            records = client.find_txt_records(zone=zone, name=name, value=value)
        log.debug(
            "TXT record results: "
            f"{[(rec['line_index'], rec['fqdn'], rec['ttl']) for rec in records]!r}"
        )
        log.info(f"TXT record lookup completed: matches={len(records)}")
    except (ValueError, CpanelApiError, HttpClientError) as exc:
        log.error(str(exc))
        if os.environ.get("LOG_LEVEL", "").upper() == "DEBUG":
            raise
        return 1

    if not records:
        print(f"No matching TXT records found in zone '{zone}'.")
        return 0

    for rec in records:
        print(
            f"line_index={rec['line_index']}\tfqdn={rec['fqdn']}\t"
            f"ttl={rec['ttl']}\tvalue={rec['value']!r}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())