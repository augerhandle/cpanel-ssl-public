#!/usr/bin/env python3

# ==============================================================================
# add_TXT.py (Stage 4b)
#
# Adds a single DNS TXT record to a cPanel DNS zone via DNS/mass_edit_zone
# using per-zone advisory file locking and SOA serial concurrency checks.
# Intended for direct operator use; Certbot environment handling lives in hooks/.
#
# Usage:
#   ./bin/add_TXT.py <name> <value> [ttl]
#
# Required Environment Variables:
#   CPANEL_HOST         Hosting server hostname or URL
#   CPANEL_USER         cPanel account username
#   CPANEL_TOKEN        cPanel UAPI API token
#   CPANEL_DOMAIN       Target DNS zone
#
# Optional Environment Variables:
#   CPANEL_PORT         cPanel HTTPS port (default: 2083)
#   LOG_LEVEL           Set to DEBUG for verbose, value-redacted locking/API tracing on stderr
#
# Examples:
#   ./bin/add_TXT.py _acme-challenge "validation-token-123" 300
#   ./bin/add_TXT.py @ "v=spf1 include:example.com ~all"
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
    print("Usage: add_TXT.py <name> <value> [ttl]", file=sys.stderr)
    print("Requires: CPANEL_HOST, CPANEL_USER, CPANEL_TOKEN, and CPANEL_DOMAIN", file=sys.stderr)


def main() -> int:
    log = get_logger("add_TXT")
    args = sys.argv[1:]

    if args and args[0] in {"-h", "--help"}:
        usage()
        return 0

    zone = os.environ.get("CPANEL_DOMAIN", "").strip()
    if not zone:
        log.error("Missing required environment variable: CPANEL_DOMAIN")
        usage()
        return 2

    if len(args) in {2, 3}:
        name = args[0]
        value = args[1]
        ttl_raw = args[2] if len(args) == 3 else "300"
        value_source = "command-line argument"
    else:
        usage()
        return 2

    if not ttl_raw.isdigit() or int(ttl_raw) <= 0:
        log.error(f"TTL must be a positive integer (got {ttl_raw!r})")
        return 2

    try:
        log.debug(
            f"Prepared TXT record: zone={zone!r} name={name!r} ttl={int(ttl_raw)} "
            f"value_source={value_source} value_length={len(value)}"
        )
        log.debug("Loading cPanel client from environment")
        client = CpanelClient.from_env()
        log.info(
            f"Adding TXT record to zone={zone!r} name={name!r} "
            f"as cPanel user={client.credentials.username} "
            f"host={client.credentials.base_url}"
        )
        log.debug("Submitting DNS/mass_edit_zone request")
        result = client.add_txt_record(zone=zone, name=name, value=value, ttl=int(ttl_raw))
        log.info(
            f"TXT record add completed: serial "
            f"{result['previous_serial']} -> {result['new_serial']}"
        )
    except (ValueError, CpanelApiError, HttpClientError) as exc:
        log.error(str(exc))
        if os.environ.get("LOG_LEVEL", "").upper() == "DEBUG":
            raise
        return 1

    print(
        f"Added TXT: zone={result['zone']} dname={result['dname']} "
        f"ttl={result['ttl']} value={result['value']!r} "
        f"(serial {result['previous_serial']} -> {result['new_serial']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())