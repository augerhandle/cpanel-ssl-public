#!/usr/bin/env python3

# ==============================================================================
# remove_TXT.py (Stage 4d)
#
# Safely removes matching DNS TXT record(s) from a cPanel DNS zone by resolving
# their current line_index under a per-zone flock and retrying automatically
# if a concurrent zone edit bumps the SOA serial number. Certbot environment
# handling lives in hooks/.
#
# Usage:
#   ./bin/remove_TXT.py <name> [value]
#
# Required Environment Variables:
#   CPANEL_HOST         Hosting server hostname or URL
#   CPANEL_USER         cPanel account username
#   CPANEL_TOKEN        cPanel UAPI API token
#   CPANEL_DOMAIN       Target DNS zone
#
# Optional Environment Variables:
#   CPANEL_PORT         cPanel HTTPS port (default: 2083)
#   LOG_LEVEL           Set to DEBUG for verbose, value-redacted retry/serial/lock/API logs on stderr
#
# Examples:
#   ./bin/remove_TXT.py _acme-challenge "validation-token-123"
#   ./bin/remove_TXT.py _cpanel-ssl-cli-test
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
    print("Usage: remove_TXT.py <name> [value]", file=sys.stderr)
    print("Requires: CPANEL_HOST, CPANEL_USER, CPANEL_TOKEN, and CPANEL_DOMAIN", file=sys.stderr)


def main() -> int:
    log = get_logger("remove_TXT")
    args = sys.argv[1:]

    if args and args[0] in {"-h", "--help"}:
        usage()
        return 0

    zone = os.environ.get("CPANEL_DOMAIN", "").strip()
    if not zone:
        log.error("Missing required environment variable: CPANEL_DOMAIN")
        usage()
        return 2

    if len(args) == 1:
        name = args[0]
        value = None
        value_source = "no exact-value filter"
    elif len(args) == 2:
        name = args[0]
        value = args[1]
        value_source = "command-line argument"
    else:
        usage()
        return 2

    try:
        log.debug(
            f"Prepared TXT removal: zone={zone!r} name={name!r} "
            f"value_source={value_source} exact_value_filter={value is not None} "
            f"value_length={len(value) if value is not None else 'n/a'}"
        )
        log.debug("Loading cPanel client from environment")
        client = CpanelClient.from_env()
        log.info(
            f"Removing TXT records from zone={zone!r} name={name!r} "
            f"exact_value_filter={value is not None} "
            f"as cPanel user={client.credentials.username} "
            f"host={client.credentials.base_url}"
        )
        log.debug("Submitting DNS/mass_edit_zone cleanup request")
        result = client.remove_txt_record(zone=zone, name=name, value=value)
        log.info(f"TXT cleanup completed: removed={result['removed_count']}")
        log.debug(
            "Removed TXT record metadata: "
            f"{[(item['line_index'], item['fqdn'], item['previous_serial'], item['new_serial']) for item in result['removed']]!r}"
        )
    except (ValueError, CpanelApiError, HttpClientError) as exc:
        log.error(str(exc))
        if os.environ.get("LOG_LEVEL", "").upper() == "DEBUG":
            raise
        return 1

    if result["removed_count"] == 0:
        print(f"No matching TXT records found for '{result['fqdn']}' in zone '{result['zone']}'; nothing removed.")
        return 0

    for item in result["removed"]:
        print(
            f"Removed TXT: line_index={item['line_index']} fqdn={item['fqdn']} "
            f"value={item['value']!r} (serial {item['previous_serial']} -> {item['new_serial']})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())