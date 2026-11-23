#!/usr/bin/env python3

# ==============================================================================
# show_domains.py (Stage 4a)
#
# Read-only check that queries cPanel UAPI (DomainInfo/list_domains) and prints
# the account's main, addon, sub, and parked domains.
#
# Usage:
#   ./bin/show_domains.py
#
# Required Environment Variables:
#   CPANEL_HOST    Hosting server hostname or URL (e.g., box123.webhost.com)
#   CPANEL_USER    cPanel account username
#   CPANEL_TOKEN   cPanel UAPI API token
#
# Optional Environment Variables:
#   CPANEL_PORT    cPanel HTTPS port (default: 2083)
#   LOG_LEVEL      Set to DEBUG for verbose request and domain-listing tracing on stderr
# ==============================================================================

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from lib.logging_utils import get_logger
from lib.cpanel_api import CpanelApiError, CpanelClient
from lib.http_client import HttpClientError


def main() -> int:
    log = get_logger("show_domains")
    if len(sys.argv) > 1 and sys.argv[1] in {"-h", "--help"}:
        print("Usage: show_domains.py")
        print("Requires: CPANEL_HOST, CPANEL_USER, CPANEL_TOKEN")
        return 0

    try:
        log.debug("Loading cPanel client from environment")
        client = CpanelClient.from_env()
        log.info(
            f"Listing domains for cPanel user={client.credentials.username} "
            f"host={client.credentials.base_url}"
        )
        log.debug("Requesting DomainInfo/list_domains")
        domains = client.list_domains()
        log.debug(
            "Domain listing details: "
            f"main_domain={domains['main_domain']!r}, "
            f"addon_domains={domains['addon_domains']!r}, "
            f"sub_domains={domains['sub_domains']!r}, "
            f"parked_domains={domains['parked_domains']!r}"
        )
        log.info(
            "Domain listing succeeded: "
            f"main={'present' if domains['main_domain'] else 'none'}, "
            f"addons={len(domains['addon_domains'])}, "
            f"subdomains={len(domains['sub_domains'])}, "
            f"parked={len(domains['parked_domains'])}"
        )
    except (ValueError, CpanelApiError, HttpClientError) as exc:
        log.error(str(exc))
        if os.environ.get("LOG_LEVEL", "").upper() == "DEBUG":
            raise
        return 1

    print(f"Host:           {client.credentials.base_url}")
    print(f"User:           {client.credentials.username}")
    print(f"Main domain:    {domains['main_domain'] or '(none)'}")
    print(f"Addon domains:  {', '.join(domains['addon_domains']) or '(none)'}")
    print(f"Subdomains:     {', '.join(domains['sub_domains']) or '(none)'}")
    print(f"Parked domains: {', '.join(domains['parked_domains']) or '(none)'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
