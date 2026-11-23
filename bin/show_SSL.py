#!/usr/bin/env python3
# ==============================================================================
# show_SSL.py (Stage 4e-1)
#
# Read-only inspection that queries cPanel UAPI (SSL/installed_hosts) and
# prints active SSL certificate details (covered domains, issuer, expiration,
# and certificate ID) for a specific domain or for all installed virtual hosts.
#
# Usage:
#   ./bin/show_SSL.py               # Inspects CPANEL_DOMAIN if set, else lists all
#   ./bin/show_SSL.py <domain>      # Inspects certificate(s) covering <domain>
#   ./bin/show_SSL.py --all         # Lists all SSL virtual hosts on the account
#
# Required Environment Variables:
#   CPANEL_HOST    Hosting server hostname or URL (e.g., box123.webhost.com)
#   CPANEL_USER    cPanel account username
#   CPANEL_TOKEN   cPanel UAPI API token
#
# Optional Environment Variables:
#   CPANEL_DOMAIN  Default target domain when no CLI argument is provided
#   CPANEL_PORT    cPanel HTTPS port (default: 2083)
#   LOG_LEVEL      Set to DEBUG for verbose UAPI and result tracing on stderr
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
    print("Usage: show_SSL.py [--all | <domain>]", file=sys.stderr)
    print("  With no arguments, inspects CPANEL_DOMAIN if set, otherwise lists all SSL hosts.", file=sys.stderr)
    print("Requires: CPANEL_HOST, CPANEL_USER, CPANEL_TOKEN", file=sys.stderr)


def main() -> int:
    log = get_logger("show_ssl")
    args = sys.argv[1:]

    if args and args[0] in {"-h", "--help"}:
        usage()
        return 0
    if len(args) > 1:
        usage()
        return 2

    show_all = bool(args and args[0] == "--all")
    target_domain = ""
    if not show_all:
        if args:
            target_domain = args[0].strip()
        else:
            target_domain = (
                os.environ.get("CPANEL_DOMAIN") or os.environ.get("CERTBOT_DOMAIN") or ""
            ).strip()

    try:
        log.debug("Loading cPanel client from environment")
        client = CpanelClient.from_env()
        log.info(
            f"Inspecting installed SSL certificates on host={client.credentials.base_url} "
            f"as cPanel user={client.credentials.username} "
            f"target={target_domain or 'all hosts'}"
        )
        if target_domain:
            log.debug(f"Looking up installed SSL certificates for {target_domain!r}")
            hosts = client.get_installed_ssl(target_domain)
        else:
            log.debug("Listing all installed SSL virtual hosts")
            hosts = client.list_installed_ssl()
        log.info(f"SSL inspection completed: matches={len(hosts)}")
        result_metadata = [
            (
                host["servername"],
                host["domains"],
                host["common_name"],
                host["issuer"],
                host["not_after_utc"],
                host["certificate_id"],
            )
            for host in hosts
        ]
        log.debug(f"Installed SSL result metadata: {result_metadata!r}")
    except (ValueError, CpanelApiError, HttpClientError) as exc:
        log.error(str(exc))
        if os.environ.get("LOG_LEVEL", "").upper() == "DEBUG":
            raise
        return 1

    if not hosts:
        if target_domain:
            print(f"No installed SSL certificate found covering '{target_domain}'.")
        else:
            print("No installed SSL virtual hosts found on this cPanel account.")
        return 0

    for idx, host in enumerate(hosts):
        if idx > 0:
            print("---")
        print(f"Servername:      {host['servername'] or '(unknown)'}")
        print(f"Covered domains: {', '.join(host['domains']) or '(none)'}")
        print(f"Common Name:     {host['common_name'] or '(none)'}")
        print(f"Issuer:          {host['issuer'] or '(unknown)'}")
        print(f"Valid from:      {host['not_before_utc'] or '(unknown)'}")
        print(f"Expires (UTC):   {host['not_after_utc'] or '(unknown)'}")
        print(f"Self-signed:     {'yes' if host['is_self_signed'] else 'no'}")
        print(f"Certificate ID:  {host['certificate_id'] or '(none)'}")

    return 0


if __name__ == "__main__":
    sys.exit(main())