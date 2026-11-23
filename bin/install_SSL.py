#!/usr/bin/env python3
# ==============================================================================
# install_SSL.py (Stage 4e-3)
#
# Installs a validated certificate bundle from an explicitly selected lineage
# directory onto a cPanel virtual host via UAPI (SSL/install_ssl).
#
# Usage:
#   ./bin/install_SSL.py <domain> <lineage_dir>
#
# Required Environment Variables:
#   CPANEL_HOST      Hosting server hostname or URL (e.g., box123.webhost.com)
#   CPANEL_USER      cPanel account username
#   CPANEL_TOKEN     cPanel UAPI API token
#
# Optional Environment Variables:
#   CPANEL_PORT      cPanel HTTPS port (default: 2083)
#   LOG_LEVEL        Set to DEBUG for verbose redacted UAPI tracing on stderr
# ==============================================================================

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from lib.logging_utils import get_logger
from lib.cpanel_api import CpanelApiError, CpanelClient
from lib.http_client import HttpClientError
from lib.ssl_bundle import redact_pem_secrets
from lib.ssl_installation import install_ssl_from_lineage


def usage() -> None:
    print("Usage: install_SSL.py <domain> <lineage_dir>", file=sys.stderr)
    print("Requires: CPANEL_HOST, CPANEL_USER, CPANEL_TOKEN", file=sys.stderr)


def main() -> int:
    log = get_logger("install_ssl")
    args = sys.argv[1:]

    if args and args[0] in {"-h", "--help"}:
        usage()
        return 0

    if len(args) != 2:
        usage()
        return 2

    domain, lineage_dir = args

    try:
        log.debug("Loading cPanel client from environment")
        client = CpanelClient.from_env()
        log.info(
            f"Installing SSL certificate for domain={domain!r} "
            f"on host={client.credentials.base_url} "
            f"as cPanel user={client.credentials.username}"
        )
        result = install_ssl_from_lineage(
            client=client,
            domain=domain,
            lineage_dir=lineage_dir,
        )
        log.info(
            f"SSL installation completed for domain={result['domain']!r} "
            f"certificate_id={result['certificate_id'] or '(unknown)'}"
        )
    except (ValueError, CpanelApiError, HttpClientError) as exc:
        log.error(redact_pem_secrets(str(exc)))
        if os.environ.get("LOG_LEVEL", "").upper() == "DEBUG":
            raise
        return 1

    print(f"Installed SSL:  domain={result['domain']}")
    print(f"Certificate ID: {result['certificate_id'] or '(unknown)'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
