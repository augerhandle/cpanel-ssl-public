#!/usr/bin/env python3
"""Certbot deploy hook; CPANEL_DOMAIN is both the DNS zone and install target."""

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from lib.cpanel_api import CpanelApiError, CpanelClient
from lib.http_client import HttpClientError
from lib.logging_utils import get_logger
from lib.pem_secrets import redact_pem_secrets
from lib.ssl_installation import install_ssl_from_lineage


def main() -> int:
    log = get_logger("certbot_ssl_deploy")
    try:
        lineage_dir = os.environ.get("RENEWED_LINEAGE", "").strip()
        if not lineage_dir:
            raise ValueError("RENEWED_LINEAGE is required")

        domain = os.environ.get("CPANEL_DOMAIN", "").strip()
        if not domain:
            raise ValueError(
                "CPANEL_DOMAIN is required as both the DNS zone and cPanel install target"
            )

        client = CpanelClient.from_env()
        log.info(
            f"Installing Certbot lineage {lineage_dir!r} "
            f"on cPanel domain {domain!r}"
        )
        result = install_ssl_from_lineage(
            client=client,
            domain=domain,
            lineage_dir=lineage_dir,
        )
    except (ValueError, CpanelApiError, HttpClientError) as exc:
        log.error(redact_pem_secrets(str(exc)))
        if os.environ.get("LOG_LEVEL", "").upper() == "DEBUG":
            raise
        return 1

    log.info(
        f"SSL installation completed for domain={result['domain']!r} "
        f"certificate_id={result['certificate_id'] or '(unknown)'}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
