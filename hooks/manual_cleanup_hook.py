#!/usr/bin/env python3
"""Certbot manual-cleanup hook for removing a DNS-01 TXT record through cPanel."""

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from hooks._dns_challenge import dns_challenge_from_environment
from lib.cpanel_api import CpanelApiError, CpanelClient
from lib.http_client import HttpClientError
from lib.logging_utils import get_logger


def main() -> int:
    log = get_logger("certbot_dns_cleanup")
    try:
        zone, name, value = dns_challenge_from_environment()
        client = CpanelClient.from_env()
        result = client.remove_txt_record(zone=zone, name=name, value=value)
    except (ValueError, CpanelApiError, HttpClientError) as exc:
        log.error(str(exc))
        if os.environ.get("LOG_LEVEL", "").upper() == "DEBUG":
            raise
        return 1

    log.info(
        f"Cleaned up Certbot TXT challenge record '{result['fqdn']}' "
        f"in zone '{result['zone']}' (removed={result['removed_count']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
