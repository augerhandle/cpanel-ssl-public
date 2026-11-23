#!/usr/bin/env python3
"""Certbot manual-auth hook for adding a DNS-01 TXT record through cPanel."""

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from hooks._dns_challenge import dns_challenge_from_environment
from hooks._dns_propagation import DnsPropagationError, wait_for_txt_record
from lib.cpanel_api import CpanelApiError, CpanelClient
from lib.http_client import HttpClientError
from lib.logging_utils import get_logger


def main() -> int:
    log = get_logger("certbot_dns_auth")
    try:
        zone, name, value = dns_challenge_from_environment()
        client = CpanelClient.from_env()
        result = client.add_txt_record(zone=zone, name=name, value=value, ttl=300)
        log.info(f"Waiting for TXT challenge record '{name}' to appear in public DNS")
        wait_for_txt_record(zone=zone, name=name, value=value)
    except (ValueError, CpanelApiError, HttpClientError, DnsPropagationError) as exc:
        log.error(str(exc))
        if os.environ.get("LOG_LEVEL", "").upper() == "DEBUG":
            raise
        return 1

    log.info(
        f"Added Certbot TXT challenge record '{result['dname']}' "
        f"in zone '{result['zone']}' (TTL={result['ttl']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
