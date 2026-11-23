import os
import unittest

from lib.cpanel_api import CpanelClient
from lib.logging_utils import get_logger

SUITE_BANNER = "cPanel DomainInfo Integration"
REQUIRED_VARS = ("CPANEL_HOST", "CPANEL_USER", "CPANEL_TOKEN")


def _has_cpanel_env() -> bool:
    return all(bool(os.environ.get(var, "").strip()) for var in REQUIRED_VARS)


@unittest.skipUnless(
    _has_cpanel_env(),
    "Export CPANEL_HOST, CPANEL_USER, and CPANEL_TOKEN to run live cPanel tests",
)
class TestCpanelDomainsLive(unittest.TestCase):
    def test_list_domains_read_only(self) -> None:
        log = get_logger("cpanel_live_check")
        client = CpanelClient.from_env()
        domains = client.list_domains()

        self.assertIsInstance(domains["main_domain"], str)
        self.assertTrue(bool(domains["main_domain"]), "Expected a non-empty main_domain")
        self.assertIsInstance(domains["addon_domains"], list)
        self.assertIsInstance(domains["sub_domains"], list)
        self.assertIsInstance(domains["parked_domains"], list)

        log.info(f"Connected to {client.credentials.base_url} as {client.credentials.username}")
        log.info(f"Main domain: {domains['main_domain']}")


if __name__ == "__main__":
    unittest.main()
