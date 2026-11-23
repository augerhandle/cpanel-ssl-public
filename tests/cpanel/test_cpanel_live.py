import os
import time
import unittest

from lib.cpanel_api import CpanelClient
from lib.logging_utils import get_logger

SUITE_BANNER = "cPanel SSL and DNS Integration"
REQUIRED_VARS = ("CPANEL_HOST", "CPANEL_USER", "CPANEL_TOKEN")


def _has_cpanel_env() -> bool:
    return all(bool(os.environ.get(var, "").strip()) for var in REQUIRED_VARS)


def _has_domain_env() -> bool:
    return _has_cpanel_env() and bool(os.environ.get("CPANEL_DOMAIN", "").strip())


@unittest.skipUnless(
    _has_cpanel_env(),
    "Export CPANEL_HOST, CPANEL_USER, and CPANEL_TOKEN to run live cPanel tests",
)
class TestCpanelLive(unittest.TestCase):
    def test_list_and_get_installed_ssl(self) -> None:
        log = get_logger("cpanel_live_check")
        client = CpanelClient.from_env()

        hosts = client.list_installed_ssl()
        self.assertIsInstance(hosts, list)
        log.info(f"Account has {len(hosts)} installed SSL virtual host(s)")

        zone = os.environ.get("CPANEL_DOMAIN", "").strip()
        if zone:
            matched = client.get_installed_ssl(zone)
            self.assertIsInstance(matched, list)
            log.info(f"Matched {len(matched)} SSL virtual host(s) covering '{zone}'")
            for host in matched:
                self.assertTrue(bool(host["servername"]))
                log.info(
                    f"  -> servername={host['servername']} issuer={host['issuer']!r} "
                    f"expires={host['not_after_utc']!r}"
                )

    @unittest.skipUnless(
        _has_domain_env(),
        "Export CPANEL_DOMAIN to run live DNS TXT lookup tests",
    )
    def test_list_and_find_txt_records(self) -> None:
        log = get_logger("cpanel_live_check")
        client = CpanelClient.from_env()

        zone = os.environ["CPANEL_DOMAIN"].strip()
        record_name = os.environ.get("CPANEL_TXT_NAME", "_cpanel-ssl-stage4b-test").strip()

        all_txt = client.list_txt_records(zone)
        self.assertIsInstance(all_txt, list)
        log.info(f"Zone '{zone}' currently has {len(all_txt)} TXT record(s)")

        matches = client.find_txt_records(zone=zone, name=record_name)
        self.assertIsInstance(matches, list)
        log.info(f"Matched {len(matches)} TXT record(s) for '{record_name}' in '{zone}'")

    @unittest.skipUnless(
        _has_domain_env(),
        "Export CPANEL_DOMAIN to run the live DNS TXT add/find/remove round-trip test",
    )
    def test_add_find_and_remove_txt_record_roundtrip(self) -> None:
        log = get_logger("cpanel_live_check")
        client = CpanelClient.from_env()

        zone = os.environ["CPANEL_DOMAIN"].strip()
        record_name = os.environ.get("CPANEL_TXT_NAME", "_cpanel-ssl-stage4d-test").strip()
        record_value = f"stage4d-roundtrip-{int(time.time())}-{os.getpid()}"

        created = client.add_txt_record(zone=zone, name=record_name, value=record_value, ttl=300)
        self.assertEqual(created["value"], record_value)

        try:
            found = client.find_txt_records(zone=zone, name=record_name, value=record_value)
            self.assertEqual(len(found), 1)
            log.info(
                f"Verified TXT record '{found[0]['fqdn']}' at line_index={found[0]['line_index']}"
            )
        finally:
            removed = client.remove_txt_record(zone=zone, name=record_name, value=record_value)

        self.assertEqual(removed["removed_count"], 1)
        remaining = client.find_txt_records(zone=zone, name=record_name, value=record_value)
        self.assertEqual(remaining, [])
        log.info(f"Cleaned up TXT record '{record_name}.{zone}' cleanly")

if __name__ == "__main__":
    unittest.main()
