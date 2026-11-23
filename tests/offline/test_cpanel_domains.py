import unittest
from unittest.mock import Mock

from lib.cpanel_domains import CpanelDomainService
from lib.uapi import CpanelApiError, UapiTransport

SUITE_BANNER = "cPanel Domain Service"


class TestCpanelDomainService(unittest.TestCase):
    def setUp(self) -> None:
        self.uapi = Mock(spec=UapiTransport)
        self.service = CpanelDomainService(self.uapi)

    def test_list_domains_normalizes_optional_domain_lists(self) -> None:
        self.uapi.call.return_value = {
            "main_domain": "example.com",
            "addon_domains": None,
            "sub_domains": ("api.example.com",),
        }

        domains = self.service.list_domains()

        self.uapi.call.assert_called_once_with("DomainInfo", "list_domains", method="GET")
        self.assertEqual(domains, {
            "main_domain": "example.com",
            "addon_domains": [],
            "sub_domains": ["api.example.com"],
            "parked_domains": [],
        })

    def test_list_domains_rejects_non_dict_payload(self) -> None:
        self.uapi.call.return_value = ["unexpected"]

        with self.assertRaisesRegex(CpanelApiError, "expected dict") as ctx:
            self.service.list_domains()

        self.assertEqual(ctx.exception.module, "DomainInfo")
        self.assertEqual(ctx.exception.func, "list_domains")


if __name__ == "__main__":
    unittest.main()
