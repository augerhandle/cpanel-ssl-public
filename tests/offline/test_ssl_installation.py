import unittest
from unittest.mock import Mock, patch

from lib.ssl_installation import install_ssl_from_lineage


class TestSslInstallation(unittest.TestCase):
    def test_loads_lineage_and_installs_bundle_on_requested_domain(self) -> None:
        client = Mock()
        bundle = Mock()
        expected = {"domain": "augerhandle.net", "certificate_id": "cert-123"}
        client.install_ssl_certificate.return_value = expected

        with patch(
            "lib.ssl_installation.load_ssl_bundle_from_dir",
            return_value=bundle,
        ) as load_bundle:
            result = install_ssl_from_lineage(
                client=client,
                domain="augerhandle.net",
                lineage_dir="/tmp/certbot/live/augerhandle-production",
            )

        self.assertIs(result, expected)
        load_bundle.assert_called_once_with("/tmp/certbot/live/augerhandle-production")
        client.install_ssl_certificate.assert_called_once_with(
            domain="augerhandle.net",
            bundle=bundle,
        )


if __name__ == "__main__":
    unittest.main()
