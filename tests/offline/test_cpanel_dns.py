import base64
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest.mock import Mock

from lib.cpanel_dns import CpanelDnsService
from lib.uapi import UapiTransport

SUITE_BANNER = "cPanel DNS Service"


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _soa_record(serial: str) -> dict[str, object]:
    return {
        "record_type": "SOA",
        "data_b64": [_b64("ns1.example.com."), _b64("admin.example.com."), _b64(serial)],
    }


class TestCpanelDnsService(unittest.TestCase):
    def setUp(self) -> None:
        self.uapi = Mock(spec=UapiTransport)
        self.service = CpanelDnsService(self.uapi)

    def test_list_txt_records_decodes_zone_data_via_shared_uapi(self) -> None:
        self.uapi.call.return_value = [
            _soa_record("2026112201"),
            {
                "record_type": "TXT",
                "line_index": 12,
                "dname_b64": _b64("_acme-challenge"),
                "ttl": "300",
                "data_b64": [_b64("token-"), _b64("part")],
            },
        ]

        records = self.service.list_txt_records("Example.COM.")

        self.uapi.call.assert_called_once_with(
            "DNS",
            "parse_zone",
            method="GET",
            params={"zone": "example.com"},
        )
        self.assertEqual(
            records,
            [
                {
                    "line_index": 12,
                    "dname": "_acme-challenge",
                    "fqdn": "_acme-challenge.example.com",
                    "ttl": 300,
                    "value": "token-part",
                    "chunks": ["token-", "part"],
                }
            ],
        )

    def test_add_txt_record_uses_zone_serial_and_submits_encoded_record(self) -> None:
        self.uapi.call.side_effect = [
            [_soa_record("2026112202")],
            {"new_serial": 2026112203},
        ]

        with tempfile.TemporaryDirectory() as lock_dir, redirect_stderr(io.StringIO()):
            service = CpanelDnsService(self.uapi, lock_dir=lock_dir)
            result = service.add_txt_record(
                zone="example.com",
                name="_acme-challenge",
                value="validation-token",
                ttl=120,
            )

        self.assertEqual(result["previous_serial"], "2026112202")
        self.assertEqual(result["new_serial"], "2026112203")
        self.assertEqual(self.uapi.call.call_count, 2)
        add_call = self.uapi.call.call_args_list[1]
        self.assertEqual(add_call.args, ("DNS", "mass_edit_zone"))
        self.assertEqual(add_call.kwargs["method"], "POST")
        self.assertEqual(
            add_call.kwargs["form_data"],
            {
                "zone": "example.com",
                "serial": "2026112202",
                "add": json.dumps(
                    {
                        "dname": "_acme-challenge",
                        "ttl": 120,
                        "record_type": "TXT",
                        "data": ["validation-token"],
                    }
                ),
            },
        )
