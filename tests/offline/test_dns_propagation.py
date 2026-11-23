import unittest
from unittest.mock import patch

from hooks._dns_propagation import (
    DnsPropagationError,
    _parse_txt_output,
    wait_for_txt_record,
)


class TestDnsPropagation(unittest.TestCase):
    def test_parse_txt_output_joins_character_strings_for_each_record(self) -> None:
        self.assertEqual(
            _parse_txt_output('"first" "second"\n"other-token"\n'),
            {"firstsecond", "other-token"},
        )

    def test_waits_until_exact_value_is_visible_on_every_authoritative_server(self) -> None:
        with (
            patch(
                "hooks._dns_propagation._authoritative_nameservers",
                return_value=("ns1.example.net", "ns2.example.net"),
            ),
            patch(
                "hooks._dns_propagation._txt_values_at_nameserver",
                side_effect=[
                    set(),
                    {"challenge-token"},
                    {"challenge-token"},
                ],
            ) as lookup,
            patch("hooks._dns_propagation.time.sleep") as sleep,
        ):
            wait_for_txt_record(
                zone="example.net",
                name="_acme-challenge.example.net",
                value="challenge-token",
            )

        self.assertEqual(lookup.call_count, 3)
        sleep.assert_called_once_with(5)

    def test_raises_when_value_does_not_propagate_before_deadline(self) -> None:
        with (
            patch(
                "hooks._dns_propagation._authoritative_nameservers",
                return_value=("ns1.example.net",),
            ),
            patch(
                "hooks._dns_propagation._txt_values_at_nameserver",
                return_value=set(),
            ),
            patch(
                "hooks._dns_propagation.time.monotonic",
                side_effect=[0, 0, 180],
            ),
            patch("hooks._dns_propagation.time.sleep") as sleep,
            self.assertRaisesRegex(DnsPropagationError, "not visible on all authoritative"),
        ):
            wait_for_txt_record(
                zone="example.net",
                name="_acme-challenge.example.net",
                value="challenge-token",
            )

        sleep.assert_called_once_with(5)


if __name__ == "__main__":
    unittest.main()
