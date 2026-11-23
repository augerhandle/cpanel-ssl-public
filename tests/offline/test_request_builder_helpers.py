"""Tests for private request builder helpers."""

import io
import json
import unittest
from contextlib import redirect_stderr

from lib.request_builder import _build_body, _build_headers, _build_url

SUITE_BANNER = "HTTP Request Builder Helpers"


class TestRequestBuilderHelpers(unittest.TestCase):
    def test_build_url_joins_paths_and_encodes_params(self) -> None:
        url = _build_url(
            "https://example.com:2083/",
            "/execute/DNS/parse_zone",
            params={"zone": "example.com", "skipped": None},
        )
        self.assertEqual(url, "https://example.com:2083/execute/DNS/parse_zone?zone=example.com")

    def test_build_url_preserves_base_subpath_and_existing_query(self) -> None:
        url = _build_url(
            "https://httpbin.org/anything",
            "items?existing=1",
            params={"page": 2},
        )
        self.assertEqual(url, "https://httpbin.org/anything/items?existing=1&page=2")

    def test_build_url_encodes_values_and_preserves_blank_duplicate_query_values(self) -> None:
        url = _build_url(
            "https://example.com/search?tag=old&tag=",
            params={"q": "a & b", "empty": "", "skipped": None},
        )

        self.assertEqual(
            url,
            "https://example.com/search?tag=old&tag=&q=a+%26+b&empty=",
        )

    def test_build_url_rejects_invalid_scheme_or_missing_host(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "http or https"):
                _build_url("ftp://example.com", "/file")
            with self.assertRaisesRegex(ValueError, "current implementation does not support"):
                _build_url("https://", "/file")

    def test_build_url_rejects_invalid_hostname_and_port(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "current implementation does not support"):
                _build_url("https://:2083", "/file")
            with self.assertRaisesRegex(ValueError, "current implementation does not support"):
                _build_url("https://example.com:not-a-port", "/file")

    def test_build_url_rejects_container_query_values(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "does not support list values"):
                _build_url("https://example.com", params={"tag": ["one", "two"]})
            with self.assertRaisesRegex(ValueError, "does not support other key types"):
                _build_url("https://example.com", params={1: "value"})  # type: ignore[dict-item]

    def test_build_headers_copies_and_respects_explicit_content_type(self) -> None:
        original = {"Authorization": "cpanel user:secret", "content-type": "text/plain"}
        built = _build_headers(original, default_content_type="application/json")

        self.assertEqual(built["content-type"], "text/plain")
        self.assertNotIn("Content-Type", built)
        built["Extra"] = "1"
        self.assertNotIn("Extra", original)

    def test_build_headers_adds_default_content_type(self) -> None:
        self.assertEqual(
            _build_headers({"Accept": "application/json"}, "application/json"),
            {
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )

    def test_build_headers_rejects_empty_header_name(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "current implementation does not support"):
                _build_headers({"  ": "value"})

    def test_build_headers_rejects_non_string_header_name(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "current implementation does not support"):
                _build_headers({1: "value"})  # type: ignore[dict-item]

    def test_build_headers_rejects_invalid_http_header_syntax(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "valid HTTP token"):
                _build_headers({"Bad Header": "value"})
            with self.assertRaisesRegex(ValueError, "control characters"):
                _build_headers({"X-Note": "first\r\nInjected: value"})

    def test_build_headers_rejects_case_insensitive_duplicate_names(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "does not support repeated header names"):
                _build_headers({"Content-Type": "application/json", "content-type": "text/plain"})

    def test_build_headers_rejects_non_string_values(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "must be a string"):
                _build_headers({"X-Count": 1})  # type: ignore[arg-type]

    def test_build_body_form_and_json_modes(self) -> None:
        form_bytes, form_ct = _build_body(form_data={"domain": "example.com", "ttl": 300})
        self.assertEqual(form_ct, "application/x-www-form-urlencoded")
        self.assertEqual(form_bytes, b"domain=example.com&ttl=300")

        json_bytes, json_ct = _build_body(json_data={"ok": True, "count": 2})
        self.assertEqual(json_ct, "application/json")
        self.assertEqual(json.loads(json_bytes.decode("utf-8")), {"ok": True, "count": 2})

    def test_build_body_form_skips_none_and_encodes_special_characters(self) -> None:
        body, content_type = _build_body(
            form_data={"challenge": "a+b & c", "unused": None},
        )

        self.assertEqual(content_type, "application/x-www-form-urlencoded")
        self.assertEqual(body, b"challenge=a%2Bb+%26+c")

    def test_build_body_rejects_container_and_boolean_form_values(self) -> None:
        with redirect_stderr(io.StringIO()):
            for value, type_name in ((["a", "b"], "list"), ({"a": 1}, "dict"), (True, "bool")):
                with self.subTest(value=value):
                    with self.assertRaisesRegex(
                        ValueError,
                        f"current implementation does not support {type_name} values",
                    ):
                        _build_body(form_data={"field": value})

    def test_build_body_rejects_non_string_field_names(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "does not support other key types"):
                _build_body(form_data={1: "value"})  # type: ignore[arg-type]

    def test_build_body_encodes_json_null(self) -> None:
        body, content_type = _build_body(json_data=None)

        self.assertEqual(content_type, "application/json")
        self.assertEqual(body, b"null")

    def test_build_body_rejects_both_form_and_json(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "not both"):
                _build_body(form_data={"a": "1"}, json_data={"a": 1})
            with self.assertRaisesRegex(ValueError, "does not support combining"):
                _build_body(form_data={}, json_data=None)


if __name__ == "__main__":
    unittest.main()
