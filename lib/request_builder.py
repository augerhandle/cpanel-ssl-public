"""Build HTTP request objects from component inputs."""

import json
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from lib.logging_utils import get_logger
from lib.validation import require

_JSON_DATA_UNSET = object()
_HEADER_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")


class HttpMethod(StrEnum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"
    HEAD = "HEAD"


@dataclass(frozen=True)
class HttpRequest:
    """Immutable representation of an outbound HTTP request."""

    method: HttpMethod
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    def to_curl(self, redact_auth: bool = True) -> str:
        """Render an equivalent curl command for debugging and logs."""
        parts = ["curl", "-X", self.method]
        for key, value in self.headers.items():
            display_val = "[REDACTED]" if redact_auth and key.lower() == "authorization" else value
            parts.extend(["-H", f"{key}: {display_val}"])
        if self.body is not None:
            parts.extend(["--data-raw", self.body.decode("utf-8", errors="replace")])
        parts.append(self.url)
        return " ".join(shlex.quote(part) for part in parts)


def _build_url(
    base_url: str,
    path: str = "",
    params: dict[str, Any] | None = None,
) -> str:
    """Combine a base URL, relative path, and query parameters safely."""
    require(bool(base_url and base_url.strip()), "base_url must not be empty", "request_builder")
    parsed_base = urlsplit(base_url.strip())
    require(
        parsed_base.scheme in {"http", "https"},
        f"base_url must use http or https (got {parsed_base.scheme!r})",
        "request_builder",
    )
    require(
        bool(parsed_base.hostname) and not any(char.isspace() for char in parsed_base.hostname),
        "base_url must include a hostname without whitespace; current implementation "
        "does not support hostless URLs or whitespace in hostnames",
        "request_builder",
    )
    try:
        port = parsed_base.port
        valid_port = port is None or port > 0
    except ValueError as exc:
        valid_port = False
        port_error = str(exc)
    else:
        port_error = "port must be greater than zero" if not valid_port else ""
    require(
        valid_port,
        f"base_url must use a valid port; current implementation does not support this port "
        f"({port_error})",
        "request_builder",
    )

    if params is not None:
        _require_scalar_fields(params, "query parameter")

    normalized_base = base_url.strip().rstrip("/") + "/"
    joined = urljoin(normalized_base, path.lstrip("/")) if path else base_url.strip()

    if not params:
        return joined

    parts = urlsplit(joined)
    existing_params = parse_qsl(parts.query, keep_blank_values=True)
    new_params = [(k, str(v)) for k, v in params.items() if v is not None]
    merged_query = urlencode(existing_params + new_params)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, merged_query, parts.fragment))


def _build_headers(
    headers: dict[str, str] | None = None,
    default_content_type: str | None = None,
) -> dict[str, str]:
    """Copy caller headers and apply a default Content-Type if none was specified."""
    result: dict[str, str] = {}
    seen_names: set[str] = set()
    if headers:
        for key, value in headers.items():
            require(
                isinstance(key, str) and bool(key) and _HEADER_NAME_RE.fullmatch(key) is not None,
                "Header name must be a valid HTTP token; current implementation does not support "
                "empty names, whitespace, or separators in header names",
                "request_builder",
            )
            normalized_key = key.lower()
            require(
                normalized_key not in seen_names,
                f"Duplicate header name {key!r}; current implementation does not support "
                "repeated header names",
                "request_builder",
            )
            seen_names.add(normalized_key)
            require(
                isinstance(value, str),
                f"Header value for {key!r} must be a string",
                "request_builder",
            )
            require(
                all(
                    char == "\t"
                    or 0x20 <= ord(char) <= 0x7E
                    or 0x80 <= ord(char) <= 0xFF
                    for char in value
                ),
                f"Header value for {key!r} contains characters unsupported by the current "
                "implementation (control characters or code points above U+00FF)",
                "request_builder",
            )
            result[key] = value

    if default_content_type:
        has_content_type = any(k.lower() == "content-type" for k in result)
        if not has_content_type:
            result["Content-Type"] = default_content_type

    return result


def _require_scalar_fields(fields: dict[str, Any], description: str) -> None:
    for key, value in fields.items():
        require(
            isinstance(key, str) and bool(key.strip()),
            f"{description.capitalize()} names must be non-empty strings; current implementation "
            "does not support other key types or empty names",
            "request_builder",
        )
        if value is None:
            continue
        require(
            isinstance(value, (str, int, float)) and not isinstance(value, bool),
            f"{description.capitalize()} value for {key!r} must be a string, integer, or float; "
            f"current implementation does not support {type(value).__name__} values",
            "request_builder",
        )


def _build_body(
    form_data: dict[str, Any] | None = None,
    json_data: Any = _JSON_DATA_UNSET,
) -> tuple[bytes | None, str | None]:
    """Encode either form-urlencoded or JSON payload bytes alongside its Content-Type."""
    require(
        not (form_data is not None and json_data is not _JSON_DATA_UNSET),
        "Specify either form_data or json_data, not both; current implementation does not "
        "support combining form and JSON bodies",
        "request_builder",
    )

    if form_data is not None:
        _require_scalar_fields(form_data, "form field")
        encoded = urlencode(
            {key: str(value) for key, value in form_data.items() if value is not None}
        )
        return encoded.encode("utf-8"), "application/x-www-form-urlencoded"

    if json_data is not _JSON_DATA_UNSET:
        encoded = json.dumps(json_data, separators=(",", ":"))
        return encoded.encode("utf-8"), "application/json"

    return None, None


def build_request(
    base_url: str,
    path: str = "",
    method: str = "GET",
    params: dict[str, Any] | None = None,
    form_data: dict[str, Any] | None = None,
    json_data: Any = _JSON_DATA_UNSET,
    headers: dict[str, str] | None = None,
) -> HttpRequest:
    """Assemble and validate a complete HttpRequest from component inputs."""
    log = get_logger("request_builder")
    normalized_method = method.strip().upper()
    require(
        normalized_method in HttpMethod,
        f"Unsupported HTTP method: {method}",
        "request_builder",
    )
    http_method = HttpMethod(normalized_method)
    log.debug(f"Starting request construction (method={http_method.value})")

    url = _build_url(base_url=base_url, path=path, params=params)
    parsed_url = urlsplit(url)
    query_keys = sorted({key for key, _ in parse_qsl(parsed_url.query, keep_blank_values=True)})
    log.debug(
        f"Built request URL (scheme={parsed_url.scheme!r}, host={parsed_url.hostname!r}, "
        f"path={parsed_url.path!r}, query_keys={query_keys})"
    )

    body_bytes, default_ct = _build_body(form_data=form_data, json_data=json_data)
    final_headers = _build_headers(headers=headers, default_content_type=default_ct)
    body_kind = (
        "form"
        if form_data is not None
        else "JSON"
        if json_data is not _JSON_DATA_UNSET
        else "none"
    )
    content_type = next(
        (value for name, value in final_headers.items() if name.lower() == "content-type"),
        None,
    )
    log.debug(
        f"Built request body (kind={body_kind!r}, content_type={content_type!r}, "
        f"bytes={len(body_bytes) if body_bytes is not None else 0})"
    )
    log.debug(f"Built request headers (names={sorted(final_headers)!r})")

    request = HttpRequest(
        method=http_method,
        url=url,
        headers=final_headers,
        body=body_bytes,
    )
    log.debug(f"Completed request construction (method={request.method.value})")
    return request