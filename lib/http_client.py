"""Send HTTP requests and expose structured responses."""

import json
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from http.client import HTTPException
from types import MappingProxyType
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from lib.logging_utils import get_logger
from lib.request_builder import HttpRequest
from lib.validation import require


class HttpClientError(Exception):
    """Raised when an HTTP request fails due to network issues or a non-2xx status."""

    def __init__(
        self,
        message: str,
        status_code: int | None = None,
        response_body: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.response_body = response_body


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Mapping[str, str],
        newurl: str,
    ) -> None:
        return None


def _request_target_for_log(http_request: HttpRequest) -> str:
    parsed_url = urlsplit(http_request.url)
    query_keys = sorted({key for key, _ in parse_qsl(parsed_url.query, keep_blank_values=True)})
    return (
        f"host={parsed_url.hostname!r}, path={parsed_url.path!r}, "
        f"query_keys={query_keys}"
    )


@dataclass(frozen=True)
class HttpResponse:
    """Structured result from an HTTP call."""

    status_code: int
    body: str
    headers: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    def json(self) -> Any:
        """Parse the response body as JSON, logging and raising ValueError on failure."""
        try:
            return json.loads(self.body)
        except json.JSONDecodeError as exc:
            get_logger("http_client").error(
                f"Failed to decode JSON response (HTTP {self.status_code}): {exc}"
            )
            raise ValueError(f"Invalid JSON response (HTTP {self.status_code}): {exc}") from exc


def send_request(
    http_request: HttpRequest,
    timeout: int = 30,
) -> HttpResponse:
    """Execute an HttpRequest over HTTP/HTTPS with a positive integer timeout in seconds."""
    require(
        isinstance(timeout, int) and not isinstance(timeout, bool) and timeout > 0,
        "timeout must be a positive integer number of seconds; current implementation does not "
        f"support zero, negative, fractional, or non-integer values (got {timeout!r})",
        "http_client",
    )
    log = get_logger("http_client")
    request_target = _request_target_for_log(http_request)
    log.info(f"Sending HTTP request (method={http_request.method.value}, {request_target})")

    urllib_req = Request(
        url=http_request.url,
        data=http_request.body,
        headers=dict(http_request.headers),
        method=http_request.method,
    )

    started_at = time.monotonic()
    try:
        with build_opener(_NoRedirectHandler()).open(urllib_req, timeout=timeout) as resp:
            status_code = int(resp.status)
            resp_headers = dict(resp.headers.items())
            body_text = resp.read().decode("utf-8", errors="replace")
            duration_ms = (time.monotonic() - started_at) * 1000
            log.debug(
                f"Received HTTP {status_code} ({len(body_text)} chars, "
                f"duration_ms={duration_ms:.1f})"
            )
            return HttpResponse(status_code=status_code, body=body_text, headers=resp_headers)
    except HTTPError as exc:
        try:
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except (HTTPException, OSError) as read_exc:
                duration_ms = (time.monotonic() - started_at) * 1000
                msg = (
                    f"Failed reading HTTP {exc.code} {exc.reason} response for "
                    f"method={http_request.method.value} ({request_target}): {read_exc}"
                )
                log.error(f"{msg} (duration_ms={duration_ms:.1f})")
                raise HttpClientError(msg, status_code=exc.code) from read_exc
        finally:
            exc.close()
        duration_ms = (time.monotonic() - started_at) * 1000
        if 300 <= exc.code < 400:
            msg = (
                f"HTTP redirect refused (HTTP {exc.code} {exc.reason}); automatic redirects "
                f"are disabled for method={http_request.method.value} ({request_target})"
            )
        else:
            msg = (
                f"HTTP {exc.code} {exc.reason} for method={http_request.method.value} "
                f"({request_target})"
            )
        log.error(
            f"{msg} (duration_ms={duration_ms:.1f}, "
            f"response body omitted, {len(err_body)} characters)"
        )
        raise HttpClientError(msg, status_code=exc.code, response_body=err_body) from exc
    except URLError as exc:
        duration_ms = (time.monotonic() - started_at) * 1000
        msg = (
            f"Network error calling method={http_request.method.value} "
            f"({request_target}): {exc.reason}"
        )
        log.error(f"{msg} (duration_ms={duration_ms:.1f})")
        raise HttpClientError(msg) from exc

    except (HTTPException, OSError) as exc:
        duration_ms = (time.monotonic() - started_at) * 1000
        msg = (
            f"Network error calling method={http_request.method.value} "
            f"({request_target}): {exc}"
        )
        log.error(f"{msg} (duration_ms={duration_ms:.1f})")
        raise HttpClientError(msg) from exc