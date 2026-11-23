"""Shared cPanel UAPI transport and response handling."""

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from lib.http_client import send_request
from lib.logging_utils import get_logger
from lib.pem_secrets import redact_pem_secrets
from lib.request_builder import build_request
from lib.validation import require


class CpanelApiError(Exception):
    """Raised when cPanel UAPI returns status=0 or a malformed UAPI envelope."""

    def __init__(
        self,
        message: str,
        module: str = "",
        func: str = "",
        errors: list[str] | None = None,
        messages: list[str] | None = None,
        raw_response: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.module = module
        self.func = func
        self.errors = errors or []
        self.messages = messages or []
        self.raw_response = raw_response


@dataclass(frozen=True)
class CpanelCredentials:
    """In-memory cPanel UAPI connection details (token excluded from repr)."""

    base_url: str
    username: str
    api_token: str = field(repr=False)

    @property
    def auth_header(self) -> str:
        return f"cpanel {self.username}:{self.api_token}"


def _normalize_base_url(host: str, port: int = 2083) -> str:
    """Normalize a host to an HTTPS base URL, rejecting explicit non-HTTPS schemes."""
    require(bool(host and host.strip()), "cPanel host must not be empty", "cpanel_api")
    require(1 <= port <= 65535, f"Invalid port: {port}", "cpanel_api")

    raw = host.strip().rstrip("/")
    if "://" not in raw:
        raw = f"https://{raw}"

    parsed = urlsplit(raw)
    require(
        parsed.scheme == "https",
        f"cPanel URL must use https (got {parsed.scheme!r})",
        "cpanel_api",
    )
    require(bool(parsed.hostname), f"cPanel host is missing a hostname: {host}", "cpanel_api")

    effective_port = parsed.port if parsed.port is not None else port
    return f"{parsed.scheme}://{parsed.hostname}:{effective_port}"


def _coerce_str_list(value: Any) -> list[str]:
    """Normalize cPanel's nullable string/list fields into a list of strings."""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if item is not None]
    return [str(value)]


def parse_uapi_response(payload: Any, module: str, func: str) -> Any:
    """Validate a cPanel UAPI JSON envelope and return its `data` payload."""
    log = get_logger("cpanel_api")

    if not isinstance(payload, dict):
        msg = f"Unexpected UAPI response type for {module}/{func}: expected JSON object"
        log.error(msg)
        raise CpanelApiError(msg, module=module, func=func)

    if isinstance(payload.get("result"), dict):
        result = payload["result"]
    elif "status" in payload:
        result = payload
    else:
        msg = f"Malformed UAPI envelope for {module}/{func}: missing 'result' object"
        log.error(msg)
        raise CpanelApiError(msg, module=module, func=func, raw_response=payload)

    errors = _coerce_str_list(result.get("errors"))
    messages = _coerce_str_list(result.get("messages"))
    warnings = _coerce_str_list(result.get("warnings"))

    for warning in warnings:
        log.warning(f"UAPI {module}/{func} warning: {redact_pem_secrets(warning)}")
    for note in messages:
        log.info(f"UAPI {module}/{func} message: {redact_pem_secrets(note)}")

    status = result.get("status")
    if status not in (1, "1", True):
        scrubbed_errors = [redact_pem_secrets(err) for err in errors]
        detail = "; ".join(scrubbed_errors) if scrubbed_errors else f"status={status!r}"
        msg = f"cPanel UAPI {module}/{func} failed: {detail}"
        log.error(msg)
        raise CpanelApiError(
            msg,
            module=module,
            func=func,
            errors=scrubbed_errors,
            messages=[redact_pem_secrets(message) for message in messages],
            raw_response=payload,
        )

    return result.get("data")


class UapiTransport:
    """Authenticated UAPI request path shared by cPanel resource services."""

    def __init__(
        self,
        host: str,
        username: str,
        api_token: str,
        port: int = 2083,
        timeout: int = 30,
    ) -> None:
        require(bool(username and username.strip()), "cPanel username must not be empty", "cpanel_api")
        require(bool(api_token and api_token.strip()), "cPanel api_token must not be empty", "cpanel_api")
        require(
            isinstance(timeout, int) and not isinstance(timeout, bool) and timeout > 0,
            "timeout must be a positive integer number of seconds; current implementation does not "
            f"support zero, negative, fractional, or non-integer values (got {timeout!r})",
            "cpanel_api",
        )

        self.credentials = CpanelCredentials(
            base_url=_normalize_base_url(host, port=port),
            username=username.strip(),
            api_token=api_token.strip(),
        )
        self.timeout = timeout

    def call(
        self,
        module: str,
        func: str,
        method: str = "GET",
        params: dict[str, Any] | None = None,
        form_data: dict[str, Any] | None = None,
    ) -> Any:
        """Execute a cPanel UAPI request and validate its response envelope."""
        require(bool(module and module.strip()), "UAPI module must not be empty", "cpanel_api")
        require(bool(func and func.strip()), "UAPI function must not be empty", "cpanel_api")

        clean_module = module.strip().strip("/")
        clean_func = func.strip().strip("/")
        path = f"/execute/{clean_module}/{clean_func}"

        log = get_logger("cpanel_api")
        log.debug(
            f"Calling UAPI {method.upper()} {path} "
            f"(param_keys={sorted(params.keys()) if params else []}, "
            f"form_keys={sorted(form_data.keys()) if form_data else []})"
        )

        http_request = build_request(
            base_url=self.credentials.base_url,
            path=path,
            method=method,
            params=params,
            form_data=form_data,
            headers={"Authorization": self.credentials.auth_header},
        )
        response = send_request(http_request, timeout=self.timeout)
        return parse_uapi_response(response.json(), module=clean_module, func=clean_func)
