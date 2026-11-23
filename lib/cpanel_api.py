import os
from typing import Any

from lib.cpanel_domains import CpanelDomainService
from lib.cpanel_dns import CpanelDnsService
from lib.cpanel_ssl import CpanelSslService
from lib.ssl_bundle import SslBundle
from lib.uapi import CpanelApiError, CpanelCredentials, UapiTransport, parse_uapi_response
from lib.validation import require


class CpanelClient:
    """Zero-dependency client for cPanel UAPI over HTTPS with integer-second timeouts."""

    def __init__(
        self,
        host: str,
        username: str,
        api_token: str,
        port: int = 2083,
        timeout: int = 30,
        lock_dir: str | None = None,
    ) -> None:
        self._uapi = UapiTransport(
            host=host,
            username=username,
            api_token=api_token,
            port=port,
            timeout=timeout,
        )
        self._domain_service = CpanelDomainService(self._uapi)
        self._dns_service = CpanelDnsService(self._uapi, lock_dir=lock_dir)
        self._ssl_service = CpanelSslService(self._uapi)

    @property
    def credentials(self) -> CpanelCredentials:
        return self._uapi.credentials

    @credentials.setter
    def credentials(self, value: CpanelCredentials) -> None:
        self._uapi.credentials = value

    @property
    def timeout(self) -> int:
        return self._uapi.timeout

    @timeout.setter
    def timeout(self, value: int) -> None:
        self._uapi.timeout = value

    @property
    def lock_dir(self) -> str | None:
        return self._dns_service.lock_dir

    @lock_dir.setter
    def lock_dir(self, value: str | None) -> None:
        self._dns_service.lock_dir = value

    @classmethod
    def from_env(
        cls,
        timeout: int = 30,
    ) -> "CpanelClient":
        """Construct a CpanelClient from CPANEL_HOST, CPANEL_USER, and CPANEL_TOKEN env vars."""
        host = os.environ.get("CPANEL_HOST", "")
        username = os.environ.get("CPANEL_USER", "")
        api_token = os.environ.get("CPANEL_TOKEN", "")
        port_raw = os.environ.get("CPANEL_PORT", "2083").strip()

        require(bool(host.strip()), "Missing required environment variable: CPANEL_HOST", "cpanel_api")
        require(bool(username.strip()), "Missing required environment variable: CPANEL_USER", "cpanel_api")
        require(bool(api_token.strip()), "Missing required environment variable: CPANEL_TOKEN", "cpanel_api")
        require(port_raw.isdigit(), f"CPANEL_PORT must be numeric (got {port_raw!r})", "cpanel_api")

        return cls(
            host=host,
            username=username,
            api_token=api_token,
            port=int(port_raw),
            timeout=timeout,
        )

    def call_uapi(
        self,
        module: str,
        func: str,
        method: str = "GET",
        params: dict[str, Any] | None = None,
        form_data: dict[str, Any] | None = None,
    ) -> Any:
        """Execute a cPanel UAPI /execute/<module>/<func> call and validate its envelope."""
        return self._uapi.call(
            module=module,
            func=func,
            method=method,
            params=params,
            form_data=form_data,
        )

    def list_domains(self) -> dict[str, Any]:
        """Read-only check returning the account's main, addon, sub, and parked domains."""
        return self._domain_service.list_domains()

    def list_installed_ssl(self) -> list[dict[str, Any]]:
        """Return all SSL-enabled virtual hosts and active certificate metadata on the account."""
        return self._ssl_service.list_installed_ssl()

    def get_installed_ssl(
        self,
        domain: str,
        include_san_matches: bool = True,
    ) -> list[dict[str, Any]]:
        """Find installed SSL virtual host(s) matching a domain (exact servername first, then SANs)."""
        return self._ssl_service.get_installed_ssl(
            domain=domain,
            include_san_matches=include_san_matches,
        )

    def install_ssl_certificate(
        self,
        domain: str,
        bundle: SslBundle,
    ) -> dict[str, Any]:
        """Install a validated SslBundle onto a cPanel virtual host via SSL/install_ssl."""
        return self._ssl_service.install_ssl_certificate(domain=domain, bundle=bundle)

    def get_zone_serial(self, zone: str) -> str:
        """Fetch and decode the current SOA serial number for a DNS zone."""
        return self._dns_service.get_zone_serial(zone)

    def list_txt_records(self, zone: str) -> list[dict[str, Any]]:
        """Return all decoded TXT records (with line_index) in a cPanel DNS zone."""
        return self._dns_service.list_txt_records(zone)

    def find_txt_records(
        self,
        zone: str,
        name: str,
        value: str | None = None,
    ) -> list[dict[str, Any]]:
        """Find TXT records in a zone matching a record name and optional exact value."""
        return self._dns_service.find_txt_records(zone=zone, name=name, value=value)

    def add_txt_record(
        self,
        zone: str,
        name: str,
        value: str,
        ttl: int = 300,
        max_retries: int = 4,
        retry_delay: float = 0.15,
    ) -> dict[str, Any]:
        """Add a single DNS TXT record to a cPanel DNS zone."""
        return self._dns_service.add_txt_record(
            zone=zone,
            name=name,
            value=value,
            ttl=ttl,
            max_retries=max_retries,
            retry_delay=retry_delay,
        )

    def remove_txt_record(
        self,
        zone: str,
        name: str,
        value: str | None = None,
        max_retries: int = 4,
        retry_delay: float = 0.15,
    ) -> dict[str, Any]:
        """Remove matching TXT record(s) from a cPanel DNS zone."""
        return self._dns_service.remove_txt_record(
            zone=zone,
            name=name,
            value=value,
            max_retries=max_retries,
            retry_delay=retry_delay,
        )
