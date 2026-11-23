"""Domain-related cPanel UAPI operations."""

from typing import Any

from lib.uapi import CpanelApiError, UapiTransport


class CpanelDomainService:
    """Domain operations backed by the shared cPanel UAPI transport."""

    def __init__(self, uapi: UapiTransport) -> None:
        self._uapi = uapi

    def list_domains(self) -> dict[str, Any]:
        """Return the account's main, addon, sub, and parked domains."""
        data = self._uapi.call("DomainInfo", "list_domains", method="GET")
        if not isinstance(data, dict):
            raise CpanelApiError(
                "Unexpected DomainInfo/list_domains payload: expected dict",
                module="DomainInfo",
                func="list_domains",
            )
        return {
            **data,
            "main_domain": data.get("main_domain", ""),
            "addon_domains": list(data.get("addon_domains") or []),
            "sub_domains": list(data.get("sub_domains") or []),
            "parked_domains": list(data.get("parked_domains") or []),
        }
