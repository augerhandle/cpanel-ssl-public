"""SSL certificate operations for cPanel."""

from datetime import datetime, timezone
from typing import Any

from lib.cpanel_utils import _coerce_int, _normalize_zone
from lib.logging_utils import get_logger
from lib.ssl_bundle import SslBundle, _dns_name_covers
from lib.uapi import CpanelApiError, UapiTransport
from lib.validation import require


def _format_epoch_utc(timestamp: int | None) -> str | None:
    """Convert a Unix epoch timestamp into a readable UTC string."""
    if timestamp is None:
        return None
    try:
        dt = datetime.fromtimestamp(timestamp, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return None


def _parse_installed_host_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Normalize a single virtual host entry from SSL/installed_hosts."""
    servername = str(entry.get("servername", "")).strip().rstrip(".").lower()
    cert = entry.get("certificate") if isinstance(entry.get("certificate"), dict) else {}

    seen_domains: list[str] = []
    for raw_list in (entry.get("domains"), cert.get("domains")):
        if not isinstance(raw_list, list):
            continue
        for item in raw_list:
            cleaned = str(item).strip().rstrip(".").lower()
            if cleaned and cleaned not in seen_domains:
                seen_domains.append(cleaned)

    if servername and servername not in seen_domains:
        seen_domains.insert(0, servername)

    not_before = _coerce_int(cert.get("not_before"))
    not_after = _coerce_int(cert.get("not_after"))
    self_signed_raw = _coerce_int(cert.get("is_self_signed"))

    issuer = str(
        cert.get("issuer_organizationName")
        or cert.get("issuer_commonName")
        or cert.get("issuer_text")
        or ""
    ).strip()

    return {
        "servername": servername,
        "domains": seen_domains,
        "certificate_id": str(cert.get("id", "")).strip(),
        "common_name": str(cert.get("subject_commonName", "")).strip(),
        "issuer": issuer,
        "issuer_common_name": str(cert.get("issuer_commonName", "")).strip(),
        "not_before": not_before,
        "not_before_utc": _format_epoch_utc(not_before),
        "not_after": not_after,
        "not_after_utc": _format_epoch_utc(not_after),
        "is_self_signed": bool(self_signed_raw),
        "raw": entry,
    }


class CpanelSslService:
    """Read installed SSL hosts and install validated bundles via shared UAPI transport."""

    def __init__(self, uapi: UapiTransport) -> None:
        self._uapi = uapi

    def list_installed_ssl(self) -> list[dict[str, Any]]:
        """Return all SSL-enabled virtual hosts and active certificate metadata on the account."""
        log = get_logger("cpanel_api")
        log.debug("Querying installed SSL hosts via SSL/installed_hosts")

        data = self._uapi.call("SSL", "installed_hosts", method="GET")
        if not isinstance(data, list):
            raise CpanelApiError(
                "Unexpected SSL/installed_hosts payload: expected list of virtual hosts",
                module="SSL",
                func="installed_hosts",
            )

        hosts: list[dict[str, Any]] = []
        for entry in data:
            if not isinstance(entry, dict):
                continue
            parsed = _parse_installed_host_entry(entry)
            log.debug(
                f"Parsed SSL host servername={parsed['servername']!r} "
                f"domains={parsed['domains']} issuer={parsed['issuer']!r} "
                f"not_after={parsed['not_after_utc']!r} cert_id={parsed['certificate_id']!r}"
            )
            hosts.append(parsed)

        log.debug(f"Found {len(hosts)} installed SSL virtual host(s)")
        return hosts

    def get_installed_ssl(
        self,
        domain: str,
        include_san_matches: bool = True,
    ) -> list[dict[str, Any]]:
        """Find installed SSL virtual host(s) matching a domain (exact servername first, then SANs)."""
        log = get_logger("cpanel_api")
        target = _normalize_zone(domain)
        log.debug(
            f"Looking up installed SSL certificate for domain={target!r} "
            f"(include_san_matches={include_san_matches})"
        )

        exact_matches: list[dict[str, Any]] = []
        san_matches: list[dict[str, Any]] = []

        for host in self.list_installed_ssl():
            if host["servername"] == target:
                log.debug(f"Matched exact SSL virtual host servername={host['servername']!r}")
                exact_matches.append(host)
            elif include_san_matches and target in host["domains"]:
                log.debug(
                    f"Matched SAN {target!r} on SSL virtual host servername={host['servername']!r}"
                )
                san_matches.append(host)
            else:
                log.debug(
                    f"Skipping SSL virtual host servername={host['servername']!r} "
                    f"(domains={host['domains']})"
                )

        combined = [*exact_matches, *san_matches]
        log.debug(f"Matched {len(combined)} SSL host entry/entries for domain={target!r}")
        return combined

    def install_ssl_certificate(
        self,
        domain: str,
        bundle: SslBundle,
    ) -> dict[str, Any]:
        """Install a validated SslBundle onto a cPanel virtual host via SSL/install_ssl."""
        log = get_logger("cpanel_api")
        clean_domain = _normalize_zone(domain)
        require(isinstance(bundle, SslBundle), "bundle must be a validated SslBundle instance", "cpanel_api")
        require(bool(bundle.cert and bundle.cert.strip()), "SslBundle.cert must not be empty", "cpanel_api")
        require(bool(bundle.key and bundle.key.strip()), "SslBundle.key must not be empty", "cpanel_api")
        require(
            any(_dns_name_covers(clean_domain, name) for name in bundle.dns_names),
            f"Certificate SANs do not cover requested domain '{clean_domain}'",
            "cpanel_api",
        )

        form_data: dict[str, Any] = {
            "domain": clean_domain,
            "cert": bundle.cert,
            "key": bundle.key,
        }
        if bundle.cabundle:
            form_data["cabundle"] = bundle.cabundle

        log.debug(
            f"Installing SSL certificate for domain={clean_domain!r} "
            f"(chain_certs={bundle.chain_count}, key_type={bundle.key_type!r}, "
            f"include_cabundle={bool(bundle.cabundle)}, key='[REDACTED]')"
        )

        data = self._uapi.call("SSL", "install_ssl", method="POST", form_data=form_data)
        cert_id = str(data.get("cert_id") or "").strip() if isinstance(data, dict) else ""
        log.info(
            f"Installed SSL certificate for '{clean_domain}' "
            f"(cert_id={cert_id or 'unknown'})"
        )

        return {
            "domain": clean_domain,
            "installed": True,
            "certificate_id": cert_id,
            "raw_data": data,
        }
