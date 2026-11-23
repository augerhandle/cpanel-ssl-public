"""DNS zone and TXT-record operations for cPanel."""

import base64
import binascii
import json
import os
import random
import re
import tempfile
import time
from contextlib import contextmanager
from typing import Any, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

from lib.cpanel_utils import _coerce_int, _normalize_zone
from lib.logging_utils import get_logger
from lib.uapi import CpanelApiError, UapiTransport
from lib.validation import require


def _normalize_record_dname(name: str, zone: str) -> str:
    """Normalize a record name for cPanel mass_edit_zone without double-appending the zone."""
    require(bool(name and name.strip()), "DNS record name must not be empty", "cpanel_api")
    clean_zone = _normalize_zone(zone)
    raw = name.strip()

    if raw == "@":
        return f"{clean_zone}."

    bare = raw.rstrip(".")
    require(bool(bare), "DNS record name must not be just a dot", "cpanel_api")

    if bare.lower() == clean_zone:
        return f"{clean_zone}."
    if bare.lower().endswith(f".{clean_zone}"):
        return f"{bare}."
    return bare


def _canonical_fqdn(name: str, zone: str) -> str:
    """Convert any relative name, '@', or dotted FQDN into a lowercase FQDN without trailing dot."""
    require(bool(name and name.strip()), "DNS record name must not be empty", "cpanel_api")
    clean_zone = _normalize_zone(zone)
    raw = name.strip()

    if raw == "@":
        return clean_zone

    bare = raw.rstrip(".").lower()
    require(bool(bare), "DNS record name must not be just a dot", "cpanel_api")

    if bare == clean_zone or bare.endswith(f".{clean_zone}"):
        return bare
    return f"{bare}.{clean_zone}"


def _decode_b64_text(encoded: str, field_name: str, zone: str) -> str:
    """Decode a base64-encoded UTF-8 string from cPanel DNS/parse_zone."""
    try:
        return base64.b64decode(encoded).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise CpanelApiError(
            f"Failed to decode base64 {field_name} in zone {zone}: {exc}",
            module="DNS",
            func="parse_zone",
        ) from exc


def _extract_soa_serial(zone_records: Any, zone: str) -> str:
    """Extract the SOA serial number from a DNS/parse_zone data list."""
    if not isinstance(zone_records, list):
        raise CpanelApiError(
            f"Unexpected DNS/parse_zone payload for {zone}: expected list of records",
            module="DNS",
            func="parse_zone",
        )

    for entry in zone_records:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("record_type", "")).upper() != "SOA":
            continue

        data_b64 = entry.get("data_b64")
        if isinstance(data_b64, list) and len(data_b64) >= 3:
            serial = _decode_b64_text(str(data_b64[2]), "SOA serial", zone).strip()
            if serial:
                return serial

        plain_data = entry.get("data")
        if isinstance(plain_data, list) and len(plain_data) >= 3:
            serial = str(plain_data[2]).strip()
            if serial:
                return serial

    raise CpanelApiError(
        f"No SOA record found in parsed DNS zone for {zone}",
        module="DNS",
        func="parse_zone",
    )


def _parse_txt_entry(entry: dict[str, Any], zone: str) -> dict[str, Any]:
    """Decode a single TXT record dict from DNS/parse_zone into normalized metadata."""
    raw_index = entry.get("line_index")
    if raw_index is None or isinstance(raw_index, bool):
        raise CpanelApiError(
            f"TXT record in zone {zone} is missing 'line_index'",
            module="DNS",
            func="parse_zone",
        )
    try:
        line_index = int(raw_index)
    except (TypeError, ValueError) as exc:
        raise CpanelApiError(
            f"Invalid line_index {raw_index!r} for TXT record in zone {zone}",
            module="DNS",
            func="parse_zone",
        ) from exc

    if isinstance(entry.get("dname_b64"), str) and entry["dname_b64"]:
        raw_dname = _decode_b64_text(entry["dname_b64"], "dname_b64", zone).strip()
    elif isinstance(entry.get("dname"), str) and entry["dname"].strip():
        raw_dname = entry["dname"].strip()
    else:
        raise CpanelApiError(
            f"TXT record at line_index={line_index} in zone {zone} is missing dname",
            module="DNS",
            func="parse_zone",
        )

    chunks: list[str] = []
    if isinstance(entry.get("data_b64"), list):
        chunks = [
            _decode_b64_text(str(chunk), f"data_b64[{idx}]", zone)
            for idx, chunk in enumerate(entry["data_b64"])
        ]
    elif isinstance(entry.get("data"), list):
        chunks = [str(chunk) for chunk in entry["data"]]

    ttl = _coerce_int(entry.get("ttl"))

    return {
        "line_index": line_index,
        "dname": raw_dname,
        "fqdn": _canonical_fqdn(raw_dname, zone),
        "ttl": ttl,
        "value": "".join(chunks),
        "chunks": chunks,
    }


def _is_serial_conflict_error(exc: CpanelApiError) -> bool:
    """Return True if a DNS/mass_edit_zone error indicates a stale SOA serial number."""
    if exc.module != "DNS" or exc.func != "mass_edit_zone":
        return False
    combined = " ".join([str(exc), *exc.errors]).lower()
    return "serial" in combined


@contextmanager
def _zone_lock(zone: str, lock_dir: str | None = None) -> Iterator[None]:
    """Acquire an exclusive per-zone advisory file lock to serialize concurrent zone edits."""
    if fcntl is None:  # pragma: no cover
        yield
        return

    log = get_logger("cpanel_api")
    safe_zone = re.sub(r"[^a-zA-Z0-9._-]", "_", _normalize_zone(zone))
    base_dir = lock_dir or tempfile.gettempdir()
    lock_path = os.path.join(base_dir, f"cpanel-dns-{safe_zone}.lock")

    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        log.debug(f"Acquiring zone lock: {lock_path}")
        fcntl.flock(fd, fcntl.LOCK_EX)
        log.debug(f"Acquired zone lock: {lock_path}")
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
            log.debug(f"Released zone lock: {lock_path}")
        finally:
            os.close(fd)


class CpanelDnsService:
    """Read and safely mutate DNS TXT records through a shared UAPI transport."""

    def __init__(self, uapi: UapiTransport, lock_dir: str | None = None) -> None:
        self._uapi = uapi
        self.lock_dir = lock_dir

    def get_zone_serial(self, zone: str) -> str:
        """Fetch and decode the current SOA serial number for a DNS zone."""
        clean_zone = _normalize_zone(zone)
        records = self._uapi.call("DNS", "parse_zone", method="GET", params={"zone": clean_zone})
        serial = _extract_soa_serial(records, zone=clean_zone)
        get_logger("cpanel_api").debug(f"Zone '{clean_zone}' current SOA serial: {serial}")
        return serial

    def _parse_zone_state(self, zone: str) -> tuple[str, list[dict[str, Any]]]:
        """Fetch and decode both the SOA serial and all TXT records from a single parse_zone call."""
        log = get_logger("cpanel_api")
        clean_zone = _normalize_zone(zone)
        records = self._uapi.call("DNS", "parse_zone", method="GET", params={"zone": clean_zone})
        serial = _extract_soa_serial(records, zone=clean_zone)

        log.debug(f"Zone '{clean_zone}' returned {len(records)} total zone entries (serial={serial})")
        txt_records: list[dict[str, Any]] = []
        for entry in records:
            if not isinstance(entry, dict):
                continue
            if str(entry.get("record_type", "")).upper() != "TXT":
                continue
            parsed = _parse_txt_entry(entry, zone=clean_zone)
            log.debug(
                f"Parsed TXT line_index={parsed['line_index']} dname={parsed['dname']!r} "
                f"fqdn={parsed['fqdn']!r} ttl={parsed['ttl']} "
                f"value_length={len(parsed['value'])}"
            )
            txt_records.append(parsed)

        return serial, txt_records

    def list_txt_records(self, zone: str) -> list[dict[str, Any]]:
        """Return all decoded TXT records (with line_index) in a cPanel DNS zone."""
        log = get_logger("cpanel_api")
        clean_zone = _normalize_zone(zone)
        log.debug(f"Listing TXT records in zone '{clean_zone}'")
        _, txt_records = self._parse_zone_state(clean_zone)
        log.debug(f"Found {len(txt_records)} TXT record(s) in zone '{clean_zone}'")
        return txt_records

    def find_txt_records(
        self,
        zone: str,
        name: str,
        value: str | None = None,
    ) -> list[dict[str, Any]]:
        """Find TXT records in a zone matching a record name and optional exact value."""
        log = get_logger("cpanel_api")
        clean_zone = _normalize_zone(zone)
        target_fqdn = _canonical_fqdn(name, clean_zone)
        log.debug(
            f"Searching zone '{clean_zone}' for TXT records matching "
            f"name={name!r} (target_fqdn={target_fqdn!r}, "
            f"has_value_filter={value is not None})"
        )

        matches: list[dict[str, Any]] = []
        for record in self.list_txt_records(clean_zone):
            if record["fqdn"] != target_fqdn:
                log.debug(
                    f"Skipping TXT line_index={record['line_index']}: "
                    f"fqdn {record['fqdn']!r} != {target_fqdn!r}"
                )
                continue
            if value is not None and record["value"] != value:
                log.debug(
                    f"Skipping TXT line_index={record['line_index']}: value filter mismatch"
                )
                continue

            log.debug(f"Matched TXT line_index={record['line_index']} for {target_fqdn!r}")
            matches.append(record)

        log.debug(
            f"Matched {len(matches)} TXT record(s) for {target_fqdn!r} in zone '{clean_zone}'"
        )
        return matches

    def add_txt_record(
        self,
        zone: str,
        name: str,
        value: str,
        ttl: int = 300,
        max_retries: int = 4,
        retry_delay: float = 0.15,
    ) -> dict[str, Any]:
        """Add a single DNS TXT record to a cPanel DNS zone with zone locking and serial retries."""
        log = get_logger("cpanel_api")
        clean_zone = _normalize_zone(zone)
        dname = _normalize_record_dname(name, clean_zone)
        require(bool(value and value.strip()), "TXT record value must not be empty", "cpanel_api")
        require(ttl > 0, f"TTL must be positive (got {ttl})", "cpanel_api")
        require(max_retries >= 1, f"max_retries must be >= 1 (got {max_retries})", "cpanel_api")
        require(retry_delay >= 0, f"retry_delay must be >= 0 (got {retry_delay})", "cpanel_api")

        add_payload = {
            "dname": dname,
            "ttl": int(ttl),
            "record_type": "TXT",
            "data": [value],
        }

        with _zone_lock(clean_zone, lock_dir=self.lock_dir):
            for attempt in range(1, max_retries + 1):
                serial = self.get_zone_serial(clean_zone)
                try:
                    data = self._uapi.call(
                        "DNS",
                        "mass_edit_zone",
                        method="POST",
                        form_data={
                            "zone": clean_zone,
                            "serial": serial,
                            "add": json.dumps(add_payload),
                        },
                    )
                except CpanelApiError as exc:
                    if _is_serial_conflict_error(exc) and attempt < max_retries:
                        wait_s = retry_delay * attempt + random.uniform(0.0, retry_delay * 0.25)
                        log.warning(
                            f"Serial conflict adding TXT '{dname}' in '{clean_zone}' "
                            f"(attempt {attempt}/{max_retries}, serial={serial}); "
                            f"retrying in {wait_s:.3f}s"
                        )
                        if wait_s > 0:
                            time.sleep(wait_s)
                        continue
                    raise

                new_serial = (
                    str(data["new_serial"])
                    if isinstance(data, dict) and data.get("new_serial") is not None
                    else None
                )
                log.info(
                    f"Added TXT record '{dname}' in zone '{clean_zone}' "
                    f"(TTL={ttl}, serial {serial} -> {new_serial})"
                )
                return {
                    "zone": clean_zone,
                    "dname": dname,
                    "ttl": int(ttl),
                    "value": value,
                    "previous_serial": serial,
                    "new_serial": new_serial,
                    "raw_data": data,
                }

        raise CpanelApiError(  # pragma: no cover
            f"Failed to add TXT record '{dname}' in zone '{clean_zone}' after {max_retries} attempts",
            module="DNS",
            func="mass_edit_zone",
        )

    def remove_txt_record(
        self,
        zone: str,
        name: str,
        value: str | None = None,
        max_retries: int = 4,
        retry_delay: float = 0.15,
    ) -> dict[str, Any]:
        """Remove matching TXT record(s) from a DNS zone safely with serial-conflict retries."""
        log = get_logger("cpanel_api")
        clean_zone = _normalize_zone(zone)
        target_fqdn = _canonical_fqdn(name, clean_zone)
        require(max_retries >= 1, f"max_retries must be >= 1 (got {max_retries})", "cpanel_api")
        require(retry_delay >= 0, f"retry_delay must be >= 0 (got {retry_delay})", "cpanel_api")

        removed: list[dict[str, Any]] = []

        with _zone_lock(clean_zone, lock_dir=self.lock_dir):
            attempt = 0
            while True:
                serial, all_txt = self._parse_zone_state(clean_zone)
                matches = [
                    record
                    for record in all_txt
                    if record["fqdn"] == target_fqdn and (value is None or record["value"] == value)
                ]

                if not matches:
                    if not removed:
                        log.info(
                            f"No matching TXT record found for '{target_fqdn}' in zone '{clean_zone}' "
                            f"(has_value_filter={value is not None}); nothing to remove"
                        )
                    break

                target = matches[0]
                log.debug(
                    f"Attempting removal of TXT line_index={target['line_index']} "
                    f"({target['fqdn']!r}, value_length={len(target['value'])}) "
                    f"with serial={serial}"
                )

                try:
                    data = self._uapi.call(
                        "DNS",
                        "mass_edit_zone",
                        method="POST",
                        form_data={
                            "zone": clean_zone,
                            "serial": serial,
                            "remove": target["line_index"],
                        },
                    )
                except CpanelApiError as exc:
                    attempt += 1
                    if _is_serial_conflict_error(exc) and attempt < max_retries:
                        wait_s = retry_delay * attempt + random.uniform(0.0, retry_delay * 0.25)
                        log.warning(
                            f"Serial conflict removing TXT '{target_fqdn}' in '{clean_zone}' "
                            f"(attempt {attempt}/{max_retries}, stale serial={serial}, "
                            f"stale line_index={target['line_index']}); re-reading zone in {wait_s:.3f}s"
                        )
                        if wait_s > 0:
                            time.sleep(wait_s)
                        continue
                    raise

                new_serial = (
                    str(data["new_serial"])
                    if isinstance(data, dict) and data.get("new_serial") is not None
                    else None
                )
                log.info(
                    f"Removed TXT record '{target['fqdn']}' (line_index={target['line_index']}) "
                    f"from zone '{clean_zone}' (serial {serial} -> {new_serial})"
                )
                removed.append(
                    {
                        "line_index": target["line_index"],
                        "dname": target["dname"],
                        "fqdn": target["fqdn"],
                        "value": target["value"],
                        "previous_serial": serial,
                        "new_serial": new_serial,
                    }
                )

                if len(matches) == 1:
                    break

                attempt = 0

        return {
            "zone": clean_zone,
            "fqdn": target_fqdn,
            "removed_count": len(removed),
            "removed": removed,
        }
