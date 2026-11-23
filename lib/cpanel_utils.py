"""Small helpers shared by cPanel resource services."""

from typing import Any

from lib.validation import require


def _normalize_zone(zone: str) -> str:
    """Normalize a DNS zone or domain name (lowercase, no leading/trailing whitespace or dot)."""
    require(bool(zone and zone.strip()), "DNS zone must not be empty", "cpanel_api")
    cleaned = zone.strip().rstrip(".").lower()
    require(bool(cleaned), "DNS zone must not be just a dot", "cpanel_api")
    return cleaned


def _coerce_int(value: Any) -> int | None:
    """Safely coerce an integer or numeric string to int, returning None if absent/invalid."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    raw = str(value).strip()
    if raw.lstrip("-").isdigit():
        return int(raw)
    return None
