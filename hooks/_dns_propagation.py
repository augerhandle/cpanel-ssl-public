"""Wait until a DNS-01 TXT value is visible on the zone's authoritative servers."""

import shlex
import shutil
import subprocess
import time

DNS_POLL_INTERVAL_SECONDS = 5
DNS_POLL_TIMEOUT_SECONDS = 180
DNS_QUERY_TIMEOUT_SECONDS = 5


class DnsPropagationError(RuntimeError):
    """Raised when an authoritative DNS lookup cannot confirm the challenge value."""


def _run_dig(arguments: list[str]) -> str:
    dig = shutil.which("dig")
    if dig is None:
        raise DnsPropagationError("The 'dig' command is required to verify DNS propagation")

    try:
        result = subprocess.run(
            [dig, *arguments],
            check=False,
            capture_output=True,
            text=True,
            timeout=DNS_QUERY_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DnsPropagationError(f"DNS lookup failed: {exc}") from exc

    if result.returncode != 0:
        detail = result.stderr.strip() or f"dig exited with status {result.returncode}"
        raise DnsPropagationError(f"DNS lookup failed: {detail}")
    return result.stdout


def _parse_txt_output(output: str) -> set[str]:
    values: set[str] = set()
    try:
        for line in output.splitlines():
            chunks = shlex.split(line)
            if chunks:
                values.add("".join(chunks))
    except ValueError as exc:
        raise DnsPropagationError("Could not parse TXT data returned by dig") from exc
    return values


def _authoritative_nameservers(zone: str) -> tuple[str, ...]:
    absolute_zone = zone.rstrip(".") + "."
    output = _run_dig(["+short", "+time=2", "+tries=1", "NS", absolute_zone])
    nameservers = tuple(
        sorted(
            {
                line.strip().rstrip(".")
                for line in output.splitlines()
                if line.strip()
            }
        )
    )
    if not nameservers:
        raise DnsPropagationError(
            f"No authoritative name servers were found for DNS zone '{zone}'"
        )
    return nameservers


def _txt_values_at_nameserver(name: str, nameserver: str) -> set[str]:
    output = _run_dig(
        [
            f"@{nameserver.rstrip('.')}.",
            "+short",
            "+norecurse",
            "+time=2",
            "+tries=1",
            "TXT",
            f"{name.rstrip('.')}.",
        ]
    )
    return _parse_txt_output(output)


def wait_for_txt_record(zone: str, name: str, value: str) -> None:
    """Wait until every authoritative name server returns the exact TXT value."""
    nameservers = _authoritative_nameservers(zone)
    deadline = time.monotonic() + DNS_POLL_TIMEOUT_SECONDS

    while True:
        if all(
            value in _txt_values_at_nameserver(name, nameserver)
            for nameserver in nameservers
        ):
            return

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise DnsPropagationError(
                f"TXT challenge record '{name}' was not visible on all authoritative "
                f"name servers within {DNS_POLL_TIMEOUT_SECONDS} seconds"
            )
        time.sleep(min(DNS_POLL_INTERVAL_SECONDS, remaining))
