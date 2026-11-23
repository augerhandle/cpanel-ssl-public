"""Shared installation of a Certbot lineage onto a cPanel virtual host."""

from typing import Any

from lib.cpanel_api import CpanelClient
from lib.logging_utils import get_logger
from lib.ssl_bundle import load_ssl_bundle_from_dir


def install_ssl_from_lineage(
    client: CpanelClient,
    domain: str,
    lineage_dir: str,
) -> dict[str, Any]:
    """Load and validate a Certbot lineage, then install it on the target vhost."""
    log = get_logger("ssl_installation")
    log.debug(f"Loading SSL bundle from the specified lineage directory: {lineage_dir!r}")
    bundle = load_ssl_bundle_from_dir(lineage_dir)
    log.debug(
        f"Validated SSL bundle: source={bundle.source or '(in-memory)'!r} "
        f"key_type={bundle.key_type!r} chain_count={bundle.chain_count}"
    )
    log.debug("Submitting SSL/install_ssl request")
    return client.install_ssl_certificate(domain=domain, bundle=bundle)
