#!/usr/bin/env python3
# ==============================================================================
# check_PEM.py (Stage 4e-2)
#
# Local, offline validation of PEM certificate, private key, and optional
# intermediate CA chain files prior to cPanel SSL/install_ssl deployment.
# Reads a certificate directory (cert.pem + chain.pem + privkey.pem, or
# fullchain.pem) or explicit file paths while keeping private key material redacted.
#
# Usage:
#   ./bin/check_PEM.py <lineage_dir>
#   ./bin/check_PEM.py <cert.pem> <privkey.pem> [chain.pem]
#
# Optional Environment Variables:
#   LOG_LEVEL        Set to DEBUG for verbose bundle parsing logs on stderr
# ==============================================================================

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from lib.logging_utils import get_logger
from lib.ssl_bundle import load_ssl_bundle, load_ssl_bundle_from_dir, redact_pem_secrets


def usage() -> None:
    print("Usage: check_PEM.py <lineage_dir>", file=sys.stderr)
    print("       check_PEM.py <cert.pem> <privkey.pem> [chain.pem]", file=sys.stderr)


def main() -> int:
    log = get_logger("check_pem")
    args = sys.argv[1:]

    if args and args[0] in {"-h", "--help"}:
        usage()
        return 0

    try:
        if len(args) == 1:
            bundle = load_ssl_bundle_from_dir(args[0])
        elif len(args) in {2, 3}:
            chain_path = args[2] if len(args) == 3 else None
            bundle = load_ssl_bundle(cert_path=args[0], key_path=args[1], chain_path=chain_path)
        else:
            usage()
            return 2
    except ValueError as exc:
        log.error(redact_pem_secrets(str(exc)))
        if os.environ.get("LOG_LEVEL", "").upper() == "DEBUG":
            raise
        return 1

    print("PEM Bundle Status: VALID")
    print(f"Source:            {bundle.source or '(in-memory)'}")
    print("Leaf certificate:  present (1 block)")
    print(
        f"CA bundle:         {bundle.chain_count} intermediate certificate(s)"
        if bundle.chain_count
        else "CA bundle:         (none)"
    )
    print(f"Private key:       {bundle.key_type} ([REDACTED])")
    return 0


if __name__ == "__main__":
    sys.exit(main())