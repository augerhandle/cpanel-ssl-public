#!/usr/bin/env bash
# --------------------------------------------------------------------------
# This is a "one-off" script we wrote to manually create a P-384 certificate
# with the plan to manually replace the existing P-256 certificate with 
# the new one.
#
# It runs against the production Let's Encrypt server and deposites the 
# new certificate in the existing Certbot store on this system.
#
# It DOES NOT install the certificate on cPanel or replace the 
# existing P-256 certificate automatically.
# --------------------------------------------------------------------------
set -euo pipefail

DOMAIN="augerhandle.net"
EMAIL="biz@augerhandle.net"
PRODUCTION_SERVER="https://acme-v02.api.letsencrypt.org/directory"

fail() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

if [[ $# -ne 1 || -z "$1" || "$1" == *$'\n'* || "$1" == *$'\r'* ]]; then
    printf 'Usage: %s <new-lineage-name>\n' "$0" >&2
    exit 2
fi
CERT_NAME=$1

if [[ "$EUID" -ne 0 ]]; then
    fail "Run this script with sudo to use the existing /etc/letsencrypt Certbot store"
fi

command -v certbot >/dev/null 2>&1 || fail "Certbot was not found on PATH"

certificate_list=$(certbot certificates 2>&1) || {
    printf '%s\n' "$certificate_list" >&2
    fail "Could not inspect Certbot's certificate lineages"
}
if printf '%s\n' "$certificate_list" | \
    CERT_NAME="$CERT_NAME" awk \
        '/^[[:space:]]*Certificate Name: / {
             sub(/^[[:space:]]*Certificate Name: /, "")
             if ($0 == ENVIRON["CERT_NAME"]) found = 1
         }
         END { exit !found }'; then
    fail "Lineage '$CERT_NAME' already exists; refusing to overwrite it"
fi

cat <<EOF
Issuing a production certificate in lineage '$CERT_NAME' for '$DOMAIN' and '*.$DOMAIN'.
Certbot will prompt you to add DNS TXT challenge records manually.
This script does not install the certificate on cPanel; keep the challenge
records in place until Certbot finishes validation, then remove them.
EOF

umask 077
exec certbot certonly \
    --server "$PRODUCTION_SERVER" \
    --authenticator manual \
    --preferred-challenges dns \
    --cert-name "$CERT_NAME" \
    --key-type ecdsa \
    --elliptic-curve secp384r1 \
    --email "$EMAIL" \
    --no-eff-email \
    --agree-tos \
    -d "$DOMAIN" \
    -d "*.$DOMAIN"
