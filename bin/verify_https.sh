#!/bin/sh
set -eu

usage() {
    echo "Usage: verify_https.sh <domain>" >&2
}

if [ "$#" -ne 1 ]; then
    usage
    exit 2
fi

if [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
    usage
    exit 0
fi

domain=$1
case "$domain" in
    ""|*://*|*/*|*'?'*|*'#'*)
        echo "Error: provide a domain name without a scheme, path, query, or fragment." >&2
        usage
        exit 2
        ;;
esac

if ! command -v curl >/dev/null 2>&1; then
    echo "Error: curl is required but was not found in PATH." >&2
    exit 127
fi

exec curl \
    --silent \
    --show-error \
    --connect-timeout 10 \
    --max-time 30 \
    --output /dev/null \
    --write-out 'HTTPS request completed: HTTP %{http_code} from %{url_effective}\n' \
    "https://${domain}/"
