#!/usr/bin/env bash
set -euo pipefail

DOMAIN="augerhandle.net"
CERT_NAME="augerhandle-production"
PRODUCTION_SERVER="https://acme-v02.api.letsencrypt.org/directory"

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
PROJECT_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
AUTH_HOOK="$PROJECT_ROOT/hooks/manual_auth_hook.py"
CLEANUP_HOOK="$PROJECT_ROOT/hooks/manual_cleanup_hook.py"
DEPLOY_HOOK="$PROJECT_ROOT/hooks/deploy_hook.py"
HOOK_LOG_FILE="${CPANEL_SSL_LOG_FILE:-/var/log/letsencrypt/cpanel-ssl-hooks.log}"
if [[ "$HOOK_LOG_FILE" != /* ]]; then
    HOOK_LOG_FILE="$(pwd)/$HOOK_LOG_FILE"
fi

usage() {
    cat <<EOF
Usage: bin/certbot_ssl.sh <issue|renew>

  issue  Obtain the initial production certificate and install it.
  renew  Check only the '$CERT_NAME' lineage; install it if renewed.

The certificate covers '$DOMAIN' and '*.$DOMAIN'. This wrapper always uses
the production ACME server; it does not provide a staging or force-renew mode.
CPANEL_HOST, CPANEL_USER, CPANEL_TOKEN, and CPANEL_DOMAIN are required.
CERTBOT_EMAIL is required for 'issue'. CPANEL_DOMAIN is both the DNS zone and
the cPanel vhost target. Project hook logs go to CPANEL_SSL_LOG_FILE or
/var/log/letsencrypt/cpanel-ssl-hooks.log. If using sudo, preserve the
CPANEL_* environment variables and CPANEL_SSL_LOG_FILE.
EOF
}

fail() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

if [[ $# -ne 1 ]]; then
    usage >&2
    exit 2
fi

COMMAND=$1
case "$COMMAND" in
    -h|--help)
        usage
        exit 0
        ;;
    issue|renew)
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac

[[ -n "${CPANEL_HOST:-}" ]] || fail "CPANEL_HOST is required"
[[ -n "${CPANEL_USER:-}" ]] || fail "CPANEL_USER is required"
[[ -n "${CPANEL_TOKEN:-}" ]] || fail "CPANEL_TOKEN is required"
[[ -n "${CPANEL_DOMAIN:-}" ]] || fail "CPANEL_DOMAIN is required"
[[ "${CPANEL_DOMAIN%.}" == "$DOMAIN" ]] || \
    fail "CPANEL_DOMAIN must be '$DOMAIN' for this certificate"

if [[ "$COMMAND" == "issue" ]]; then
    [[ -n "${CERTBOT_EMAIL:-}" ]] || fail "CERTBOT_EMAIL is required for first issuance"
fi

command -v certbot >/dev/null 2>&1 || fail "Certbot was not found on PATH"
command -v dig >/dev/null 2>&1 || fail "'dig' was not found on PATH; the auth hook needs it"

for hook in "$AUTH_HOOK" "$CLEANUP_HOOK" "$DEPLOY_HOOK"; do
    [[ -x "$hook" ]] || fail "Certbot hook is not executable: $hook"
done

umask 077
hook_log_dir=$(dirname "$HOOK_LOG_FILE")
mkdir -p "$hook_log_dir" || fail "Could not create hook log directory: $hook_log_dir"
: >>"$HOOK_LOG_FILE" || fail "Could not open hook log file: $HOOK_LOG_FILE"
export CPANEL_SSL_LOG_FILE="$HOOK_LOG_FILE"
printf 'Hook and cPanel logs: %s\n' "$CPANEL_SSL_LOG_FILE"

certificate_list=$(certbot certificates 2>&1) || {
    printf '%s\n' "$certificate_list" >&2
    fail "Could not inspect Certbot's certificate lineages"
}
lineage_exists=false
if printf '%s\n' "$certificate_list" | \
    awk -v cert_name="$CERT_NAME" \
        '$1 == "Certificate" && $2 == "Name:" && $3 == cert_name { found = 1 }
         END { exit !found }'; then
    lineage_exists=true
fi

if [[ "$COMMAND" == "issue" ]]; then
    [[ "$lineage_exists" == false ]] || \
        fail "Lineage '$CERT_NAME' already exists; use 'renew' instead"

    exec certbot certonly \
        --server "$PRODUCTION_SERVER" \
        --authenticator manual \
        --preferred-challenges dns \
        --manual-auth-hook "$AUTH_HOOK" \
        --manual-cleanup-hook "$CLEANUP_HOOK" \
        --deploy-hook "$DEPLOY_HOOK" \
        --cert-name "$CERT_NAME" \
        --email "$CERTBOT_EMAIL" \
        --no-eff-email \
        --agree-tos \
        --non-interactive \
        -d "$DOMAIN" \
        -d "*.$DOMAIN"
fi

[[ "$lineage_exists" == true ]] || \
    fail "Lineage '$CERT_NAME' does not exist; run 'issue' first"

exec certbot renew \
    --server "$PRODUCTION_SERVER" \
    --authenticator manual \
    --preferred-challenges dns \
    --manual-auth-hook "$AUTH_HOOK" \
    --manual-cleanup-hook "$CLEANUP_HOOK" \
    --deploy-hook "$DEPLOY_HOOK" \
    --cert-name "$CERT_NAME" \
    --non-interactive
