# cPanel SSL tools

> **TODO: Test the hook Python environment change in layers**, without
> immediately renewing the production certificate:
>
> 1. **Offline tests:** use fake Certbot to check that the wrapper passes all
>    three hook commands with the intended `.venv` Python, including paths
>    containing spaces. No network or DNS changes.
> 2. **Import check:** the sudo command already run confirms that `.venv` can
>    load all three hooks. It doesn't exercise their full behavior.
> 3. **Optional staging test:** exercise the DNS hooks against real cPanel DNS
>    and Let's Encrypt staging. This temporarily changes public DNS but doesn't
>    install a certificate.
> 4. **Later, a targeted dry-run renewal:** exercise Certbot's renewal path
>    against staging. Deploy hooks are normally skipped during a dry run, so
>    it wouldn't prove live installation.
>
> A normal renewal check while the certificate isn't due is less useful: it
> may skip all hooks. Steps 1-2 can be completed entirely offline, leaving the
> live tests for later.

Scripts for managing DNS-01 challenges with Certbot and installing the
resulting SSL certificate on a cPanel virtual host.

The active production certificate is:

- Certbot lineage: `augerhandle-prod384` (P-384)
- Certificate names: `augerhandle.net` and `*.augerhandle.net`
- `CPANEL_DOMAIN` is used as both the DNS zone and the cPanel install target.

The previous `augerhandle-production` lineage (P-256) remains available for
rollback.

## Prerequisites

- macOS or another Unix-like system
- Python 3 and `pip`
- Certbot on `PATH`
- `dig` on `PATH` (used by the DNS propagation check)
- A cPanel API token with permission to manage DNS and install SSL certificates

The test setup script creates a local virtual environment and installs the
Python dependencies:

```sh
./scripts/setup-venv.sh
```

Set the following environment variables in the shell that will run the scripts:

- `CPANEL_HOST`
- `CPANEL_USER`
- `CPANEL_TOKEN`
- `CPANEL_DOMAIN` (currently must be `augerhandle.net`)
- `CERTBOT_EMAIL` (required for the staging integration test)

Do not put credentials in this repository or commit them. If using `sudo`,
ensure the required environment variables are available to the process (eg, using `sudo -E`).

## Production certificate workflow

**These commands use the Let's Encrypt production service.** Renewal
temporarily changes public DNS and, after success, the deploy hook installs the
certificate on the configured cPanel domain.

For a manual renewal check from the project root:

```sh
./bin/certbox_renew_ssl.sh renew
```

This targets only `augerhandle-prod384`; it does not force renewal. Certbot
decides whether the lineage is due. If it renews successfully, the deploy hook
installs the renewed certificate. The lineage must already exist, and its
saved renewal configuration determines the key curve. This project does not
schedule renewals.

The one-off helper `sudo ./bin/certbot_issue_new_cert.sh NEW_LINEAGE_NAME`
uses Certbot's interactive manual DNS challenge to issue a separate P-384
lineage. It requires a new lineage name and refuses to reuse an existing one.
Add the requested TXT records and remove them after Certbot finishes. The helper
does not install the certificate on cPanel or configure automatic renewal.

The wrapper prints the path for project hook and cPanel logs. By default, logs
are written to:

```text
/var/log/letsencrypt/cpanel-ssl-hooks.log
```

Override this with `CPANEL_SSL_LOG_FILE` if you want to use another writable
path. Certbot also maintains its own logs separately.

## Tests

Run the offline suite (the recommended routine check):

```sh
./scripts/test.sh --offline
```

The script sets up the virtual environment if needed. Other suite options are:

```sh
./scripts/test.sh --sandbox
./scripts/test.sh --cpanel
./scripts/test.sh --all
```

The sandbox and cPanel suites may contact external services; cPanel tests can
modify live DNS records. Do not run them unless you have reviewed the tests and
intend to exercise those services.

### Opt-in Certbot staging integration test

This test uses the real cPanel DNS zone and Let's Encrypt's staging service. It
temporarily modifies public DNS, obtains an untrusted staging certificate in a
temporary directory, and checks that challenge records return to their
pre-test state. It does **not** deploy the staging certificate.

With the required `CPANEL_*` variables and `CERTBOT_EMAIL` set, run explicitly:

```sh
CERTBOT_EMAIL=you@example.net \
  ./.venv/bin/python tests/sandbox/certbot_staging_integration.py \
  --confirm-live-dns
```

Use a real contact email in place of `you@example.net`. Review the script
before running it; do not treat it as an offline test.
