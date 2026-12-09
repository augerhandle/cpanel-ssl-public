# cPanel SSL tools

Scripts for managing DNS-01 challenges with Certbot and installing the
resulting SSL certificate on a cPanel virtual host.

The production workflow currently manages one certificate:

- Certbot lineage: `augerhandle-production`
- Certificate names: `augerhandle.net` and `*.augerhandle.net`
- `CPANEL_DOMAIN` is used as both the DNS zone and the cPanel install target.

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
- `CERTBOT_EMAIL` (required for first issuance)

Do not put credentials in this repository or commit them. If using `sudo`,
ensure the required environment variables are available to the process (eg, using `sudo -E`).

## Production certificate workflow

**These commands use the Let's Encrypt production service.** Issuance
temporarily changes public DNS and, after success, the deploy hook installs the
certificate on the configured cPanel domain. Back up the currently installed
certificate and key before first issuance.

From the project root:

```sh
./bin/certbot_ssl.sh issue
```

Use `issue` only to create the initial `augerhandle-production` lineage. The
script refuses to issue if that lineage already exists.

For a manual renewal check:

```sh
./bin/certbot_ssl.sh renew
```

This targets only `augerhandle-production`; it does not force renewal. Certbot
decides whether the lineage is due. If it renews successfully, the deploy hook
installs the renewed certificate. This project does not schedule renewals.

For a separate P-384 lineage, the one-off helper
`sudo ./bin/certbot_issue_new_cert.sh augerhandle-prod384` uses Certbot's
interactive manual DNS challenge. It requires one new lineage name and
refuses to reuse an existing lineage. Add the requested TXT records and remove
them after Certbot finishes. It does not install the certificate on cPanel, and
the existing wrapper does not renew this new lineage.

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
