# Deployment

## Status and safety

Use synthetic data only. Local execution is not public internet deployment.
Refer to `docs/EVIDENCE.md` for commands actually run. Docker configuration is
provided; its presence is not evidence that containers built or started.
No default accounts, administrator password or production credentials are bundled.

## Local development

Prerequisites: Python 3.13+, uv 0.13.15, Node 24 LTS, Bun 1.4.5, Git.

```sh
uv sync --frozen
cd frontend && bun install --frozen-lockfile && cd ..
python3 scripts/prepare_env.py
set -a; . ./.env; set +a
PYTHONPATH=backend uv run python scripts/init_pki.py
PYTHONPATH=backend uv run alembic -c backend/alembic.ini upgrade head
PYTHONPATH=backend uv run uvicorn khata.main:app --host 127.0.0.1 --port 8000 --no-access-log
# Separate terminal:
cd frontend && bun run dev --host 127.0.0.1
```

Open `http://127.0.0.1:5173` (loopback development only). Web Crypto treats
loopback as a potentially trustworthy development context; this is NOT a TLS
deployment or forward-secrecy demonstration. `KHATA_SECURE_COOKIES=false` is
solely for that local workflow. Use HTTPS and secure cookies otherwise.

Initialization refuses to overwrite an existing `.env`, CA directory or root
key. Do not delete existing data to resolve an initialization error.
The root key is outside the runtime CA directory, but should additionally be
copied to encrypted offline storage and removed from the online host after
testing a recovery procedure. Preserve the passphrase separately.

When upgrading an existing installation for profile and QR/link invitations,
apply the additive database migration before restarting the API:

```sh
set -a; . ./.env; set +a
PYTHONPATH=backend uv run alembic -c backend/alembic.ini upgrade head
```

Back up the existing database first. Do not reinitialize the CA, delete device
keys or recreate an existing database to add the invitation table.

### Connection errors and LAN development

Both the API and the frontend must be running. A stopped server can produce a
browser “NetworkError”; restarting only the frontend does not restore the API.
Check the frontend URL and `/api/auth/me` through the same frontend origin.
An HTTP 401 from that endpoint is expected before sign-in and confirms that the
API is reachable.

For deliberate LAN UI testing, start Vite with `bun run dev --host 0.0.0.0`.
Open the machine's actual address, for example `http://192.168.1.10:5173`, not
`http://0.0.0.0:5173`. Set `KHATA_ORIGIN` in your local, untracked `.env` to that
**exact** browser origin and restart the API after changing it. Do not remove
origin validation, use a wildcard, or rewrite the browser's Origin header.

Plain HTTP on a LAN address is **not a secure context**. It cannot support the
device-key and receipt-verification workflows, even when sign-in succeeds.
Use the HTTPS deployment below, with a certificate trusted by each client,
before using those features across devices. Do not enter real passwords or
financial data over LAN HTTP.

Interactive development processes stop when their terminals or execution host
stop. On Linux with a user systemd manager, services may instead be launched
with `systemd-run --user` and a repository working directory; inspect them with
`systemctl --user status` and `journalctl --user`. Transient services are not a
boot-time deployment and do not replace the HTTPS configuration.

## Docker Compose / HTTPS

Docker Engine with Compose plugin is required.

```sh
python3 scripts/prepare_env.py  # skip if an existing .env already exists
docker compose --profile tools run --rm init-pki
docker compose up -d --build
docker compose ps
docker compose logs --tail=100
```

Compose explicitly enables secure cookies and the HTTPS origin. The offline
root volume is mounted only by the initialization service, not the API. It is
still on the same Docker host; this is separation from runtime, not hardware
isolation. Extract and secure it offline using an operator-approved procedure.

Caddy serves `https://localhost` using its local CA. Host ports are bound to
loopback by default; exposing them requires a deliberate deployment change.
Copy the public Caddy root certificate from
`/data/caddy/pki/authorities/local/root.crt` in the web
container and install it in the OS/browser development trust store after
checking its fingerprint through a trusted local channel. For Debian:

```sh
docker compose cp web:/data/caddy/pki/authorities/local/root.crt ./caddy-local.crt
openssl x509 -in caddy-local.crt -noout -fingerprint -sha256
sudo cp caddy-local.crt /usr/local/share/ca-certificates/khataseal-dev.crt
sudo update-ca-certificates
curl --cacert caddy-local.crt https://localhost/api/health
```

Do not use `curl -k`, disable browser certificate validation or confuse the
Caddy TLS root with KhataSeal's transaction PKI root.

### Non-Docker local HTTPS

With Caddy 2 installed, a production frontend build can also be served on
unprivileged local port 8443. Keep the ordinary loopback development service
separate; this instance explicitly uses secure cookies and the HTTPS origin:

```sh
cd frontend && bun run build && cd ..
set -a; . ./.env; set +a
KHATA_SECURE_COOKIES=true KHATA_ORIGIN=https://localhost:8443 \
  PYTHONPATH=backend uv run uvicorn khata.main:app \
  --host 127.0.0.1 --port 8001 --no-access-log
# Another terminal from repository root:
XDG_DATA_HOME="$PWD/state/tls-data" XDG_CONFIG_HOME="$PWD/state/tls-config" \
  caddy run --config Caddyfile.local --adapter caddyfile
```

Trust the development root at
`state/tls-data/caddy/pki/authorities/local/root.crt` using the same verified
trust-store process above (not KhataSeal's `state/ca/root.pem`). The exact
handshake evidence for this local configuration is retained in
`docs/evidence/tls-handshake.txt`; the negative trust test is
`docs/evidence/tls-untrusted.txt`.

```sh
openssl s_client -connect localhost:443 -servername localhost -tls1_3 \
  -CAfile caddy-local.crt -verify_return_error </dev/null
```

Record actual TLS version, cipher, ephemeral group/key and verification result.
TLS 1.3 and ephemeral key exchange establish live-session forward secrecy;
RSA-encrypted historical records do not have archive forward secrecy.
No application transaction is authorized using TLS early data. The configuration
restricts serving to HTTP/1.1 and HTTP/2 over TCP TLS; HTTP/3/QUIC is disabled and
TLS early-data processing is not enabled.

## Operations

```sh
docker compose stop
docker compose start
docker compose restart
docker compose logs --tail=100 backend
docker compose exec backend alembic -c backend/alembic.ini upgrade head
docker compose down  # preserves named volumes; never add -v for real data
```

For public deployment use a controlled domain and public TLS certificate,
replace `localhost` in Caddy and `KHATA_ORIGIN`, evaluate proxy IP/rate-limit
policy, backups, monitoring, update policy and external security review.
Do not expose PostgreSQL or the API directly. Public deployment is not supplied
or verified by the local prototype.

## Backups and restore

Preserve PostgreSQL, encrypted issuer state, public trust material and
participant encrypted keystores independently. A database dump alone cannot
recover lost decryption keys. Use an established authenticated backup-encryption
tool such as age; never leave a plaintext dump behind:

```sh
umask 077
mkdir -p backups
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' \
  | age -r YOUR_VERIFIED_AGE_RECIPIENT -o backups/database.sql.age
```

Check pipeline exit statuses (`set -o pipefail` in Bash) and test restoration to
a NEW isolated database. Restore is a manual, destructive operation; obtain
owner approval, stop writers, verify target identity and retain the old state
before using `psql`. Do not point a demonstration reset at an existing database.
CA-state backup and key-backup restoration also need an operator rehearsal.
This repository does not claim that a restore drill has been performed.

## Troubleshooting

- 401: log in again; expired or revoked sessions are not repaired by changing UI.
- 403: check cookie/CSRF and exact origin; do not disable CSRF to fix proxy config.
- 409 stale head: reload, review and re-sign the new ledger reference.
- No active device: enroll or import the correct encrypted key backup.
- Stale CRL: after loading the correct private environment, run
  `PYTHONPATH=backend uv run python scripts/renew_crl.py` (or
  `docker compose exec backend python scripts/renew_crl.py`). This preserves all
  revocations and does not require the offline root key.
- Lost all keys: account login cannot decrypt history.
- TLS failure: install the correct trusted local CA; never bypass verification.
- GitHub push: run `gh auth login` yourself; do not put access tokens in files.
