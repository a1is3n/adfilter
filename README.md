# adfilter — Active Directory–integrated DNS filter

adfilter is a DNS filter for Windows domains. It applies policies per **AD user,
AD group, IP or subnet**: category blocklists, allow/deny lists, time schedules,
SafeSearch, a block page and query logging with per-user reports. The control
plane is a Go API with a React web UI; the data plane is a CoreDNS plugin that
keeps running from its last snapshot when the control plane is unreachable.

Türkçe: [README.tr.md](README.tr.md) · Installation (English): [INSTALLATION.md](INSTALLATION.md) ·
Kurulum ve işletim rehberi (Turkish, complete): [KURULUM.md](KURULUM.md)

## How it works

```
 PC (GPO task, curl --negotiate) ──HTTPS 443 /api/heartbeat──┐
 admin (browser: SSO or form) ──── HTTPS 443 /, /api/v1 ─────▶ adfilter-api ──▶ PostgreSQL
                                                   LDAPS 636 │   │   ▲   (rules, sessions, audit)
                             Samba / Windows AD DC ◀──────────┘   │   │
                             (GSSAPI, keytab)          gRPC 8443  │   │ HTTPS 9443
                                                  (token + TLS)   ▼   ▼
                                        adfilter-dns (CoreDNS + plugin) ×N ──HTTPS 9443──▶ ClickHouse
                                        in-memory snapshot, on-disk last state           (query log,
                                        query-log queue with disk spool                   hourly summaries)
 adfilter-api, adfilter-dns ──GELF TCP──▶ Graylog        adfilter-api ──SMTP──▶ alerts, scheduled reports
 adfilter-backup ──pg_dump + ClickHouse summaries──▶ backup directory
```

- **Identity without agents.** A scheduled task on each PC calls
  `/api/heartbeat` with Kerberos (SPNEGO). The API maps the ticket to the
  user's SID and groups via LDAPS and publishes `IP → user, groups` to the DNS
  nodes. A RADIUS/hotspot API covers guest networks without AD.
- **Policy resolution.** Rules select by user, group, IP or subnet (a rule
  may carry several selectors) and point to a policy. Resolution order:
  a *locked* IP/subnet rule covering the client wins outright (identity is
  not consulted); otherwise, if the IP has an active session, the user rule,
  then the highest-priority group rule; otherwise the most specific IP/subnet
  rule; otherwise the default policy. Hosts marked as shared skip the session
  step, RADIUS (hotspot) sessions skip user rules, and rules whose schedule is
  not active are ignored. Policies combine category blocklists
  (UT1, Hagezi, custom URLs), a central allow/deny list, schedules, SafeSearch
  and a block response (NXDOMAIN, zero IP or block page).
- **Resilient data plane.** Nodes receive state over a gRPC stream (deltas,
  full snapshots on demand), persist it to disk, and keep answering from the
  last snapshot if the API or its database is down. If a node starts with no
  snapshot and no API, an embedded emergency configuration keeps DNS working.
- **Observability.** Query logs go to ClickHouse (per-node insert-only
  credentials); dashboards, reports and CSV exports come from the API. Service
  logs and audit events can be shipped to Graylog over GELF. Prometheus
  metrics, e-mail alerts and a weekly report are built in.
- **Security defaults.** Node tokens are hashed, TLS everywhere, AES-only
  keytabs, LDAP channel binding, CSRF-protected web sessions, role groups in
  AD (`DNSFilter-Admins`, `-Viewers`, `-LogViewers`), rate limits on heartbeat
  and login, and backups of PostgreSQL and ClickHouse summaries.

## Components

| Component | Role |
|---|---|
| `cmd/adfilter-api` | Control plane: REST API, web UI, heartbeat, gRPC state stream, alerts, reports |
| `cmd/adfilter-dns`, `plugin/adfilter` | CoreDNS with the adfilter plugin (API mode or static YAML mode) |
| `cmd/adfilter-backup` | Scheduled PostgreSQL dump and ClickHouse summary backup/restore |
| `web/` | React + TypeScript + Tailwind UI, embedded into the API binary |
| `deploy/` | docker compose files, Corefile, ClickHouse config, MikroTik and emergency examples |

## Quick start

Requirements: Linux with Docker Engine 24+ and compose v2, an AD domain
(Windows or Samba), an internal CA that can issue a certificate for the
filter's name.

Requirements for the quick start itself: the host can run Docker and pull
images (the secrets script builds a development certificate with the Go
image).

**Try it without AD** (no heartbeat or web login; the admin token in
`secrets/admin_token` is the only credential, and the heartbeat endpoint
answers 503):

```sh
./scripts/init-secrets.sh                 # DB/ClickHouse passwords, admin token, dev certificate
ADFILTER_KEYTAB_FILE= docker compose up -d postgres clickhouse adfilter-api
# create a node token and write it to secrets/node_token (step 4 at the end of section 4 in INSTALLATION.md)
docker compose up -d adfilter-dns adfilter-backup
```

**Full installation.** Before starting `adfilter-api`, put the real values in
`.env` (`AD_DOMAIN`, `AD_DNS_1`, `AD_REALM`, `AD_LDAP_URL`,
`AD_SERVICE_ACCOUNT`, `ADFILTER_FQDN`; the compose defaults are placeholders),
copy the filter certificate and CA root to `secrets/tls/` and the AES keytab
to `secrets/adfilter.keytab`. With an empty keytab the API refuses to start.
Follow [INSTALLATION.md](INSTALLATION.md) sections 2 to 4, then create the node
token as above.

The full procedure (CA, service account and keytab, GPOs, DHCP/DC cut-over,
pilot checklist and rollback) is in [INSTALLATION.md](INSTALLATION.md); the
complete reference with every option, operational detail and troubleshooting
step is in Turkish in [KURULUM.md](KURULUM.md).

## Development

Go runs inside Docker (`golang` image pinned in the Makefile); tests start
their own PostgreSQL, Samba AD DC and ClickHouse containers.

```sh
make test       # test-go (-race) + test-web + govulncheck + npm audit
make vet
make generate   # protoc + sqlc
make image      # adfilter-dns:dev and adfilter-api:dev
make ui         # web/ -> web/dist
```

## License

Copyright (C) 2026 a1is3n

GNU Affero General Public License v3.0 (AGPL-3.0-only); see [LICENSE](LICENSE).
You may use, modify and redistribute adfilter. If you distribute it, or run a
modified version as a service that others use over a network, you must make
the complete source of your version available under the same license. It
comes with no warranty.
