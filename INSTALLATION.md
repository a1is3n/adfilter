# adfilter — installation guide (English)

This is a condensed English version of the Turkish guide [KURULUM.md](KURULUM.md),
which remains the complete reference (every option, operational detail and
troubleshooting step). Section names in quotes refer to the Turkish guide.

Names below are examples: AD domain `example.internal`, filter host
`filtre.example.internal`, domain controller `dc1.example.internal`, service
account `svc_adfilter`. Replace them with your own.

## 1. Servers

| Role | Runs | CPU | RAM | Disk |
|---|---|---|---|---|
| Filter server (`filtre.example.internal`) | `adfilter-api`, PostgreSQL, ClickHouse, `adfilter-dns` (dns1), backup | 4–8 vCPU | 8–16 GB | 100 GB+ SSD (depends on log retention) |
| Second DNS node (dns2) | `adfilter-dns` only (`deploy/dns2/docker-compose.yml`) | 1–2 vCPU | 2 GB | 20 GB |

- Linux, Docker Engine 24+, compose v2. Clocks within 5 minutes of the DC
  (Kerberos), NTP recommended.
- Set transparent huge pages to `madvise` on the filter server (ClickHouse
  memory growth otherwise):
  `echo madvise > /sys/kernel/mm/transparent_hugepage/enabled` plus a
  `tmpfiles.d` entry to make it persistent.
- Disk: a query log row costs about 25 bytes compressed in ClickHouse; e.g. 500 PCs
  at 10,000 queries/day need roughly 11 GB for 90 days of raw log.

## 2. Internal CA and certificates

The filter and the DC's LDAPS certificate are signed by a small internal CA
whose root is distributed to clients by GPO. The root is constrained: name
constraints limited to your AD domain plus the compose-internal names
`adfilter-api` and `clickhouse`, EKU `serverAuth` only, `pathlen:0`,
passphrase-protected key kept offline after signing.

```sh
mkdir -p /root/ic-ca && cd /root/ic-ca && umask 077
openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -subj "/CN=Example Internal CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "extendedKeyUsage=serverAuth" \
    -addext "nameConstraints=critical,permitted;DNS:example.internal,permitted;DNS:adfilter-api,permitted;DNS:clickhouse,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::" \
    -keyout ca.key -out ca.pem

sign() {   # sign <name> <subjectAltName>  -> name.key, name.pem (825 days)
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "$1.key" -out "$1.csr"
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n' "$2" > "$1.ext"
  openssl x509 -req -sha256 -days 825 -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -extfile "$1.ext" -out "$1.pem"
}
sign filtre.example.internal DNS:filtre.example.internal,DNS:adfilter-api,DNS:clickhouse
sign dc1.example.internal DNS:dc1.example.internal
openssl verify -CAfile ca.pem -purpose sslserver filtre.example.internal.pem dc1.example.internal.pem
```

`openssl req -x509` asks for a passphrase for `ca.key`; each `sign` call asks
for it again. When done, copy `ca.key` and `ca.srl` to encrypted, backed-up
offline storage (e.g. two USB sticks), verify the copy can be read
(`openssl rsa -check -noout -in <copy>/ca.key` must print "RSA key ok"), and
only then remove the key from the server. Without the key certificates cannot
be renewed; you would have to rebuild the CA and redistribute the root by GPO.

```sh
shred -u ca.key ca.srl
```

- Filter server: `filtre.example.internal.pem` → `secrets/tls/cert.pem`,
  `.key` → `secrets/tls/key.pem`, `ca.pem` → `secrets/tls/ca.pem`. ClickHouse
  uses the same certificate.
- DC: install `dc1.example.internal.pem/.key` and `ca.pem` as the LDAPS
  certificate ("AD kurulumu", step 5).
- Clients: import `ca.pem` as a trusted root through a computer GPO
  (Computer Configuration → Policies → Windows Settings → Security Settings →
  Public Key Policies → Trusted Root Certification Authorities).
- Expiry is shown on the status page and alerted by e-mail 21 days ahead.
  The API picks up a renewed filter certificate within 30 s; restart
  `clickhouse` after renewal.

## 3. Active Directory: service account, SPN, keytab

On a Samba AD DC (Windows equivalents: `dnscmd`, `New-ADUser`, `setspn`,
`ktpass`):

```sh
samba-tool dns add localhost example.internal filtre A <filter server IP> -U administrator
samba-tool user create svc_adfilter --random-password --description="adfilter SPNEGO and LDAP read"
samba-tool user setexpiry svc_adfilter --noexpiry
samba-tool group addmembers "Windows Authorization Access Group" svc_adfilter

# AES only (msDS-SupportedEncryptionTypes = 24)
DN=$(samba-tool user show svc_adfilter --attributes=dn | sed -n 's/^dn: //p')
printf 'dn: %s\nchangetype: modify\nreplace: msDS-SupportedEncryptionTypes\nmsDS-SupportedEncryptionTypes: 24\n' "$DN" \
    | ldbmodify -H /var/lib/samba/private/sam.ldb

samba-tool spn add HTTP/filtre.example.internal svc_adfilter

samba-tool domain exportkeytab /root/adfilter.keytab --principal=HTTP/filtre.example.internal
samba-tool domain exportkeytab /root/adfilter.keytab --principal=svc_adfilter
klist -ke /root/adfilter.keytab        # aes256 and aes128 entries for both principals
```

The API loads only AES keys from the keytab and ignores RC4 entries with a
warning. Copy the keytab to the filter server as `secrets/adfilter.keytab`.
Create the security groups `DNSFilter-Admins`, `DNSFilter-Viewers` and
`DNSFilter-LogViewers`; web UI permissions come from them. A KVNO mismatch
(password changed after export) is reported on the status page and by e-mail.

## 4. Filter server (docker compose)

```sh
# copy the project to the server (e.g. /opt/adfilter) and in it:
./scripts/init-secrets.sh          # passwords, tokens, secret_key, temporary certificate
# place the real files:
#   secrets/tls/cert.pem, key.pem   filter certificate
#   secrets/tls/ca.pem              internal CA root
#   secrets/adfilter.keytab         AES keytab
# the containers are not root (65532, ClickHouse 101) and must be able to read
# them; a key created with umask 077 stays 0600 and the services fail with
# "permission denied". secrets/ itself is 700, so 644 exposes nothing.
chmod 644 secrets/tls/*.pem secrets/adfilter.keytab
mkdir -p backups && chown 65532:65532 backups
docker compose build
docker compose up -d postgres clickhouse adfilter-api adfilter-backup
```

Environment-specific values go into `.env`. The most important ones
(compose defaults in parentheses):

| Variable | Meaning |
|---|---|
| `AD_DOMAIN` (`example.internal`), `AD_DNS_1`, `AD_DNS_2` (empty), `AD_DNS_POLICY` (`sequential`) | AD domain and its DNS servers; internal names and reverse zones are forwarded there |
| `AD_REALM` (`EXAMPLE.INTERNAL`), `ADFILTER_FQDN` (`filtre.example.internal`) | Kerberos realm and the filter's name (SPN `HTTP/<fqdn>`) |
| `AD_SERVICE_ACCOUNT` (`svc_adfilter`), `AD_LDAP_URL` (`ldaps://dc1.example.internal`) | LDAP bind account and DC (FQDN, not IP) |
| `ADFILTER_KEYTAB_FILE` (`/run/secrets/keytab`) | Empty disables heartbeat and web login (admin token only) |
| `ADFILTER_METRICS_ALLOW` (empty) | IP/CIDR allow list for `/metrics` on 8443 |
| `ADFILTER_RADIUS_CALLERS`, `ADFILTER_RADIUS_SUBNETS` (empty) | RADIUS/hotspot session API |
| `ADFILTER_BACKUP_DIR` (`./backups`), `ADFILTER_BACKUP_TIME` (`02:30`), `ADFILTER_BACKUP_KEEP_DAYS` (`14`) | Backups |
| `ADFILTER_API_HOSTNAME` (`adfilter`), `ADFILTER_NODE_NAME` (`dns1`) | Names shown in logs and Graylog |
| `ADFILTER_HTTPS_PORT` (`443`), `ADFILTER_HTTP_PORT` (`80`), `ADFILTER_DNS_PORT` (`53`) | Published ports; `<ip>:<port>` binds to one address |
| `ADFILTER_NODE_PORT` (`8443`), `ADFILTER_CLICKHOUSE_PORT` (`9443`) | Node plane (gRPC, metrics) and ClickHouse; see "Restrict ports" below |
| `ADFILTER_UPDATER_PROXY`, `ADFILTER_UPDATER_ALLOW_INSECURE` | Blocklist download proxy; allow `http://` and internal mirror addresses (default off) |
| `ADFILTER_WEB_ADMINS`, `ADFILTER_WEB_VIEWERS`, `ADFILTER_WEB_LOG_VIEWERS` (empty) | Role groups (names or SIDs, comma separated); empty keeps the `DNSFilter-*` defaults |
| `ADFILTER_AUDIT_RETENTION_DAYS` (`365`) | Audit log retention; `-1` keeps it forever |
| `ADFILTER_*_MEMORY`, `ADFILTER_*_GOMEMLIMIT` | Container memory limits |

**Restrict ports.** The compose file publishes 53, 80, 443, 8443 and 9443 on
all interfaces. Expose the server only to internal networks and put a firewall
in front of it: an open recursive resolver on an Internet-reachable address
becomes a DNS amplification tool, and 8443/9443 carry node tokens and all
query logs. The DNS node and the API inside compose reach ClickHouse and the
node plane over the Docker network, so the published 8443/9443 are only for a
remote node. Without one, bind them locally:
`ADFILTER_NODE_PORT=127.0.0.1:8443` and `ADFILTER_CLICKHOUSE_PORT=127.0.0.1:9443`.
With a remote node, Docker bypasses the host's INPUT chain for published
ports, so filter in `DOCKER-USER`. The rule must be limited to the external
interface (`-i`): Docker also passes container-to-container traffic through
this chain, and a rule without `-i` would cut the compose-internal
`clickhouse:9443` connection (no query logs, no log search).

```sh
iptables -I DOCKER-USER -i <external if> -p tcp -m conntrack --ctorigdstport 9443 --ctdir ORIGINAL ! -s <dns2 IP> -j DROP
```

Do not persist it with `iptables-persistent` (it also saves Docker's own
chains and restores them before Docker starts). Use a systemd `oneshot` unit
that runs after `docker.service`; see "Sorgu logları" in the Turkish guide for
the script and unit file.

Then, in the web UI at `https://filtre.example.internal/` (a member of
`DNSFilter-Admins`):

1. **Settings:** block page IPv4 = filter server IP; access-request e-mail;
   Graylog address; SMTP, alert and report recipients ("send test e-mail").
2. **Categories and sources:** wait for the first download to finish.
3. **Policies and rules:** the default policy blocks nothing. Recommended
   start for every policy: `malware`, `phishing`, `cryptojacking`,
   `hagezi-tif`, `doh-bypass`.
4. Create the node token and start dns1:

   ```sh
   T=$(cat secrets/admin_token)
   curl --cacert secrets/tls/ca.pem --resolve filtre.example.internal:443:127.0.0.1 \
        -H "Authorization: Bearer $T" \
        -X POST https://filtre.example.internal/api/v1/nodes -d '{"name":"dns1"}'
   # write the returned "token" to secrets/node_token
   docker compose up -d adfilter-dns
   ```

5. **Status page:** nodes connected, snapshot versions current, no alerts.

## 5. Second DNS node (dns2)

The second node runs only `adfilter-dns` from `deploy/dns2/docker-compose.yml`.
It needs TCP 8443 and 9443 to the filter server (open those two ports only to
the node's address, see "Restrict ports" in section 4), UDP/TCP 53 to the AD
DNS servers and upstream resolvers, and port 53 free locally. Only three secrets
are copied: its own `node_token`, `clickhouse_node_password` and `tls/ca.pem`.
The image is built on the filter server and moved with `docker save` /
`docker load`, so the node needs no source code or internet access. Create its
token the same way as for dns1 with `{"name":"dns2"}`. See "Uzak DNS düğümü
(dns2)" for the directory layout, update and rollback procedure.

## 6. Group policies

1. **Root certificate** (computer GPO): see section 2.
2. **Heartbeat** (user GPO, Preferences → Scheduled Tasks): run as
   `%LogonDomain%\%LogonUser%`, "run only when user is logged on", trigger at
   log on repeating every 5 minutes indefinitely, action
   `C:\Windows\System32\curl.exe` with arguments
   `-s --negotiate -u : --ssl-revoke-best-effort --max-time 15 https://filtre.example.internal/api/heartbeat`,
   stop after 1 minute. Use the FQDN, not an IP: Windows derives the SPN from
   the URL. To hide the console window run it through
   `conhost.exe --headless`.
3. **Logoff script** (user GPO): `curl.exe` with
   `-s --negotiate -u : --ssl-revoke-best-effort --max-time 15 -X POST https://filtre.example.internal/api/logoff`.
4. **Local intranet zone** for the web UI so browsers do Kerberos SSO
   (`https://filtre.example.internal` → zone 1). Firefox:
   `network.negotiate-auth.trusted-uris`.
5. Optional: Firefox policy `DNSOverHTTPS` disabled and locked. The filter
   already answers NXDOMAIN for `use-application-dns.net`.

Link the heartbeat and logoff GPOs to a pilot OU first.

## 7. Pilot and cut-over

During the pilot the existing resolver keeps serving everyone; only pilot PCs
are pointed at the filter nodes and can be reverted one by one. Verify on a
pilot PC:

```bat
curl.exe -s --negotiate -u : --ssl-revoke-best-effort --max-time 15 https://filtre.example.internal/api/heartbeat
klist get HTTP/filtre.example.internal
nslookup <blocked domain>
```

Cut-over, in order:

1. **DC:** forward the DC's external queries to the filter nodes and create a
   rule for the DC's IP ("DC üzerinden bypass").
2. **DHCP:** set the clients' DNS servers to dns1 and dns2, VLAN by VLAN.
3. **Router (MikroTik example):** `deploy/mikrotik/adfilter.rsc` redirects
   port 53 to the nodes and blocks DoT (853) and known DoH resolvers;
   `adfilter-remove.rsc` reverts it. Remove any existing port-53 redirect for
   the old resolver first.
4. **Graylog:** open a GELF TCP input, enter it under Settings → Graylog and
   add the suggested event definitions ("Graylog (GELF)").

## 8. Rollback

Each step is independent: DHCP back to the old resolver (`ipconfig /renew` on
clients), import `adfilter-remove.rsc`, restore the DC forwarders, unlink the
heartbeat/logoff GPOs, `docker compose stop` on the filter server (volumes and
backups remain). While the filter server is down the DNS nodes keep answering
from their last snapshot; DHCP must be reverted only if the node servers
themselves are down.

## 9. Web UI and roles

The UI is served at `https://filtre.example.internal/` on the same port as the
API. Pages: Dashboard, Reports, Status, Rules, Active sessions, Query log,
Policies, Lists, Categories and sources, Audit log, Settings. The UI text is
Turkish; the names below are translations.

**Roles** come from AD security groups, matched by SID (the name is only
displayed). A user in several groups gets the union of the permissions.

| Group (default) | Permission | Scope |
|---|---|---|
| `DNSFilter-Admins` | `manage` | All administration; raw logs are **not** included |
| `DNSFilter-Viewers` | `view` | Dashboard totals, reports (without the per-user report), status, rules (user rules hidden), policies, read-only simulation |
| `DNSFilter-LogViewers` | `logs` | Raw query logs, active sessions, most active users, per-user report; not granted to Admins automatically |

The mapping changes only in the configuration (`web.roles` in `api.yaml` or
`ADFILTER_WEB_ADMINS`, `ADFILTER_WEB_VIEWERS`, `ADFILTER_WEB_LOG_VIEWERS`,
comma separated, names or SIDs). It is read-only in the UI and the API, so an
administrator cannot grant themselves access to raw logs. Names are resolved
to SIDs at start-up; a name that cannot be resolved (DC unreachable, missing
group, distribution group) grants nothing and is shown as a warning. Nested
groups work (`tokenGroups`).

**Login.** The UI first tries Kerberos SSO (`GET /api/auth/sso`, same keytab
and SPN as the heartbeat); browsers send the ticket only for sites in the
Local intranet zone (section 6). Otherwise a login form is shown and the
password is checked with an LDAPS simple bind. Machine accounts, disabled
users and users outside the role groups cannot log in. The API reads the
account's `badPwdCount` and the domain lockout threshold before every bind and
returns `429` instead of a bind that would lock the account; there is also a
per-user limit (5 failures per 15 minutes) and a per-IP limit (20 per
15 minutes). Sessions last 8 hours with a 30-minute idle timeout; group
membership is re-read every 10 minutes and a user removed from the role groups
is logged out.

**Admin tokens** (`secrets/admin_token`, `Authorization: Bearer`) are the
emergency path when the DC is unreachable (the login form then returns `503`).
Every use is written to the audit log. They can be disabled in Settings
("admin tokens allowed").

**Rules page.** A rule carries one or more selectors (user, group, IP or
subnet; "search directory" fills the SID), a policy, an optional schedule
(several time ranges, overnight ranges allowed), a locked flag and an
enabled flag. Priority is the row order (drag and drop). The side panel
simulates a lookup for an IP, an optional user and a domain and highlights the
rule that would apply; the simulation with a user needs `manage` or `logs`.
Rule numbers (`#17`) are stable and appear in the query log and on the block
page.

**Query log.** Filters by user, IP or subnet, domain, action, category, group,
node, policy, rule and time; a live view polls every 2 seconds. The row detail
shows why a name was blocked: rule, policy, category, matching list entry and
CNAME. Users with `logs` but without `view` see rule and policy numbers
instead of names. Every search and every live-view start is written to the
audit log; a "live" request that reaches further back than the audited start
is audited again.

## 10. Policies, categories, lists and the block page

**Policies** hold the blocked categories, SafeSearch, the "allowlist only"
mode and the block response (NXDOMAIN, `0.0.0.0`, or the block page). The
default policy applies when no rule matches. Resolution order for a query:
locked rules, user rules, group rules, IP/subnet rules, default policy;
within a policy: DoH canary → allowlist → (allowlist-only: block) → blocklist
→ categories → SafeSearch.

**Categories and sources.** 19 sources are defined at install time: the UT1
lists (`adult`, `gambling`, `malware`, `phishing`, `cryptojacking`, `hacking`,
`warez`, `vpn`, `publicite`, ... every 24 hours), Hagezi Pro (ads and
tracking) and Hagezi TIF (malware and phishing, every 6 hours). More can be
added in the UI: another UT1 category by name, or any URL in plain, hosts or
adblock format. Per category you can override the block response; by default
the ad and malware categories answer `0.0.0.0` so that pages fail fast instead
of showing the block page.

The updater downloads over `https://` to public addresses only (see section 4
for `ADFILTER_UPDATER_ALLOW_INSECURE` and the proxy). A list that is empty,
malformed or larger than 1 GB is rejected and the previous list stays. If the
domain count drops by more than half, the list is held as "pending approval"
until an administrator clicks "apply anyway"; the approval is audited. With
the updater disabled (`ADFILTER_UPDATER_ENABLED=false`, offline sites) lists
are uploaded with `PUT /api/v1/categories/{id}/list`.

**Lists** (central allow/block list) live in their own menu, not inside the
policies. Each entry has a type, a domain (subdomains included; there is no
exact-match type), a scope (all policies, all except allowlist-only policies,
or selected policies), a note and an optional expiry. Conflict rule when both
an allow and a block entry match a name: the more specific name wins; for the
same name the narrower scope wins; for the same name and scope block wins.
Expired entries are removed from the nodes within 30 seconds. Changes are
audited and also logged as `event=list_entry_changed` for Graylog alarms.

**Allowlist-only policies** block everything not on the allowlist (categories
are not applied). The AD domain, reverse zones, the filter name and exempt
domains are never affected, so a PC without a session still finds the DC. A
starter list for Windows and Microsoft 365 is in
`deploy/allowlist/windows-temel.txt`: paste it into Lists → "New entry" with
type allow and scope "selected policies". It was compiled from Microsoft's
documented endpoints and must be completed during the pilot from the most
blocked names (`match_kind = 'not_allowlisted'` in the query log).

**Block page.** No extra IP is needed. The "block page IPv4" in Settings is
the filter server's address; blocked names resolve to it and the API tells
the request apart from the UI by Host header and TLS SNI: UI and API only for
the panel name, block page (`403`) for any other name, on both 443 and 80.
Browsers show a certificate warning on HTTPS (no on-the-fly certificates);
HTTP shows the page directly. The page recomputes the decision for the client
IP and domain and shows the domain, category, rule, policy, user (not on
shared hosts), IP and time, plus an "request access" `mailto:` link when an
address is set in Settings. The page is rate limited to 60 requests per minute
per client IP. Ports 80 and 443 of the filter server must be reachable from
the client networks.

**SafeSearch** is enabled per policy and rewrites Google, YouTube (moderate),
Bing and DuckDuckGo to their documented safe hostnames with a CNAME. A blocked
category wins over SafeSearch.

**Sessions and DNS settings** (Settings → DNS and sessions, `manage`): default
policy, time zone, session TTL (default 15 minutes, maximum 24 hours), block
response TTL, exempt domains (reverse zones, the filter name and the block page
name are always exempt; add the AD domain so that the simulation is right for
internal names), logging of exempt queries and **shared hosts** (terminal
servers, NAT addresses): on these addresses heartbeats do not create a
session and only IP rules and the default policy apply. RADIUS/hotspot
sessions never match user rules.

## 11. Status page and alerts

The status page (`GET /api/v1/status`, `view`) refreshes every 15 seconds and
shows: nodes (connected, applied snapshot version against the current one,
missing lists, query-log queue and dropped rows, ClickHouse writes, disk
spool, last emergency period), directory (LDAP connection, keytab and AD
KVNO, unresolvable Kerberos tickets in the last 10 minutes), ClickHouse and
Graylog reachability, certificates (filter, internal CA root, DC LDAPS;
remaining days), list updates and the alerts of the last 7 days.

E-mail alerts (Settings → E-mail → Alerts) are evaluated every 30 seconds.
Each alert key (for example `node_down:dns1`) is sent **once** when it starts
and once more as "resolved"; the state is kept in PostgreSQL so a restart does
not resend. The same events go to Graylog as `event:alert_firing` /
`alert_resolved`.

| Alert | Condition | Severity |
|---|---|---|
| Node disconnected | A node seen before has been disconnected for 2 min | Critical |
| Node lagging | Applied snapshot behind the current version for 5 min | Critical |
| PostgreSQL unreachable | 30 s (`database_down`); the API closes node streams, nodes keep their sessions as in an outage; the e-mail is sent after the database returns | Critical |
| State build failed / rule skipped | Current state cannot be compiled, or an invalid rule or session was skipped | Critical / Warning |
| Node ran in emergency mode | Reported by the node when it reconnects | Critical |
| Directory (LDAP) unreachable | 5 min of consecutive failures | Critical |
| Keytab problem | Unreadable keytab, KVNO mismatch, ≥ 5 undecryptable tickets in 10 min | Critical |
| List update failing / pending approval | 3 consecutive failures / domain count halved | Warning |
| ClickHouse unreachable / near memory limit / node cannot write | 2 min / 85 % of the server limit / last write failed | Critical / Warning / Warning |
| Disk spool filling | Spool above 50 % | Critical |
| Upstream DNS not answering | A configured forwarder failed repeatedly | Warning |
| Certificate expiring | Less than 21 days (3 days or less: critical) or unreadable | Warning / Critical |

Thresholds are in `api.yaml` under `alerts:`. The API cannot e-mail about its
own outage; for that use the Graylog event `control_plane_down`, which the
DNS nodes send directly ("Graylog (GELF)" in the Turkish guide).

Metrics: Prometheus on `https://<filter>:8443/metrics` (bearer token in
`secrets/metrics_token`, allow list `ADFILTER_METRICS_ALLOW`); CoreDNS
metrics on the nodes (loopback only).

## 12. Personal data

The filter processes personal data by design; know where it is before going
live.

| Where | What | Retention |
|---|---|---|
| ClickHouse `dns_log` | Every query: time, user name, client IP, queried name, decision | 90 days by default (Settings, up to 1095) |
| ClickHouse hourly summaries | Per user × IP × category and per blocked domain | 365 days by default (Settings, up to 3650) |
| PostgreSQL `sessions`, `radius_people` | Current IP → user mapping, groups; RADIUS/hotspot identities and display names | Session TTL; RADIUS identities as long as the logs |
| PostgreSQL `audit_log` | Administrators' names and IPs, log search filters (user, IP, domain), changes | 365 days by default (`ADFILTER_AUDIT_RETENTION_DAYS`) |
| Graylog (GELF) | Service events with user name and client IP (`session_open`, failed logins, audit); **not** the DNS query log | Graylog's own retention; enable TLS for the GELF input if it crosses networks |
| Container logs (stdout) | The same service events | Docker json-file, 5 × 20 MB per container |
| Backups | See section 13 | `ADFILTER_BACKUP_KEEP_DAYS` |

Access is split on purpose: user names in logs, sessions and per-user reports
need the `logs` permission, which administrators (`manage`) do not get
automatically; including the per-user report in the scheduled e-mail, or
changing its recipients while it is included, also needs `logs`. RADIUS user
names (which may be national ID numbers) are masked everywhere, including the
block page (`*******1234`); revealing one needs `logs` and is audited. On
shared hosts no user name is recorded or shown. Shortening a retention period
deletes the older data in the background.

## 13. Backup and restore

> **Backups contain personal data and are not encrypted.** The PostgreSQL
> dump holds active sessions (IP → user name), RADIUS identities, web session
> summaries and the audit log. The ClickHouse summary files
> (`dns_clients_hourly`, `dns_blocked_hourly`) hold hour × user × IP ×
> blocked domain for the whole summary retention (365 days by default). Keep the backup directory readable only by the operators
> (0750, owner 65532), encrypt copies that leave the server (`age`, `gpg`, an
> encrypted share) and choose the retention according to your data protection
> policy.

`adfilter-backup` runs daily at `ADFILTER_BACKUP_TIME` (02:30) and deletes
backups older than `ADFILTER_BACKUP_KEEP_DAYS` (14; the newest is always kept):

```
<ADFILTER_BACKUP_DIR>/
  20261016-023000/
    postgres.dump              pg_dump -Fc: rules, policies, settings, sessions, audit, alerts, node tokens
    clickhouse-schema.sql      ClickHouse schema
    clickhouse/*.native.gz     hourly summary tables (dashboard and reports)
    manifest.json              time, SHA-256 of every file, row counts
  last-status                  "OK <time> <backup>" or "FAILED <time> <error>"
```

Raw query logs (`dns_log`) and category lists are **not** backed up; the
summaries are enough for the dashboard and the updater downloads the lists
again. A failed backup is attempted up to 3 times in total (the first plus
two retries), one hour apart. Copy the backups to
another server (nightly rsync) and keep `secrets/` separately: it is not in
the dump, and without `secrets/secret_key` (which encrypts the SMTP password)
the restored system needs the SMTP password entered again.

```sh
docker compose run --rm adfilter-backup once    # back up now
docker compose run --rm adfilter-backup list    # list backups and verify checksums
cat backups/last-status
```

Restore (server loss or corrupted data; tested by deleting both volumes):

```sh
# 1. stop the services; start the databases empty
docker compose stop adfilter-dns adfilter-api
docker compose rm -sf postgres clickhouse
docker volume rm adfilter_pgdata adfilter_chdata   # only when rebuilding from scratch
docker compose up -d --wait postgres clickhouse
# 2. restore (backup name from: adfilter-backup list)
docker compose run --rm adfilter-backup restore-postgres 20261016-023000
docker compose run --rm adfilter-backup restore-clickhouse 20261016-023000
# 3. start
docker compose up -d
```

`restore-postgres` verifies the checksums and restores the whole database in
one transaction; the API must be stopped. `restore-clickhouse` creates missing
tables and loads the summaries; hours already present are not counted twice.
Node tokens are in PostgreSQL, so the nodes reconnect with their existing
tokens.

**Upgrades:** `docker compose build && docker compose up -d` on the filter
server; for dns2 move the new image with `docker save` / `docker load` and
update API and nodes in the same maintenance window (an older node ignores
newer list-entry fields). Nodes keep answering from their last snapshot while
the API restarts.

## 14. Troubleshooting

| Symptom | Check |
|---|---|
| Heartbeat returns `401` on a pilot PC | `klist get HTTP/filtre.example.internal` must return a ticket: the SPN must be on the service account (section 3), the URL must use the FQDN, and the client clock must be within 5 minutes of the DC. On the server, status page → directory → "unresolvable tickets" and a KVNO mismatch mean the keytab was exported before a password change: export it again |
| Heartbeat returns `200` but no session appears | The client address is in `shared_hosts`, or the response says "shared host". Check the Active sessions page with `logs` |
| Login form instead of SSO | The site is not in the browser's Local intranet zone (section 6, step 4), or the PC is not domain joined. Firefox needs `network.negotiate-auth.trusted-uris` |
| Login form returns `503` | DC or LDAPS unreachable (status page → directory). Use the admin token until it is back |
| Login form returns `429` | The account is one failed attempt away from the AD lockout threshold, or the per-user / per-IP limit was reached; wait for the observation window |
| Node not connected | On the node: `docker compose logs adfilter-dns`; TCP 8443 to the filter server must be open for the node's address, `secrets/node_token` must match a token created with `POST /api/v1/nodes`, and `tls/ca.pem` must be the internal CA root |
| Node connected but "lagging" | The node could not compile the new snapshot; read the node log. The previous snapshot stays in effect |
| No query logs, log search empty | The node cannot reach ClickHouse on 9443: check the status page (node → ClickHouse writes, spool) and the `DOCKER-USER` rule in section 4 (a rule without `-i` also cuts the compose-internal connection) |
| A list shows "pending approval" | Its domain count dropped by more than half. Compare with the source; "apply anyway" if the drop is genuine |
| A list shows "error" | Updater log and `adfilter_list_updates_total{result}`; with an internal mirror set `ADFILTER_UPDATER_ALLOW_INSECURE=true` |
| Block page shows a certificate warning | Expected on HTTPS: the filter cannot present a certificate for the blocked name. HTTP shows the page without a warning |
| Block page not shown at all | The category or policy answers `0.0.0.0` or NXDOMAIN (by design for ads and malware), or ports 80/443 of the filter are not reachable from the client VLAN |
| A site is blocked by mistake | Query log row detail (rule, category, list entry, CNAME) or the simulation on the Rules page; add an allow-list entry with the right scope. Pilot: the most blocked names in the last 24 hours in Reports |
| Users lose their policy during an API outage | Nodes keep sessions for up to 8 hours without the API (`session_hold`); after that, user and group rules fall back to the default policy until heartbeats resume |
| E-mail alerts not arriving | Settings → E-mail → "send test e-mail"; SMTP failures are retried after 5 minutes; the API cannot alert about its own outage (use Graylog `control_plane_down`) |
| Backup `last-status` says FAILED | `docker compose logs adfilter-backup`; the backup directory must be writable by UID 65532 |
