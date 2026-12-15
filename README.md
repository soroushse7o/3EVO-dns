# device-dns

**English** | [فارسی](README.fa.md)

A self-hosted personal DNS control plane with **per-device identity**, roles, rules, and query activity. It exposes a DNS-over-HTTPS (DoH) endpoint and an optional local DNS agent, so a device keeps working after its IP changes. The default policy is configurable and defaults to **allow**; **block / whitelist-only** mode is available in the panel and via `PATCH /api/settings`. With allow, no rule resolves everything. This is intended for personal/self-hosted use, not as a multi-tenant SaaS.

> **English is the canonical README.** The Persian translation is a separate file: [README.fa.md](README.fa.md).

## What this solves

- Device identity is independent of IP. DHCP changes, CGNAT, or moving a device do not change its identity; the device presents its token/ID.
- More than simple connection blocking: you can manage users/roles, per-device and global rules, priorities, and query logs.
- DNS and a filtering agent can work together, but this project is only the DNS layer. It does not replace a firewall/antivirus/VPN. Make sure the client actually uses this DNS and cannot silently bypass it.
- DoH on `/dns-query` with either:
  - `Authorization: Bearer <device-token>`, or
  - HTTP Basic auth with `username = device ID`, `password = <device-token>` (useful for iOS apps such as AdGuard that have username/password fields).
- Optional local agent on UDP/TCP port 53 that forwards DNS to the DoH endpoint with the device token.
- systemd installation on Linux, including a hardened unit, data directory, admin-password file, uninstall/purge, and a one-line remote installer (`install-remote.sh`) that downloads a release package.
- Devices can record a platform (`ios`, `android`, `linux`, `windows`, `other`); the panel shows platform-specific enrollment guidance and keeps the token/ID for any OS. Platform is metadata — the actual client/app/agent configuration is still up to the device.

## Features

- DoH endpoint with Bearer and Basic auth; every authenticated request is attributed to a device.
- DoT and DoQ on TCP/UDP 853 with device client certificates (mTLS); SPKI SHA-256 maps to the device, and unauthenticated connections are refused.
- Multiple DoH nodes and `proxy` rules that route matching domains to a chosen node; node priority and enabled/disabled state.
- Optional TOTP second factor and optional LDAP user authentication for the panel.
- Optional ACME (HTTP-01) TLS for the panel/DoH; DoT/DoQ can reuse the ACME cert.
- OpenAPI document served at `GET /api/openapi.yaml` (and checked by tests).
- Panel roles:
  - `admin`: users, passwords, devices, rules, logs, summary.
  - `operator`: devices, rules, logs; **not** user management.
  - `viewer`: read-only.
- Rules: global or per-device, `allow`/`block`/`proxy`/`exit`/`l4`, pattern, priority, enabled state, note, and L4 protocol/destination/port for `l4`.
- Precedence: **device block > device allow/proxy > global allow/proxy > global block > default allow**. Lower `priority` wins; if priority ties, proxy beats allow at the same tier, then creation order is the tiebreaker.
- Default policy: **allow** by default, or **block** (whitelist-only) selected in the panel or via `PATCH /api/settings`. With block, only explicit allow/proxy/exit/l4 rules resolve; unmatched queries return NXDOMAIN. The setting is persistent in `data.json` and can be changed without restarting.
- Query logs: last 1000 entries with timestamp, device, domain, qtype, action, upstream, and the rule/pattern that produced the decision (`default` if none). Filters by device/action. Device query/blocked counters and last-seen are stored.
- Atomic JSON persistence (`data.json`): temp file + rename with file/directory fsync; password/token hashes are stored. An empty `data.json` is treated as a new empty store.
- Login throttling per IP and per username (in-memory, 10 failures / 10 minutes), and revocation of all sessions for a user after a password reset.
- Rule patterns are validated: trailing dots normalized, IDNs converted to A-labels, URLs/paths and malformed globs rejected.
- Local DNS agent uses a bootstrap resolver (`-agent-bootstrap`, default `1.1.1.1:53`) to avoid a loop when the system resolver is the agent, and truncates UDP answers to the client's EDNS/512-byte limit.
- Local DNS agent (UDP/TCP 53) that forwards queries to DoH with a device token.
- Tools `tools/dnsq` (plain DNS client) and `tools/dohq` (DoH client with Bearer or Basic auth) for verification.
- `/api/health` unauthenticated liveness endpoint with no sensitive data.
- Security headers on HTTP responses (CSP, nosniff, frame denial, referrer policy, etc.); no-store for API/DoH responses.

### v1.1: multiple nodes, proxy rules, mTLS DoT/DoQ, TOTP, LDAP, ACME

- **Multiple DoH nodes + proxy rules.** A rule with `action: proxy` and `node_id` sends matching queries to that node's DoH endpoint. Nodes have priority (lower wins); disabled nodes are excluded. Fallback to the normal upstream path is intended when a node is unreachable; monitor/log this because a silent fallback can bypass an intended policy.
- **DoT (TCP 853) and DoQ (UDP 853) with mTLS.** Each device gets a client certificate issued by the built-in CA. The server maps the leaf certificate's SPKI SHA-256 to `Device.CertSHA256`; unknown/invalid certificates are refused. DoT uses DNS wire format with a 2-byte length prefix; DoQ uses the same length-prefixed DNS messages over QUIC streams.
- **Device certificate enrollment.** `POST /api/devices/{id}/certificate` (admin) returns a certificate, private key, SPKI SHA-256, and expiry. The key is returned once. Store it in the device/agent secret store.
- **TOTP.** Optional second factor for panel users. Enrollment returns a QR image, otpauth URI, and secret; login requires `totp` when enabled. Replay within the same 30-second step is rejected.
- **LDAP.** Optional LDAP/LDAPS authentication for panel logins. The service bind account searches for the user; the supplied user password is then bound. The username must exist and be active in the panel. LDAP is an authentication source only — there is no automatic group/role mapping in this version.
- **ACME.** Optional `-acme-domain` (comma-separated for multiple names) obtains/renews an HTTPS certificate and serves the panel/DoH on `-acme-tls-listen`; DoT/DoQ reuse the same certmagic TLS config with mTLS. By default it uses HTTP-01 and requires inbound port 80 plus a DNS record that points directly at the server. In ACME mode the panel also listens plain HTTP on `-listen` (installer default `0.0.0.0:8080`) so a Cloudflare origin can point there; keep the edge HTTPS-terminated and restrict the origin as appropriate. With `CF_API_TOKEN` (or `-cloudflare-token`) it uses Cloudflare DNS-01, which also works for Cloudflare-proxied names. You need a real domain (not an IP). If ACME is not configured, use `-cert/-key` or a reverse proxy.

### v1.2: SmartDNS exit nodes and TLS SNI passthrough

- **Exit nodes.** An exit is a separate IP/port where clients are expected to connect (normally 443). DNS rules with `action: exit` and `exit_node_id` return that address for A/AAAA queries instead of an upstream address. This is SmartDNS: the client gets the exit IP, and the exit carries traffic to the original destination.
- **Exit proxy.** The same binary can run an SNI exit proxy with `-exit-listen :8443` (or `:443` on a dedicated exit host) and `-exit-dest-port 443`. It reads the TLS ClientHello, checks that an enabled exit rule matches the SNI, then relays the original TLS bytes to `sni:443` without terminating TLS or reading the HTTP request.
- **Exit API.** `GET/POST /api/exits`, `PATCH /api/exits/{id}` for enable/disable, and `DELETE /api/exits/{id}` (rejected while an exit rule references it). Rule creation accepts `exit_node_id`; the panel shows exit rules in the rule list.
- **L4 rules.** `action: l4` with `l4_protocol`, `l4_destination`, and `l4_port` returns the exit IP and relays TCP/UDP on that exit port. The panel exposes L4 fields; the API accepts them on `POST /api/rules`.
- **Plain DNS.** Optional `-plain-dns-listen` with source-IP allowlisting for routers/consoles that cannot use DoH/DoT/mTLS; same policy engine and default action.
- **Groups.** Selectors (`pattern` domain/wildcard, `regex`, or comma-separated `geosite` domains) map to one or more exits. Explicit rules still take precedence; groups fill in when no rule matches. Groups are CRUD-able in the panel and via `/api/groups` or `/api/v2/groups`.
- **Exit agents + health.** Agents are mTLS clients (client CA) that run SNI/L4 on their own host and heartbeat the panel. Exits have `last_seen`; group selection skips stale/disabled exits and fails closed if a matching group has no healthy exit. `/api/agents` manages agents; `/api/agent/config` and `/api/agent/heartbeat` are the mTLS control plane.
- **L4 on agent.** The agent receives explicit and group rules, starts SNI passthrough and per-rule TCP/UDP listeners, and relays to the configured destination. Manual tests covered TCP HTTP, UDP echo, and failover between two exits.
- **Scope.** Exit `action: exit` is TLS/HTTPS SNI passthrough. `action: l4` adds TCP/UDP relay on a per-rule exit port. A separate exit node in a reachable country is still required for actual bypass; DNS and exit on the same host does not change the route.
- **Data migration.** `Exits` is additive; existing `data.json` loads with exits initialized empty. Existing rules keep working.

### v1.3: default policy, L4 TCP/UDP relay, plain DNS for routers/consoles

- **Default policy / whitelist-only.** `Data.DefaultAction` is persisted (`allow` or `block`; default `allow`). `PATCH /api/settings` with `{"default_action":"block"}` makes unmatched queries return NXDOMAIN; explicit `allow`, `proxy`, `exit`, and `l4` rules still work. The panel has a **Default policy** card. This is available immediately and is useful for testing strict filtering/allowlists.
- **L4 TCP/UDP relay.** An L4 rule has `l4_protocol` (`tcp`/`udp`), `l4_destination` (`host:port`), and `l4_port` (the port clients use on the exit). DNS returns the exit IP; the client must use `exitIP:l4_port`. The exit process listens on that port and relays TCP or UDP to the destination. One rule owns one protocol/port; do not share a port between L4 rules. UDP keeps a per-client flow mapping and replies to the original client. The L4 relay is started in-process and reconciled when rules are created/enabled/deleted via the API.
- **Plain DNS for routers/consoles.** `-plain-dns-listen :53` (or another address) starts an unauthenticated UDP/TCP DNS listener with the same rules/default policy. It is source-IP restricted; `-plain-allow-cidrs` defaults to loopback/private ranges. Routers/consoles usually cannot use DoH/DoT/mTLS or a device token, so plain DNS is the practical path for them. Use it only on a trusted LAN/VPN, or explicitly allow the client CIDRs. Logs use a synthetic `plain <ip>` device; per-device rules are not applicable to plain clients.
- **Migration.** `DefaultAction`, L4 fields, and exits are additive. Existing `data.json` loads with `allow` and empty exits; old rules keep working. The installer accepts `PLAIN_DNS_LISTEN` and `PLAIN_ALLOW_CIDRS` (and persists `EXIT_LISTEN`/`EXIT_DEST_PORT`).

### v1.4: groups, API v2 aliases, and panel group management

- **Groups.** `Group` selectors can be `pattern` (domain/wildcard), `regex`, or `geosite` (comma-separated domain patterns). A group has an ordered list of exits; the first enabled exit is selected. Groups are evaluated after explicit rules and before the default policy, so explicit allow/proxy/exit/l4 rules still win. Groups can also carry L4 protocol/destination/port. `GET/POST/PATCH/DELETE /api/groups` and `/api/v2/groups` manage them; the panel has a Groups card.
- **API v2 aliases.** `/api/v2/groups`, `/api/v2/exits`, `/api/v2/rules`, `/api/v2/devices`, and `/api/v2/summary` expose the same data with an explicit `api_version: 2` summary. v1 routes remain available.
- **Data model.** `Data.Version` is now 6 and `Groups` is persisted; old data loads with an empty group list. Groups are additive and do not change existing rules.
- **Catalog.** `data/catalog/README.md` defines the catalog format/requirements. The 171+ Swiss list is not fabricated here: it must be supplied with source, version, and license; the format is ready to ingest.

### v1.6.1: single-page functional panel

- Replaced the dashboard/sidebar/tabs with one scrolling panel: Devices, Exits & agents, Groups & rules, Query logs and Users. No metrics grid, quick actions, checklist or decorative overview; the page is a working tool, not a showroom.
- Each section is a clear card with its own form/list. Logins, device enrollment modals, token copy, TOTP/cert modals, logs filters and all API routes are preserved. Admin-only user management is hidden for operators/viewers; viewers can still read the data.
- Fixed a startup/runtime null reference (`#who`) that left the panel stuck on the login screen. Responsive single-column layout with no horizontal overflow at phone widths; cache-busted static assets.

### v1.5.1: API v2 settings/logs, ACME renew control, tool fix

- `/api/v2/settings` and `/api/v2/logs` are explicit v2 aliases; `/api/v2/summary` now includes agent count. v1 routes remain.
- `POST /api/acme/renew` (admin) calls certmagic `ManageSync` for the configured domains. It is a maintenance/renewal trigger, not a forced immediate re-issue; certmagic still applies its renewal window. The TLS config uses certmagic's cache/GetCertificate path, so renewed material is served without a process restart in the normal certmagic flow.
- Fixed `tools/mtlsclient` to FQDN-normalize query names (DoT/DoQ panicked on bare names).

### v1.5: exit agents, mTLS control, failover, L4 on agent, update/rollback

- **Agent control plane.** `ExitAgent` records a name/exit and the SPKI hash of its client certificate. `POST /api/agents` creates an agent; `POST /api/agents/{id}/certificate` returns a one-time cert/key from the local CA. The panel listens on `-exit-agent-listen` (default `127.0.0.1:9090`) with TLS client-certificate verification; `/api/agent/config` and `/api/agent/heartbeat` require that cert. The agent process (`-exit-agent-panel`, `-exit-agent-cert`, `-exit-agent-key`, `-exit-agent-proxy-listen`, `-exit-agent-dest-port`) fetches rules/groups, runs SNI passthrough and L4 TCP/UDP, and heartbeats every 15s.
- **Failover.** Exits carry `last_seen`; group evaluation selects the first healthy enabled exit in the group order. A stale heartbeat (>90s) or disabled exit is skipped. If a matching group has no healthy exit, DNS returns NXDOMAIN instead of falling through to allow. Manual test: two exits/agents, DNS selected A, stopped A, after the heartbeat timeout DNS selected B and the B agent served the SNI request.
- **L4 on agent.** Agent config includes explicit `exit`/`l4` rules and groups; the runtime starts SNI plus L4 listeners (TCP/UDP), including synthetic L4 rules for groups. Manual test: agent SNI TLS, TCP L4 HTTP 200, UDP echo reply, and failover SNI. Real game/lobby/ping still needs your game/client test; echo/HTTP is not a game benchmark.
- **Clients/portal.** Device cards/tokens remain for PC/phone; plain DNS uses source-IP allowlisting and logs `plain <ip>`. Token-based plain DNS is not a DNS wire format, so the practical binding is source IP (or DoH/agent token for clients that can use it). Auto-IP/portal enrollment is still a product surface beyond this build.
- **Panel/API v2/catalog/ACME/update.** Groups, agents, default policy, logs and settings are in the panel; `/api/v2/*` aliases and `/api/version` exist. `install.sh --rollback` restores `devdns.prev`; every install keeps a previous binary. ACME uses certmagic with DNS-01/HTTP-01 and background renewal; hot reload is certmagic's TLS cache, but renew/real-time reload has not been exercised against a staging CA in this environment. `data/catalog/README.md` defines the catalog format; the 171+ Swiss list is not fabricated and needs source/version/license.

## Request flow

```
client DNS (or app DoH)
   -> local agent (optional, port 53)
      -> this server's /dns-query
         -> authenticate device (Bearer or Basic)
            -> evaluate rules (device block/allow, global block/allow, default)
               -> forward to upstream resolver(s)
                  -> return answer + log query/rule/counters
```

- The server never identifies a device by source IP. A request without a valid device credential is rejected (401/403).
- The device token is stored only as a hash; the raw token is returned once when a device is created/rotated. Use the panel modal or your own secret store.
- If a device is disabled, or no valid credential exists, DNS fails closed rather than falling back to public DNS.

## Repository layout

```
main.go                          entrypoint: flags, store/API/DoH/agent startup
store.go                         users/devices/rules/logs, evaluation, persistence, migrations
dnsd.go                          DoH handler, Bearer/Basic auth, query logging
api.go                           REST API, sessions, roles, validation, health
agent.go                         local DNS agent -> DoH
policy.go                        rule pattern matching
policy_test.go                   wildcard/precedence-oriented unit tests
api_test.go                      end-to-end DoH/API/role/persistence tests
features_test.go                 DoT/DoQ mTLS, node proxy, TOTP replay, CA, OpenAPI tests
mfa.go                           TOTP enrollment/verification/replay protection
ca.go                            private CA for device/server certificates
ldap.go                          optional LDAP authentication
acme.go                          optional certmagic HTTP-01 TLS
docs/openapi.yaml                OpenAPI 3.1 document
Dockerfile / docker-compose.yml  container image and local stack
web/                             panel HTML/JS/CSS
install.sh                       Linux systemd installer/uninstaller
install-remote.sh                One-line release installer (curl | sudo bash)
deploy/systemd/devdns.service    reference unit (install.sh generates its own)
tools/dnsq/                      plain DNS test client
tools/dohq/                      DoH test client
tools/mtlsclient/                DoT/DoQ mTLS diagnostic client
dist/                            prebuilt binaries
Makefile                         build/test convenience targets
.github/workflows/ci.yml         CI: gofmt, test, vet, Linux build
```

The Go code is intentionally a small single-binary flat package for clarity, not a large service framework. Files are separated by responsibility (`store`, `dnsd`, `api`, `agent`, `policy`) and have focused tests.

## Build and test

Requirements: Go 1.26+ (the module declares `go 1.26.0`). Prebuilt binaries are in `dist/` for Linux amd64/arm64 and Windows amd64.

```bash
cd device-dns-panel
go test -count=1 ./...
go vet ./...
make build
# or:
make test
make vet
```

CI runs `gofmt`, `go test`, `go vet`, and a Linux build on pushes/pull requests.

`make` is optional; if it is not installed, use the equivalent `go build` commands (or the prebuilt `dist/` binaries).

Test coverage includes:

- rule precedence (device/global allow/block, tie-breaking);
- Basic auth and Bearer auth for DoH;
- API role enforcement for mutating endpoints (viewer/operator forbidden as appropriate);
- last-admin protection;
- legacy blocklist migration;
- wildcard matching (`example.com` vs `*.example.com`, `*.example.*`, `example.*`);
- query logs/counters surviving a store reload/restart.

Note: the development environment used for this project was Windows, so the Linux binaries were cross-built and the installer was syntax-checked. The Linux service itself must be exercised on your server with `sudo ./install.sh` and a real client.

## Linux deployment

### Quick install

Prerequisites: a Linux server (x86_64 or arm64), sudo/root, systemd, and a domain/DNS endpoint you control. Go 1.26+ is needed to build from source; otherwise use a binary from `dist/` or build on a machine with Go.

One-line install from the GitHub release (public repo/release):

```bash
curl -fsSL https://raw.githubusercontent.com/soroushse7o/3EVO-dns/main/install-remote.sh | sudo bash
```

This downloads `devdns-linux-amd64.tar.gz` or the arm64 package from the latest release, extracts it, and runs the normal systemd installer. For a private repo/release, either make the release public, set `GITHUB_TOKEN` and fetch the installer with token access, or use the checkout path below. The remote script also accepts `GITHUB_REPO`, `GITHUB_VERSION`, `LISTEN`, and `UPSTREAM`.

Optional installer environment (pass with `sudo VAR=value ./install.sh` or export before running the installer; `install-remote.sh` inherits them when invoked through a shell that preserves them):

```bash
sudo DOT_LISTEN=:853 DOQ_LISTEN=:853 ./install.sh
# ACME/HTTPS on 443 with HTTP-01 on 80:
sudo ACME_DOMAIN=dns.example.com ACME_EMAIL=you@example.com ./install.sh
```

`ACME_DOMAIN` accepts a comma-separated list and requires `ACME_EMAIL`, real DNS names, and inbound ports 80/443 for HTTP-01. The unit gets `CAP_NET_BIND_SERVICE` for that mode. For Cloudflare DNS-01 (works behind the orange cloud), set `CF_API_TOKEN` to a scoped API token with zone DNS read/write; the installer stores it in `/etc/devdns/cloudflare` (0640 root:devdns) and loads it via `EnvironmentFile`. DoT/DoQ use the same mTLS device-certificate model described below.

If the one-liner fails, do not paste the script into a file unless the URL line is intact. Use the one-liner, or download the script and debug it:

```bash
curl -fsSL https://raw.githubusercontent.com/soroushse7o/3EVO-dns/main/install-remote.sh -o /tmp/install-remote.sh
sudo bash -x /tmp/install-remote.sh
```

Check these first:

- The server must be a normal systemd machine (not a Docker container without systemd as PID 1). Run `ps -p 1 -o comm=`; it should print `systemd`.
- The installer extracts to `/var/tmp` (falling back to `/tmp`) so a `noexec` `/tmp` does not break execution.
- The release/version and architecture must exist. `GITHUB_VERSION=v1.0.0` pins the current release; `amd64` means `x86_64`, `arm64` means `aarch64`.
- If you see `Permission denied` when executing the extracted `install.sh`, `/tmp` or `/var/tmp` is mounted `noexec`; use a checkout with `sudo ./install.sh` or extract to a normal executable path.
- Send the exact error, especially the last 20 lines from `bash -x`, `journalctl -u devdns.service -n 50 --no-pager`, and `systemctl status devdns.service --no-pager -l`.

```bash
cd device-dns-panel
sudo ./install.sh
sudo cat /etc/devdns/admin-password
```

What the installer does:

- builds/installs the binary to `/usr/local/devdns/devdns` (or copies a dist binary when Go is unavailable);
- creates the `devdns` system user/group and data/config directories;
- writes the first admin password to `/etc/devdns/admin-password` (root:devdns, mode `0640`);
- writes the effective `LISTEN`/`UPSTREAM` to `/etc/devdns/env` (root:devdns, mode `0640`) so a reinstall without environment variables preserves them;
- creates and starts `devdns.service` with hardened systemd settings;
- defaults to listening on `127.0.0.1:8080` so the panel/DoH are not exposed directly.

After install:

```text
Panel on the server: http://127.0.0.1:8080/
Public panel/DoH:    https://dns.example.com/ (via your reverse proxy/Tunnel)
Admin password:      /etc/devdns/admin-password
Data:                /var/lib/devdns/data.json
```

`install.sh` selects the prebuilt binary with `-f` (not executable-bit dependent) and picks amd64/arm64 from `uname -m`; if your archive lost executable bits, run `sudo bash install.sh`.

The default listen address is **loopback**, not `0.0.0.0`. If you want direct LAN access without a proxy (not recommended without TLS):

```bash
sudo LISTEN=0.0.0.0:8080 ./install.sh
```

Only do that on a trusted isolated network; the panel has a login, but DoH credentials and traffic should still be protected with HTTPS in production. The installer does not open firewall ports.

If a previous install has data and an active admin, the admin password file is not applied. Change the admin password from the panel (Users -> reset password), not by overwriting the first-run file. This is intentional: an old password should not silently be replaced.

### Manual systemd / flags

The reference unit is `deploy/systemd/devdns.service`; `install.sh` generates an equivalent unit. The binary flags are:

```text
-listen              listen address (default 127.0.0.1:8080)
-data                state file (default data.json)
-upstream            comma-separated upstreams (default 1.1.1.1:53,8.8.8.8:53)
-admin-password      first-run admin password (avoid in shell history)
-admin-password-file read first-run admin password from a file
-cert/-key           TLS certificate/key (enables HTTPS)
-agent-only          run only the local DNS agent
-agent-listen        agent listen address (default 127.0.0.1:53)
-agent-server        agent DoH URL, e.g. https://dns.example.com/dns-query
-agent-token         agent device token
-agent-bootstrap     bootstrap DNS IP:port for resolving the DoH hostname (default 1.1.1.1:53)
-agent-insecure      skip TLS verification (development only)
-trusted-proxy       comma-separated CIDRs allowed to set X-Forwarded-For (default 127.0.0.0/8,::1/128)
-exit-listen         optional SNI exit proxy TCP listen address (e.g. :8443); enables the exit listener
-exit-dest-port      destination port used by the SNI exit proxy (default 443)
-plain-dns-listen    optional plain DNS UDP/TCP listen address for routers/consoles (e.g. :53)
-plain-allow-cidrs   comma-separated CIDRs allowed to use plain DNS (default loopback/private)
```

Manual example:

```bash
./devdns -listen 0.0.0.0:8080 \
  -data /var/lib/devdns/data.json \
  -upstream 1.1.1.1:53,8.8.8.8:53 \
  -admin-password-file /etc/devdns/admin-password
```

Use `-cert/-key` for direct HTTPS, or put Caddy/nginx/Cloudflare Tunnel in front. For plain DNS on port 53, run as root/CAP_NET_BIND_SERVICE and set `-plain-dns-listen :53`; the installer can persist `PLAIN_DNS_LISTEN` and `PLAIN_ALLOW_CIDRS`. The panel and DoH share the same host/port: `/` is the panel, `/dns-query` is DoH.

If the OS already binds port 53 (systemd-resolved, dnsmasq, etc.), stop/change that service before running the agent on port 53. Many clients only accept port 53 for system DNS; a high-port agent is mainly for testing/special clients.

### Backup, upgrade, uninstall

Back up `/var/lib/devdns/data.json` (contains password/token hashes, rules, and the last 1000 logs). Keep it private (`0600` or equivalent). To restore: stop the service, replace `data.json`, start the service. Tokens in the backup work as they were; rotate devices if the backup may have been exposed.

Upgrade: back up data, install the new binary/service (or replace the binary and restart), then verify `/api/health`, login, a device query, and the logs. If you run `install.sh` again with existing data, it restarts the service; the first-run admin password is ignored when an admin already exists.

```bash
sudo ./install.sh --uninstall          # stop/disable service, remove unit/binary
sudo ./install.sh --uninstall --purge  # also remove /var/lib/devdns and /etc/devdns
```

`--uninstall` keeps data/config by default; `--purge` removes them.

## Cloudflare

Your domain is on Cloudflare. Two practical paths.

### Option A: Cloudflare Tunnel (recommended; no inbound 8080)

`cloudflared` makes an outbound connection to Cloudflare and routes `dns.example.com` to `http://127.0.0.1:8080`. The panel and DoH are on the same hostname.

Quick CLI path:

```bash
cloudflared tunnel login
cloudflared tunnel create devdns
cloudflared tunnel route dns devdns dns.example.com
```

Use the generated tunnel/config and a `cloudflared` service (dashboard or `cloudflared service install`). In the ingress config, route the public hostname to:

```yaml
ingress:
  - hostname: dns.example.com
    service: http://127.0.0.1:8080
  - service: http_status:404
```

Or use Cloudflare Zero Trust > Networks > Tunnels and create a public hostname `dns.example.com` with service `http://127.0.0.1:8080`.

Notes:

- DoH must be reachable over HTTPS at `https://dns.example.com/dns-query`; POST is preferred. GET is accepted but may be cached/rate-limited.
- Do not cache DoH responses. The server sends `Cache-Control: no-store` for `/api/*` and `/dns-query`; keep Cloudflare cache/Page Rules from overriding this for the DoH host.
- If Bot Fight Mode/WAF challenges the hostname, exclude the DNS hostname or use a path/host that is not challenged. A 403/502/1016 from Cloudflare often means a proxy/WAF/cache/route issue, not the Go server.
- Keep SSL/TLS mode appropriate (Full/strict when Cloudflare connects to a trusted origin; with Tunnel, Cloudflare terminates TLS and connects outbound).
- The tunnel uses outbound connections; do not open port 8080 to the internet.

### Option B: DNS-only + Caddy/nginx

Create an A/AAAA record for `dns.example.com` pointing at the server. You can leave Cloudflare proxying off (grey cloud) and terminate TLS on the server, or proxy through Cloudflare with a correct origin certificate and Full (strict).

Caddy example:

```caddyfile
dns.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

Caddy obtains/renews TLS automatically. If Cloudflare is in front, ensure the origin certificate/SSL mode is consistent; the simplest robust setup is Tunnel, or DNS-only with Caddy/Let's Encrypt.

Firewall: allow SSH and (if direct) 80/443; if using Tunnel, do not expose 8080. Restrict the panel/DoH by network where possible. The API has authentication and login throttling, but this is not a full edge WAF/rate limiter; add edge protections for public exposure.

Nginx is also possible; proxy `/dns-query` and `/` to `127.0.0.1:8080`, disable request buffering for DNS if you observe issues, and set reasonable timeouts. Use a modern TLS config. Caddy is less error-prone for automatic certificates.

Verify in layers:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://dns.example.com/api/health
./tools/dohq/dohq -server https://dns.example.com/dns-query -token '<DEVICE_TOKEN>' -name example.com
```

If direct origin works but the public hostname does not, check Cloudflare route/hostname, SSL mode, cache, WAF, and whether the proxy preserves `Authorization` and POST bodies.

## Clients

### Local DNS agent (computers/routers)

Build/copy the Linux agent binary, create/obtain a device token in the panel, then run an agent-only instance. Example (run as root or a service with port 53 permission):

```bash
./devdns -agent-only \
  -agent-listen 0.0.0.0:53 \
  -agent-server https://dns.example.com/dns-query \
  -agent-token '<DEVICE_TOKEN>'
```

Point the OS/router DNS at the agent (`127.0.0.1` on the same machine, or the server IP/LAN IP). The agent forwards queries to DoH with the token; the server logs them under that device. If the agent cannot reach DoH, DNS fails rather than silently using another resolver.

`tools/dnsq` can test the agent directly:

```bash
./tools/dnsq -server 127.0.0.1 -name example.com -type A
```

Do not run two services on the same port 53. If the agent is on the same host as the panel, `127.0.0.1:53` is fine; the panel remains on 8080.

### iOS / AdGuard

iOS's native DNS profile generally cannot supply the custom HTTP header/Basic credentials required here, so it will get 401 (with `WWW-Authenticate: Basic realm="device-dns"`) or 403 for a disabled device. The practical path is an app that supports a custom DoH server with username/password, such as AdGuard for iOS (depending on version/settings):

1. Install/configure AdGuard for iOS (or another DoH client with HTTP Basic auth).
2. Add a custom DNS server / DoH URL:
   `https://dns.example.com/dns-query`
3. If the app exposes username/password:
   - username = **device ID** (shown in the panel device modal)
   - password = **device token**
4. If your app only accepts one generated URL and converts URL userinfo to Basic auth, you can test `https://<device-id>:<token>@dns.example.com/dns-query` on a real device. Treat that as a last resort: URLs/userinfo can leak into logs/history, so prefer separate username/password fields. The server itself accepts Basic auth and does not require the token to be in the URL.
5. Save/enable, then test with a domain blocked by a rule.

On iOS 27 Split Tunnel, Connectivity Assist can bypass the tunnel for some queries; test on both Wi-Fi and cellular and keep the DNS setting/route consistent. If the app does not support Basic auth for DoH, do not expose an unauthenticated endpoint; use a client/app that supports credentials or a different authentication design (e.g., mTLS/client certificate) and share the app/version.

iOS native profile limitation is deliberate: the panel does not have a separate unauthenticated "just give me DNS" mode. Fail-closed is safer than an open resolver.

### Android / Linux / Windows

The panel records a platform for each device and shows the exact server URL, device ID, and token in the enrollment modal. The platform is metadata; all platforms use the same DoH endpoint or the local agent.

- **Android:** use a DoH client app that supports a custom DoH server plus HTTP Basic auth (for example AdGuard for Android, depending on version/settings). Enter the DoH URL, username = device ID, password = device token. If the app only accepts one URL, URL userinfo can be tested as a last resort, but prefer separate fields because URLs can leak.
- **Linux:** copy the `devdns` Linux binary to the machine, run it as an agent, and point the OS resolver at `127.0.0.1:53`:
  ```bash
  ./devdns -agent-only \
    -agent-server https://dns.example.com/dns-query \
    -agent-token DEVICE_TOKEN
  ```
  Then configure `systemd-resolved`, `dnsmasq`, or the OS resolver to use `127.0.0.1:53`. Do not run two listeners on port 53. A DoH client with HTTP Basic auth is an alternative if the OS/app supports it.
- **Windows:** copy `devdns-windows-amd64.exe`, run the agent as a scheduled task/service (or use a DoH client with Basic auth), and point the DNS resolver at `127.0.0.1:53`:
  ```powershell
  .\devdns-windows-amd64.exe -agent-only `
    -agent-server https://dns.example.com/dns-query `
    -agent-token DEVICE_TOKEN
  ```
  Test on Wi-Fi and with VPN/split-tunnel settings enabled.
- **iOS:** see the AdGuard/client-app notes above; native profiles generally lack Basic auth.

### Other clients

- Desktop/browser: use the app/browser DoH setting with the same URL and credentials where supported; otherwise use the local agent.
- Router: run the agent on the router or a always-on LAN device; set the router DHCP DNS to that agent. Router firmware and NAT may affect this; test with `dnsq`.
- Any client that supports DoH with Basic auth can use the same URL/device token.

## Rules, roles, and activity

### Rule patterns

- `example.com` — the apex and all subdomains.
- `*.example.com` — subdomains only, not the apex.
- `*.example.*` / `example.*` — glob matching via `path.Match`; `*` also matches dots, so `example.*` can match `example.com.evil` (intentional; read the docs before relying on glob semantics).
- Matching is case-insensitive. Regex is not supported.

### Precedence

```
device block > device allow > global allow > global block > default policy (allow or block)
```

- Lower `priority` wins. Ties are broken by creation order (earlier rule wins).
- A device-level allow can override a global block; a device-level block cannot be overridden by an allow.
- Disabling a rule removes it from evaluation; deleting a device removes its rules (query logs remain, with the device name/history).
- No rule uses the configured default policy: **allow** or **block**. Choose **block** for whitelist-only behavior; then only explicit `allow`/`proxy`/`exit`/`l4` rules resolve. This is available now and is useful for testing strict filtering.

Examples:

- Global block `doubleclick.net` blocks it for all devices.
- Device allow `doubleclick.net` for phone: phone resolves it; other devices still block it.
- Device block `both.test` plus device allow `both.test` for phone: phone is blocked (device block wins).

### Roles

| Role | Devices | Rules | Logs | Users/passwords |
|---|---|---|---|---|
| admin | manage | manage | read/manage UI | manage |
| operator | manage | manage | read/manage UI | no |
| viewer | read | read | read | no |

The last active admin cannot be disabled/deleted. Passwords require at least 8 characters. Sessions are in-memory, HttpOnly, SameSite=Lax cookies, 12 hours; HTTPS should set the Secure cookie (the server infers it from TLS/`X-Forwarded-Proto` when appropriate). Restarting the process logs sessions out.

### Activity

The Logs tab shows the last 1000 queries: time, device, domain, qtype, action, upstream, and rule/pattern (or `default`). Filter by device/action. Device cards show query/blocked counters and last seen. Logs and counters are persisted with `data.json` and survive a restart (verified by a reload test).

Operational notes:

- Logs contain domains/devices, i.e., a visual privacy record. Protect `data.json`; restrict panel access; avoid logging tokens (the server logs request paths/status, not credentials or query domains in the access log).
- Configuration changes (users/rules/devices) are not a separate audit log in this release; current state and query logs are in `data.json`. Add an external audit/proxy log if you need immutable change history.
- Logs are written synchronously per query. That is fine for personal use; very high query rates may become disk-I/O bound. Batch/queue logs in a higher-throughput deployment.
- No per-device quota/rate limit in this release.

## Docker and API documentation

A container image is provided for the panel/DoH (and DoT/DoQ when the ports are exposed):

```bash
docker build -t devdns .
docker run --rm -p 8080:8080 -p 853:853/tcp -p 853:853/udp -v devdns-data:/data devdns
```

`docker-compose.yml` defines the same local stack with a named volume. The container runs a non-root user; on ports below 1024 (80/443 for ACME), use a reverse proxy or give the container/process the appropriate capability. DoT/DoQ on 853 does not need that capability.

The complete HTTP API is in `docs/openapi.yaml` (OpenAPI 3.1). It is embedded and served without authentication at `GET /api/openapi.yaml`. Key semantics:

- Device credentials: `Authorization: Bearer <token>` or HTTP Basic `deviceID:token` for DoH.
- Panel session: `devdns_session` cookie after `POST /api/login`; TOTP is sent as `totp` in the login JSON when enabled.
- Rules: `scope=device` requires `device_id`; `action=proxy` requires `node_id`; `action=exit`/`l4` require `exit_node_id`; `action=l4` also requires `l4_protocol`, `l4_destination`, and `l4_port`. Other actions must not include unrelated node/exit/L4 fields.
- `POST /api/devices/{id}/certificate` is admin-only and returns the private key once.
- `GET /api/logs` returns recent decisions; it is not a full packet capture.

If you need ACME inside Docker on ports 80/443, either run the container as root with the required capability, use a host reverse proxy (Caddy/nginx) that handles ACME and proxies to 8080, or use the systemd installer. The binary's `-acme-domain` mode expects to bind its own 80/443 ports on the host.

## Security and limitations

- Device tokens are bearer secrets. Anyone with a device token can resolve through that device and read its logs (if they also have panel access? No: DoH token alone cannot call the panel API; the panel API requires a user session). Rotate tokens if a device is lost/compromised.
- The panel API requires a user session; DoH requires a device token. Do not expose the panel without authentication/TLS. The installer defaults to loopback.
- The default policy is configurable (`allow` or `block`). The default is allow; choose block for whitelist-only/strict filtering. Even in allow mode, explicit rules and logs are available; block mode is the correct way to require allowlisting.
- No DNSSEC, DoT/DoQ upstream, HA, per-device quotas, or a client-specific mobile app in this release. Single-node JSON storage; use it for personal/small deployments.
- Linux service hardening is provided by the unit, but the server OS/firewall, TLS, and Cloudflare configuration remain your responsibility.
- This project was built/tested on Windows in the development environment; Linux binaries were cross-built and the installer syntax-checked, but the full Linux runtime/UI with your server and iOS app still needs an end-to-end test on the target machine.

## Troubleshooting

- **401/403 on DoH:** wrong/missing device token, wrong username (device ID), disabled device, or an app that cannot send Basic/Bearer. Check the exact DoH URL and the app's credential fields.
- **404 on `/dns-query`:** wrong path/hostname; the panel is `/` and DoH is `/dns-query`; check the Cloudflare route/proxy.
- **502/504/1016 from Cloudflare:** tunnel route, hostname, SSL mode, WAF/cache, or origin reachability. Test `https://dns.example.com/api/health` and direct `http://127.0.0.1:8080/api/health` on the server.
- **Domain resolves but not through this service:** client is using another DNS/VPN/filter; check OS/router settings, agent binding port 53, and that the filter app cannot override DNS.
- **NXDOMAIN/blocked:** check the rule/log; a block returns NXDOMAIN. If you expected allow, check device/global precedence and disabled rules.
- **No logs after restart:** confirm `data.json` is writable by the service user and that the service is using the same `-data` path. (Logs/counters are now persisted on each query; an older binary may not have this fix.)
- **Port 53 in use:** stop/disable the conflicting resolver (systemd-resolved/dnsmasq) or use a different agent setup; do not run two listeners on 53.
- **TLS errors:** certificate/hostname/SNI, Cloudflare SSL mode, or proxy not forwarding. Test direct origin and public hostname separately.
- **Sessions/logged out after restart:** sessions are in-memory by design; log in again.

---

Security note: this is DNS filtering/control, not a full firewall/antivirus. A device token grants DNS resolution for that device, not arbitrary server/API access. Keep `data.json` private, use HTTPS, rotate tokens, and review rules/logs regularly.
### mTLS diagnostic client

`tools/mtlsclient` is a small DoT/DoQ client that presents a device certificate and prints answers. It also trusts the system roots in addition to `-ca`, so it works with ACME public certs:

```bash
go run ./tools/mtlsclient -proto doq -addr dns.example.com:853 -servername dns.example.com   -ca ca.crt -cert client.crt -key client.key -name example.com -type A
```

## License

MIT. See `LICENSE`.
