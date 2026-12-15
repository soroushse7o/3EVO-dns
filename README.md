# device-dns

A self-hosted personal DNS control plane with **per-device identity**, roles, rules, and query activity. It exposes a DNS-over-HTTPS (DoH) endpoint and an optional local DNS agent, so a device keeps working after its IP changes. The default policy is **allow**: with no rule, everything resolves. This is intended for personal/self-hosted use, not as a multi-tenant SaaS.

> **Bilingual README:** English below, Persian at the bottom. English is the canonical technical text; the Persian section is a complete practical translation.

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
- Rules: global or per-device, `allow`/`block`, pattern, priority, enabled state, note.
- Precedence: **device block > device allow/proxy > global allow/proxy > global block > default allow**. Lower `priority` wins; if priority ties, proxy beats allow at the same tier, then creation order is the tiebreaker.
- Default is allow. There is no whitelist-only/default-block mode in this release.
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
- **Scope of this MVP.** Exit rules are TLS/HTTPS-only (SNI on 443 by default). They do not yet implement UDP/L4 gaming relay, per-port TCP routing, or HTTP port 80. A separate exit node in a reachable country is still required for actual bypass; DNS and exit on the same host does not change the route.
- **Data migration.** `Exits` is additive; existing `data.json` loads with exits initialized empty. Existing rules keep working.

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
```

Manual example:

```bash
./devdns -listen 0.0.0.0:8080 \
  -data /var/lib/devdns/data.json \
  -upstream 1.1.1.1:53,8.8.8.8:53 \
  -admin-password-file /etc/devdns/admin-password
```

Use `-cert/-key` for direct HTTPS, or put Caddy/nginx/Cloudflare Tunnel in front. The panel and DoH share the same host/port: `/` is the panel, `/dns-query` is DoH.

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
device block > device allow > global allow > global block > default allow
```

- Lower `priority` wins. Ties are broken by creation order (earlier rule wins).
- A device-level allow can override a global block; a device-level block cannot be overridden by an allow.
- Disabling a rule removes it from evaluation; deleting a device removes its rules (query logs remain, with the device name/history).
- No rule = allow. There is no default-block/whitelist-only mode in this release. If you need "allow only these domains," that requires a different default policy mode; ask before assuming it is already there.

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
- Rules: `scope=device` requires `device_id`; `action=proxy` requires `node_id`; other actions must not include `node_id`.
- `POST /api/devices/{id}/certificate` is admin-only and returns the private key once.
- `GET /api/logs` returns recent decisions; it is not a full packet capture.

If you need ACME inside Docker on ports 80/443, either run the container as root with the required capability, use a host reverse proxy (Caddy/nginx) that handles ACME and proxies to 8080, or use the systemd installer. The binary's `-acme-domain` mode expects to bind its own 80/443 ports on the host.

## Security and limitations

- Device tokens are bearer secrets. Anyone with a device token can resolve through that device and read its logs (if they also have panel access? No: DoH token alone cannot call the panel API; the panel API requires a user session). Rotate tokens if a device is lost/compromised.
- The panel API requires a user session; DoH requires a device token. Do not expose the panel without authentication/TLS. The installer defaults to loopback.
- The default policy is allow. Full access without a blocklist/whitelist is technically fine for personal use, but it does not provide filtering/allowlisting. If the goal is access control, add explicit rules or a future default-block mode.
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

## Persian

این پروژه یک لایه‌ی کنترل DNS شخصی است: هویت دستگاه مستقل از IP، نقش‌ها، قوانین و لاگ فعالیت. یک endpoint DoH روی `/dns-query` و یک agent محلی اختیاری روی پورت ۵۳ دارد. پیش‌فرض **allow** است: بدون قانون، همه‌چیز resolve می‌شود. این پروژه برای استفاده شخصی/self-hosted است، نه SaaS چندمستأجری.

### قابلیت‌ها

- احراز هویت دستگاه با Bearer token یا HTTP Basic (`username = device ID`, `password = token`)؛ هر کوئری با دستگاه ثبت می‌شود.
- نقش‌ها: `admin` (همه‌چیز)، `operator` (دستگاه/قانون/لاگ، نه مدیریت کاربر)، `viewer` (فقط خواندن).
- قوانین global/per-device با `allow`/`block`، pattern، priority، enable/disable و note.
- نصب systemd با unit hardened، داده/رمز ادمین، uninstall/purge، و نصب یک‌خطی از ریلیز (`install-remote.sh`).
- دستگاه‌ها می‌توانند platform ثبت کنند (`ios`، `android`، `linux`، `windows`، `other`) و پنل راهنمای enrollment مربوط به هر پلتفرم را نشان می‌دهد؛ platform فقط metadata است و تنظیم واقعی کلاینت/اپ/agent با دستگاه است.
- اولویت: **device block > device allow > global allow > global block > default allow**؛ priority کم‌تر اولویت بیشتر؛ در تساوی زمان ساخت.
- بدون قانون = allow. حالت whitelist-only/default-block در این نسخه نیست.
- لاگ آخرین ۱۰۰۰ کوئری با زمان، دستگاه، دامنه، qtype، action، upstream و قانون/پتکرن تصمیم (یا `default`)؛ فیلتر دستگاه/action؛ شمارنده‌های query/blocked و last-seen.
- ذخیره‌سازی atomic `data.json` (temp+rename) با fsync فایل/پوشه و hash رمز/توکن؛ فایل خالی به‌عنوان store خالی پذیرفته می‌شود.
- محدودیت ورود بر اساس IP و نام کاربری (۱۰ تلاش ناموفق در ۱۰ دقیقه) و حذف همه‌ی sessionها پس از تغییر رمز.
- اعتبارسنجی pattern: حذف نقطه‌ی انتهایی، تبدیل IDN به A-label، رد URL/مسیر و glob ناصالح.
- agent محلی با resolver bootstrap (`-agent-bootstrap`, پیش‌فرض `1.1.1.1:53`) تا حلقه‌ی DNS وقتی سیستم به agent وصل است رخ ندهد، و برش UDP پاسخ بر اساس EDNS/512 بایت.
- agent محلی UDP/TCP ۵۳ که کوئری را به DoH با token دستگاه می‌فرستد.
- ابزارهای `dnsq` (DNS ساده) و `dohq` (DoH با Bearer/Basic) برای تست.
- `/api/health` بدون احراز برای liveness، بدون داده‌ی حساس.
- سرورهای امنیتی HTTP (CSP، nosniff، deny frame، referrer policy) و `no-store` برای API/DoH.

### ساختار

```
main.go                فلاغ‌ها/اجرا
store.go               users/devices/rules/logs/ارزیابی/persist/migration
dnsd.go                handler DoH، Bearer/Basic، لاگ
api.go                 REST/session/نقش/validate/health
agent.go               agent DNS -> DoH
policy.go              matching قاعده
web/                   پنل
install.sh             نصب/حذف systemd
deploy/systemd/        نمونه‌ی unit
tools/                 کلاینت‌های تست
dist/                  باینری‌های آماده
Makefile/CI            build/test/CI
```

### نصب روی لینوکس

نیازمند Linux (x86_64/arm64)، sudo/root و systemd. برای ساخت از سورس Go 1.26+ لازم است؛ وگرنه از `dist/` استفاده کنید. `install.sh` با `-f` باینری را انتخاب می‌کند (نه وابسته به execute bit) و با `uname -m` بین amd64/arm64 تفکیک می‌کند؛ اگر زیپ exec را حفظ نکرده باشد با `sudo bash install.sh` اجرا کن.

نصب یک‌خطی از ریلیز (اگر repo/ریلیز public باشد):

```bash
curl -fsSL https://raw.githubusercontent.com/soroushse7o/3EVO-dns/main/install-remote.sh | sudo bash
```

این اسکریپت آخرین ریلیز را برای معمار فعلی دانلود، از زیر می‌کشد و نصب systemd را اجرا می‌کند. برای repo/ریلیز خصوصی، ریلیز را public کن یا با `GITHUB_TOKEN` و دسترسی توکنی نصب کن، یا مسیر clone/دستور زیر را استفاده کن. متغیرهای `GITHUB_REPO`، `GITHUB_VERSION`، `LISTEN` و `UPSTREAM` پشتیبانی می‌شوند.

```bash
cd device-dns-panel
sudo ./install.sh
sudo cat /etc/devdns/admin-password
```

نصب: باینری در `/usr/local/devdns/devdns`، کاربر `devdns`، داده در `/var/lib/devdns/data.json`، رمز ادمین در `/etc/devdns/admin-password` (root:devdns، 0640)، تنظیمات effective در `/etc/devdns/env` (root:devdns، 0640) تا آپگیت بدون متغیرها مقدارها را از دست ندهد، سرویس `devdns.service`. پیش‌فرض روی `127.0.0.1:8080` می‌آید؛ یعنی مستقیم عمومی نیست. برای دسترسی LAN بدون proxy (توصیه نمی‌شود بدون TLS):

```bash
sudo LISTEN=0.0.0.0:8080 ./install.sh
```

اگر داده/ادمین قبلی وجود دارد، فایل رمز اول‌بار اعمال نمی‌شود؛ از پنل > Users > reset password استفاده کنید. پاک‌سازی:

```bash
sudo ./install.sh --uninstall
# با حذف داده/تنظیمات:
sudo ./install.sh --uninstall --purge
```

دستور دستی/فلاغ‌ها در بخش انگلیسی و در `deploy/systemd/devdns.service` هم هست. بکاپ `data.json` را بگیرید؛ برای بازگردانی سرویس را متوقف، فایل را جایگزین، start کنید. نصب/آپگیت: بکاپ بگیرید، باینری/سرویس را جایگزین/ریستارت کنید، `/api/health` و لاگ را بررسی کنید. اگر دیتا و ادمین فعال دارید، رمز فایل اول‌بار نادیده گرفته می‌شود.

### Cloudflare

#### Tunnel (توصیه‌شده؛ پورت ۸۰۸۰ ورودی باز نمی‌شود)

`cloudflared` خروجی می‌سازد و `dns.example.com` را به `http://127.0.0.1:8080` می‌فرستد. پنل و DoH روی همان دامنه‌ی sub. مسیر CLI: `cloudflared tunnel login`، `cloudflared tunnel create devdns`، `cloudflared tunnel route dns devdns dns.example.com`؛ یا از داشبورد Zero Trust > Networks > Tunnels public hostname بسازید. Ingress:

```yaml
ingress:
  - hostname: dns.example.com
    service: http://127.0.0.1:8080
  - service: http_status:404
```

DoH را HTTPS و ترجیحاً POST بفرست؛ کش نکنید. سرور `Cache-Control: no-store` برای `/api/*` و `/dns-query` می‌فرستد؛ در Cloudflare کش/Page Rule را برای host DoH دست نزنید. اگر Bot Fight/WAF چالش کند، hostname DNS را استثنا کنید. 403/502/1016 معمولاً route/WAF/SSL/cache است نه خود Go. Tunnel فقط خروجی دارد؛ پورت ۸۰۸۰ را باز نکنید.

#### DNS-only + Caddy/nginx

Record A/AAAA برای `dns.example.com` به IP سرور؛ یا Cloudflare proxy با SSL/origin درست. Caddy:

```caddyfile
dns.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

Caddy TLS خودکار می‌گیرد. اگر Cloudflare در مسیر است، Full/strict و certificate origin را درست تنظیم کنید؛ ساده‌ترین حالت Tunnel است. فایروال: SSH و (در صورت direct) 80/443؛ با Tunnel پورت ۸۰۸۰ را باز نکنید. تست لایه‌به‌لایه:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://dns.example.com/api/health
./tools/dohq/dohq -server https://dns.example.com/dns-query -token '<DEVICE_TOKEN>' -name example.com
```

اگر origin مستقیم کار می‌کند و public نه: route/hostname، SSL، WAF/cache، و پاس شدن `Authorization`/POST را چک کنید.

### کلاینت‌ها

### اندروید / لینوکس / ویندوز

پنل برای هر دستگاه یک platform ثبت می‌کند و در مودال enrollment، URL سرور، device ID و توکن مربوط را نشان می‌دهد. platform فقط metadata است؛ همه از همان endpoint DoH یا agent محلی استفاده می‌کنند.

- **اندروید:** اپی که custom DoH و HTTP Basic auth را پشتیبانی می‌کند (مثلاً AdGuard for Android، بسته به نسخه/تنظیمات). DoH URL، username = device ID، password = device token. اگر اپ فقط یک URL می‌پذیرد، userinfo را به‌عنوان آخرین راه تست کن؛ چون URL در لاگ/هیستوری می‌ماند، فیلدهای جدا ترجیح دارد.
- **لینوکس:** باینری `devdns` لینوکس را روی دستگاه بگذار، agent را اجرا و resolver سیستم را به `127.0.0.1:53` بده:
  ```bash
  ./devdns -agent-only \
    -agent-server https://dns.example.com/dns-query \
    -agent-token DEVICE_TOKEN
  ```
  سپس `systemd-resolved`، `dnsmasq` یا resolver OS را روی `127.0.0.1:53` پیکربندی کن. دو listener روی پورت ۵۳ نباشد. اپ DoH با Basic auth گزینهٔ دیگر است.
- **ویندوز:** `devdns-windows-amd64.exe` را بگذار و agent را به‌صورت scheduled task/service اجرا کن (یا از اپ DoH با Basic auth استفاده کن) و resolver را به `127.0.0.1:53` بده:
  ```powershell
  .\devdns-windows-amd64.exe -agent-only `
    -agent-server https://dns.example.com/dns-query `
    -agent-token DEVICE_TOKEN
  ```
  روی Wi-Fi و تنظیمات VPN/split-tunnel تست کن.
- **iOS:** بخش AdGuard/اپ‌های DoH را ببین؛ پروفایل بومی معمولاً Basic auth ندارد.

#### Agent محلی

```bash
./devdns -agent-only \
  -agent-listen 0.0.0.0:53 \
  -agent-server https://dns.example.com/dns-query \
  -agent-token '<DEVICE_TOKEN>'
```

DNS سیستم/روتر را به agent بدهید (`127.0.0.1` یا IP سرور/LAN). agent کوئری را با token به DoH می‌فرستد و سرور لاگ می‌کند. اگر DoH در دسترس نباشد، DNS fail می‌شود نه اینکه resolver دیگر را بی‌صدا استفاده کند. دو سرویس روی پورت ۵۳ نرانید. تست:

```bash
./tools/dnsq -server 127.0.0.1 -name example.com -type A
```

#### iOS/AdGuard

پروفایل DNS بومی iOS معمولاً هدر/Basic را پشتیبانی نمی‌کند و ۴۰۱ (با `WWW-Authenticate: Basic realm="device-dns"`) یا ۴۰۳ برای دستگاه غیرفعال می‌گیرد. مسیر عملی: اپی مثل AdGuard for iOS که custom DoH با username/password دارد (بسته به نسخه/تنظیمات):

1. DoH: `https://dns.example.com/dns-query`
2. username = device ID (در مودال دستگاه پنل)
3. password = device token
4. اگر اپ فقط یک URL می‌پذیرد و userinfo را به Basic تبدیل می‌کند، می‌توانی روی دستگاه واقعی `https://<device-id>:<token>@dns.example.com/dns-query` را تست کنی؛ این آخرین راه است چون URL/userinfo در لاگ/هیستوری می‌ماند. سرور Basic را می‌پذیرد و توکن را در URL لازم نمی‌داند.
5. تست با دامنه‌ی block‌شده.

روی iOS 27 Split Tunnel، Connectivity Assist می‌تواند برای بعضی کوئری‌ها از تونل خارج شود؛ روی Wi-Fi و دیتای موبایل تست کن. اگر اپ Basic auth را پشتیبانی نمی‌کند، endpoint بدون احراز را باز نکنید؛ کلاینت/اپ با اعتبارنامه یا طراحی دیگری (مثلاً mTLS) لازم است. Fail-closed عمدی است تا resolver باز نماند.

#### بقیه

Desktop/browser: اگر اپ DoH با Basic/Bearer پشتیبانی کند همان URL/اعتبارنامه؛ وگرنه agent. روتر: agent روی روتر/دستیشه‌ی همیشه‌رو + DHCP DNS؛ تست با `dnsq`. هر کلاینت DoH با Basic auth می‌تواند از همان URL استفاده کند.

### قوانین/نقش/فعالیت

- `example.com` = apex + زیردامنه‌ها؛ `*.example.com` = فقط زیردامنه‌ها (apex نه)؛ `*.example.*`/`example.*` = glob با `path.Match`؛ `*` نقطه را هم می‌خورد (عمدی)؛ حروف بزرگ/کوچک مهم نیست؛ regex پشتیبانی نمی‌شود.
- اولویت: device block > device allow > global allow > global block > default allow؛ priority کمتر اولویت بیشتر؛ تساوی زمان ساخت. device allow می‌تواند global block را دور بزند، ولی device block برنده است.
- نمونه: global block `doubleclick.net`؛ device allow همان برای phone (phone resolve، بقیه block)؛ device block + device allow همان دامنه برای phone => block.
- بدون قانون = allow. حالت default-block/whitelist-only نیست؛ برای "فقط این دامنه‌ها" نیاز به حالت پلیسی جدا دارید.
- نقش: admin همه‌چیز (شما کاربران/رمز)، operator دستگاه/قانون/لاگ نه کاربر، viewer فقط خواندن. ادمین فعال آخر غیرفعال/حذف نمی‌شود. رمز حداقل ۸؛ session ۱۲ ساعت در حافظه، HttpOnly/SameSite=Lax، و در HTTPS Secure؛ ریاستارت جلوی کاربر را خارج می‌کند.
- لاگ ۱۰۰۰ مورد آخر با دامنه/دستگاه/action/upstream/قانون؛ فیلتر دستگاه/action؛ شمارنده‌ها. بکاپ `data.json` شامل لاگ/هش‌هاست؛ محرمانه نگه دارید. تغییرات تنظیمات audit log جدا ندارد (فقط وضعیت فعلی و لاگ کوئری). لاگ‌ها sync می‌شوند؛ برای حجم بالا ممکن است I/O محدودکننده باشد. quota/rate limit per-device نیست.

### امنیت/محدودیت

- token دستگاه secret bearer است؛ گم/هک‌شدگی => Rotate token. token DoH به‌تنهایی نمی‌تواند API پنل را زنگ بزند؛ API با session کاربر محروم است.
- پیش‌فرض allow است؛ دسترسی کامل بدون بلاک/وایت‌لیست برای استفاده شخصی فنی ممکن است، ولی فیلتر/allowlist نمی‌دهد. اگر کنترل دسترسی می‌خواهید قوانین صریح یا حالت future default-block لازم است.
- DNSSEC/DoT/DoQ upstream/HA/quota/اپ موبایل اختصاصی در این نسخه نیست؛ تک‌نود/JSON. hardening systemd هست، ولی OS/firewall/TLS/Cloudflare مسئول شماست.
- محیط توسعه ویندوز بود؛ باینری لینوکس cross-build و install.sh syntax-check شد، ولی اجرای کامل روی سرور لینوکسی و اپ iOS واقعی را تست کنید.

### عیب‌یابی

- 401/403: token/device ID/دستگاه غیرفعال/اپ که Basic/Bearer را فرستاده نیست؛ URL و فیلدهای اعتبارنامه را چک کنید.
- 404 `/dns-query`: مسیر/هاست/route Cloudflare؛ پنل `/` و DoH `/dns-query` است.
- 502/504/1016 Cloudflare: tunnel/route/SSL/WAF/cache؛ `/api/health` را روی origin و public تست کنید.
- دامنه resolve می‌شود ولی از این سرویس نه: کلاینت/VPN/فیلتر DNS دیگر را استفاده می‌کند؛ پورت ۵۳/agent/تنظیمات OS/روتر.
- NXDOMAIN/block: قانون/لاگ را ببینید؛ اگر allow انتظار داشتید precedence و enabled را چک کنید.
- لاگ بعد از ریاستارت نیست: `-data` یکسان و قابل نوشتن برای کاربر سرویس؛ (نسخه‌های قدیمی‌تر این fix را نداشته‌اند).
- پورت ۵۳ اشغال: resolver متناقض را متوقف/تغییر دهید؛ دو listener روی ۵۳ نرانید.
- TLS: certificate/SNI/SSL mode/forwarding؛ origin و public جدا تست.
- logout بعد از ریاستارت: session در حافظه است (طراحی).

### تست/build

```bash
go test -count=1 ./...
go vet ./...
make build
```

تست‌ها: precedence، Basic/Bearer، نقش‌های API، ادمین آخر، migration، wildcard، و ماندگاری لاگ/شمارنده بعد از reload. CI gofmt/test/vet/build لینوکس را اجرا می‌کند. باینری‌های `dist/devdns-linux-amd64`، `dist/devdns-linux-arm64`، `dist/devdns-windows-amd64.exe` موجودند.

---

Security note: this is DNS filtering/control, not a full firewall/antivirus. A device token grants DNS resolution for that device, not arbitrary server/API access. Keep `data.json` private, use HTTPS, rotate tokens, and review rules/logs regularly.
### mTLS diagnostic client

`tools/mtlsclient` is a small DoT/DoQ client that presents a device certificate and prints answers. It also trusts the system roots in addition to `-ca`, so it works with ACME public certs:

```bash
go run ./tools/mtlsclient -proto doq -addr dns.example.com:853 -servername dns.example.com   -ca ca.crt -cert client.crt -key client.key -name example.com -type A
```

## License

MIT. See `LICENSE`.
