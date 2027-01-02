# WEB-UI-PLAN.md — Web Control Panel Design for `mc-proxy`

> **Status:** Research and design plan (not yet implemented).
> **Target Repository:** `mc-proxy` (Rust/`tokio` IPv4 stealth L4/L7 reverse proxy).
> **Top Priorities:** **Performance and security come first**, ahead of features and visual polish. Everything on the proxy hot path stays at zero (or near-zero) cost when the web panel is off.
> **Engineering Constraints:** Preserve [docs/HANDOFF.md](HANDOFF.md) Power of 10 rules (`#![forbid(unsafe_code)]`, no recursion, bounded collections/buffers, ≤60-line functions, zero-warning `clippy`, no `.unwrap()`/`.expect()`/`panic!()`, MSRV Rust `1.85`, pure-Rust static `musl` distroless `FROM scratch` image with no OpenSSL).

---

## 1. Goals, Priorities & Default-Off Behavior

Build a publicly reachable HTTPS web control panel running in a **separate container** from `mc-proxy` (without `NET_ADMIN` or host networking) that communicates over the Unix admin socket (`admin_socket`) and edits `config/config.toml`.

### Non-Negotiable Principles

1. **Off by default everywhere:** Existing installs see **no new listener, no socket permission change, no telemetry memory allocation, and no behavior change** unless the operator explicitly enables the panel.
   * `docker-compose.yml`: web services live behind `profiles: ["web"]` (`docker compose up -d` starts only `mc-proxy`).
   * `config/config.toml` (proxy): new `[web]` section defaults to `enabled = false` and `admin_socket_gid = None`.
   * `web/web.toml` (web server): explicit `enabled = false` default so copying a sample config cannot accidentally bind a public port before setup is finished.
2. **Zero hot-path cost when off; bounded near-zero cost when on:** Every proxy-side telemetry structure (`BanLedger`, `TcpRegistry`, `UdpRegistry`, `EventRing`) stays empty (0 bytes, 0 mutex locks, 0 heap allocations) when `[web] enabled = false`, and never touches per-packet TCP or UDP forwarding loops even when enabled (see [§5.1](#51-hot-path-cost-budget)).
3. **Function over form:** Zero JS frameworks, zero Node.js/npm build steps, zero external CDNs. Minimal embedded CSS (~150–250 lines) with light/dark support and clear semantic status colors (not a static black-and-white page, and not bloated).
4. **Defense-in-depth access control:** Optional/recommended IP & CIDR allowlist (IPv4 + IPv6) enforced **before** auth, plus Flip Scale–style 20-character CSPRNG account-number login (stored only as SHA-256), per-IP and global rate limiting, server-side sessions, and multi-layer CSRF protection.

### v1 Feature Scope

1. **Status & Bans:** live counters (`active_tcp`, `active_java_players`, `active_udp`, `active_signaling`, `signaling_grants`, `active_bans`, `external_ranges`, `dry_run`), drop-reason breakdown (`mc_proxy_drops_total`), searchable/paginated list of banned IPs (with remaining TTL, reason, and manual/automatic source), and manual ban/unban controls.
2. **Live Players:** currently connected Java players (IP, username, hostname, target, duration) and Bedrock/UDP sessions (IP, signaling IP if roamed, route name, target, duration; no username/hostname because DTLS/SCTP is encrypted end-to-end), with a **Disconnect** button (and optional Ban + Disconnect).
3. **Settings Editor:** edit Java routes, `[default_backend]`, `allowlist_cidrs`, `[geoip]`, `[external_blocklists]`, `[limits]`, top-level toggles (`dry_run`, `strict_hostname`, `drop_legacy_ping`), and listener/UDP/signaling routes, with full validation, atomic save, hot reload (or clear restart notice when listeners change), and automatic rollback on reload failure.
4. **Recent-Events Feed:** live-updating bounded feed of denials, automatic bans, manual bans/unbans, disconnects, and reloads with timestamps and reasons.

---

## 2. Architecture & Tradeoff Evaluation

### 2.1 Topology & Privilege Boundary

```mermaid
flowchart LR
    Admin["Admin Browser (HTTPS)"] --> Edge["Caddy (optional, 80/443)<br/>or built-in rustls (8443)"]
    Edge --> Web["mc-proxy-web container<br/>cap_drop: ALL, non-root, bridge net<br/>IP allowlist + account auth<br/>read_only rootfs"]
    Web -- "Unix socket (0660)<br/>./run:/run/mc-proxy" --> Proxy["mc-proxy container<br/>NET_ADMIN, host net<br/>config:ro, read_only rootfs"]
    Web -- "atomic write + validate<br/>./config:/etc/mc-proxy:rw" --> Config[("config/config.toml<br/>+ .bak")]
    Proxy -- "read on reload" --> Config
    Proxy --> Kernel["Linux nftables<br/>inet mc_stealth_proxy"]
```

**Why Unix socket + separate bridge container works:**
Unix domain sockets live in the filesystem namespace, not the network namespace. Mounting `./run:/run/mc-proxy` lets `mc-proxy-web` (on an isolated Docker bridge network with `cap_drop: [ALL]` and no `NET_ADMIN`) talk to `mc-proxy` (on `network_mode: host` with `NET_ADMIN`).

**Honest security boundary:**
* **Prevented if `mc-proxy-web` is compromised:** no `NET_ADMIN`, no arbitrary `nft` rules (cannot lock out SSH or alter host firewall/WireGuard), no host network sniffing, no access to `/etc/wireguard`, no shell (`FROM scratch`), no ability to modify its own binary or read-only `web.toml`, and (running as non-root UID `10001`) no access to `run/mc-proxy.sock.feeds` (`0600` root-only) or root-owned `geoip/*.mmdb` / `feeds/*` files.
* **Still possible if `mc-proxy-web` is compromised (inherent to admin control):** issuing valid admin commands (`ban`, `unban`, `disconnect`, `reload`) and rewriting `config/config.toml` (e.g., changing routes, disabling `dry_run` or GeoIP, or adding HTTPS URLs to `external_blocklists.sources` — note `reqwest` in `mc-proxy` enforces HTTPS with public CA certs, limiting SSRF to valid public-CA HTTPS endpoints, though it runs in the host network namespace).
* **Operational advantage:** `inet mc_stealth_proxy` only filters Minecraft TCP/UDP ports (`listen_addr`, `signaling_routes`, `udp_routes`), never `443`/`8443`. An operator who accidentally bans their own IP on Minecraft can still reach the HTTPS panel to unban themselves.

### 2.2 Packaging: `mc-proxy web` Subcommand vs. Separate Binary/Crate

| Option | Pros | Cons |
| --- | --- | --- |
| **`mc-proxy web` subcommand in same binary & image (Recommended)** | Directly reuses `Config::parse`, `mc_proxy::check`, `same_listeners`, and `admin::Request` with zero schema drift; single multi-arch `FROM scratch` image in CI and releases; `Dockerfile` stays minimal. | Slightly larger binary (~1 MiB for `axum` + embedded assets); `/usr/sbin/nft` exists on the shared read-only rootfs (inert without `NET_ADMIN`). |
| Separate binary in Cargo workspace | Web image has no `nft` binary. | Two Dockerfiles, two GHCR images to publish and keep version-locked, more complex release workflow. |

**Recommendation:** Use a `mc-proxy web` subcommand in the same binary and `FROM scratch` image, isolated in `src/web/` so web code never imports `blocklist::nftables`.

### 2.3 TLS Strategy: Caddy vs. Built-in TLS

| Option | Pros | Cons |
| --- | --- | --- |
| **Caddy in front (Recommended default for domain users)** | Automatic Let's Encrypt issuance & renewal; hardened TLS 1.3 / HTTP/2 / HTTP/3; automatic HTTP→HTTPS redirect; can also reject unallowlisted IPs at the edge; most `mc-proxy` operators already own a domain for `strict_hostname = true` (`mc.example.com`). | Requires a domain pointing to the VPS and free ports `80`/`443`; adds a `caddy:2-alpine` container; publishes subdomain in Certificate Transparency (CT) logs; requires explicit trusted-proxy config for `X-Forwarded-For`. |
| **Built-in TLS via `tokio-rustls`** | Zero extra containers; works on any port (e.g., `8443`) even without `80`/`443` or without a domain (self-signed cert, internal CA, or host `certbot`); direct peer IP with zero `X-Forwarded-For` risk; **can drop unallowlisted IPs before TLS handshake**; `rustls` + `tokio-rustls` + `rustls-pki-types` are **already in `Cargo.lock`**. | No built-in ACME client (operator manages cert renewal externally or accepts a self-signed cert). |

**Recommendation:** Support **both** cleanly (~60 lines for `tokio-rustls` + `SIGHUP` cert reload via `ArcSwap<rustls::ServerConfig>`):
* Safe-by-design rule: `mc-proxy web` **refuses to bind a non-loopback address without TLS** unless `trusted_proxies` (CIDR list for Caddy/reverse proxy) is explicitly configured.
* Ship an opt-in Docker Compose profile (`profiles: ["web"]`) with `caddy` + `mc-proxy-web` for turnkey Let's Encrypt HTTPS, and document direct built-in TLS on port `8443` for users without a domain or preferring zero extra containers.

### 2.4 Config Editor UX: Raw TOML vs. Structured Forms

| Option | Pros | Cons |
| --- | --- | --- |
| Raw TOML only | Covers 100% of options immediately; comments preserved natively; tiny UI footprint. | Easy to make TOML syntax mistakes (e.g., placing top-level keys below `[section]`); slower for routine toggles or allowlist/route edits. |
| Structured forms only (`toml_edit`) | Guided validation, toggle switches, preserves existing comments & formatting via `toml_edit`. | Tedious for bulk edits or reviewing diffs. |
| **Hybrid: Structured forms (`toml_edit`) + Raw TOML tab (Recommended)** | Fast, safe forms for everyday edits (toggles, Java routes, allowlist, GeoIP, blocklists, limits) **and** a Raw TOML tab with Validate + Diff Preview. Comments survive structured saves via `toml_edit` (already in `Cargo.lock`). | Modest extra vanilla JS (~150 lines). |

### 2.5 Frontend UI: Function Over Form

* **Zero frontend framework, zero Node.js/npm, zero external CDNs.**
* Three small files under `src/web/assets/` (`index.html`, `app.css`, `app.js`), compiled into the binary via `include_str!` (automatically copied by `Dockerfile`'s `COPY src ./src`, works on `FROM scratch` + `read_only: true`).
* **Minimal, purposeful styling (~150–250 lines of CSS):**
  * Neutral tinted palette with automatic `prefers-color-scheme` dark and light modes via CSS custom properties (system sans-serif for text, monospace for IPs, CIDRs, ports, account numbers, and TOML).
  * Functional semantic colors (not static black-and-white): green for enforcing/active/Java, amber for `dry_run` / restart-required banners / warnings, red for bans/disconnect/errors, blue for Bedrock/info.
  * Clean layout: compact header bar (status pill, dry-run indicator, pause-polling toggle, Logout), 5 tabs (`Status`, `Players`, `Bans`, `Events`, `Settings`), bordered dense tables, inline confirmations for destructive actions.
* **Live updates:** Lightweight cursor-based JSON polling every 3 s, automatically paused when `document.hidden` is true (avoids reverse-proxy SSE buffering quirks and bounds server concurrency).

---

## 3. Crate Choices & Rust 1.85 MSRV Compatibility

Because the Flip Scale account-number scheme uses 100 bits of CSPRNG entropy hashed with SHA-256 (`ring`, already a direct dependency), **`argon2` is not needed** — only **one** new direct crate (`axum`) is added to the dependency graph:

| Purpose | Crate | Status in `Cargo.lock` | MSRV | Notes |
| --- | --- | --- | --- | --- |
| HTTP router & middleware | `axum = { version = "0.8", default-features = false, features = ["http1", "http2", "json", "query", "tokio"] }` | **New (only new crate)** | 1.80 | Reuses `hyper 1.13`, `http 1.6`, `tower 0.5`, `tokio 1` already in `Cargo.lock`. |
| TLS server + PEM parsing | `tokio-rustls = "0.26"`, `rustls = "0.23"`, `rustls-pki-types = "1"` | **Already in `Cargo.lock`** | ≤1.85 | Use `rustls_pki_types::pem::PemObject` — **do NOT use `rustls-pemfile`** (archived, `RUSTSEC-2025-0134`). |
| CSPRNG, SHA-256, CT compare | `ring = "0.17"` | **Direct dep** | ≤1.85 | Account-number generation (`SystemRandom`), SHA-256 hashing, session/CSRF tokens, `constant_time::verify_slices_are_equal`. |
| Comment-preserving TOML | `toml_edit = "0.22"` | **Already in `Cargo.lock`** | ≤1.85 | Pulled in by `toml 0.8`; expose as direct dep. |
| IPv4 + IPv6 CIDR allowlist | `ipnet = "2"` | **Direct dep** | ≤1.85 | `IpNet` supports both IPv4 and IPv6 admin client networks. |
| Encoding & secret wiping | `base64 = "0.22"`, `zeroize = "1"` | **Already in `Cargo.lock`** | ≤1.85 | Base64url session/CSRF tokens; wipe account-number input buffers after hashing. |
| Bounded rate-limit tables | `lru = "0.12"`, `parking_lot = "0.12"` | **Direct deps** | ≤1.85 | Per-IP login rate limiting. |

**CI / MSRV rule:** Verify every change against `RUSTUP_TOOLCHAIN=1.85 cargo test --locked`, `RUSTUP_TOOLCHAIN=1.101.0 cargo clippy --all-targets --locked -- -D warnings`, and `docker build`.

---

## 4. Admin Protocol Extensions (`src/admin.rs`)

### 4.1 Framing, Gating & Backwards Compatibility

* Keep existing `status`, `reload`, `ban`, and `unban` commands and JSON shapes **100% unchanged** so `HEALTHCHECK`, CLI commands, and existing tests (`tests/integration.rs`, `tests/lifecycle.rs`, `tests/slow-listing.sh`) remain untouched.
* **Request cap:** Keep `1,024` bytes.
* **Reply cap:** Raise from `1,024` bytes to a bounded **`65,536` bytes (64 KiB)** using `tokio::io::BufReader` + `take(MAX_REPLY_BYTES)` (faster than 1-byte `read_u8()` syscalls, still strictly bounded). Raise write timeout from `2s` to `5s`.
* **Pagination required** on every list command (`limit` clamped to `1..=100`, default `50`).
* **Default-off gating:** When `[web] enabled = false`, the new telemetry commands (`bans`, `players`, `events`) return an explicit error (`"web panel telemetry is disabled"`), `stats` still works with zero-cost existing counters, and `admin_socket` remains `0600` root:root.
* **Optional socket group ownership (`[web] admin_socket_gid`):** Default `None` (`0600` root:root). When `[web] enabled = true` and `admin_socket_gid = Some(gid)`, `admin::open` calls `std::os::unix::fs::chown(path, None, Some(gid))` (safe stdlib since Rust 1.73) and `chmod 0o660`, keeping `run/mc-proxy.sock.feeds` at `0600` root-only. Changing `admin_socket_gid` requires a restart (checked in `same_listeners`).
* **Admin slot headroom:** Keep `admin::listen`'s 16-connection cap, and cap `mc-proxy-web`'s Unix-socket client at `4` concurrent calls via a `Semaphore`, leaving 12 slots free for CLI and Docker `HEALTHCHECK`.

### 4.2 New Admin Commands

All responses use the existing `{"ok": true, "data": ...}` / `{"ok": false, "error": "..."}` envelope.

| Command | Request JSON | Response `data` | Notes |
| --- | --- | --- | --- |
| `stats` | `{"cmd":"stats"}` | `uptime_secs`, `version`, `dry_run`, `web_enabled`, `active_tcp`, `active_java_players`, `active_udp`, `active_signaling`, `signaling_grants`, `active_bans_ledger`, `external_ranges`, `drops: { "<reason>": u64 }`, `listeners: { listen_addr, admin_socket, admin_socket_gid, metrics_addr, signaling_addrs, udp_addrs }` | **Fast (<1 ms)**; never forks `nft`. Safe for 3 s polling. `listeners` lets the web UI check `same_listeners` before writing. `status` stays authoritative (calls `nft -j`). |
| `bans` | `{"cmd":"bans","offset":0,"limit":50,"query":"","source":"all"}` | `total`, `offset`, `limit`, `items: [{ ip, reason, source, created_at, expires_at, remaining_secs, ttl_secs }]` | Reads in-memory `BanLedger` (<2 ms even at 65,536 entries). `source`: `"all" \| "manual" \| "automatic"`. `query` ≤ 64 chars. |
| `players` | `{"cmd":"players","offset":0,"limit":50,"kind":"all"}` | `total`, `offset`, `limit`, `items: [{ id, kind, ip, port, signaling_ip?, username?, hostname?, route, target, connected_at, duration_secs, resumed? }]` | `kind`: `"all" \| "java" \| "bedrock" \| "voice"`. `id`: `"tcp:<u64>"` or `"udp:<route_idx>:<u64>"`. |
| `disconnect` | `{"cmd":"disconnect","id":"tcp:42","revoke_grant":true}` | `{"disconnected": true}` | Cancels TCP relay or UDP session immediately. For Bedrock `require_signaling` sessions, `revoke_grant: true` (default) also revokes the ICE grant. |
| `events` | `{"cmd":"events","after_seq":0,"limit":50,"kind":"all"}` | `latest_seq`, `oldest_seq`, `items: [{ seq, ts, kind, ip?, reason?, ttl_secs?, detail? }]` | Cursor-based fetch from bounded 1,024-entry ring buffer. `kind`: `"all" \| "denied" \| "auto_ban" \| "manual_ban" \| "unban" \| "disconnect" \| "reload"`. |

---

## 5. Proxy-Side Changes, Hot-Path Costs & Security Risks

### 5.1 Hot-Path Cost Budget

Every proxy-side feature is gated behind `s.config.web.enabled` (one `bool` read on the `RuntimeState` snapshot already loaded by each handler).

| Proxy Path / Feature | Cost When `[web] enabled = false` (Default) | Cost When `[web] enabled = true` | Memory Ceiling (When On) |
| --- | --- | --- | --- |
| **TCP game data relay** (`copy_bidirectional`) | **0 ns, 0 allocs, 0 locks** (`Option<CancellationToken>` is `None` → calls `relay()` directly with no `select!`) | 1 atomic `CancellationToken` check per poll in `tokio::select!`; **0 locks, 0 allocs** | 0 B per packet |
| **Java connect / disconnect** (`TcpRegistry`) | **0 allocs, 0 locks** (skips cloning `host`/`username` and skips registry insert) | Login/transfer only (not status pings or denials): 2 small `String` clones (`host` + `username`), 1 `parking_lot::Mutex` insert on connect, 1 remove on disconnect | Bounded 65,536 entries (~100 B each; typically < 50 KiB) |
| **UDP game data relay** (`pass` / `relay` / `reply`) | **0 ns, 0 allocs, 0 locks** | **0 locks on data packets.** `UdpRegistry` touched only on session open, roam, heir handover, and close; 1 `CancellationToken` branch in `Session::reply` `select!` | Bounded 65,536 entries (~80 B each; typically < 50 KiB) |
| **Ban tracking** (`BanLedger`) | **0 bytes, 0 locks** (empty map, never inserted) | 1 `parking_lot::Mutex` update per committed `nft` batch (≤1 per 5 ms batch, after `nft` subprocess returns). Never on packet paths | Bounded 65,536 entries (~5 MiB worst case; 0 B when empty) |
| **Recent events** (`EventRing`) | **0 bytes, 0 locks** (empty ring, never pushed) | ~100 ns `parking_lot::Mutex` push on TCP/signaling denials (excluding flood caps) and ban/unban/disconnect/reload. **Never called on raw UDP drops** | Fixed 1,024 entries (~128 KiB max) |
| **Drop counters** (`Metrics`) | **0 additional cost** (already active for Prometheus) | **0 additional cost** (cloned only on admin `stats` query) | ~25 static keys (~1 KiB) |
| **Toggling `[web] enabled` from `true` → `false` on reload** | N/A | Clears and shrinks `BanLedger`, `EventRing`, and releases registries back to 0 capacity | Returns to ~0 B |

### 5.2 In-Memory `BanLedger` (`src/ban_ledger.rs`)

* **Why not list `nft` on every UI poll:** `Blocklist` only counts bans, listing 65,536 `nft` elements takes 6.6–30 s (`tests/slow-listing.sh`), and `nft` sets do not store ban reasons or manual-vs-automatic source.
* **Design:** Bounded `HashMap<Ipv4Addr, BanEntry>` (max `65,536`, matching kernel `banned_v4`), protected by `parking_lot::Mutex` (never held across `.await`).
  * `BanEntry`: `expires_at: Instant`, `created_at_unix: u64`, `expires_at_unix: u64`, `ttl_secs: u64`, `source: Manual | Automatic`, `reason: Static(&'static str) | Owned(String)` (manual reason clamped to 64 printable ASCII bytes).
  * Thread `reason: &'static str` through `bans::Request` (`src/bans.rs`); in `bans::commit`, record `entries[..committed]` into `BanLedger` while holding `app.changes`.
  * Also update under `app.changes` in `App::try_ban`, `App::unban`, `App::replace` (clear on `dry_run` toggle or when `web.enabled` becomes `false`), and `App::cleanup`.
* **Consistency caveat:** Out-of-band host `sudo nft add/delete element` edits are not reflected in `BanLedger`. Keep `mc-proxy status` / `/metrics` (and an explicit "Verify kernel count" button in the UI) reading authoritative `nft -j`.

### 5.3 Live Connection Registry & Per-Connection Cancellation (`src/registry.rs`)

* **Java TCP (`src/proxy.rs`, `src/mc_protocol.rs`):**
  * Update `Frame::route` to return normalized `host` alongside `(&Backend, status)` (only cloned into `Replay` when `!status && s.config.web.enabled`).
  * Register login/transfer connections (`!status`) with an RAII `TcpGuard` (cannot leak on error/abort) holding `id: u64`, `peer`, `username`, `hostname`, `target`, `connected_at`, and `cancel: CancellationToken`.
  * In `proxy::handle`: if `cancel` is `Some(token)`, race `relay()` against `token.cancelled()` via `tokio::select!`; otherwise call `relay()` directly. Cancelling drops both `TcpStream`s immediately and releases `active`, `voice`, and `TcpGuard`.
  * Manual `ban` enhancement: after a manual `App::ban` commits in `nftables`, cancel any registered sessions for that IP so backend sockets close immediately while `nftables` `output` rules still suppress `FIN`/`RST` to the banned client.
* **Bedrock & Voice UDP (`src/udp_proxy.rs`, `src/grants.rs`):**
  * Each `Session` already has unique `id: (usize, u64)`. Add `cancel: Option<CancellationToken>` and `started_at: u64`.
  * Classify route kind: `validate_stun || validate_raknet_magic` → `"bedrock"`; `require_active_tcp` → `"voice"`; else `"udp"`.
  * Register in bounded `UdpRegistry` (max `65,536`) on `Listener::start()`, update current `path` on `Listener::follow()` and `Listener::end()` (heir takeover), and remove on `Listener::close()` (plus `Drop` safety net).
  * **Bedrock reconnect hazard:** Dropping a `Ticket` in `src/grants.rs` extends `life.until` by `signaling_grant_ttl_secs` (60 s), which would let a disconnected Bedrock client immediately reopen a session on its next STUN check (4–6 s).
    * **Fix:** Add `Grants::revoke(route, name)` + an `AtomicBool` `revoked` flag on `Grant`. When `disconnect` runs with `revoke_grant: true`, unlink the grant from `Table`, set `revoked = true` (skipping the TTL extension in `Ticket::drop`), and cancel the session.
    * **Known edge cases:** A resumed Bedrock session during the short post-restart `signaling_resume_secs` window has no `Grant` and may open a new trial until the window closes (unless banned); a voice UDP session (`require_active_tcp = true`) may reconnect while the player's Java TCP session stays open.

### 5.4 Bounded Event Ring Buffer (`src/events.rs`) & Drop Counters (`src/metrics.rs`)

* `EventRing`: `VecDeque<Event>` capped at `1,024` items with monotonic `next_seq: u64` under `parking_lot::Mutex`.
* **Flood protection:** Never push raw UDP drops (`udp_policy`, `stun`, `raknet`, `udp_limit`, `udp_size`) or `global`/`signaling_limit` accept-cap drops into `EventRing` — those stay aggregated in `Metrics.drops` so floods cannot thrash the lock or evict real denials and bans.
* Sanitize optional `detail` strings (e.g., rejected hostname) to printable ASCII (`0x20..=0x7E`), max 64 bytes.
* Add `Metrics::snapshot(&self) -> BTreeMap<&'static str, u64>` in `src/metrics.rs`.

---

## 6. Access Control, Account-Number Login, Sessions & Hardening

### 6.1 IP / CIDR Allowlist (Pre-Auth Layer)

In addition to login, `mc-proxy-web` enforces an IP / CIDR allowlist configured in `web/web.toml` (supporting both IPv4 and IPv6 via `ipnet::IpNet`, already a direct dependency):

```toml
enabled = true
listen_addr = "0.0.0.0:8080"
# Admin networks permitted to reach the web panel (IPv4 and/or IPv6 CIDRs).
allowlist_cidrs = ["203.0.113.10/32", "2001:db8:1::/48"]
# Explicit opt-in required if allowlist_cidrs is empty (fail-closed by default):
# allow_all_ips = false
```

* **Direct built-in TLS mode:** Check TCP peer `SocketAddr.ip()` **immediately on `accept()` before the TLS handshake**! Unallowlisted IPs get dropped before consuming TLS CPU or seeing any certificate/HTTP response.
* **Behind Caddy / reverse proxy mode (`trusted_proxies` configured):**
  * Never trust `X-Forwarded-For` unless the TCP peer IP is inside `trusted_proxies` (e.g., Caddy's Docker bridge subnet).
  * Extract the rightmost IP in `X-Forwarded-For` outside `trusted_proxies` and enforce `allowlist_cidrs` in the **very first HTTP middleware** (before serving `index.html`, static assets, or `/api/login`), returning bare `403 Forbidden` with an empty body.
  * Optionally mirror the same CIDRs in Caddy's `remote_ip` matcher so unallowlisted traffic is rejected at the edge too.
* **Dynamic IP recovery:** `web.toml` reloads on `SIGHUP` (`docker compose kill -s HUP mc-proxy-web`), so if the operator's home IP changes they can SSH in, update `allowlist_cidrs`, and reload without restarting the proxy. (Operators using WireGuard/Tailscale can put their VPN CIDR here for rock-solid access.)

### 6.2 Flip Scale–Style Account-Number Authentication (No Usernames, No Passwords)

No usernames, no passwords, and **no public sign-up**:

* **Format & generation:**
  * Alphabet: `ABCDEFGHJKLMNPQRSTUVWXYZ23456789` — **32 symbols** (24 uppercase letters without `I`/`O`, 8 digits without `0`/`1`).
  * Length: **20 characters** = `20 × 5 = 100 bits` of pure OS CSPRNG entropy (`ring::rand::SystemRandom`).
  * Mapping: `ALPHABET[(random_byte & 0x1F) as usize]`. Because `256 = 8 × 32`, every random byte maps **evenly with zero modulo bias**.
  * Display format at creation: `XXXX-XXXX-XXXX-XXXX-XXXX` (shown **once** on stdout by the CLI; never stored in plaintext or logged).
* **Storage:**
  * Stored **only as lowercase hex SHA-256** of the 20 normalized ASCII uppercase characters in `web/web.toml` (`account_hashes = ["<64-char hex>"]`, max 4 hashes, host file mode `0600`, mounted `:ro` into `mc-proxy-web`).
  * **Never** stored in `config/config.toml` (which is `0644` and edited by the panel itself).
  * Because 100 bits of uniform CSPRNG entropy cannot be brute-forced offline even against fast hashes, SHA-256 is cryptographically sound while giving **< 1 µs, zero-allocation, zero-RAM-DoS verification** (no `argon2` crate, no 19 MiB/request memory risk).
* **Input normalization & constant-time verification:**
  1. Reject any submitted input > `64` bytes up front (bounded stack buffer, Power of 10 Rule 3).
  2. Strip ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`), `'-'`, `'_'`, and `'.'`, and uppercase ASCII (`to_ascii_uppercase()`).
  3. Validate length == `20` and every byte ∈ `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`.
  4. Hash the 20-byte buffer with `ring::digest::SHA256`, compare in constant time (`ring::constant_time::verify_slices_are_equal`) against every configured hash (always iterating all entries without early break), and `zeroize` the buffer immediately.
  5. **One identical error** (`401 Unauthorized`, `{"error": "invalid account number"}`) for wrong, malformed, overlong, and empty input.
* **CLI provisioning, rotation & revocation:**
  * **Create / provision:** `mc-proxy web keygen` generates a fresh 20-char account number, prints it **once** (`Account number (shown once): XXXX-XXXX-XXXX-XXXX-XXXX`) along with its SHA-256 hash (`SHA-256 hash (put in web.toml): ...`). A helper `mc-proxy web init --web-config /etc/mc-proxy-web/web.toml` writes a starter `web.toml` (mode `0600`) with the hash pre-filled and `enabled = false` until the operator reviews `allowlist_cidrs` and flips `enabled = true`.
  * **Zero-downtime rotation:** Run `mc-proxy web keygen`, add the new hash alongside the old one in `account_hashes`, send `SIGHUP`, verify login with the new number, then remove the old hash and send `SIGHUP`.
  * **Immediate revocation:** Remove or replace the hash in `web/web.toml` and send `SIGHUP` (or restart `mc-proxy-web`). Each active server-side `Session` records the `account_hash: [u8; 32]` that minted it; on `SIGHUP`, **`mc-proxy-web` immediately deletes every active session whose `account_hash` is no longer in `account_hashes`** (and refuses to start or reload if `account_hashes` is empty or invalid).

### 6.3 Sessions, CSRF, Brute-Force Protection & HTTP Hardening

* **Sessions (server-side opaque):**
  * Bounded `HashMap<[u8; 32], Session>` (max `64` sessions; prune expired first, then evict oldest).
  * 32 random bytes from `ring::rand::SystemRandom`, base64url-encoded in cookie; map key is `SHA-256(token)`.
  * Cookie: `__Host-mcproxy_session=<token>; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800` (fallback name without `__Host-` only on explicit loopback dev HTTP).
  * 8-hour absolute expiry, 30-minute idle expiry (configurable); fresh token minted on login (anti-fixation); Logout and "Log out all sessions" endpoints.
* **CSRF (4 layers):**
  1. `SameSite=Strict` cookie.
  2. `Sec-Fetch-Site` (`same-origin` only when present) + `Origin` match check on all non-GET/HEAD requests.
  3. Per-session 256-bit `X-CSRF-Token` header verified with `ring::constant_time::verify_slices_are_equal`.
  4. Strict `Content-Type: application/json` enforcement on all mutating `/api/*` endpoints.
* **Brute-force rate limiting:**
  * Per-IP `LruCache<IpAddr, LoginLimiter>` (max `4,096` entries): e.g. 5 failed attempts per 5 minutes per IP, escalating to a 15-minute lockout after 10 consecutive failures. Empty, malformed, and wrong inputs all count as failures.
  * Global login limiter: 20 attempts/minute across all IPs.
  * **No cross-plane auto-ban:** Failed web logins must **not** ban the IP in `mc-proxy`'s `nftables` (which only filters Minecraft ports and would kick NAT neighbors without blocking port `443`/`8443`).
* **HTTP headers & bounds:**
  * `Strict-Transport-Security: max-age=31536000; includeSubDomains` (HTTPS), `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*`.
  * Body limit `128 KiB`, max `64` concurrent HTTP connections, `10 s` header timeout, `30 s` API timeout (`130 s` for reload/kernel-status).
  * Structured JSON audit logs to stdout for every allowlist denial (rate-limited), login success/failure, logout, ban/unban, disconnect, config edit/rollback, and reload — never logging account numbers, session tokens, or blocklist URL credentials.

---

## 7. Safe Config Writing, Validation & Rollback

All config mutations serialize on an exclusive async `config_lock` inside `mc-proxy-web`:

1. **Optimistic concurrency (`base_sha256`):** `GET /api/config` returns `{ raw, structured, sha256, running_listeners, restart_pending }`. `PUT /api/config` requires `base_sha256`; out-of-band edits (e.g., via SSH) trigger `409 Conflict` instead of silent overwrite.
2. **Comment-preserving patch (structured forms):** Parse current `config.toml` into `toml_edit::DocumentMut`, update only changed keys/tables in place (preserving comments and layout), and render the candidate TOML string. (Raw TOML tab submits the candidate text directly.)
3. **Full pre-write validation (exact same code as `mc-proxy check`):**
   * `Config::parse(&candidate)` (syntax, `deny_unknown_fields`, CIDRs, ports, limits, overlapping listeners, URL schemes).
   * `geoip::Databases::open(&cfg.geoip)` and `cfg.external_blocklists.check_files().await`. (Both containers mount `./config` at `/etc/mc-proxy`, so paths resolve identically.)
4. **Listener-change guard:** Compare candidate listeners (including `admin_socket_gid`) against `running_listeners` from `admin::stats`:
   * If listeners changed and the user clicked **Save & Reload**, return `422` explaining a restart (`docker compose restart mc-proxy`) is required, offering **Save (restart required)**.
5. **Backup + Atomic Write (same crash-safe pattern as `src/feed_cache.rs`):**
   * Write previous valid bytes to `/etc/mc-proxy/config.toml.bak` + `sync_all()`.
   * Write candidate to `/etc/mc-proxy/.config.toml.tmp.<rand>` in the same directory, `chmod 0644`, `sync_all()`, `fs::rename()` over `config.toml`, then `fs::File::open(parent)?.sync_all()`.
   * **Mount requirement:** `./config:/etc/mc-proxy:rw` MUST be a directory mount, not a single-file bind mount (`rename()` over a single-file bind mount fails with `EBUSY`).
6. **Reload & Automatic Rollback:**
   * Send `{"cmd":"reload"}` over `admin_socket` (120 s timeout for remote blocklist fetches).
   * If `reload` fails (e.g., remote feeds exceed `max_entries`, `nft` error, or race with listener check): **automatically restore the previous bytes atomically** so disk state never diverges from the running proxy, and report both the sanitized error and rollback status.
7. **Dry-check, Revert & Guardrails:**
   * `POST /api/config/validate` runs steps 2–4 without writing and returns errors + unified diff preview.
   * `POST /api/config/revert` restores `config.toml.bak`, validates, and reloads.
   * Confirmation prompts when toggling `dry_run` (clears active bans) or setting `geoip.country_mode = "allowlist"` with empty `countries`.

---

## 8. Deployment, Permissions & Documentation Changes

### 8.1 `Dockerfile`

* No structural change needed: placing frontend assets in `src/web/assets/` works with `COPY src ./src`.
* Add `mc-proxy web healthcheck --url ...` so `mc-proxy-web` has a native Docker healthcheck inside `FROM scratch` (no `curl`/`sh`).

### 8.2 `docker-compose.yml` & Host Setup

* Existing `mc-proxy` service stays **100% unchanged** by default.
* Opt-in services under `profiles: ["web"]` (activated only via `docker compose --profile web up -d`):
  * **`mc-proxy-web`:** same `image`, `command: ["web", "--config", "/etc/mc-proxy/config.toml", "--web-config", "/etc/mc-proxy-web/web.toml"]`, `user: "10001:10001"`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `read_only: true`, isolated bridge network `web`, volumes `./config:/etc/mc-proxy:rw`, `./run:/run/mc-proxy:rw`, `./web:/etc/mc-proxy-web:ro`, custom `healthcheck`.
  * **`caddy`:** `image: caddy:2-alpine`, `cap_drop: [ALL]`, `cap_add: [NET_BIND_SERVICE]`, `read_only: true`, `no-new-privileges:true`, ports `80:80` and `443:443`, `./deploy/Caddyfile:/etc/caddy/Caddyfile:ro`, `caddy_data:/data`, `caddy_config:/config`.
* **Opt-in host permissions when enabling `[web]`:**
  * `config/config.toml`: add `[web]` with `enabled = true` and `admin_socket_gid = 10001`.
  * `run/`: `sudo chown root:10001 run && sudo chmod 750 run` (socket becomes `0660 root:10001`; `mc-proxy.sock.feeds` stays `0600 root:root`).
  * `config/`: `sudo chown 10001:10001 config config/config.toml && chmod 755 config && chmod 644 config/config.toml` (keep `config/geoip/*.mmdb` and `config/feeds/*` root-owned `644`).
  * `web/`: `sudo install -d -o 10001 -g 10001 -m 700 web`, run `mc-proxy web init` / `keygen`, edit `web/web.toml` (`allowlist_cidrs`, `enabled = true`), `chmod 600 web/web.toml`.
* **Firewall:** Open `80/tcp` + `443/tcp` (Caddy) or `8443/tcp` (direct built-in TLS) in `ufw` and provider firewall.

### 8.3 Documentation Updates

| File | Update |
| --- | --- |
| `docs/WEB-UI.md` *(new)* | Opt-in setup guide (keygen, `web.toml`, IP allowlist, permissions, Caddy vs. direct TLS, key rotation/revocation, security model, troubleshooting). |
| `README.md` | Mention optional web control panel (off by default) and link `docs/WEB-UI.md`. |
| `docs/CONFIGURATION.md` | Document optional `[web]` section (`enabled`, `admin_socket_gid`), `mc-proxy web` subcommands (`web`, `web keygen`, `web init`, `web healthcheck`), and new admin CLI commands. |
| `docs/OPERATIONS.md` | Document new admin commands, 64 KiB reply limit, `BanLedger` vs. kernel `nft` count, and Java/Bedrock disconnect semantics. |
| `docs/DEPLOYMENT.md` | Add "Optional setups → Web control panel" pointing to `docs/WEB-UI.md`. |
| `config/config.example.toml` & `docs/HANDOFF.md` | Keep commented/documented in sync (note `src/config.rs::tests::samples_agree` asserts their TOML tables match). |

---

## 9. Testing Plan

All Rust tests must pass under `RUSTUP_TOOLCHAIN=1.85 cargo test --locked` and zero-warning `clippy`:

1. **Proxy unit tests:**
   * Default-off behavior: when `[web] enabled = false`, `BanLedger`, `EventRing`, `TcpRegistry`, and `UdpRegistry` remain empty and allocate nothing even after bans, denials, and connections; `admin_socket` stays `0600`.
   * `BanLedger`: 65,536 cap, lazy expiry, pagination/filtering, reason clamping, clear on `dry_run` toggle or `web.enabled` → `false`.
   * `Registry`: Java/Bedrock RAII cleanup, roam & heir path updates, cancellation wakes `relay()` / `Session::reply()`, Bedrock grant revocation blocks immediate reconnect.
   * `EventRing`: 1,024-entry wrap-around, `after_seq` cursor, `oldest_seq` gap reporting, ASCII detail sanitization.
   * `admin`: 64 KiB reply cap, 1 KiB request cap, backwards-compatible `status`/`reload`/`ban`/`unban`, new commands, `admin_socket_gid` `0660` permissions.
2. **Web unit tests (`src/web/`):**
   * Account-number auth: alphabet (32 chars, no `0`/`O`/`1`/`I`), uniform distribution / length 20, normalization (spaces, tabs, `-`, `_`, `.`, lowercase), identical `401` error for wrong/malformed/overlong/empty inputs, constant-time SHA-256 verification, `SIGHUP` revocation immediately drops active sessions for removed hashes.
   * IP/CIDR allowlist: IPv4 + IPv6 matching, fail-closed empty list, pre-TLS TCP rejection in direct mode, trusted vs. spoofed `X-Forwarded-For` handling.
   * Sessions, CSRF & rate limits: idle/absolute expiry, session fixation protection, logout-all, `Origin`/`Sec-Fetch-Site` + `X-CSRF-Token` + `Content-Type: application/json`, per-IP and global login lockouts.
   * Default-off gate: `mc-proxy web` refuses to bind when `web.toml` has `enabled = false`, empty `account_hashes`, or non-loopback plain HTTP without `trusted_proxies`.
   * Config editor: `toml_edit` comment preservation, `409` stale `base_sha256`, `422` listener-change guard, atomic write + automatic rollback on reload failure.
   * TLS: PEM loading via `rustls-pki-types`, `SIGHUP` cert reload.
3. **End-to-end integration tests (`tests/web_ui.rs`):**
   * Real `App` (`MemoryBlocklist`, `[web] enabled = true`) + `axum::Router` over a temp Unix socket: unallowlisted IP rejected → allowlisted IP logs in with normalized account number → stats → live Java player connect & disconnect → Bedrock signaling+STUN connect, disconnect & grant revocation → trigger bad handshake → verify event feed + ban list + unban → edit route via API → verify comment preservation & live routing → simulate reload failure → verify automatic rollback → revoke account hash via `SIGHUP` → verify active session immediately returns `401`.
4. **Container privilege-separation test (`tests/web-container.sh`):**
   * Run `mc-proxy` (`NET_ADMIN`) + `mc-proxy-web` (`cap_drop: ALL`, `read_only: true`, non-root `10001:10001`, separate bridge network, self-signed TLS):
     * Verify HTTPS allowlist + account-number login, real `nft` ban/unban via panel, and config edit + reload.
     * Verify `mc-proxy-web` **cannot** run `nft list tables` (`Operation not permitted`) and **cannot** read `run/mc-proxy.sock.feeds`.
   * Confirm existing `tests/nftables.sh`, `tests/feed-failure.sh`, and `tests/slow-listing.sh` remain green.

---

## 10. Ordered Implementation Steps

Each step keeps `cargo fmt`, `cargo clippy --all-targets --locked -- -D warnings`, and `cargo test --locked` (Rust 1.85) passing:

1. **Proxy config toggle & observability primitives:** Add `[web]` (`enabled = false`, `admin_socket_gid = None`) to `src/config.rs`, add `src/ban_ledger.rs` (thread `reason` through `src/bans.rs`), `src/events.rs`, and `Metrics::snapshot()` in `src/metrics.rs`, all strictly zero-cost/empty when `web.enabled == false`, with unit tests.
2. **Live connection registry & cancellation:** Add `src/registry.rs`, retain `hostname`/`username` in `src/mc_protocol.rs` & `src/proxy.rs` only when `web.enabled == true`, wire optional `CancellationToken` into Java `relay()` and UDP `Session::reply()`, add `Grants::revoke()` in `src/grants.rs`, and add unit/integration tests for Java & Bedrock disconnect and zero-cost default-off behavior.
3. **Admin protocol extensions:** Upgrade `src/admin.rs` to buffered bounded framing (64 KiB reply cap), add `stats`, `bans`, `players`, `disconnect`, `events` commands and `admin_socket_gid` (`0660` + `chown`), with integration tests.
4. **Web server core, IP allowlist, TLS & account-number auth:** Add `axum 0.8` (and direct deps for `tokio-rustls`, `rustls`, `rustls-pki-types`, `toml_edit`, `base64`, `zeroize`) to `Cargo.toml`; implement `mc-proxy web`, `web keygen`, `web init`, `web healthcheck`, explicit `enabled` toggle, IPv4/IPv6 CIDR allowlist (pre-TLS in direct mode + first middleware behind proxy), TLS + `SIGHUP` reload, 20-char base32 SHA-256 account-number login with `SIGHUP` session revocation, sessions, CSRF, per-IP & global rate limiting, security headers, and JSON audit logs.
5. **Web API for status, bans, players & events:** Add bounded Unix-socket client (`src/web/client.rs`, max 4 concurrent calls) and JSON endpoints (`/api/stats`, `/api/stats/kernel-bans`, `/api/bans`, `/api/players`, `/api/events`), with end-to-end tests in `tests/web_ui.rs`.
6. **Safe config editor API:** Implement `src/web/config_editor.rs` (`GET`/`PUT /api/config`, `POST /api/config/validate`, `POST /api/config/revert`) using `toml_edit`, `Config::parse`, GeoIP/feed file checks, `same_listeners` guard, atomic write, backup, and automatic rollback on reload failure, with tests.
7. **Minimal embedded frontend UI:** Build `src/web/assets/` (`index.html`, `app.css`, `app.js`) — clean functional UI with dark/light theme, semantic status colors, zero frameworks/CDNs, Login, Status, Live Players, Bans, Events, and Settings (Structured + Raw TOML + Diff) tabs under strict CSP.
8. **Deployment, container tests & docs:** Add `deploy/Caddyfile`, opt-in `profiles: ["web"]` in `docker-compose.yml`, `tests/web-container.sh`, `docs/WEB-UI.md`, and updates to `README.md`, `docs/CONFIGURATION.md`, `docs/OPERATIONS.md`, `docs/DEPLOYMENT.md`, and `docs/HANDOFF.md`.

---

## 11. Open Questions for the User

1. **TLS & Domain Setup:** Do you have a domain/subdomain for the panel (e.g., `panel.example.com`) with ports `80`/`443` free for automatic Let's Encrypt via Caddy, or do you prefer direct built-in TLS on a custom port (e.g., `8443`, which also drops unallowlisted IPs before the TLS handshake and avoids Certificate Transparency logs) — or support both with Caddy as the default Compose profile?
2. **Empty IP Allowlist Behavior:** If `allowlist_cidrs` in `web.toml` is empty, should `mc-proxy web` **fail closed** (refuse to start unless `allow_all_ips = true` is explicitly set) as recommended above, or allow all IPs whenever the list is empty?
3. **Config Editor Scope for v1:** Do you want the hybrid editor (structured forms preserving comments via `toml_edit` + Raw TOML tab) in v1, or ship Raw TOML + validate/diff/reload first and add structured forms right after?
4. **Voice-Chat UDP Sessions in Live Players:** Should TCP-gated voice-chat UDP sessions (`require_active_tcp = true`, e.g., Simple Voice Chat) be shown behind a filter/toggle on the Live Players tab, or hidden from the default view (since those players already appear under Java)?
