# HANDOFF.md — Stealth Minecraft L4/L7 Silent-Drop Proxy

> **Developer background.** This is the specification that mc-proxy was built from, with its engineering rules. You do not need it to run the proxy. See [README.md](../README.md), [DEPLOYMENT.md](DEPLOYMENT.md), [CONFIGURATION.md](CONFIGURATION.md) and [OPERATIONS.md](OPERATIONS.md) for that. Where they differ from this document, they apply.

## 1. Mission & Target Environment

Build a high-performance, protocol-aware TCP & UDP reverse proxy in **Rust (`tokio`)** for vanilla, modded, and Bedrock (Geyser/Floodgate) Minecraft servers (Fabric, Forge, NeoForge, Paper, Velocity) plus proximity voice chat mods.

* **Binary / Package Name:** `mc-proxy`
* **Core Behavior:** Filter known-bad IPs/CIDRs at L4, inspect initial Minecraft TCP handshakes, GeoIP/ASN, and pre-encryption packets at L7 to detect scanners, ping floods, slowloris sockets, and login spam, and immediately push offending IPs into a Linux kernel blocklist (`nftables`) so all subsequent packets—and outbound `TCP FIN`/`RST` packets—are **silently dropped** with zero indication that a server exists. For UDP, support both **TCP-gated forwarding** (voice chat mods) and **validated, PPv2-capable UDP session forwarding** (Geyser/Bedrock over NetherNet, or RakNet for old clients). Relay **NetherNet HTTP signaling** over TCP for Geyser.
* **Target Platform:** Linux Kernel 6.x LTS, multi-arch (`x86_64` and `aarch64`), IPv4-first (use `std::net::IpAddr`/`SocketAddr` in core interfaces so IPv6 is easy to add later).
* **Deployment:** Multi-arch static binary running in a **distroless `FROM scratch`** Docker container with `network_mode: host`, `cap_drop: [ALL]`, `cap_add: [NET_ADMIN]`, `read_only: true`, and `no-new-privileges: true`.

---

## 2. Engineering Rules: NASA/JPL Power of 10 (Rust Adaptation)

You MUST follow Gerard J. Holzmann’s *Power of 10* rules, adapted for Rust:

 1. **Simple Control Flow:** No direct or indirect recursion anywhere. Use flat `match`, `if/else`, and explicit state machines.
 2. **Fixed Loop Bounds:** Every parsing/processing loop MUST have a statically provable upper bound (e.g., max 5 bytes for a VarInt, max `512` bytes for a handshake read, max line/entry caps when parsing external blocklist feeds). Accept/event loops must exit cleanly on a `CancellationToken`.
 3. **Bounded Memory on the Hot Path:** Use fixed-size stack buffers (e.g., `[u8; 512]` for handshake reads, `[u8; 256]` for `Login Start`, `[u8; 28]` for IPv4 PPv2 headers, `[u8; 2048]` for UDP datagrams). Never perform unbounded heap allocations from untrusted network input or external feed files. All in-memory rate-limiter, `active_tcp_ips`, and UDP session maps MUST have a fixed maximum capacity with periodic TTL/LRU eviction to prevent OOM under distributed attacks.
 4. **Short Functions:** Maximum **60 lines of code** per function. Break parsing, normalization, rate-limiting, feed ingestion, and forwarding into small, single-purpose functions.
 5. **Assertion Density:** Average at least **2 invariant checks/assertions** per function (`debug_assert!` for internal invariants; explicit bounds/precondition checks returning `Err(...)` for untrusted input—never `panic!` on network data).
 6. **Smallest Variable Scope:** Declare variables in the tightest possible block scope. No mutable global state (`static mut` is forbidden); pass shared state explicitly via `Arc`.
 7. **Check All Return Values & Inputs:** Never ignore `Result` or `Option` (no `.unwrap()`, `.expect()`, or `panic!()` in production code). Validate all wire lengths before slicing.
 8. **Minimal Macros & Conditional Compilation:** Avoid complex/recursive macros. Limit `#[cfg(...)]` strictly to platform/feature boundaries.
 9. **Restricted Indirection:** No `unsafe` code, no raw pointer arithmetic, and no deeply nested indirection.
10. **Zero-Warning Compilation:** Enforce `#![deny(warnings)]`, `#![deny(clippy::all)]`, and `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` in `src/main.rs` and `src/lib.rs` (avoid `clippy::pedantic` so stylistic doc-comment lints do not block builds). `cargo clippy --all-targets` and `cargo test` MUST pass with zero warnings.

---

## 3. Recommended `Cargo.toml` Dependencies

Use `package.name = "mc-proxy"` and prefer these battle-tested crates (strictly **no OpenSSL**—use `rustls` so Alpine `musl` static builds succeed cleanly):

```toml
[package]
name = "mc-proxy"
version = "0.1.0"
edition = "2021"

[dependencies]
tokio = { version = "1", features = ["full"] }
tokio-util = { version = "0.7", features = ["rt", "io"] }
serde = { version = "1", features = ["derive", "rc"] }
serde_json = "1"
toml = "0.8"
clap = { version = "4", features = ["derive"] }
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["json", "env-filter"] }
arc-swap = "1"
async-trait = "0.1"
thiserror = "2"
ipnet = "2"
maxminddb = "0.24"
ring = "0.17" # HMAC-SHA1 of STUN. rustls already uses it
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls"] }
socket2 = "0.5"
```

---

## 4. Architecture & Silent-Drop Feedback Loop

### 3-Tier Funnel (TCP)

1. **Tier 1 — Kernel Edge (`nftables`):**
   * **Allowlist Bypass (`allowlist_v4`):** Always evaluated first so allowlisted IPs/CIDRs can never be dropped by external feeds, dynamic bans, or SYN/UDP throttling.
   * **External Blocklist (`external_block_v4`):** Silently drops inbound packets matching external IP/CIDR feeds (`flags interval;`) across both TCP and configured UDP ports.
   * **Dynamic Bans (`banned_v4`):** Silently drops inbound packets from L7-banned IPv4s (`input` hook -> `drop`, never `reject`) across both TCP and configured UDP ports.
   * **Per-IP SYN & UDP Throttling:** Applies stateless `nftables` meters on TCP `ct state new` (e.g., `10/3s` burst `15` per IPv4) and configured UDP ports (e.g., `200/s` burst `300` per IPv4) to silently drop floods before they reach userspace—without permanently banning (protecting against spoofed-IP floods).
   * **Egress Suppression:** Suppresses outbound `TCP FIN`/`RST` packets to banned IPv4s (`output` hook -> `drop`).
2. **Tier 2 — Userspace Gatekeeper (`tokio`):** Accepts surviving TCP connections (gracefully handling `EMFILE`/`ENFILE` accept errors with a `50 ms` backoff rather than exiting, and retrying at once after interrupted, aborted or reset connections), runs GeoIP/ASN policy checks, enforces strict handshake and post-handshake stall timeouts, parses the raw Minecraft Handshake packet (and `Login Start` when `next_state == 2` or `3`), checks protocol version range, hostname rules, and IP/username rate limits, and either bans or routes the connection.
3. **Tier 3 — Stream Forwarder & PPv2 Injector:** Connects to the resolved backend (locally or over WireGuard) with a strict `backend_connect_timeout_ms` (default `2000 ms`), enables `TCP_NODELAY` (`set_nodelay(true)`) and TCP keepalives on both client and backend sockets, registers the client's IPv4 in the bounded, **reference-counted** `active_tcp_ips: HashMap<Ipv4Addr, u32>` (incrementing on connect, decrementing on disconnect, and removing only when the count hits `0` so players sharing a NAT/CGNAT IP don't disconnect each other's voice chat), writes the binary HAProxy PROXY protocol v2 header (if enabled for that backend), replays **all exact raw buffered bytes** from Tier 2 (Handshake + first post-handshake packet), and pipes both sockets bidirectionally (`tokio::io::copy_bidirectional`).

### Critical Silent-Drop Sequence

When Tier 2 flags an offending IP:

1. **Allowlist Check:** If the IP is in `allowlist_cidrs`, log a warning and close normally—**never ban**.
2. **Dry-Run Check:** If `dry_run == true`, log the violation and close normally without touching `nftables`.
3. **Ban First, Close Second:** Insert the IP into Tier 1 `nftables` (`banned_v4`) with its TTL **before** dropping the userspace socket. Because the `output` hook drops outbound `FIN`/`RST` to banned IPs, the client receives zero disconnect signal. Then end all tracked sessions of the committed addresses, before the lock on ban changes is released, with one pass over the players per batch.
4. **No Raw SYN or Raw UDP Auto-Bans:** Only ban IPs after they complete a TCP 3-way handshake (never auto-ban from stateless UDP or raw SYN packets).

---

## 5. UDP Proxy Support (Geyser/Bedrock & Voice Chat Mods)

Implement a lightweight, bounded UDP session forwarder (`src/udp_proxy.rs`) supporting two modes per configured `[[udp_routes]]` listener:

1. **TCP-Gated Mode (`require_active_tcp = true`, e.g., Simple Voice Chat / Plasmo Voice on `24454/udp`):**
   * Before creating a UDP session or forwarding a datagram, check if the source IPv4 has a positive login/transfer refcount (status connections never grant voice access) (or is in `allowlist_cidrs`).
   * If not, **silently drop** the datagram immediately without opening a backend socket or banning the IP.
2. **Direct Bedrock Mode (`require_active_tcp = false`, e.g., Geyser/Floodgate on `19132/udp`):**
   * Check GeoIP/ASN policy (unless allowlisted); if blocked, silently drop the datagram (do **not** auto-ban on raw UDP).
   * **RakNet First-Packet Validation (`validate_raknet_magic = true`):** Before allocating an ephemeral backend UDP socket for a *new* session, verify the first datagram is at least `17` bytes and contains the 16-byte RakNet offline magic sequence (`00 ff ff 00 fe fe fe fe fd fd fd fd 12 34 56 78`) at the expected offset (bytes `1..17` for Open Connection Request 1 `0x05`, or bytes `9..25` for Unconnected Ping `0x01`/`0x02`). Silently drop anything else without allocating a socket or spawning a task—preventing spoofed UDP floods from exhausting file descriptors.
   * **PPv2 over UDP (`proxy_protocol = true`):** When forwarding to Geyser with this proxy's IP listed in `advanced.bedrock.haproxy-protocol-whitelisted-ips` (`10.10.0.1` over WireGuard; current Geyser has no Bedrock `use-haproxy-protocol` flag), prepend the 28-byte IPv4 PPv2 header with protocol byte `0x12` (`AF_INET` + `DGRAM`) to the first datagram of a new session (or every datagram if `proxy_protocol_per_packet = true`; default `false` for Geyser's session-initial PPv2).
   * **NetherNet First-Packet Validation (`validate_stun = true`):** For Geyser's WebRTC port, open a session only for a well-formed STUN Binding Request with `USERNAME` and `MESSAGE-INTEGRITY` (`src/stun.rs`). Set `proxy_protocol_per_packet = true`. A route uses either this or `validate_raknet_magic`, not both.
   * **NetherNet signaling (`[[signaling_routes]]`, `src/signaling.rs`):** Accept TCP on the Bedrock port with the same firewall rules, GeoIP/ASN policy and accept-rate cap as Java. Read the first request head within `signaling_timeout_ms`, at most 8,192 bytes. Only `GET /v1/join` and `POST /v1/join/<id>` pass. Then send PPv2 (`0x11`) and relay the bytes unchanged, one request and response at a time, for at most 120 seconds and 64 KiB of client data. Refuse ambiguous framing, control characters, an unknown `Expect` and a malformed request line (`src/http.rs`) by closing, without a ban. If the backend answers before the request body ends, pass on the answer and close. Count further requests on a connection against `signaling_per_10s`. End a TLS handshake with `FIN` and **never ban it**: clients try HTTPS first and then retry over HTTP. See [NETHERNET-PLAN.md](NETHERNET-PLAN.md).
   * **Signaling Gate (`require_signaling = "<signaling route>"`):** Open a session only if the STUN `USERNAME` matches the ICE names of a join that the backend answered on that route (`src/grants.rs`). Do not compare source IPs. Charge the session to the address that signaled. The index of the signaling route is part of the UDP route, so a reload that gives its name to another listener changes the UDP route and ends its sessions. For `signaling_resume_secs` after a start or a change to the route, let an unknown check open a trial session. It ends after 1 second unless the backend sends a STUN success response to one of its checks. Until then forward only checks with the same full `USERNAME`, because the client picks the transaction IDs and could otherwise have a check of another join answered, or resume a join that has a grant without paying for it. The response does not prove the source address, so never charge a trial or a resumed join to an address, and give a resumed join no grant. Trials and resumed joins together may use a quarter of `max_udp_sessions`, and each join two sessions. A join here is the server's ICE name on one UDP route. After the window, only a join with a confirmed session still open may open its second one. A reload that leaves the route alone can shorten the window, but never extend or reopen it. Ignore an answer that arrives after the trial's second, even if the timer has not fired yet. Only a session that opened extends its grant, not a refused or failed attempt. The allowlist does not bypass the gate.
   * **New Join on a Used Address and Port:** Forward its checks through the session that is there, which stays as it is. Geyser drops them while the earlier connection lives, and the source of a check can be forged. A success response signed with the new join's server ICE password shows that Geyser has accepted the new join there, and so that the earlier one is gone. Only then hand the session over: the new join keeps the backend socket and the declared address, and gets its own grant, password, accounting and state. Pass the response on. Do not close the session and open another one, because after an address change the session declares another address than the one the client is at. Check at that moment, in one step, that the new join still has a valid grant and that the address that signaled it has a place left. If not, the session keeps its grant, name and accounting, because the new join could not open one. But its player is gone, so move it to where the new join's checks came from, without the proof that a move otherwise needs. Leave it where it is if one of those checks came from there in the last 5 seconds: another one may be a copy, and the player there could not open a session. Do not go by the transaction ID, because a forged check can copy the one of a check of the old join. Keep the server ICE password of each join with its grant, and for each session the last four other joins whose checks came to it, one place per join. This must not keep their grants valid. A join whose grant has expired counts as well while the grant table still has it: Geyser may take longer to accept it than the grant lasts. It can use a session that there is, but not open one.
   * **Address That a Moved Session Declares:** There is exactly one backend socket for each address that is declared to Geyser. With `validate_stun` and `proxy_protocol`, that is the client's address and port alone: libjuice ignores the destination in the PPv2 header, and sends to whichever socket brought the latest verified check. So on a wildcard listener, all local addresses share the session of a client address. Other backends tell clients apart by the proxy's socket, so there each local address has its own session. Replies always leave from the local address that the session's path names. If a datagram comes from a declared address but not on the path of its session, and no other session is there, handle it through that session, and never open a second one:
     * Forward checks of another join, as above, unless the session is a trial. If that join takes the session over, it also takes it back to this address. This address goes before any other one that the same checks came from. A client at the other one can then open a session of its own, so it does no harm if one of the two only copies the checks.
     * The player of this session has to prove that they are back, as under Address Changes. Until then forward nothing. This works only on the local address that the session started on. Another one would need a second place to prove it from.
     * Drop everything else (`udp_moved`).
   * **Address Changes (`src/roam.rs`, only with `require_signaling`):** Geyser sends the game to the address declared at the join until that address fails its checks for 30 seconds, and then ends the game. When a player's address changes, keep the backend socket and the PPv2 address of the session, and move the session to the new client address. Move it only if both hold:
     * The old address no longer works: nothing came from it for 1 second, or it left a backend check unanswered. Forged datagrams cannot hide the second.
     * The player answered a backend check that only the new address has seen, within the last 5 seconds. The answer must carry the transaction ID of that check and a `MESSAGE-INTEGRITY` made with the client's ICE password from the join. A check from the client proves nothing, because it can be copied and its source forged. The answer does not rule out a go-between that can relay the check to the player and read the answer. Do not use its `XOR-MAPPED-ADDRESS` for that, see [NETHERNET-PLAN.md](NETHERNET-PLAN.md#address-changes).

     The backend repeats its check of a new address until the player answers, so a lost check or answer needs no help. For an address that proved itself longer ago, lend it every second check that is meant for the silent address. Do the same for one that the backend has not checked since its session opened: Geyser never checks an address again once it has accepted an answer from there, even after the proxy has closed that session. Never lend to an address that still owes an answer to a check of its own. If there are several, take the one that has missed the fewest lent checks, so that forged datagrams cannot keep a dead address in front. An address that the game has just left starts with one missed. Verify signatures without a heap allocation and without holding the lock of the join. Keep all of this per UDP route, because several may share one signaling route, each with its own backend. A route change takes its old sessions out of this at once, so that they never trade with new ones. The two sessions trade client addresses, so a path that still works stays usable. Never open a second session from an address that a moved session still declares to the backend, or a copied check could take the game back there. The player can still return to it: it borrows checks like an address that the backend does not check, starting with the first check that carries the join's `USERNAME`. GeoIP, the allowlist and the blocklists apply to the new address itself. Its session counts against the address that signaled, like every session of the join, so with no place left there the player cannot move. Resumed joins have no known password and do not move.
3. **UDP Session Hardening & Buffers (Applies to Both Modes):**
   * **Bounded Global & Per-IP Session Caps:** Cap the global session table to `max_udp_sessions` (default `4096`) and cap concurrent sessions per source IP to `max_udp_sessions_per_ip` (default `16`).
   * **Connected Backend Sockets:** Call `backend_socket.connect(target)` on every ephemeral backend UDP socket so the kernel discards stray UDP packets from non-backend IPs.
   * **Idle Reaping:** Enforce a strict `udp_session_timeout_secs` (default `30s`) idle timeout, closing the ephemeral socket and freeing the table slot. A session is idle once there is no traffic in either direction. With `validate_stun`, only traffic from the backend counts, because an ICE peer answers every check of a live session.
   * **Large Socket Buffers & Fixed Stack Buffers:** Use `socket2` to request `4 MiB` `SO_RCVBUF` / `SO_SNDBUF` on listening UDP sockets (backed by host `sysctl` `16 MiB` max) and reuse fixed `[u8; 2048]` stack buffers on the hot path (Power of 10 Rule 3).

---

## 6. External Blocklists, GeoIP & ASN Filtering

### External IP/CIDR Blocklist Feeds (L4)

* **Sources:** Support a configurable list of local file paths and/or HTTPS URLs (default: Spamhaus DROP; plain-text lists with one IPv4 or IPv4 CIDR per line, or Spamhaus DROP JSON with one object per line; blank lines, `#` and `;` comments and the JSON metadata line ignored).
* **Bounded Ingestion (Power of 10):** Enforce a strict max size (`10 MiB`) and entry count (`250,000` CIDRs) over all sources together, including stored copies. Downloads run at the same time, so that a stalled one holds up no other. Together they may hold 20 MiB in memory: each has an equal share of 10 MiB for itself, and they compete for 10 MiB more. Parse them one after another. The networks held during a load are limited by all sources together, not by each: of a local file that goes beyond the limit, and of the longest downloads beyond 250,000 entries together, keep only the size. Invalid lines are logged and skipped without aborting the feed. Reject a source that has invalid lines and no valid entry (an error page), and a download without any entry. A local file may be empty or hold only comments. Accept only complete downloads: status 200, a body with a declared length or chunked framing, and for JSON as many records as the metadata line says.
* **CIDR Deduplication & Aggregation (CRITICAL):** Before syncing to `nftables`, convert all parsed IPv4 addresses/CIDRs into inclusive `(start: u32, end: u32)` ranges, sort by `start`, and run a single linear $O(n)$ pass merging any overlapping or adjacent ranges where `next.start <= current.end.saturating_add(1)`. This prevents `nftables` interval-set overlap errors, shrinks the kernel lookup tree, and reduces batch size—with zero recursion.
* **Atomic Refresh:** A background task refreshes feeds on `refresh_interval_secs` (default `86400`) and on `SIGHUP` / `mc-proxy reload`, then **atomically replaces** the `external_block_v4` `nftables` interval set with the merged ranges so there is never an unprotected window during updates.
* **Failed Sources (`src/feed_cache.rs`):** Keep the last good copy per source. A failed download never stops startup, a reload or the other sources: log an error, use the last copy or none, and retry after 1 minute, doubling up to 4 hours and never later than the refresh interval. A local file that cannot be used, or that makes the local files exceed the limits, is an operator error: it fails startup and reload, and only a scheduled refresh keeps its last copy, tries again like after a failed download, and still updates the other sources if all lists fit together.
* **Lists That Do Not Fit:** All or nothing: use the newest list of every source, local files included, or if those exceed the limits together, change nothing. Every source then keeps the copy in use, and a source without one stays out. Never pick single lists, because a partial choice can push out another source later. Log an error with the sizes, the longest list first. A reload fails, and fails again when repeated. Startup comes up with the copies that were in use. It fails only if these exceed the limits with the local files as they are now, which takes a changed config or local file. New downloads stay stored, or at least their size, so that the answer stays the same after a restart, and raising the limit or removing the longest list needs no download. Such a list counts as the download of that day.
* **One Download a Day:** Spamhaus asks for no more. Keep everything about the downloads in one file, `<admin socket>.feeds` (the container's only writable mount), written to a temporary file, synced and renamed, with the directory synced after that, and starting with a checksum. Per source it holds the copy in use, a newer download that is not in use, and the last attempt. A download is stored at once, even while others are still running, but replaces the copy in use only when the config that includes it goes live. Then write the file again, so that after a restart the copies in use are exactly those of the last running config, which fit together. A source that leaves the config has no copy in use any more. Never write the file before it could be read. Note an attempt as failed before it starts, so that a crash in between counts. Keep an unused source for a day. While the proxy runs, measure time with the monotonic clock. After a restart, a stored time in the future counts as now. A start or reload uses a copy until it is as old as the refresh interval, and a list from `spamhaus.org` for at least a day. Startup continues the backoff of the previous run, and downloads nothing if it cannot store the result. A reload may retry a failed download once a minute. Check every URL when reading the config. Never log the query or credentials of a URL, nor the text at a TOML error. Holding the reload lock, a reload interrupts a scheduled download and then takes over, so the two never download at the same time.
* **Errors:** A startup error names the file at fault: config, database, local list or admin socket.

### MaxMind GeoLite2 Country & ASN Filtering (L7 -> L4 Ban)

* **Databases:** While the matching policy is on, load local MaxMind `GeoLite2-Country.mmdb` and `GeoLite2-ASN.mmdb` files via `maxminddb` (kept updated externally via `geoipupdate`, reloaded on `SIGHUP`). The default paths are those in the sample config.
* **Policy Modes:**
  * `country_mode`: `"disabled"` | `"allowlist"` | `"blocklist"` against ISO 3166-1 alpha-2 codes (e.g., `["US", "CA"]`). There is no default list, because it would change whom an existing policy without one bans.
  * `asn_mode`: `"disabled"` | `"allowlist"` | `"blocklist"` against numeric ASNs (e.g., `[14061, 16509]`).
* **Action on Violation:** On TCP, immediately push the client IP into Tier 1 `banned_v4` with `geoip_ban_ttl_secs` (default `3600`) and silently drop the socket (suppressing `FIN`/`RST`). On UDP, silently drop the datagram without auto-banning.
* **Precedence Rule:** `allowlist_cidrs` ALWAYS takes precedence over external blocklists, GeoIP, and ASN rules.

---

## 7. Minecraft L7 Inspection & Modded Compatibility

* **Inspection Boundary:** Inspect the initial **Handshake packet** (`packet_id == 0x00`) and the **first post-handshake packet** (pre-encryption). Do not MITM or decrypt post-login traffic.
* **Legacy Ping (`0xFE`):** Distinguish legacy pings from valid modern Handshake lengths of 254, 382 and 510 bytes under the same handshake deadline. If a legacy ping is detected and `drop_legacy_ping == true`, silently drop + ban. With the flag disabled, close unsupported legacy pings without banning. The vanilla client (checked in the bytecode of 1.8.9 to 26.4.1) sends `FE 01 FA` on a new connection whenever a status connection ends without a status response, also after its own read timeout of 30 seconds. So every valid status request excuses one legacy ping from its address for 45 seconds, which is taken back at the end of a connection that carried a complete status response (valid lengths, the first in at most 3 bytes, and packet ID, tracked without buffering more than its first 7 bytes), and so does a connection that is dropped for lack of capacity. Note it before the client can see the failure. The table is an LRU of `max_ratelimit_entries` addresses with at most `status_burst` pings each, also right after a reload lowers it. An answer takes back only its own ping, or one left over if another client has used that, and nothing if its own made room for newer ones. Only `FE`, `FE 01` and `FE 01 FA` are legacy pings. Any other `0xFE` prefix goes through normal frame validation and its bans.
* **Silent Ping:** Client mods such as CraftPresence open a status connection during the game and may send nothing on it. After the GeoIP check and before waiting for data, note whether the address has a login or transfer connection. If it has, and the connection then ends or times out without a single byte, close it without a ban (`silent_ping`), charge it to the status ping rate, and excuse one legacy ping as above. If that rate is used up, ban as usual. There is no grace period after a logout. The handshake deadline covers the whole first packet and does not start again after the first byte.
* **VarInt Framing:** Read length-prefixed VarInt (max 5 bytes). If declared length > `max_handshake_bytes` (default `512`) or VarInt is malformed, silently drop + ban.
* **Valid `next_state`:** Accept `1` (Status), `2` (Login), and `3` (Transfer, MC 1.20.5+). Any other value -> silently drop + ban.
* **Protocol Version Range Filtering:** Each route (and `default_backend`) supports an optional `allowed_protocol_range = [min, max]`. If configured and the handshake's `protocol_version` falls outside `[min, max]`, silently drop + ban.
* **Post-Handshake Stall Protection:** After receiving a valid Handshake, wait at most `post_handshake_timeout_ms` (default `2000 ms`) for the next packet (`Status Request` for state `1`, or `Login Start` for states `2`/`3`) **before** opening a backend socket. If the client stalls, silently drop + ban.
* **Pre-Encryption `Login Start` Validation (`next_state == 2` or `3`):**
  * Read and buffer the `Login Start` packet (`packet_id == 0x00`, max `256` bytes).
  * **Version-Agnostic Parsing:** Because Minecraft changed optional UUID/signature fields across 1.19–1.21+, parse **only** `[packet_length: VarInt] [packet_id == 0x00: VarInt] [username_len: VarInt] [username: UTF-8 bytes]` and **ignore any trailing bytes** in the packet.
  * Validate the username string: must be `3..=16` ASCII bytes matching `^[a-zA-Z0-9_]{3,16}$`. Invalid usernames -> silently drop + ban.
  * Enforce a **per-username login rate limit** (stops distributed botnets targeting the same account from many IPs).
* **Modded Server Support (CRITICAL):**
  * Modded clients (Forge, NeoForge, FML) append null-delimited tags to the handshake hostname (e.g., `mc.example.com\0FML2\0`, `mc.example.com\0FML3\0`, `mc.example.com\0FORGE`).
  * **Normalization (for routing/allowlist only):** Split on the first `\0` byte (keep index `0`), strip any trailing DNS dot (`.`), and convert to ASCII lowercase.
  * **Verbatim Replay:** Buffer the original, unmodified bytes for both the Handshake and the first post-handshake packet, and forward them verbatim to the backend after the PPv2 header so modded servers receive their intact handshake metadata.

---

## 8. Rate Limits, Timeouts & Failsafes (Defaults)

| Rule | Default | Action on Violation |
| --- | --- | --- |
| External IP/CIDR Feed Match (`nftables`) | Active when configured | Immediate L4 silent drop (TCP & UDP) |
| GeoIP Country / ASN Policy Match | Active when configured | TCP: Silent drop + **60m** ban; UDP: Silent drop |
| Kernel SYN Throttle (Per-IP, `nftables`) | `10 / 3s` (burst `15`) | Silent drop excess SYNs (no ban) |
| Kernel UDP Throttle (Per-IP, `nftables`) | `1000 / s` (burst `2000`) | Silent drop excess UDP packets (no ban) |
| Handshake Read Timeout | `2500 ms` | Silent drop + **5m** ban |
| No Data While a Java Player Is Connected (Per-IP) | Status ping rate | Close (no ban); beyond the rate, ban as above or as malformed |
| Post-Handshake Stall Timeout | `2000 ms` | Silent drop + **10m** ban |
| Backend Connect Timeout | `2000 ms` | Fail fast & close client socket (no ban). Log the target at most once a minute per backend, for at most 256 backends at a time |
| Legacy Ping After an Unanswered Status Request | `45 s`, one per request | Close (no ban) |
| Max Handshake / Login Start Size | `512 B` / `256 B` | Silent drop + **15m** ban |
| Malformed / Non-MC Garbage | 1st offense | Silent drop + **30m** ban |
| Protocol Version Out of Range | 1st offense | Silent drop + **30m** ban |
| Hostname Mismatch (`strict_hostname = true`) | 1st offense | Silent drop + **30m** ban |
| Invalid `Login Start` Username | 1st offense | Silent drop + **30m** ban |
| Status Ping Rate (Per-IP) | `5 / 10s` (burst `8`) | Silent drop + **10m** ban |
| Login / Transfer Rate (Per-IP) | `3 / 60s` (burst `5`) | Silent drop + **15m** ban |
| Login Rate (Per-Username) | `5 / 60s` (burst `8`) | Silent drop excess (no IP ban unless IP limit hit) |
| Max Concurrent Handshakes (Per-IP) | `4` | Drop excess; **10m** ban if sustained |
| Global New Connection Cap | `150 / sec` | Drop excess without banning |
| Rate-Limiter Map Cap | `65,536` | Evict oldest/expired entries (prevents OOM) |
| UDP Session Caps (Global / Per-IP) | `4096` / `16` | Silently drop new sessions (no ban) |
| UDP Session Idle Timeout | `30 s` | Close ephemeral backend UDP socket |
| Signaling: TLS Handshake | Always | Close with `FIN` (never a ban) |
| Signaling: Other Request or Protocol | 1st offense | Silent drop + **30m** ban |
| Signaling: Head Over `8192 B` | 1st offense | Silent drop + **15m** ban |
| Signaling: Partial Head at Timeout | `3000 ms` | Silent drop + **5m** ban |
| Signaling: Nothing Sent at Timeout, or Early Close | `3000 ms` | Close (no ban) |
| Signaling Rate (Per-IP, Connections and Further Requests) | `20 / 10s` (burst `30`) | Close (no ban) |
| Signaling Connections (Per Listener / Per-IP) | `1024` / `8` | Close (no ban) |
| Signaling: Bad Framing, or Any Bad Request After the First | Always | Close (no ban) |
| Signaling Grants (Global / Per-IP) | `4096` / `16` | Evict the oldest, unused first |
| Signaling Grant Lifetime | `60 s`, and while in use | Forget the join |
| UDP Check Without a Grant | Always, after the resume window | Silent drop (no ban) |

* **Clean Shutdown:** Trap `SIGINT` and `SIGTERM`, stop accepting connections, remove the admin Unix socket, and delete the proxy's dedicated `nftables` table (`inet mc_stealth_proxy`) so no orphaned kernel rules remain. Both signals must also work during startup, including while a feed download or DNS lookup is stalled.
* **Observability:** Structured JSON logs (`tracing`) + optional local Prometheus `/metrics` endpoint (active TCP/UDP sessions, drops by reason, active bans, external feed range count).

---

## 9. Runtime Management: Hot-Reload & Admin CLI

### `SIGHUP` Atomic Config Hot-Reload

* Store live runtime config and GeoIP readers behind `arc_swap::ArcSwap<RuntimeState>`.
* On `SIGHUP`, parse and validate the entire new `config.toml`, reload `.mmdb` databases and local feeds, and download the external feeds that are due **before** swapping live state. Refuse a changed listener before touching any feed:
  * If valid: atomically swap `routes`, `default_backend`, `allowlist_cidrs`, `strict_hostname`, `drop_legacy_ping`, `dry_run`, `[limits]`, `[geoip]`, and `[external_blocklists]` without dropping existing player connections.
  * If invalid: log the validation error and keep the previous known-good config running without crashing.
* Changes to `listen_addr`, `signaling_routes` or `udp_routes` bind addresses, or `admin_socket` require a full restart (log a warning if changed during reload).

### Local Unix-Socket Admin CLI (NDJSON Protocol)

* The daemon listens on a local Unix domain socket (default `/run/mc-proxy/mc-proxy.sock`, permissions `0600`).
* **Wire Format:** Newline-delimited JSON (NDJSON), bounded to max `1024` bytes per request/response line:
  * Requests (`AdminRequest` tagged enum):
    * `{"cmd":"status"}`
    * `{"cmd":"ban","ip":"203.0.113.5","ttl_secs":900,"reason":"manual","force":false}`
    * `{"cmd":"unban","ip":"203.0.113.5"}`
    * `{"cmd":"reload"}`
  * Responses (`AdminResponse` tagged enum):
    * `{"ok":true,"data":{...}}`
    * `{"ok":false,"error":"..."}`
* **Config Check:** `mc-proxy check` reads the config, the enabled databases and the enabled local lists with the code that a start uses, and exits `0` or `1`. It never binds a port, runs `nft`, writes a file or uses the network. It logs to standard error. Listeners that overlap, also through a wildcard address, are config errors.
* **CLI Subcommands:** The same `mc-proxy` binary acts as the daemon (default / `--config <path>`) and the CLI client (`mc-proxy status`, `mc-proxy ban <ipv4> <ttl_secs> [reason] [--force]`, `mc-proxy unban <ipv4>`, `mc-proxy reload`). `mc-proxy status` exits `0` on `ok: true` and non-zero on failure so it doubles as the container `HEALTHCHECK`.

---

## 10. WireGuard Backend Tunnel Setup (Encrypted Routing)

Do **not** embed WireGuard inside the Rust binary. Use Linux 6.x's native kernel WireGuard module on the proxy host and backend hosts, managed by `wg-quick@mc-proxy`.

* **Topology:**
  * Proxy host runs `mc-proxy` (e.g., `10.10.0.1/24`, UDP listen port `51820`).
  * Each backend Minecraft host joins as a WireGuard peer (e.g., `10.10.0.2/32`, `10.10.0.3/32`).
* **MTU Requirement:** Set `MTU = 1420` on both proxy and backend WireGuard interfaces to prevent fragmentation of large Minecraft chunk packets. NetherNet datagrams fit with the 28-byte PPv2 header (at most 1,249 bytes measured), so Geyser needs no MTU change. Its `mtu` option affects only RakNet. For a RakNet route with PPv2, set it to `1360` or lower.
* **Proxy Integration:** Point `routes.<host>.target` and `udp_routes[].target` directly at the backend's WireGuard IP (e.g., `"10.10.0.2:25566"`, `"10.10.0.2:19132"`, `"10.10.0.2:24454"`). The kernel encrypts backend traffic transparently while PPv2 preserves the player's real public IP.
* **Allowlist Note:** Include the WireGuard subnet (`10.10.0.0/24`) in `allowlist_cidrs` so backend traffic can never be accidentally banned.

---

## 11. HAProxy PROXY Protocol v2 (IPv4 TCP & UDP)

Implement PPv2 natively (fixed 28-byte buffer for IPv4) when `proxy_protocol == true`. Vanilla, plain Forge and plain NeoForge do not accept the header, so their routes need `proxy_protocol = false` and they see the proxy's IP for every player.

* Bytes `0..12`: `\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A`
* Byte `12`: `0x21` (Version `2`, Command `PROXY`)
* Byte `13`: `0x11` for TCP (`AF_INET` + `STREAM`) **or** `0x12` for UDP (`AF_INET` + `DGRAM`)
* Bytes `14..16`: `0x00, 0x0C` (Length = 12, big-endian)
* Bytes `16..20`: Client IPv4 octets
* Bytes `20..24`: Proxy local IPv4 octets
* Bytes `24..26`: Client source port (big-endian `u16`)
* Bytes `26..28`: Proxy destination port (big-endian `u16`)

---

## 12. Swappable Kernel Blocklist Interface (`nft -f -`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Range {
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
}

#[async_trait]
pub trait Blocklist: Send + Sync {
    async fn init(&self) -> Result<(), BlocklistError>;
    async fn sync_allowlist_ranges(&self, ranges: &[Ipv4Range]) -> Result<(), BlocklistError>;
    async fn sync_external_ranges(&self, ranges: &[Ipv4Range]) -> Result<(), BlocklistError>;
    async fn ban_ipv4(&self, ip: Ipv4Addr, ttl: Duration, reason: &str) -> Result<(), BlocklistError>;
    async fn unban_ipv4(&self, ip: Ipv4Addr) -> Result<(), BlocklistError>;
    async fn active_ban_count(&self) -> Result<usize, BlocklistError>;
    async fn cleanup(&self) -> Result<(), BlocklistError>;
}
```

* **`NftablesBlocklist` (Linux prod):**
  * **Implementation:** Pipe atomic nftables batch scripts into `/usr/sbin/nft -f -` via `tokio::process::Command` (`stdin(Stdio::piped())`). Do **not** write raw Netlink/`unsafe` C FFI bindings.
  * **Idempotent Startup:** `init()` MUST cleanly flush/delete any pre-existing `inet mc_stealth_proxy` table (`add table inet mc_stealth_proxy; delete table inet mc_stealth_proxy;` followed by creating the table, sets, and chains in one atomic batch) so restarts after `SIGKILL`/power loss never fail.
  * Sets:
    * `allowlist_v4 { type ipv4_addr; flags interval; }`
    * `external_block_v4 { type ipv4_addr; flags interval; }`
    * `banned_v4 { type ipv4_addr; flags timeout; }`
  * `input` chain (strict order, covering TCP `<listen_port>`, every signaling port, and any configured UDP ports `<udp_ports>`):
    1. `ip saddr @allowlist_v4 tcp dport <listen_port> accept` (and `udp dport { <udp_ports> } accept` if UDP routes configured)
    2. `ip saddr @external_block_v4 tcp dport <listen_port> drop` (and `udp dport { <udp_ports> } drop`)
    3. `ip saddr @banned_v4 tcp dport <listen_port> drop` (and `udp dport { <udp_ports> } drop`)
    4. `tcp dport <listen_port> ct state new meter syn_flood_v4 { ip saddr limit rate over <syn_rate> burst <syn_burst> packets } drop`
    5. `udp dport { <udp_ports> } meter udp_flood_v4 { ip saddr limit rate over <udp_rate> burst <udp_burst> packets } drop` (when UDP routes configured)
  * `output` chain, for `<listen_port>` and every signaling port: `ip daddr @banned_v4 tcp sport <listen_port> tcp flags & (fin | rst) != 0 drop`
* **`MemoryBlocklist` (Tests / Dry-Run):** Bounded in-memory sets/maps for unit/integration testing without `CAP_NET_ADMIN`.

---

## 13. Config Schema (`config.toml`) & Module Layout

```toml
listen_addr = "0.0.0.0:25565"
admin_socket = "/run/mc-proxy/mc-proxy.sock"
dry_run = false
strict_hostname = true
drop_legacy_ping = true
allowlist_cidrs = ["127.0.0.1/32", "192.168.0.0/16", "10.10.0.0/24"]
metrics_addr = "127.0.0.1:9090" # Optional Prometheus endpoint

[external_blocklists]
enabled = false # true is all it takes to use Spamhaus DROP
refresh_interval_secs = 86400 # Spamhaus asks for one download a day
max_entries = 250000
# sources = [ # The default is the first line
#   "https://www.spamhaus.org/drop/drop_v4.json",
#   "/etc/mc-proxy/feeds/local_blocklist.txt",
# ]

[geoip]
country_db_path = "/etc/mc-proxy/geoip/GeoLite2-Country.mmdb"
asn_db_path = "/etc/mc-proxy/geoip/GeoLite2-ASN.mmdb"
ban_ttl_secs = 3600
country_mode = "disabled" # "disabled" | "allowlist" (bans everyone else) | "blocklist"
countries = ["US", "CA"]
asn_mode = "disabled"     # Use "blocklist". "allowlist" would let in ONLY these cloud hosts
asns = [14061, 16509]     # DigitalOcean and Amazon

[limits]
syn_per_3s = 10
syn_burst = 15
udp_packets_per_sec = 1000
udp_burst = 2000
handshake_timeout_ms = 2500
post_handshake_timeout_ms = 2000
backend_connect_timeout_ms = 2000
max_handshake_bytes = 512
max_login_start_bytes = 256
global_conn_per_sec = 150
max_concurrent_handshakes_per_ip = 4
max_ratelimit_entries = 65536
max_udp_sessions = 4096
max_udp_sessions_per_ip = 16
udp_session_timeout_secs = 30
status_per_10s = 5
status_burst = 8
login_per_60s = 3
login_burst = 5
username_login_per_60s = 5
username_login_burst = 8
signaling_timeout_ms = 3000
signaling_per_10s = 20
signaling_burst = 30
max_signaling_connections = 1024
max_signaling_per_ip = 8
# A join answered by Geyser may open UDP sessions for this long. See require_signaling below.
signaling_grant_ttl_secs = 60
max_signaling_grants = 4096
max_signaling_grants_per_ip = 16
# After a proxy restart, players already in game may resume for this long. 0 disables it.
# Together they can use only a quarter of max_udp_sessions.
signaling_resume_secs = 30

# proxy_protocol must match the backend. A mismatch breaks every join.
#   true:  Paper with proxies.proxy-protocol: true, or Velocity with haproxy-protocol = true
#   false: vanilla, plain Forge and plain NeoForge, which do not accept the header.
#          These servers see the proxy's IP for every player.
# allowed_protocol_range = [MIN, MAX] is optional and can be added to default_backend and to
# each route. The numbers are Java protocol versions, not game versions. Every client outside
# the range is BANNED, including players who have just updated the game, and everyone who
# shares their address. So leave it out unless you need it, and raise MAX with the server.

[default_backend] # Optional; used only if strict_hostname = false
target = "10.10.0.2:25566"
proxy_protocol = true

[routes."mc.example.com"] # Paper or Velocity
target = "10.10.0.2:25566"
proxy_protocol = true

[routes."modded.example.com"] # Plain Forge or NeoForge
target = "10.10.0.3:25567"
proxy_protocol = false

# Bedrock through Geyser over NetherNet: TCP signaling and UDP media. See docs/DEPLOYMENT.md.
[[signaling_routes]]
name = "bedrock-signaling"
listen_addr = "0.0.0.0:19132"
target = "10.10.0.2:19132"
proxy_protocol = true

[[udp_routes]]
name = "bedrock-nethernet"
listen_addr = "0.0.0.0:19132"
target = "10.10.0.2:19132"
proxy_protocol = true
proxy_protocol_per_packet = true
require_active_tcp = false
validate_stun = true
require_signaling = "bedrock-signaling" # Only for a join seen on that route. Not for nxs or hybrid

[[udp_routes]]
name = "simple-voice-chat"
listen_addr = "0.0.0.0:24454"
target = "10.10.0.2:24454"
proxy_protocol = false
require_active_tcp = true
validate_raknet_magic = false
```

```text
src/
├── lib.rs             # Library root (exposes modules for integration tests)
├── main.rs            # CLI entrypoint (daemon vs admin client), signals (SIGINT/SIGTERM/SIGHUP)
├── config.rs          # TOML parsing, validation, and ArcSwap atomic hot-reload
├── admin.rs           # Local Unix-socket NDJSON server & CLI client (status/ban/unban/reload)
├── human.rs           # Text to read from admin commands with `--human`, in the client only
├── tracker.rs         # Bounded events, ban reasons and players for the live screen
├── wireguard.rs       # Counts connected peers of the tunnel for the live screen
├── tui/               # `mc-proxy attach`, a separate process that uses the admin socket
├── bans.rs            # Bounded automatic ban batches and commit acknowledgements
├── proxy.rs           # TCP listener (EMFILE backoff), TCP_NODELAY/keepalive, refcounted active_tcp_ips
├── signaling.rs       # NetherNet HTTP signaling relay (TLS probe refusal, first request check)
├── http.rs            # Strict HTTP/1.1 framing for the signaling relay
├── grants.rs          # Bounded store of answered joins that may open UDP sessions
├── stun.rs            # STUN checks and signatures for NetherNet media
├── roam.rs            # Follows players whose address changes in game
├── udp_proxy.rs       # Bounded UDP forwarder (STUN or RakNet validation, TCP-gated voice chat, PPv2 Geyser)
├── feeds.rs           # Bounded external IP/CIDR feed fetcher, parser & range aggregator
├── feed_cache.rs      # Copies and last attempt of each download, in memory and on disk
├── geoip.rs           # MaxMind GeoLite2 Country & ASN lookup + policy evaluator
├── mc_protocol.rs     # Bounded VarInt, Handshake, Login Start parser + modded hostname normalizer
├── ppv2.rs            # 28-byte IPv4 PROXY protocol v2 encoder (TCP STREAM 0x11 & UDP DGRAM 0x12)
├── ratelimit.rs       # Bounded per-IP & per-username token buckets + concurrent handshake tracker
├── blocklist/
│   ├── mod.rs         # Blocklist trait & Ipv4Range type
│   ├── nftables.rs    # Linux nftables implementation (atomic `nft -f -` batches)
│   └── memory.rs      # In-memory implementation for tests/dry-run
└── metrics.rs         # Tracing JSON logs + optional Prometheus exporter
tests/
├── integration.rs     # Mock TCP/UDP backends + full E2E test harness
├── lifecycle.rs       # Startup, shutdown, rollback and ban commits
└── roaming.rs         # Address changes and rejoins against a model of Geyser's ICE
```

---

## 14. Hardened Deployment Specification (Distroless Docker, WireGuard & Host `sysctl`)

The repository MUST include the following hardened `Dockerfile` (distroless `FROM scratch`, no shell, no package manager, pinned base tags, exec-form `HEALTHCHECK`) and `docker-compose.yml` (`cap_drop: [ALL]`, `cap_add: [NET_ADMIN]`, `read_only: true`, `no-new-privileges: true`).

### Multi-Arch Distroless `Dockerfile` (`linux/amd64`, `linux/arm64`)

```dockerfile
# syntax=docker/dockerfile:1

# --- Stage 1: Build Static Rust Binary ---
FROM rust:1.85-alpine3.21 AS builder

RUN apk add --no-cache musl-dev

WORKDIR /app

# Cache dependencies separately from source code
COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
    && echo "fn main() {}" > src/main.rs \
    && echo "" > src/lib.rs \
    && cargo build --release \
    && rm -rf src

# Build actual application
COPY src ./src
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked \
    && strip target/release/mc-proxy

# --- Stage 2: Stage Minimal Distroless Rootfs (nft + exact shared libs + certs + tzdata) ---
FROM alpine:3.21 AS runtime-deps

RUN apk add --no-cache nftables ca-certificates tzdata

RUN mkdir -p \
      /rootfs/usr/local/bin \
      /rootfs/usr/sbin \
      /rootfs/etc/ssl/certs \
      /rootfs/usr/share \
      /rootfs/etc/mc-proxy/feeds \
      /rootfs/etc/mc-proxy/geoip \
      /rootfs/run/mc-proxy \
    && cp /usr/sbin/nft /rootfs/usr/sbin/nft \
    && ldd /usr/sbin/nft \
         | awk '/=>/ {print $3} /^\// {print $1}' \
         | sort -u \
         | xargs -r -I{} cp -L --parents {} /rootfs \
    && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt \
    && cp -r /usr/share/zoneinfo /rootfs/usr/share/zoneinfo

# --- Stage 3: Final Distroless Image (Zero Shell, Zero Package Manager) ---
FROM scratch

COPY --from=runtime-deps /rootfs /
COPY --from=builder /app/target/release/mc-proxy /usr/local/bin/mc-proxy

WORKDIR /etc/mc-proxy

HEALTHCHECK --interval=30s --timeout=35s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/mc-proxy", "status"]

ENTRYPOINT ["/usr/local/bin/mc-proxy"]
CMD ["--config", "/etc/mc-proxy/config.toml"]
```

### `docker-compose.yml` (Host Networking with Native WireGuard)

```yaml
services:
  mc-proxy:
    build: .
    image: ghcr.io/your-user/mc-proxy:latest
    container_name: mc-proxy
    restart: unless-stopped
    network_mode: host
    cap_drop:
      - ALL
    cap_add:
      - NET_ADMIN
    security_opt:
      - no-new-privileges:true
    read_only: true
    ulimits:
      nofile:
        soft: 65535
        hard: 65535
    volumes:
      - ./config:/etc/mc-proxy:ro
      - ./run:/run/mc-proxy
    environment:
      - RUST_LOG=info
```

### Host `sysctl` Tuning (`/etc/sysctl.d/99-mc-proxy.conf`)

Because Docker ignores `sysctls:` under `network_mode: host`, document and apply these directly on the Linux host:

```ini
# Protect against half-open SYN floods and increase accept queue depth
net.ipv4.tcp_syncookies = 1
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 4096

# Larger UDP socket buffers (16 MiB max) to prevent RcvbufErrors during Bedrock/Voice bursts
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216

# Enable BBR congestion control for smoother WAN & WireGuard game traffic
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr

# Required if WireGuard needs to forward traffic between peers
# net.ipv4.ip_forward = 1
```

Apply with `sudo sysctl --system`. Ensure the host/cloud firewall permits `25565/tcp` (Java Minecraft), `51820/udp` (WireGuard), `19132/tcp` and `19132/udp` for Geyser/Bedrock, and any other enabled UDP route ports (`24454/udp` for Voice Chat), while keeping `9090/tcp` (Prometheus) bound to `127.0.0.1`.

---

## 15. Definition of Done (Mandatory Verification)

Do not mark the implementation complete until `cargo clippy --all-targets` passes with zero warnings and `tests/integration.rs` passes all of the following using `MemoryBlocklist` + mock TCP/UDP backends:

 1. **Valid Vanilla Handshake + Login Start:** PPv2 header bytes + exact Handshake and `Login Start` replay reach the mock backend.
 2. **Valid Modded Handshake (`mc.example.com\0FML3\0`):** Routes cleanly under `strict_hostname = true` AND the `\0FML3\0` suffix arrives intact at the backend.
 3. **Strict Hostname Rejection:** Direct-IP or unknown hostname triggers `MemoryBlocklist::ban_ipv4` and never opens a backend socket.
 4. **Protocol Version Out of Range:** Handshake outside `allowed_protocol_range` triggers a ban without opening a backend socket.
 5. **Invalid `Login Start` Username:** Malformed username (e.g., `"bad!name"` or >16 chars) triggers a ban without opening a backend socket.
 6. **Malformed / Oversized Packet (>512B):** Triggers ban without panicking or unbounded allocation.
 7. **Slowloris & Post-Handshake Stall Timeouts:** Both a stalled Handshake and a valid Handshake followed by an idle socket are dropped and banned after their respective timeouts.
 8. **Status Ping Flood:** Exceeding `status_burst` triggers a ban.
 9. **Allowlist Immunity & Precedence:** Malformed traffic, external blocklist matches, or GeoIP/ASN matches from an allowlisted IP are never banned or blocked by external feeds.
10. **External CIDR Feed Ingestion & Aggregation:** Parsing a local test feed (with comments, blank lines, invalid lines, overlapping subnets, and adjacent `/24` blocks) deduplicates and merges them into non-overlapping `Ipv4Range` entries within bounded limits before syncing to `MemoryBlocklist`.
11. **GeoIP & ASN Policy Evaluation:** Both `allowlist` and `blocklist` modes correctly pass or ban test IPs against a mock/test lookup provider.
12. **Admin CLI & Atomic Hot-Reload:** Unix socket NDJSON `ban`, `unban`, and `status` commands work against `MemoryBlocklist`; valid config hot-reload updates routes without dropping an active mock connection; invalid config hot-reload logs an error and preserves the previous working config.
13. **UDP Forwarding (TCP-Gated Voice Chat & RakNet/PPv2 Bedrock):**
    * A datagram to a `require_active_tcp = true` route from an IP with no active TCP session is silently dropped without reaching the mock UDP backend or triggering a ban; with two active TCP sessions from the same IP, closing one keeps UDP forwarding alive until the second closes.
    * A non-RakNet garbage datagram to a `validate_raknet_magic = true` route is silently dropped without opening a backend socket; a valid RakNet packet reaches the mock UDP backend prefixed with a valid 28-byte IPv4 PPv2 `DGRAM` (`0x12`) header and receives the backend's reply.
