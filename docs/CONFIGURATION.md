# Configuration

[README](../README.md) · [Deployment](DEPLOYMENT.md) · **Configuration** · [Operations](OPERATIONS.md)

Reference for `config.toml`, CLI flags, and environment variables. For step-by-step setup, see [DEPLOYMENT.md](DEPLOYMENT.md).

**Contents:** [Basics](#basics) · [Top-level options](#top-level-options) · [Java routes](#java-routes) · [Bedrock and other UDP](#bedrock-and-other-udp) · [`[limits]`](#limits) · [`[geoip]`](#geoip) · [`[external_blocklists]`](#external_blocklists) · [CLI and environment](#cli-and-environment)

## Basics

* With Docker Compose, edit `config/config.toml` (mounted at `/etc/mc-proxy/config.toml`). Paths inside the config are container paths.
* Apply changes with `docker compose exec mc-proxy mc-proxy reload`. Listener changes require a [restart](OPERATIONS.md#reload-and-restart).
* Unknown options are errors.
* Addresses are IPv4 `ip:port` (no hostnames as targets). Use `0.0.0.0` to bind all interfaces.
* Top-level options must appear before the first `[section]`.
> [!TIP]
> Copy [config/config.example.toml](../config/config.example.toml) to `config/config.toml`, which git ignores. Run `docker compose run --rm mc-proxy check` before reloading.

Example of a small working config:

```toml
listen_addr = "0.0.0.0:25565"

[routes."mc.example.com"]
target = "10.10.0.2:25566"
proxy_protocol = true
```

## Top-level options

| Option | Type | Default | Sample | Notes |
| --- | --- | --- | --- | --- |
| `listen_addr` | address | required | `"0.0.0.0:25565"` | Java TCP listener |
| `admin_socket` | path | `"/run/mc-proxy/mc-proxy.sock"` | same | Admin Unix socket (max 107 bytes). Feed cache lives at `<admin_socket>.feeds` |
| `metrics_addr` | address | none | `"127.0.0.1:9090"` | Prometheus `/metrics`. Loopback only |
| `dry_run` | bool | `false` | same | `true` logs and closes bad connections without banning or touching nftables. Switching clears bans |
| `strict_hostname` | bool | `true` | same | `true` bans unknown hostnames. `false` sends them to `default_backend` |
| `drop_legacy_ping` | bool | `true` | same | Ban 1.6 legacy pings (`FE`, `FE 01`, `FE 01 FA`). Fallback pings after an unanswered status are excused |
| `allowlist_cidrs` | CIDRs | `[]` | `["127.0.0.1/32", "192.168.0.0/16", "10.10.0.0/24"]` | Max 65,536. Bypasses bans, blocklists, GeoIP, kernel rate limits, and voice chat TCP gating |
| `wireguard_interface` | name | none | unset | Tunnel whose peers the [live screen](OPERATIONS.md#live-screen) counts. Unset means `mc-proxy`, and nothing is shown if that does not exist. Set `"wg0"` for installs made with 0.1.0 |

Example: metrics on, and your home LAN and tunnel never banned.

```toml
listen_addr = "0.0.0.0:25565"
metrics_addr = "127.0.0.1:9090"
dry_run = false
allowlist_cidrs = ["127.0.0.1/32", "192.168.0.0/16", "10.10.0.0/24"]
```

## Java routes

`[routes."HOST"]` matches a hostname (case-insensitive, trailing dot and Forge `\0` tags stripped for matching; original bytes replayed). List SRV targets too. `[default_backend]` takes the same fields and is used only when `strict_hostname = false`. At least one route (or `default_backend` with `strict_hostname = false`) is required.

| Option | Type | Default | Notes |
| --- | --- | --- | --- |
| `target` | address | required | Backend Java server |
| `proxy_protocol` | bool | `false` | Send PROXY protocol v2 header. Must [match backend](DEPLOYMENT.md#4-configure-the-java-server) |
| `allowed_protocol_range` | `[min, max]` | none | Java protocol numbers (not game versions). Clients outside are **banned**. Leave unset unless needed |

Example: two servers behind one proxy, picked by hostname.

```toml
[routes."mc.example.com"]
target = "10.10.0.2:25566"
proxy_protocol = true

[routes."modded.example.com"]
target = "10.10.0.3:25567"
proxy_protocol = false # no PROXY protocol mod on this one
```

Example: send any other hostname to one server. Scanners then get an answer too.

```toml
strict_hostname = false # must be above the first [section]

[default_backend]
target = "10.10.0.2:25566"
proxy_protocol = true
```

## Bedrock and other UDP

Up to 64 `[[signaling_routes]]` and 64 `[[udp_routes]]`. Each needs a unique bind address; adding/removing requires a restart.

Example: Bedrock (both blocks are needed) plus voice chat.

```toml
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
require_signaling = "bedrock-signaling"

[[udp_routes]]
name = "simple-voice-chat"
listen_addr = "0.0.0.0:24454"
target = "10.10.0.2:24454"
require_active_tcp = true
```

### `[[signaling_routes]]`

Passes only plaintext HTTP `GET /v1/join` and `POST /v1/join/<id>` (ignores `Host`). Closes TLS probes without banning so clients fall back to HTTP.

| Option | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | required | Referenced by `require_signaling` |
| `listen_addr` | address | required | TCP bind address (e.g. `"0.0.0.0:19132"`) |
| `target` | address | required | Geyser signaling port |
| `proxy_protocol` | bool | `false` | Geyser must list proxy in `haproxy-protocol-whitelisted-ips` |

### `[[udp_routes]]`

Checks apply to the first packet of a session; later packets up to 2,048 bytes pass through.

| Option | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | required | Label for the route |
| `listen_addr` | address | required | UDP bind address |
| `target` | address | required | Backend UDP port |
| `require_active_tcp` | bool | required | `true` admits only IPs with an active Java login (use for voice chat) |
| `proxy_protocol` | bool | `false` | Prepend PPv2 header to first packet (`false` for voice mods) |
| `proxy_protocol_per_packet` | bool | `false` | Prepend PPv2 to every packet. Needs `proxy_protocol = true`. Use `true` for NetherNet |
| `validate_stun` | bool | `false` | Require STUN Binding Request to open session (NetherNet) |
| `validate_raknet_magic` | bool | `false` | Require RakNet offline magic (legacy Bedrock). Mutually exclusive with `validate_stun` |
| `require_signaling` | string | none | Match STUN `USERNAME` to a recent join on this signaling route. Needs `validate_stun = true`, `require_active_tcp = false`. Do not use with Geyser `nxs` or `hybrid` |

### Old Bedrock clients (RakNet)

For Geyser `transport: both`, give `webrtc-port` its own port, set `advanced.bedrock.mtu` to `1360` or lower, point NetherNet UDP at `webrtc-port`, and add (untested with real clients):

```toml
[[udp_routes]]
name = "bedrock-raknet"
listen_addr = "0.0.0.0:19133"
target = "10.10.0.2:19133"
proxy_protocol = true
require_active_tcp = false
validate_raknet_magic = true
```

## `[limits]`

All fields are optional; defaults fit a small server. Limits are `1..=86400000` unless noted.

### Kernel rate limits (excess silently dropped, no ban)

| Option | Default | Meaning |
| --- | --- | --- |
| `syn_per_3s`, `syn_burst` | `10`, `15` | New TCP connections/IP across Java and signaling |
| `udp_packets_per_sec`, `udp_burst` | `1000`, `2000` | UDP packets/IP across all UDP routes (~250/s per NetherNet player loading chunks) |

### Java connections

| Option | Default | Action | Meaning |
| --- | --- | --- | --- |
| `handshake_timeout_ms` | `2500` | Ban | First packet deadline. A [silent ping](OPERATIONS.md#reasons-and-bans) of a player is only closed |
| `post_handshake_timeout_ms` | `2000` | Ban | Second packet deadline |
| `backend_connect_timeout_ms` | `2000` | Close | Backend connect timeout (also signaling) |
| `max_handshake_bytes` | `512` (max) | Ban | Max first packet bytes |
| `max_login_start_bytes` | `256` (max) | Ban | Max login packet bytes |
| `global_conn_per_sec` | `150` | Close | Global new conn/s and burst per TCP plane |
| `max_concurrent_handshakes_per_ip` | `4` | Close, then ban | Unfinished handshakes per IP |
| `status_per_10s`, `status_burst` | `5`, `8` | Ban | Status pings per IP, including silent ones |
| `login_per_60s`, `login_burst` | `3`, `5` | Ban | Logins per IP |
| `username_login_per_60s`, `username_login_burst` | `5`, `8` | Close | Logins per username (any IP) |
| `max_ratelimit_entries` | `65536` (max) | — | Cap per limiter table (oldest evicted) |

> [!NOTE]
> Above ~230 `global_conn_per_sec` to one backend, Linux can run out of ephemeral ports (28,232 default). Enable `net.ipv4.tcp_tw_reuse = 1` if needed (see [deploy/99-mc-proxy.conf](../deploy/99-mc-proxy.conf)).

### UDP sessions

| Option | Default | Meaning |
| --- | --- | --- |
| `max_udp_sessions` | `4096` (max `65536`) | Global UDP sessions across all routes |
| `max_udp_sessions_per_ip` | `16` | Sessions per IP |
| `udp_session_timeout_secs` | `30` | Idle timeout (with `validate_stun`, only backend traffic resets it) |

### Bedrock signaling

| Option | Default | Meaning |
| --- | --- | --- |
| `signaling_timeout_ms` | `3000` | First request deadline (partial request is banned) |
| `signaling_per_10s`, `signaling_burst` | `20`, `30` | Connections and requests per IP (no ban) |
| `max_signaling_connections` | `1024` (max `65536`) | Open connections per signaling route |
| `max_signaling_per_ip` | `8` | Open connections per IP across signaling routes |
| `signaling_grant_ttl_secs` | `60` | How long an answered join may open UDP sessions |
| `max_signaling_grants` | `4096` (max `65536`) | Stored joins (oldest unused evicted) |
| `max_signaling_grants_per_ip` | `16` | Stored joins per IP |
| `signaling_resume_secs` | `30` (`0..=300`) | Post-restart resume window for active Bedrock players (`0` disables) |

Example: many players behind one address, such as a school or a LAN party. Set only what you change.

```toml
[limits]
syn_per_3s = 30
syn_burst = 40
status_per_10s = 20
status_burst = 30
login_per_60s = 20
login_burst = 30
max_concurrent_handshakes_per_ip = 16
max_udp_sessions_per_ip = 64
udp_packets_per_sec = 5000
udp_burst = 10000
```

## `[geoip]`

Uses MaxMind GeoLite2 `.mmdb` files. Update externally (e.g. `geoipupdate`), keep readable (`chmod 644`), and reload.

| Option | Type | Default | Notes |
| --- | --- | --- | --- |
| `country_mode` | `"disabled"` \| `"allowlist"` \| `"blocklist"` | `"disabled"` | Empty `countries` with `"allowlist"` bans everyone not allowlisted |
| `countries` | list | `[]` | Uppercase ISO 2-letter codes |
| `country_db_path` | path | `"/etc/mc-proxy/geoip/GeoLite2-Country.mmdb"` | Opened only when enabled |
| `asn_mode` | same | `"disabled"` | Use `"blocklist"` for cloud hosts (`"allowlist"` admits *only* them) |
| `asns` | list | `[]` | Numeric ASNs |
| `asn_db_path` | path | `"/etc/mc-proxy/geoip/GeoLite2-ASN.mmdb"` | Opened only when enabled |
| `ban_ttl_secs` | `1..=31536000` | `3600` | TCP ban TTL (UDP is dropped without ban) |

Unknown IPs fail allowlists and pass blocklists.

Example: only let in the US and Canada. Put `GeoLite2-Country.mmdb` in `config/geoip/` first.

> [!WARNING]
> With `country_mode = "allowlist"`, **everyone not in `countries` (and not allowlisted) is banned.** An empty `countries` list bans everyone.

```toml
[geoip]
country_mode = "allowlist"
countries = ["US", "CA"]
```

Example: block DigitalOcean and Amazon. Needs `GeoLite2-ASN.mmdb`.

```toml
[geoip]
asn_mode = "blocklist"
asns = [14061, 16509]
```

## `[external_blocklists]`

Drops matching CIDRs in nftables across all proxy ports.

| Option | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Turns blocklists on |
| `sources` | list | `["https://www.spamhaus.org/drop/drop_v4.json"]` | HTTPS URLs or local files (max 64). Setting this replaces the default |
| `refresh_interval_secs` | `1..=31536000` | `86400` | Refresh interval (`spamhaus.org` limited to once/day) |
| `max_entries` | `1..=250000` | `250000` | Combined entry cap (10 MiB total download cap) |

Format: one IPv4/CIDR per line (`#`/`;` comments allowed) or Spamhaus DROP JSON. Local files must exist and be readable (may be empty). HTTPS downloads require a public CA cert (20 s per source, 50 s total).

Example: Spamhaus DROP plus your own list.

```toml
[external_blocklists]
enabled = true
sources = [
  "https://www.spamhaus.org/drop/drop_v4.json",
  "/etc/mc-proxy/feeds/local_blocklist.txt",
]
```

And `config/feeds/local_blocklist.txt`, which must exist before you reload:

```text
# one address or network per line
192.0.2.40
198.51.100.0/24
```

## CLI and environment

```text
mc-proxy [--config FILE] [--admin-socket PATH] [--human] [COMMAND]
```

| Flag / Command | Meaning |
| --- | --- |
| `--config FILE` | Config path (default `config.toml`; image uses `/etc/mc-proxy/config.toml`) |
| `--admin-socket PATH` | Override socket path for admin commands |
| `--human` | Let admin commands print text to read, not JSON. Errors then go to stderr only. The text may change between versions, so scripts should read the JSON |
| `check` | Validate config, enabled GeoIP DBs, and local blocklists without starting (exit 0/1/2) |
| `attach [--faces] [--timezone NAME]` | [Live screen](OPERATIONS.md#live-screen) with events, players and commands. `--faces` sends the names of selected Java players to Mojang. `--timezone` overrides `TZ` |
| `status` | Print runtime counters as JSON |
| `stats`, `servers [OFFSET]`, `bans [OFFSET]`, `players [AFTER]`, `events [AFTER]` | Print quick counters, configured servers, bans, players, or recent events as JSON |
| `kick RUN ID` | Disconnect a player. `players` shows both numbers |
| `ban-player RUN ID SECONDS [REASON]` | Ban the current IP of a Java player |
| `reload` | Reload config, GeoIP DBs, and due blocklists |
| `ban IP SECONDS [REASON] [--force]` | Ban IP (`1..=31536000` s; default reason `manual`; `--force` overrides allowlist check) |
| `unban IP` | Remove ban |
| `-h`/`--help`, `-V`/`--version` | Help / version |

| Env var | Default | Meaning |
| --- | --- | --- |
| `RUST_LOG` | `info` | Log level (`info,mc_proxy=debug` logs per-connection `TCP closed`) |
| `TZ` | `UTC` | Timezone of the times in `attach` and `events --human`, as an IANA name such as `Europe/Berlin`. Logs are always UTC |
| `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` | unset | Outgoing proxy for blocklist downloads and `attach --faces` only |

Examples, run from the `mc-proxy` directory:

```sh
docker compose run --rm mc-proxy check                          # test the config
docker compose exec mc-proxy mc-proxy attach                    # live screen
docker compose exec mc-proxy mc-proxy status                    # show counters
docker compose exec mc-proxy mc-proxy reload                    # apply config changes
docker compose exec mc-proxy mc-proxy ban 192.0.2.40 3600 spam  # ban for one hour
docker compose exec mc-proxy mc-proxy unban 192.0.2.40
```

To log more detail, change `RUST_LOG` in `docker-compose.yml` and run `docker compose up -d` (this restarts the proxy):

```yaml
    environment:
      - RUST_LOG=info,mc_proxy=debug
```
