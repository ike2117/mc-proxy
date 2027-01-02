# Operations

Everyday commands, logs, troubleshooting, and security limits. For initial setup, see [DEPLOYMENT.md](DEPLOYMENT.md).

## Admin commands

Run from the Compose directory:

```sh
docker compose exec mc-proxy mc-proxy status
docker compose exec mc-proxy mc-proxy ban 192.0.2.40 900 manual
docker compose exec mc-proxy mc-proxy unban 192.0.2.40
docker compose exec mc-proxy mc-proxy reload
```

Each prints one JSON line (`"ok":true` or `"ok":false` with truncated `error`; full text is in the log).

* `status` returns `active_tcp`, `active_udp`, `active_signaling`, `active_bans`, `external_ranges`, and `dry_run`. Counting tens of thousands of bans can take several seconds.
* `ban` refuses allowlisted IPs unless `--force` is passed (the allowlist still wins in nftables). Manual bans disconnect active players.
* `unban` succeeds even if the IP was not banned.
* Inspect active kernel bans and TTLs: `sudo nft list set inet mc_stealth_proxy banned_v4`.

Anyone who can write to `admin_socket` (mode `600` in root-owned `run/`) controls the proxy. Protocol: NDJSON up to 1,024 bytes per line.

## Reload and restart

`mc-proxy reload` (or `SIGHUP`) validates the new config, GeoIP DBs, and blocklists before swapping. On error, the old config stays active.

| | Reload | Restart |
| --- | --- | --- |
| Java players | stay | disconnect |
| Bedrock players | stay (unless route changed) | usually resume |
| Voice chat | stays (unless route changed) | restarts on rejoin |
| Bans | stay (unless `dry_run` changed) | **cleared** |
| Metric counters | stay | reset to 0 |
| Feed cache | reused until due | reused until due |

**Require restart** (`listener changes require restart`): changing `listen_addr`, `admin_socket`, `metrics_addr`, any signaling/UDP `listen_addr`, or adding/removing/reordering signaling or UDP routes.

On `SIGTERM`/`SIGINT`, mc-proxy removes its socket and `inet mc_stealth_proxy` table. After a crash, the next startup replaces any leftover table.

## Reasons and bans

Violations log `TCP denied` with a `reason`. Bans apply to all proxy ports for that IPv4 (never SSH or other host ports) and drop packets from active connections too. Allowlisted IPs and `dry_run = true` never ban.

| Reason | Cause | Ban |
| --- | --- | --- |
| `malformed` | Invalid packet or closed before handshake completed (includes TCP port checks) | 30 min |
| `hostname` | Hostname not in `routes`, or connected by raw IP | 30 min |
| `version` | Outside `allowed_protocol_range` | 30 min |
| `username` | Not 3–16 ASCII letters, digits, or `_` | 30 min |
| `legacy` | 1.6 status ping (`FE`, `FE 01`, `FE 01 FA`) | 30 min (`none` if `drop_legacy_ping = false`) |
| `legacy_fallback` | 1.6 ping after an unanswered status request | none |
| `oversize` | Handshake or login packet too large | 15 min |
| `login_rate` | Too many logins from IP | 15 min |
| `status_rate` | Too many status pings from IP | 10 min |
| `post_timeout` | Second packet timed out | 10 min |
| `concurrent` | Too many unfinished handshakes | 10 min on 4th consecutive |
| `handshake_timeout` | First packet timed out | 5 min |
| `geo` | Country or ASN filter | `ban_ttl_secs` (default 1 h) |
| `name_rate` | Too many logins for one username | none |
| `signaling_request` | Non-join HTTP request on signaling port | 30 min |
| `signaling_size` | Signaling headers > 8 KiB | 15 min |
| `signaling_timeout` | Partial signaling headers at timeout | 5 min |
| `signaling_rate`, `signaling_limit` | Too many signaling requests/connections | none |
| `signaling_http` | Faulty or ambiguous HTTP framing | none |
| `signaling_idle`, `signaling_closed` | Nothing sent or closed early | none |

When a Java backend is down, newer clients fall back to a 1.6 legacy ping after getting no status reply; mc-proxy excuses one fallback ping per unanswered request for 45 seconds. UDP and raw SYN packets never trigger bans.

**Metrics-only reasons:** `global` (global conn cap), `signaling_tls` (normal HTTPS probe), `signaling_ufrag` (unreadable ICE names), `signaling_grant` (UDP check without grant), `stun`/`raknet` (invalid first UDP packet), `udp_policy` (no active Java TCP or geo-blocked), `udp_limit` (session cap hit), `udp_moved` (old path or second local address), `udp_size`/`udp_receive` (>2,048 B or recv error), `ban_wait_expired`.

The kernel ban set holds 65,536 entries (new bans wait ~1.5 s if full; auto-ban queue holds 1,024). While a ban is inserted (a few ms), the IP can open up to `syn_burst` connections.

## Logs

JSON to stdout (UTC):

```sh
docker compose logs -f mc-proxy
docker compose logs mc-proxy | grep 'TCP denied'
```

| Message | Meaning |
| --- | --- |
| `listening` | Started |
| `TCP denied` | Violation (`ip`, `reason`) |
| `automatic bans committed` | Kernel bans inserted (`count`) |
| `backend unreachable` | TCP connect failed (`target`, `error`, rate-limited 1/min/target) |
| `no local port for backend` | Ephemeral port exhaustion (`target`, rate-limited 1/min/target) |
| `ban added` | Manual ban |
| `ban failed before disconnect` / `automatic bans rejected` / `automatic ban batch failed` | Kernel ban failed—check set capacity and `nft` |
| `configuration reloaded` / `reload failed` | Reload result |
| `blocklist downloaded` / `blocklist download failed` | Feed fetch result |
| `blocklists stay as they are` | Combined feeds exceeded limits |

Set `RUST_LOG=info,mc_proxy=debug` for per-connection `TCP closed` details. Configure Docker [log rotation](https://docs.docker.com/engine/logging/configure/) on busy servers.

## Metrics

If `metrics_addr` is set, Prometheus scrapes `http://127.0.0.1:9090/metrics`:

* `mc_proxy_active_tcp`, `mc_proxy_active_udp`, `mc_proxy_active_signaling`
* `mc_proxy_active_bans`, `mc_proxy_external_ranges`, `mc_proxy_signaling_grants`
* `mc_proxy_drops_total{reason="..."}` (excludes kernel-dropped ban/feed/rate-limit packets)

Listing bans can take up to 30 s; raise `scrape_timeout` if scrapes time out. The Docker image healthcheck runs `mc-proxy status`.

## Bedrock sessions

* **Roaming:** When a player's IP/port changes, mc-proxy moves the session after the old path goes silent and the new path answers a backend STUN check (3–18 s pause). Geyser keeps showing the original IP. Players must rejoin if the proxy restarted, the route changed after moving, `require_signaling` is off, or `udp_limit` is hit.
* **Restart resume:** For `signaling_resume_secs` after a restart or UDP route change, active players can resume if Geyser confirms within 1 s (uses up to 25% of `max_udp_sessions`, 2 per join, uncharged to any IP). Lowering `signaling_resume_secs` on reload shortens an open window; raising it waits for the next restart.
* **Idle end:** A session ends after `udp_session_timeout_secs` with no backend traffic. Rejoining uncleanly from the same IP:port may take up to 30 s until Geyser drops the old flow.

## Blocklist updates

* Cached in `run/mc-proxy.sock.feeds` until `refresh_interval_secs` old (at least 1 day for `spamhaus.org`).
* **Failed download:** keeps last copy (or none), retries with backoff (1 min doubling to 4 h, capped at `refresh_interval_secs`). Reload retries immediately if last attempt was >= 1 min ago.
* **Unreadable local file:** fails startup/reload; scheduled refresh keeps previous entries.
* **Over `max_entries` or 10 MiB combined:** keeps all previous copies (all-or-nothing) and fails reloads until you raise `max_entries`, remove a source, or trim a local file.
* **Corrupt cache file:** ignored with an error; if unreadable/unwritable at startup, waits 1 min before fetching.

## Troubleshooting

### Proxy won't start

Run `docker compose run --rm mc-proxy check` (check the line after `Caused by:`):

| Error | Fix |
| --- | --- |
| `admin socket ...: Permission denied` | Make `run/` root-owned, mode `700` |
| `admin socket in use` | Another mc-proxy is using that socket |
| `config ... / database / blocklist: Permission denied` | `chmod 644` the file |
| `line N: ... unknown field` | Fix typo or remove option from another version |
| `admin_socket must be a path of at most 107 bytes` | Use a shorter socket path |
| `missing TCP route` | Add at least one `[routes."..."]` |
| `require_signaling needs ...` | Match one signaling route name and set `validate_stun = true` |
| `duplicate TCP bind` / `duplicate UDP bind` | Two listeners overlap (`0.0.0.0` covers all IPs) |
| `Address in use` | Check `sudo ss -lntup` and stop the conflicting process |
| `Address not available` | Bind `0.0.0.0` (especially behind cloud NAT) |
| `nft: ... Operation not permitted` | Container lacks `NET_ADMIN`—use supplied `docker-compose.yml` |

### Java player can't join

| Symptom | Fix |
| --- | --- |
| Times out, `TCP denied` in log | Unban after fixing the [reason](#reasons-and-bans) (`hostname` = used IP or unlisted domain) |
| Times out, nothing in log | Check firewall, DNS `A` (no `AAAA`), blocklists, or an earlier ban |
| Disconnects quickly, `backend unreachable` | Test `nc -vz 10.10.0.2 25566`; check backend & WireGuard |
| Disconnects quickly, `no local port for backend` | Check `ss -tan state time-wait dst 10.10.0.2 \| wc -l`; enable `tcp_tw_reuse = 1` or lower `global_conn_per_sec` |
| Immediate disconnect, backend protocol error | Match `proxy_protocol` on both sides ([step 4](DEPLOYMENT.md#4-configure-the-java-server)) |
| Banned as `legacy` | Old client/tool on player's network, or IP changed during backend outage—set `drop_legacy_ping = false` |
| Server sees `10.10.0.1` for everyone | `proxy_protocol` is off (vanilla lacks support; modded needs a PPv2 mod) |
| Everyone shares one IP | Remove CDN/LB/proxy in front of mc-proxy |

### Bedrock player can't join

First run `curl http://<PROXY_PUBLIC_IP>:19132/v1/join` from outside.

| Symptom | Fix |
| --- | --- |
| `curl` times out | Open `19132/tcp` or unban your IP |
| `curl` closes with no reply | Check Geyser is running, updated, and lists `10.10.0.1` in `haproxy-protocol-whitelisted-ips` |
| `curl` works, join fails | Open `19132/udp`; check `advertise-addresses` and `webrtc-proxy-protocol-relays` |
| `signaling_grant` increments | Join bypassed this proxy—remove `require_signaling` for `nxs`/`hybrid` |
| `signaling_ufrag` increments | Proxy cannot parse ICE names—remove `require_signaling` and reload |
| `udp_limit` increments | Raise `max_udp_sessions_per_ip` |
| Chunk-loading lag with multiple players on one IP | Raise `udp_packets_per_sec` and `udp_burst` |
| Repeated trust prompt | `nethernet/identity.pem` changed |

### Voice chat doesn't connect

If `udp_policy` increments, the client's UDP IP does not match an active Java login (common with split TCP/UDP NAT; Bedrock players cannot use Java-gated voice routes). Otherwise check `24454/udp` firewall rules and mod port config.

### Other

| Symptom | Fix |
| --- | --- |
| `status` cannot connect | Proxy stopped or wrong `--config`/`--admin-socket` |
| Reload says `listener changes require restart` | Run `docker compose restart mc-proxy` |
| Server list site shows offline | Allowlist its IP, or ensure it uses your hostname and passes GeoIP |
| You banned yourself | SSH in and run `unban` |

## Known limits

* **Shared IPs:** One bad client/hostname bans everyone behind the same NAT.
* **Temporary bans only:** Cleared on expiry or restart. For permanent blocks, use a local file in `external_blocklists`.
* **IPv4 only.**
* **No account verification:** Keep `online-mode=true` and whitelist on the backend.
* **1–2 character usernames** are banned.
* **No TLS for Bedrock signaling:** Players see a one-time trust prompt.
* **Single point of failure.**

### What an attacker can still do

* See that Java port `25565/tcp` accepts TCP, query status if they know your hostname, or query Bedrock `GET /v1/join`.
* Saturate your VPS network link (traffic is dropped only after arrival).
* Crowd out neighbors behind the same IP or exhaust `global_conn_per_sec` (150/s) / signaling connections (1,024 per route, 128 IPs).
* **Bedrock:** 256 IPs can fill all 4,096 UDP sessions (with `validate-bedrock-login: true`, each join needs an Xbox sign-in; without `require_signaling`, ~140 forged pps suffice). ~1,000 forged checks/s during the restart resume window can disrupt resuming players. An attacker who can sniff plain HTTP signaling or intercept UDP packets can steal/replay ICE names to exhaust that player's quota or disconnect them by taking over the path when the player goes silent (traffic remains DTLS-encrypted).

## What has not been tested

* Retail Bedrock clients (all tests used Geyser 2.13.0 build 1360 with library-based test clients).
* ARM64 binary at runtime (image builds only).
* Velocity and voice chat mods with real servers/clients (simulated only).
* Real Java clients on modded servers (tested with scripted offline-mode client over Docker without WireGuard).
* RakNet alongside NetherNet (`transport: both`) with real clients.
* Linux kernels other than 6.12.

Not implemented: edge TLS termination in mc-proxy (so Bedrock signaling is plain HTTP), `nxs` signaling proxying, SNI/IP-gate modes, and native Bedrock Dedicated Server (BDS) support.
