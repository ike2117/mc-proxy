# Operations and security

How to run mc-proxy after the [deployment](DEPLOYMENT.md), what can go wrong, and what it cannot protect against.

* [Admin commands](#admin-commands)
* [Reload and restart](#reload-and-restart)
* [Reasons and bans](#reasons-and-bans)
* [Logs](#logs)
* [Metrics](#metrics)
* [Bedrock sessions](#bedrock-sessions)
* [Blocklist updates](#blocklist-updates)
* [Troubleshooting](#troubleshooting)
* [Known limits](#known-limits)
* [What an attacker can still do](#what-an-attacker-can-still-do)
* [What has not been tested](#what-has-not-been-tested)

## Admin commands

Run these in the directory of the Compose file:

```sh
docker compose exec mc-proxy mc-proxy status
docker compose exec mc-proxy mc-proxy ban 192.0.2.40 900 manual
docker compose exec mc-proxy mc-proxy unban 192.0.2.40
docker compose exec mc-proxy mc-proxy reload
```

Each prints one line of JSON and exits with an error code if it fails. `"ok":false` comes with an `error`, cut to 150 characters. The log has the full text.

**`status`** shows:

| Field | Meaning |
| --- | --- |
| `active_tcp` | Java connections to a backend, including server list requests |
| `active_udp` | Bedrock and voice sessions |
| `active_signaling` | open Bedrock signaling connections |
| `active_bans` | banned addresses |
| `external_ranges` | networks from blocklists, after merging overlaps |
| `dry_run` | `true` if nothing is enforced |

It lists all bans to count them. With tens of thousands of bans on a slow host that takes several seconds.

**`ban`** takes an address and seconds. It refuses an allowlisted address unless you add `--force`, and even then the allowlist wins. A manual ban also cuts off a player in game. **`unban`** succeeds if the address was not banned.

To see who is banned, and for how long, ask the kernel on the host:

```sh
sudo nft list set inet mc_stealth_proxy banned_v4
```

Anyone who can write to the admin socket controls the proxy. It has mode 600 in a directory that only root can open. Keep it so. The protocol is one line of JSON in each direction, of up to 1,024 bytes, for example `{"cmd":"status"}`.

## Reload and restart

`mc-proxy reload` or the signal `SIGHUP` loads the config, the GeoIP databases and the blocklists. Everything is checked first. If something is wrong, the command reports it, and the proxy continues with the old settings.

| | Reload | Restart |
| --- | --- | --- |
| Java players | stay | are disconnected |
| Bedrock players | stay, unless their UDP route changed. Then they [resume](#bedrock-sessions) | usually resume after a few seconds |
| Voice chat | stays, unless its route changed | starts again after the player joins |
| Bans | stay, unless `dry_run` changed | **are cleared** |
| Counters in the metrics | stay | start at zero |
| Downloaded blocklists | are used until due | are used until due |

**These changes need a restart** (`docker compose restart mc-proxy`). A reload refuses them with `listener changes require restart`:

* `listen_addr`, `admin_socket` or `metrics_addr`
* the `listen_addr` of a signaling or UDP route
* adding, removing or reordering such routes

**Good to know:**

* While a changed allowlist is being applied, both the old and the new one protect against automatic bans. Together with a very large blocklist, banned addresses can get through for a moment, about 70 milliseconds in a test.
* If leaving dry-run mode fails, for example because nftables is not available, the proxy stays in dry-run mode and reports the error.
* On `SIGTERM` or `SIGINT`, which `docker compose stop` sends, the proxy removes its socket and firewall table and exits with status 0. This also works while it is still starting. After a crash, the next start replaces the old table.

## Reasons and bans

A violation is logged as `TCP denied` with a `reason`, which the metrics count as well. The ban applies to all ports of the proxy and to everyone behind that address, but not to other ports of the host such as SSH. Packets of a player already in game from there are dropped too.

Allowlisted addresses are never banned, and in dry-run mode nobody is. Then the connection just closes.

| Reason | Cause | Ban |
| --- | --- | --- |
| `malformed` | No valid Minecraft packet. Also a connection that closes before its first two packets are complete, such as a port check | 30 minutes |
| `hostname` | The name is not in `routes`, or the player used the IP address | 30 minutes |
| `version` | Outside `allowed_protocol_range` | 30 minutes |
| `username` | Not 3 to 16 letters, digits or underscores | 30 minutes |
| `legacy` | Server list ping of Minecraft 1.6 or older | 30 minutes, or none with `drop_legacy_ping = false` |
| `legacy_fallback` | The same ping from a player whose server list request got no answer, see below | none |
| `oversize` | First or second packet too long | 15 minutes |
| `login_rate` | Too many logins from the address | 15 minutes |
| `status_rate` | Too many server list requests from the address | 10 minutes |
| `post_timeout` | No second packet in time | 10 minutes |
| `concurrent` | Too many unfinished connections at once | 10 minutes from the fourth in a row, before that none. One is forgiven every 10 seconds |
| `handshake_timeout` | First packet incomplete in time | 5 minutes |
| `geo` | Country or network filter | `ban_ttl_secs`, 1 hour by default |
| `name_rate` | Too many logins with one username | none |
| `signaling_request` | Anything but a Bedrock join request on the signaling port | 30 minutes |
| `signaling_size` | Request head over 8 KiB | 15 minutes |
| `signaling_timeout` | Request head incomplete in time | 5 minutes |
| `signaling_rate`, `signaling_limit` | Too many requests or connections | none |
| `signaling_http` | A request with faulty or ambiguous HTTP | none |
| `signaling_idle`, `signaling_closed` | Nothing sent, or closed early | none |

**When the backend is down**, the Java client gets no answer to its server list request, and then tries the ping of Minecraft 1.6. The proxy does not ban that. Each valid request without a complete answer excuses one such ping from the same address within 45 seconds, and so does each connection that the proxy closed for lack of room. Without such a request before it, the old ping is banned as always.

UDP packets and plain SYN packets never lead to a ban, because their source can be forged.

Further reasons appear only in the metrics:

| Reason | Meaning |
| --- | --- |
| `global` | Dropped by `global_conn_per_sec` or a limit on all connections |
| `signaling_tls` | HTTPS attempts on the signaling port. Normal, since clients try it first |
| `signaling_ufrag` | Joins whose connection names could not be read, see [troubleshooting](#troubleshooting) |
| `signaling_grant` | UDP checks without a known join |
| `stun`, `raknet` | First UDP packets of the wrong kind |
| `udp_policy` | UDP from an address without a Java login, or stopped by a filter |
| `udp_limit` | No session left for the address, in the whole table, or for resuming |
| `udp_moved` | Packets from an address that the player has left, or to a second local address of the proxy. A few are normal |
| `udp_size`, `udp_receive` | Packets over 2,048 bytes, and packets that could not be received |
| `ban_wait_expired` | A connection closed before its ban was in place |

**How a ban takes effect.** The proxy puts the address into the kernel first and then closes the connection, and the kernel holds back the closing packets. This takes a few milliseconds. Until then the address can open more connections, up to `syn_burst`, and each is checked as well. If a ban fails, the proxy logs it and closes the connection normally.

There is room for 65,536 bans. When it is full, a new ban waits up to about 1.5 seconds for an expired one to leave, and then fails. Automatic bans go through a queue of 1,024.

## Logs

The proxy writes JSON to standard output, with times in UTC:

```sh
docker compose logs -f mc-proxy
docker compose logs mc-proxy | grep 'TCP denied'
```

| Message | Meaning |
| --- | --- |
| `listening` | The proxy has started. |
| `TCP denied` | A violation, with `ip` and `reason`. |
| `automatic bans committed` | Bans are in the kernel, with their `count`. |
| `backend unreachable` | A Java or signaling backend did not accept a connection, with its `target` and the `error`. See below. |
| `no local port for backend` | The proxy host had no local port for a connection to this `target`, so the backend was not even tried. See below. |
| `ban added` | A manual ban. |
| `ban failed before disconnect`, `automatic bans rejected`, `automatic ban batch failed` | Bans could not be set. Check whether the set is full and whether `nft` works. |
| `configuration reloaded`, `reload failed` | The result of a reload. A failed `reload` command logs `admin request failed` instead. |
| `blocklist downloaded`, `blocklist download failed` | A download, with the size of the list or the error and the next attempt. |
| `blocklists stay as they are` | The new lists are too long together, see [blocklist updates](#blocklist-updates). |

`backend unreachable` and `no local port for backend` each appear with the first failed connection and then at most once a minute for each `target`, as long as players keep trying. `unlogged` counts the failures of that kind since the previous entry. No entry means that nobody tried, or that the backend accepts connections. The proxy does not check backends by itself, and it cannot tell whether a UDP backend is there.

To see why single connections closed, set [`RUST_LOG`](CONFIGURATION.md#command-line-and-environment) to `info,mc_proxy=debug` and look for `TCP closed`.

The Compose file sets no limit for the size of the log. On a busy address, configure [log rotation](https://docs.docker.com/engine/logging/configure/) in Docker.

## Metrics

With `metrics_addr` set, Prometheus can read `http://127.0.0.1:9090/metrics` on the proxy host:

| Metric | Meaning |
| --- | --- |
| `mc_proxy_active_tcp`, `mc_proxy_active_udp`, `mc_proxy_active_signaling` | as in `status` |
| `mc_proxy_active_bans` | banned addresses |
| `mc_proxy_external_ranges` | networks from blocklists |
| `mc_proxy_signaling_grants` | Bedrock joins that may open a session |
| `mc_proxy_drops_total{reason="..."}` | violations and drops by [reason](#reasons-and-bans). A reason appears once it has happened |

Packets that the kernel drops because of a ban, a blocklist or a rate limit are not counted. Like `status`, each request lists all bans. This may take up to 30 seconds, so raise `scrape_timeout` if requests time out.

The image has a health check that runs `status`. Docker then shows the container as `healthy` or `unhealthy`, but does not restart it by itself.

## Bedrock sessions

**When a player's address changes**, for example from Wi-Fi to mobile data, the game continues after a pause of some seconds. In tests it took 3 to 18. Geyser itself would end it after about 23. The proxy moves the session once the old address is silent and the player has proven to be at the new one. Geyser and its logs keep showing the old address. The player has to join again if:

* the proxy has restarted since they joined, or the UDP route changed after they moved
* the route has no `require_signaling`
* the address they joined from has no session left (`udp_limit`)

**After a restart of the proxy**, it no longer knows the joins. For `signaling_resume_secs` it lets players in game try to continue, and keeps those whose connection Geyser confirms within a second. These sessions count against no address. Together they can use a quarter of `max_udp_sessions`, which is 1,024 by default, and two for each join. Each keeps its place until the player leaves. A reload that changes the UDP route, or gives the name in `require_signaling` to another listener, has the same effect.

**After a reload**, lower limits apply to remembered joins at once, and to open sessions as they end. A lower `signaling_resume_secs` also shortens a window that is open. A higher one applies from the next restart or route change.

**A session ends** once Geyser has sent nothing for `udp_session_timeout_secs`, whatever the client sends. A player who did not leave cleanly and joins again from the same address and port may have to wait up to 30 seconds, until Geyser drops the old connection. In rare cases the new game then uses the session of the old join. It works, but the player has to join again after a change of address.

## Blocklist updates

**Downloads are stored** in `run/mc-proxy.sock.feeds`. A restart or reload uses that copy until it is `refresh_interval_secs` old, and for Spamhaus at least a day.

**If a download fails**, the proxy keeps the last copy, however old, or runs without that list if it has none. Everything else stays active. It tries again after one minute, then two, four and so on, up to four hours but never later than `refresh_interval_secs`. A restart continues this schedule. `mc-proxy reload` tries at once if the last attempt is at least a minute old. Stopping the proxy during a download counts as a failed attempt.

**If a local file cannot be read**, a start or reload fails. A scheduled refresh keeps the previous entries.

**If the lists are too long together**, more than `max_entries` or 10 MiB, the proxy uses none of the new ones and keeps all copies that were in use. A list that was never in use stays out. The log names the size of each. `mc-proxy reload` then fails, also for other changes, until you raise `max_entries`, remove a source or shorten a local file. The downloads are kept for that, unless they have more than 250,000 entries together. Then the longest are not kept, and if you remove another source instead, reloads fail until such a list is next downloaded. The proxy does not start if local files are too long, by themselves or next to the stored copies, or if you set `max_entries` lower than what was in use.

**If the file in `run/` is damaged**, it is ignored with an error. If it cannot be read or written at startup, the proxy waits a minute before it downloads, so that a restart loop does not fetch the list each time.

## Troubleshooting

Look at the log first. `TCP denied` with the address of the player explains most problems. To let a banned player in again, fix the cause and run `unban`. Restarting also clears all bans.

### The proxy does not start

Use `docker compose logs mc-proxy`, or `docker compose run --rm mc-proxy check` to [test the config](DEPLOYMENT.md#8-test-the-config) alone. The cause is often on a line of its own, below `Caused by:`. Outside the image, the wording of some errors differs a little.

| Error | Solution |
| --- | --- |
| `admin socket ...: Permission denied` | `run/` must [belong to root](DEPLOYMENT.md#7-create-directories-and-set-permissions). |
| `admin socket ...: admin socket in use` | Another mc-proxy is running with this socket. |
| `config ...: Permission denied`, or the same for a database or `blocklist` | Make the file readable: `chmod 644`. |
| `config ...: line N: ...` | Fix that line. `unknown field` is a typing mistake or an option of another version. |
| `admin_socket must be a path of at most 107 bytes` | Linux allows no longer path for a socket. Choose a shorter one. |
| `missing TCP route` | Add a hostname under `routes`. |
| `require_signaling needs ...` | The name must match exactly one signaling route, and the UDP route needs `validate_stun = true`. |
| `duplicate TCP bind` or `duplicate UDP bind` | Two listeners in the config use the same port on the same address. `0.0.0.0` covers every address. |
| `Address in use` | Another program uses one of the ports. Find it with `sudo ss -lntup`. |
| `Address not available` | A `listen_addr` is not an address of this host. Behind cloud NAT use `0.0.0.0`. |
| `nft: ... Operation not permitted` | The container lacks `NET_ADMIN`. Use the supplied Compose file. |

### A Java player cannot join

| Symptom | Likely cause |
| --- | --- |
| Times out, `TCP denied` in the log | Banned. See the [reason](#reasons-and-bans). `hostname` means that they used the IP address or a name that is not in `routes`. |
| Times out, nothing in the log | The port is closed in a firewall, DNS points elsewhere or has an `AAAA` record, or a blocklist contains the address. An earlier ban also looks like this. |
| Disconnects at once or after 2 seconds, `backend unreachable` in the log | The backend is down, or the tunnel is. From the proxy host, try `nc -vz 10.10.0.2 25566`. |
| The same, but with `no local port for backend` in the log | Usually, too many short connections have used up the local ports of the proxy host for this backend. The backend and the tunnel are not the cause. Set `net.ipv4.tcp_tw_reuse = 1` on the proxy host or lower [`global_conn_per_sec`](CONFIGURATION.md#limits). `ss -tan state time-wait dst 10.10.0.2 \| wc -l` shows how many ports are still held, of 28,232 by default. If there are few, check that the host has an address on its route to the backend. |
| Disconnects at once, and the backend log shows errors about the connection | `proxy_protocol` does not [match the backend](DEPLOYMENT.md#java). |
| Players are banned as `legacy` | Something on their network uses a client or status tool for Minecraft 1.6. If an outage of the backend causes it although the proxy [expects the old ping](#reasons-and-bans) then, their address may change between connections. Set `drop_legacy_ping = false`. |
| Everyone has the same address | Something in front of the proxy hides the real ones. The proxy must see players directly. |
| The server sees `10.10.0.1` for everyone | The PROXY protocol is off. Vanilla cannot use it. Forge and NeoForge need a mod that accepts PROXY protocol v2, see [Java](DEPLOYMENT.md#java). |

### A Bedrock player cannot join

Run `curl http://<PROXY_PUBLIC_IP>:19132/v1/join` from outside first.

| Symptom | Likely cause |
| --- | --- |
| `curl` times out | 19132/TCP is closed, or your address is banned. |
| `curl` closes without an answer | Geyser is down, too old, or does not list the proxy in `haproxy-protocol-whitelisted-ips`. |
| `curl` works, joining fails | 19132/UDP is closed, `advertise-addresses` is not the public address, or `webrtc-proxy-protocol-relays` lacks the proxy. |
| `signaling_grant` goes up with each attempt | The join did not go through this proxy. Do not use `require_signaling` with `nxs` or `hybrid`. |
| `signaling_ufrag` goes up | The proxy cannot read these joins. Remove `require_signaling` and reload. |
| `udp_limit` goes up | Too many sessions for the address, see `max_udp_sessions_per_ip`. |
| Lag while loading chunks with several players on one address | Raise `udp_packets_per_sec` and `udp_burst`. |
| A trust prompt appears again | Geyser's `nethernet/identity.pem` has changed. |

### Voice chat does not connect

`udp_policy` goes up if the player is not logged in over Java from the same address. This happens on networks that use different addresses for TCP and UDP. Bedrock players have no Java connection through the proxy, so voice routes do not admit them. Otherwise check 24454/UDP in the firewall, and that the mod uses this port.

### Others

| Symptom | Solution |
| --- | --- |
| `status` cannot connect | The proxy is not running, or the command uses the wrong socket. Outside Docker, use `--config` or `--admin-socket`. |
| A reload fails with `listener changes require restart` | [Restart](#reload-and-restart) instead. |
| A reload fails because of blocklists | See [blocklist updates](#blocklist-updates). |
| A server list site shows the server as offline | It is banned. It must use your hostname, and a country filter must let it in. Or add it to `allowlist_cidrs`. The same goes for your own monitor: one that only opens the port and closes it is banned as `malformed`. |
| You banned yourself | `unban` over SSH, which a ban does not affect. |

## Known limits

* **Shared addresses.** A wrong hostname, one outdated client or a login loop can ban a whole household or everyone behind the same mobile network address.
* **Bans are not permanent.** They end with their time or with a restart. To block a network for good, use a local file under [`external_blocklists`](CONFIGURATION.md#external_blocklists).
* **IPv4 only**, for players and backends.
* **The proxy does not verify accounts.** The Java login name is only a claim at this point. Your server decides who may join.
* **Names of one or two characters**, which some very old accounts have, are banned.
* **No TLS for Bedrock signaling.** Players see a trust prompt once.
* **One proxy is one point of failure.** Nobody can join while it is down.

## What an attacker can still do

### Against the whole server

* **See an open port.** The kernel completes a TCP connection before the proxy can check it. So a scanner sees that something listens on the Java port, and then silence.
* **Ask for your hostname.** Anyone who knows it, for example from DNS records, gets the normal server status and can try to log in.
* **Find the Bedrock server.** Any `GET /v1/join` gets the server status. Bedrock needs this.
* **Fill your network link.** The proxy drops packets only after they have arrived.
* **Crowd out a neighbor behind the same address.** They share bans and limits.
* **Block new joins with many real addresses.** Connections above 150 per second are dropped, including those of players. Java and Bedrock signaling count separately. 128 addresses can hold all 1,024 signaling connections.

### Against Bedrock

Players in game are mostly safe from these, because their traffic is encrypted. The worst result is a disconnect.

* **Fill the session table with real joins.** With 16 sessions for each address, 256 addresses can hold all 4,096. That blocks new Bedrock and voice sessions. With `validate-bedrock-login: true` in Geyser, each join also needs a valid Xbox sign-in. Without `require_signaling`, about 140 packets per second with forged addresses are enough.
* **Keep players from resuming after a restart.** About 1,000 forged checks per second keep all trial places in use while the window is open, and players in game may be disconnected. Someone who can join can also hold places for resumed players. New joins still work.
* **Reuse a join that they can read.** Signaling is plain HTTP. Someone on the network path, or who sees the UDP traffic of the player, can copy the names of a join and use up the sessions of that player's address. This blocks other joins from there and keeps the player from moving to a new address. After a restart, they can use up the two sessions of that join, which may keep its player from resuming. Someone who can read the signaling also gets its password, and can move the game to themselves when the player's address falls silent. They cannot read or play it. It only disconnects the player.
* **Move a game without the password**, if they can also pass packets to the player and read the answers. This is possible in the same LAN, behind some NAT routers, and on the network path. The proxy cannot detect it. It also only disconnects the player.
* **Disturb a quick rejoin.** Someone with at least four joins of their own who keeps forging the player's address can hold a new join on the old session. The player can play, but a change of address then ends the game.
* **Load Geyser with join requests.** The proxy does not verify the signature in a request. One connection can carry 64 KiB of requests.
* **Send junk into an open session.** After the first packet, the proxy passes on anything from that address and port, up to the kernel rate limit. Geyser discards what it cannot verify.

## What has not been tested

* **A real Bedrock client.** All Bedrock tests used Geyser 2.13.0 build 1360 with test clients built from the same libraries. How phones and consoles behave, for example when they fall back from HTTPS to HTTP, is unknown.
* **ARM64.** The image builds for it, but the binary has never been run.
* **Velocity and voice chat mods.** Live tests used Paper with Geyser, and these two were tested only with simulated clients and servers.
* **A real Java client on a modded server.** Real Fabric, Forge and NeoForge servers with a PROXY protocol mod were tested with a scripted offline-mode client, over a Docker network without WireGuard.
* **RakNet next to NetherNet** (`transport: both`) with real clients.
* **Kernels other than 6.12.**
