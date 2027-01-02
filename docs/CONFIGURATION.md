# Configuration

This is the reference for every option, command and environment variable. To set up a server step by step, use the [deployment guide](DEPLOYMENT.md).

* [How the config works](#how-the-config-works)
* [Top-level options](#top-level-options)
* [Java routes](#java-routes): `routes`, `default_backend`
* [Bedrock and other UDP](#bedrock-and-other-udp): `signaling_routes`, `udp_routes`
* [`limits`](#limits)
* [`geoip`](#geoip)
* [`external_blocklists`](#external_blocklists)
* [Command line and environment](#command-line-and-environment)
* [Backend with WireGuard Minecraft and Proxy Protocol Support](#backend-with-wireguard-minecraft-and-proxy-protocol-support)

## How the config works

The config is one [TOML](https://toml.io/) file. With Docker Compose it is `config/config.toml` on the host and `/etc/mc-proxy/config.toml` in the container. Paths inside the config are paths in the container.

* **Changes need a reload**: `docker compose exec mc-proxy mc-proxy reload`. Anything that changes a listening address needs a [restart](OPERATIONS.md#reload-and-restart).
* **Unknown options are errors.** So a typing mistake is reported with its line, and nothing changes.
* **"Default"** in the tables below is what applies if you leave the option out. The supplied [config/config.toml](../config/config.toml) is a sample. Where it has another value, the table says so.
* **Addresses** are IPv4 with a port, such as `"10.10.0.2:25566"`. Hostnames are not accepted as targets. Use `0.0.0.0` to listen on all addresses.

The smallest useful config:

```toml
listen_addr = "0.0.0.0:25565"

[routes."mc.example.com"]
target = "10.10.0.2:25566"
```

In the file, top-level options must come before the first `[section]`.

## Top-level options

| Option | Type | Default | Sample | Meaning, and when to change it |
| --- | --- | --- | --- | --- |
| `listen_addr` | address | required | `"0.0.0.0:25565"` | Where Java players connect. Use a specific address to leave the port free on the others. The firewall rules follow it. |
| `admin_socket` | path | `"/run/mc-proxy/mc-proxy.sock"` | same | Socket for the admin commands, at most 107 bytes. Downloaded blocklists are stored next to it, in `<admin_socket>.feeds`. Change it only outside Docker. |
| `metrics_addr` | address | none | `"127.0.0.1:9090"` | Prometheus metrics at `/metrics`. Off without it. Only loopback addresses are accepted. |
| `dry_run` | boolean | `false` | same | `true` bans nobody and leaves nftables alone. Bad connections are still closed and logged. Kernel rate limits and external blocklists do not apply. Use it to try out a config. Switching it clears all bans. |
| `strict_hostname` | boolean | `true` | same | Only hostnames under `routes` are accepted, and any other is banned. `false` sends them to `default_backend`, so scanners get an answer. Keep `true` to stay hidden. |
| `drop_legacy_ping` | boolean | `true` | same | Ban addresses that send the server list ping of Minecraft 1.6 and older (`FE`, `FE 01` or `FE 01 FA`). `false` only closes the connection. Newer clients send this ping too when a normal server list request gets no answer, for example while the backend is down. The proxy expects that and [does not ban them](OPERATIONS.md#reasons-and-bans), so you can leave this on. |
| `allowlist_cidrs` | list of networks | `[]` | `["127.0.0.1/32", "192.168.0.0/16", "10.10.0.0/24"]` | Networks that are never banned or filtered, see below. At most 65,536. Write single addresses with `/32`. |

**What the allowlist does.** It goes before bans, blocklists, the country and network filters, and the kernel rate limits. Allowlisted addresses may also use voice chat routes without a Java login. Invalid packets and exceeded connection or login limits still close the connection, but without a ban. Add the tunnel network, and monitors that must not be banned. Do not add networks that you do not trust.

## Java routes

`[routes."HOSTNAME"]` sends one hostname to one backend. `[default_backend]` takes the same options and serves all other hostnames, but only with `strict_hostname = false`. You need at least one route, or a default backend with `strict_hostname = false`. This also applies if you only want Bedrock.

| Option | Type | Default | Sample | Meaning, and when to change it |
| --- | --- | --- | --- | --- |
| `target` | address | required | `"10.10.0.2:25566"` | The Java server. |
| `proxy_protocol` | boolean | `false` | `true`, and `false` on the Forge route | Send the player's address in a PROXY protocol v2 header. Must [match the backend](DEPLOYMENT.md#java), or nobody can join. Forge and NeoForge accept the header only with a mod for it. |
| `allowed_protocol_range` | `[MIN, MAX]` | none | not set | Accept only these Java protocol versions, both ends included. These are not game versions. Everyone else is **banned**, including players who have just updated the game and everyone who shares their address. Leave it out unless you need it, and raise `MAX` together with the server. |

```toml
[routes."mc.example.com"]
target = "10.10.0.2:25566"
proxy_protocol = true

[routes."modded.example.com"]
target = "10.10.0.3:25567"
proxy_protocol = false
```

Hostnames ignore upper and lower case, a dot at the end, and the tags that Forge clients add. The backend receives the original. List every name that players type, and for a DNS SRV record also the name it points to.

`[default_backend]` in the sample has no effect as long as `strict_hostname` is `true`.

## Bedrock and other UDP

Bedrock through Geyser needs two routes on the same port: a signaling route for TCP and a UDP route for the game. See [the Geyser setup](DEPLOYMENT.md#bedrock-through-geyser).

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
```

A route for voice chat:

```toml
[[udp_routes]]
name = "simple-voice-chat"
listen_addr = "0.0.0.0:24454"
target = "10.10.0.2:24454"
require_active_tcp = true
```

You can have up to 64 routes of each kind. Each needs its own listening address, and adding or removing one needs a restart.

### `signaling_routes`

| Option | Type | Default | Sample | Meaning |
| --- | --- | --- | --- | --- |
| `name` | string | required | `"bedrock-signaling"` | Name for `require_signaling`. |
| `listen_addr` | address | required | `"0.0.0.0:19132"` | TCP address that Bedrock clients ask first. |
| `target` | address | required | `"10.10.0.2:19132"` | Geyser's signaling port. |
| `proxy_protocol` | boolean | `false` | `true` | Send the player's address. Geyser must list the proxy in `haproxy-protocol-whitelisted-ips`. |

The route passes on only `GET /v1/join` and `POST /v1/join/<id>` over plain HTTP. The `Host` header is ignored, so players can use a domain or an IP address. Clients try HTTPS first. The proxy closes that attempt without a ban, and the client tries again over HTTP.

### `udp_routes`

| Option | Type | Default | Bedrock sample | Voice sample | Meaning, and when to change it |
| --- | --- | --- | --- | --- | --- |
| `name` | string | required | `"bedrock-nethernet"` | `"simple-voice-chat"` | A name for you. |
| `listen_addr` | address | required | `"0.0.0.0:19132"` | `"0.0.0.0:24454"` | UDP address that clients send to. |
| `target` | address | required | `"10.10.0.2:19132"` | `"10.10.0.2:24454"` | The backend. |
| `require_active_tcp` | boolean | **required** | `false` | `true` | `true` admits only addresses that are logged in through the Java port now. Use it for voice chat. Status requests do not count. Players behind one address share the access until the last of them leaves. Country and network filters are not checked again. |
| `proxy_protocol` | boolean | `false` | `true` | `false` | Send the player's address in front of the first packet. Voice chat mods do not accept it. |
| `proxy_protocol_per_packet` | boolean | `false` | `true` | not set | Send it in front of every packet. Needs `proxy_protocol = true`. Geyser's NetherNet port accepts it, and then survives a lost first packet and its own restart. |
| `validate_stun` | boolean | `false` | `true` | not set | Only a NetherNet connection check (STUN) may open a session. Use it for NetherNet. |
| `validate_raknet_magic` | boolean | `false` | not set | `false` | Only a RakNet packet may open a session. Use it for [old Bedrock clients](#old-bedrock-clients-raknet). Cannot be combined with `validate_stun`. |
| `require_signaling` | string | none | `"bedrock-signaling"` | not set | Only a join seen on this signaling route may open a session. Needs `validate_stun = true` and `require_active_tcp = false`. See below. |

These checks apply to the first packet of a session. After that, the proxy passes on everything from that client address and port, up to 2,048 bytes for each packet.

### The signaling gate

With `require_signaling`, a UDP session opens only for a join that Geyser has just answered. The proxy reads the connection names from both sides of the join and compares them with the first UDP packet of the player. It does not compare addresses, because some mobile networks use different ones for TCP and UDP. Without the gate, a small flood with forged addresses can fill the session table.

Keep it on if **all** signaling goes through this proxy. Leave it out if Geyser uses `nxs` or `hybrid` signaling, or if some players reach Geyser's TCP port in another way. Their game traffic would be dropped, even from an allowlisted address.

Two other things depend on it: limits count against the address that really joined, and players [stay in game when their address changes](OPERATIONS.md#bedrock-sessions).

### Old Bedrock clients (RakNet)

Clients that do not speak NetherNet need their own route. In Geyser, set `transport: both`, give `webrtc-port` a port of its own, and set `advanced.bedrock.mtu` to 1360 or lower. That last setting does not affect NetherNet. RakNet then keeps Geyser's `port`, so point the NetherNet UDP route at the `webrtc-port`, and advertise the address where players reach that route. Then add, with ports that fit your setup:

```toml
[[udp_routes]]
name = "bedrock-raknet"
listen_addr = "0.0.0.0:19133"
target = "10.10.0.2:19133"
proxy_protocol = true
require_active_tcp = false
validate_raknet_magic = true
```

This combination has not been tested with real clients.

## `limits`

The sample sets every limit to its default, so you can leave out the whole section. The defaults suit a small server. Change a limit only if players run into it, which the [metrics](OPERATIONS.md#metrics) and logs show.

"By address" means by public IPv4 address. A household or a mobile network may share one. A **burst** is how much is allowed at once before the rate applies. All limits are whole numbers from 1 to 86,400,000 unless the table says otherwise.

**Kernel rate limits.** Packets above these limits are dropped silently, without a ban.

| Option | Default | Limits | When to change it |
| --- | --- | --- | --- |
| `syn_per_3s` | 10 | New TCP connections by address in 3 seconds, over the Java and signaling ports together | Raise it if many players share an address. |
| `syn_burst` | 15 | Burst for it. Also how many connections an address can still open in the milliseconds before a ban applies | With the line above. |
| `udp_packets_per_sec` | 1000 | UDP packets by address per second, over all UDP routes. One NetherNet player sends about 250 while loading chunks | Raise it if more than about four Bedrock players share an address and lag. |
| `udp_burst` | 2000 | Burst for it | With the line above. |

**Java connections.**

| Option | Default | Limits | If exceeded | When to change it |
| --- | --- | --- | --- | --- |
| `handshake_timeout_ms` | 2500 | Time for the first packet | Ban | Raise it if players on slow links are banned as `handshake_timeout`. |
| `post_handshake_timeout_ms` | 2000 | Time for the second packet | Ban | Same, for `post_timeout`. |
| `backend_connect_timeout_ms` | 2000 | Time to reach a backend, also Geyser's signaling port | Close | Raise it for a distant backend. |
| `max_handshake_bytes` | 512 (maximum) | Size of the first packet | Ban | Leave it. It can only be lowered. |
| `max_login_start_bytes` | 256 (maximum) | Size of the login packet | Ban | Leave it. It can only be lowered. |
| `global_conn_per_sec` | 150 | New connections from everyone per second. Java and signaling each have this much. Also the burst | Close | Raise it for a large server, see the note below. |
| `max_concurrent_handshakes_per_ip` | 4 | Connections by address that have not finished their first two packets | Close, then ban if it goes on | Raise it if many players share an address. |
| `status_per_10s`, `status_burst` | 5, 8 | Server list requests by address in 10 seconds | Ban | Raise them if players who share an address are banned as `status_rate`. |
| `login_per_60s`, `login_burst` | 3, 5 | Logins by address in 60 seconds | Ban | Raise them if players who share an address are banned as `login_rate`. |
| `username_login_per_60s`, `username_login_burst` | 5, 8 | Logins by username in 60 seconds, from any address | Close | Rarely. |
| `max_ratelimit_entries` | 65536 (maximum) | Entries in each table of addresses or names that these limits use. The oldest go first | | Lower it only to save memory. |

**UDP sessions.**

| Option | Default | Limits | When to change it |
| --- | --- | --- | --- |
| `max_udp_sessions` | 4096, up to 65536 | Sessions of all routes | Raise it for more than a few hundred UDP players. |
| `max_udp_sessions_per_ip` | 16 | Sessions by address. A Bedrock player needs a new one for each join and each change of address, and old ones stay for `udp_session_timeout_secs` | Raise it if many players share an address and `udp_limit` goes up. |
| `udp_session_timeout_secs` | 30 | Time without traffic before a session ends. With `validate_stun`, only traffic from the backend counts | Leave it. A higher value keeps dead sessions in the limits. |

**Bedrock signaling.** None of these limits leads to a ban, except for `signaling_timeout_ms`.

| Option | Default | Limits | When to change it |
| --- | --- | --- | --- |
| `signaling_timeout_ms` | 3000 | Time for the first request. A partial request is then banned. A connection that sent nothing is only closed | Raise it for slow links. |
| `signaling_per_10s`, `signaling_burst` | 20, 30 | Connections by address in 10 seconds, and every further request on them. One join takes two or three | Raise them if many players share an address and `signaling_rate` goes up. |
| `max_signaling_connections` | 1024, up to 65536 | Open connections on each signaling route | Rarely. |
| `max_signaling_per_ip` | 8 | Open connections by address, over all signaling routes | Like `signaling_per_10s`. |
| `signaling_grant_ttl_secs` | 60 | How long an answered join may open UDP sessions. It stays valid while a session is open | Leave it. |
| `max_signaling_grants` | 4096, up to 65536 | Joins that the proxy remembers. The oldest unused one goes first | Raise it together with `max_udp_sessions`. |
| `max_signaling_grants_per_ip` | 16 | The same by address | Raise it together with `max_udp_sessions_per_ip`. |
| `signaling_resume_secs` | 30, from 0 to 300 | How long players in game may [continue after a proxy restart](OPERATIONS.md#bedrock-sessions) | `0` turns this off. Every Bedrock player then has to join again after a restart. |

**If you raise `global_conn_per_sec` beyond about 230**, short connections can use up the local ports for one backend. Linux offers 28,232 of them by default and keeps each for 60 seconds after the connection. In a measurement, new connections became slow above about 235 per second to one backend, when half of the ports were in use, and failed above about 470 per second. The proxy then logs [`no local port for backend`](OPERATIONS.md#logs). Setting `net.ipv4.tcp_tw_reuse = 1` on the proxy host avoids this, but applies to all outgoing connections of the host. See [deploy/99-mc-proxy.conf](../deploy/99-mc-proxy.conf).

## `geoip`

Filters by country or by network operator (ASN), with MaxMind GeoLite2 databases. You need a free MaxMind account to get them. Put the files in `config/geoip/` and make them [readable](DEPLOYMENT.md#7-create-directories-and-set-permissions). Update them with a tool such as `geoipupdate`, and then reload.

| Option | Type | Default | Sample | Meaning |
| --- | --- | --- | --- | --- |
| `country_mode` | `"disabled"`, `"allowlist"` or `"blocklist"` | `"disabled"` | same | `"allowlist"` lets in only `countries`. `"blocklist"` keeps them out. |
| `countries` | list of strings | `[]` | `["US", "CA"]` | Two-letter ISO country codes in capitals. |
| `country_db_path` | path | `"/etc/mc-proxy/geoip/GeoLite2-Country.mmdb"` | same | Opened only while `country_mode` is on. |
| `asn_mode` | as above | `"disabled"` | same | The same for `asns`. Use `"blocklist"` to keep out hosting companies. `"allowlist"` lets in **only** the listed networks. |
| `asns` | list of numbers | `[]` | `[14061, 16509]` | Network numbers. The sample names DigitalOcean and Amazon. |
| `asn_db_path` | path | `"/etc/mc-proxy/geoip/GeoLite2-ASN.mmdb"` | same | Opened only while `asn_mode` is on. |
| `ban_ttl_secs` | seconds, up to 31,536,000 | `3600` | same | How long a TCP connection that fails a filter is banned. UDP packets are only dropped. |

* **An empty `countries` with `"allowlist"` bans everyone** who is not in `allowlist_cidrs`.
* An address that the database does not know fails an allowlist and passes a blocklist.
* A country allowlist also bans server list sites that check from elsewhere, and they then show your server as offline. Add the addresses of the monitors you need to `allowlist_cidrs`.

```toml
[geoip]
country_mode = "allowlist"
countries = ["US", "CA"]
```

## `external_blocklists`

Lists of networks that the kernel drops on all ports of the proxy.

| Option | Type | Default | Sample | Meaning, and when to change it |
| --- | --- | --- | --- | --- |
| `enabled` | boolean | `false` | same | Turns the lists on. |
| `sources` | list of strings | `["https://www.spamhaus.org/drop/drop_v4.json"]` | not set | HTTPS URLs and local files, up to 64. Your own value **replaces** the default, so name Spamhaus DROP as well if you want to keep it. |
| `refresh_interval_secs` | seconds, up to 31,536,000 | `86400` | same | How often to read all sources again. Lower it for a list that changes often. Lists from `spamhaus.org` are still downloaded at most once a day, as Spamhaus asks. |
| `max_entries` | 1 to 250,000 | `250000` | same | Entries of all sources together. Lower it on a host with little memory. |

The default is the [Spamhaus DROP list](https://www.spamhaus.org/drop/terms/), (c) The Spamhaus Project. It is free to use and names networks under the control of criminals.

To add a list of your own, create `config/feeds/local_blocklist.txt`:

```toml
[external_blocklists]
enabled = true
sources = [
  "https://www.spamhaus.org/drop/drop_v4.json",
  "/etc/mc-proxy/feeds/local_blocklist.txt",
]
```

**Format.** One address or network in each line, with `#` or `;` comments, or Spamhaus DROP JSON. Lines that are not valid are skipped. A source with text but no valid entry, such as an error page, is refused.

**Local files** must exist and be readable, or the proxy does not start or reload. They may be empty. Reload after you edit one, otherwise the change waits for the next refresh.

**Downloads** must use HTTPS, with a certificate from a public authority. Each has 20 seconds, and a whole update takes at most 50. An empty or incomplete download is refused, and so is a response that neither states its length nor uses chunks. All sources together may have 10 MiB.

[Blocklist updates](OPERATIONS.md#blocklist-updates) explains what happens when a download fails or the lists are too long.

## Command line and environment

```text
mc-proxy [--config FILE] [--admin-socket PATH] [COMMAND]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--config FILE` | `config.toml` in the current directory. The image uses `/etc/mc-proxy/config.toml` | The config to run with. For a command, the config that names the admin socket. |
| `--admin-socket PATH` | from the config | For commands only: the socket of the running proxy. Use it if the config no longer parses. If the config cannot be read, the default socket path is used. |
| `-h`, `--help` | | Shows help. |
| `-V`, `--version` | | Shows the version. |

Without a command, the program runs the proxy.

`check` tests the config without starting the proxy, touching the firewall or downloading anything. It also opens the GeoIP databases and local blocklists that are turned on. It exits with status 0 if all is well, with 1 and the error if not, and with 2 if the command line itself is wrong. See [Test the config](DEPLOYMENT.md#8-test-the-config) for what it cannot find.

The other commands talk to a running proxy:

| Command | Meaning |
| --- | --- |
| `status` | Show counters. Fails if the proxy does not answer. |
| `reload` | Load the config again. |
| `ban IP SECONDS [REASON] [--force]` | Ban an address for 1 to 31,536,000 seconds. The reason goes to the log and is `manual` by default. |
| `unban IP` | Lift a ban. |

[Admin commands](OPERATIONS.md#admin-commands) has examples.

| Environment variable | Meaning |
| --- | --- |
| `RUST_LOG` | How much to log. `info` by default, also in the Compose file. `info,mc_proxy=debug` also shows why single connections closed. |
| `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` | The usual variables for an outgoing proxy. They apply only to blocklist downloads. |

Set variables under `environment` in the Compose file, and run `docker compose up -d` to apply them. This restarts the proxy.

## Backend with WireGuard Minecraft and Proxy Protocol Support

Two mods can do the backend's part without root, for example on Pterodactyl:

* [WireGuard Minecraft](https://github.com/ike2117/wireguard-minecraft) opens the tunnel from inside the server. It replaces `wg-quick` on the backend.
* [Proxy Protocol Support](https://modrinth.com/mod/proxy-protocol-support) gives a Fabric, Forge or NeoForge server the real player addresses. Paper and Velocity have this built in and do not need it.

The proxy host is set up as usual. Java has been tried with both mods. Bedrock and voice chat have not.

### Addresses

| Where | Setting | Value |
| --- | --- | --- |
| `wireproxy.conf`, `[Interface]` | `Address` | `10.10.0.2/32` |
| `wireproxy.conf`, `[Peer]` | `PublicKey` | the proxy host's key, from `/etc/wireguard/wg0.pub` |
| `wireproxy.conf`, `[Peer]` | `Endpoint` | `<PROXY_PUBLIC_IP>:51820` |
| `wireproxy.conf`, `[Peer]` | `AllowedIPs` | `10.10.0.1/32` |
| Proxy host, `/etc/wireguard/wg0.conf` | `PublicKey` of the peer | the mod's key, from `wireguard.pub` next to `wireproxy.conf` |
| `config/proxy_protocol_support.json` | `enableProxyProtocol` | `true` |
| `config/proxy_protocol_support.json` | `proxyServerIPs` | `["127.0.0.1"]` |

The tunnel hands every connection to the server from `127.0.0.1`. So wherever the backend asks for the address of the proxy, enter **`127.0.0.1`**, not `10.10.0.1` and not the public address. This also applies to Paper, Velocity and Geyser. In mc-proxy, `target` keeps the tunnel address `10.10.0.2`.

Trusting `127.0.0.1` is only safe if nothing else can connect from there. On a shared host, other local users could send a forged player address.

### Ports

Each mc-proxy `target` port must equal the `ListenPort` of a tunnel section, and `Target` must be the port the service really listens on:

| Service | Players connect to | mc-proxy `target` | Tunnel section | `ListenPort` | `Target` |
| --- | --- | --- | --- | --- | --- |
| Java | 25565/TCP | `10.10.0.2:25566` | `[TCPServerTunnel]` | `25566` | `127.0.0.1:25565` |
| Bedrock signaling | 19132/TCP | `10.10.0.2:19132` | `[TCPServerTunnel]` | `19132` | `127.0.0.1:19132` |
| Bedrock game | 19132/UDP | `10.10.0.2:19132` | `[UDPServerTunnel]` | `19132` | `127.0.0.1:19132` |
| Voice chat | 24454/UDP | `10.10.0.2:24454` | `[UDPServerTunnel]` | `24454` | `127.0.0.1:24454` |

The Java `ListenPort` can be any port, as long as both sides agree. With `ListenPort = 8100`, set `target = "10.10.0.2:8100"`. `Target` is `server-port` from `server.properties`. These tunnel ports need no firewall rule, because they exist only inside the tunnel.

A Java server on port 25565 then has this in `wireproxy.conf`, below `[Interface]` and `[Peer]`:

```ini
[TCPServerTunnel]
ListenPort = 25566
Target = 127.0.0.1:25565
```

and this on the proxy:

```toml
[routes."mc.example.com"]
target = "10.10.0.2:25566"
proxy_protocol = true
```

If the server list gets no answer, set `proxy_protocol = false` and reload. If it answers now, the server is not accepting the header: check the Proxy Protocol Support settings, then turn it back on.

