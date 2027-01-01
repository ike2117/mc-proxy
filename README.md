# mc-proxy

mc-proxy is a reverse proxy for Minecraft servers that you host yourself. It runs on a Linux host with a public IPv4 address and passes players on to a server somewhere else, usually at home.

## Why it exists

A Minecraft server on a public address is found within hours. Scanners walk through the whole IPv4 space, list what they find, and bots then try to join. Opening a port at home also shows your home address to everyone.

mc-proxy makes a small private server hard to find and hard to abuse:

* **Scanners get silence.** A connection that does not ask for your hostname in valid Minecraft protocol is banned in the Linux kernel. The ban comes before the connection is closed, so the other side sees no disconnect, and after it no packet gets an answer.
* **Your server stays private.** The proxy reaches it over a [WireGuard](https://www.wireguard.com/) tunnel that your server opens. You open no port at home, and players only ever see the address of the proxy.
* **Java, Bedrock and voice chat** go through the same proxy, and your server can still see the real address of each player.

It is for people who run a server for friends or a small community and have a small Linux host in front of it. It suits a server with a known hostname. It does not suit one that wants to be found through scanning sites.

### What it does not do

* **It does not make the server invisible.** A port scan still sees that the Java port accepts TCP connections. Anyone who knows or guesses your hostname gets the normal server status.
* **The Bedrock port answers anyone** who asks for the server status. Bedrock clients need that, so this port cannot be hidden.
* **It does not absorb large attacks.** A flood that fills the network link of the proxy host takes the server offline.
* **It does not check accounts.** Keep `online-mode` and your whitelist on.
* **Bans hit an address, not a person.** Players behind the same public address share its bans and limits.
* **IPv4 only.**

See [what an attacker can still do](docs/OPERATIONS.md#what-an-attacker-can-still-do) for the full list, and [what has not been tested](docs/OPERATIONS.md#what-has-not-been-tested).

## How it fits together

```text
                       public internet                     WireGuard tunnel
                                                          (opened by backend)

 Java players ----- TCP 25565 -----> +------------+
                                     |            | ----> 10.10.0.2:25566  Paper or Velocity
 Bedrock players -- TCP 19132 -----> |  mc-proxy  | ----> 10.10.0.2:19132  Geyser (signaling)
                 -- UDP 19132 -----> |            | ----> 10.10.0.2:19132  Geyser (game)
 Voice chat ------- UDP 24454 -----> | nftables   | ----> 10.10.0.2:24454  voice chat mod
                                     |            | ----> 10.10.0.3:25567  second server
 Scanners --------- anything ------X +------------+
                    dropped           10.10.0.1
```

For Java, the proxy reads the first two packets, checks them, and passes the original bytes on. The rest of the connection is copied without being decrypted. A backend can also run on the proxy host itself. Then you need no tunnel.

## Features

* Routing by hostname to several Java servers, including modded clients
* Kernel bans with nftables, with a reason and a duration for each kind of violation
* Rate limits by address and by username, and connection limits
* Bedrock through [Geyser](https://geysermc.org/) over NetherNet, with a check that each game session belongs to a real join
* UDP for voice chat, only for addresses that are logged in over Java
* PROXY protocol v2, so that the backend sees real player addresses
* Optional filters: [Spamhaus DROP](https://www.spamhaus.org/drop/terms/) or your own blocklists, countries, and network operators (ASN)
* Reload without disconnecting Java players, a dry-run mode, a command line for bans, JSON logs and Prometheus metrics
* A container image without a shell that runs with a read-only root and only the `NET_ADMIN` capability

## Quick start

This runs the proxy on your own machine, to see how it behaves. It uses dry-run mode, listens only on `127.0.0.1` and does not touch the firewall. You need Linux, `curl` and Rust 1.85 or newer. Run it from a checkout of this repository.

1. Build it, write a small config and start it:

   ```sh
   cargo build --locked
   mkdir -p -m 700 run
   cat > run/local.toml <<'TOML'
   listen_addr = "127.0.0.1:25565"
   admin_socket = "run/local.sock"
   dry_run = true
   strict_hostname = false

   [default_backend]
   target = "127.0.0.1:25566"
   TOML
   target/debug/mc-proxy --config run/local.toml
   ```

   To only test a config, add `check` to the last command.

2. In a second terminal, in the same directory, ask for its status and then act like a scanner:

   ```sh
   target/debug/mc-proxy --config run/local.toml status
   curl http://127.0.0.1:25565/
   ```

   The status shows `"ok":true`. `curl` fails, and the proxy logs `"TCP denied"` with the reason `malformed`. Outside dry-run mode, this would have been a ban of 30 minutes.

3. If you have a Java server, set `server-port=25566` in its `server.properties` and start it on the same machine. Then join `127.0.0.1` in the game.

Stop the proxy with Ctrl+C.

For a real server, follow the [deployment guide](docs/DEPLOYMENT.md) from start to finish.

## Documentation

| Document | Read it to |
| --- | --- |
| [Deployment](docs/DEPLOYMENT.md) | get from an empty host to a player in game, and upgrade later |
| [Configuration](docs/CONFIGURATION.md) | look up an option, its default and when to change it |
| [Operations and security](docs/OPERATIONS.md) | run it: commands, bans, logs, metrics, troubleshooting and known limits |
| [HANDOFF.md](docs/HANDOFF.md), [NETHERNET-PLAN.md](docs/NETHERNET-PLAN.md) | developer background: the original specification, and the design and test history of Bedrock support |

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
docker compose config --quiet
docker build -t mc-proxy:test .
tests/nftables.sh mc-proxy:test       # real nftables rules, reload and shutdown
tests/feed-failure.sh mc-proxy:test   # failed downloads, stored lists, file permissions
tests/feed-scale.sh mc-proxy:test     # reloads with 250,000 ranges
tests/ban-capacity.sh mc-proxy:test   # a full ban set
tests/slow-listing.sh mc-proxy:test   # slow status and metrics
tests/https-feed.sh mc-proxy:test     # optional, downloads a list from Cloudflare
```

`cargo test` uses mock backends and an in-memory firewall. The scripts run in disposable network namespaces and leave the firewall of the host alone. The databases in `tests/fixtures/` hold made-up records.

On pull requests and on `main`, [CI](.github/workflows/ci.yml) runs the Cargo commands, builds the image and runs `nftables.sh`, `feed-failure.sh` and `slow-listing.sh`. The other scripts depend on the speed of the machine or on the Internet, so run them yourself before a release.

To release a version, set it in `Cargo.toml`, `Cargo.lock`, `docker-compose.yml` and the [deployment guide](docs/DEPLOYMENT.md#5-get-mc-proxy), then push a tag such as `v0.1.0`. The [release workflow](.github/workflows/release.yml) repeats the CI checks and publishes the image for AMD64 and ARM64 to `ghcr.io/ike2117/mc-proxy`.

The Dockerfile can build for AMD64 and ARM64. For both at once, use a Buildx builder that supports them:

```sh
docker buildx build --platform linux/amd64,linux/arm64 --output type=oci,dest=mc-proxy.tar .
```

## License

See [LICENSE](LICENSE).
