# mc-proxy

[![CI](https://github.com/ike2117/mc-proxy/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ike2117/mc-proxy/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ike2117/mc-proxy)](https://github.com/ike2117/mc-proxy/releases)
[![License: AGPL-3.0](https://img.shields.io/github/license/ike2117/mc-proxy)](LICENSE)
[![Rust 1.85+ (edition 2021)](https://img.shields.io/badge/Rust-1.85%2B_(edition_2021)-orange?logo=rust)](Cargo.toml)
[![ghcr.io](https://img.shields.io/badge/ghcr.io-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white)](https://github.com/ike2117/mc-proxy/pkgs/container/mc-proxy)

A Rust reverse proxy for self-hosted Minecraft servers. Run it on a small Linux VPS in front of your server at home so players only see the VPS address and scanners get dropped.

## Who it is for

People running a private or small community Minecraft server for players who know its hostname. It supports Java Edition, Bedrock through [Geyser](https://geysermc.org/) (NetherNet), and UDP voice chat mods over a [WireGuard](https://www.wireguard.com/) tunnel opened by your home server.

<p align="center"><img src="docs/network.svg" width="400" alt="Players reach mc-proxy with nftables on a Linux VPS via TCP 25565 (Java), TCP/UDP 19132 (Bedrock), and UDP 24454 (voice chat); scanners and anything else are dropped by nftables. mc-proxy forwards traffic over a WireGuard tunnel (10.10.0.1 to 10.10.0.2), opened by the home server, to the home Minecraft server (Paper, Geyser, modded, voice), with no port forwarding needed at home."></p>

No port forwarding is needed at home, and your server can still see each player's real IP address via PROXY protocol v2.

## Live screen

Run `docker compose exec mc-proxy mc-proxy attach` on the VPS (or `./mc-proxy`) to watch events, see who is online, and ban or kick from your terminal ([live screen reference](docs/OPERATIONS.md#live-screen)):

![The mc-proxy live screen: events on the left, players Notch and SethBling on the right with the selected player's face](docs/live-screen.svg)

Faces show with `--faces`, which sends the names of the Java players you select to Mojang. The picture alternates between two selected players, and its addresses are RFC 5737 documentation ranges.

## Main limits

* **Not invisible.** A scanner can still see that the Java port accepts TCP. Anyone who knows your hostname gets the normal server status.
* **Bedrock status is public.** `GET /v1/join` on port 19132 answers anyone because Bedrock clients require it.
* **Does not stop link-saturating DDoS.** Traffic is dropped only after it reaches the VPS.
* **Does not check accounts.** Keep `online-mode=true` and your whitelist enabled.
* **Bans apply per IPv4 address.** Players sharing a household or mobile NAT share bans and limits.
* **IPv4 only.**

> [!IMPORTANT]
> Read [known limits and attack surface](docs/OPERATIONS.md#known-limits) and [untested setups](docs/OPERATIONS.md#what-has-not-been-tested) before exposing a server.

## Shortcuts

`./mc-proxy` in the repo directory wraps the Docker commands. With no command it opens the live screen, and `./mc-proxy help` lists the rest. Commands like `./mc-proxy status` print text to read on a terminal, and JSON with `--json` or when a program reads the output.

`./mc-proxy update` fast-forwards the checkout, builds from source and checks the config. It asks before restarting a running proxy (`-y` skips the question), and does not restart when nothing changed. It reports success only once the new proxy is healthy and has run for 10 seconds, which it waits for up to 2 minutes. This also applies when nothing changed, so `update` never calls a broken proxy up to date. If that fails, it says so and how to roll back, but undoes nothing itself. The last image that ran healthily is kept as `mc-proxy:previous` for a rollback.

`./mc-proxy update --pull` downloads the prebuilt image instead of building. The image is the release named in `docker-compose.yml`, so it can be older than the source you just fetched. It does not work with settings that [build from source](docs/DEPLOYMENT.md#build-from-source).

If your copy is too old to know `--pull`, run `git ls-files config/config.toml` first. If it prints nothing, run `git pull --ff-only` once. If it prints the file name, as in version 0.1.0, do not pull, because that can delete your config. Follow [these steps](docs/DEPLOYMENT.md#once-if-your-copy-tracks-configtoml) instead.

To run it from anywhere:

```sh
sudo ln -s "$PWD/mc-proxy" /usr/local/bin/mc-proxy
```

> [!WARNING]
> The symlink runs whatever is in this checkout, so do not run it with `sudo` or as root if other users can write there.

## Where to go next

| Document | Purpose |
| --- | --- |
| [Deployment](docs/DEPLOYMENT.md) | Step-by-step setup from an empty VPS to a player joining |
| [Configuration](docs/CONFIGURATION.md) | Reference for every config option, CLI command, and env var |
| [Operations](docs/OPERATIONS.md) | Admin commands, bans, logs, metrics, troubleshooting, and security limits |
| [HANDOFF.md](docs/HANDOFF.md), [NETHERNET-PLAN.md](docs/NETHERNET-PLAN.md) | Developer spec and Bedrock/NetherNet design notes |
| [WEB-UI-PLAN.md](docs/WEB-UI-PLAN.md) | Unimplemented design plan for an optional web control panel |

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
docker compose config --quiet
docker build -t mc-proxy:test .
```

Integration and wrapper scripts live in `tests/`:

| Script | Purpose | Runs in CI |
| --- | --- | --- |
| `shortcuts.sh` | Checks the `./mc-proxy` wrapper with a fake `docker` | Yes |
| `nftables.sh`, `wireguard.sh`, `feed-failure.sh`, `slow-listing.sh` | Container integration tests (offline) | Yes |
| `feed-scale.sh`, `ban-capacity.sh` | Performance/capacity tests (machine-speed dependent) | No |
| `https-feed.sh` | Remote HTTPS blocklist test (requires Internet access) | No |

To release, bump the version in `Cargo.toml`, `Cargo.lock`, `docker-compose.yml`, and [DEPLOYMENT.md](docs/DEPLOYMENT.md#5-get-mc-proxy), then push a tag (e.g. `v0.2.1`).

## License

Licensed under the GNU Affero General Public License v3.0 — see [LICENSE](LICENSE).
