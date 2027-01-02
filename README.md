# mc-proxy

A Rust reverse proxy for self-hosted Minecraft servers. Run it on a small Linux VPS in front of your server at home so players only see the VPS address and scanners get dropped.

## Who it is for

People running a private or small community Minecraft server for players who know its hostname. It supports Java Edition, Bedrock through [Geyser](https://geysermc.org/) (NetherNet), and UDP voice chat mods over a [WireGuard](https://www.wireguard.com/) tunnel opened by your home server.

```text
  Players ── TCP 25565 (Java) ──────────► ┌────────────┐     WireGuard     ┌────────────────┐
          ── TCP/UDP 19132 (Bedrock) ───► │  mc-proxy  │ ─────────────────►│  Home server   │
          ── UDP 24454 (Voice chat) ────► │  nftables  │   10.10.0.1 ->    │  Paper/Geyser/ │
  Scanners ── anything else ────────────X └────────────┘   10.10.0.2       │  modded/voice  │
                                 dropped
```

No port forwarding is needed at home, and your server can still see each player's real IP address via PROXY protocol v2.

## Main limits

* **Not invisible.** A scanner can still see that the Java port accepts TCP. Anyone who knows your hostname gets the normal server status.
* **Bedrock status is public.** `GET /v1/join` on port 19132 answers anyone because Bedrock clients require it.
* **Does not stop link-saturating DDoS.** Traffic is dropped only after it reaches the VPS.
* **Does not check accounts.** Keep `online-mode=true` and your whitelist enabled.
* **Bans apply per IPv4 address.** Players sharing a household or mobile NAT share bans and limits.
* **IPv4 only.**

To see who is online and ban or kick from your terminal, run `docker compose exec mc-proxy mc-proxy attach` on the VPS ([live screen](docs/OPERATIONS.md#live-screen)).

See [known limits and attack surface](docs/OPERATIONS.md#known-limits) and [untested setups](docs/OPERATIONS.md#what-has-not-been-tested).

## Shortcuts

`./mc-proxy` in the repo directory wraps the Docker commands. With no command it opens the live screen, and `./mc-proxy help` lists the rest. Commands like `./mc-proxy status` print text to read on a terminal, and JSON with `--json` or when a program reads the output.

`./mc-proxy update` fast-forwards the checkout, builds from source and checks the config. It asks before restarting a running proxy (`-y` skips the question), and does not restart when nothing changed. It reports success only once the new proxy is healthy and has run for 10 seconds, which it waits for up to 2 minutes. This also applies when nothing changed, so `update` never calls a broken proxy up to date. If that fails, it says so and how to roll back, but undoes nothing itself. The last image that ran healthily is kept as `mc-proxy:previous` for a rollback.

To run it from anywhere: `sudo ln -s "$PWD/mc-proxy" /usr/local/bin/mc-proxy`. The link runs whatever is in this checkout, so do not run it with `sudo` or as root if other users can write there.

## Where to go next

| Document | Purpose |
| --- | --- |
| [Deployment](docs/DEPLOYMENT.md) | Step-by-step setup from an empty VPS to a player joining |
| [Configuration](docs/CONFIGURATION.md) | Reference for every config option, CLI command, and env var |
| [Operations](docs/OPERATIONS.md) | Admin commands, bans, logs, metrics, troubleshooting, and security limits |
| [HANDOFF.md](docs/HANDOFF.md), [NETHERNET-PLAN.md](docs/NETHERNET-PLAN.md) | Developer spec and Bedrock/NetherNet design notes |

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
docker compose config --quiet
docker build -t mc-proxy:test .
```

Integration scripts live in `tests/` (`nftables.sh`, `wireguard.sh`, `feed-failure.sh`, `feed-scale.sh`, `ban-capacity.sh`, `slow-listing.sh`, `https-feed.sh`), and `shortcuts.sh` checks the `mc-proxy` script with a fake `docker`. CI runs the Cargo checks, `shortcuts.sh`, image build, `nftables.sh`, `wireguard.sh`, `feed-failure.sh`, and `slow-listing.sh`.

To release, bump the version in `Cargo.toml`, `Cargo.lock`, `docker-compose.yml`, and [DEPLOYMENT.md](docs/DEPLOYMENT.md#5-get-mc-proxy), then push a tag (e.g. `v0.1.0`).

## License

See [LICENSE](LICENSE).
