# Deployment

[README](../README.md) · **Deployment** · [Configuration](CONFIGURATION.md) · [Operations](OPERATIONS.md)

Follow steps 1–10 in order to get one Java Minecraft server running behind a Linux VPS with Docker and WireGuard. Optional extras (Bedrock, voice chat, modded servers, upgrades) are at the bottom. On a new Ubuntu 24.04 VPS, [cloud-init](#cloud-init-ubuntu-2404) can do most of the VPS work for you.

Placeholders used below:

| Placeholder | Meaning |
| --- | --- |
| `mc.example.com` | Hostname players type to join |
| `<PROXY_PUBLIC_IP>` | Public IPv4 address of the VPS |
| `10.10.0.1` | VPS address inside the WireGuard tunnel |
| `10.10.0.2` | Home server address inside the WireGuard tunnel |

<details>
<summary><strong>Contents</strong></summary>

* Setup steps: [1. Requirements](#1-check-requirements) · [2. Firewall](#2-open-firewall-ports) · [3. WireGuard](#3-connect-vps-and-home-server-with-wireguard) · [4. Java server](#4-configure-the-java-server) · [5. Get mc-proxy](#5-get-mc-proxy) · [6. Config](#6-write-the-config) · [7. Permissions](#7-set-directory-permissions) · [8. Validate](#8-validate-the-config) · [9. Dry run](#9-start-in-dry-run-mode-and-join) · [10. Enforce](#10-turn-on-enforcement)
* [Optional setups](#optional-setups): [Bedrock (Geyser)](#bedrock-through-geyser) · [Voice chat](#voice-chat) · [Extra / modded Java](#extra-or-modded-java-servers) · [Build from source](#build-from-source) · [Cloud-init](#cloud-init-ubuntu-2404) · [Kernel tuning](#kernel-tuning) · [Non-root backend](#non-root-backend-mods) · [Docker `userns-remap`](#docker-userns-remap) · [Upgrade & rollback](#upgrade-and-rollback) · [Remove](#remove) · [Run without Docker](#run-without-docker)

</details>

## 1. Check requirements

**Where:** VPS and home server

* **VPS:** Linux with nftables, a public IPv4 address, root Docker with Compose (`docker compose`), `git`, and `wireguard-tools`.
* **Home server:** Linux with `wireguard-tools` (for non-root/Pterodactyl hosting, see [Non-root backend](#non-root-backend-mods)).

> [!NOTE]
> * Rootless Docker does not work with `dry_run = false` (no host `NET_ADMIN`).
> * Only one mc-proxy instance can run per network namespace (it owns `inet mc_stealth_proxy`).
> * Do not put a CDN, load balancer, or another proxy in front of mc-proxy—everyone would share one IP and get banned together.

On Ubuntu or Debian, install the tools like this (for Docker, follow [Docker's install guide](https://docs.docker.com/engine/install/)):

```sh
sudo apt update
sudo apt install wireguard-tools git   # VPS
sudo apt install wireguard-tools       # home server
```

## 2. Open firewall ports

**Where:** VPS (and your hosting provider's firewall)

Allow these inbound from anywhere:

| Port | Protocol | Purpose |
| --- | --- | --- |
| `25565` | TCP | Java Edition |
| `51820` | UDP | WireGuard tunnel |
| `19132` | TCP & UDP | Bedrock (only if used) |
| `24454` | UDP | Simple Voice Chat (only if used) |

Leave `9090/tcp` (metrics) closed; it only binds to loopback.

**Where:** Home server

Allow game ports (`25566/tcp`, plus `19132/tcp`, `19132/udp`, `24454/udp` if used) **only from `10.10.0.1`**. If the game server runs in Docker, bind published ports to the tunnel IP (e.g. `10.10.0.2:25566:25566`) because Docker can bypass host firewalls. No router port forwarding is needed at home.

## 3. Connect VPS and home server with WireGuard

Skip this step if the Minecraft server runs on the VPS itself (use `127.0.0.1` everywhere `10.10.0.1`/`10.10.0.2` appears, and give the server port `25566`).

**Where:** Both machines

The tunnel interface is called `mc-proxy`, so it does not clash with a WireGuard setup you already have. Check that `10.10.0.0/24` is unused (`ip route`), and that nothing else on the VPS listens on UDP `51820` (`sudo ss -lnup`). Then generate a key pair on **each** machine (only exchange the `.pub` keys):

> [!NOTE]
> Installs made with version 0.1.0 use `wg0`: keep it, and read `wg0` wherever this guide says `mc-proxy` as the interface.

```sh
sudo install -d -m 700 /etc/wireguard
sudo sh -c 'cd /etc/wireguard && umask 077 && { test -e mc-proxy.key || wg genkey > mc-proxy.key; } && wg pubkey < mc-proxy.key > mc-proxy.pub'
sudo cat /etc/wireguard/mc-proxy.pub    # the public key, for the other machine
sudo cat /etc/wireguard/mc-proxy.key    # the private key, for this machine's mc-proxy.conf
```

Create each file below with `sudo nano /etc/wireguard/mc-proxy.conf`, then run `sudo chmod 600 /etc/wireguard/mc-proxy.conf`.

**Where:** VPS — `/etc/wireguard/mc-proxy.conf` (replace `<...>`):

```ini
[Interface]
Address = 10.10.0.1/24
ListenPort = 51820
MTU = 1420
PrivateKey = <VPS_PRIVATE_KEY>

[Peer]
PublicKey = <HOME_PUBLIC_KEY>
AllowedIPs = 10.10.0.2/32
```

**Where:** Home server — `/etc/wireguard/mc-proxy.conf` (replace `<...>`):

```ini
[Interface]
Address = 10.10.0.2/32
MTU = 1420
PrivateKey = <HOME_PRIVATE_KEY>

[Peer]
PublicKey = <VPS_PUBLIC_KEY>
Endpoint = <PROXY_PUBLIC_IP>:51820
AllowedIPs = 10.10.0.1/32
PersistentKeepalive = 25
```

**Where:** VPS first, then home server

```sh
sudo systemctl enable --now wg-quick@mc-proxy
```

**Check on VPS:**

```sh
sudo wg show mc-proxy
ip route get 10.10.0.2
```

You should see a recent `latest handshake:` line and a route via `dev mc-proxy src 10.10.0.1`. (Templates live in [deploy/wireguard/](../deploy/wireguard/).)

## 4. Configure the Java server

**Where:** Home server

Set `server-port=25566` and keep `online-mode=true` in `server.properties`.

Set PROXY protocol so the server sees real player IPs.

> [!WARNING]
> Both sides must match or nobody can join.

| Server | Backend setting | `proxy_protocol` in mc-proxy |
| --- | --- | --- |
| Paper | `proxies.proxy-protocol: true` in `config/paper-global.yml` | `true` |
| Velocity | `haproxy-protocol = true` under `[advanced]` in `velocity.toml` | `true` |
| Fabric / Forge / NeoForge with a PPv2 mod | Trust `10.10.0.1` in the mod config | `true` |
| Vanilla / plain Forge / plain NeoForge | None (not supported) | `false` |

* With Paper/Velocity enabled, direct LAN connections without the proxy stop working.
* With `proxy_protocol = false`, the server sees `10.10.0.1` for everyone. Do not use IP bans there, and leave `prevent-proxy-connections=false`.
* Restart the Java server after editing its config.

## 5. Get mc-proxy

**Where:** VPS

```sh
git clone https://github.com/ike2117/mc-proxy.git
cd mc-proxy
docker compose pull
```

All remaining commands on the VPS run from this directory. If `docker` says permission denied, put `sudo` in front of it. (Image: `ghcr.io/ike2117/mc-proxy:0.2.1` for AMD64 and ARM64. To build locally instead, see [Build from source](#build-from-source).)

## 6. Write the config

**Where:** VPS

Create `config/config.toml` with the following. Git ignores this file, so upgrades leave it alone. Every option is shown in [config.example.toml](../config/config.example.toml).

```toml
listen_addr = "0.0.0.0:25565"
dry_run = true # Switched off in step 10
allowlist_cidrs = ["127.0.0.1/32", "10.10.0.0/24"]
metrics_addr = "127.0.0.1:9090"

[routes."mc.example.com"]
target = "10.10.0.2:25566"
proxy_protocol = true # false if your backend does not support it (step 4)
```

List every hostname players use (including DNS SRV targets). Player usernames must be 3–16 ASCII letters, digits, or underscores. See [CONFIGURATION.md](CONFIGURATION.md) for all options.

## 7. Set directory permissions

**Where:** VPS

```sh
mkdir -p config/feeds config/geoip
sudo install -d -o root -g root -m 700 run
chmod 755 config config/feeds config/geoip
chmod 644 config/config.toml
```

> [!CAUTION]
> `run/` must be owned by root with mode `700` (anyone who can write there controls the proxy). Files in `config/` must be world-readable (`644`) or root-owned—run `chmod 644 config/geoip/*.mmdb` after updating GeoIP databases.

## 8. Validate the config

**Where:** VPS

```sh
docker compose run --rm mc-proxy check
```

You should see `config config.toml is valid`. If it exits 1, fix the reported error (see [troubleshooting](OPERATIONS.md#proxy-wont-start)).

This checks syntax, enabled GeoIP databases, enabled local blocklists, and overlapping listeners. It does not check busy ports, `run/` ownership, backend reachability, or remote blocklists.

## 9. Start in dry-run mode and join

**Where:** VPS

```sh
docker compose up -d
docker compose logs mc-proxy
docker compose exec mc-proxy mc-proxy status
```

You should see `"message":"listening"` in the logs, and `"ok":true` with `"dry_run":true` in `status`.

**Where:** DNS provider

> [!IMPORTANT]
> Create an `A` record for `mc.example.com` pointing to `<PROXY_PUBLIC_IP>`. Do **not** add an `AAAA` record (IPv4 only), and turn off any HTTP proxying.

**Where:** Game client (from a network not in `allowlist_cidrs`)

Join `mc.example.com` (by hostname, not IP). Then verify on the VPS:

```sh
docker compose exec mc-proxy mc-proxy status
docker compose logs mc-proxy | grep 'TCP denied'
```

You should see `active_tcp` >= 1 and your player's IP absent from `TCP denied`. If `proxy_protocol = true`, the backend log shows your real public IP.

## 10. Turn on enforcement

**Where:** VPS

After watching dry-run logs (for example, a day) and confirming real players aren't triggering bannable `TCP denied` reasons ([list](OPERATIONS.md#reasons-and-bans)), set `dry_run = false` in `config/config.toml` and reload:

```sh
docker compose exec mc-proxy mc-proxy reload
docker compose exec mc-proxy mc-proxy status
```

You should see `"dry_run":false`. Players stay connected.

**Test it** from a non-allowlisted machine you don't mind banning for 30 minutes:

```sh
curl -m 5 http://<PROXY_PUBLIC_IP>:25565/
```

`curl` should hang until timeout, and a second attempt should fail to connect. SSH is unaffected. Lift the test ban on the VPS:

```sh
docker compose exec mc-proxy mc-proxy unban <TEST_IP>
```

> [!WARNING]
> Do not point a plain TCP port check/uptime monitor at port 25565. Opening and closing without sending a Minecraft handshake triggers a 30-minute ban. Use a Minecraft-aware monitor or add its IP to `allowlist_cidrs`.

## Optional setups

### Bedrock through Geyser

Bedrock 26.60+ uses NetherNet: HTTP signaling on TCP 19132, then WebRTC game traffic on UDP 19132.

1. Update Geyser (needs `webrtc-proxy-protocol-relays`; tested with Geyser 2.13.0 build 1360).
2. Edit Geyser's `config.yml` and restart:

   ```yaml
   bedrock:
     address: 0.0.0.0
     port: 19132
     webrtc-port: 0
     transport: nethernet
     signaling:
       mode: builtin
       advertise-addresses:
         - "<PROXY_PUBLIC_IP>:19132"
   advanced:
     bedrock:
       haproxy-protocol-whitelisted-ips:
         - 10.10.0.1
       webrtc-proxy-protocol-relays:
         - 10.10.0.1
       validate-bedrock-login: true
     java:
       use-haproxy-protocol: true # Only if Paper/Java expects PROXY protocol
   ```

   * Use a literal IP in `advertise-addresses` (not a hostname; Geyser also refuses made-up example addresses).
   * Do not enable `signaling.builtin.https` (mc-proxy refuses TLS on this port).
   * Check Geyser's log for `Built-in signaling started on http://0.0.0.0:19132`.
   * Back up `nethernet/identity.pem` next to Geyser's config so players aren't re-prompted to trust the server.

3. Add both routes to `config/config.toml` and restart mc-proxy (`docker compose restart mc-proxy`):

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

4. Test from outside: `curl http://<PROXY_PUBLIC_IP>:19132/v1/join` should return JSON MOTD, and joining on port 19132 should increment `active_udp`.

Older RakNet clients need a separate route; see [CONFIGURATION.md](CONFIGURATION.md#old-bedrock-clients-raknet).

### Voice chat

For Simple Voice Chat, set `port=24454` and leave `voice_host` empty. Add to `config/config.toml` and restart mc-proxy:

```toml
[[udp_routes]]
name = "simple-voice-chat"
listen_addr = "0.0.0.0:24454"
target = "10.10.0.2:24454"
proxy_protocol = false
require_active_tcp = true
```

Only IPs logged in over Java can send UDP to this route.

### Extra or modded Java servers

Add another `[routes."..."]` block. For Forge/NeoForge without a PPv2 mod, set `proxy_protocol = false`:

```toml
[routes."modded.example.com"]
target = "10.10.0.3:25567"
proxy_protocol = false
```

Give the second WireGuard peer `10.10.0.3/32` and add a matching `[Peer]` block on the VPS.

### Build from source

Create `docker-compose.override.yml` in the repo directory:

```yaml
services:
  mc-proxy:
    image: mc-proxy:local
    pull_policy: build
```

Then run `docker compose build` instead of `docker compose pull`. Building downloads over 1 GB of toolchain files.

### Cloud-init (Ubuntu 24.04)

[deploy/cloud-init.yaml](../deploy/cloud-init.yaml) automates the VPS side of the steps above, up to starting in dry-run mode, in `/opt/mc-proxy`. Edit `MC_HOSTNAMES` (and optionally `BACKEND_PUBLIC_KEY`) at the top, paste it into VPS user data, and open the provider firewall ports from step 2. Afterward:

```sh
cloud-init status --wait
sudo cat /root/mc-proxy-next-steps.txt
```

If setup fails, check `/var/log/cloud-init-output.log`, fix `/etc/mc-proxy-setup.env`, and re-run `sudo mc-proxy-setup`. It never overwrites an existing config. To generate it again from the settings, delete `/opt/mc-proxy/config/config.toml` first.

### Kernel tuning

[deploy/99-mc-proxy.conf](../deploy/99-mc-proxy.conf) increases queues and UDP buffers and enables BBR (applies host-wide). Check `sysctl net.ipv4.tcp_available_congestion_control` or `modinfo tcp_bbr`, then:

```sh
sudo install -m 644 deploy/99-mc-proxy.conf /etc/sysctl.d/
sudo sysctl --system
```

### Non-root backend (mods)

Use this if you cannot run `wg-quick` on the game server, for example on Pterodactyl. Two mods do the work instead:

* [WireGuard Minecraft](https://github.com/ike2117/wireguard-minecraft) opens the tunnel from inside the server.
* [Proxy Protocol Support](https://modrinth.com/mod/proxy-protocol-support) gives Fabric, Forge and NeoForge the players' real IPs. Paper and Velocity have this built in.

Do the VPS parts of steps 1–10 as written, and these instead of the home server parts of steps 1–4. This example uses a server listening on port `25565` (`server-port` in `server.properties`). Only Java has been tested this way.

**1. Where:** Game server. Install both mods, then start the server once. WireGuard Minecraft creates `wireproxy.conf`, `wireguard.key` and `wireguard.pub`. A warning that the tunnel did not start is normal at this point.

| Server | Folder with those files |
| --- | --- |
| Fabric, Forge, NeoForge | `config/wireguard-minecraft/` |
| Paper | `plugins/WireGuardMinecraft/` |
| Velocity | `plugins/wireguard_minecraft/` |

**2. Where:** Game server. Replace `wireproxy.conf` with this. You do not need a `PrivateKey` line, because the mod uses `wireguard.key`.

```ini
[Interface]
Address = 10.10.0.2/32
MTU = 1420

[Peer]
PublicKey = <VPS_PUBLIC_KEY>
Endpoint = <PROXY_PUBLIC_IP>:51820
AllowedIPs = 10.10.0.1/32
PersistentKeepalive = 25

# Java. ListenPort is what mc-proxy connects to, Target is your server-port.
[TCPServerTunnel]
ListenPort = 25566
Target = 127.0.0.1:25565
```

For Bedrock or voice chat, also add the parts you need:

```ini
# Bedrock needs both of these
[TCPServerTunnel]
ListenPort = 19132
Target = 127.0.0.1:19132

[UDPServerTunnel]
ListenPort = 19132
Target = 127.0.0.1:19132

# Simple Voice Chat
[UDPServerTunnel]
ListenPort = 24454
Target = 127.0.0.1:24454
```

**3. Where:** VPS. In `/etc/wireguard/mc-proxy.conf`, use the key from the game server's `wireguard.pub`:

```ini
[Peer]
PublicKey = <KEY_FROM_wireguard.pub>
AllowedIPs = 10.10.0.2/32
```

Then run `sudo systemctl restart wg-quick@mc-proxy`.

**4. Where:** Game server. Tell the server to trust `127.0.0.1`, because that is where tunnel connections come from. **Do not use `10.10.0.1` here.**

* Fabric, Forge, NeoForge: in `config/proxy_protocol_support.json`, change these two settings and leave the rest:

  ```json
  {
    "enableProxyProtocol": true,
    "proxyServerIPs": ["127.0.0.1"]
  }
  ```

* Paper or Velocity: turn on PROXY protocol as in [step 4](#4-configure-the-java-server).
* Geyser: use `127.0.0.1` in place of `10.10.0.1` in [its config](#bedrock-through-geyser).

> [!WARNING]
> Trusting `127.0.0.1` is only safe if no one else can run programs on that machine.

**5. Where:** Game server, then VPS. Restart the game server. On the VPS, `sudo wg show mc-proxy` should list a `latest handshake:`. In mc-proxy's config the route is the same as in step 6:

```toml
[routes."mc.example.com"]
target = "10.10.0.2:25566"
proxy_protocol = true
```

### Docker `userns-remap`

If Docker uses `userns-remap`, add `userns_mode: host` to `docker-compose.override.yml`. Keep `run/` owned by root. (Untested.)

### Upgrade and rollback

Restarts disconnect Java players and clear all bans; Bedrock players usually resume. With cloud-init, run these in `/opt/mc-proxy` and put `sudo` in front of each command.

```sh
docker compose exec mc-proxy mc-proxy --version   # note current version (or tag local image)
git pull --ff-only
docker compose pull                               # or: docker compose build
docker compose run --rm mc-proxy check
docker compose up -d                              # only if check passed
```

Your `config/config.toml` is not touched. Check [CONFIGURATION.md](CONFIGURATION.md) if `check` reports unknown options.

`./mc-proxy update` does all this, with `docker compose build` unless you add `--pull`, and then waits until the new proxy is healthy. It keeps the last working image as `mc-proxy:previous`. With `pull_policy: always` (or `daily` and the like), it still checks and starts its own build, but needs a Docker Compose whose `docker compose run --help` lists `--pull`. Otherwise it stops before building.

To roll back, pin the previous `image:` in `docker-compose.override.yml` and run `docker compose up -d --no-build`. If you [build from source](#build-from-source), this replaces the `image:` there, and `pull_policy` has to go as well. Put both back before the next upgrade, or remove the pin if there were none.

#### Once, if your copy tracks `config.toml`

Version 0.1.0 kept `config/config.toml` in git, so a plain pull fails or removes it. Do this once in place of `git pull`, then continue with `docker compose pull`.

> [!CAUTION]
> `git reset --hard` discards every local commit and every edit to tracked files. If you changed anything besides the config, save that too.

```sh
cp -p config/config.toml config.toml.bak
git fetch
git reset --hard origin/main
mv config.toml.bak config/config.toml
```

If you installed with cloud-init, also run `sudo rm /usr/local/sbin/mc-proxy-setup`. The old copy of that script would overwrite your config if you ran it again.

### Remove

```sh
docker compose down
```

If killed before cleanup, remove the leftover table:

```sh
sudo nft delete table inet mc_stealth_proxy
```

### Run without Docker

Build with `cargo build --release --locked` (`target/release/mc-proxy`). It needs `CAP_NET_ADMIN`, `nft` at exactly `/usr/sbin/nft`, `--config /full/path/to/config.toml`, and an owned directory for `admin_socket`. No systemd unit is included.
