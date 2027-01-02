# Deployment

This guide goes from an empty Linux host to a player in game. Follow the steps in order. Each one relies on the ones before.

The examples use these values. Replace them with yours.

| Example | Meaning |
| --- | --- |
| `mc.example.com` | the hostname that players type |
| `<PROXY_PUBLIC_IP>` | the address that players reach the proxy on |
| `10.10.0.1` | the proxy inside the tunnel |
| `10.10.0.2` | the Minecraft server ("backend") inside the tunnel |

**Contents**

1. [Check the hosts](#1-check-the-hosts)
2. [Open the ports](#2-open-the-ports)
3. [Connect the hosts with WireGuard](#3-connect-the-hosts-with-wireguard)
4. [Set up the backend](#4-set-up-the-backend)
5. [Get mc-proxy](#5-get-mc-proxy)
6. [Write the config](#6-write-the-config)
7. [Create directories and set permissions](#7-create-directories-and-set-permissions)
8. [Test the config](#8-test-the-config)
9. [Start in dry-run mode](#9-start-in-dry-run-mode)
10. [Join](#10-join)
11. [Turn on enforcement](#11-turn-on-enforcement)

On a new Ubuntu 24.04 VPS, [cloud-init](#cloud-init) can do the proxy side of steps 1 to 9.

Later: [Upgrade](#upgrade) · [Remove](#remove) · [Run without Docker](#run-without-docker)

## 1. Check the hosts

**The proxy host** needs:

* Linux with nftables. Development and tests used kernel 6.12 on AMD64. The ARM64 image builds, but its binary has never been run.
* A public IPv4 address. On a cloud host behind NAT, the public address may not be on the interface. That is fine.
* Docker with the Compose plugin, and Git. Docker must run as root. Rootless Docker is not supported with enforcement (`dry_run = false`), because `NET_ADMIN` in its containers does not cover the network of the host, so the proxy cannot manage nftables there. Building the image yourself is optional and downloads more than 1 GB of build tools.
* `wireguard-tools`, if the backend is on another machine.
* No other mc-proxy in the same network namespace. The proxy owns the whole nftables table `inet mc_stealth_proxy`.

Players must connect to the proxy directly. Do not put a load balancer, CDN or another proxy in front of it. Everyone would seem to come from one address and share its bans.

**Optional tuning.** [deploy/99-mc-proxy.conf](../deploy/99-mc-proxy.conf) has kernel settings for larger queues, larger UDP buffers and BBR. Compose cannot set them, because the container uses the network of the host. Read the file first, since the settings apply to the whole host, and check that `sysctl net.ipv4.tcp_available_congestion_control` or `modinfo tcp_bbr` shows BBR. Then:

```sh
sudo install -m 644 deploy/99-mc-proxy.conf /etc/sysctl.d/
sudo sysctl --system
```

You need the repository from [step 5](#5-get-mc-proxy) for this. The proxy also works without these settings.

## 2. Open the ports

On the proxy host, and in the firewall of your hosting provider, allow these from everywhere:

| Port | Needed for |
| --- | --- |
| 25565/TCP | Java |
| 51820/UDP | WireGuard |
| 19132/TCP and 19132/UDP | Bedrock. Both are required |
| 24454/UDP | Simple Voice Chat |

Open only what you use. Keep the metrics port 9090 closed. The proxy accepts only a loopback address for it.

mc-proxy drops traffic, but it does not open ports. If you have a host firewall, its rules still apply as well.

On the backend, allow the game ports (here 25566/TCP, 19132/TCP, 19132/UDP and 24454/UDP) **only from `10.10.0.1`**. Otherwise players can go around the proxy, and anyone could send a forged PROXY protocol header. If the backend runs in Docker, publish its ports on the tunnel address, for example `10.10.0.2:25566:25566`, because published ports can bypass the host firewall. You need no port forwarding at home.

## 3. Connect the hosts with WireGuard

Skip this step if the backend runs on the proxy host. Then use `127.0.0.1` in place of both tunnel addresses. Give the backend other ports than the proxy, for example 25566 for Java.

WireGuard runs on the hosts, not in Compose. Traffic ends on each host, so you need neither IP forwarding nor NAT.

1. Install `wireguard-tools` on both hosts. Check with `ip route` that `10.10.0.0/24` is not in use. If you already have a `wg0` tunnel, back up its config and keys, and stop whatever manages it.
2. On **each** host, create a key pair as root. Exchange only the public keys.

   ```sh
   install -d -m 700 /etc/wireguard
   cd /etc/wireguard
   umask 077
   test -e wg0.key || wg genkey > wg0.key
   wg pubkey < wg0.key > wg0.pub
   cat wg0.pub
   ```

3. Create `/etc/wireguard/wg0.conf` with mode 600 on each host, from the [proxy template](../deploy/wireguard/proxy.conf.example) or the [backend template](../deploy/wireguard/backend.conf.example). Replace the placeholders in angle brackets. Remove the second peer if you have one backend. Otherwise give the second one `10.10.0.3/32`. Keep private keys out of the repository and out of `config/`.
4. Start the tunnel on the proxy first, then on the backend:

   ```sh
   sudo systemctl enable --now wg-quick@wg0
   ```

5. Check it on the proxy:

   ```sh
   sudo wg show wg0
   ip route get 10.10.0.2
   ```

   `wg show` must list a recent handshake. The route must use `dev wg0` with `src 10.10.0.1`.

The templates set an MTU of 1420. The backend opens the tunnel and keeps it open, so it works behind a home router. See the [WireGuard quick start](https://www.wireguard.com/quickstart/) for more on keys.

## 4. Set up the backend

If the backend has no root, see [the notes for WireGuard Minecraft](CONFIGURATION.md#backend-with-wireguard-minecraft-and-proxy-protocol-support). The trusted address is then `127.0.0.1`, not `10.10.0.1`.

### Java

Give the server a port that differs from the public one if both run on the same host. The examples use 25566 (`server-port` in `server.properties`).

The PROXY protocol tells the server the real address of each player. Both sides must agree on it. **If they do not, nobody can join.**

| Backend | Setting on the backend | `proxy_protocol` in mc-proxy |
| --- | --- | --- |
| Paper | `proxies.proxy-protocol: true` in `config/paper-global.yml` | `true` |
| Velocity | `haproxy-protocol = true` under `[advanced]` in `velocity.toml` | `true` |
| Fabric, Forge or NeoForge with a mod that accepts PROXY protocol v2 | set up the mod to trust the address that mc-proxy connects from, here `10.10.0.1` | `true` |
| Vanilla, Forge or NeoForge without such a mod | none, they do not accept the header | `false` |

* With Paper or Velocity set up like this, a direct connection without the header no longer works, not even from your LAN.
* Without the PROXY protocol, the server sees `10.10.0.1` as the address of every player. Do not use IP bans or per-IP limits there, and leave `prevent-proxy-connections=false` in `server.properties`.
* If Velocity is in front of your servers, mc-proxy talks only to Velocity.
* Leave `online-mode=true`. The proxy does not change the login.

Restart the server after the change.

### Bedrock through Geyser

Skip this if you have no Bedrock players. This step assumes that your Geyser already works with your Java server.

Bedrock 26.60 and newer connect only over NetherNet. The client first asks the server for a connection over HTTP on TCP 19132 ("signaling"), and then plays over UDP 19132.

1. **Update Geyser.** NetherNet behind a proxy needs the option `webrtc-proxy-protocol-relays`, which older builds lack. The tests used Geyser 2.13.0 build 1360.
2. **Edit Geyser's `config.yml`**, then restart Geyser:

   ```yaml
   bedrock:
     address: 0.0.0.0
     port: 19132
     webrtc-port: 0        # Same port as above
     transport: nethernet
     signaling:
       mode: builtin
       advertise-addresses:
         - "<PROXY_PUBLIC_IP>:19132"
   advanced:
     bedrock:
       haproxy-protocol-whitelisted-ips:  # Real player IPs on signaling
         - 10.10.0.1
       webrtc-proxy-protocol-relays:      # Real player IPs in game
         - 10.10.0.1
       validate-bedrock-login: true
     java:
       # Only if the Java server Geyser joins expects PROXY protocol
       use-haproxy-protocol: true
   ```

   * `<PROXY_PUBLIC_IP>` is the address that players use, also if the proxy host is behind NAT. Use an IP address. Signaling does not start if a hostname there fails to resolve. Players can still join by domain. Geyser refuses example addresses such as `203.0.113.10`.
   * `use-haproxy-protocol: true` is required if Geyser runs as a plugin on Paper with `proxies.proxy-protocol: true`.
   * Do not set `signaling.builtin.https`. mc-proxy refuses TLS on this port, and Geyser refuses plain HTTP once it has a certificate.
   * All signaling has to go through this proxy. The `nxs` and `hybrid` modes do not work with the sample config, see [require_signaling](CONFIGURATION.md#the-signaling-gate).

3. **Check Geyser's log** for `Built-in signaling started on http://0.0.0.0:19132`.
4. **Back up `nethernet/identity.pem`**, next to Geyser's config. Without a TLS certificate, players see a trust prompt on their first join, and this key identifies your server. A new key prompts every player again.

Clients that still use RakNet need a second route, see [old Bedrock clients](CONFIGURATION.md#old-bedrock-clients-raknet).

### Voice chat

Skip this if you have no voice chat mod. For Simple Voice Chat, set a fixed `port=24454` in its server config and leave `voice_host` empty, so that clients use the address they joined. The voice mod does not accept the PROXY protocol, so its route needs `proxy_protocol = false`.

Voice works only while the same public address is logged in through the Java port. Another mod works in the same way if it uses one fixed UDP port.

## 5. Get mc-proxy

Clone this repository on the proxy host:

```sh
git clone https://github.com/ike2117/mc-proxy.git
cd mc-proxy
```

All commands from here on run in this directory.

Then download the image that `docker-compose.yml` names, `ghcr.io/ike2117/mc-proxy:0.1.0`. It is available for AMD64 and ARM64.

```sh
docker compose pull
```

**Or build it from source.** Give your own build a local name, in a file that Compose reads by itself:

```sh
cat > docker-compose.override.yml <<'YAML'
services:
  mc-proxy:
    image: mc-proxy:local
    pull_policy: build
YAML
docker compose build
```

Do not use `docker compose pull` then. If you push the image to your own registry, put that name here instead and remove `pull_policy`.

## 6. Write the config

The config is `config/config.toml`. The supplied file shows every section and is a working example for all features. For a Java server only, replace it with this:

```toml
listen_addr = "0.0.0.0:25565"
dry_run = true # Until step 11
allowlist_cidrs = ["127.0.0.1/32", "10.10.0.0/24"]
metrics_addr = "127.0.0.1:9090"

[routes."mc.example.com"]
target = "10.10.0.2:25566"
proxy_protocol = true # false if the backend does not accept it, see step 4
```

Otherwise edit the supplied file:

* Set `dry_run = true` for now.
* Replace the hostnames under `[routes]`. List **every** name that players use. If you use a DNS SRV record, also add the name that the record points to.
* Set each `target` and `proxy_protocol` to match step 4.
* Check `allowlist_cidrs`. It may hold only networks that you trust, because those are never filtered. Remove `192.168.0.0/16` unless you need it. Keep the tunnel network.
* Remove the `[[signaling_routes]]` and `[[udp_routes]]` blocks of what you do not use. Bedrock needs one of each.

The names of players behind this proxy have to be 3 to 16 letters, digits or underscores. A login with any other name is banned.

[CONFIGURATION.md](CONFIGURATION.md) explains every option. To filter by country or network, or to use blocklists, get a player in game first and add these later: [blocklists](CONFIGURATION.md#external_blocklists), [countries and networks](CONFIGURATION.md#geoip).

## 7. Create directories and set permissions

```sh
mkdir -p config/feeds config/geoip
sudo install -d -o root -g root -m 700 run
chmod 755 config config/feeds config/geoip
chmod 644 config/config.toml
```

* **`run/` must belong to root.** The proxy creates its admin socket and the stored blocklists there. Keep it at mode 700, because anyone who can write there can control the proxy.
* **The config, databases and lists must be readable by everyone or owned by root.** The container runs as root, but without the right to ignore file permissions. To your own files it is just another user. `geoipupdate` may write its files with mode 600 or 640, so run `chmod 644 config/geoip/*.mmdb` after an update.
* **If the Docker daemon uses `userns-remap`**, it refuses the host network for a remapped container. Add `userns_mode: host` to the service in the override file. Root in the container is then root on the host, so `run/` belongs to root as above. This setup has not been tested.

An error at startup names the file.

## 8. Test the config

```sh
docker compose run --rm mc-proxy check
```

It must print `config config.toml is valid`. Otherwise it prints the error and exits with status 1. The [troubleshooting table](OPERATIONS.md#the-proxy-does-not-start) explains common ones.

The check reads the config, the GeoIP databases and the local blocklists that are turned on, and looks for listeners that get in each other's way. It does not start the proxy, touch the firewall, open ports or download anything, so it is safe next to a running proxy. It cannot tell whether:

* a port is already used by another program, or a `listen_addr` is not an address of this host
* `run/` has the right owner
* the backend can be reached and agrees on the PROXY protocol
* downloaded blocklists are available, and fit within `max_entries` together with the local ones

Starting the proxy and joining show these.

## 9. Start in dry-run mode

In dry-run mode the proxy checks and forwards everything, and closes bad connections, but bans nobody and leaves the firewall alone.

```sh
docker compose up -d
docker compose logs mc-proxy
docker compose exec mc-proxy mc-proxy status
```

The log must contain `"message":"listening"`. The status must show `"ok":true` and `"dry_run":true`.

## 10. Join

1. **DNS.** Point an `A` record for `mc.example.com` at `<PROXY_PUBLIC_IP>`. Do not add an `AAAA` record, because the proxy has no IPv6. If your DNS provider offers an HTTP proxy for the record, turn it off.
2. **Java.** From a network that is not in `allowlist_cidrs`, add `mc.example.com` to the server list and join. Use the name, not the IP address.
3. **Check** while the player is in game:

   ```sh
   docker compose exec mc-proxy mc-proxy status
   docker compose logs mc-proxy | grep 'TCP denied'
   ```

   `active_tcp` must be at least 1. The second command must not list the address of your player. If it does, the [reason](OPERATIONS.md#reasons-and-bans) tells why. With PROXY protocol, the log of your Minecraft server shows the public address of the player.
4. **Bedrock.** From outside, this must return the server status as JSON:

   ```sh
   curl http://<PROXY_PUBLIC_IP>:19132/v1/join
   ```

   Then join by domain or IP address with port 19132 and accept the trust prompt. `active_udp` goes up.
5. **Voice chat.** Join over Java and talk to another player. `active_udp` goes up.

If something fails, see [troubleshooting](OPERATIONS.md#troubleshooting).

## 11. Turn on enforcement

Leave dry-run mode on for a while, for example a day, and look at the `TCP denied` entries. Not every entry stands for a ban. Look up the `reason` in the [table](OPERATIONS.md#reasons-and-bans): some never lead to one, such as `legacy_fallback` and `name_rate`, and `concurrent` only does when it repeats. Allowlisted addresses are never banned either. When no player would have been banned, set `dry_run = false` in `config/config.toml` and reload:

```sh
docker compose exec mc-proxy mc-proxy reload
docker compose exec mc-proxy mc-proxy status
```

The status must now show `"dry_run":false`. Players stay connected.

Then check from a machine that is **not** allowlisted and whose address you can do without for a while:

```sh
curl -m 5 http://<PROXY_PUBLIC_IP>:25565/
```

`curl` must hang until its timeout instead of reporting a closed connection. A second attempt must not connect at all. The address is now banned for 30 minutes on all ports of the proxy, but not on SSH or other ports. To lift the ban:

```sh
docker compose exec mc-proxy mc-proxy unban <ADDRESS>
```

> **Do not point a plain TCP port monitor at the Java port.** A connection that opens and closes without a word counts as malformed and is banned for 30 minutes. Use a monitor that speaks the Minecraft protocol and asks for your hostname, or add its address to `allowlist_cidrs`. This is on purpose and has no option, because scanners do the same.

## Cloud-init

[deploy/cloud-init.yaml](../deploy/cloud-init.yaml) sets up the proxy host on a new Ubuntu 24.04 VPS. It installs Docker and WireGuard, turns on `ufw`, applies the kernel settings, writes a config for one backend at `10.10.0.2` and starts mc-proxy in dry-run mode in `/opt/mc-proxy`.

1. Edit the settings at the top of the file: at least `MC_HOSTNAMES`, and `BACKEND_PUBLIC_KEY` if the backend has a key already.
2. Paste the file into the "user data" field when you create the VPS, and open the ports of [step 2](#2-open-the-ports) in your provider's firewall.
3. Wait for it, then read what is left to do:

   ```sh
   cloud-init status --wait
   sudo cat /root/mc-proxy-next-steps.txt
   ```

   If it failed, `/var/log/cloud-init-output.log` says why. Fix `/etc/mc-proxy-setup.env` and run `sudo mc-proxy-setup` again. It writes `config/config.toml` only once, so change the config there afterwards.

## Upgrade

A restart disconnects Java players and [clears all bans](OPERATIONS.md#reload-and-restart). Bedrock players in game usually continue after a pause of a few seconds.

1. Note the version that runs now: `docker compose exec mc-proxy mc-proxy --version`. If you build from source, keep the working image instead: `docker tag mc-proxy:local mc-proxy:previous`
2. Get the new version of the repository, which also names the new image in `docker-compose.yml`. `config/config.toml` is part of the repository, so commit your changes to it locally first:

   ```sh
   git commit -m "Local config" config/config.toml
   git pull --rebase
   ```

   If Git reports a conflict in the config, the sample has changed near your settings. Resolve it and run `git rebase --continue`. If you have made this commit before and changed nothing since, there is nothing to commit.
3. Compare your config with the [configuration reference](CONFIGURATION.md). The proxy refuses unknown options. If your config is from a version before the signaling gate, also check these:
   * The Bedrock UDP route needs [`require_signaling`](CONFIGURATION.md#the-signaling-gate).
   * Remove old values of `udp_packets_per_sec`, `udp_burst` and `max_udp_sessions_per_ip`. The earlier defaults of 200, 300 and 4 are too low for NetherNet.
4. Download the new image, and [test the config](#8-test-the-config) with the new version while the old one still runs:

   ```sh
   docker compose pull
   docker compose run --rm mc-proxy check
   ```

   If you build from source, use `docker compose build` in place of `docker compose pull`.

5. If the config is valid, start the new version:

   ```sh
   docker compose up -d
   docker compose exec mc-proxy mc-proxy --version
   ```

   The version number changes only with a release, not with every commit.

To go back, set `image` in `docker-compose.override.yml` to the earlier version, for example `ghcr.io/ike2117/mc-proxy:0.1.0`, and run `docker compose up -d --no-build`. Create the file as in [step 5](#5-get-mc-proxy) if you have none, but without `pull_policy`. Remove it at the next upgrade. If you build from source, use `mc-proxy:previous` and remove `pull_policy`.

## Remove

`docker compose down` stops the proxy, which also removes its firewall table. If the proxy was killed before it could do that, remove the table by hand:

```sh
sudo nft delete table inet mc_stealth_proxy
```

Starting the proxy again also replaces a table that was left behind.

## Run without Docker

`cargo build --release --locked` creates `target/release/mc-proxy`. It needs the `CAP_NET_ADMIN` capability and the `nft` program at exactly `/usr/sbin/nft`. Set `--config` to the full path of the config, test it with `mc-proxy --config FILE check`, and create the directory of `admin_socket` for the user it runs as. The repository has no systemd unit, and this way is less tested.
