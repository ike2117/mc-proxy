# mc-proxy

An IPv4 Minecraft reverse proxy for Linux. It checks the Java handshake and first status or login packet, then forwards the original bytes and streams the rest of the connection without decryption. UDP routes can require a Java login or transfer connection or check the first RakNet datagram. Bedrock over NetherNet is [not supported](#bedrock-through-geyser). Each backend can opt into PROXY protocol v2.

## Try it locally

Build with Rust 1.85 or newer on Linux. This example uses a local Java backend on port 25566, keeps firewall enforcement off, and puts the admin socket in a private directory.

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

From a second terminal, run `target/debug/mc-proxy --config run/local.toml status`. Use `--admin-socket run/local.sock` to reach the daemon if an edited config no longer parses. Dry-run still rejects invalid Java traffic and enforces UDP admission. It logs violations, uses in-memory admin state and leaves nftables untouched.

## Configure a host

Start from [config/config.toml](config/config.toml). Replace the example hostnames, protocol ranges, backend addresses and allowlist before deployment. Set `proxy_protocol = true` only for backends that expect the header, such as Paper with `proxies.proxy-protocol: true` or Velocity with `haproxy-protocol = true`. Vanilla, plain Forge and plain NeoForge do not accept it and close the connection, so their routes need `proxy_protocol = false`. Those backends then see the proxy's IP for every player, so do not use IP bans or per-IP limits on them. `allowed_protocol_range` is optional, and clients outside it are banned. Limit backend ingress to the proxy to prevent direct connections and forged headers.

* Keep the public Java port distinct from the backend port on a shared host. Strict routing matches lowercase hostnames after trimming DNS dots and mod tags. The backend receives the original tags. A missing or mismatched hostname, incompatible version, or stalled login can ban everyone sharing a public IP.
* For Geyser, see [Bedrock through Geyser](#bedrock-through-geyser). With PPv2 on a UDP route, the first datagram carries the header by default. Enable `proxy_protocol_per_packet` only for backends expecting repeated headers. A voice route admits the IP after a valid Login Start or Transfer reaches a connected backend. Status queries never qualify. This check cannot verify account authentication. Clients behind the same NAT share access until the last qualifying TCP session closes.
* Add local paths or HTTPS URLs under `external_blocklists` and enable the section. Replace the sample sources first. One refresh accepts up to 10 MiB and 250,000 valid entries across all sources. Downloads have a 20-second per-source timeout and a 40-second total budget. Invalid text lines are skipped. Failed reads or over-limit updates preserve the previous set.
* Install GeoLite2 Country and ASN databases under `config/geoip/` as needed, uncomment the paths and select each policy. Missing matches fail allowlist policies and pass blocklist policies. Update the databases externally and reload. Allowed IPs bypass geographic and kernel filtering, but malformed packets still close.
* Set `drop_legacy_ping = false` to close unsupported legacy pings without banning. Only `FE`, `FE 01` and `FE 01 FA` count as legacy pings. Other malformed or oversized packets starting with `0xFE` still trigger a ban. A short legacy ping can take up to the handshake deadline to distinguish from a modern packet whose length starts with `0xFE`. A status or login flood can trigger an IP ban. A username limit alone closes the connection. The fourth excess simultaneous handshake from one IP within a burst triggers a ten-minute ban. The excess counter recovers one token every ten seconds.

### Bedrock through Geyser

**mc-proxy forwards Bedrock over RakNet only. It does not support NetherNet**, the transport that current Geyser uses by default. NetherNet clients first contact the server over TCP (signaling, normally on port 19132). The proxy does not listen there, so they cannot join through it.

* GeyserMC [announced](https://geysermc.org/blog/preparing-for-nethernet) that Bedrock clients stop connecting over RakNet from version 26.60, which it expected on October 27, 2026. Do not rely on this route for clients on 26.60 or newer.
* Current Geyser has [removed the RakNet-only transport](https://github.com/GeyserMC/Geyser/commit/64bb3993b4beef6743af0ab76ee5dfc8e67a0d21). Set `bedrock.transport: both` to keep RakNet for clients that still use it. RakNet and NetherNet need separate UDP ports, so set `webrtc-port` to a port other than the Bedrock port. Point the UDP route at the Bedrock port.

For `proxy_protocol = true` on the Bedrock route, list the address Geyser sees the proxy connect from. Over the WireGuard setup below that is `10.10.0.1`. There is no Bedrock `use-haproxy-protocol` flag in current Geyser. Listing an address turns the feature on, and RakNet then accepts only the listed proxies.

```yaml
bedrock:
  transport: both
advanced:
  bedrock:
    haproxy-protocol-whitelisted-ips:
      - 10.10.0.1
    mtu: 1360
  java:
    # Only if the Java server Geyser joins expects PROXY protocol
    use-haproxy-protocol: true
```

If Geyser runs as a plugin on Paper with `proxies.proxy-protocol: true`, `advanced.java.use-haproxy-protocol: true` is also required. Without it, Bedrock players time out while joining.

## Deploy

The proxy owns the entire `inet mc_stealth_proxy` table in its network namespace. Run one instance per namespace. The supplied Compose service uses host networking and grants the proxy only `NET_ADMIN`. This changes firewall policy on the host. Test in isolation first.

1. Review [deploy/99-mc-proxy.conf](deploy/99-mc-proxy.conf) on the target Linux host. Check BBR availability and enable IP forwarding only if required between peers. Install the reviewed file under `/etc/sysctl.d/` and apply with `sudo sysctl --system`.
2. Allow 25565/TCP, 51820/UDP for WireGuard and only enabled UDP listeners such as 19132 and 24454. Keep metrics on loopback. Create `run/`, `config/feeds/` and `config/geoip/`. Restrict access to the admin socket directory.
3. For remote backends, configure [native WireGuard](#native-wireguard) and verify the routes before starting the proxy. For local backends, point the routes at their local listeners and skip the tunnel.
4. Run `docker compose up -d --build`. Check `docker compose logs mc-proxy` and `docker compose exec mc-proxy mc-proxy status`.

The kernel drops matching inbound packets and suppresses FIN/RST after a successful ban. An initial TCP handshake is observable before userspace can inspect packets. A firewall insertion failure is logged and the connection closes normally. Raw UDP and SYN traffic never creates automatic bans. Firewall rules follow the listener IP when bound to a specific address. TCP keepalives start after 60 seconds of inactivity with 10 seconds between probes. The kernel SYN meter uses the equivalent per-minute rate with the configured burst.

### Native WireGuard

Compose runs only the proxy. The Linux host owns `wg0` and its keys. The proxy uses the host routing table. Traffic terminates locally on each peer, so this topology needs neither IP forwarding nor NAT.

1. Install `wireguard-tools` on the proxy and each backend. If migrating an existing tunnel, preserve the previous configuration and keys and stop the old tunnel manager before bringing up the same interface. Check that `10.10.0.0/24` does not overlap an existing route.
2. For a new tunnel, generate a separate key pair on each host. Run the following as root in a private directory. Exchange only public keys. See the [WireGuard quick start](https://www.wireguard.com/quickstart/) for key management and keepalives.

   ```sh
   install -d -m 700 /etc/wireguard
   cd /etc/wireguard
   umask 077
   test -e wg0.key || wg genkey > wg0.key
   wg pubkey < wg0.key > wg0.pub
   cat wg0.pub
   ```

3. Copy the [proxy template](deploy/wireguard/proxy.conf.example) or [backend template](deploy/wireguard/backend.conf.example) to `/etc/wireguard/wg0.conf` on the corresponding host with mode `0600`. Replace the placeholders with the local private key, remote public keys and the proxy's public address. Keep private keys outside the repository and Docker mounts. Use `10.10.0.2/32` on the first backend and `10.10.0.3/32` on the second. Remove unused peers and matching routes. Each backend initiates the tunnel to the proxy.
4. Run `sudo systemctl enable --now wg-quick@wg0` on the proxy, then on each backend. Check `sudo wg show wg0` for recent handshakes. On the proxy, verify that `ip route get 10.10.0.2` selects `wg0` with source `10.10.0.1`. Repeat for each peer. Restrict backend game ports to the proxy's tunnel address.
5. Keep the tunnel subnet in `allowlist_cidrs`. Both templates set MTU 1420. Set Geyser's `advanced.bedrock.mtu` to 1360 or lower with PPv2.

## Operations

Automatic bans use a bounded queue with 1,024 slots. A worker groups up to 128 requests over five milliseconds and uses the longest requested TTL per address. It rechecks the current allowlist and dry-run policy before committing. A failed or full queue, or an eight-second wait timeout, logs an error and closes the affected socket without a guarantee of FIN/RST suppression. Queued bans still run after a caller times out. When a batch exceeds the 65,536-address kernel limit, the worker commits as many entries as fit. The kernel releases the slots of expired bans every 100 milliseconds, so the worker waits 250 milliseconds and retries the rest once. Any still left fail. Other bans and unbans can run during the wait. A manual ban that finds the set full retries up to three times at the same interval. Unbanning an absent address succeeds if the set exists.

```sh
mc-proxy status
mc-proxy ban 192.0.2.40 900 manual
mc-proxy unban 192.0.2.40
mc-proxy reload
```

The proxy sets mode 0600 on the Unix socket before listening. It accepts one newline-terminated JSON request per connection, up to 1024 bytes including the newline. A forced manual ban records an allowlisted IP but the allowlist still wins in the kernel. Status returns a nonzero exit code on failure. Prometheus metrics are available at `/metrics` when configured. Both count bans by listing the kernel set, which can take several seconds on a slow host with tens of thousands of bans. A listing may take up to 30 seconds and does not delay bans, unbans or shutdown. Raise the Prometheus `scrape_timeout` if scrapes time out. The image's health check runs `status` with a 35-second timeout.

Reload or SIGHUP validates config, databases and feeds before applying rules. Existing TCP streams stay connected. Changed UDP routes retire their old sessions. Changing TCP, metrics or admin listeners, or changing the ordered UDP bind list, requires a restart. During an allowlist change, both the current and incoming lists protect addresses against automatic bans until the update finishes. Manual bans require `--force` for either list. On Linux 6.12, a reload that changes the allowlist together with a 250,000-range feed was measured to let banned addresses through for about 70 milliseconds while the kernel commits. A reload leaves an unchanged allowlist in place, which avoids this window. The exception is the first reload after a failed one, which always rewrites the allowlist. Switching dry-run mode resets bans. A failed activation keeps dry-run mode active and attempts to remove any partially installed table. The command reports the activation error, and a failed removal is logged separately and retried at shutdown. SIGTERM and SIGINT remove the socket and firewall table. They also stop the proxy promptly while it is still loading its config, downloading feeds or installing the firewall at startup. A requested stop exits with status 0 unless cleanup fails. Startup replaces stale rules after a crash.

## Verification

```sh
cargo fmt --check
cargo clippy --all-targets --locked
cargo test --locked
docker compose config --quiet
docker build -t mc-proxy:test .
tests/nftables.sh mc-proxy:test
tests/feed-scale.sh mc-proxy:test
tests/ban-capacity.sh mc-proxy:test
tests/slow-listing.sh mc-proxy:test
# Optional network test
tests/https-feed.sh mc-proxy:test
```

The Rust suite uses mock backends and an in-memory firewall. The Docker smoke test uses a disposable network namespace to exercise real nftables, reloads and shutdown. The scale test changes the allowlist during two 250,000-range reloads while issuing manual and automatic bans. It then interrupts a reload with SIGTERM and the initial firewall setup with SIGTERM and SIGINT. The capacity test fills the dynamic ban set and checks insertion and removal at the limit, including reuse of slots from bans that have just expired by automatic and manual bans. The slow-listing test delays each ban listing by seven seconds and checks status, metrics, the image health check, bans, unbans and shutdown. The optional HTTPS test fetches Cloudflare’s public IPv4 list inside the scratch image in dry-run mode. The MMDB fixtures under `tests/fixtures/` contain synthetic country and ASN records for the documentation subnet `192.0.2.0/24`. For a multi-platform OCI archive use a Buildx builder with AMD64 and ARM64 support.

```sh
docker buildx build --platform linux/amd64,linux/arm64 --output type=oci,dest=mc-proxy.tar .
```
