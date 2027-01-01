# mc-proxy

An IPv4 Minecraft reverse proxy for Linux. It checks the Java handshake and first status or login packet, then forwards the original bytes and streams the rest of the connection without decryption. It also relays Bedrock over NetherNet to [Geyser](#bedrock-through-geyser): HTTP signaling over TCP and the game over UDP. UDP routes can require a Java login or transfer connection, or check that the first datagram opens a NetherNet or RakNet session. Each backend can opt into PROXY protocol v2.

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
* For Geyser, see [Bedrock through Geyser](#bedrock-through-geyser). With PPv2 on a UDP route, the first datagram carries the header by default. Enable `proxy_protocol_per_packet` only for backends that accept repeated headers, such as Geyser's NetherNet port. A voice route admits the IP after a valid Login Start or Transfer reaches a connected backend. Status queries never qualify. This check cannot verify account authentication. Clients behind the same NAT share access until the last qualifying TCP session closes.
* Add local paths or HTTPS URLs under `external_blocklists` and enable the section. Replace the sample sources first. One refresh accepts up to 10 MiB and 250,000 valid entries across all sources. Downloads have a 20-second per-source timeout and a 40-second total budget. Invalid text lines are skipped. Failed reads or over-limit updates preserve the previous set.
* Install GeoLite2 Country and ASN databases under `config/geoip/` as needed, uncomment the paths and select each policy. Missing matches fail allowlist policies and pass blocklist policies. Update the databases externally and reload. Allowed IPs bypass geographic and kernel filtering, but malformed packets still close.
* Set `drop_legacy_ping = false` to close unsupported legacy pings without banning. Only `FE`, `FE 01` and `FE 01 FA` count as legacy pings. Other malformed or oversized packets starting with `0xFE` still trigger a ban. A short legacy ping can take up to the handshake deadline to distinguish from a modern packet whose length starts with `0xFE`. A status or login flood can trigger an IP ban. A username limit alone closes the connection. The fourth excess simultaneous handshake from one IP within a burst triggers a ten-minute ban. The excess counter recovers one token every ten seconds.

### Bedrock through Geyser

Bedrock 26.60 and newer connect only over NetherNet. A client first asks the server for a connection over HTTP (TCP 19132, "signaling"), then plays over UDP 19132. mc-proxy needs a route for each. Both are in [config/config.toml](config/config.toml). The steps below assume Geyser on `10.10.0.2` behind the [WireGuard tunnel](#native-wireguard), with the proxy at `10.10.0.1`.

1. **Update Geyser.** NetherNet behind a proxy needs `webrtc-proxy-protocol-relays`, which older builds lack. The test below used 2.13.0 build 1360.
2. **Edit Geyser's `config.yml`.** Replace `<PROXY_PUBLIC_IP>` with the address players reach the proxy on. On a cloud host behind NAT this is the public address, not the one on the interface. Then restart Geyser.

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

   Use an IP address in `advertise-addresses`. Signaling does not start if a hostname there fails to resolve. Players can still join by domain. If Geyser runs as a plugin on Paper with `proxies.proxy-protocol: true`, `use-haproxy-protocol: true` is required.
3. **Check the mc-proxy config.** Set `target` in both Bedrock routes. An existing config also needs `require_signaling` on the Bedrock UDP route, and the higher `udp_packets_per_sec`, `udp_burst` and `max_udp_sessions_per_ip` from the sample. The built-in defaults of 200, 300 and 4 are too low for NetherNet. In testing, three players on one address lost 19% of their packets while loading chunks, and a fifth join within 30 seconds failed. New listeners need a restart, not a reload.
4. **Open the ports.** On the proxy, allow 19132/TCP and 19132/UDP. On the backend, allow both only from `10.10.0.1`.
5. **Check it.** Geyser logs `Built-in signaling started on http://0.0.0.0:19132`. From outside, `curl http://<PROXY_PUBLIC_IP>:19132/v1/join` returns the server status as JSON.

There is no TLS certificate, so players see a trust prompt on their first join. Geyser's key in `nethernet/identity.pem`, next to its config, identifies the server. Back it up, because a new key prompts every player again. Do not set `signaling.builtin.https`: mc-proxy refuses TLS on this port, and Geyser refuses plain HTTP once it has a certificate.

Clients try HTTPS first. mc-proxy closes that connection and never bans for it, and the client retries over HTTP. Players can join by domain or IP address because the proxy ignores the `Host` header here.

Other traffic on the signaling port is treated as on the Java port. Requests other than `GET /v1/join` and `POST /v1/join/<id>`, other protocols, oversized heads and heads that stall partway are banned. Exceeding a rate or connection limit only closes the connection. `signaling_per_10s` counts connections and every further request on them, so a join takes two or three. A malformed request, such as one with ambiguous framing or a join ID that is not a single path segment, also only closes the connection. A ban applies to the whole address on every port, so it also cuts off players in game behind that address.

#### The signaling gate

With `require_signaling`, a UDP session opens only for a join that Geyser has just answered. The proxy reads the connection names (ICE `ufrag`) from both sides of the join and compares them with the player's first UDP packet. It does not compare IP addresses, because some mobile networks use different ones for TCP and UDP. The bytes sent to Geyser are unchanged.

* **All signaling must pass through this proxy.** Leave the option out if Geyser uses `nxs` or `hybrid` signaling, or if some players reach Geyser's TCP port another way. Their UDP would be dropped, even from an allowlisted address.
* **Sessions count against the address that joined**, not the source of the UDP packet, which can be forged. `max_udp_sessions_per_ip` and `max_signaling_grants_per_ip` apply to that address.
* **A proxy restart pauses play for a few seconds.** The proxy forgets its joins, but for `signaling_resume_secs` (30 by default) it lets unknown checks through on trial. Only a session whose check Geyser verifies within a second stays open. Until then the session carries nothing but checks of that one join. The proxy cannot tell which address a resumed player joined from, so these sessions do not count against any address. Instead, trials and resumed players together can use a quarter of `max_udp_sessions`, which is 1,024 by default, and each join can hold two sessions. A resumed player keeps a place there until they leave. With the value set to 0, a restart disconnects every Bedrock player, and they have to join again.
* **Reloading** keeps joins. A reload that changes the UDP route ends its sessions, and players resume in the same way. Giving the name in `require_signaling` to another signaling listener is such a change. Lower limits apply to remembered joins at once, and to open sessions as they end. A lower `signaling_resume_secs` also shortens a resume window that is still open. A higher one applies from the next restart or route change.
* **Geyser keeps a session open, not the player.** On a route with `validate_stun`, a session ends once Geyser has sent nothing for `udp_session_timeout_secs`, whatever the client sends. Geyser answers a connected player every few seconds.
* **Players stay in game when their port or network changes.** Geyser 2.13.0 goes on sending to the old address, so without help the client times out after about 23 seconds, with or without a proxy. The proxy moves the session once the old address is silent and the player has answered one of Geyser's checks from the new one. It verifies the answer with the ICE password from the join, which it keeps in memory. In testing, play resumed after 3 to 18 seconds. Geyser and its logs keep showing the address from before the change. Players still have to join again in these cases:
  * The proxy has restarted since they joined, or the UDP route changed after they moved.
  * The UDP route has no `require_signaling`.
  * All sessions of the address they joined from are in use. `udp_limit` counts these packets.
* **A new join can reuse the address and port of an earlier one**, also after an address change. Geyser ignores it until it has dropped the earlier connection, which takes up to 30 seconds if the player did not leave cleanly. Once Geyser accepts the new join, the proxy hands it the session. If the join may not open a session by then, because it has expired, made room for another one, or its address has no session left, it uses the session of the earlier join. The player can play, but has to join again after a change of address.

In the metrics, `mc_proxy_signaling_grants` is the number of joins that may open a session. Under `mc_proxy_drops_total`, `signaling_grant` counts UDP checks without a join, `signaling_http` counts refused HTTP messages, `udp_moved` counts packets from the address that Geyser still knows a player by who has moved on, and packets to a second local address of the proxy from a player who is in game through the first one. A few are normal when a player returns to an earlier address, and `signaling_ufrag` counts answered joins whose names could not be read. If `signaling_ufrag` rises, those players cannot connect: remove `require_signaling` and reload.

#### What an attacker can still do

* **Find the server.** Any `GET /v1/join` gets the server status. Bedrock needs this, so the signaling port cannot be hidden.
* **Fill the session table with real joins.** Each address can hold `max_udp_sessions_per_ip` sessions, so 256 addresses can hold all 4,096. That blocks new Bedrock and voice sessions. With `validate-bedrock-login: true` every join also needs a valid Xbox sign-in. Without the gate, about 140 spoofed packets per second are enough.
* **Prevent players from resuming after a restart.** During the resume window, about 1,000 forged checks per second keep all trial slots in use, and players in game may be disconnected. In testing, a flood of 5,000 per second disconnected one of three players, and 900 per second none. Someone who can join can also hold resumed sessions, up to the shared quarter of the table. New joins keep the rest of the table and still work.
* **Reuse a join they can read.** Signaling is plain HTTP, so someone on the network path can copy a join's names. The player's UDP checks carry the same names, and a copied check works for as long as the game lasts. By repeating it from several ports, they can use up the sessions of that player's address and keep them in use. That blocks other joins from it, and keeps the player from moving to a new address. After a restart they can use up only the two sessions of that one join, which may keep its player from resuming. They can also copy the join's password, and with it move the game to an address of their own when the player's address falls silent. The game itself stays encrypted, so this only disconnects the player.
* **Move a game without the password, if they can also reach the player.** A copied check makes Geyser check the attacker's address in turn. Sending copies alone moves nothing, because only the player can sign the answer. But an attacker who can pass Geyser's check on to the player's own socket and gets the answer back can use it as their own. This is possible on the same LAN or behind NAT that lets any address in, and for someone on the network path who can forge the proxy's address. Once nothing comes from the player for a second, or one of Geyser's checks goes unanswered, the game moves to the attacker. This too only disconnects the player. The proxy cannot detect it.
* **Delay the changeover after a quick rejoin.** When a player joins again from the same address and port, someone with at least four joins of their own who keeps forging that address can hold the new join on the old session. The player can still play, but a change of address then ends the game. Forged checks cannot end the session of a player in game.
* **Block new joins with many real addresses.** 128 addresses can hold all 1,024 signaling connections. Connections above the global rate of 150 per second are dropped, including those of players. Java has its own budget.
* **Load Geyser with join requests.** The proxy does not check the signature in an offer, so Geyser has to. One connection can carry 64 KiB of requests.
* **Send junk into an open session.** After the first datagram the proxy forwards anything from that address and port, up to the kernel rate limit. Geyser discards what it cannot authenticate.
* **Crowd out a neighbor behind the same address.** Players who share a public address share its join, session and rate limits.

Old clients that still use RakNet need `transport: both`, a separate `webrtc-port` and a second UDP route with `validate_raknet_magic = true`. For that route, also set Geyser's `advanced.bedrock.mtu` to 1360 or lower. The setting does not affect NetherNet.

## Deploy

The proxy owns the entire `inet mc_stealth_proxy` table in its network namespace. Run one instance per namespace. The supplied Compose service uses host networking and grants the proxy only `NET_ADMIN`. This changes firewall policy on the host. Test in isolation first.

1. Review [deploy/99-mc-proxy.conf](deploy/99-mc-proxy.conf) on the target Linux host. Check BBR availability and enable IP forwarding only if required between peers. Install the reviewed file under `/etc/sysctl.d/` and apply with `sudo sysctl --system`.
2. Allow 25565/TCP, 51820/UDP for WireGuard, 19132/TCP and 19132/UDP for Bedrock, and only enabled UDP listeners such as 24454. Keep metrics on loopback. Create `run/`, `config/feeds/` and `config/geoip/`. Restrict access to the admin socket directory.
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
5. Keep the tunnel subnet in `allowlist_cidrs`. Both templates set MTU 1420. NetherNet needs no MTU change in Geyser.

## Operations

Automatic bans use a bounded queue with 1,024 slots. A worker groups up to 128 requests over five milliseconds and uses the longest requested TTL per address. It rechecks the current allowlist and dry-run policy before committing. A failed or full queue, or an eight-second wait timeout, logs an error and closes the affected socket without a guarantee of FIN/RST suppression. Queued bans still run after a caller times out. When a batch exceeds the 65,536-address kernel limit, the worker commits as many entries as fit. The slot of an expired ban becomes free some time after the expiry, when the kernel next collects garbage. That usually takes under 0.3 seconds, and up to 0.9 in testing, but the kernel gives no upper limit. So the worker retries the rest up to six times, 250 milliseconds apart. Any still left fail. Other manual bans and unbans can run during the wait, and further automatic bans wait in the queue. A manual ban that finds the set full retries in the same way. Unbanning an absent address succeeds if the set exists.

```sh
mc-proxy status
mc-proxy ban 192.0.2.40 900 manual
mc-proxy unban 192.0.2.40
mc-proxy reload
```

The proxy sets mode 0600 on the Unix socket before listening. It accepts one newline-terminated JSON request per connection, up to 1024 bytes including the newline. A forced manual ban records an allowlisted IP but the allowlist still wins in the kernel. Status returns a nonzero exit code on failure. Prometheus metrics are available at `/metrics` when configured. Both count bans by listing the kernel set, which can take several seconds on a slow host with tens of thousands of bans. A listing may take up to 30 seconds and does not delay bans, unbans or shutdown. Raise the Prometheus `scrape_timeout` if scrapes time out. The image's health check runs `status` with a 35-second timeout.

Reload or SIGHUP validates config, databases and feeds before applying rules. Existing TCP streams stay connected. Changed UDP routes retire their old sessions. Players on a route with `require_signaling` then [resume](#the-signaling-gate). Changing TCP, signaling, metrics or admin listeners, or changing the ordered UDP bind list, requires a restart. During an allowlist change, both the current and incoming lists protect addresses against automatic bans until the update finishes. Manual bans require `--force` for either list. On Linux 6.12, a reload that changes the allowlist together with a 250,000-range feed was measured to let banned addresses through for about 70 milliseconds while the kernel commits. A reload leaves an unchanged allowlist in place, which avoids this window. The exception is the first reload after a failed one, which always rewrites the allowlist. Switching dry-run mode resets bans. A failed activation keeps dry-run mode active and attempts to remove any partially installed table. The command reports the activation error, and a failed removal is logged separately and retried at shutdown. SIGTERM and SIGINT remove the socket and firewall table. They also stop the proxy promptly while it is still loading its config, downloading feeds or installing the firewall at startup. A requested stop exits with status 0 unless cleanup fails. Startup replaces stale rules after a crash.

## Verification

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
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

The Rust suite uses mock backends and an in-memory firewall. The Docker smoke test uses a disposable network namespace to exercise real nftables on the Java, signaling and UDP ports, reloads and shutdown. The scale test changes the allowlist during two 250,000-range reloads while issuing manual and automatic bans. It then interrupts a reload with SIGTERM and the initial firewall setup with SIGTERM and SIGINT. The capacity test fills the dynamic ban set and checks insertion and removal at the limit, including reuse of slots from bans that have just expired by automatic and manual bans. The slow-listing test delays each ban listing by seven seconds and checks status, metrics, the image health check, bans, unbans and shutdown. The optional HTTPS test fetches Cloudflare’s public IPv4 list inside the scratch image in dry-run mode. The MMDB fixtures under `tests/fixtures/` contain synthetic country and ASN records for the documentation subnet `192.0.2.0/24`. For a multi-platform OCI archive use a Buildx builder with AMD64 and ARM64 support.

```sh
docker buildx build --platform linux/amd64,linux/arm64 --output type=oci,dest=mc-proxy.tar .
```
