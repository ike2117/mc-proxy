#!/bin/sh
# Always run against a disposable network namespace. Never use the host firewall.
set -eu
image=${1:-mc-proxy:test}
namespace=$(docker run -d --network none --cap-drop ALL alpine:3.21 sleep 180)
proxy=
dir=$(mktemp -d)
cleanup() {
    if [ -n "$proxy" ]; then
        docker logs "$proxy"
        docker rm -f "$proxy" >/dev/null
    fi
    rm -f "$dir/config.toml" "$dir/feed"
    rmdir "$dir"
    docker rm -f "$namespace" >/dev/null
}
trap cleanup EXIT
nft() {
    docker run --rm --network "container:$namespace" --cap-drop ALL --cap-add NET_ADMIN \
        --entrypoint /usr/sbin/nft "$image" "$@"
}

chmod 755 "$dir"
printf '127.0.0.1\n127.0.0.3\n' > "$dir/feed"
cat > "$dir/config.toml" <<'TOML'
listen_addr="127.0.0.1:25565"
allowlist_cidrs=["127.0.0.1/32"]
dry_run=false
[limits]
syn_per_3s=1
syn_burst=1
udp_packets_per_sec=1
udp_burst=1
[external_blocklists]
enabled=true
refresh_interval_secs=1
sources=["/etc/mc-proxy/feed"]
[routes."mc.example.com"]
target="127.0.0.1:25566"
[[udp_routes]]
name="test"
listen_addr="127.0.0.1:19132"
target="127.0.0.1:19133"
require_active_tcp=false
[[signaling_routes]]
name="signaling"
listen_addr="127.0.0.1:19132"
target="127.0.0.1:19134"
TOML
# A stale table and an existing set simulate a prior unclean shutdown.
nft add table inet mc_stealth_proxy
nft add set inet mc_stealth_proxy banned_v4 '{ type ipv4_addr; }'
proxy=$(docker run -d --network "container:$namespace" --cap-drop ALL --cap-add NET_ADMIN \
    --read-only --security-opt no-new-privileges --tmpfs /run/mc-proxy \
    -v "$dir:/etc/mc-proxy:ro" "$image")
cli() {
    docker exec "$proxy" /usr/local/bin/mc-proxy "$@"
}
for i in 1 2 3 4 5; do
    if cli status 2>/dev/null; then break; fi
    sleep 1
done
echo 192.0.2.78 >> "$dir/feed"
for i in 1 2 3 4 5; do
    sleep 1
    if nft get element inet mc_stealth_proxy external_block_v4 '{ 192.0.2.78 }'; then break; fi
done
nft get element inet mc_stealth_proxy external_block_v4 '{ 192.0.2.78 }'
cli ban 192.0.2.1 30
cli ban 192.0.2.1 60
cli reload
cli status | grep '"active_bans":1'
nft list set inet mc_stealth_proxy banned_v4 | grep 192.0.2.1
cli unban 192.0.2.1
cli unban 192.0.2.1
cli status | grep '"active_bans":0'
cli ban 127.0.0.1 60 manual --force
# An established client should see neither EOF nor a reset after the L7 violation.
docker run --rm -i --network "container:$namespace" --cap-drop ALL python:3.13-alpine python - <<'PYTHON'
import socket

endpoint = ("127.0.0.1", 25565)
with socket.socket() as client:
    client.bind(("127.0.0.2", 0))
    client.settimeout(1)
    client.connect(endpoint)
    client.sendall(bytes([0]))
    try:
        client.recv(1)
    except TimeoutError:
        pass
    else:
        raise RuntimeError("unexpected disconnect signal")

with socket.socket() as client:
    client.bind(("127.0.0.2", 0))
    client.settimeout(1)
    try:
        client.connect(endpoint)
    except TimeoutError:
        pass
    else:
        raise RuntimeError("banned IP reconnected")

with socket.create_connection(endpoint, timeout=1) as client:
    client.sendall(bytes([0]))
    assert client.recv(1) == b"", "allowlisted client should close normally"
PYTHON
cli unban 127.0.0.1
cli status | grep '"active_bans":1'
# The signaling port has the same rules. TLS probes end with EOF and no ban, while a
# scanner is banned without seeing a disconnect and loses the Java port as well.
docker run --rm -i --network "container:$namespace" --cap-drop ALL python:3.13-alpine python - <<'PYTHON'
import socket

def connect(ip, port=19132):
    sock = socket.socket()
    sock.bind((ip, 0))
    sock.settimeout(1)
    sock.connect(("127.0.0.1", port))
    return sock

def must_time_out(action, *args):
    try:
        action(*args)
    except TimeoutError:
        return
    raise RuntimeError("unexpected traffic")

hello = bytes([22, 3, 1, 7, 0]) + bytes(1792)
for ip in ("127.0.0.20", "127.0.0.21"):
    with connect(ip) as client:
        client.sendall(hello)
        assert client.recv(1) == b"", "TLS probe should end with EOF"
with connect("127.0.0.22") as client:
    client.sendall(b"GET / HTTP/1.1\r\n\r\n")
    must_time_out(client.recv, 1)
for port in (19132, 25565):
    must_time_out(connect, "127.0.0.22", port)
# Dynamic and external lists cover the port. The allowlist wins over both.
for ip in ("127.0.0.2", "127.0.0.3"):
    must_time_out(connect, ip)
for _ in range(3):
    with connect("127.0.0.1") as client:
        client.sendall(b"GET / HTTP/1.1\r\n\r\n")
        assert client.recv(1) == b"", "allowlisted client should close normally"
# The SYN meter allows one connection and drops the second.
with connect("127.0.0.23"):
    must_time_out(connect, "127.0.0.23")
PYTHON
cli status | grep '"active_bans":2'
cli unban 127.0.0.22
docker kill --signal HUP "$proxy" >/dev/null
sleep 1
docker logs "$proxy" 2>&1 | grep -c 'configuration reloaded' | grep '^2$'
# Check UDP filtering, port scoping and both meters in the same namespace.
docker run --rm -i --network "container:$namespace" --cap-drop ALL python:3.13-alpine python - <<'PYTHON'
import socket
import time

def sender(ip, kind=socket.SOCK_DGRAM):
    sock = socket.socket(type=kind)
    sock.bind((ip, 0))
    sock.settimeout(0.25)
    return sock

def must_time_out(action, *args):
    try:
        action(*args)
    except TimeoutError:
        return
    raise RuntimeError("unexpected traffic")

tcp = ("127.0.0.1", 25565)
udp = ("127.0.0.1", 19132)
backend = socket.socket(type=socket.SOCK_DGRAM)
backend.bind(("127.0.0.1", 19133))
backend.settimeout(0.25)
# .2 was dynamically banned, .3 is on the external list.
for ip in ("127.0.0.2", "127.0.0.3"):
    with sender(ip) as client:
        client.sendto(b"blocked", udp)
    must_time_out(backend.recv, 128)
    with sender(ip, socket.SOCK_STREAM) as client:
        must_time_out(client.connect, tcp)
    with socket.socket(type=socket.SOCK_DGRAM) as other, sender(ip) as client:
        other.bind(("127.0.0.10", udp[1]))
        other.settimeout(1)
        client.sendto(b"other", other.getsockname())
        assert other.recv(128) == b"other"
    with socket.socket() as other, sender(ip, socket.SOCK_STREAM) as client:
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        other.bind(("127.0.0.10", tcp[1]))
        other.listen()
        client.connect(other.getsockname())
        other.accept()[0].close()
        assert client.recv(1) == b""

# The first packet passes and the second exceeds the burst of one.
with sender("127.0.0.4") as client:
    client.sendto(b"first", udp)
    client.sendto(b"second", udp)
    assert backend.recv(128) == b"first"
    must_time_out(backend.recv, 128)
# The allowlist precedes both the overlapping external feed and the UDP meter.
with sender("127.0.0.1") as client:
    for _ in range(2):
        client.sendto(b"allowed", udp)
        assert backend.recv(128) == b"allowed"
with sender("127.0.0.5", socket.SOCK_STREAM) as first, sender("127.0.0.5", socket.SOCK_STREAM) as second:
    first.connect(tcp)
    must_time_out(second.connect, tcp)
    # Complete a valid status request. No backend listens, which must not cause a ban.
    host = b"mc.example.com"
    packet = bytes([0,253,5,len(host)]) + host + bytes([99,221,1])
    first.sendall(bytes([len(packet)]) + packet + bytes([1,0]))
    assert first.recv(1) == b""
# The client then sends the ping of Minecraft 1.6, which must not cause a ban either.
time.sleep(4)  # For the SYN meter
with sender("127.0.0.5", socket.SOCK_STREAM) as client:
    client.settimeout(1)
    client.connect(tcp)
    client.sendall(bytes([0xfe, 1, 0xfa]))
    assert client.recv(1) == b"", "the fallback ping should close normally"
PYTHON
docker logs "$proxy" 2>&1 | grep '"backend unreachable","target":"127.0.0.1:25566"'
cli status | grep '"active_bans":1'
sed -i 's/dry_run=false/dry_run=true/' "$dir/config.toml"
cli reload
test -z "$(nft list tables)"
sed -i 's/dry_run=true/dry_run=false/' "$dir/config.toml"
cli reload
nft list table inet mc_stealth_proxy | grep 'chain input'
cli status | grep '"active_bans":0'
# Complete the TCP handshakes first, then submit a burst of violations.
docker run --rm -i --network "container:$namespace" --cap-drop ALL python:3.13-alpine python - <<'PYTHON'
import select
import socket
clients = [
    socket.create_connection(("127.0.0.1", 25565), timeout=2,
                             source_address=(f"127.0.1.{i}", 0))
    for i in range(1, 49)
]
for client in clients:
    client.sendall(bytes([0]))
assert not select.select(clients, [], [], 0.5)[0], "client saw a disconnect"
PYTHON
cli status | grep '"active_bans":48'
docker stop "$proxy" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$proxy")" = 0
tables=$(nft list tables)
test -z "$tables"
# A dry-run process without NET_ADMIN must survive failed activation.
docker rm "$proxy" >/dev/null
proxy=
sed -i 's/dry_run=false/dry_run=true/' "$dir/config.toml"
proxy=$(docker run -d --network none --cap-drop ALL --read-only --tmpfs /run/mc-proxy \
    -v "$dir:/etc/mc-proxy:ro" "$image")
sleep 1
cli status
sed -i 's/dry_run=true/dry_run=false/' "$dir/config.toml"
if cli reload; then exit 1; fi
cli status | grep '"dry_run":true'
docker stop "$proxy" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$proxy")" = 0
