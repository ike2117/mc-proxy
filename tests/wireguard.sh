#!/bin/sh
# Counts the peers of real tunnels in a disposable network namespace, with keys made for the test.
# Needs the wireguard kernel module. Never use the interfaces of the host.
set -eu
image=${1:-mc-proxy:test}
namespace=$(docker run -d --network none --cap-drop ALL --cap-add NET_ADMIN alpine:3.21 sleep 300)
proxy=
dir=$(mktemp -d)
cleanup() {
    if [ -n "$proxy" ]; then
        docker logs "$proxy"
        docker rm -f "$proxy" >/dev/null
    fi
    rm -f "$dir/config.toml"
    rmdir "$dir"
    docker rm -f "$namespace" >/dev/null
}
trap cleanup EXIT
link() { docker exec "$namespace" ip link "$@"; }
wg() {
    docker run --rm -i --network "container:$namespace" --cap-drop ALL --cap-add NET_ADMIN \
        --entrypoint /usr/bin/wg "$image" "$@"
}
expect() {
    for _ in $(seq 30); do
        stats=$(docker exec "$proxy" mc-proxy stats)
        case $stats in *"\"wireguard\":$1"*) return ;; esac
        sleep 0.5
    done
    echo "expected $1, got $stats" >&2
    exit 1
}
config() { printf '%s\nlisten_addr="127.0.0.1:25565"\n[routes."mc.example.com"]\ntarget="127.0.0.1:25566"\n' "$1"; }

chmod 755 "$dir"
config '' > "$dir/config.toml"
proxy=$(docker run -d --network "container:$namespace" --cap-drop ALL --cap-add NET_ADMIN \
    --read-only --security-opt no-new-privileges --tmpfs /run/mc-proxy \
    -v "$dir:/etc/mc-proxy:ro" "$image")
sleep 1
expect null

# An unrelated tunnel does not count. Its keepalive starts the handshake with the other one.
home=$(wg genkey)
vps=$(wg genkey)
home_public=$(echo "$home" | wg pubkey)
vps_public=$(echo "$vps" | wg pubkey)
spare=$(wg genkey | wg pubkey)
link add wg9 type wireguard
echo "$home" | wg set wg9 listen-port 51821 private-key /dev/stdin \
    peer "$vps_public" endpoint 127.0.0.1:51820 persistent-keepalive 1 allowed-ips 10.10.0.1/32
link set lo up
link set wg9 up
expect null

link add mc-proxy type wireguard
echo "$vps" | wg set mc-proxy listen-port 51820 private-key /dev/stdin \
    peer "$home_public" allowed-ips 10.10.0.2/32 peer "$spare" allowed-ips 10.10.0.3/32
expect '{"peers":{"configured":2,"connected":0}}'
link set mc-proxy up
expect '{"peers":{"configured":2,"connected":1}}'
wg set mc-proxy peer "$spare" remove
expect '{"peers":{"configured":1,"connected":1}}'

link del mc-proxy
expect '"down"'
config 'wireguard_interface="wg9"' > "$dir/config.toml"
docker exec "$proxy" mc-proxy reload
expect '{"peers":{"configured":1,"connected":1}}'

if docker logs "$proxy" 2>&1 | grep -i wireguard; then exit 1; fi
if docker logs "$proxy" 2>&1 | grep -F -e "$home" -e "$vps"; then exit 1; fi
