#!/bin/sh
# Exercise the full configured entry count with non-adjacent intervals.
set -eu
image=${1:-mc-proxy:test}
dir=$(mktemp -d)
id=
cleanup(){
    if [ -n "$id" ]; then
        docker logs "$id"
        docker rm -f "$id" >/dev/null
    fi
    rm -f "$dir/config.toml" "$dir/feed"
    rmdir "$dir"
}
trap cleanup EXIT
chmod 755 "$dir"
cat > "$dir/config.toml" <<'TOML'
allowlist_cidrs=[]
listen_addr="127.0.0.1:25565"
[routes."test.local"]
target="127.0.0.1:25566"
[external_blocklists]
enabled=true
sources=["/etc/mc-proxy/feed"]
TOML
touch "$dir/feed"
id=$(docker run -d --network none --cap-drop ALL --cap-add NET_ADMIN --read-only \
    --tmpfs /run/mc-proxy -v "$dir:/etc/mc-proxy:ro" "$image")
python3 - >"$dir/feed" <<'PY'
from ipaddress import IPv4Address
for i in range(250000):
    print(f"{IPv4Address(0x64000000 + 8*i)}/30")
PY
for i in 1 2 3; do
    if docker exec "$id" mc-proxy status >/dev/null 2>&1; then break; fi
    sleep 1
done
for pass in 1 2; do
    sed -i "s|^allowlist_cidrs=.*|allowlist_cidrs=['127.0.0.$((pass+10))/32']|" "$dir/config.toml"
    start=$(date +%s%N)
    docker exec "$id" mc-proxy reload &
    reload=$!
    sleep 0.3
    # Exercise a dynamic ban while nft is preparing the external interval set.
    ban_start=$(date +%s%N)
    docker exec "$id" mc-proxy ban 192.0.2.1 60
    echo "Concurrent ban took $((($(date +%s%N) - ban_start) / 1000000)) ms"
    docker run --rm -i --network "container:$id" --cap-drop ALL python:3.13-alpine python - "$pass" <<'PY'
import socket, sys
with socket.create_connection(("127.0.0.1",25565), timeout=1,
                              source_address=("127.0.1."+sys.argv[1],0)) as client:
    client.sendall(bytes([0]))
    try:
        client.recv(1)
    except TimeoutError:
        pass
    else:
        raise AssertionError("automatic ban failed to suppress disconnect")
PY
    wait "$reload"
    echo "Refresh $pass took $((($(date +%s%N) - start) / 1000000)) ms"
    docker exec "$id" mc-proxy status | grep '"active_bans":'"$((pass+1))" | grep '"external_ranges":250000'
    docker exec "$id" nft get element inet mc_stealth_proxy external_block_v4 '{ 100.30.132.120 }'
done
docker kill --signal HUP "$id" >/dev/null
sleep 0.3
docker stop "$id" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$id")" = 0
# Interrupt the initial firewall transaction. A requested stop is not a failure.
for signal in TERM INT; do
    docker start "$id" >/dev/null
    for i in $(seq 200); do
        if docker top "$id" | grep -q /usr/sbin/nft; then break; fi
        sleep 0.02
    done
    docker top "$id" | grep -q /usr/sbin/nft
    docker kill --signal "$signal" "$id" >/dev/null
    test "$(docker wait "$id")" = 0
    if docker logs "$id" 2>&1 | tail -n 1 | grep '"listening'; then exit 1; fi
    echo "SIG$signal during the initial apply exited cleanly"
done
