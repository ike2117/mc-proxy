#!/bin/sh
# Opt-in Internet test of DNS, rustls certificate validation and parsing in scratch.
set -eu
image=${1:-mc-proxy:test}
dir=$(mktemp -d)
id=
cleanup(){
    if [ -n "$id" ]; then
        docker logs "$id"
        docker rm -f "$id" >/dev/null
    fi
    rm -f "$dir/config.toml"
    rmdir "$dir"
}
trap cleanup EXIT
chmod 755 "$dir"
cat > "$dir/config.toml" <<'TOML'
listen_addr="127.0.0.1:25565"
dry_run=true
[routes."test.local"]
target="127.0.0.1:25566"
[external_blocklists]
enabled=true
sources=["https://www.cloudflare.com/ips-v4"]
TOML
id=$(docker run -d --cap-drop ALL --read-only --tmpfs /run/mc-proxy \
    -v "$dir:/etc/mc-proxy:ro" "$image")
for i in $(seq 1 25); do
    if result=$(docker exec "$id" mc-proxy status 2>/dev/null); then
        echo "$result" | grep -E '"external_ranges":[1-9]'
        exit 0
    fi
    sleep 1
done
exit 1
