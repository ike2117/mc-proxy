#!/bin/sh
# A blocklist that cannot be downloaded must not stop the proxy or its firewall. Runs without
# network access, and checks the file permissions that docs/DEPLOYMENT.md asks for.
# An optional second argument is a saved Spamhaus DROP list to use as the stored copy.
set -eu
image=${1:-mc-proxy:test}
list=${2:-}
url=https://www.spamhaus.org/drop/drop_v4.json
dir=$(mktemp -d)
volume=$(docker volume create)
id=
cleanup(){
    if [ -n "$id" ]; then
        docker logs "$id"
        docker rm -f "$id" >/dev/null
    fi
    docker volume rm "$volume" >/dev/null
    rm -f "$dir/config.toml" "$dir/list" "$dir/list.config" "$dir/GeoLite2-Country.mmdb"
    rmdir "$dir"
}
trap cleanup EXIT
chmod 755 "$dir"
cat > "$dir/config.toml" <<TOML
listen_addr="127.0.0.1:25565"
[routes."test.local"]
target="127.0.0.1:25566"
[external_blocklists]
enabled=true
TOML
chmod 644 "$dir/config.toml"
if [ -n "$list" ]; then
    cp "$list" "$dir/list"
else
    printf '{"cidr":"192.0.2.0/24"}\n{"cidr":"198.51.100.0/24"}\n' > "$dir/list"
fi
chmod 644 "$dir/list"
options="--network none --cap-drop ALL --cap-add NET_ADMIN --read-only --security-opt no-new-privileges"
ready(){
    for i in $(seq 50); do
        if docker exec "$id" mc-proxy status 2>/dev/null; then return 0; fi
        sleep 0.2
    done
    return 1
}
logged(){ docker logs "$id" 2>&1 | grep -c "$1" || true; }
# The check needs no network, no capability and no writable directory.
check(){
    docker run --rm --network none --cap-drop ALL --read-only -v "$dir:/etc/mc-proxy:ro" "$image" check 2>&1
}
check | grep '^config config.toml is valid$'
# A wrong owner or mode stops the proxy, and the error names the file.
refused(){
    want=$1
    shift
    if out=$(docker run --rm $options -v "$dir:/etc/mc-proxy:ro" "$@" "$image" 2>&1); then exit 1; fi
    # The cause follows on a line of its own.
    echo "$out" | sed -n '/^Error: /,$p' | tr -s '\n ' ' ' | grep "$want"
}
refused 'admin socket /run/mc-proxy/mc-proxy.sock Caused by: Permission denied' \
    --tmpfs /run/mc-proxy:uid=12345,mode=755
cp "$(dirname "$0")/fixtures/GeoLite2-Country.mmdb" "$dir/"
chmod 600 "$dir/GeoLite2-Country.mmdb"
if [ "$(id -u)" != 0 ]; then
    cp "$dir/config.toml" "$dir/list.config"
    printf '[geoip]\ncountry_mode="allowlist"\ncountry_db_path="/etc/mc-proxy/GeoLite2-Country.mmdb"\n' \
        >> "$dir/config.toml"
    refused 'Country database /etc/mc-proxy/GeoLite2-Country.mmdb Caused by: .*Permission denied' \
        --tmpfs /run/mc-proxy
    if out=$(check); then exit 1; fi
    echo "$out" | grep 'Country database /etc/mc-proxy/GeoLite2-Country.mmdb'
    chmod 600 "$dir/config.toml"
    refused 'config /etc/mc-proxy/config.toml Caused by: Permission denied' --tmpfs /run/mc-proxy
    chmod 644 "$dir/config.toml"
    cat "$dir/list.config" > "$dir/config.toml"
    rm "$dir/list.config"
fi

# No stored copy: the firewall works without the list.
id=$(docker run -d $options -v "$dir:/etc/mc-proxy:ro" -v "$volume:/run/mc-proxy" "$image")
ready | grep '"external_ranges":0'
docker exec "$id" nft list chain inet mc_stealth_proxy input | grep '@banned_v4'
docker exec "$id" mc-proxy ban 192.0.2.1 60
docker exec "$id" mc-proxy reload
docker exec "$id" mc-proxy status | grep '"active_bans":1'
test "$(logged 'blocklist download failed"')" = 1
# A restart does not ask again at once.
docker restart "$id" >/dev/null
ready | grep '"external_ranges":0'
test "$(logged 'blocklist download failed"')" = 1
logged 'postponed' | grep -v '^0$'

# With an old copy, the list stays active while the download fails.
docker stop "$id" >/dev/null
state=/run/mc-proxy/mc-proxy.sock.feeds
in_volume(){ docker run --rm -i --network none -v "$volume:/run/mc-proxy" alpine:3.21 sh -c "$1"; }
in_volume "stat -c '%a %U %n' $state" | grep '^600 root '
# Writes the stored copy as the proxy would have some time ago.
store(){
    python3 -I - "$url" "$dir/list" "$1" <<'PY' | in_volume "cat > $state"
import hashlib, json, sys, time
url, path, age = sys.argv[1:]
raw = open(path, "rb").read()
records = [json.loads(line) for line in raw.splitlines()]
nets = [record["cidr"] for record in records if "cidr" in record]
entry = {"tried": int(time.time()) - int(age), "failures": 0,
         "current": {"nets": nets, "bytes": len(raw)}, "staged": None}
body = json.dumps({hashlib.sha256(url.encode()).hexdigest(): entry})
print("mc-proxy-feeds-1", hashlib.sha256(body.encode()).hexdigest())
print(body, end="")
PY
}
store 200000
docker start "$id" >/dev/null
ready | grep -E '"external_ranges":[1-9]'
test "$(logged 'blocklist download failed"')" = 2
# A current copy is used without a download.
docker stop "$id" >/dev/null
store 3600
docker start "$id" >/dev/null
ready | grep -E '"external_ranges":[1-9]'
docker exec "$id" mc-proxy reload
test "$(logged 'blocklist download failed"')" = 2
# A cut-off copy is not used.
docker stop "$id" >/dev/null
in_volume 'f=/run/mc-proxy/mc-proxy.sock.feeds; n=$(stat -c %s $f); head -c $((n-20)) $f > /tmp/cut && cat /tmp/cut > $f'
docker start "$id" >/dev/null
ready | grep '"external_ranges":0'
test "$(logged 'stored blocklists are unusable')" = 1
docker stop "$id" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$id")" = 0
