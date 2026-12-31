#!/bin/sh
# Delay every full ban listing past the former four-second limit, using the real nft.
set -eu
image=${1:-mc-proxy:test}
dir=$(mktemp -d)
id=
donor=$(docker create alpine:3.21)
cleanup() {
    docker rm -f "$donor" >/dev/null
    if [ -n "$id" ]; then
        docker logs "$id"
        docker rm -f "$id" >/dev/null
    fi
    rm -rf "$dir"
}
trap cleanup EXIT
chmod 755 "$dir"
# The scratch image has no shell. Lend it one, and move nft behind the wrapper.
docker cp -q "$donor:/bin/busybox" "$dir/busybox"
docker rm "$donor" >/dev/null
donor=$(docker create "$image")
docker cp -q "$donor:/usr/sbin/nft" "$dir/nft.real"
cat > "$dir/nft" <<'WRAPPER'
#!/bin/sh
[ "$1" != -j ] || /bin/sleep 7
exec /usr/sbin/nft.real "$@"
WRAPPER
chmod 755 "$dir/nft"
cat > "$dir/config.toml" <<'TOML'
listen_addr="127.0.0.1:25565"
metrics_addr="127.0.0.1:9090"
[routes."test.local"]
target="127.0.0.1:25566"
TOML
# Only the interval is overridden. The timeout comes from the image.
id=$(docker run -d --network none --cap-drop ALL --cap-add NET_ADMIN --read-only \
    --health-interval 1s --tmpfs /run/mc-proxy \
    -v "$dir/config.toml:/etc/mc-proxy/config.toml:ro" \
    -v "$dir/busybox:/bin/sh:ro" -v "$dir/busybox:/bin/sleep:ro" \
    -v "$dir/nft.real:/usr/sbin/nft.real:ro" -v "$dir/nft:/usr/sbin/nft:ro" "$image")
python3 - "$id" <<'PY'
import json, subprocess, sys, time
proxy = sys.argv[1]
SCRAPE = """
from urllib.request import urlopen
print(urlopen("http://127.0.0.1:9090/metrics", timeout=60).read().decode())
"""
def start(*args):
    return subprocess.Popen(["docker", "exec", proxy, "mc-proxy", *args], stdout=subprocess.PIPE, text=True)
def fast(*args):
    begin = time.monotonic()
    out = start(*args).communicate(timeout=60)[0]
    took = time.monotonic() - begin
    assert json.loads(out)["ok"] and took < 4, (args, out, took)
def output(process):
    out = process.communicate(timeout=60)[0]
    assert process.returncode == 0, out
    return out
time.sleep(1)
fast("ban", "192.0.2.1", "300")
begin = time.monotonic()
status = start("status")
scrape = subprocess.Popen(["docker", "run", "--rm", "--network", f"container:{proxy}", "--cap-drop", "ALL",
                           "python:3.13-alpine", "python", "-c", SCRAPE], stdout=subprocess.PIPE, text=True)
time.sleep(1)
# Neither changes nor the check for an absent address may wait for the listing.
fast("ban", "192.0.2.2", "300")
fast("unban", "192.0.2.2")
fast("unban", "192.0.2.3")
assert json.loads(output(status))["data"]["active_bans"] == 1
assert time.monotonic() - begin >= 7, "the listing was not delayed"
assert "mc_proxy_active_bans 1\n" in output(scrape)
for _ in range(40):
    health = subprocess.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", proxy],
                            capture_output=True, text=True, check=True).stdout.strip()
    if health != "starting":
        break
    time.sleep(1)
assert health == "healthy", health
pending = start("status")
time.sleep(1)
assert pending.poll() is None
begin = time.monotonic()
subprocess.run(["docker", "stop", "-t", "20", proxy], check=True, stdout=subprocess.DEVNULL)
took = time.monotonic() - begin
assert took < 4, f"shutdown took {took:.1f}s"
code = subprocess.run(["docker", "inspect", "-f", "{{.State.ExitCode}}", proxy],
                      capture_output=True, text=True, check=True).stdout.strip()
assert code == "0", code
pending.communicate(timeout=10)
print("slow listings do not break or delay other operations")
PY
