#!/bin/sh
set -eu
id=$(docker run -d --network none --cap-drop ALL --cap-add NET_ADMIN --read-only --tmpfs /run/mc-proxy -v "$PWD/config:/etc/mc-proxy:ro" "${1:-mc-proxy:test}")
trap 'docker rm -f "$id" >/dev/null' EXIT
sleep .4
python3 - <<'PY' | docker exec -i "$id" nft -f -
from ipaddress import IPv4Address
for start in range(0,65536,512):
 print("add element inet mc_stealth_proxy banned_v4 {",",".join(str(IPv4Address(0xc0000000+i))+" timeout 300s" for i in range(start,min(start+512,65535))),"}")
PY
cli() { docker exec "$id" mc-proxy "$@"; }
cli status | grep '"active_bans":65535'
docker run --rm -i --network "container:$id" --cap-drop ALL python:3.13-alpine python - <<'PY'
import socket
clients = [socket.create_connection(("127.0.0.1",25565), timeout=2,
                                    source_address=(f"127.0.2.{i}",0)) for i in range(1,9)]
for c in clients:
    c.sendall(bytes([0]))
PY
sleep 1
cli status | grep '"active_bans":65536'
if cli ban 203.0.113.1 90; then exit 1; fi
cli unban 192.0.0.1
cli unban 192.0.0.1
cli status | grep '"active_bans":65535'
# Expired bans leave the listing before the kernel frees their slots. Violations
# arriving in that window must still be banned, alone or as a batch.
python3 - "$id" <<'PY'
import json, subprocess, sys, time
proxy = sys.argv[1]
SET = "element inet mc_stealth_proxy banned_v4"
CLIENT = """
import select, socket, sys
n = int(sys.argv[1])
print("ready", flush=True)
sys.stdin.readline()
clients = [socket.create_connection(("127.0.0.1", 25565), timeout=5,
                                    source_address=(f"127.0.{n + 10}.{i}", 0)) for i in range(1, n + 1)]
for c in clients:
    c.sendall(bytes([0]))
if select.select(clients, [], [], 4)[0]:
    sys.exit("client saw a disconnect")
"""
def nft(script):
    subprocess.run(["docker", "exec", "-i", proxy, "nft", "-f", "-"], input=script, text=True, check=True)
def active():
    out = subprocess.run(["docker", "exec", proxy, "mc-proxy", "status"], capture_output=True, check=True).stdout
    return json.loads(out)["data"]["active_bans"]
# The set starts with one free slot. The first round fills it,
# so the second frees eight.
for n, spare in ((1, 0), (8, 8)):
    if spare:
        nft(f"delete {SET} {{ {','.join(f'192.0.1.{i}' for i in range(spare))} }}")
    client = subprocess.Popen(["docker", "run", "--rm", "-i", "--network", f"container:{proxy}", "--cap-drop", "ALL",
                               "python:3.13-alpine", "python", "-c", CLIENT, str(n)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert client.stdout.readline() == "ready\n"
    nft(f"add {SET} {{ {','.join(f'203.0.113.{i} timeout 3s' for i in range(n))} }}")
    expiry = time.monotonic() + 3
    assert active() == 65536
    time.sleep(max(0, expiry - time.monotonic()))
    client.stdin.write("go\n")
    client.stdin.flush()
    assert client.wait(timeout=30) == 0
    assert active() == 65536
    print(f"{n} bans reused expired capacity")
# A manual ban issued right after an expiry must also find the slot.
for i in range(5):
    nft(f"delete {SET} {{ 192.0.3.{i} }}\nadd {SET} {{ 203.0.113.{100 + i} timeout 1s }}")
    expiry = time.monotonic() + 1
    assert active() == 65536
    time.sleep(max(0, expiry - time.monotonic()))
    subprocess.run(["docker", "exec", proxy, "mc-proxy", "ban", f"198.51.100.{i + 1}", "300"], check=True)
print("manual bans reused expired capacity")
PY
