#!/bin/sh
# Checks the `mc-proxy` script with a fake `docker` that only notes how it was called. Needs python3.
set -eu
script=$(cd "$(dirname "$0")/.." && pwd)/mc-proxy
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cat > "$dir/docker" <<'FAKE'
#!/bin/sh
case "$*" in info | 'compose version') exit ;; esac
echo "$*" >> "$LOG"
case "$*:$MODE" in
    'compose up'*) exit "$UP" ;;
    'compose -f docker-compose.yml config --images'*) echo "$RELEASE" ;;
    'compose config --images'*) echo "$NAMED" ;;
    'compose config mc-proxy:'*)
        # Also prints the services that it depends on, whose policies do not matter.
        printf 'services:\n  a:\n    pull_policy: always\n  mc-proxy:\n%s\n  z:\n    pull_policy: daily\n' "$POLICY" ;;
    'compose pull'*) exit "$PULL" ;;
    'compose run --help:'*) echo "$RUN_HELP" ;;
    # While the script waits for the proxy, each call has a limit. What they answer depends on the
    # seconds that have passed.
    'compose ps --all --quiet'*) seconds=$(cat "$CLOCK"); [ -z "$LIMITED" ] && echo container || eval "$PS" ;;
    'inspect '*StartedAt*) seconds=$(cat "$CLOCK"); [ -z "$LIMITED" ] && echo no limit || eval "$START" ;;
    'inspect '*Health*) echo "$HEALTH" ;;
    'inspect '*Running*) echo true ;;
    'inspect '*.Image*) echo "$RUNNING" ;;
    *config-hash* | *--hash*) echo hash ;;
    'image ls '*mc-proxy:previous*) eval "$IMAGES" ;;
    'image inspect '*mc-proxy:running*) [ -n "$GOOD" ] && echo "$GOOD" ;;
    'image inspect '*) echo new ;;
    *'--human --version:old') echo "error: unexpected argument '--human' found" >&2; exit 2 ;;
    *'--human --version:'*) echo 'mc-proxy 1' ;;
    *--human*:odd) echo "error: something about '--human'" >&2; exit 2 ;;
    *--human*:fails) echo 'Error: no such player' >&2; exit 1 ;;
    *--human*) echo 'text to read' ;;
    *) echo '{"ok":true}' ;;
esac
FAKE
cat > "$dir/sleep" <<'FAKE'
#!/bin/sh
echo $(($(cat "$CLOCK") + $1)) > "$CLOCK"
[ -z "$SIGNAL" ] || kill -s "$SIGNAL" "$PPID"
FAKE
cat > "$dir/date" <<'FAKE'
#!/bin/sh
cat "$CLOCK"
FAKE
cat > "$dir/timeout" <<'FAKE'
#!/bin/sh
case "$*" in '-s KILL 10 docker '*) shift 3 ;; *) echo "wrong limit: $*" >&2; exit 1 ;; esac
LIMITED=yes exec "$@"
FAKE
chmod +x "$dir/docker" "$dir/sleep" "$dir/date" "$dir/timeout"
export UP=0 PULL=0 RUN_HELP='      --pull string   Pull image before running' NAMED=ghcr.io/ike2117/mc-proxy:1 RELEASE=ghcr.io/ike2117/mc-proxy:1 POLICY= CLOCK="$dir/clock" PREVIOUS= SIGNAL= LIMITED= PS='echo container' IMAGES='echo $PREVIOUS' START='echo running A healthy'
echo 0 > "$CLOCK"
export PATH="$dir:$PATH" LOG="$dir/log" MODE= HEALTH= GOOD= RUNNING=old
# Runs the script on a terminal. Prints the output, what docker was asked to run, and the exit code.
terminal() {
    : > "$LOG"
    python3 -c '
import os, subprocess, sys
master, slave = os.openpty()
child = subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL, stdout=slave, stderr=slave)
os.close(slave)
out = b""
while True:
    try:
        data = os.read(master, 1024)
    except OSError:
        break
    if not data:
        break
    out += data
print(out.decode().replace("\r", ""), end="")
print("code", child.wait())
' "$script" "$@"
    sed 's/.*-T mc-proxy mc-proxy/ran/' "$LOG"
}
expect() {
    if [ "$1" != "$2" ]; then
        printf 'expected:\n%s\ngot:\n%s\n' "$2" "$1" >&2
        exit 1
    fi
}
expect "$(terminal kick 1 2)" "text to read
code 0
ran --human --version
ran --human kick 1 2"
# JSON when asked for, wherever the option is, and with other arguments as they were.
expect "$(terminal ban 192.0.2.1 60 'very  rude' --json)" '{"ok":true}
code 0
ran ban 192.0.2.1 60 very  rude'
# After --, these are words.
for word in --json --human; do
    expect "$(terminal ban 192.0.2.1 60 -- $word)" "text to read
code 0
ran --human --version
ran --human ban 192.0.2.1 60 -- $word"
done
expect "$(terminal ban 192.0.2.1 60 --json -- --json)" '{"ok":true}
code 0
ran ban 192.0.2.1 60 -- --json'
# JSON when a program reads, without asking anything else.
: > "$LOG"
expect "$("$script" status)" '{"ok":true}'
expect "$(grep -c human "$LOG" || :)" 0
# An older proxy does not know --human.
MODE=old
expect "$(terminal reload)" '{"ok":true}
code 0
ran --human --version
ran reload'
# Errors are shown and keep their code, and no command is sent twice, whatever they say.
MODE=odd
expect "$(terminal reload)" "error: something about '--human'
code 2
ran --human --version
ran --human reload"
MODE=fails
expect "$(terminal kick 1 2)" "Error: no such player
code 1
ran --human --version
ran --human kick 1 2"
code=0
error=$("$script" nonsense 2>&1) || code=$?
expect "$code $error" "2 mc-proxy: Unknown command: nonsense
Run 'mc-proxy help' to see all commands."
# An update saves the running image before the build, which would make Docker forget it.
export GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
mkdir "$dir/origin"
cp "$script" "$dir/origin/"
git -C "$dir/origin" init -q
git -C "$dir/origin" add .
git -C "$dir/origin" commit -qm 1
git clone -q "$dir/origin" "$dir/copy"
MODE=
steps() {
    grep -E '^image tag|^compose (build|pull|run --rm|up)' "$LOG" | cut -d' ' -f1-4
}
built='compose build mc-proxy
compose run --rm -T'
up='compose up -d --no-build'
HEALTH='running healthy' GOOD=old
: > "$LOG"
code=0
echo n | "$dir/copy/mc-proxy" update >/dev/null 2>&1 || code=$?
expect "$code $(steps)" "1 image tag old mc-proxy:running
$built"
: > "$LOG"
"$dir/copy/mc-proxy" update -y >/dev/null 2>&1
expect "$(steps)" "image tag old mc-proxy:running
$built
image tag old mc-proxy:previous
$up"
# With --pull, the published image is downloaded instead of built.
: > "$LOG"
"$dir/copy/mc-proxy" update --pull -y >/dev/null 2>&1
expect "$(steps)" "image tag old mc-proxy:running
compose pull mc-proxy
compose run --rm -T
image tag old mc-proxy:previous
$up"
# Whoever does not restart now is told to download again later, not to build.
code=0
out=$(echo n | "$dir/copy/mc-proxy" update --pull 2>&1) || code=$?
expect "$code" 1
case $out in *"Run 'mc-proxy update --pull' again"*) ;; *) expect "$out" 'a hint with --pull' ;; esac
# A failed download changes nothing, and neither do settings for a local build.
pull_fails() {
    : > "$LOG"
    code=0
    out=$("$dir/copy/mc-proxy" update --pull -y 2>&1) || code=$?
    expect "$code $(steps)" "1 $1"
    case $out in *"$2"*) ;; *) expect "$out" "$2" ;; esac
}
PULL=1
pull_fails "image tag old mc-proxy:running
compose pull mc-proxy" 'Download failed.'
PULL=0
NAMED=mc-proxy:local
pull_fails '' "name $NAMED. Run 'mc-proxy update' without --pull"
# Building would put the new code under a pinned tag, so that is not suggested.
for NAMED in ghcr.io/ike2117/mc-proxy:0 ghcr.io/ike2117/mc-proxy@sha256:0 mc-proxy:previous; do
    pull_fails '' "pin $NAMED, not $RELEASE. Remove that pin"
done
NAMED=mc-proxy:local RELEASE=mc-proxy:local
pull_fails '' 'to name a published image'
NAMED=ghcr.io/ike2117/mc-proxy:1 RELEASE=ghcr.io/ike2117/mc-proxy:1
for policy in build never missing daily; do
    POLICY="    pull_policy: $policy"
    pull_fails '' "'pull_policy: $policy'"
done
POLICY='    pull_policy: always'
: > "$LOG"
"$dir/copy/mc-proxy" update --pull -y >/dev/null 2>&1
expect "$(steps | sed -n 2p)" 'compose pull mc-proxy'
POLICY=
# After the download, the check and the start must not fetch yet another image. Older versions of
# Compose do not know this option for `run`.
starts() {
    : > "$LOG"
    "$dir/copy/mc-proxy" update -y "$@" >/dev/null 2>&1
    grep -E '^compose (run --rm|up)' "$LOG"
}
expect "$(starts --pull)" 'compose run --rm -T --pull never mc-proxy check
compose up -d --no-build --pull never mc-proxy'
RUN_HELP='      --quiet-pull   Pull without printing progress information'
expect "$(starts --pull)" 'compose run --rm -T mc-proxy check
compose up -d --no-build --pull never mc-proxy'
# An update that builds needs the option only if Compose would download over the build. Where the
# check would do that anyway, the update stops before it builds.
new_help='      --pull string   Pull image before running' old_help=$RUN_HELP
for policy in '' build missing if_not_present never; do
    POLICY=${policy:+"    pull_policy: $policy"}
    for RUN_HELP in "$new_help" "$old_help"; do
        expect "$(starts)" 'compose run --rm -T mc-proxy check
compose up -d --no-build mc-proxy'
    done
done
for policy in always daily weekly every_12h refresh; do
    POLICY="    pull_policy: $policy"
    RUN_HELP=$new_help
    expect "$(starts)" 'compose run --rm -T --pull never mc-proxy check
compose up -d --no-build --pull never mc-proxy'
    RUN_HELP=$old_help
    : > "$LOG"
    code=0
    out=$("$dir/copy/mc-proxy" update -y 2>&1) || code=$?
    expect "$code $(steps)" '1 '
    case $out in *"With 'pull_policy: $policy', this version"*) ;; *) expect "$out" 'a refusal' ;; esac
done
# After a download, older versions still start what was checked.
POLICY='    pull_policy: always'
expect "$(starts --pull)" 'compose run --rm -T mc-proxy check
compose up -d --no-build --pull never mc-proxy'
POLICY=
# One that stopped, keeps crashing or has not shown yet that it works does not become the image
# to roll back to. The last one that worked stays that.
for HEALTH in 'exited unhealthy' 'restarting unhealthy' 'running starting' 'running unhealthy' 'running '; do
    GOOD=older
    : > "$LOG"
    "$dir/copy/mc-proxy" update -y >/dev/null 2>&1
    expect "$(steps)" "$built
image tag older mc-proxy:previous
$up"
    GOOD=
    : > "$LOG"
    "$dir/copy/mc-proxy" update -y >/dev/null 2>&1
    expect "$(steps)" "$built
$up"
done
# An update succeeds only once the proxy has shown that it works.
HEALTH='running healthy' GOOD=old PREVIOUS=old
# Checks the exit code, the seconds it took and a part of the output, and leaves the rest in $out.
updated() {
    echo 0 > "$CLOCK"
    code=0
    out=$("$dir/copy/mc-proxy" update -y 2>&1) || code=$?
    expect "$code $(cat "$CLOCK")" "$1"
    case $out in *"$2"*) ;; *) expect "$out" "$2" ;; esac
}
says() {
    case $out in *"$1"*) ;; *) expect "$out" "$1" ;; esac
}
never() {
    case $out in *"$1"*) expect "$out" "no: $1" ;; esac
}
# The same goes for a new version, and for one that is running already but may not work.
for RUNNING in old new; do
    [ $RUNNING = old ] && done='Updated. The proxy is running.' || done='Already up to date. Nothing was restarted.'
    START='[ $seconds -lt 6 ] && echo running A starting || echo running A healthy'
    updated '0 10' "$done"
    # Before version 25, Docker takes 30 seconds to check.
    START='[ $seconds -lt 31 ] && echo running A starting || echo running A healthy'
    updated '0 31' "$done"
    # Without a health check.
    START='echo "running A "'
    updated '0 20' "$done"
    # It crashes between two looks, with and without a health check.
    for health in healthy ''; do
        START='[ $seconds -lt 8 ] && echo "running A '$health'" || echo "running B '$health'"'
        updated '1 8' 'The proxy crashed, and Docker has restarted it.'
        says 'image: mc-proxy:previous'
        never "$done"
    done
    # Only the time that it runs counts.
    for state in created paused; do
        START='[ $seconds -lt 30 ] && echo '$state' A || echo running A healthy'
        updated '0 40' "$done"
    done
    START='case $seconds in 5) echo paused A healthy ;; *) echo running A healthy ;; esac'
    updated '0 16' "$done"
    START='echo restarting A unhealthy'
    updated '1 0' 'The proxy crashed, and Docker is restarting it.'
    START='echo exited A unhealthy'
    updated '1 0' 'The proxy has stopped.'
    START='echo running A unhealthy'
    updated '1 0' 'fails its health check'
    START='echo running A starting'
    updated '1 120' 'within 2 minutes (last state: running A starting)'
    START='echo running A healthy'
    for SIGNAL in INT TERM; do
        [ "$SIGNAL" = INT ] && number=130 || number=143
        updated "$number 1" 'Interrupted, so it is not known whether the proxy works.'
        says 'image: mc-proxy:previous'
        never "$done"
    done
    SIGNAL=
    # Docker fails for a while, and then for good, when asked for the container or its state.
    PS='[ $seconds -lt 5 ] && exit 1 || echo container'
    updated '0 15' "$done"
    PS='exit 1'
    updated '1 120' 'last state: unknown, Docker did not answer'
    says 'image: mc-proxy:previous'
    PS='echo container' START='exit 1'
    updated '1 120' 'last state: unknown, Docker did not answer'
    PS=:
    updated '1 0' 'The proxy has stopped.'
    PS='echo container'
    # Docker stalls, so each call lasts until its limit, and then the wait still ends in time.
    START='sleep 10; exit 137'
    updated '1 120' 'last state: unknown, Docker did not answer'
    # An answer that comes after the deadline does not count, unless it is bad news.
    START='[ $seconds -lt 9 ] || sleep 115; echo running A healthy'
    updated '1 124' 'within 2 minutes (last state: running A healthy)'
    never "$done"
    START='[ $seconds -lt 9 ] && echo running A healthy || { sleep 115; echo exited A; }'
    updated '1 124' 'The proxy has stopped.'
    # A late answer is no proof that the proxy has run all the while.
    START='[ $seconds -gt 0 ] || sleep 50; echo running A healthy'
    updated '0 60' "$done"
done
RUNNING=old START='echo running A healthy' UP=1
updated '1 0' 'Could not start the new container.'
says 'image: mc-proxy:previous'
UP=0
# A lookup that fails does not mean that there is no such image.
START='echo exited A' IMAGES='exit 1'
updated '1 0' 'Docker did not say whether an earlier working image is saved.'
says "'docker image ls mc-proxy:previous'"
says 'image: mc-proxy:previous'
never 'none to roll back to'
IMAGES='echo $PREVIOUS'
# Nobody is sent back to an image that is not there, or that is the one that fails.
START='echo exited A'
for PREVIOUS in '' new; do
    updated '1 0' 'none to roll back to'
    never 'image: mc-proxy:previous'
done
"$script" help | awk 'length > 88 { print "too long: " $0; exit 1 }'
echo "shortcuts ok"
