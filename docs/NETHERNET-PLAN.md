# NETHERNET-PLAN.md — NetherNet Support Design for `mc-proxy`

> **Developer background.** This is the design and test history of Bedrock support over NetherNet. You do not need it to run the proxy. See the [Geyser setup](DEPLOYMENT.md#bedrock-through-geyser), the [options](CONFIGURATION.md#bedrock-and-other-udp) and [Bedrock sessions](OPERATIONS.md#bedrock-sessions) for that.

> **Status:** Phase 1 and the ICE-name gate from Phase 2 are implemented for `builtin` signaling without a TLS certificate. Phases 3 and 4 are not started. Where the text below differs from [Phase 1 Results](#phase-1-results) or [Phase 2 Results](#phase-2-results), the results apply.
> **Target Repository:** `mc-proxy` (Rust/`tokio` IPv4 stealth L4/L7 reverse proxy, branch `t3/review-handoff`).
> **Engineering Constraints:** Preserve [docs/HANDOFF.md](HANDOFF.md) Power of 10 rules (no `unsafe`, no recursion, fixed stack buffers on the hot path, bounded maps, ≤60-line functions, zero-warning `clippy`, static `musl` distroless `FROM scratch` image with no OpenSSL).

---

## Phase 1 Results

Checked on 2026-12-31 against Geyser 2.13.0 build 1360 (`2dd8024`), CloudburstMC/Network `025864f` and libjuice `f4e2774`. The live test ran Paper 26.4.1 with Geyser behind mc-proxy and WireGuard, with node-nethernet and a client built on Geyser's own transport library. No retail client was available.

**Confirmed:** the PPv2 framing on both planes, raw UDP replies, one relay port per client, the HTTPS probe with fallback to HTTP on the same port, and an SDP answer that names only the proxy (`typ srflx raddr 0.0.0.0 rport 0`). The largest UDP payload on the tunnel was 1,249 bytes including PPv2, with no fragments.

**Corrected:**

| Plan | Finding |
| --- | --- |
| Raise the NetherNet session timeout to 90–120 s | Wrong. libjuice sends a consent check every 4–6 s and drops a silent client after 30 s, so a live session is never idle for 30 s. When a client's relay port changes, libjuice moves the route at the next authenticated check, as long as the PPv2 address stays the same. Play resumed after a proxy restart. A longer timeout only keeps dead sessions in the per-IP cap. There is no `session_timeout_secs`. |
| Existing UDP limits fit | Wrong. One player peaked at 254 upstream packets per second. Three players on one IP lost 922 of 4,962 packets at the default 200/s, and none at 1000/s. |
| Per-IP session cap not mentioned | A join usually comes from a new client port and then opens its own session. With the default cap of 4, the fifth such join within 30 s failed. The sample config uses 16. A join that reuses the address and port of an earlier one takes over its session, see [Fifth Review](#fifth-review). |
| Geyser protects its own signaling port | Partly. Geyser exempts listed proxies from its limit of 8 connections per address, so mc-proxy has to enforce one (`max_signaling_per_ip`). |
| Pass TLS through to Geyser in Phase 1 | Without a certificate this only relays a refusal. mc-proxy ends the handshake itself with `FIN`, as Geyser does, and opens no backend connection. HTTPS in Geyser would need passthrough to be added. |
| Only an `SSLException` triggers the HTTP fallback | Geyser's client library also fell back after a TCP reset. Retail behavior is unknown. |
| `203.0.113.10` as the example address | Geyser refuses to start signaling with documentation addresses. |
| `mtu: 1360` in the NetherNet config | The option affects only RakNet. |
| `node-nethernet` can verify the server identity | Not with Geyser. It expects `cpk` as a JSON Web Key, and Geyser sends base64 DER. The test used a patched copy. |

## Phase 2 Results

Checked on 2026-12-31 with the same versions and topology as Phase 1. Again, no retail client was available.

**Built:** `require_signaling` on a UDP route, which matches the STUN `USERNAME` against joins the backend has answered (`src/grants.rs`), and a relay that frames every HTTP message (`src/http.rs`). [OPERATIONS.md](OPERATIONS.md#bedrock-sessions) describes the behavior and limits.

**Not built:** the IP-based gate, SNI parsing, stricter `Host` checks and filtering inside open sessions.

| Live check | Result |
| --- | --- |
| Three clients joining from one address, two of them in game | All connected. |
| 600 forged checks per second from 2,000 addresses, gate off | All 4,096 sessions in use. A new join failed. |
| The same flood, gate on | No session opened. A player in game was unaffected and a new player joined. |
| A real player's `USERNAME` replayed from 2,000 addresses | 16 sessions, all charged to that player's address. The player stayed in game. Another join from the same address failed. |
| Client port and IP address changed in game | Play resumed. At the time this held only while the old port still reached the client. See [Address Changes](#address-changes). |
| Proxy restarted in game | Play resumed, with a pause of a few seconds. |
| UDP route changed by a reload in game, twice | Play resumed both times. |
| Proxy restarted with `signaling_resume_secs = 0` | The player was disconnected after about 27 seconds. |
| Proxy restarted during the flood | The player resumed and a new player joined. This is not guaranteed, because the flood competes for the 1,024 trial slots. |

**Findings:**

| Plan | Finding |
| --- | --- |
| Inspect only the first request | Not enough. A keep-alive connection can carry several joins, and Geyser may answer pipelined requests out of order. The proxy forwards one request at a time so that each answer pairs with its own offer. |
| Gate by IP, with ICE names as an extra | Names alone are enough, and they survive an address change. The signaling address is used only to charge the session. |
| Restart not mentioned | A strict gate disconnects everyone on a restart. Geyser does not answer a check with a wrong password, so a STUN success response shows that a trial session is real. It says nothing about the source address. See [Review Fixes](#review-fixes). |
| File descriptors not mentioned | Each session uses one. With a limit of 1,024 a flood on an ungated route exhausted them, and the metrics and admin sockets stopped accepting. `docker-compose.yml` sets 65,535. Keep that in any other deployment. |

### Review Fixes

A review of Phase 2 led to these changes, checked on 2026-12-31 with the same versions and topology and a client built on Geyser's transport and protocol libraries.

| Problem | Result |
| --- | --- |
| During the resume window, a valid check sent from a forged address counted against that address | Reproduced live. After a restart, a player's check replayed from another address locked that address out. Trials and resumed joins no longer count against any address, and in the same test the player at that address joined. |
| Any data from the backend confirmed a trial | Only a success response to one of the trial's own checks does. |
| HTTP forms that two parsers could read differently | Checked against the Netty 4.1.139 HTTP classes in Geyser. It refuses form feeds and other control characters in headers, and chunked HTTP/1.0, so these could not hide a request. The proxy now refuses them too. |
| `Expect` with an unknown value | Netty answers 417 and then reads the body as a new request. The proxy refuses it. |
| Proxy restarted in game | Play resumed after 5.5 seconds, and another player joined. |

### Second Review

A second review found that the resume window kept too much state of its own. Resumed joins no longer get a grant, which removes most of the special cases above. The rest of this section replaces what [Review Fixes](#review-fixes) says about trials and resumed joins.

| Problem | Result |
| --- | --- |
| A trial for a made-up name could be confirmed with the client's own check | Reproduced in a test. Comparing the name of each recorded check would not be enough, because the client picks the transaction ID and can send both checks with the same one. A trial now forwards only checks of its own join. |
| Resumed joins had no common limit and a full per-IP allowance each | Trials and resumed joins share a quarter of the table, and each join gets two sessions. The key is the server's half of the ICE name, which the client cannot choose. |
| A client could keep a session open without any answer | On ICE routes only traffic from the backend keeps a session open. Requiring both sides was tried and dropped: after a port change Geyser may go on sending through the old port, and ending that session disconnected the player. |
| 16 forged checks kept a player from resuming | Trials no longer count per source address. They end after 1 second instead of 5, so filling the shared slots takes about 1,000 checks per second instead of 200. One address can now try that, within `udp_packets_per_sec`. |
| Every join sorted all grants under the lock | A join looks only at the grants of its own address, and at all of them only when the table is full. A check without a grant allocates nothing. |
| A vertical tab after an ICE name | libdatachannel trims it, and now the proxy does too. |

The live test used the same versions and topology, with a new client built on the transport and protocol libraries in the Geyser jar, which reached the game and chatted. Again, no retail client was available.

| Live check | Result |
| --- | --- |
| Proxy killed and restarted with two players in game | Both resumed after 3 to 6 seconds. A third joined during the window. |
| The same under 900 forged checks per second from one address | All three players resumed. |
| The same under 5,000 per second from 150 forged addresses | All 1,024 shared slots stayed in use. One of three players was disconnected and another paused for 23 seconds. |
| Client port changed after the window, old port still reaching the client | The resumed player stayed in game. |
| Client port changed, old port dead | The player was disconnected after about 25 seconds, with this version and the one before it, and without any restart. The new port was let in and Geyser answered its checks, but sent the game to the old port. Fixed since, see [Address Changes](#address-changes). |

A third review, by reading, found four smaller gaps. Each now has a regression test that fails without its fix.

| Problem | Result |
| --- | --- |
| A join stayed confirmed after its confirmed session closed, as long as a trial was open, so a chain of trials could go on after the window | Only confirmed sessions that are still open count. |
| A trial compared only the server's ICE name, so a player with a new join could start one under a made-up client name and then confirm it with their real check. The session counted against no address. | A trial forwards only checks with its own full `USERNAME`. The limit of two sessions still goes by the server's name. |
| UDP routes shared resumed joins and their limit of two sessions | Both are kept per UDP route. |
| A reload with a lower `signaling_resume_secs` left an open window as it was | The window closes at the earlier time. A reload never extends or reopens it, unless it changes the route. |

**Why the window stays:** without it every proxy restart disconnects all Bedrock players. What an attacker gains from it is now limited to a quarter of the session table and to stopping other players from resuming. Setting `signaling_resume_secs = 0` removes both.

### Address Changes

Checked on 2026-12-31 with Geyser 2.13.0 build 1360 and Paper 26.4.1, with a client built on the libraries in the Geyser jar that logged in, moved and chatted. A simulated NAT changed the client's public port or address and dropped everything sent to the old one. No retail client was available.

**Cause:** libjuice makes two decisions. `mux_proxy.c` maps each client address to a relay port, and that mapping does move. `agent.c` chooses which client address gets the game, and that does not move: among nominated pairs of equal priority the first one stays selected. When its consent runs out, the agent fails, even though a newer pair works. mc-proxy declared the new address in PPv2, so Geyser saw a second pair and stayed with the first. The same happens without a proxy.

**Fix:** the session keeps its backend socket and its PPv2 address and moves to the new client address (`src/roam.rs`). [HANDOFF.md](HANDOFF.md) has the rules.

| Live check | Result |
| --- | --- |
| Geyser without a proxy, client port changed | No game data from the change on. The client timed out after 23 seconds. |
| The same through mc-proxy before the fix | The same, also after 23 seconds. |
| Port or address changed up to three times in one game | The player stayed in game. Pauses of up to 6 seconds. |
| A second path that had proved itself 15 seconds before the first one died | The player stayed in game. Longest pause 6 seconds. |
| The player's own check replayed from three other addresses and from the abandoned one, before and after the change | No game data went to any of them. The player stayed in game. Longest pause 13 seconds, at 20 and at 160 copied checks per second. |
| Forged datagrams from the abandoned address, two changes | The player stayed in game. Pauses of 6 to 18 seconds in three runs. |
| The player's own check replayed from 15 ports | All 16 sessions of the player's address were in use. After a port change the player was disconnected. |
| The same from one address that also passed Geyser's checks on to the player's socket and returned the answers | The game moved to that address after the port change, as encrypted data, and the player was disconnected. |
| Proxy restarted, then the port changed | The player was disconnected. The proxy no longer has the password. |

Most of the pause is the wait for the client's next check and for SCTP to send again, so a retail client may take a different time.

**Considered and dropped:** moving on any verified check, because it can be a copy from a forged address. Declaring the old address on a new backend socket, because then Geyser moves the game on any verified check by itself. Asking only for an answer to a transaction ID without a signature, because someone who replays a check from their own address sees that ID.

**Why `XOR-MAPPED-ADDRESS` is not checked:** the signed answer names the address that the player got the check from, which should be the proxy and not a go-between. A check of it would be neither complete nor safe for players:

* The proxy does not know the right value. Behind port forwarding its own address differs from the public one. A player who switches from the LAN to mobile data sees a new one, and IPv6-only networks with NAT64 turn it into an IPv6 address. Comparing it with the value from before the change would refuse such players, whom this feature is for.
* Someone on the network path can send the check with the proxy's address forged as its source, which also passes the player's NAT. The player's answer then has the right value and goes past them to the proxy, and they can copy it.

A review of this change, by reading, led to these fixes. Each has a regression test that fails without it, except the first, which changes only the cost.

| Problem | Result |
| --- | --- |
| Checking a signature copied up to 2 KiB to the heap and held the lock of the join | It hashes in pieces and without the lock. |
| After a move, the abandoned address counted as just used | It keeps the time it was last used. |
| A check lent just before a move delayed the next one to be lent | The turn starts over with a move. |
| Forged datagrams from a dead address could get it every lent check | The address that has missed the fewest goes first. |
| During a route change, a new session could trade places with an ending one | Ending sessions no longer take part. |
| An empty datagram from the backend counted as game data | It does not. |

### Fourth Review

Another review, by reading, had five findings. They were checked on 2026-12-31 against the libjuice source, and live with Paper 26.4.1 build 94, Geyser 2.13.0 build 1360 and a client built on the libraries in the Geyser jar, which logged in and chatted. Each live check ran with the version before and after. Each fix has a regression test that fails without it.

| Finding | Result |
| --- | --- |
| If the only check of a new address or its answer is lost, the address can never be proven | Wrong as stated. libjuice sends the same check again after 0.5, 1, 2, 4, 8 and 16 seconds, and after each check from the client. With the first three checks or answers lost, play resumed after 6 seconds, before and after this change. But there was a related gap: libjuice never checks an address again once it has accepted an answer from there. If the proxy had closed that session in the meantime, the address could not prove itself anymore. Such an address now borrows checks. The proof is the same: a signed answer to a check that went only there. |
| A new join from the address and port of an earlier one runs on the old session | True. libjuice maps an address to one connection and drops everything else from there until that one is gone. Then it accepts the new join through the old session, which kept the old grant, password and accounting. The proxy ended the old session when Geyser accepted the new join. Since the [Fifth Review](#fifth-review) it hands the session over instead. Ending it on the check alone would let anyone with a join of their own close a player's session from a forged address. |
| A refused session extends the grant | True. Only a session that opened does. |
| UDP routes with the same signaling route share the serving session | True. The state is kept per UDP route. |
| A trial can be confirmed after its second | True. The time is checked with the answer. |

| Live check | Before | After |
| --- | --- | --- |
| Left, joined again from the same port, then the port changed | Disconnected after 23 seconds | Resumed after 3 and 6 seconds |
| Second address proven while the first one works, unused for 18 seconds (with `udp_session_timeout_secs = 12`), then the only one left | Disconnected after 24 seconds | Resumed after 6 seconds |
| Address changed twice | Resumed after 6 and 3 seconds | Resumed after at most 3 seconds |
| Address changed twice, then back to the second one | Resumed | Resumed |

**Not covered:** a new join that Geyser accepts but that has no grant anymore, for example because the table was full, cannot open a session and has to signal again. Since the [Fifth Review](#fifth-review) it really stays on the old session. See [Forged Joins](#forged-joins) for what forged checks could still do at this point.

### Forged Joins

The fourth review left this open: the proxy ended a session when Geyser answered a transaction ID that only a check of another join had used lately. Someone who could read a player's checks and forge the player's address could copy the ID of each check into several checks with another name. These pushed the player's own check out of the four that the proxy remembered, and Geyser's answer to the player then counted as an answer to the other join.

Geyser signs each answer with the server's ICE password of the join that it answers, and every join has its own. The proxy reads that password from the SDP answer, and ends a session (since the [Fifth Review](#fifth-review): hands it over) only for an answer signed with the password of another join. In libjuice (`conn_mux.c`), a client address belongs to one connection until that one is gone, so no other join gets an answer there while the player is in game.

Checked on 2026-12-31 with the same versions and client, before and after the change. The forger sent eight checks with its own valid join and the copied ID after each check of the player.

| Live check | Before | After |
| --- | --- | --- |
| Forged checks against a player in game | Disconnected after 23 seconds | Stayed in game, longest pause 0.1 seconds |
| Left, joined again from the same port during the forged checks, then the port changed | Could not join | Joined. Resumed 6 seconds after the change |
| The same without forged checks | Resumed after 6 seconds | Resumed after 3 seconds |
| Address changed twice | Resumed after 6 and 3 seconds | Resumed after 6 and 3 seconds |

**What an attacker would still need:** to end a session this way, an answer with the other join's signature has to arrive from the backend's address at the port that the proxy uses for this session. Replayed checks, forged client addresses and passwords read from the plain HTTP signaling do not produce one. It takes either control of the path between the proxy and the backend, or a player whose connection Geyser has already dropped. The other attacks in [OPERATIONS.md](OPERATIONS.md#what-an-attacker-can-still-do) remain. Among them, someone who has read the join's password can take over the game once the player's address falls silent or leaves a check unanswered.

**Limit:** the proxy remembers four other joins per session. Someone with at least four valid joins of their own who keeps forging the player's address can push out the player's new join after a quick rejoin. It then stays on the old session, with the old grant and accounting, and cannot follow a change of address until one answer gets through.

### Fifth Review

Three more findings, two of them by reading. All three are true. The first two were reproduced with tests that failed on the version before.

| Finding | Result |
| --- | --- |
| A player who moved from A to B and at once joins again from B is locked out for about 30 seconds | True. After a move, the serving session declares A to Geyser, and a second session declares B. Once Geyser accepted the new join, the proxy closed only the first one. B stayed taken, so the player's checks were dropped as `udp_moved` until the second session expired. |
| The old session is closed even if the grant of the new join is gone | True. The proxy kept the password of the new join but did not look at its grant again. If the grant had expired between the check and Geyser's answer, the old session ended and no new one could open. |
| Two places still say that every join uses a new client port | True. Corrected in the sample config and in the table above. |

Walking through the other orders of moving, leaving and joining found two more gaps of the same kind. A player who had been away from their first address for longer than the session timeout could neither join again from there nor return to it, because another session still declared that address.

**Design:** these bugs came from closing one session and opening another while the addresses of the two were swapped. The proxy no longer does that:

* Each address that the proxy declares to Geyser has exactly one session and one backend socket.
* When Geyser accepts a new join with a signed answer, the join takes over the session in place. The socket and the declared address stay. Grant, name, accounting and the state for address changes are replaced.
* The grant is checked again at that moment, in the same step that takes over the place in the table and in the caps. If any of this fails, the old session keeps its grant and accounting (since the [Sixth Review](#sixth-review), it still goes to where the new join is).
* A packet from an address that another session still declares is handled through that session.

What may trigger a takeover has not changed: only an answer signed with the password of another join. Forged or repeated checks still cannot end or move the session of a player in game.

`tests/roaming.rs` models how Geyser and libjuice assign addresses and runs 36 journeys (six ways to move, three addresses to join again from, with and without a clean leave) in seven variants, among them expired sessions, copied checks, reload, a changed route and a restart. On the version before, 18 of the 36 plain journeys and 20 of those with expired sessions failed.

Checked live on 2026-12-31 with Paper 26.4.1 build 94, Geyser 2.13.0 build 1360, the client built on the libraries in the Geyser jar, and the release binary for amd64. The times are until the player's own chat message came back.

| Live check | Before | After |
| --- | --- | --- |
| Moved, left, joined again at once from the new address | 30.1 seconds | 3.5 seconds |
| The same after a crash | 31.4 seconds | 25.0 seconds, which is Geyser's own timeout |
| Moved twice, crashed, joined again from the second address, moved to the first | Disconnected | Resumed after 6.1 seconds |
| 38 seconds on a second address, then joined again from the first | 32.0 seconds | 3.2 seconds |
| 38 seconds on a second address, then back to the first | Disconnected | Resumed after 12.5 seconds |
| Crashed, joined again, grant expired before Geyser accepted (`signaling_grant_ttl_secs = 5`, `signaling_resume_secs = 0`) | Could not join | 25.0 seconds, stayed in game |
| Crashed, joined again from the same port, moved twice | Worked | Worked |
| Every check copied from the other addresses | Not run | Worked |
| Proxy restarted, crashed, joined again, moved twice | Not run | Worked |

In all of these, the test setup repeated an unanswered check of a new connection every 0.4 seconds, as libwebrtc does. libjuice itself pauses for up to 16 seconds. How often retail clients repeat it is unknown.

**Limits:**

* A player who crashes, joins again from another address and within seconds moves to an address that the crashed connection still holds in Geyser can be disconnected, because Geyser then ends the new connection. The proxy cannot prevent this.
* A join whose grant is gone when Geyser accepts it plays on the old session, with the old grant and accounting, and cannot follow a change of address.
* The limit of four remembered joins per session from [Forged Joins](#forged-joins) remains.

### Sixth Review

Four findings. All are true. Each fix has a regression test that fails on the version before, except the last one, which changes only tests.

| Finding | Result |
| --- | --- |
| A player who moved from A to B, joins again from A, and whose grant is gone when Geyser accepts the join, is locked out | True. The session kept its grant, as intended, but also its path. The answer and the game went to B, and everything from A was dropped. Now the session goes to where the new join is, with the old grant. |
| On a wildcard listener, one client address gets a backend socket for each local address it sends to | True. libjuice reads only the source from the PPv2 header (`read_header` in `mux_proxy.c`) and keeps one socket per client, the latest that brought a verified check. So a copy of the player's check to another local address took the game there. Sessions on ICE routes with PPv2 are now found by the client's address and port alone. The RakNet side of Geyser goes by the proxy's socket, so those routes did not have the problem and did not change. |
| After a reload that swaps the names of two signaling listeners, a session mixes joins of both | True. A join of the earlier listener could take over the session, and the debug assertion could fail. The index of the listener is now part of the UDP route, so the swap ends the sessions like any other change to the route. This also removes the search by name for every check. |
| Two unbounded loops in `tests/roaming.rs` | True. Both have a limit now and fail with a message. |

Running the journeys with grants that expire during the rejoin found one more case of the first finding, without any forged packet: the new join's checks went through a second session, that one ended, and the session that declares the address then refused the join as expired. It now accepts checks of expired joins that the grant table still has. They can use that session but not open one.

Checked live on 2026-12-31 with Paper 26.4.1 build 94, Geyser 2.13.0 build 1360, a new client built on the libraries in the Geyser jar, which logged in and chatted, and the release binaries for amd64. `udp_session_timeout_secs` was 8 and `signaling_resume_secs` 0. The times are until the player's own chat message came back. As before, the test setup repeated unanswered checks every 0.4 seconds.

| Live check | Before | After |
| --- | --- | --- |
| Moved, 10 seconds there, crashed, joined again from the first address, grant expired meanwhile (`signaling_grant_ttl_secs = 5`) | Could not join within 38 seconds | 24.5, 24.5 and 25.7 seconds in three runs, which is Geyser's own timeout. Stayed in game |
| Every check of the player copied to a second local address for 8 seconds | 17 to 28 packets of the game came from the wrong local address, pauses of 3.2 to 6.9 seconds in three runs | None, no pause in four runs |
| Then crashed and joined again through the second local address | 22.9 and 23.5 seconds | 24.7 to 24.8 seconds in three runs |
| Moved, crashed, joined again from the new address, moved back | 24.1 and 7.1 seconds | 24.1 and 7.1 seconds |
| Moved, 10 seconds there, back, moved, left, joined again at once from there, moved back | Worked. Joined after 2.1 seconds | The same |

**Limits:**

* If a join without a grant of its own sends from the old and the new address at once, the session stays where it is. So someone who copies the checks of a player who rejoined from the first address can still lock them out in this case. This was so before.
* If the grant of a new join expires and the only session that carries its checks ends before Geyser accepts it, the player has to signal again. With the default values, grants last longer than Geyser takes.
* A player cannot go on with a game through another local address of the proxy, only with a new join. The answer from Geyser names one address, so clients have no reason to. But a forged check to another local address that arrives before the player's first one holds the player's address and port until that session times out. This needs the names of the join and the port in advance. On a route without `require_signaling`, any well-formed check is enough.

---

## Fact vs. Assumption Separation

Every technical claim below is categorized into **Verified Facts** (directly confirmed in primary source code, RFCs, or official docs cited in [References](#references)) vs. **Assumptions & Unverified Details** (areas where primary source could not be inspected directly, notably closed-source Mojang binaries).

### Verified Facts (Primary Sources)
* **Bedrock 26.60 dropped RakNet client connections** (Oct 27, 2026); Mojang rolled out NetherNet HTTP signaling starting in 26.40 ([GeyserMC Blog](https://geysermc.org/blog/preparing-for-nethernet), [Open Collaboration](https://opencollaboration.dev/articles/nethernet)).
* **Geyser removed RakNet-only transport** in [Geyser PR #6843](https://github.com/GeyserMC/Geyser/pull/6843) (`bedrock.transport` only accepts `nethernet` or `both`; `raknet` is migrated to `nethernet` on startup; `advanced.bedrock.use-haproxy-protocol` was removed in favor of `haproxy-protocol-whitelisted-ips`).
* **NetherNet HTTP signaling uses Full ICE (no trickle ICE)** over two HTTP/1.1 endpoints: `GET /v1/join` (capability check + JSON MOTD) and `POST /v1/join/{networkId}` (`Content-Type: application/sdp` offer → `200 OK` `application/sdp` answer), with HTTP/1.1 keep-alive allowed between them ([Mojang Onboarding Guide §4](https://github.com/Mojang/bedrock-protocol-docs/blob/main/additional_docs/NetherNetOnboardingGuide.md), [`NetherNetHTTPServerSignaling.java`](https://github.com/CloudburstMC/Network/blob/develop/transport-nethernet/src/main/java/org/cloudburstmc/netty/channel/nethernet/signaling/NetherNetHTTPServerSignaling.java)).
* **Retail clients probe HTTPS first and fall back to plaintext HTTP on the same TCP port** when the peer rejects TLS without speaking TLS ([`NetherNetHTTPClientSignaling.java`](https://github.com/CloudburstMC/Network/blob/develop/transport-nethernet/src/main/java/org/cloudburstmc/netty/channel/nethernet/signaling/NetherNetHTTPClientSignaling.java), [`TlsRejectingHandler.java`](https://github.com/CloudburstMC/Network/blob/develop/transport-nethernet/src/main/java/org/cloudburstmc/netty/util/http/TlsRejectingHandler.java)).
* **`a=identity` signs only `a=fingerprint` attributes**, NOT `a=candidate` lines ([Mojang Onboarding Guide §5.1–§5.2](https://github.com/Mojang/bedrock-protocol-docs/blob/main/additional_docs/NetherNetOnboardingGuide.md)). Over HTTPS with a valid CA cert, players see no trust prompt; over plain HTTP, the client applies Trust On First Use (TOFU) pinned to the operator's EC P-384 key (`identity.pem`).
* **Geyser's signaling listener reads HAProxy PROXY protocol (v1 or v2) *before* TLS** via [`OptionalProxyProtocol.java`](https://github.com/CloudburstMC/Network/blob/develop/transport-nethernet/src/main/java/org/cloudburstmc/netty/channel/nethernet/signaling/OptionalProxyProtocol.java) when the proxy IP is in `haproxy-protocol-whitelisted-ips`. It accepts `X-Forwarded-For` from `signaling-trusted-proxies` (taking the rightmost untrusted IP). PPv2 takes precedence over `X-Forwarded-For`.
* **Geyser multiplexes all WebRTC players onto ONE fixed UDP port** via `libdatachannel` + `libjuice` (`bedrock.webrtc-port`, `0` = same port as `bedrock.port`; must differ when `transport: both` because RakNet owns UDP `port`) ([`NetherNetServer.java`](https://github.com/GeyserMC/Geyser/blob/master/core/src/main/java/org/geysermc/geyser/network/bedrock/nethernet/NetherNetServer.java), [Open Collaboration](https://opencollaboration.dev/articles/nethernet)).
* **Exact `webrtc-proxy-protocol-relays` wire framing** (verified in [`opencollab-incubator/libjuice/src/mux_proxy.c`](https://github.com/opencollab-incubator/libjuice/blob/master/src/mux_proxy.c) and [`src/conn_mux.c`](https://github.com/opencollab-incubator/libjuice/blob/master/src/conn_mux.c)):
  * Expects **PROXY protocol v2 (`0x21`)** with `AF_INET + DGRAM` (`0x12`, 28 bytes) or `AF_INET6 + DGRAM` (`0x22`, 52 bytes) from listed relay IPs/CIDRs.
  * **Supports BOTH per-packet AND first-packet PPv2** (`read_header` strips a header if present; if absent on an existing relay-port flow, reuses the cached client mapping).
  * **Requires one relay source port per client** (`"a relay must use one source port per client"`); replies from Geyser go back as **raw UDP (no PPv2 header)** to that exact relay source port once a STUN Binding Request authenticates.
  * Tracks flows with `FLOW_TIMEOUT = 120_000 ms` (120 s), `CLAIM_TIMEOUT = 30_000 ms` (30 s), `MAX_FLOWS = 16_384`, `MAX_CLAIMS = 4_096`. Drops all direct non-relay datagrams except STUN responses to its own lookups.
* **When `webrtc-proxy-protocol-relays` is set on Geyser:** STUN discovery is automatically disabled, TURN servers are refused, and [`SdpUtil.withRelayedCandidates()`](https://github.com/CloudburstMC/Network/blob/develop/transport-nethernet/src/main/java/org/cloudburstmc/netty/util/nethernet/SdpUtil.java) strips all backend host candidates and announces **only** `bedrock.signaling.advertise-addresses` as `srflx` candidates with `raddr 0.0.0.0 rport 0` (zero backend IP disclosure).
* **Geyser `nxs` signaling** embeds an AES-256-GCM stateless admission ticket in the ICE `ufrag`: STUN `USERNAME` = `NXS1<keyId><unpaddedBase64>:<clientUfrag>` ([`wire-reference.md`](https://github.com/CloudburstMC/Network/blob/develop/docs/external-signaling/wire-reference.md)).
* **`mc-proxy` currently binds only ONE TCP listener** (`listen_addr` in [`src/config.rs`](../src/config.rs), [`src/lib.rs`](../src/lib.rs)) and installs `nftables` TCP rules only for that port ([`src/blocklist/nftables.rs`](../src/blocklist/nftables.rs)), which is why TCP to `19132` is refused today.
* **`mc-proxy`'s `src/udp_proxy.rs` and `src/ppv2.rs` are already wire-compatible with `libjuice`'s `webrtc-proxy-protocol-relays`:** one connected ephemeral backend `UdpSocket` per `(peer, dst)`, 28-byte IPv4 PPv2 `DGRAM` (`0x12`), configurable `proxy_protocol_per_packet`, and raw UDP reply forwarding via `IP_PKTINFO`.

### Assumptions & Unverified Details
* **Native Bedrock Dedicated Server (BDS) internals are closed-source:** BDS behavior below is derived from Mojang's public onboarding guide, Open Collaboration's technical blog (which explicitly notes BDS uses Google libwebrtc and allocates one UDP port per player), and `server.properties` documentation (`transport=nethernet`, `server-port`, `server-udp-ports`). Whether future BDS builds add UDP multiplexing, `advertise-addresses`, or PPv2 is unknown (assumed **not** supported today).
* **Exact retail client HTTPS-probe timeout/retry timing** when a signaling proxy silently drops vs. sends TCP RST on a TLS ClientHello is inferred from `NetherNetHTTPClientSignaling.java` (`SSLException` triggers immediate HTTP fallback; TCP silence/timeout fails the join). Needs live validation with a 26.60+ retail client during Phase 1 testing.
* **DTLS 1.2 vs. DTLS 1.3 record headers in retail Bedrock clients:** `libdatachannel` uses DTLS 1.2 (record content types `20..=23` in RFC 6347); RFC 7983 demux range `20..=63` covers both DTLS 1.2 and DTLS 1.3 unified headers (RFC 9147). Assumed retail Bedrock stays strictly inside RFC 7983 `0..=3` (STUN) and `20..=63` (DTLS).
* **Exact `libdatachannel` runtime datagram size under NetherNet gameplay:** `libdatachannel` honors RFC 8261 path MTU (`DEFAULT_MTU` 1280 bytes minus IP/UDP overhead, configurable via `Configuration::mtu`). Assumed all NetherNet UDP datagrams fit comfortably inside `mc-proxy`'s existing `[u8; 2048]` buffer and WireGuard `MTU = 1420` even with a 28-byte per-packet PPv2 header (`1420 - 20 - 8 - 28 = 1364` bytes max UDP payload without fragmentation). Must be verified with chunk-heavy gameplay tests.

---

## 1. How a NetherNet Connection Works End to End

### 1.1 End-to-End Protocol Flow (Geyser Behind `mc-proxy`)

```mermaid
sequenceDiagram
    participant C as Bedrock Client (26.60+)
    participant P as mc-proxy (Edge / WG 10.10.0.1)
    participant G as Geyser (Backend / WG 10.10.0.2)

    Note over C,G: Phase 1 — Signaling Discovery & MOTD (TCP 19132)
    C->>P: TCP SYN/ACK + HTTPS probe (or HTTP) GET /v1/join
    P->>P: Tier 1 nftables + Tier 2 GeoIP / rate / HTTP or SNI check
    P->>G: [WG] PPv2 STREAM (0x11) + exact buffered bytes
    G-->>P: 200 OK application/json (MOTD, protocol, players)
    P-->>C: 200 OK (same TCP keep-alive stream)

    Note over C,G: Phase 2 — Full-ICE SDP Offer/Answer (TCP 19132)
    C->>C: Gather all ICE candidates, sign a=fingerprint with Xbox cpk -> a=identity
    C->>P: POST /v1/join/{networkId} (application/sdp, <= 8 KiB)
    P->>G: [WG] Forwarded on same or new PPv2 TCP stream
    G->>G: Verify a=identity JWT, create ICE/DTLS peer, SdpUtil.withRelayedCandidates(proxy_ip:udp_port), sign server a=identity
    G-->>P: 200 OK application/sdp (SDP answer naming mc-proxy UDP endpoint)
    P-->>C: 200 OK (SDP answer; mc-proxy records IP / optional ufrag grant)

    Note over C,G: Phase 3 — ICE Connectivity Checks (UDP 19132 or webrtc-port)
    C->>P: STUN Binding Request (0x0001, cookie 0x2112A442, USERNAME=srv:cli, HMAC-SHA1)
    P->>P: Tier 1 nftables + GeoIP + STUN validation + optional signaling/ufrag gate
    P->>G: [WG, 1 ephemeral port/client] PPv2 DGRAM (0x12, 28B) + STUN Binding Request
    G->>G: libjuice mux_proxy_receive() strips PPv2, verifies HMAC, commits relay route
    G-->>P: [WG] Raw UDP STUN Binding Success (0x0101, NO PPv2) -> relay ephemeral port
    P-->>C: Raw UDP STUN Binding Success (via IP_PKTINFO)

    Note over C,G: Phase 4 — DTLS + SCTP DataChannels (Same UDP 5-Tuple, RFC 7983)
    C->>P: DTLS ClientHello (first byte 22) -> DTLS Finished -> SCTP (port 5000)
    P->>G: [WG] PPv2 DGRAM (per-packet) + DTLS/SCTP datagrams
    G-->>P: [WG] Raw UDP DTLS/SCTP datagrams (Reliable & Unreliable DataChannels)
    P-->>C: Raw UDP DTLS/SCTP datagrams (Bedrock game batches)
```

Key protocol properties:
1. **Signaling is short-lived HTTP(S) over TCP**; once the `200 OK` SDP answer returns, the TCP connection is no longer needed for gameplay.
2. **Media runs on UDP over the negotiated ICE pair** using **STUN** (RFC 5389/8489) for connectivity & RFC 7675 consent freshness, **DTLS** (RFC 6347/9147) for encryption & fingerprint verification, and **SCTP** (RFC 8261/8831) for `ReliableDataChannel` and `UnreliableDataChannel`.
3. **No RakNet framing, no Bedrock app-layer encryption:** `NetherNetChannelInitialiser.java` confirms there is no `0xFE` RakNet frame ID and Bedrock's own encryption is omitted because DTLS encrypts the SCTP association.
4. **Max signaling payload:** Geyser enforces `HttpObjectAggregator(8 * 1024)` (8 KiB) on incoming HTTP requests; SDP offers/answers are typically 1.5–4 KiB.

### 1.2 Geyser Backends vs. Native Bedrock Dedicated Server (BDS)

| Dimension | Geyser (`CloudburstMC/Network` + `libdatachannel`) | Native Bedrock Dedicated Server (BDS) |
| --- | --- | --- |
| **TCP Signaling Port** | `bedrock.port` (default `19132`) or `-DgeyserSignalingPort` | `server-port` (default `19132`) when `transport=nethernet` |
| **UDP Media Architecture** | **Single muxed UDP port** (`bedrock.webrtc-port`, `0` = `port`) via `libjuice` | **One UDP port per concurrent player** (Google libwebrtc; bounded by `server-udp-ports` range, e.g., `49152-49200`, or OS ephemeral) |
| **Advertise Proxy Endpoint** | Native: `bedrock.signaling.advertise-addresses` (with `raddr 0.0.0.0 rport 0` when relayed) | **Not supported** natively (BDS advertises its own host/STUN candidates unless a front rewrites the SDP answer) |
| **Signaling Real-IP Forwarding** | Native: PPv2 (`haproxy-protocol-whitelisted-ips`) or `X-Forwarded-For` (`signaling-trusted-proxies`) | **Not supported** |
| **UDP Media Real-IP Forwarding** | Native: PPv2 v2 (`webrtc-proxy-protocol-relays`) or fallback `prefer-signaling-proxy-address` | **Not supported** |
| **Proxy Compatibility** | **First-class fit** for non-terminating L4/L7 reverse proxy (`mc-proxy`) | **Poor fit** for single-port UDP relay; requires UDP port-range proxying + L7 SDP candidate rewriting (or full WebRTC termination), and still loses real client IP at BDS |

**Conclusion:** `mc-proxy` NetherNet support should **target Geyser (and other `CloudburstMC/Network`-based servers such as WaterdogPE / PowerNukkitX) first**. Native BDS is explicitly out of scope for Phases 1–3 (see [Phase 4](#51-phased-delivery-plan--effort-sizing)).

### 1.3 Signaling Modes: What `mc-proxy` Can and Cannot Front

| Geyser `signaling.mode` | Can `mc-proxy` front TCP Signaling? | Can `mc-proxy` front UDP Media? | Anti-Abuse & Routing Implications |
| --- | --- | --- | --- |
| **`builtin`** (default) | **Yes** (TCP `19132` or custom port) | **Yes** (UDP `19132` or `webrtc-port`) | Full protection: Tier 1 `nftables` + GeoIP/ASN bans + HTTP/SNI validation + signaling-gated UDP & optional ICE `ufrag` correlation. Requires `advertise-addresses` + `webrtc-proxy-protocol-relays` on Geyser. |
| **`nxs`** (External, e.g., Warden) | **No** (clients talk directly to NXS provider; Geyser initiates *outbound* HTTPS/WS heartbeats to provider) | **Yes** (media-only) | `mc-proxy` cannot inspect signaling or gate UDP on prior TCP signaling. Geyser **requires** `advertise-addresses` naming `mc-proxy` when `webrtc-proxy-protocol-relays` is set (otherwise Geyser refuses to start NXS). `mc-proxy` still enforces `nftables`, GeoIP/ASN drops, UDP rate limits, and STUN/`NXS1` validation; Geyser's `libjuice` verifies the encrypted NXS ticket locally. |
| **`hybrid`** (`builtin` + `nxs`) | **Partial** (only direct-domain/IP clients hit `mc-proxy`; NXS clients bypass it) | **Yes** (both modes share Geyser's single relayed UDP port) | **Do not enable signaling-gated UDP** on a `hybrid` backend or NXS-signaled players will be dropped at the UDP gate. Use STUN validation + `nftables` + GeoIP/ASN on UDP instead. |
| **LAN Discovery (UDP `7551`) / Xbox Live** | **No** | **No** | Out of scope (LAN broadcast / Microsoft cloud signaling). |

---

## 2. Design Options & Recommendation

### 2.1 Candidate Architectures

#### Option A (Recommended): Non-Terminating Split-Plane Proxy (Protocol-Aware TCP Signaling + Hardened UDP Media Relay)
`mc-proxy` stays true to its Java design: **never terminate or decrypt WebRTC (DTLS/SCTP)**. It adds a dedicated TCP signaling proxy plane (`src/signaling.rs`) paired with an upgraded, STUN-aware UDP media relay (`src/udp_proxy.rs` + `src/stun.rs`):
* **Signaling plane (TCP):** Enforces Tier 1 `nftables` (with silent-drop FIN/RST suppression), GeoIP/ASN bans, per-IP connection/rate limits, and bounded first-flight inspection (HTTP request-line/`Host` validation OR TLS ClientHello/SNI passthrough), prepends 28-byte IPv4 PPv2 `STREAM` (`0x11`), replays buffered bytes verbatim, and pipes bidirectionally to Geyser.
  * *Sub-option A1 (Phase 1–2 baseline — TLS Passthrough):* Geyser owns the TLS certificate (`bedrock.signaling.builtin.https`) and reads PPv2 before TLS (`OptionalProxyProtocol`). Zero TLS cert management in `mc-proxy`.
  * *Sub-option A2 (Phase 3 optional upgrade — Edge TLS Termination):* `mc-proxy` optionally terminates TLS via `tokio-rustls` (static `musl` compatible, cert reloaded on `SIGHUP`) and forwards plaintext HTTP + PPv2 + `X-Forwarded-Proto: https` over WireGuard, unlocking full HTTP L7 & ICE `ufrag` inspection even under HTTPS.
* **Media plane (UDP):** Reuses `src/udp_proxy.rs` (one connected ephemeral socket per client `(peer, dst)`), validates first-packet STUN Binding Requests (`src/stun.rs`), optionally gates new sessions on a recent signaling grant (IP or exact `server_ufrag:client_ufrag`), and prepends 28-byte IPv4 PPv2 `DGRAM` (`0x12`) **per packet** (`proxy_protocol_per_packet = true`) to Geyser's `webrtc-proxy-protocol-relays`.

#### Option B: External Reverse Proxy (Caddy/nginx) for Signaling + `mc-proxy` for UDP Media Only
* **Pros:** Automatic ACME/Let's Encrypt TLS via Caddy (already documented in Geyser's [HTTPS guide](https://github.com/GeyserMC/GeyserWebsite/blob/master/wiki/geyser/nethernet-https.mdx)); minimal changes to `mc-proxy` (only STUN validation on `udp_proxy.rs`).
* **Cons:** Breaks single-container stealth architecture; Caddy/nginx cannot insert scanner IPs into `mc-proxy`'s `nftables` `banned_v4` set, cannot suppress FIN/RST, does not share GeoIP/ASN/external-blocklist policy cleanly, and cannot coordinate signaling-gated UDP admission or `ufrag` correlation. (Still viable as an *optional* deployment composition if a user wants Caddy strictly for ACME cert renewal in front of `mc-proxy`.)

#### Option C: Full WebRTC Termination in `mc-proxy` (`str0m` / `webrtc-rs`)
* **Pros:** Could inspect Bedrock `Login` packets inside DataChannels, multiplex multiple backends by hostname on one UDP port, and front native BDS.
* **Cons:** Massive complexity and blast radius. Requires managing persistent EC P-384 operator keys (`identity.pem`), signing/verifying `a=identity` JWS/JWTs, terminating DTLS+SCTP and re-originating WebRTC/RakNet to backends (doubling crypto/buffer overhead), pulling large crates (`str0m` 0.26 / `webrtc` 0.17) that conflict with Power of 10 bounded-hot-path simplicity, and **breaks Geyser's DTLS-fingerprint-to-Xbox-token identity binding** unless `validate-bedrock-login: false` (which disables Floodgate and is insecure). **Rejected.**

#### Option D: Built-in NXS Signaling Provider
* Turns `mc-proxy` into a Warden-style external signaling service (machine P-384 registration, proof-of-work, heartbeats, admission key rotation, outcome batches). **Out of scope** — `mc-proxy` should remain a reverse proxy that can front Geyser's UDP media in `nxs` mode without implementing NXS itself.

### 2.2 Recommendation Summary
**Adopt Option A (A1 in Phases 1–2, optional A2 in Phase 3).** It preserves `mc-proxy`'s zero-decryption philosophy, reuses ~95% of `src/udp_proxy.rs` and 100% of `src/ppv2.rs`, requires zero new crates for Phase 1–2, and gives Geyser verified real player IPs on both signaling and media planes.

---

### 2.3 Deep-Dive Technical Details (Option A)

#### Exact UDP PPv2 Framing: Per-Packet vs. First-Packet
Verified directly in [`opencollab-incubator/libjuice/src/mux_proxy.c`](https://github.com/opencollab-incubator/libjuice/blob/master/src/mux_proxy.c):
* `read_header()` accepts 28-byte IPv4 PPv2 `DGRAM` (`0x21`, `0x12`, len `12`) — **byte-for-byte identical** to [`src/ppv2.rs`](../src/ppv2.rs).
* `mux_proxy_receive()` allows a relay to omit PPv2 after the first datagram of a flow (`proxy_protocol_per_packet = false`) **and** cleanly strips PPv2 if sent on every datagram (`proxy_protocol_per_packet = true`).
* **Recommendation: use `proxy_protocol_per_packet = true` for NetherNet UDP routes.**
  * *Why:* UDP is unreliable. If packet #1 (carrying the only PPv2 header under `per_packet = false`) is dropped in transit — or if Geyser restarts or expires the flow (`CLAIM_TIMEOUT = 30s`, `FLOW_TIMEOUT = 120s`) while `mc-proxy` keeps the session open — `libjuice` drops **all** subsequent headerless datagrams on that relay port (`if (!flow) return is_stun_response(...) ? 0 : -1;`) until `mc-proxy` times out the session.
  * *MTU impact:* Over WireGuard (`MTU = 1420`), 20B IPv4 + 8B UDP + 28B PPv2 leaves `1364` bytes of WebRTC payload per packet. Because `libdatachannel` targets a conservative DTLS/SCTP MTU (~1280B IPv6 minimum, <1240B UDP payload), 28B per-packet PPv2 causes zero fragmentation on WireGuard while eliminating the first-packet loss failure mode.
  * *Outbound replies:* `libjuice/src/conn_mux.c` routes replies via `mux_proxy_route()` as **raw UDP without PPv2** back to `mc-proxy`'s ephemeral relay socket — matching `src/udp_proxy.rs::Session::reply()` with zero changes.
  * *Session timeout:* Keep the default of **30 seconds**. ICE consent checks keep live sessions active (see [Phase 1 Results](#phase-1-results)).

#### ICE Candidate Advertisement, Rewriting & NAT
* **Geyser configuration (no SDP rewriting needed in `mc-proxy`):**
  ```yaml
  bedrock:
    address: 0.0.0.0
    port: 19132
    webrtc-port: 0           # or 19133 when transport: both
    transport: nethernet     # or both
    signaling:
      mode: builtin          # or nxs / hybrid
      advertise-addresses:
        - "<PROXY_PUBLIC_IP>:19132" # mc-proxy public IP:UDP-port (use IP literal to avoid startup DNS failure)
  advanced:
    bedrock:
      haproxy-protocol-whitelisted-ips:
        - "10.10.0.1"        # mc-proxy WireGuard IP (TCP signaling + RakNet if both)
      webrtc-proxy-protocol-relays:
        - "10.10.0.1"        # mc-proxy WireGuard IP (WebRTC UDP media)
      prefer-signaling-proxy-address: false
  ```
* **Zero backend IP leakage:** Verified in `NetherNetServer.java` and `SdpUtil.withRelayedCandidates()` — when `webrtc-proxy-protocol-relays` is non-empty, Geyser disables STUN discovery, refuses TURN servers, strips all host/WireGuard ICE candidates, and advertises only `advertise-addresses` with `raddr 0.0.0.0 rport 0`.
* **Why `webrtc-proxy-protocol-relays` beats `prefer-signaling-proxy-address`:** `prefer-signaling-proxy-address: true` only works with `builtin` signaling (not `nxs`), and leaves Geyser's ICE layer seeing all players at `10.10.0.1`. Geyser PR #6843 explicitly recommends `webrtc-proxy-protocol-relays` whenever the relay speaks PPv2.
* **NAT symmetry:** `mc-proxy` already uses `IP_PKTINFO` (`receive`/`respond` in `src/udp_proxy.rs`), guaranteeing replies leave from the exact public IP and port advertised in SDP — critical for clients behind restricted-cone or symmetric NATs.

#### TLS on Signaling & Retail HTTPS-First Probe Gotcha
* **CRITICAL GOTCHA (from `NetherNetHTTPClientSignaling.java` & `TlsRejectingHandler.java`):** Retail Bedrock clients always attempt **HTTPS first** on port `19132`, and fall back to **plaintext HTTP** only if the server rejects/closes the TLS ClientHello (causing `SSLException`).
* Therefore, on a signaling route:
  * **Passthrough mode (Phase 1–2):** Forward TLS ClientHellos (validated by record header + optional SNI) to Geyser. If Geyser has `builtin.https` configured, TLS succeeds with no TOFU prompt; if Geyser is plaintext-only, Geyser's `TlsRejectingHandler` closes the probe cleanly and the client immediately retries over HTTP.
  * **Plaintext-only HTTP mode (`allow_tls_probe = true`):** If `mc-proxy` detects a valid TLS ClientHello (`0x16 0x03 0x01..=0x03`) on a plaintext-only signaling route, it MUST **close cleanly without banning** (never silent-drop + ban!), so the client receives immediate EOF/RST and falls back to HTTP.
  * **Edge TLS Termination (Phase 3, `tokio-rustls`):** `mc-proxy` terminates TLS using PEM certs from disk (reloaded on `SIGHUP`), inspects HTTP + SDP in plaintext, and forwards HTTP + PPv2 (`0x11`) + `X-Forwarded-Proto: https` over WireGuard to plaintext Geyser.

#### Anti-Abuse Inspection & Ban Matrix

| Layer / Vector | What `mc-proxy` Can Inspect | Enforcement Action | Works in TLS Passthrough? | Works in `nxs` Mode? |
| --- | --- | --- | --- | --- |
| **L4 Kernel (`nftables`)** | `allowlist_v4`, `external_block_v4`, `banned_v4`, SYN/UDP meters, TCP FIN/RST suppression | Silent drop at kernel edge | Yes | UDP only |
| **L7 TCP GeoIP/ASN** | Country & ASN MMDB lookup on accepted signaling TCP socket | Silent drop + **L4 ban** (`geoip.ban_ttl_secs`) | Yes | No |
| **L7 TCP Connection/Rate Limits** | Global conn/s, per-IP concurrent handshakes, signaling request rate | Silent drop + **L4 ban** (sustained/rate abuse) | Yes | No |
| **Signaling TLS ClientHello** | Record header (`0x16 0x03 0x01..0x03`), bounded length, **SNI** (`0x0000`) vs `allowed_hosts` | Non-TLS/non-HTTP garbage or bad SNI → silent drop + **L4 ban** | Yes (zero crypto) | No |
| **Signaling HTTP Request** | Method+path strictly `GET /v1/join[?...]` or `POST /v1/join/<segment>`, `Host` header, `<= 8192 B`, slowloris timeout, `POST` body starts with `v=0` | Scanners (`/`, `/.env`, `CONNECT`), bad `Host`, oversize, stall → silent drop + **L4 ban** | Plaintext or Phase 3 Edge TLS | No |
| **UDP GeoIP/ASN** | Country & ASN lookup on datagram source IP | Silent drop (**never auto-ban** on raw UDP) | Yes | Yes |
| **UDP First-Packet STUN Validation** | RFC 5389/8489: `len >= 20`, `type == 0x0001` (Binding Request), `len == 20 + msg_len`, `msg_len % 4 == 0`, cookie `0x2112A442`, bounded TLV walk verifying `USERNAME` (`0x0006` containing `:`) + `MESSAGE-INTEGRITY` (`0x0008`, 20B); optional `NXS1` prefix | Drop garbage/reflection/RakNet **before** allocating backend UDP socket or task (no ban) | Yes | Yes |
| **UDP Ongoing RFC 7983 Demux** | First byte in `0..=3` (STUN w/ cookie) or `20..=63` (DTLS 1.2/1.3) | Drop non-STUN/DTLS junk on active sessions (no ban) | Yes | Yes |
| **UDP Gate Level 1: Recent Signaling IP** | Bounded LRU/TTL map populated when IP completes valid signaling TCP connect | Drop spoofed-IP STUN packets before opening backend socket (no ban) | Yes (`builtin` only) | **No** (disable for `nxs`/`hybrid`) |
| **UDP Gate Level 2: ICE `ufrag` Correlation** | Extract `a=ice-ufrag:` from `POST` offer + `200 OK` answer; match STUN `USERNAME` (`<srv_ufrag>:<cli_ufrag>`) | Stops spoofed UDP even from a real player's IP or shared CGNAT; tolerates client IP changes between signaling and UDP | Plaintext or Phase 3 Edge TLS | **No** |
| **Gameplay Username / Protocol Version** | Encrypted inside DTLS/SCTP | **Not inspectable** without WebRTC termination (handled by Geyser `a=identity` + Floodgate) | No | No |

---

## 3. Features, Config Changes, Affected Modules & Firewall Updates

### 3.1 Proposed `config.toml` Schema Changes (`src/config.rs`)

Phase 1 added only `name`, `listen_addr`, `target` and `proxy_protocol` to `[[signaling_routes]]`, and only `validate_stun` to `[[udp_routes]]`. See [config/config.toml](../config/config.toml) for the current options.

Keep `[[signaling_routes]]` (TCP) and `[[udp_routes]]` (UDP) as separate composable sections (linked optionally by route name) so `builtin`, `nxs`, `hybrid`, `transport: both` (RakNet + NetherNet), and Java voice chat all express cleanly without redundancy:

```toml
# New: NetherNet HTTP(S) signaling TCP routes
[[signaling_routes]]
name = "bedrock-signaling"
listen_addr = "0.0.0.0:19132"
target = "10.10.0.2:19132"
proxy_protocol = true           # Inject 28-byte IPv4 PPv2 STREAM (0x11)
mode = "passthrough"            # "passthrough" | "http" | "tls_terminate" (Phase 3)
allow_tls_probe = true          # Close TLS ClientHello without banning in "http" mode
strict_hostname = false         # Set true + allowed_hosts for domain-only deployments
allowed_hosts = ["play.example.com"]
correlate_ice_ufrag = false     # Phase 2: true when mode is "http" or "tls_terminate"
# tls_cert_path = "/etc/mc-proxy/certs/fullchain.pem" # Phase 3
# tls_key_path = "/etc/mc-proxy/certs/privkey.pem"    # Phase 3

# Extended [[udp_routes]] (backwards-compatible with existing config)
[[udp_routes]]
name = "bedrock-nethernet"
listen_addr = "0.0.0.0:19132"   # Same port as TCP signaling when Geyser webrtc-port = 0
target = "10.10.0.2:19132"
proxy_protocol = true
proxy_protocol_per_packet = true # Recommended for libjuice mux_proxy.c resilience
require_active_tcp = false
validate_raknet_magic = false
validate_stun = true            # New: RFC 5389/8489 Binding Request + USERNAME + INTEGRITY
validate_nxs_prefix = false     # Optional: require "NXS1" in STUN USERNAME for nxs-only routes
validate_dtls_mux = true        # Phase 2: RFC 7983 demux on established sessions
require_signaling = "bedrock-signaling" # Phase 2: optional signaling IP / ufrag gate
```

New `[limits]` fields (with safe defaults & Power-of-10 fixed caps in `Limits::validate()`):
* `signaling_timeout_ms = 3000` (first-flight HTTP/TLS header read timeout)
* `max_signaling_bytes = 8192` (hard cap `<= 8192`, matching Geyser's `HttpObjectAggregator(8 * 1024)`)
* `signaling_per_10s = 10`, `signaling_burst = 15` (per-IP signaling connection/request rate limit)
* `signaling_grant_ttl_secs = 60` (TTL for signaling-to-UDP IP and `ufrag` admission grants)
* `max_signaling_grants = 16384` (hard cap `<= 65536`)

Validation additions in `Config::read()` and `Config::same_listeners()`:
* Reject duplicate TCP binds across `listen_addr`, `metrics_addr`, and `signaling_routes[].listen_addr`.
* Reject `udp_routes` setting both `require_active_tcp = true` and `require_signaling.is_some()`, or both `validate_raknet_magic = true` and `validate_stun = true`.
* Verify `require_signaling` references a defined `signaling_routes[].name`.
* Include `signaling_routes` bind addresses in `same_listeners()` (changing bind addresses requires restart; changing targets, `allowed_hosts`, `strict_hostname`, or policies hot-reloads cleanly on `SIGHUP`).

### 3.2 Firewall Rule Changes (`src/blocklist/nftables.rs`)

Currently `rules()` in [`src/blocklist/nftables.rs`](../src/blocklist/nftables.rs) builds a single TCP selector from `c.listen_addr`. Required changes:
1. **Collect all TCP listeners:** `tcp_ports = [c.listen_addr] + c.signaling_routes.map(|r| r.listen_addr)`.
2. **`input` chain:** Apply `allowlist_v4` (`accept`), `external_block_v4` (`drop`), `banned_v4` (`drop`), and `syn_flood_v4` meter rules to **every** port in `tcp_ports` (in addition to `udp_routes`).
3. **`output` chain:** Apply `ip daddr @allowlist_v4 <tcp_out> accept` and `ip daddr @banned_v4 <tcp_out> tcp flags & (fin | rst) != 0 drop` to **every** port in `tcp_ports` so silent-drop FIN/RST suppression works identically on signaling TCP `19132` and Java TCP `25565`.
4. **Host / cloud firewall:** Permit `19132/tcp` (signaling) and `19132/udp` (NetherNet media; plus `19133/udp` if running `transport: both`). Backend Geyser ports remain reachable **only** from `10.10.0.1` over `mc-proxy`.

### 3.3 Affected Modules & Code Reuse Map

| Module | Change Level | Reuse / Responsibility |
| --- | --- | --- |
| [`src/ppv2.rs`](../src/ppv2.rs) | **None (100% reused)** | Already produces exact 28-byte IPv4 PPv2 `0x11` (signaling TCP) and `0x12` (WebRTC UDP) headers verified against Geyser & `libjuice`. |
| [`src/bans.rs`](../src/bans.rs), [`src/feeds.rs`](../src/feeds.rs), [`src/geoip.rs`](../src/geoip.rs), [`src/blocklist/mod.rs`](../src/blocklist/mod.rs), [`src/blocklist/memory.rs`](../src/blocklist/memory.rs) | **None (100% reused)** | Batched kernel bans, external feeds, GeoIP/ASN policy, and `MemoryBlocklist` work unchanged for signaling TCP bans and UDP drops. |
| [`src/mc_protocol.rs`](../src/mc_protocol.rs) | **None** | Remains strictly Java Edition VarInt/Handshake/Login parser. |
| [`src/stun.rs`](../src/stun.rs) *(new)* | **New (~100 LOC)** | Zero-dependency, fixed-buffer RFC 5389/8489 STUN Binding Request validator, bounded TLV attribute walker (`USERNAME` `0x0006` + `MESSAGE-INTEGRITY` `0x0008`), `NXS1` check, RFC 7983 classifier. |
| [`src/signaling.rs`](../src/signaling.rs) *(new)* | **New (~250–350 LOC)** | TCP signaling listener(s), accept loop with `EMFILE` backoff, `TCP_NODELAY`/keepalive, GeoIP/rate checks, TLS ClientHello/SNI or HTTP request validation (fixed `[u8; 8192]` buffer), PPv2 `0x11` write, verbatim replay, optional SDP `a=ice-ufrag` tap, ban-before-close silent drop. |
| [`src/udp_proxy.rs`](../src/udp_proxy.rs) | **Small (~40 LOC)** | Reuse ~95% verbatim (`IP_PKTINFO`, `Quota`/`Permit`, 1 connected ephemeral socket per `(peer, dst)`, `proxy_protocol_per_packet`, hot-reload). Add `validate_stun` / `validate_nxs_prefix` / `validate_dtls_mux` / `require_signaling` checks and per-route idle TTL. |
| [`src/ratelimit.rs`](../src/ratelimit.rs) | **Small (~60 LOC)** | Reuse `Bucket`, `take`, `Counts`, `Lease`. Add signaling rate-limit bucket(s) and bounded `SignalingGrants` LRU/TTL store (IP grants + optional `(ufrag_pair -> expiry)` grants). |
| [`src/blocklist/nftables.rs`](../src/blocklist/nftables.rs) | **Small (~20 LOC)** | Loop `input` and `output` TCP rules over `listen_addr` + `signaling_routes`. |
| [`src/config.rs`](../src/config.rs) | **Medium (~80 LOC)** | Add `Signaling` route struct, new `Udp` fields, `[limits]` additions, validation & `same_listeners()`. |
| [`src/lib.rs`](../src/lib.rs), [`src/admin.rs`](../src/admin.rs), [`src/metrics.rs`](../src/metrics.rs) | **Small (~40 LOC)** | Bind & spawn signaling listeners in `App::serve()`, wire `SignalingGrants`, expose `active_signaling` and new drop reason metrics (`stun`, `signaling_gate`, `signaling_http`, `signaling_sni`). |

---

## 4. Explicit Answer: Do We Still Need RakNet in `mc-proxy`?

### 4.1 Codebase Audit: What Is RakNet-Specific vs. Generic?

A complete audit of `src/` shows that **almost nothing in `mc-proxy` is RakNet-specific** — over 95% of the UDP stack is generic and directly reusable for NetherNet:

| File | Total LOC | RakNet-Specific Code | Reusable for NetherNet? |
| --- | --- | --- | --- |
| [`src/udp_proxy.rs`](../src/udp_proxy.rs) | 323 | **15 lines only:** `MAGIC` (`L30-32`), `valid_magic()` (`L33-40`), and the 4-line guard `if r.validate_raknet_magic && !valid_magic(data)` (`L172-175`). | **Yes — 308/323 lines (95.4%) reused directly:** `IP_PKTINFO` bind/recv/respond, `Quota`/`Permit`, 1 connected ephemeral socket per `(peer, dst)` (exact requirement of `libjuice`), PPv2 first-packet & per-packet framing, idle reaper, hot-reload. |
| [`src/ppv2.rs`](../src/ppv2.rs) | 15 | **0 lines** | **100% reused:** encodes IPv4 PPv2 `0x11` (TCP STREAM) and `0x12` (UDP DGRAM), identical to what Geyser signaling & `libjuice` `mux_proxy.c` expect. |
| [`src/ratelimit.rs`](../src/ratelimit.rs) | 159 | **0 lines** | **100% reused:** `Bucket`, `Counts`, `Lease`, `Capacity` are protocol-agnostic. |
| [`src/config.rs`](../src/config.rs) | 220 | **2 lines only:** `pub validate_raknet_magic: bool` (`L55-56`). (`proxy_protocol_per_packet` is generic and *more* useful for NetherNet.) | **99% reused.** |
| [`src/blocklist/nftables.rs`](../src/blocklist/nftables.rs) | 387 | **0 lines** | **100% reused:** UDP `allowlist_v4`, `external_block_v4`, `banned_v4`, and `udp_flood_v4` are port-based and protocol-agnostic. |
| All other `src/*.rs` | ~1,370 | **0 lines** | **100% reused.** |
| **Total across codebase** | **~2,474** | **~17 lines (~0.7%), 0 crates** | **>99% generic / reusable.** |

### 4.2 Who Still Uses RakNet?
1. **Geyser servers running `transport: both`:** Geyser PR #6843 removed `raknet`-only mode, **not** RakNet support — `transport: both` remains supported specifically to bridge older Bedrock clients (`< 26.60`) alongside NetherNet clients (`26.60+`) on separate UDP ports.
2. **Version-lagging Bedrock clients:** Un-updated mobile/tablet installs, Minecraft Education Edition (which historically trails retail Bedrock releases by months), and console/platform rollout delays.
3. **Legacy / non-Geyser Bedrock servers & proxies:** Archived **PocketMine-MP** (archived July 2026 at 5.44.3 / Bedrock 1.26.30, RakNet-only), older community forks (Altay, Nukkit, Dragonfly) or internal WaterdogPE backend hops that have not migrated to NetherNet.

### 4.3 Recommendation: **KEEP as an Optional Per-Route Validator (Do Not Remove)**
* **Keep `validate_raknet_magic`** (either as-is alongside `validate_stun`, or unified into an optional `udp_protocol` validator enum with backwards-compatible config parsing).
* **Why:** Keeping ~17 lines of pure, zero-dependency Rust costs essentially zero maintenance, zero binary size, and zero runtime overhead when disabled (`validate_raknet_magic = false`), while preserving full support for Geyser's `transport: both` dual-stack deployments and legacy RakNet servers.
* **What to change:** Update [`config/config.toml`](../config/config.toml) and [`README.md`](../README.md) once implemented so **NetherNet is the primary documented Bedrock configuration**, and `transport: both` + `validate_raknet_magic = true` is clearly documented as an optional legacy compatibility route on a separate UDP port.

---

## 5. Phased Plan, Testing Strategy, Risks & Decisions

### 5.1 Phased Delivery Plan & Effort Sizing

| Phase | Scope | Key Deliverables | Est. Size |
| --- | --- | --- | --- |
| **Phase 1: MVP NetherNet for Geyser (`builtin` + `nxs` media)** | Unblock Bedrock 26.60+ through `mc-proxy` with real player IPs and kernel stealth protection. | • `[[signaling_routes]]` (TCP passthrough + PPv2 `0x11` + GeoIP/ASN + rate limits + TLS probe non-banning)<br>• `src/stun.rs` (STUN Binding Request validator) + `validate_stun` in `src/udp_proxy.rs`<br>• Multi-TCP-port rules in `src/blocklist/nftables.rs` (input + output FIN/RST drop)<br>• Unit/integration tests + `tests/nftables.sh` update | **Small**<br>(~1–2 days, ~300–400 LOC, **0 new crates**) |
| **Phase 2: Signaling L7 Hardening & UDP Anti-Spoofing** | Match Java L7 stealth rigor on signaling & stop spoofed STUN floods before socket allocation. | • Bounded HTTP/1.1 validator (`GET /v1/join`, `POST /v1/join/<id>`, `Host` check, <=8 KiB, slowloris/scanner bans)<br>• Zero-dep TLS ClientHello SNI parser for `strict_hostname` under TLS passthrough<br>• `SignalingGrants` IP gate (`require_signaling`) + plaintext SDP `a=ice-ufrag` correlation<br>• Optional RFC 7983 DTLS/STUN ongoing filter + `NXS1` prefix validation | **Medium**<br>(~2–3 days, ~450–600 LOC, 0–1 tiny crate e.g. `httparse 1.10`) |
| **Phase 3: Optional Edge TLS Termination** | Allow `mc-proxy` to terminate HTTPS signaling for central certs & HTTPS-visible L7/ufrag checks. | • Optional `tls_cert_path` / `tls_key_path` via `tokio-rustls 0.26` (static `musl` clean, cert reload on `SIGHUP`)<br>• Inject `X-Forwarded-Proto: https` (or PPv2 + plaintext HTTP over WireGuard) to Geyser | **Medium**<br>(~2–3 days, ~300–400 LOC, adds `tokio-rustls`) |
| **Phase 4: Native BDS Support *(Deferred)*** | Only if non-Geyser native BDS support is later requested. | • Evaluate UDP port-range forwarding + L7 SDP `a=candidate` IP rewriting (safe since `a=identity` signs only `a=fingerprint`) vs. separate WebRTC sidecar. | **Large**<br>(1–2+ weeks; out of initial scope) |

### 5.2 Testing Strategy

1. **Automated Rust Unit & Integration Tests (`tests/integration.rs`, `MemoryBlocklist` + mock TCP/UDP servers):**
   * `src/stun.rs`: valid RFC 5389/8489 Binding Request (with `USERNAME` + `MESSAGE-INTEGRITY`), `NXS1` ufrag, wrong cookie, bad padding/length, RakNet `0x05`/`0x01` rejected, RFC 7983 DTLS/STUN classification.
   * `src/signaling.rs`: PPv2 `0x11` header + verbatim replay of `GET /v1/join` & keep-alive `POST /v1/join/{id}`; TLS ClientHello passthrough + SNI allow/deny; TLS probe in plaintext mode closes **without banning**; web scanner (`GET /wp-admin`) banned without connecting to backend; oversized (>8 KiB) & stalled connections banned; GeoIP/ASN ban; allowlist immunity; hot-reload route update without dropping active connections.
   * `src/udp_proxy.rs`: STUN-validated NetherNet route drops non-STUN garbage without opening a backend socket; valid STUN arrives at mock backend with 28-byte PPv2 `0x12` on every datagram (`proxy_protocol_per_packet = true`) and returns raw UDP replies; signaling-gated UDP drops un-signaled IPs and admits signaled IPs / matching `<srv_ufrag>:<cli_ufrag>`.
2. **Real Kernel `nftables` Smoke Test (`tests/nftables.sh`):**
   * Extend the disposable network-namespace Docker test to verify `allowlist_v4`, `external_block_v4`, `banned_v4`, `syn_flood_v4`, and outbound `FIN`/`RST` suppression on the signaling TCP port (`19132/tcp`) alongside `25565/tcp` and `19132/udp`.
3. **Real NetherNet Protocol Clients (Staging / E2E):**
   * **[`PrismarineJS/node-nethernet`](https://github.com/PrismarineJS/node-nethernet) (Node.js 24+, pure-JS Werift WebRTC):**
     * *What it can test (verified at commit `6431f0f9`, Oct 2026):* `pingHttp()` (`GET /v1/join`), full-ICE `POST /v1/join/{networkId}`, client `a=identity` EC P-384 signing, server `a=identity` verification + TOFU callback, full ICE/DTLS/SCTP DataChannels through `mc-proxy` -> real Geyser.
     * *Verified limitations:* (1) **No Xbox/Microsoft auth** — does not obtain a `GameServerToken` JWT, so automated tests against Geyser must set `advanced.bedrock.validate-bedrock-login: false` in the test Geyser instance (which switches Geyser to `TokenTrust.ANY`, verified in `NetherNetServer.java:327`) or supply a token via `prismarine-auth`; (2) **No HTTP signaling server** (`ARCHITECTURE.md`: *"HTTP hosting is not implemented by `Server`"*), so it cannot mock Geyser; (3) **No `AUTO` HTTPS->HTTP fallback** (takes an explicit `http://` or `https://` URL); (4) **Transport-only** (no Bedrock login/gameplay packets unless paired with `bedrock-protocol`).
   * **`CloudburstMC/Network` Java test harness (`NetherNetHTTPClientSignaling`):** Exercises exact retail `AUTO` HTTPS->HTTP probe fallback and `libjuice` `mux_proxy.c` behavior in CI without a full Paper server.
   * **Retail Bedrock 26.60+ Client + Real Geyser 2.13+ on Paper:** Final manual verification with `nethernet-debug: true` confirming Geyser logs `SIGNALING_PROXY_PROTOCOL via 10.10.0.1` and `ICE_PROXY_PROTOCOL via 10.10.0.1`, testing both plain HTTP (TOFU prompt) and HTTPS (zero prompt), 60s+ gameplay + reconnect, and `transport: both` with a legacy RakNet client.

### 5.3 Risks & Mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| **Banning retail HTTPS-first probe** on plaintext signaling route | Every legitimate Bedrock 26.60+ player gets IP-banned on first join. | Always forward TLS ClientHello in `passthrough` mode, or close **without banning** when `allow_tls_probe = true` in `http` mode. |
| **First-packet UDP loss** with `proxy_protocol_per_packet = false` | `libjuice` drops all subsequent packets on that relay port until `mc-proxy` times out the session. | Default NetherNet UDP routes to `proxy_protocol_per_packet = true`. |
| **Signaling-gated UDP breaks `nxs` / `hybrid` or roaming IPs** | Legitimate players dropped at UDP gate. | Make `require_signaling` opt-in (off for `nxs`/`hybrid`); prefer `ufrag` correlation in Phase 2 when HTTP is visible (works even across client IP changes). |
| **`strict_hostname = true` vs. raw-IP Bedrock joins** | Raw IP joins have no TLS SNI (RFC 6066 §3) and send `Host: <ip>:19132`, causing false bans. | Default `strict_hostname = false` on signaling routes unless operator explicitly requires domain-only joins. |
| **WireGuard MTU (`1420`) + per-packet PPv2 (`28B`)** | Potential fragmentation if a client sends oversized DTLS/SCTP datagrams. | `libdatachannel` DTLS MTU (~1280B) fits within `1364B` headroom; verify under chunk-load E2E test and set `advanced.bedrock.mtu: 1360` only if `transport: both` runs RakNet too. |
| **Geyser startup DNS failure** on `advertise-addresses` | Geyser refuses to start signaling if a hostname in `advertise-addresses` fails lookup. | Recommend static public IPv4 literal in `advertise-addresses`. |

### 5.4 Open Questions & Decisions Needed from the User

1. **Where should HTTPS signaling TLS terminate?**
   * *Option 1 (Simplest, Phase 1):* Terminate TLS in **Geyser** (`bedrock.signaling.builtin.https`), with `mc-proxy` doing TCP passthrough + SNI check + PPv2. Zero cert files on the proxy.
   * *Option 2 (Phase 3):* Terminate TLS in **`mc-proxy`** (`tokio-rustls`) for central certs + full HTTP L7 and ICE `ufrag` inspection over HTTPS, forwarding plaintext HTTP + PPv2 over WireGuard.
   * *Option 3:* External **Caddy/nginx** for ACME TLS (trades away `nftables` silent-drop integration on signaling).
2. **Which Geyser signaling mode(s) do you plan to run?**
   * `builtin` only (enables full TCP inspection + signaling-gated UDP), `nxs` (Warden) only (UDP media relay only), or `hybrid`?
3. **Do you still need legacy RakNet (`transport: both`) alongside NetherNet?**
   * If **no** (`transport: nethernet`): single port `19132` handles both TCP signaling and UDP WebRTC media.
   * If **yes** (`transport: both`): requires two UDP ports (e.g., `19132/udp` RakNet, `19132/tcp` signaling, `19133/udp` NetherNet media).
4. **Will Bedrock players connect by domain name or raw IP?**
   * Domain name enables HTTPS (no TOFU prompt) and `strict_hostname = true` (SNI/`Host` filtering). Raw IP requires plaintext HTTP (TOFU prompt) and `strict_hostname = false`.
5. **Is native Bedrock Dedicated Server (BDS) in scope, or Geyser / muxed servers only?**
   * Confirming Geyser-only avoids designing a UDP port-range + SDP-rewriting subsystem that Geyser does not need.
6. **Desired Phase 2 UDP gating policy:**
   * Start with STUN validation + `nftables` + GeoIP/ASN only, or enable IP-based signaling gating / ICE `ufrag` correlation by default for `builtin` routes?

---

## References

* **GeyserMC:**
  * Blog: [Preparing Your Geyser Server for NetherNet](https://geysermc.org/blog/preparing-for-nethernet) (Oct 8, 2026; updated Oct 26, 2026)
  * Wiki: [HTTPS for NetherNet (`nethernet-https.mdx`)](https://github.com/GeyserMC/GeyserWebsite/blob/master/wiki/geyser/nethernet-https.mdx)
  * PR #6843: [Turn Bedrock HAProxy protocol on by listing proxies, read PROXY protocol from WebRTC relays, and remove the RakNet-only transport](https://github.com/GeyserMC/Geyser/pull/6843)
  * Source: [`NetherNetServer.java`](https://github.com/GeyserMC/Geyser/blob/master/core/src/main/java/org/geysermc/geyser/network/bedrock/nethernet/NetherNetServer.java), [`NetherNetChannelInitialiser.java`](https://github.com/GeyserMC/Geyser/blob/master/core/src/main/java/org/geysermc/geyser/network/bedrock/nethernet/NetherNetChannelInitialiser.java), [`GeyserConfig.java`](https://github.com/GeyserMC/Geyser/blob/master/core/src/main/java/org/geysermc/geyser/configuration/GeyserConfig.java), [`gradle/libs.versions.toml`](https://github.com/GeyserMC/Geyser/blob/master/gradle/libs.versions.toml)
* **Open Collaboration / CloudburstMC / libjuice:**
  * Article: [Goodbye RakNet, hello NetherNet](https://opencollaboration.dev/articles/nethernet) (Oct 15, 2026)
  * `CloudburstMC/Network` (`develop`): [`NetherNetHTTPServerSignaling.java`](https://github.com/CloudburstMC/Network/blob/develop/transport-nethernet/src/main/java/org/cloudburstmc/netty/channel/nethernet/signaling/NetherNetHTTPServerSignaling.java), [`NetherNetHTTPClientSignaling.java`](https://github.com/CloudburstMC/Network/blob/develop/transport-nethernet/src/main/java/org/cloudburstmc/netty/channel/nethernet/signaling/NetherNetHTTPClientSignaling.java), [`OptionalProxyProtocol.java`](https://github.com/CloudburstMC/Network/blob/develop/transport-nethernet/src/main/java/org/cloudburstmc/netty/channel/nethernet/signaling/OptionalProxyProtocol.java), [`TlsRejectingHandler.java`](https://github.com/CloudburstMC/Network/blob/develop/transport-nethernet/src/main/java/org/cloudburstmc/netty/util/http/TlsRejectingHandler.java), [`SdpUtil.java`](https://github.com/CloudburstMC/Network/blob/develop/transport-nethernet/src/main/java/org/cloudburstmc/netty/util/nethernet/SdpUtil.java), [`IceProxyProtocolTest.java`](https://github.com/CloudburstMC/Network/blob/develop/transport-nethernet/src/test/java/org/cloudburstmc/netty/util/nethernet/IceProxyProtocolTest.java), [`docs/external-signaling/wire-reference.md`](https://github.com/CloudburstMC/Network/blob/develop/docs/external-signaling/wire-reference.md)
  * `opencollab-incubator/libjuice`: [`src/mux_proxy.c`](https://github.com/opencollab-incubator/libjuice/blob/master/src/mux_proxy.c), [`src/conn_mux.c`](https://github.com/opencollab-incubator/libjuice/blob/master/src/conn_mux.c) (commits `dd781c6e`, `c975381d`, `1b69a423`)
* **Mojang Official Protocol Docs:**
  * [NetherNet HTTP Signaling — Partner Onboarding Guide](https://mojang.github.io/bedrock-protocol-docs/guides/nether-net-onboarding-guide/) ([source Markdown](https://github.com/Mojang/bedrock-protocol-docs/blob/main/additional_docs/NetherNetOnboardingGuide.md))
* **Testing Libraries & Rust Crates:**
  * [`PrismarineJS/node-nethernet`](https://github.com/PrismarineJS/node-nethernet) (`ARCHITECTURE.md`, `src/signalling/http.js`, commit `6431f0f9`)
  * Rust crates (checked on crates.io): `httparse` 1.10.1 (optional zero-copy HTTP/1.x parser), `tokio-rustls` 0.26.6 (optional Phase 3 edge TLS), `str0m` 0.26.0 / `webrtc` 0.17.5 (evaluated and rejected for Option C)
* **Protocol Standards:**
  * RFC 5389 / RFC 8489 (STUN), RFC 8445 (ICE), RFC 7675 (ICE Consent Freshness), RFC 7983 (STUN/DTLS/RTP UDP Demultiplexing), RFC 6347 / RFC 9147 (DTLS 1.2 / 1.3), RFC 8261 / RFC 8831 (SCTP over DTLS / WebRTC Data Channels), RFC 8827 §5 (WebRTC `a=identity`), RFC 7515 App. F (Detached JWS), RFC 8785 (JCS), RFC 6066 §3 (TLS SNI), HAProxy PROXY Protocol v2 Specification.
