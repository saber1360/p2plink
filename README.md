# p2plink

Peer-to-peer session transport with a connection kernel that is built to *stay*
connected: LAN first, direct paths over relay, and a keepalive / detection /
recovery loop that does not depend on luck.

```
P2P 直连内核：局域网优先 → 打洞直连 → 无状态中继兜底
稳定性 = 保活 + 判定 + 三级恢复（不是调参）
```

## What it does

| Layer | Choice | Why |
| --- | --- | --- |
| Candidates | host (LAN/loopback) + srflx (STUN) + relay | LAN must never touch a STUN or relay |
| Race | all groups in parallel, LAN group first with 5ms pacing | serial fallback wastes the first-second budget |
| Synchronised punch | RTT/2 offset learned over signalling | matches the ~70% success measured for DCUtR-style punching |
| Path choice | tier-strict arbiter: LAN ≫ direct ≫ relay, then RTT with 5ms hysteresis, 3 samples, 10s cooldown | removes flapping, which is what users perceive as "unstable" |
| Liveness | bidirectional keepalive 15s + consent freshness 5s | the single biggest cause of drops is an expired NAT mapping |
| Recovery | re-punch (300ms) → re-gather (ICE restart) → rebuild; backoff 1/2/4/8/15s | never rebuild a session when a re-punch would do |
| Relay | stateless datagram forwarder, keyed by an 8-byte session tag | cheap to scale, no per-session state to lose |

Every session is one UDP socket: STUN discovery, hole punching, keepalive and
media all share the same 5-tuple. A second socket means a second NAT mapping,
which is the classic "punched a hole nobody reads" bug.

## Layout

```
cmd/p2plink          CLI: serve / connect / probe / version
internal/core        candidates, tiers, RTT estimation, path arbiter
internal/udpio       the one socket: STUN demux, refresh, counters
internal/stunx       STUN client + server
internal/natprobe    mapping / filtering / RTT classification
internal/punchx      blind, synchronised and birthday-paradox punching
internal/lanx        host candidate enumeration + optional multicast beacon
internal/signal      HMAC-signed, replay-safe rendezvous over UDP
internal/relay       stateless datagram relay
internal/secure      AES-256-GCM payload sealing
internal/kernel      session state machine: race, keepalive, recovery
internal/labnet      deterministic in-process NAT simulator (tests only)
```

No third-party dependencies: standard library only.

## Quick start

Build:

```sh
go build -o p2plink ./cmd/p2plink
```

Run the rendezvous plane on a host with a public IP:

```sh
./p2plink serve -signal :7788 -relay :7789 -stun :7787 \
                -status 127.0.0.1:7790 -secret-file ./secret
```

Two peers then connect through it:

```sh
# peer A
./p2plink connect -id laptop -peer desktop \
  -signal rdv.example.com:7788 -relay rdv.example.com:7789 \
  -stun rdv.example.com:7787 -secret-file ./secret

# peer B
./p2plink connect -id desktop -peer laptop \
  -signal rdv.example.com:7788 -relay rdv.example.com:7789 \
  -stun rdv.example.com:7787 -secret-file ./secret
```

Both print one line per second:

```
02:14:52 state=CONNECTED_DIRECT  tier=loopback srtt=0.0ms paths=6 switches=1 recov=0 tx=7 rx=7
```

`tier=lan` or `tier=loopback` means the session never left the local network;
`tier=direct` is a punched path; `tier=relay` is the fallback.

Characterise a NAT before blaming the software:

```sh
./p2plink probe -stun stun.l.google.com:19302,stun1.l.google.com:19302
```

```json
{
  "mapping": 1,
  "filtering": 0,
  "public": "203.0.113.7:51820",
  "rtt_min": 12500000,
  "port_step": 1
}
```

Mapping `1` = EIM (punchable), `2` = ADM, `3` = APDM (symmetric: expect the
relay).

## Flags that matter

| Flag | Default | Note |
| --- | --- | --- |
| `connect -no-lan` | off | diagnostics only; forces every session to WAN or relay |
| `connect -no-beacon` | off | skips the multicast LAN beacon, keeps signalling-carried host candidates |
| `connect -send-every` | `1s` | application ping interval, `0` disables |
| `connect -status` | off | HTTP JSON snapshot, e.g. `127.0.0.1:7791` |
| `serve -status` | `127.0.0.1:7790` | signal / relay / STUN counters |

## Tests

```sh
go test ./...
```

The suite includes a deterministic NAT simulator (`internal/labnet`) with
endpoint-independent, address-dependent and address-and-port-dependent mapping,
matching filtering, mapping timeouts and a "pull the cable" blackout, so
keepalive and recovery are tested without network flakiness.

See `docs/DESIGN.md` for the state machine and the reasoning behind each timer,
and `docs/DEPLOY.md` for running it as a systemd service.
