# NextHop: a mini Internet built from routing processes

NextHop is a routing and forwarding simulator in which every router is a
separate operating-system process. Routers talk to their neighbours over UDP
sockets as if each socket pair were a physical link, run real routing
algorithms (link state with Dijkstra, distance vector with Bellman-Ford), and
forward real data packets hop by hop using longest-prefix match. The routers
are spread over several hosts on two IP subnets joined by a real Linux router,
so every packet that crosses between hosts is also routed by a kernel and can
be captured and inspected in Wireshark at every layer.

| | |
|---|---|
| Course | CSC-332 Computer Networks, Fall 2026, Beaconhouse National University |
| Instructor | Uzair Naqvi |
| Project | P6, Routing and forwarding simulator ("mini Internet") |
| Team | NextHop, Section A, Group 7 |
| Members | Abdullah Sajjad (F2024-0917), Umair Javed (F2024-1035) |
| Repository | https://github.com/AbdullahSajjad-1/NextHop |
| Language | Python 3.9+ (standard library only for all networking and routing) |

## Contents

1. [What the system does](#1-what-the-system-does)
2. [Goals](#2-goals)
3. [Architecture](#3-architecture)
4. [Overlay topology](#4-overlay-topology)
5. [The P6NET protocol](#5-the-p6net-protocol)
6. [Routing](#6-routing)
7. [Forwarding](#7-forwarding)
8. [Transport and concurrency](#8-transport-and-concurrency)
9. [Network set-up and addressing](#9-network-set-up-and-addressing)
10. [Security and robustness](#10-security-and-robustness)
11. [Getting started](#11-getting-started)
12. [Running the pieces by hand](#12-running-the-pieces-by-hand)
13. [Wireshark](#13-wireshark)
14. [Testing](#14-testing)
15. [Experiments](#15-experiments)
16. [Status and roadmap](#16-status-and-roadmap)
17. [Configuration reference](#17-configuration-reference)
18. [Repository layout](#18-repository-layout)
19. [References](#19-references)

## 1. What the system does

- **Eight routers, twelve links.** R1 to R8 are independent processes. The
  topology, link costs, addresses, ports, timers and the shared HMAC key all
  come from `config/topology.json`; nothing is hard-coded in the source.
- **Two routing algorithms.** Link state floods sequence-numbered link-state
  advertisements (LSAs) and runs Dijkstra on every router. Distance vector runs
  Bellman-Ford with optional poisoned reverse, so count-to-infinity can be shown
  with it switched off.
- **Real forwarding.** Every router owns a CIDR prefix (`10.200.i.0/24`). Data
  packets carry source, destination, TTL, a checksum and an HMAC, and each
  router forwards them by longest-prefix match, decrementing TTL on the way.
- **Failure and recovery.** A link can be cut or restored on command, or fail
  silently (no HELLOs for 3 s). Routes reconverge and every router logs how
  long it took, in milliseconds, from the triggering event.
- **Traceroute on TTL expiry.** Probes with TTL 1, 2, 3, ... make each router
  in turn answer with a `TRACE_TTL_EXCEEDED` message, like ICMP time exceeded.
- **Real multi-subnet deployment.** Routers R1 to R4 run on host A and R5 to R8
  on host B. The hosts sit on different subnets, so cross-host traffic is
  forwarded by a Linux router where tcpdump captures it.
- **Evidence built in.** Captures are saved as `.pcapng`, a Wireshark dissector
  decodes every header field, and every router logs routing events, forwarding
  decisions and message counters.

## 2. Goals

1. Show the difference between **routing** (building tables) and
   **forwarding** (using them) with working code, not slides.
2. Compare link state and distance vector on the same topology: convergence
   time, message overhead and behaviour under failure.
3. Run on real hosts and subnets so the network, link and physical layers can
   be observed in captures, not only the simulated layer.
4. Keep the code small enough that both team members can explain every line.

## 3. Architecture

Two layers run at the same time:

- The **overlay** is NextHop itself: router processes exchanging P6NET
  messages over UDP. Virtual addresses (`10.200.x.x`) and link costs live here.
- The **underlay** is the real network the overlay runs on: hosts, subnets, a
  Linux router, Ethernet frames, ARP and IP TTLs. It carries the overlay's UDP
  datagrams like any other traffic.

```
 Underlay (real IP routing; development lab shown, two-MacBook layout in section 9)
 ┌───────── LAN-A 10.1.7.0/26 ───────────┐          ┌───────── LAN-B 10.1.7.64/27 ───────────┐
 │ host A  10.1.7.2                       │          │                        host B 10.1.7.66 │
 │   R1:5001 R2:5002 R3:5003 R4:5004      │  router  │      R5:5005 R6:5006 R7:5007 R8:5008    │
 │   sender:6001 (VIP 10.200.1.10)        ├─.1    .65┤          receiver:6008 (VIP 10.200.8.10)│
 │   route 10.1.7.64/27 via 10.1.7.1      │ ip_fwd=1 │   route 10.1.7.0/26 via 10.1.7.65       │
 └────────────────────────────────────────┘ tcpdump  └─────────────────────────────────────────┘
```

Inside one router process:

```
            UDP socket (bind ip:port from config)
                 │                         ▲
     receive thread                        │ sendto()
   verify length, magic, checksum, HMAC     │
                 │                         │
   ┌─────────────┴──────────────┐   ┌──────┴──────────────┐
   │ control plane              │   │ data plane          │
   │  HELLO: neighbour liveness │   │  TTL - 1            │
   │  LSA:  LSDB, Dijkstra      │──▶│  longest-prefix     │
   │  DV:   Bellman-Ford        │   │  match on table     │
   │  CTRL: link up/down        │   │  re-sign, forward   │
   └─────────────┬──────────────┘   └─────────────────────┘
                 │
     timer thread: HELLO every 1 s, dead-neighbour check (3 s),
     LSA refresh (5 s) and aging (20 s) or DV updates (2 s), counters (10 s)
```

## 4. Overlay topology

```
      host A                                                 host B
 R2 ────3──── R3 ═════════ 2 ═════════ R6 ────1──── R5
 │ ╲         ╱                           ╲         ╱ │
 │   4     2                               2     4   │
 1     ╲ ╱                                   ╲ ╱     3
 │     ╱ ╲                                   ╱ ╲     │
 │   ╱     ╲                               ╱     ╲   │
 R1 ────3──── R4 ═════════ 5 ═════════ R7 ────1──── R8

 Numbers are link costs. ══ links cross the Linux router.
 Diagonals: R1-R3 (2), R2-R4 (4), R6-R8 (2), R5-R7 (4). There is no R3-R4 or R6-R7 link.
```

| Link | Cost | Link | Cost | Link | Cost |
|---|---|---|---|---|---|
| R1-R2 | 1 | R2-R4 | 4 | R5-R8 | 3 |
| R1-R3 | 2 | R3-R6 (cross, primary) | 2 | R6-R8 | 2 |
| R1-R4 | 3 | R4-R7 (cross, backup) | 5 | R7-R8 | 1 |
| R2-R3 | 3 | R5-R6 | 1 | R5-R7 | 4 |

- Shortest path R1 to R8: **R1, R3, R6, R8** (cost 6).
- With R3-R6 down: **R1, R4, R7, R8** (cost 9).
- Router `Ri` owns prefix `10.200.i.0/24` and virtual address `10.200.i.1`.
- The sender is `10.200.1.10` behind R1; the receiver is `10.200.8.10` behind R8.

## 5. The P6NET protocol

P6NET/1.0 is the application-layer protocol the routers and endpoints speak.
Every message is one UDP datagram: a fixed 34-byte big-endian header followed
by a payload of at most 8192 bytes.

### 5.1 Header

`struct.pack('!2sBBBBH4s4sH16s', ...)`

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0 | 2 | Magic | `b'P6'` (`0x50 0x36`) |
| 2 | 1 | Version | `0x01` |
| 3 | 1 | MsgType | see 5.2 |
| 4 | 1 | TTL | 16 for data; decremented by every router |
| 5 | 1 | Flags | `0x01` requires ACK, `0x02` poisoned reverse in use |
| 6 | 2 | Checksum | RFC 1071 Internet checksum |
| 8 | 4 | SrcVIP | source virtual IPv4 address |
| 12 | 4 | DstVIP | destination virtual IPv4 address |
| 16 | 2 | PayloadLen | payload length in bytes, 0 to 8192 |
| 18 | 16 | HMAC | HMAC-SHA256 truncated to 128 bits |
| 34 | n | Payload | UTF-8 JSON (control and data) |

The checksum and the HMAC each cover the other's field, so they are computed
in a fixed order:

1. `HMAC = HMAC-SHA256(key, header[checksum=0, hmac=0] + payload)[:16]`
2. `Checksum = inet_checksum(header[checksum=0, hmac=HMAC] + payload)`

**End of message.** Each message is exactly one UDP datagram, so the datagram
boundary ends the message. The receiver also requires the datagram length to
equal `34 + PayloadLen`; anything shorter or longer is rejected.

### 5.2 Message types

| Code | Name | Sent by, to | Payload (JSON) |
|---|---|---|---|
| `0x01` | HELLO | router to neighbour, every 1 s | `router`, `heard` (neighbours it hears) |
| `0x02` | LSA | router to neighbours (flooded) | `origin`, `seq`, `links {nbr: cost}`, `prefixes`, `trigger` |
| `0x03` | DV | router to neighbours | `origin`, `vector {prefix: cost}`, `trigger` |
| `0x04` | DATA | endpoint, forwarded by routers | `msg`, `seq`, `sent_ts`, `trace [router ids]`, optional `probe` |
| `0x05` | ACK | receiver to sender (routed); router to controller | `ack_for`, `fwd_path`, `rx_ttl`, `one_way_ms`, `trace`; or `ctrl_ack`, `router`, `applied` |
| `0x06` | TRACE_TTL_EXCEEDED | router to source of an expired DATA packet | `router`, `router_vip`, `dst`, `ack_for`, `probe`, `trace` |
| `0x07` | CTRL_LINK_STATE | operator tool to both ends of a link | `a`, `b`, `state` (`up` or `down`), `event_id`, `t0` |
| `0x08` | DEST_UNREACHABLE | router to source of an undeliverable DATA packet | as `0x06`, plus `code` and `reason` |

`DEST_UNREACHABLE` codes: **0** no route (no prefix in the table covers the
destination), **1** no such host (the prefix is local, but no endpoint has that
address). As in ICMP, only DATA can cause an error message; errors and ACKs
never do, so errors cannot multiply.

### 5.3 Order of messages

```mermaid
sequenceDiagram
    participant S as sender
    participant R1
    participant R3
    participant R6
    participant R8
    participant D as receiver
    Note over R1,R8: start-up: HELLO every 1 s, LSAs flooded, Dijkstra on every router
    S->>R1: DATA ttl 16
    R1->>R3: DATA ttl 15, trace [R1]
    R3->>R6: DATA ttl 14, trace [R1,R3]
    R6->>R8: DATA ttl 13, trace [R1,R3,R6]
    R8->>D: DATA ttl 12, trace [R1,R3,R6,R8]
    D->>R8: ACK (fwd_path)
    R8->>R6: ACK
    R6->>R3: ACK
    R3->>R1: ACK
    R1->>S: ACK
```

Link failure: `CTRL_LINK_STATE down` (or 3 s without HELLO) makes both ends
originate new LSAs; they flood, every router reruns Dijkstra, and the next DATA
packet follows the backup path.

### 5.4 State machines

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Down
    Down --> Up: HELLO received
    Up --> Up: HELLO received (refresh timer)
    Up --> Down: no HELLO for 3 s
    Up --> AdminDown: CTRL_LINK_STATE down
    AdminDown --> Down: CTRL_LINK_STATE up
```

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Sending
    Sending --> WaitAck: DATA sent (flag 0x01)
    WaitAck --> Done: matching ACK
    WaitAck --> Sending: timeout, retries left
    WaitAck --> Failed: timeout, no retries left
```

### 5.5 Errors

| Condition | Where | Result |
|---|---|---|
| Frame shorter than 34 bytes, or length mismatch | any receiver | `BadLength`: dropped, logged |
| Magic is not `P6` | any receiver | `BadMagic`: dropped, logged |
| Version is not 1 | any receiver | `BadVersion`: dropped, logged |
| PayloadLen above 8192 | any receiver | `PayloadTooLarge`: dropped, logged |
| Checksum mismatch | any receiver | `BadChecksum`: dropped, logged |
| HMAC mismatch | any receiver | `BadHMAC`: dropped, `SECURITY WARNING` logged |
| Unknown message type | any receiver | `BadType`: dropped, logged |
| Signed but nonsensical payload | router | dropped, logged; router keeps running |
| TTL reaches 0 | router | `TRACE_TTL_EXCEEDED` sent to the source |
| No prefix covers the destination | router | `DEST_UNREACHABLE` code 0 sent to the source |
| Unknown host on a local prefix | router | `DEST_UNREACHABLE` code 1 sent to the source |

## 6. Routing

### Link state

- On start-up and on every neighbour change, a router originates an LSA:
  its live links with their costs, its prefix, and a sequence number taken from
  a millisecond clock so a restarted router always wins.
- LSAs are flooded to every live neighbour except the one they came from. A
  newer LSA replaces an older one; an older one is answered with the newer copy.
- When an adjacency comes up, the two routers exchange their whole LSDB.
- Own LSAs are refreshed every 5 s; LSAs not refreshed for 20 s are aged out.
- A router that receives a newer copy of its own LSA (left over from before a
  restart, or replayed) outranks it with a higher sequence number, as OSPF does.
- Dijkstra runs whenever the LSDB changes. A link is used only if both ends
  report it (two-way check). Ties break on router id, so results are repeatable.

### Distance vector

- Each router keeps the last vector from each neighbour and computes
  `D(x, y) = min over neighbours v of c(x, v) + D(v, y)`.
- Vectors are sent every 2 s and immediately after any table change
  (triggered updates).
- Infinity is 16 in the lab and 64 in generated topologies, where real path
  costs can exceed 16. With `--poisoned-reverse`, a router advertises infinity to
  the neighbour it uses as next hop for that prefix.
- `scripts/run_count_to_infinity.sh` cuts both cross links and shows the costs
  counting up (6, 8, 9, 11, 13, 15, then withdrawn) with and without
  poisoned reverse. Poisoned reverse only breaks two-router loops; this
  topology also has three-router loops, which the script makes visible.

### Measuring convergence

Every topology event gets an id and a timestamp. The id travels inside LSAs
and DV updates, and each router logs:

```
ROUTE_UPDATE event=link-down-R3-R6-78e3de convergence_ms=5.3 cause=[LSA R3 seq=...; dijkstra 0.094 ms] changes=4
```

`convergence_ms` is the time from the event to that router's table change. The
largest value over all routers is the network-wide convergence time. After a
restore command the event is the command itself, so the time includes waiting for
the next HELLO (up to 1 s); the experiments report that detection time separately. In the
lab, after the R3-R6 cut, link state reconverges in 3 to 6 ms and distance
vector in 19 to 47 ms (three runs each, no added loss).

## 7. Forwarding

For every DATA, ACK or TRACE packet a router:

1. verifies the frame (section 5.5),
2. appends its id to the payload's `trace` list (DATA and ACK),
3. decrements TTL; at 0 it drops the packet and, for DATA, sends
   `TRACE_TTL_EXCEEDED` to the source,
4. looks up the destination by **longest-prefix match**: an attached
   endpoint's `/32` beats a router's `/24`,
5. re-signs the packet (new checksum and HMAC) and sends it to the next hop,
   or delivers it to the attached endpoint.

## 8. Transport and concurrency

- **UDP for router links.** A simulated link should behave like a real one:
  datagrams can be lost or reordered, and each routing message stands alone.
  UDP gives exactly that with 8 bytes of overhead and no connection set-up. RIP
  makes the same choice (UDP port 520). Reliability is added only where it is
  needed: ACKs and retransmission for data, periodic refresh for LSAs and
  vectors.
- **TCP for telemetry (planned, extension E1).** Routers will stream events to
  the dashboard over TCP, because that stream must arrive complete and in
  order. Messages on it will be length-prefixed (4-byte big-endian length, then
  JSON), which is how the end of a message is found on a byte stream.
- **Concurrency.** Each router runs a receive thread and a timer thread over
  one socket, sharing state under a lock. One socket serves every neighbour, so
  a router handles all its peers at once. The dashboard server will take one
  thread per router connection.

## 9. Network set-up and addressing

### VLSM plan

Group block: **10.1.7.0/24** (Section A = 1, Group 7), split largest first.

| Subnet | Purpose | Hosts needed | Prefix | Network | Mask | Usable range | Broadcast | Gateway |
|---|---|---|---|---|---|---|---|---|
| LAN-A | host A: R1 to R4, sender, test hosts | 50 | /26 | 10.1.7.0 | 255.255.255.192 | 10.1.7.1 to 10.1.7.62 | 10.1.7.63 | 10.1.7.1 |
| LAN-B | host B: R5 to R8, receiver, test hosts | 25 | /27 | 10.1.7.64 | 255.255.255.224 | 10.1.7.65 to 10.1.7.94 | 10.1.7.95 | 10.1.7.65 |
| MGMT | dashboard server, capture station | 10 | /28 | 10.1.7.96 | 255.255.255.240 | 10.1.7.97 to 10.1.7.110 | 10.1.7.111 | 10.1.7.97 |
| Free | future subnets | | | 10.1.7.112/28 and 10.1.7.128/25 | | | | |

Assigned addresses: router `.1`, `.65`, `.97`; host A `10.1.7.2`; host B
`10.1.7.66`; dashboard `10.1.7.98`.

### Development lab (Docker, one laptop)

`docker/docker-compose.yml` builds the underlay on one machine:

- `os-router`: Linux container on LAN-A (`10.1.7.1`) and LAN-B (`10.1.7.65`)
  with `net.ipv4.ip_forward=1`; tcpdump captures here.
- `host-a` on LAN-A (`10.1.7.2`) with `route 10.1.7.64/27 via 10.1.7.1`.
- `host-b` on LAN-B (`10.1.7.66`) with `route 10.1.7.0/26 via 10.1.7.65`.
- Docker takes the last usable address of each subnet (`.62`, `.94`) for its
  own bridge; nothing in the lab uses it.

`traceroute -n 10.1.7.66` from host A shows hop 1 `10.1.7.1` and hop 2
`10.1.7.66`. This lab is also the live fallback if the two-laptop network fails.

### Demo deployment (two MacBooks, planned)

```
             phone hotspot Wi-Fi (shared medium; gives DHCP and NAT to the Internet)
   ┌──────────────────┬──────────────────────────────┬──────────────────┐
 MacBook A          Linux VM router (UTM, bridged)               MacBook B
 alias 10.1.7.2/26  10.1.7.1 | 10.1.7.65 | 10.1.7.97             alias 10.1.7.66/27
 R1 to R4, sender   ip_forward=1, tcpdump                       R5 to R8, receiver
 routes via .1                                                   routes via .65
```

The Linux VM routes between the subnets over one interface
("router on a stick"). Each MacBook keeps its normal hotspot address and adds
an alias in its NextHop subnet plus static routes to the other subnets.

**Where NAT and DHCP appear.** The phone hotspot hands out the MacBooks'
primary addresses by DHCP and NATs their Internet traffic. NextHop's own
subnets are statically addressed and routed without NAT, so source and
destination IP addresses stay unchanged end to end. In the Docker lab, Docker
assigns container addresses (static here) and NATs outbound Internet traffic
on the host, not on the lab's router.

## 10. Security and robustness

- **Integrity and authentication.** Every frame carries a 128-bit
  HMAC-SHA256 over header and payload, keyed from the config. A forged or
  altered frame is dropped and logged as a security warning, and never
  forwarded. The demo sends one forged frame to prove it.
- **Replay of old routing state.** LSAs carry sequence numbers; an older LSA is
  ignored and answered with the newer copy.
- **Input validation.** Every header field is checked before use, and every
  control payload is type-checked before it can touch the LSDB or distance
  table. A fuzz test throws thousands of random, mutated and signed-but-garbage
  frames at a live router object; none can crash it.
- **Isolation of failures.** The receive loop and the timer thread log
  unexpected errors and keep running, so one bad frame cannot take a router
  down.

Threats considered: forged routing updates (route hijacking), tampering with
data in transit, replay of old messages, malformed or oversized frames, and
flooding a router with traffic. The first four are handled as above; per-neighbour
rate limiting for flooding is on the roadmap.

## 11. Getting started

**Requirements:** macOS, Linux or Windows with Docker Desktop (or OrbStack).
Wireshark is optional. The lab needs nothing installed on the host beyond
Docker; Python runs inside the containers. Running routers directly on a
laptop needs Python 3.9 or newer and no packages (`requirements.txt`).

```bash
git clone https://github.com/AbdullahSajjad-1/NextHop.git && cd NextHop
./scripts/run_mvp_demo.sh                    # link state, full end-to-end check (about 1 minute)
MODE=dv ./scripts/run_mvp_demo.sh            # distance vector
MODE=dv POISON=1 ./scripts/run_mvp_demo.sh   # distance vector with poisoned reverse
./scripts/run_count_to_infinity.sh           # count-to-infinity demo, no Docker needed
```

The demo prints a PASS or FAIL line per check and exits non-zero on any
failure. It leaves `captures/p6_mvp.pcapng` and `logs/` behind and removes the
containers (`KEEP_UP=1` keeps them running).

| Step | Shows | Evidence |
|---|---|---|
| 1 | lab starts | three containers running |
| 2 | OS-level routing across two subnets | `ip route` on all three; traceroute hop 1 `10.1.7.1`, hop 2 `10.1.7.66` |
| 3 | ARP and capture | ARP caches flushed; tcpdump on both router interfaces |
| 4 | overlay converges | eight router processes; R1's routing table |
| 5 | forwarding and TTL | `MVP_TEST_1` takes R1, R3, R6, R8; overlay traceroute lists each hop |
| 6 | failure and reconvergence | `--break-link R3 R6`; `convergence_ms` from every router; `MVP_TEST_2` takes R1, R4, R7, R8 |
| 7 | authentication | forged frame gets no ACK; R1 logs `SECURITY WARNING` |
| 8 | capture and tests | `p6_mvp.pcapng` with ARP, ICMP and every P6NET type; unit tests pass |

## 12. Running the pieces by hand

```bash
docker compose -f docker/docker-compose.yml up -d --build
docker compose -f docker/docker-compose.yml exec -d host-a sh -c \
  "python3 -u router/node.py --node R1 --config config/topology.json --mode ls --state-dir logs > logs/R1.log 2>&1"
# repeat for R2 to R4 on host-a and R5 to R8 on host-b, then the receiver on host-b:
docker compose -f docker/docker-compose.yml exec -d host-b sh -c \
  "python3 -u endpoints/receiver.py --config config/topology.json > logs/receiver.log 2>&1"

S="docker compose -f docker/docker-compose.yml exec -T host-a python3 endpoints/sender.py"
$S --send "Hello NextHop"                              # one DATA packet, waits for the ACK
$S --send "x" --count 100 --interval 0.05 --retries 0  # delivery ratio and RTT summary
$S --traceroute                                        # TTL 1, 2, 3, ...
$S --break-link R3 R6                                  # cut a link
$S --restore-link R3 R6                                # bring it back
$S --send-tampered "evil"                              # frame with a forged HMAC
docker compose -f docker/docker-compose.yml down
```

Router options: `--node`, `--config`, `--mode ls|dv`, `--poisoned-reverse`,
`--state-dir` (writes `<node>.routes.txt` on every table change and
`<node>.events.jsonl`, a machine-readable record described in
`router/events.py`). `SIGUSR1` makes a router add its counters to that record. Without
Docker, `--config config/topology.local.json` runs everything on 127.0.0.1.

## 13. Wireshark

```bash
./scripts/install_wireshark_plugin.sh   # once per laptop: Wireshark then decodes P6NET in any capture
./scripts/open_capture.sh               # open captures/p6_mvp.pcapng from any directory
./scripts/live_capture.sh               # live view of the router's traffic (lab must be running)
```

- `wireshark/p6net.lua` decodes every header field. It is a UDP heuristic
  dissector, so it needs no port numbers.
- The capture holds one interface per side of the router, so the same DATA
  frame appears twice: the Ethernet source and destination MACs change and the
  IP TTL drops from 64 to 63, while the IP addresses and the P6NET header stay
  the same.
- Useful filters: `arp`, `p6net`, `p6net.type == 4` (DATA), `p6net.type == 2`
  (LSA), `icmp`.
- `live_capture.sh` runs tcpdump inside the router container and streams it
  into Wireshark, so it needs no capture permissions on the Mac. Capturing on
  the Mac's own interfaces needs ChmodBPF, installed from the Wireshark disk
  image.

## 14. Testing

```bash
python3 -m unittest discover -s tests -t .     # 51 tests, about 10 s
```

- `tests/test_protocol.py`: header layout and size, round trips, RFC 1071
  checksum vector, corruption and forgery detection, every malformed-frame
  case, longest-prefix match, Dijkstra paths before and after a failure,
  Bellman-Ford agreeing with Dijkstra, config validation, the pcapng writer.
- `tests/test_robustness.py`: drives a real router object with random bytes,
  mutated frames and correctly signed frames carrying nonsense, for both
  routing modes, and checks that nothing reaches the routing state.
- `tests/test_routing.py`: whole networks of 8 to 32 real router objects joined by
  an in-memory wire. Both algorithms must reach the Floyd-Warshall costs at start,
  after a cut, after a restore and after a partition; count-to-infinity must appear
  without poisoned reverse and vanish with it; plus `DEST_UNREACHABLE`, TTL expiry,
  LSA sequence handling and the forwarding table.
- `scripts/run_mvp_demo.sh` is the end-to-end test.

## 15. Experiments

```bash
python3 experiments/run.py scaling    # M1, M2, E3: 8, 16, 32, 64 routers on this machine, no Docker
python3 experiments/run.py loss       # M1 at 0, 5, 10% loss between the subnets (Docker)
python3 experiments/run.py latency    # M3 at 0, 5, 10% loss and 0, 20 ms delay (Docker)

python3 -m venv .venv && .venv/bin/pip install -r requirements-plots.txt
.venv/bin/python experiments/plot.py  # results/figures/*.png and results/summary.md
```

Every condition runs three times. Results are appended to `results/*.csv`, and a
stopped experiment continues where it left off (`--fresh` starts over). Run
nothing else on the machine meanwhile.

**How a run works.** Start all routers and wait until every table equals the
Floyd-Warshall answer; count messages for 10 s of quiet; cut one link and wait
for correct tables; restore it and wait again. Convergence time is the last table
change on any router minus the moment of the command.

**Choices that affect the numbers**

- Generated networks are a ring plus random chords with 1.5 links per router, like
  the lab. Runs 1 to 3 use three different networks, the same three for every mode.
- The link that is cut is the one whose loss changes the most shortest paths.
- After a restore, the wait for the next HELLO (0 to 1 s) is reported separately
  from the time the algorithm needs.
- Routers queue log lines and write them from the timer thread, so disk speed is
  not counted as convergence time.
- `netem` sits on both interfaces of the Linux router. The operator's own cut and
  restore commands bypass it, so a lost command is not mistaken for slow routing.

**Findings** (all numbers in `results/summary.md`)

- **Link state recovers from a cut faster**, at 64 routers in 83 ms on average
  against 237 ms for distance vector and 209 ms with poisoned reverse. An LSA is
  flooded at once; a vector is only passed on after each router has recomputed.
- **Link state costs more when nothing happens**: 1,879 messages per second
  against 288 at 64 routers, because each of the n LSAs is refreshed over every
  link. These rates depend on the refresh timers (LSA 5 s, vectors 2 s).
- **A cut costs distance vector more**: 897 kB against 52 kB at 64 routers. Every
  vector carries all prefixes, and tables pass through intermediate values.
- **After a restore the two are similar** once the link is noticed.
- **Loss hurts distance vector after a restore.** When its one update is lost, the
  neighbour waits for the next periodic vector: 0.4 to 1.6 s in three of twelve
  runs at 5 and 10% loss. None of the six link-state runs was delayed.

- **Loss does not slow the packets that arrive.** Without added delay the median
  round trip is 11.6 to 12.0 ms at 0, 5 and 10% loss, with a 95th percentile near
  16.6 ms. Loss shows up as missing answers instead: 90% answered at 5% and 82% at
  10%, close to the 0.95^2 = 90% and 0.90^2 = 81% expected, since the request and
  its ACK each cross the lossy router once. This run uses no retransmission.
- **Without added delay, processing dominates.** A ping between the hosts takes
  about 0.1 ms, so nearly all of the 12 ms is the Python routers and endpoints.
  Adding 20 ms each way raises the median to about 56 ms.

The latency conditions are interleaved (every condition once, then again), so a
slow spell of the machine cannot look like an effect of loss.

## 16. Status and roadmap

| Item | Status |
|---|---|
| Topology from config (8 routers, 12 links, 2 hosts) | done |
| Link state: flooding and Dijkstra | done |
| Distance vector: Bellman-Ford, poisoned reverse, count-to-infinity demo | done |
| CIDR prefixes, longest-prefix match, TTL, checksum, hop-by-hop forwarding | done |
| Link failure and recovery with convergence timing | done |
| HMAC on every frame, input validation, fuzz tests | done |
| Docker two-subnet lab, captures, Wireshark dissector | done |
| VLSM plan; MGMT subnet added to the lab with the dashboard | planned |
| `DEST_UNREACHABLE` message with error codes | done |
| E1: live dashboard of topology and shortest-path trees, fed over TCP | planned |
| E2: file transfer across the overlay, with traceroute on TTL expiry | traceroute done; file transfer planned |
| E3: link state vs distance vector overhead and convergence as the network grows (8 to 64 routers) | done |
| Experiment runner: CSV output, 3 runs per condition, graphs | done |
| Two-MacBook deployment with a Linux VM router | planned |
| Per-neighbour rate limiting | planned |

## 17. Configuration reference

`config/topology.json`:

| Key | Meaning |
|---|---|
| `security.hmac_key` | shared HMAC key, at least 8 characters |
| `timers` | `hello_interval`, `dead_interval`, `lsa_refresh`, `lsa_max_age`, `dv_interval`, `stats_interval` (seconds) |
| `protocol` | `default_ttl`, `max_payload`, `dv_infinity` |
| `machines.<name>` | `ip` the routers bind to, its `subnet` and `gateway` |
| `routers.<id>` | `machine`, UDP `port`, virtual address `vip`, owned `prefix` |
| `links[]` | `a`, `b`, `cost` (positive integer); links are bidirectional |
| `endpoints.<name>` | `machine`, `port`, `vip` and gateway `router` |

The loader rejects unknown routers in links, duplicate links, self-loops,
non-positive costs, duplicate addresses and virtual addresses outside their
router's prefix.

## 18. Repository layout

```
config/topology.json         lab topology (Docker addresses)
config/topology.local.json   same topology on 127.0.0.1
common/protocol.py           wire format, checksum, HMAC, longest_prefix_match
common/config.py             topology loader and validation
router/node.py               router process: socket, HELLO, link control, forwarding, errors
router/linkstate.py          LSAs, flooding, LSDB, SPF
router/distvector.py         vectors, Bellman-Ford updates, poisoned reverse
router/algorithms.py         dijkstra and bellman_ford as pure functions
router/tables.py             routes and the longest-prefix-match forwarding table
router/timers.py             repeating timer on the monotonic clock
router/events.py             machine-readable event record (JSON lines)
experiments/topogen.py       topology generator and Floyd-Warshall reference
experiments/lab.py           runs all routers locally or in Docker and follows them
experiments/run.py           scaling, loss and latency experiments, results to CSV
experiments/plot.py          graphs and summary table from the CSVs
results/                     measured data (CSV), summary.md, figures/
endpoints/sender.py          --send, --traceroute, --break-link, --restore-link, --send-tampered
endpoints/receiver.py        prints payload, path, TTL and latency; sends ACKs
docker/Dockerfile            python:3.12-alpine with iproute2, tcpdump, iputils, bash
docker/docker-compose.yml    os-router, host-a, host-b on LAN-A and LAN-B
scripts/run_mvp_demo.sh      one-command end-to-end check
scripts/run_count_to_infinity.sh   distance vector with and without poisoned reverse
scripts/pcap_merge.py        merges per-interface pcaps into one pcapng
scripts/open_capture.sh      opens a capture in Wireshark with the dissector
scripts/live_capture.sh      live Wireshark view of the router's traffic
scripts/install_wireshark_plugin.sh   installs the dissector permanently
wireshark/p6net.lua          Wireshark dissector for P6NET
tests/test_protocol.py       protocol, algorithm and config tests
tests/test_robustness.py     fuzz tests against a live router object
tests/test_routing.py        whole-network tests over an in-memory wire
docs/proposal/               project proposal (PDF and DOCX) and its sources
requirements.txt             standard library only
requirements-plots.txt       matplotlib, for experiments/plot.py only
```

## 19. References

1. J. F. Kurose and K. W. Ross, *Computer Networking: A Top-Down Approach*, 8th ed. Pearson, 2021.
2. J. Moy, "OSPF Version 2," RFC 2328, IETF, 1998.
3. G. Malkin, "RIP Version 2," RFC 2453, IETF, 1998.
4. R. Braden, D. Borman and C. Partridge, "Computing the Internet Checksum," RFC 1071, IETF, 1988.
5. H. Krawczyk, M. Bellare and R. Canetti, "HMAC: Keyed-Hashing for Message Authentication," RFC 2104, IETF, 1997.
6. V. Fuller and T. Li, "Classless Inter-domain Routing (CIDR)," RFC 4632, IETF, 2006.
