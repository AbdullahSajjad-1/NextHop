# NextHop: a mini Internet built from routing processes

NextHop is a routing and forwarding simulator in which every router is a
separate operating-system process. Routers talk to their neighbours over UDP
sockets as if each socket pair were a physical link, run real routing
algorithms (link state with Dijkstra, distance vector with Bellman-Ford), and
forward real data packets hop by hop using longest-prefix match. The routers
are spread over several hosts on two IP subnets joined by a real IP router
(Linux in the Docker lab, a MacBook on the two laptops), so every packet that
crosses between hosts is also routed by a kernel and can be captured and
inspected in Wireshark at every layer.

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
- **Live dashboard.** Every router streams its events over TCP to a monitor. A
  web page shows which links are up, packets moving hop by hop, and the best route
  or whole shortest-path tree from any router. It also explains them: the cost of
  the route added up link by link, the other ways and why they lost, and a log of
  every cut link, recalculation, delivery and dropped packet.
- **File transfer.** Files cross the overlay in numbered chunks with ACKs,
  selective repeat and a SHA-256 check, also under loss or while a link is cut.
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
 Underlay (real IP routing; development lab shown, two-laptop layout in section 9)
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
| `0x04` | DATA | endpoint, forwarded by routers | `msg`, `seq`, `sent_ts`, `trace [router ids]`, optional `probe`; or `file` (5.6) instead of `msg` |
| `0x05` | ACK | receiver to sender (routed); router to controller | `ack_for`, `fwd_path`, `rx_ttl`, `one_way_ms`, `trace`; for a file `ack_for`, `trace` and at the end `complete`, `sha_ok`, `error`; or `ctrl_ack`, `router`, `applied` |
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
| Signed but nonsensical payload | router, receiver | dropped, logged; the process keeps running |
| Sender exceeds its rate limit | router | dropped unread, counted, `SECURITY WARNING` logged once a second |
| File cannot be saved, or SHA-256 differs | receiver | final ACK carries `sha_ok: false` and `error` |
| TTL reaches 0 | router | `TRACE_TTL_EXCEEDED` sent to the source |
| No prefix covers the destination | router | `DEST_UNREACHABLE` code 0 sent to the source |
| Unknown host on a local prefix | router | `DEST_UNREACHABLE` code 1 sent to the source |

### 5.6 File transfer

A file is a series of DATA messages whose payload holds a `file` object:

| Message | `file` object | Answer |
|---|---|---|
| start | `id`, `n` (chunks), `size`, `sha256`, `name` | ACK |
| chunk | `id`, `i` (0 to n - 1), `data` (900 bytes of the file in base64) | ACK; once all chunks are in, also `complete` and `sha_ok` |

- 900 bytes become 1200 in base64. With all headers and the trace the packet stays
  below Ethernet's 1500 bytes, so it is never fragmented.
- The sender keeps up to 8 chunks in flight (`--window`), each with its own timer, and
  resends only the chunk whose timer expired (**selective repeat**).
- The receiver stores chunks in any order. A repeated chunk is ignored but ACKed again,
  because the repeat means the first ACK was lost.
- The receiver reports success only after the SHA-256 matches and the file is on disk.

### 5.7 Telemetry (router to monitor, TCP)

Each message is a **4-byte big-endian length followed by that many bytes of JSON**. TCP is
a byte stream without message boundaries, so the length is how the end of a message is
found. A length above 64 KiB ends the connection. Every message has `t` (the router's
clock), `router` and `kind`:

| Kind | Fields | Sent |
|---|---|---|
| `state` | `mode` (`ls` or `dv`), `up [neighbours]`, `routes {prefix: [next hop, cost]}` | first on every connection, so a late or restarted monitor knows everything |
| `neighbor` | `nbr`, `state` (`up` or `down`), `reason`, `event` | a neighbour appears or is lost |
| `route_update` | `changes {prefix: [next hop, cost] or null}`, `event`, `convergence_ms` | the routing table changes |
| `forward` | `type`, `src`, `dst`, `id`, `match` (the prefix that won), `ttl` (after this hop), `to` | a packet is forwarded (skipped when the queue is half full) |
| `drop` | `reason` (`forged`, `ttl`, `no_route`, `no_host`), `src`, `dst`; `type`, `id`, `ttl` unless forged | a packet is thrown away (skipped like `forward`) |
| `alive` | none | every 2 s; the monitor echoes it |

`id` is the name the sender gave the packet, and its ACK carries the same one. The page uses it to
put the reports of several routers together into one journey, ordered by TTL: hops take
about a millisecond, so timestamps of two routers can be the wrong way round.

After 6 s without a word either side closes the connection. TCP alone would keep a laptop
that left the Wi-Fi "connected" for many minutes. The router then reconnects every second.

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
- **TCP for telemetry.** Routers stream events to the monitor over TCP, because that
  stream must arrive complete and in order (format in 5.7). A router queues events and
  sends them from a separate thread, so a slow or dead monitor never delays routing.
- **Concurrency.** Each router runs a receive thread and a timer thread over
  one socket, sharing state under a lock. One socket serves every neighbour, so
  a router handles all its peers at once. The monitor takes one thread per router
  connection and one per open browser page; a condition variable wakes the pages when
  something changes.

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
- `monitor` on MGMT (`10.1.7.98`), started only for the dashboard. The routers reach it
  through `os-router` (`10.1.7.97`).
- Docker takes the last usable address of each subnet (`.62`, `.94`, `.110`) for its
  own bridge; nothing in the lab uses it.

`traceroute -n 10.1.7.66` from host A shows hop 1 `10.1.7.1` and hop 2
`10.1.7.66`. This lab is also the live fallback if the two-laptop network fails.

### Demo deployment (two laptops, no extra hardware)

```
                     one Wi-Fi network: a phone hotspot or home Wi-Fi
   ┌──────────────────────────────┬───────────────────────────────┐
 Linux VM on MacBook A       MacBook A: the router            MacBook B
 host-a and monitor          10.1.7.1/26, 10.1.7.65/27,       host-b
 10.1.7.2/26, 10.1.7.98/28   10.1.7.97/28 on one interface    10.1.7.66/27
 R1 to R4, sender, dashboard IP forwarding on, Wireshark      R5 to R8, receiver
 route LAN-B via .1                                           routes LAN-A, MGMT via .65
```

MacBook A routes between the subnets over one interface ("router on a stick"). Each machine
keeps its normal address and gets a second one in its NextHop subnet. In VirtualBox the VM's
network adapter is **Bridged** to Wi-Fi. `deploy/netsetup.py` works out every command from
`config/topology.json`. In our run on 31 December 2026, MacBook A was Umair's and MacBook B
was Abdullah's:

```bash
sudo python3 deploy/netsetup.py up router            # MacBook A
sudo python3 deploy/netsetup.py up host-a monitor    # VM
sudo python3 deploy/netsetup.py up host-b            # MacBook B
python3 deploy/netsetup.py check host-a              # VM, then the same with host-b on MacBook B

python3 deploy/run_host.py host-b                                  # MacBook B
python3 deploy/run_host.py host-a --monitor --web-host 10.1.7.2    # VM
```

MacBook A then shows the dashboard at `http://10.1.7.2:8080`, and `python3 endpoints/sender.py ...`
runs in the VM as in section 12. `Ctrl-C` stops the routers, `netsetup.py down ...` with the same
names undoes the network set-up, and `--dry-run` only prints the commands. `--iface` picks the
interface if the machine has several.

**Why the VM is a host and not the router.** A Wi-Fi card may only use its own MAC address,
so a bridged VM shares the laptop's, and VirtualBox passes an incoming packet to the VM only
if its destination IP is the VM's own
([manual, bridged networking](https://www.virtualbox.org/manual/ch06.html)). Packets for a
host carry its IP and arrive; packets to be *forwarded* carry another host's IP and would
never reach a VM acting as router. A Linux router works the same way with `up router`, but
needs its own Wi-Fi card (a spare laptop) or a VM bridged to wired Ethernet.

`netsetup.py check` must show exactly one router on the way in both directions. If the machines
cannot even ping each other's normal addresses, the Wi-Fi separates its clients, as many
campus networks do: use a phone hotspot. Also allow incoming connections for Python in the
macOS firewall. For loss or delay in the demo, run
`sudo tc qdisc add dev <interface> root netem loss 5%` in the VM.

**Rehearsal on one machine.** `./deploy/rehearse.sh` puts a router and two hosts on one
virtual switch inside a container, runs the same two scripts there and checks routing,
the dashboard, rerouting, a file transfer under loss, and the undo step.

**Clocks.** `convergence_ms`, one-way latency and the dashboard's delay compare clocks. In
the Docker lab all routers share one; two laptops can differ by tens of milliseconds, so
measure across laptops with round trips, which need only the sender's clock.

**Where NAT and DHCP appear.** The hotspot or Wi-Fi router hands out the laptops'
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
- **Rate limiting.** A router accepts at most 5000 frames per second from each known
  neighbour or endpoint, and 100 per second from all unknown senders together
  (`rate_limit`, `stranger_limit`). The check runs before the checksum and the HMAC, which
  cost far more, so a flood is thrown away cheaply and more of the real traffic gets through.
  It cannot help once the network link itself is full.
- **File names from the network.** The receiver keeps only a plain file name, so nothing
  can be written outside its output folder, and limits the size and number of transfers.
- **Isolation of failures.** The receive loop and the timer thread log
  unexpected errors and keep running, so one bad frame cannot take a router
  down.

Threats considered: forged routing updates (route hijacking), tampering with
data in transit, replay of old messages, malformed or oversized frames, and
flooding a router with traffic. All five are handled as above. Known limits: payloads are
signed but not encrypted, a sender that fakes a neighbour's address uses up that
neighbour's rate limit, and telemetry is validated but not authenticated. A fake telemetry
connection could draw a wrong picture but cannot change routing, because the monitor never
sends commands. That is why it belongs on the separate MGMT subnet.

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
./scripts/run_telemetry.sh                   # lab with the live dashboard on http://localhost:8080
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

# send.sh runs endpoints/sender.py on host-a:
./scripts/send.sh --send "Hello NextHop"                              # one DATA packet, waits for the ACK
./scripts/send.sh --send "x" --count 100 --interval 0.05 --retries 0  # delivery ratio and RTT summary
./scripts/send.sh --traceroute                                        # TTL 1, 2, 3, ...
./scripts/send.sh --send-file README.md --timeout 0.5                 # arrives in received/ on host-b
./scripts/send.sh --break-link R3 R6                                  # cut a link
./scripts/send.sh --restore-link R3 R6                                # bring it back
./scripts/send.sh --send-tampered "evil"                              # frame with a forged HMAC
docker compose -f docker/docker-compose.yml --profile dashboard down
```

You can cut or restore a link in one terminal while a file transfer runs in another.
`deploy/run_host.py` starts everything that belongs on one host; without Docker, both halves
also run on one laptop:

```bash
python3 deploy/run_host.py host-a --monitor --config config/topology.local.json   # terminal 1
python3 deploy/run_host.py host-b --config config/topology.local.json             # terminal 2
python3 endpoints/sender.py --config config/topology.local.json --traceroute      # terminal 3
```

Router options: `--node`, `--config`, `--mode ls|dv`, `--poisoned-reverse`,
`--telemetry` (stream events to the monitor), `--state-dir` (writes `<node>.routes.txt` on every table change and
`<node>.events.jsonl`, a machine-readable record described in
`router/events.py`). `SIGUSR1` makes a router add its counters to that record. Without
Docker, `--config config/topology.local.json` runs everything on 127.0.0.1.

## 13. Wireshark

```bash
./scripts/install_wireshark_plugin.sh   # once per laptop: Wireshark then decodes P6NET in any capture
./scripts/open_capture.sh               # open captures/p6_mvp.pcapng from any directory
./scripts/live_capture.sh               # live view of the router's traffic (lab must be running)
python3 scripts/capture_tcp_loss.py     # captures/tcp.pcapng (set-up, tear-down) and captures/loss.pcapng
```

- `wireshark/p6net.lua` decodes every header field. It is a UDP heuristic
  dissector, so it needs no port numbers.
- The capture holds one interface per side of the router, so the same DATA
  frame appears twice: the Ethernet source and destination MACs change and the
  IP TTL drops from 64 to 63, while the IP addresses and the P6NET header stay
  the same.
- Useful filters: `arp`, `p6net`, `p6net.type == 4` (DATA), `p6net.type == 2`
  (LSA), `icmp`.
- `capture_tcp_loss.py` prints a filter that shows one lost packet and its resend.
- `live_capture.sh` runs tcpdump inside the router container and streams it
  into Wireshark, so it needs no capture permissions on the Mac. Capturing on
  the Mac's own interfaces needs ChmodBPF, installed from the Wireshark disk
  image.

## 14. Testing

```bash
python3 -m unittest discover -s tests -t .     # 91 tests, about 17 s
```

- `tests/test_protocol.py`: header layout and size, round trips, RFC 1071
  checksum vector, corruption and forgery detection, every malformed-frame
  case, longest-prefix match, Dijkstra paths before and after a failure,
  Bellman-Ford agreeing with Dijkstra, config validation, the pcapng writer.
- `tests/test_robustness.py`: drives a real router object with random bytes,
  mutated frames and correctly signed frames carrying nonsense, for both
  routing modes, and checks that nothing reaches the routing state. Does the same to a
  running receiver process, and tests the rate limiter.
- `tests/test_telemetry.py`: message framing (split, joined, too large), rejection of bad
  messages, reconnecting after a monitor restart or silence, the monitor's tables, hops and
  drops against eight real router objects, and which files the web server hands out.
- `tests/test_filetransfer.py`: whole transfers with lost, repeated and reordered chunks
  and ACKs, bad counts and file names, a file that cannot be saved.
- `tests/test_deploy.py`: the network commands for each machine, without running them.
- `tests/test_routing.py`: whole networks of 8 to 32 real router objects joined by
  an in-memory wire. Both algorithms must reach the Floyd-Warshall costs at start,
  after a cut, after a restore and after a partition; count-to-infinity must appear
  without poisoned reverse and vanish with it; plus `DEST_UNREACHABLE`, TTL expiry,
  LSA sequence handling and the forwarding table.
- `scripts/run_mvp_demo.sh` is the end-to-end test; `deploy/rehearse.sh` is the one for the
  two-laptop network.

## 15. Experiments

```bash
python3 experiments/run.py scaling    # M1, M2, E3: 8, 16, 32, 64 routers on this machine, no Docker
python3 experiments/run.py loss       # M1 at 0, 5, 10% loss between the subnets (Docker)
python3 experiments/run.py latency    # M3 at 0, 5, 10% loss and 0, 20 ms delay (Docker)
python3 experiments/run.py goodput    # M4: a 500 kB file at 0, 5, 10% loss (Docker)
python3 experiments/run.py dashboard  # E1: delay from a router's event to the dashboard (Docker)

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

- **Loss cuts file goodput from 3,728 to 112 and 57 kB/s** (0, 5 and 10%), much more
  than the lost share. The resend timer is fixed at 500 ms, while a round trip takes a few
  milliseconds, so every lost chunk leaves its place in the window idle for that long. An
  adaptive timeout as in TCP would recover much of it.
  On a slow or busy laptop some round trips take longer than 500 ms, and then chunks are resent
  that were not lost; use a longer `--timeout` there.
- **The delivery ratio follows the loss**: 0.90 at 5% and 0.81 at 10%, again 0.95^2 and
  0.90^2, because the chunk and its ACK each cross the lossy router. Every file arrived
  with the right SHA-256.
- **The dashboard is about 30 ms behind** (median; 95th percentile 67 to 116 ms). The
  monitor collects events for 30 ms before it updates a page.

The latency and goodput conditions are interleaved (every condition once, then again), so a
slow spell of the machine cannot look like an effect of loss.

`transfer.csv` was measured on Umair's laptop, all other files on Abdullah's slower one.
Compare conditions within a file, not times between M4 and the rest.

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
| VLSM plan with LAN-A, LAN-B and MGMT, all in the lab | done |
| `DEST_UNREACHABLE` message with error codes | done |
| E1: live dashboard of topology and shortest-path trees, fed over TCP | done |
| E2: file transfer across the overlay, with traceroute on TTL expiry | done |
| E3: link state vs distance vector overhead and convergence as the network grows (8 to 64 routers) | done |
| Experiment runner: CSV output, 3 runs per condition, graphs | done |
| Two-laptop deployment (MacBook as router, VM and MacBook as hosts) | done: run and filmed on the two laptops on 31 December 2026; also rehearsed on one machine with a Linux router |
| Per-neighbour rate limiting | done |

## 17. Configuration reference

`config/topology.json`:

| Key | Meaning |
|---|---|
| `security.hmac_key` | shared HMAC key, at least 8 characters |
| `timers` | `hello_interval`, `dead_interval`, `lsa_refresh`, `lsa_max_age`, `dv_interval`, `stats_interval` (seconds) |
| `protocol` | `default_ttl`, `max_payload`, `dv_infinity`; `rate_limit` and `stranger_limit` in frames per second (0 or absent: no limit) |
| `monitor` | `ip` and TCP `port` for telemetry; `subnet` and `gateway` for `deploy/netsetup.py` |
| `dashboard` | `ip` and `port` of the web page |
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
common/telemetry.py          telemetry framing and the router's TCP client
monitor/server.py            monitor: one thread per router, current state of the network
monitor/web.py               serves the page and streams changes to it (Server-Sent Events)
monitor/dashboard.html       the dashboard: structure and explanations
monitor/dashboard.css        its look
monitor/dashboard.js         draws the map, moves packets, writes the log
monitor/routes.js            routes, costs and alternatives, worked out from the routers' reports
router/node.py               router process: socket, HELLO, link control, forwarding, errors
router/linkstate.py          LSAs, flooding, LSDB, SPF
router/distvector.py         vectors, Bellman-Ford updates, poisoned reverse
router/algorithms.py         dijkstra and bellman_ford as pure functions
router/tables.py             routes and the longest-prefix-match forwarding table
router/ratelimit.py          token bucket per sender
router/timers.py             repeating timer on the monotonic clock
router/events.py             machine-readable event record (JSON lines)
experiments/topogen.py       topology generator and Floyd-Warshall reference
experiments/lab.py           runs all routers locally or in Docker and follows them
experiments/run.py           scaling, loss, latency, goodput and dashboard experiments, results to CSV
experiments/delay_probe.py   reads the dashboard's stream and prints how old each event is
experiments/plot.py          graphs and summary table from the CSVs
results/                     measured data (CSV), summary.md, figures/
endpoints/sender.py          --send, --send-file, --traceroute, --break-link, --restore-link, --send-tampered
endpoints/receiver.py        prints payload, path, TTL and latency; sends ACKs; saves files
endpoints/filetransfer.py    chunks, selective repeat, SHA-256
deploy/netsetup.py           addresses, routes and forwarding for the router and each laptop
deploy/run_host.py           starts all routers and endpoints of one host
deploy/rehearse.sh           the two-laptop network on one machine, checked end to end
docker/Dockerfile            python:3.12-alpine with iproute2, tcpdump, iputils, bash
docker/docker-compose.yml    os-router, host-a, host-b and monitor on LAN-A, LAN-B and MGMT
scripts/run_mvp_demo.sh      one-command end-to-end check
scripts/run_telemetry.sh     the lab with the live dashboard
scripts/send.sh              runs endpoints/sender.py in the lab: send, trace, cut and restore links
scripts/capture_tcp_loss.py  captures a TCP set-up and tear-down, and a lost packet with its resend
scripts/run_count_to_infinity.sh   distance vector with and without poisoned reverse
scripts/pcap_merge.py        merges per-interface pcaps into one pcapng
scripts/open_capture.sh      opens a capture in Wireshark with the dissector
scripts/live_capture.sh      live Wireshark view of the router's traffic
scripts/install_wireshark_plugin.sh   installs the dissector permanently
wireshark/p6net.lua          Wireshark dissector for P6NET
tests/test_protocol.py       protocol, algorithm and config tests
tests/test_robustness.py     fuzz tests against a live router object
tests/test_routing.py        whole-network tests over an in-memory wire
tests/test_telemetry.py      telemetry and monitor tests
tests/test_filetransfer.py   file transfer tests
tests/test_deploy.py         network set-up commands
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
