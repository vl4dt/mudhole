# mudhole

**A latency *blame* engine.** Point it at your network and it doesn't just draw you a graph of
packets — it tells you **whose fault the lag is** (your PC, your LAN, your router, your ISP, or the
far end) and **what to actually do about it**, with the evidence to back the claim up.

Most network tools stop at "here's the data." mudhole's job is the part after the data:
attribute the fault to the earliest hop that introduced it, cross-check it against a second
measurement path so a filtered router can't fool it, and turn the result into a short, ranked list
of fixes.

> **Status:** the diagnosis engine and CLIs are open source (Apache-2.0). A commercial desktop app
> built on this engine is in development — see [License](#license) for what's open and what isn't.

---

## Why "blame"?

A traceroute shows you 14 hops and a wall of numbers. It does **not** tell you whether the 80 ms
spike you're seeing is:

- your Wi-Fi card stalling,
- your router's bufferbloat queue filling up,
- your ISP's uplink saturating at peak hours, or
- the game server 2,000 km away being the actual problem.

Those four have completely different fixes, and guessing wrong costs you a support call, a router
replacement, or an argument with your ISP that you lose. mudhole exists to answer the question
*"whose fault is it, and what do I do?"* instead of leaving you to interpret a graph.

---

## How it works

The engine measures a **ladder** of targets — closest first (e.g. your gateway, then your router's
WAN, then a nearby resolver, then a far endpoint) — and compares each rung against **its own**
recent baseline, not against the rung before it.

1. **Per-rung baseline.** For each target it keeps a robust baseline (median + MAD) of round-trip
   time, so a single slow hop doesn't poison the comparison for the hops behind it.
2. **Spike detection.** A sample is a spike when it exceeds the rung's baseline by more than a
   configurable threshold (`-spike`, default 25 ms).
3. **Blame = earliest rung.** The verdict attributes added latency to the **earliest** rung that
   started spiking. If your gateway is clean but hop 3 starts spiking, the fault is beyond your
   gateway — not in your PC.
4. **TCP/ICMP cross-check.** Many routers rate-limit or drop ICMP, which makes ping-based loss look
   terrifying when the actual traffic is fine. mudhole measures a real TCP connection
   (`-tcp host:port`) alongside the ICMP ladder, so a ping-filtered router can't fabricate a
   verdict. (Real case it caught: 20% ICMP loss with **0% TCP loss** — an artifact, not a problem.)
5. **Bufferbloat queue location.** The `bloat` CLI runs an idle-vs-loaded test: it saturates the
   link and watches *which* rung's latency rises. If your **gateway** latency rises under load, the
   queue is in **your** router (fix: smart-queue/QoS on the router). If only the **external** rung
   rises, the queue is **upstream** (fix: an ISP ticket, not a new router).
6. **Host-side delay detection.** It compares kernel-measured RTT against wall-clock time to catch
   stalls *inside the PC* (driver/DPC/scheduling delays) — the one failure mode no ISP escalation
   can fix.
7. **Recommendations.** The `advice` package turns the evidence into a short, ROI-ordered,
   confidence-labeled list of fixes, with vendor-specific steps where it can (UniFi, RouterOS,
   FRITZ!Box).

The point of the whole design: **a verdict you can act on, and evidence that defends it** — e.g.
"This is the customer's LAN, not our ISP," which is exactly what you need for a support ticket.

---

## Quick start (CLI)

Requires Go 1.26+.

### `probe` — run a blame diagnosis

```bash
# Ladder: gateway, router WAN, a nearby resolver, a far endpoint.
# TCP cross-check against a real service so ICMP filtering can't fool it.
go run ./cmd/probe \
  -t lan=192.168.1.1 \
  -t wan=192.168.1.254 \
  -t resolver=1.1.1.1 \
  -t far=8.8.8.8 \
  -tcp 8.8.8.8:443 \
  -duration 5m
```

Useful flags:

| Flag | Meaning |
|---|---|
| `-t name=host` | Ladder target, **closest first** (repeatable) |
| `-tcp host:port` | TCP cross-check target (repeatable); `-no-tcp` to skip |
| `-duration` | How long to measure (default `5m`) |
| `-interval` | Delay between probes per target (default `200ms`) |
| `-spike` | Latency above baseline that counts as a spike (default `25ms`) |
| `-out file.jsonl` | Write raw samples as JSONL |
| `-replay file.jsonl` | Re-analyse a previously recorded run instead of measuring live |

### `bloat` — locate a bufferbloat queue

```bash
# Saturate the link in both directions and see which rung's latency rises.
go run ./cmd/bloat \
  -t lan=192.168.1.1 \
  -t far=8.8.8.8 \
  -dir both
```

| Flag | Meaning |
|---|---|
| `-t name=host` | Target (repeatable) |
| `-dir` | `up`, `down`, or `both` (default `both`) |
| `-idle` | Idle baseline duration (default `6s`) |
| `-load` | How long to hold the link saturated (default `12s`) |
| `-streams` | Parallel transfers per direction (default `4`) |

---

## Using it as a library

The engine is a set of small, stdlib-only packages you can import:

```go
import (
    "github.com/vl4dt/mudhole/analyze"
    "github.com/vl4dt/mudhole/verdict"
    "github.com/vl4dt/mudhole/advice"
    "github.com/vl4dt/mudhole/loadtest"
)
```

| Package | What it does |
|---|---|
| `stats` | Robust baseline (median/MAD), spike stats |
| `analyze` | Episode grouping, per-rung baseline vs. loaded comparison |
| `verdict` | Blame attribution — the earliest rung that added latency |
| `tcpprobe` | TCP connection RTT, to cross-check ICMP |
| `loadtest` | Link-saturation harness for bufferbloat queue location |
| `netinfo` | Gateway/OUI/wireless discovery for building the ladder |
| `advice` | Evidence → ranked, confidence-labeled recommendations |
| `runner` | Orchestrates a probe ladder end-to-end |
| `gameproc` | Correlates latency episodes with running game processes |
| `echo` | UDP echo sink used by the load tests |

Every package has no external dependencies (standard library only), so dropping the engine into
another project is cheap.

---

## What's open, and what isn't

- **Open (Apache-2.0):** the diagnosis engine, the `probe`/`bloat` CLIs, and the tests. Build on it,
  fork it, embed it.
- **Not open:** the commercial desktop app and its Pro features (report export, history, custom
  targets, license gating) live in a separate private repository. The open engine is the platform;
  the app is the product.

---

## License

Apache License 2.0 — see [LICENSE](LICENSE). The patent grant in Apache-2.0 is deliberate: this
deals with network measurement, and the patent clause matters for that kind of tool.