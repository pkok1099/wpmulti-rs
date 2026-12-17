# Architecture, Performance & Hardening

This document describes the internal architecture of `wpmulti`, its packet/data flow,
CPU & memory optimizations, concurrency & lifecycle hardening, startup behaviour, and how
to run the verification and benchmark suites.

---

## 1. High-Level Architecture

`wpmulti` runs multiple WireGuard tunnels concurrently in pure userspace by bridging
[`gotatun`](https://github.com/pkok1099/gotatun) (`IpSend` / `IpRecv`) with a per-tunnel
[`smoltcp`](https://github.com/smoltcp-rs/smoltcp) Layer-3 TCP/IP stack (`Medium::Ip`).

```text
Client (TCP / UDP)
   │
   ▼
ProxyListener (src/core/listener.rs)
   │  one task per bound listener; connection permits taken AFTER accept();
   │  JoinSet task tracking + transient accept() backoff
   ▼
SOCKS5 / HTTP Proxy (src/proxy/{socks5,http}.rs)
   │  Username / port routing; fixed 16 KiB relay read buffers per direction
   ▼
MultiTenantRouter (src/core/router.rs)
   │  O(1) Arc<[String]> candidate selection (auto, random, round-robin, least-conn, <id>)
   ▼
LifecycleController (src/core/lifecycle.rs)
   │  Lazy wake (Device::resume) / active connection guards / idle suspend
   ▼
VirtualNetworkStack / smoltcp Reactor (src/netstack/stack.rs)
   │  Event-driven poll loop (sleep up to 500 ms when idle);
   │  TCP RX 256 KiB / TX 64 KiB per outbound socket
   ▼
VirtualTunBridge (src/netstack/bridge.rs)
   │  Two bounded channels (1024 packets each); outbound packet pool is
   │  lazy with capacity 16 x 4 KiB; inbound drains up to 16 packets
   ▼
gotatun::Device (vendored fork, vendor/gotatun)
   │  Vendored fork (vendor/gotatun): proxy mode calls
   │  DeviceBuilder::unbuffered_ip_pair(true) so device tasks use
   │  BridgeIpSend / BridgeIpRecv directly instead of tun::buffer's extra
   │  task + channel layer. VPN mode keeps the buffered IP-pair path. The
   │  Linux GRO receive slab (4 MiB: 16 x 256 KiB) is allocated once per
   │  device and reused across suspend/resume; send batching stays 100.
   ▼
WireGuard UDP socket (SO_RCVBUF 1 MiB / SO_SNDBUF 512 KiB requested;
                    kernel may clamp to net.core.rmem_max/wmem_max)
```

### Startup sequence (`TunnelManager::start_inner`)

1. `lifecycle.start()` — idle/suspend background checker.
2. Boot configured eager tunnels in parallel (bounded 64 concurrent, capped at
   `max_active_tunnels`; eager tunnels past the cap stay dormant). Eager boot happens
   before listeners; a boot failure aborts startup.
3. Bind all configured listeners (`per_tunnel` + `shared_listener`). Runtime configuration
   failures here roll back and fail startup.
4. Spawn the **background warm-up task** (`run_warm_up`): boot the warm-pool complement
   (lowest tunnel IDs until 8 warm tunnels, staggered 300–500 ms with jitter), probe each,
   run the initial probe pass over active/eager tunnels, then start the periodic active
   prober. `TunnelManager::wait_for_warm_up()` observes a completion signal (idempotent,
   safe for concurrent waiters) without taking the task handle; `cancel_warm_up()` /
   `stop()` abort and await the task. The Android `Engine::start()` awaits
   `wait_for_warm_up()` to keep its old postcondition (and because VPN has no on-demand
   activation for TUN route misses).

Listeners are reachable immediately after step 3; a proxy request arriving before warm-up
finishes activates its tunnel on demand (serialized by the per-tunnel activation lock).
Measured time to listeners bound / `start()` returning: 199 real wgcf-style configs
≈ **0.12 s**, 1000 mock configs ≈ **0.41 s**, 100 eager tunnels ≈ **0.08 s**. The
background warm-up/probe tail still takes roughly the old startup duration
(~8 s lazy, longer with many eager tunnels) but no longer blocks listener binding.
The Android VPN engine has no on-demand route activation, which is why its `Engine::start`
keeps waiting for warm-up.

---

## 2. CPU & Memory Optimizations

### 2.1 Event-Driven `smoltcp` Reactor (`src/netstack/stack.rs`)
- When `smoltcp` reports no pending work, the reactor clamps its sleep up to 500 ms and wakes
  immediately on `Notify` signals from proxy stream/datagram operations, incoming bridge
  packets, or shutdown.
- Idle tunnels consume effectively no CPU (measured: 1000 lazy tunnels with 2000 idle
  dedicated listeners ≈ 0.2 % of one core; 100 eager active tunnels idle ≈ 0.55 %).

### 2.2 `VirtualTunBridge` Buffer Reuse (`src/netstack/bridge.rs`)
- Outbound packets draw from a per-bridge lazy `PacketBufPool` (capacity 16 x 4 KiB =
  64 KiB maximum retained): buffers are allocated on first use instead of pre-faulted at
  tunnel boot, so an active tunnel that carries no packets pays nothing. Buffers return to
  the pool when dropped.
- Inbound packets arrive as `Packet<Ip>` and are consumed zero-copy by smoltcp.
- `BridgeIpRecv::recv` reuses one batch `Vec` across calls (no per-call 16-slot allocation)
  and drains up to `MAX_DRAIN_BATCH_SIZE` (16) packets on the tx path.
- SYN retransmit instrumentation keeps a bounded map (at most `MAX_REMEMBERED_SYNS = 4096`
  entries); when full it clears the generation instead of paying an O(n) scan per SYN.
- Measured throughput in `benches/performance.rs`: ~2.1–2.3 M packets/s (101–107 MB/s) for
  the bridge path; see also `tests/throughput_e2e_wg.rs` for end-to-end A/B runs.

### 2.3 Vendored gotatun fork (`vendor/gotatun`)
- `vendor/gotatun` is a local fork of `pkok1099/gotatun` at rev `fe45d60` (MPL-2.0),
  referenced by direct path dependencies in `Cargo.toml` (no `[patch]` table, so
  external crate consumers resolve the same fork). Only the three crates `gotatun`,
  `gotatun-crypto`, `gotatun-packet` are vendored.
- Local changes (full diff in `docs/gotatun-fork.patch`):
  - `DeviceBuilder::unbuffered_ip_pair(bool)` (default `false`) hands the configured
    `IpSend`/`IpRecv` directly to `handle_incoming` / `handle_outgoing` via
    `DirectIpSend`/`DirectIpRecv` (owned mutex guards, 5 s acquisition timeout) instead of
    wrapping them in `tun::buffer::channel` (2 fewer tasks + channel hops per proxy
    tunnel; VPN mode keeps the buffered path). Both send paths release the device/peer
    locks before awaiting I/O so backpressure cannot deadlock the bridge's TX-full gate.
  - Linux GRO receive slab: `MAX_PACKET_COUNT` is 100 for `sendmmsg`; receive batches use
    `MAX_RECV_MESSAGES = 16` (16 x 256 KiB = **4 MiB per active device connection**,
    allocated zeroed once). The slab lives in a per-device `RecvBufSlot` and is returned
    by the receive task on exit/abort, so suspend/resume reuses it instead of allocating
    25 MiB (or 4 MiB) per resume; `MSG_TRUNC` and control-message errors drop the affected
    datagram/message instead of panicking. TLS/QUIC-style receive buffers are safe initialized `BytesMut`.
  - `Device::resume` brings up a connection even when `suspended` is false but
    `connection` is `None` (a previously cancelled resume), so a lazy tunnel cannot end
    up Active with no connection.
- Active-device RSS (idle) dropped from ~87 KiB to ~73 KiB per tunnel in
  `examples/memprobe.rs`; daemon RSS for 100 eager tunnels 16.4 → 15.8 MiB. The 4 MiB
  GRO slab is virtual/lazy: pages are only faulted as UDP datagrams arrive; it is not
  included in the idle-RSS figures above and remains the largest virtual allocation per
  active tunnel (4 GiB virtual at 1000 active tunnels).
- The kernel UDP socket buffers are requested at 1 MiB RX / 512 KiB TX (Linux doubles the
  request up to `rmem_max`/`wmem_max`; stock hosts clamp both old and new values to the
  same ~416 KiB, tuned hosts no longer request 6 MiB of socket memory per active tunnel).

### 2.4 In-Tunnel DNS & Cache (`src/netstack/dns.rs`, `src/netstack/stack.rs`)
- Lock-free LRU timestamps (`AtomicU64`) avoid an ABBA lock inversion between `entries.read()`
  and `last_accessed`.
- In-tunnel DNS queries use `udp_bind_with_size` with 4 KiB RX + 4 KiB TX buffers (8 KiB
  total) instead of the 128 KiB default.
- A shared front cache (`DnsLruCache`, 2048 entries) is keyed by upstream scope (DoH
  provider, plain server list, or host namespace) + domain + mode/type. The rendered
  upstream scope string is cached in the resolver and refreshed on `set_dns_fallback`, so
  a cache lookup builds its key with a single `String` allocation.
- Compression-pointer jumps are bounds-checked before dereferencing.

### 2.5 HTTP & SOCKS5 Proxy Hot Paths (`src/proxy/{http,socks5,mod,replay}.rs`)
- **Chunked HTTP header reader** reads headers in 1024-byte chunks while preserving
  leftover body bytes.
- **Relay read buffers**: fixed `RELAY_BUF_SIZE = 16 KiB` per direction (was 64 KiB),
  allocated with `vec![0u8; 16 KiB]` per session direction (32 KiB total instead of
  128 KiB; all 16 KiB pages are zeroed at allocation). The secondary-leg buffer in the
  silence-replay reader is allocated lazily and only when a secondary leg actually arrives.
- **No retry context for `ById` selectors**: `TunnelSelector::ById` (used by dedicated
  ports and `<id>` usernames) has no second tunnel to re-dial, so the SOCKS5/HTTP handlers
  skip building `ZeroResponseRetry`; the up-to-64 KiB `RetryPrefix` capture and its
  per-chunk lock/copy are not paid for dedicated-port sessions. Pool selectors keep the
  retry and silence-replay behaviour.
- **Keep-alive handling**: strips hop-by-hop `Connection` headers on forwarded HTTP
  requests, injects `Connection: close\r\n\r\n`.
- **IPv6 authority parsing**: bracketed IPv6 literals with and without explicit ports.
- **SOCKS5 UDP relay**: stack slice encoders and buffer reuse instead of per-datagram heap
  allocations.

### 2.6 Routing, Control Plane & Metrics (`src/core/*`, `src/api/*`)
- `MultiTenantRouter` stores allowed tunnel lists as `Option<Arc<[String]>>` with O(1)
  indexed lookups.
- `/status` computes its totals with `TunnelRegistry::aggregate_stats()` — one pass over
  entries, no per-tunnel `TunnelSummary` (id/endpoint) allocations. Measured on 1000
  tunnels over the Unix socket: median **0.44 ms** (was 0.75 ms with summaries).
- `/metrics` escapes Prometheus labels directly into the output buffer (no per-tunnel,
  per-family `String` allocations).
- `reload()` runs the config-directory scan/parse in `spawn_blocking` so loading hundreds
  of `.conf` files does not block async workers.
- `enforce_max_active_tunnels` counts Active+Activating entries without cloning a
  `Vec<Arc<...>>` of all entries under the eviction lock.
- `TunnelManager::start_inner` warm-up/probe is a background task (`wait_for_warm_up`
  available for callers that need the warm pool).

### 2.7 Memory footprint (measured on this tree)
| State | Measurement |
|---|---|
| 1000 lazy tunnels, shared listener only | ~10.9 MiB daemon RSS (baseline before rounds: ~9.7 MiB shared-only, ~12.4–13.0 MiB with dedicated listeners) |
| 1000 lazy tunnels, `-d` default dedicated listeners (2000 sockets) | ~11.6 MiB RSS, 2010 fds, ~0.41 s to start (warm-up continues in background) |
| 199 real configs, `-d` dedicated listeners | ~8.2 MiB RSS, 408 fds, ~0.12 s to start |
| 100 eager tunnels (mock endpoints) | ~15.8 MiB RSS; marginal ≈ 85 KiB/tunnel (was ~158 KiB before round 1) |
| Device active alone (`examples/memprobe device 100`) | ~73 KiB/tunnel including bridge (was ~87), excluding the 4 MiB virtual GRO slab |
| Packet pool / bridge / device suspended probes | `examples/memprobe.rs` modes `bridge`, `device`, `device_suspended`, `device_unbuffered*`, `stack` |
| Per streaming connection (full-duplex e2e) | ~352 KiB standing buffers (TCP RX 256 + TX 64 + relay 2x16) plus per-session overhead; older fully-touched runs measured ~450–520 KiB. Both TCP directions are zeroed at allocation, so idle connections also commit ~320 KiB once the allocator reuses heap chunks (page-lazy only on the first mmap-backed allocation) |
| Per active tunnel, GRO slab | 4 MiB virtual (16 x 256 KiB zeroed once, pages faulted by traffic, reused across suspend/resume) |

Bridge packet pools and the secondary replay buffer are lazy; relay buffers are fixed 16 KiB
per direction and zeroed on allocation. The largest per-connection resident items are the
TCP RX/TX socket buffers (320 KiB), which are allocated per outbound virtual socket.

---

## 3. Lifecycle, Concurrency & Security Hardening

| Area | File | Hardening Detail |
| :--- | :--- | :--- |
| **Listener connection budget** | `src/core/listener.rs` | Global (4096) and per-listener (4096) permits are acquired **after** `accept()`, so idle listeners never park permits; per-source-IP cap 256 (`PerIpConnTracker`). Regression test: `core::tests::test_idle_listener_does_not_hold_global_permit`. |
| **Listener resilience** | `src/core/listener.rs` | Client tasks tracked via `JoinSet` (reaped each loop, aborted after drain); transient `accept()` errors (`EMFILE`, `ENFILE`, `ECONNABORTED`, `EINTR`) warn and back off 50 ms. |
| **Connection Guard (UDP)** | `src/core/lifecycle.rs` | `GuardedUdpSocket` holds `Arc<TunnelConnGuard>` for UDP session lifetime so active UDP traffic does not trigger idle suspend. |
| **Boot failure cleanup** | `src/core/lifecycle.rs` | On boot failure calls `device.suspend().await` and reverts state `Activating → Dormant`. |
| **Reactor teardown** | `src/core/lifecycle.rs`, `src/netstack/stack.rs` | `close_tunnel` shuts down reactor tasks and channels on suspend/stop; stream/datagram poll paths check handle liveness before `get_mut::<T>()`. |
| **Atomic counter safety** | `src/core/registry.rs` | `dec_conns()` uses a `compare_exchange_weak` loop to avoid `usize::MAX` underflow. |
| **Admin body limit** | `src/api/server.rs` | `MAX_ADMIN_BODY_SIZE` 64 KiB body, 128 KiB total buffer; oversized `Content-Length` → `413`. |
| **Hot-reload diffing** | `src/core/mod.rs` | `reload_with_tunnels` compares full `TunnelConfig` structs; config directory scan runs in `spawn_blocking`; reload serialized under `config_apply_lock`. |
| **CLI validation** | `src/cli/commands.rs` | All config loading goes through `MainConfig::from_toml_str` / partial dir loader so schema and semantic checks run consistently. |
| **SYN instrumentation bound** | `src/netstack/bridge.rs` | Bounded SYN map (`MAX_REMEMBERED_SYNS`) with generation reset; regression test `netstack::tests::test_bridge_syn_map_stays_bounded_above_cap`. |
| **DNS cache scope** | `src/netstack/dns.rs` | Upstream server list and pre-rendered cache-key scope live under one `RwLock` (`DnsUpstreams`); each lookup snapshots both atomically (no old-scope/new-server TOCTOU). Unit tests cover key format, scope tracking and configured-DNS ignoring fallback updates. |

Known limits:
- Per-connection TCP RX (256 KiB) and TX (64 KiB) buffers are allocated per outbound
  virtual socket; reducing RX to 128 KiB halves the advertised max window
  (window scale 2 → 1), so it was left unchanged. A low-memory profile would be an opt-in
  knob with WAN A/B validation.
- SOCKS5 `UDP ASSOCIATE` allocates three 64 KiB relay buffers and a virtual UDP socket with
  64 KiB RX/TX rings; left unchanged because reducing UDP receive buffers can silently
  truncate large datagrams.
- smoltcp demux/egress/timer scans are linear in the number of sockets per tunnel; a
  4-tuple index would require an upstream/fork change and was not attempted.
- The vendored gotatun fork must be synced with upstream updates; all local changes are
  documented in `docs/gotatun-fork.patch`. The vendored workspace is excluded from the root
  CI; run its tests/lint separately when changing it.
- VPN mode has no on-demand tunnel activation on TUN route misses; `Engine::start()`
  awaits warm-up to preserve the old postcondition,

---

## 4. Verification & Benchmarks

> This section is for developers working from the repository — it runs `cargo` commands
> against the source tree. If you installed wpmulti as a prebuilt binary there is no source
> tree to check; the rest of this document still describes how the binary works.

```bash
# Formatting and lint (must pass with 0 warnings)
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings

# Unit, integration, adversarial and E2E tests (excludes the custom-harness bench)
cargo nextest run --locked --offline --lib --bins --tests --no-fail-fast

# Android/UniFFI workspace member (separate default-member workspace)
cargo test --locked --offline -p wpmulti-uniffi

# Micro-benchmarks (benches/performance.rs, custom harness — not via nextest)
cargo bench

# End-to-end WireGuard throughput / RSS harness (annotated #[ignore])
cargo test --release --test throughput_e2e_wg --no-run
target/release/.../throughput_e2e_wg-* --ignored --nocapture   # path printed by the build

# Memory attribution probes (examples/memprobe.rs)
cargo run --release --example memprobe -- bridge 1000
cargo run --release --example memprobe -- device 100
cargo run --release --example memprobe -- device_unbuffered 100
cargo run --release --example memprobe -- stack 100
```

Scripts in `scripts/` wrap the A/B benchmark flow; `scripts/soak/soak.py` +
`soak.toml.example` reproduce the 60-minute real-WARP soak (1 request/s, shared
and dedicated listeners, reload, suspend/resume cycles). `docs/perf-optimization-2026-12-16.md`
records the measurements, method, trade-offs, review findings and soak results.
