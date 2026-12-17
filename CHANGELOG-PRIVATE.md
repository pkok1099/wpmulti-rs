# Private changelog (agent notes, not release notes)

## 2026-12-16 — Front DNS shared cache (branch `dns-front-cache`, local only)

Operator decision: DNS cache moves in front of tunnel selection /
gotatun so answers are reusable across tunnels; DoQ explicitly not
needed. This deliberately reverses the audit run-3 #4 per-tunnel
cache separation (shared-cache timing oracle). Mitigation kept:
entries are keyed by upstream scope (DoH provider, plain DNS server
address, or the proxy resolver's upstream server list) + domain +
type/mode, never by tunnel identity, so split-horizon answers from
different upstreams do not mix. The timing-oracle exposure is
accepted for this single-user engine. Do not re-separate the caches
per tunnel without the operator reversing this decision.

What changed:

- One `DnsLruCache` (2048) owned by `LifecycleController` for the
  manager's lifetime, injected into every tunnel boot's proxy
  resolver, the TUN endpoint, and the DoH client. It survives tunnel
  reconnect/boot, TUN attach/detach, and DoH client recreation.
- TUN dispatcher answers A/AAAA from the front cache locally. DoH
  miss resolves via Cloudflare through a selected tunnel as before
  and stores with the upstream TTL honored exactly (no 60 s floor);
  empty answers are negative-cached for 30 s. Plain-DNS miss is
  routed through a tunnel as before and the snooped answer is
  learned into the front cache under `plain:<server>` scope.
- DoH resolution is singleflighted per front-cache key. TLS failure
  still fails closed; transient failure still falls back to plain.
- Partial sharing, precisely: proxy resolver entries (combined
  A+AAAA under mode+upstream-scope keys) and TUN/DoH entries
  (per-qtype under `front|<scope>|<qtype>|<domain>` keys) share one
  cache instance and capacity, and proxy tunnels share with each
  other, but a proxy-learned entry is not served to a TUN query or
  vice versa because the key semantics differ. Unifying those keys
  is future work, not done here.
- Concurrent identical plain-DNS misses are still each forwarded
  (only DoH and proxy resolution coalesce); the first snooped
  answer fills the front cache for subsequent queries.

Not device-proven. No Kotlin API change. No DoQ / QUIC dependency.

## 2026-12-16 — Round 2 performance (startup, gotatun fork, control plane)

Continuation of the overhead/RAM optimisation. Operator: "lanjutkan optimasi".

- Startup no longer waits for remote handshakes: `TunnelManager::start_inner`
  now binds listeners first (and starts the prober), then spawns the warm-pool
  complement + initial eager probe as a background task (`run_warm_up`).
  `TunnelManager::wait_for_warm_up()` lets tests/engines await it; `stop()` and
  `stop_background_tasks_sync()` abort it. Measured startup: 199 real wgcf
  configs 7.1 s -> 0.12 s; 1000 mock configs ~7.6 s -> 0.41 s; 100 eager
  tunnels 35.1 s -> 0.08 s. A request arriving before warm-up activates its
  tunnel on demand (serialized by the per-tunnel activation lock).
- Vendored fork of pkok1099/gotatun at fe45d60 under `vendor/gotatun`
  (originally via `[patch]` in Cargo.toml, later switched to direct path
  dependencies; patch is now `docs/gotatun-fork.patch`). Adds
  `DeviceBuilder::unbuffered_ip_pair(true)` (default false): the device takes
  its IpSend/IpRecv directly (owned mutex guards) instead of going through
  `tun::buffer::channel`, removing 2 tasks + 2 channel hops per tunnel. Only
  the proxy path (`boot_tunnel`) opts in; VPN mode stays buffered. Measured
  active-device RSS 87 -> 73 KiB/tunnel; daemon 100 eager 16.4 -> 15.8 MiB.
- `ById` selectors (the default dedicated-port mode) no longer build the
  zero-response-retry/silence-replay context: no second tunnel can ever be
  re-dialed, so the 64 KiB RetryPrefix capture + per-chunk lock/copy was pure
  overhead.
- DNS: `cache_key` scope string is pre-rendered once (and refreshed on
  `set_dns_fallback`) instead of cloning/sorting/joining servers per lookup.
- `/status` uses `TunnelRegistry::aggregate_stats()` (one pass, no
  TunnelSummary allocation; 0.75 -> 0.44 ms median at 1000 tunnels).
  `/metrics` escapes labels into the output buffer (no 12xN Strings per
  scrape). `reload()` scans the config directory in `spawn_blocking`.
  `enforce_max_active_tunnels` counts without cloning all_entries().
- Round-1 items kept: lazy bridge packet pool, listener permits acquired after
  accept (capacity bug fix), lazy secondary relay buffer, bounded SYN map,
  reused recv batch, lower UDP socket buffer request, UDP source-IP cap.

Verification (all after final edit): `cargo fmt --check` OK; `cargo clippy
--locked --offline --all-targets -- -D warnings` 0 warnings; `cargo nextest run
--locked --offline --lib --bins --tests --no-fail-fast` 630 passed, 0 failed,
1 skipped. E2E mock throughput unchanged within noise (round1 -> round2 median
1 conn 168 -> 164 Mbps, 4 conn 274 -> 272 Mbps). Real WARP 3x50 MB: 20.6-26.7
MB/s, daemon CPU 0.66-0.70 core. docs/perf-optimization-2026-12-16.md updated
(Ronde 2 sections 0b and 6d).

## 2026-12-16 — Round 3 candidate evaluation (relay buffer; timer reverted)

- Evaluated remaining candidates one by one (details in
  docs/perf-optimization-2026-12-16.md §6e):
  - gotatun timer poll 250 ms: measured idle CPU for 100 active eager tunnels
    = 11 ticks/20 s (0.55% of one core). A 1 s poll prototype only reached 8
    ticks/20 s and delays WireGuard timers by up to 0.75 s -> reverted, upstream
    250 ms kept.
  - relay read buffers: RELAY_BUF_SIZE 64 KiB -> 16 KiB per direction
    (src/proxy/mod.rs). Committed relay bytes for a fully streaming connection
    drop 128 -> 32 KiB (~96 KiB saved, ~48 KiB on pure downloads). E2E A/B
    1 conn median 149 -> 152 Mbps (5 reps), 4 conn 274 -> 280 Mbps (3 reps),
    CPU within noise. Kept.
  - /tunnels at 1000 tunnels: 318 KB, median 2.2 ms (~0.44% core at 2 Hz) ->
    not changed.
  - UDP ASSOCIATE buffers (~320 KiB/session) and TCP RX 256 KiB/socket
    (window-scale tradeoff) left unchanged; smoltcp linear socket scan needs
    an upstream 4-tuple index.
- Verification after final edit: fmt OK; clippy --locked --offline --all-targets
  -D warnings 0 warnings; nextest 630 passed, 1 skipped; uniffi 19 passed.

## 2026-12-16/17 — Production soak, 13-role diff review and fixes

- Documentation pass first: README, docs/architecture-and-performance.md,
  docs/configuration.md, docs/proxy-and-api.md, wpmulti.toml.example,
  THIRD_PARTY_NOTICES.md and docs/perf-optimization-2026-12-16.md rewritten to
  match code (startup order, /status fields, `untested` health state, eager
  cap, admin example keys, gotatun fork changes).
- Smoke soak exposed a 25.6 MiB RSS jump per lazy tunnel resume: gotatun's
  Linux GRO receive slab (100 x 256 KiB = 25 MiB) was zero-allocated on every
  Connection::set_up. Fixed in the vendor fork: receive batch split from send
  batch (`MAX_RECV_MESSAGES = 16`, send stays 100), slab is a **safe zeroed**
  16 x 256 KiB = 4 MiB virtual per active device, stored in
  `DeviceState::buffered_udp_recv_buf` (`RecvBufSlot`) and reused across
  suspend/resume. No unsafe set_len. MSG_TRUNC/cmsg errors drop the datagram.
- 13 read-only sub-agent reviewers (security, async, netstack, memory,
  lifecycle, API, QA, build/licensing, perf, red-team, maintainer, docs,
  Android) reviewed the full diff. Fixes applied for their high findings:
  - gotatun `handle_incoming` now drops the device read lock and peer mutex
    before `tun_tx.send().await` / `udp_tx.send_to().await` (backpressure
    deadlock with unbuffered_ip_pair + bridge TX-full gate);
  - unbuffered TUN handle locks now have a 5 s timeout; `Device::resume`
    recovers when `suspended=false` but `connection=None`;
  - warm-up completion is a `watch::Sender<bool>`; `wait_for_warm_up()` no
    longer takes the JoinHandle; `cancel_warm_up()` abort+awaits and is called
    by `stop_with_drain_timeout` and CLI `graceful_shutdown`; prober starts at
    the end of `run_warm_up`; `start_inner` cancels an old handle;
  - Android `Engine::start()` awaits warm-up (keeps old contract; VPN has no
    on-demand route activation); `attach_tun` installs endpoint before
    `vpn_mode`;
  - listener permits/IP slot are taken non-blockingly after accept (over-cap
    accepted sockets are closed immediately, never parked outside caps);
  - DNS upstream server list + rendered scope moved into one
    `RwLock<DnsUpstreams>` and snapshotted atomically per lookup;
  - gotatun crates are direct path dependencies (`vendor/gotatun/...`), not
    `[patch]`, so external crate consumers resolve the fork; vendor README and
    complete `docs/gotatun-fork.patch` added; THIRD_PARTY_NOTICES corrected.
- New regression tests: background start returns before warm-up / stop
  cancels it; concurrent `wait_for_warm_up` callers; configured DNS ignores
  fallback updates.
- Verified: fmt OK, clippy --all-targets -D warnings 0, nextest 633 passed /
  1 skipped, uniffi 19 passed, release build OK. Single-tunnel suspend/resume
  cycle test: 5/5 cycles `warp=on`, state Suspended after idle, RSS 7.6->8.6
  MiB (no 25 MiB jump).
- Final 60-minute production soak (2026-12-17 01:25-02:25 CST, final release
  binary, single real WARP tunnel, scripts/soak/soak.py): 3404/3405 main-loop
  requests OK (99.97%; one origin reset), HTTP dedicated 56/56, shared
  anon/named SOCKS5 and shared HTTP 56/56 each, 11/11 1 MiB downloads, 5/5
  suspend/resume cycles, 2/2 hot reloads OK, RSS 8724-10180 KiB, 15-16 fds,
  healthy throughout, 20 WARN (all CONNECT post-grant resets), 0 ERROR.
  Soak uses one tunnel because the operator's 40/199 configs are identical
  clones sharing one WireGuard key and fight over the WARP endpoint when
  several are active/probed at once.

## 2026-12-17 — UDP ASSOCIATE via real WARP + push to GitHub

- Verified SOCKS5 UDP ASSOCIATE end-to-end through the real `wgcf-001` WARP
  tunnel: DNS queries sent through the UDP relay to 1.1.1.1:53, 8.8.8.8:53
  and 1.0.0.1:53 all returned valid answers (3/3, rcode=0). Previously UDP
  ASSOCIATE was only covered by mock/unit tests.
- Pushed branch `perf/overhead-memory-optimization-2026-12-17` to
  github.com:pkok1099/wpmulti-rs with author pkok1099 <onlasdan@duck.com>;
  branch is based on origin/main (6c26b04) with commits for the local snapshot
  sync and the optimizations. main untouched.

## 2026-12-18 — Security audit run-1 remediation (all 10 high findings + related mediums)

Audit report: `/root/security-audit-skill/wpmulti-rs/run-1/FINAL-REPORT.md`
(commit `08a02f2`). Fixed:

- **#1 override revocation**: `POST /config` now replaces the
  `per_tunnel.overrides` map as a whole (like arrays), so removing an entry
  revokes its password in live config and on disk; omitted secret fields in a
  replaced listener/override object keep the previous value while explicit
  `null`/empty clears it (#11).
- **#2 stale listener credentials**: shared listeners restart when
  `per_tunnel.overrides` changes (`reconcile_listeners_after_apply`).
- **#3 reload orphan**: `reload_existing_tunnel` always suspends and closes the
  old `ActiveTunnel` on a changed tunnel config, even with active connections;
  no old UDP/TCP session survives rotation/deletion.
- **#4 pool restriction**: warm-list P2C candidate must be in `allowed_tunnels`.
- **#5/#6/#7/#37/#41**: failed-auth limiter state is scoped per credential
  (`user:<username>`) and per resolved tunnel (`tunnel:<id>`); success clears
  only its own scope. Global `is_blocked(ip)` still blocks when any scope is
  blocked. The tracked-scope map is capped and evicted (#38).
- **#8/#33/#36/#44**: destination-controlled silence/close (hedge-loser
  observer, zero-response proxy sessions, retry) no longer charges shared
  tunnel health/EWMA/blackhole breaker; metrics and logs are still emitted.
- **#9**: release workflow has a `source-gate` job requiring the tag commit to
  be an ancestor of `origin/main` and to have a successful `ci.yml` run before
  publication; top-level `permissions: contents: read` and
  `persist-credentials: false` on build checkouts (#46).
- **#10/#25**: IPv4-compatible IPv6 (`::a.b.c.d`, `::/96`) destinations follow
  the IPv4 forbidden policy; loopback guard rejects embedded IPv4 loopback.
- **#12/#48**: Admin Unix socket is bound in a fresh 0700 staging directory,
  chmodded 0600 there, then renamed into place (no world-accessible window).
- **#13/#14**: discovered config (CWD and XDG/HOME) is opened with `O_NONBLOCK`,
  checked with `fstat` for regular file/size <= 1 MiB, owner-checked, and read
  from the same fd with a bounded read.
- Added regression tests for override removal/null clearing, scoped auth
  limiter, IPv4-compatible IPv6 filtering, and updated P2C/hedge tests for the
  new semantics.

Not changed in this pass: remaining medium/low findings (e.g. per-tunnel DNS
front-cache sharing — explicitly reversed by the operator earlier and kept;
DoH plaintext fallback paths; chunked-body limits; UDP destination tracking
cap; TUN/VPN lifecycle items; low-severity races). They remain tracked in the
audit report.

## 2026-12-18 — Security audit run-1 remediation, batch 2 (medium findings)

Continuation of the run-1 fixes; addresses the remaining medium findings that
can be fixed in-tree:

- **#15**: tunnel `.conf` loading verifies file ownership (root or process UID)
  before parsing; attacker-owned configs are refused.
- **#17**: VPN data-plane traffic now stamps per-tunnel activity; idle
  suspension and max-active eviction consider it, so active VPN flows are not
  suspended as idle.
- **#18/#19**: in-tunnel DNS success no longer records a fake WireGuard
  handshake (a cache hit crosses no packet); handshake evidence comes from real
  dials/probes only.
- **#20**: `TunnelManager::is_tunnel_usable` uses the read-only health check
  (`can_route`), so a TUN route usability probe cannot claim an unresolvable
  HalfOpen trial slot.
- **#21**: a non-ById selector that draws a password-incompatible tunnel now
  fails over to the next matching candidate instead of failing the request;
  each rejected guess is still charged to the failed-auth limiter (a warm-list
  entry can no longer pin another client off the pool).
- **#22/#23/#24**: DoH caches authenticated NXDOMAIN/NODATA as negative answers
  (no plaintext fallback), filters forbidden destinations before caching or
  answering, honors `Connection: close`, and treats clean EOF on response
  headers as a dead connection (reconnect once) instead of a downgrade.
- **#26/#63**: flow pins are dropped on tunnel suspend/resume/detach and on
  endpoint shutdown, so stale route/NAT mappings cannot survive reload or TUN
  reattach.
- **#27/#28/#29**: snoop learned attribution is keyed by (IP, domain) so
  another domain resolving to the same IP cannot overwrite a rule-matching
  attribution; local DNS answers (front-cache hits, DoH) now learn
  attribution too; the most specific matching operator rule applies.
- **#30/#31/#32**: chunked line reading enforces its cap before growing the
  buffer (fill_buf-based), chunk framing/extensions/trailers count against the
  aggregate forward limit, and forward sessions have an absolute wall-clock
  deadline (1 h) besides per-step idle timeouts.
- **#34/#42**: peer-less `handle_http` / `handle_socks5` wrappers are now
  `#[cfg(test)]` crate-private; public callers must use
  `handle_http_with_peer` / `handle_socks5_with_addrs` with an explicit peer
  IP (integration tests updated).
- **#39**: `PoolRouter::select_tunnel` enforces per-tunnel override passwords
  at selection time.
- **#43**: per-session UDP destination and DNS TXID tracking is now bounded
  (FIFO eviction at 256 entries each).
- **#47/#51/#53**: one shared `LocalTcpStack` per `TunEndpoint` is reused across
  DoH client reinstalls (no `AlreadyExists` plaintext downgrade); DoH answer
  semaphore exhaustion now drops queries (fail closed) instead of forwarding
  plaintext; `Engine::stop`/`rollback_attach` clear the DoH client so the TUN
  fd is released.
- **#49**: `ListenerSupervisor::start_shared_listener` and
  `start_shared_listener_with_health` now take `&PerTunnelSettings` and derive
  per-tunnel override passwords like the daemon path (breaking public helper
  signature).
- **#50**: DNS singleflight inflight cells are removed by a Drop guard on
  completion or cancellation; `clear()` also clears inflight cells.
- **#52**: peer IP is propagated into hedge (`LegRace`) and replay
  (`connect_direct`/`ReplayDialCtx`) selection, so rejected per-tunnel
  passwords there are charged to the failed-auth limiter.

New tests: DoH request test updated for `(body, close)`; UDP ASSOCIATE
saturation test now expects fail-closed; new tests for snoop multi-domain
attribution, FlowTable tunnel purge, bounded UDP expected sets, PoolRouter
override enforcement, etc. `src/lib.rs` tests pass.

Remaining after batch 2: #16 shared front DNS cache across tunnels (deliberate
operator reversal, unchanged), #35 one client can fill the process-wide helper
connection budget (daemon listeners already have per-source caps), #40
limiter is per-source-IP (rotating source addresses can still probe a shared
password), #45 concurrent auth attempts can pass the check before failures are
recorded, plus the low-severity items #54-#72 not all addressed.

## 2026-12-18 — Security audit run-1 remediation, batch 3 (parallel worktrees, remaining mediums + lows)

Parallel work in five git worktrees (each agent committed; integrated here):

- **#35**: public SOCKS5/HTTP helper listeners now enforce a per-source-IP
  connection cap (256) before taking the global permit; daemon listeners
  already had the cap.
- **#54**: phone defaults clamp `health_check.probe_attempts` to 1..=3.
- **#55**: already fixed by the shared per-endpoint DoH `LocalTcpStack`.
- **#56**: skipped/broken tunnel-config warnings escape control characters
  before writing to stderr.
- **#57/#58/#59/#62/#70**: HalfOpen trial slots: prober claims/releases via
  `try_claim_probe`/`ProbeTrialRelease`; `TrialLease` ownership controls drop
  release; SOCKS5 UDP bind holds the trial until first datagram verdict;
  ById/dedicated selectors enforce health and trial gates; `TrialSlotGuard`
  releases on selection cancellation. Verified by new health/lifecycle/router
  tests.
- **#60/#61**: `close_tunnel` rechecks live connections under the activation
  lock; idle-close rechecks suspended state + no active conns; disable path
  rechecks after boot/resume and config apply handles `Activating` disabled
  tunnels.
- **#64**: DNS snoop validates a response (server, question, parse) before
  consuming the pending query; malformed/expired pending entries no longer
  suppress learning.
- **#65**: silence-replay budget has per-source-IP token/concurrency sub-caps
  and a fixed 5 s Racing phase cap; a failed per-session token claim spends no
  budget token.
- **#66**: SOCKS5 UDP association refreshes its idle deadline only for valid
  client datagrams / forwarded replies, not rejected packets.
- **#67**: config saves are atomic (sibling temp + fsync + rename) only; the
  unsafe in-place fallback was removed and saves fail closed when the parent
  directory is not writable.
- **#68/#69**: `start_inner` holds `config_apply_lock` across the config
  snapshot and listener bind so a racing POST /config cannot be skipped.
- **#71**: FlowTable refuses NAT reverse-index collisions and remove()
  deletes reverse entries only when they still map to the removed key.
- **#72**: TUI save no longer does a local read-modify-write; persistence is
  only through the daemon's locked POST /config.
- **#40/#45** integrator: `MultiTenantRouter::failed_auth_scope` maps
  users/passwords to server-derived scopes; selection-time verification
  reserves an attempt via `FailedAuthLimiter::reserve_attempt` and converts it
  to fail/succeed, so a burst of concurrent guesses or rotating source IPs
  cannot exceed the threshold (per-IP block on any scope still refuses at
  auth time).

Verification: `cargo fmt --check`, clippy all-targets `-D warnings` 0, nextest
667 tests (new tests from agents), uniffi 19, release build OK (run after
integration).

Remaining from the audit report: #16 shared front DNS cache across tunnels
(deliberate operator reversal from 2026-12-16; not changed). Low findings
#54-#72 are addressed except the explicit residual notes above (#61 narrow
disable/activation ordering race, #67 config dir must be writable, #72 TUI
persistence depends on daemon `config_path`, #35 helper per-IP cap 256 with a
shared `None` bucket for callers that omit a peer IP).
