# Tindak lanjut dari audit run-2 (issue bodies)

Berkas ini berisi teks siap-tempel untuk issue GitHub. Tidak ada yang dibuat otomatis: `gh` tidak dipanggil, dan pembuatan issue butuh keputusanmu soal repo/milestone.

---

## Issue 1 — DoH tidak punya transport di mode VPN (Android)

**Title:** `uniffi: DoH has no usable transport in VPN mode (queries silently fall back to plaintext)`

**Labels:** `security`, `android`, `dns`

**Body:**

`Engine::set_doh_enabled(true)` can never serve a DoH query in VPN mode, so enabling DoH produced the exact leak it is meant to prevent.

- `ActiveTunnel::tcp_connect` returns `no_netstack_error()` whenever the tunnel has no userspace netstack (`src/core/registry.rs:398-400`).
- Every Android tunnel is built with `netstack: None` (`src/core/lifecycle.rs`, VPN boot path), so `ManagerTcpConnector::connect` always fails.
- `DohClient::resolve` maps that failure to `DnsResolveOutcome::Unavailable`, and the TUN dispatcher forwards `Unavailable` as plain UDP DNS inside the tunnel (`src/netstack/tun.rs:1047-1050`).
- Net effect: with DoH "enabled", every A/AAAA query name is exposed to the tunnel's DNS path, and no error reaches the caller (`set_doh_enabled` returns `()`).

**Current mitigation (this repo, audit run-2):** `DOH_SUPPORTED_IN_VPN_MODE = false` in `crates/wpmulti-uniffi/src/lib.rs`; `set_doh_enabled(true)` logs a warning and stays disabled. The export and its signature are unchanged so existing Kotlin bindings keep loading.

**Work required to support DoH on Android:** a TCP path to the DoH endpoint that runs through the tunnel's userspace data plane instead of `ProxyTunnelTarget::tcp_connect`'s netstack requirement — i.e. either give VPN-mode tunnels a minimal netstack for outbound TCP, or implement the DoH exchange over the TUN flow (SYN/ACK/data) with the existing `FlowTable` machinery.

**Acceptance:** an engine with a VPN-mode tunnel and `set_doh_enabled(true)` resolves an A query over TLS, and a TLS failure drops the query instead of forwarding plaintext.

---

## Issue 2 — Listener start/retry: three reload paths still gate on `is_started()`

**Title:** `core: reload paths skip listener work after a failed listener start`

**Labels:** `known-gap`, `core`

**Body:**

Accepted as a known gap in audit run-2. After a failed `start_all`, `ListenerSupervisor::needs_start()` is true and `is_started()` is false; the reconcile path retries correctly, but three reload paths still test only `is_started()` and therefore skip listener work until a restart:

- `src/core/mod.rs:1094` — removing a deleted tunnel does not stop that tunnel's dedicated listener.
- `src/core/mod.rs:1126` — a newly added tunnel does not get its dedicated listener.
- `src/core/mod.rs:1146` — an eager tunnel added during reload is not activated.

Related, also unverified: the `needs_start` flag in VPN/Android mode (`start_without_listeners`) is reasoned unreachable but was never executed in this environment (no sandbox; UDP blocked).

**Risk:** availability only. Newly added tunnels keep working through shared listeners; they just do not get their dedicated port until the daemon restarts.

**Acceptance:** with the supervisor in the failed-start state, a reload that adds a tunnel with `per_tunnel.enabled = true` binds that tunnel's dedicated listener without a restart, and the three call sites consult `needs_start()` too.

---

## Issue 3 — Audit coverage: `src/tui` and the generated Kotlin binding

**Title:** `audit: cover src/tui and the generated UniFFI Kotlin binding (run-3)`

**Labels:** `audit`, `follow-up`

**Body:**

Run-2 was a `quick` profile run and recorded two surfaces as `out_of_scope` (`run-2/coverage-ledger.json`):

- `src/tui/` — the interactive config editor (`config_editor.rs` scope table, `app.rs` save path) and the TUI's Admin client. A known concern already surfaced in run-2 hardening notes: `src/tui/app.rs:877-908` writes `wpmulti.toml` a second time after its own `POST /config`, outside `config_apply_lock`, so a concurrent admin write can be rolled back on disk.
- `crates/wpmulti-uniffi/generated/**` — 3 528 lines of generated Kotlin; 56 of the 60 SonarCloud issues live here, and the file is overwritten by `uniffi-bindgen`, so it is excluded from Sonar analysis rather than edited.

**Sequencing:** run this after Issue 1 (DoH) is closed, so the audit does not have to re-trace a path that is about to change.

**Suggested shape:** `standard` profile, scope `src/tui` + the UniFFI Kotlin/Rust boundary, with the `DESKTOP-MOBILE-AND-LOCAL-IPC.md` and `DATA-ISOLATION-AND-LIFECYCLE.md` companions.
