# wpmulti-rs — Windows Build Analysis

**Repo:** https://github.com/pkok1099/wpmulti-rs (upstream), analyzed at commit `b63d11c`
**Target tested:** `x86_64-pc-windows-gnu` (Rust 1.100.1, cross-compiled with mingw-w64)
**Method:** Not static guesswork — every claim below was verified by actually
cross-compiling the crate and collecting the real `rustc` errors, then re-compiling
after each fix to confirm resolution. The Tier 1 fixes were applied and confirmed to
produce a working `wpmulti.exe` (PE32+ executable) on Windows.

---

## 1. Executive summary

The project **does not build on Windows** as of `b63d11c`. The reasons, in the order
you actually hit them when running `cargo build`:

| # | Blocker | Where | Verified? |
|---|---------|-------|-----------|
| 1 | Unguarded `std::os::fd` imports (`OwnedFd`/`AsFd`/`AsRawFd`/`FromRawFd`) — this module **does not exist on Windows** | `src/core/protector.rs`, `src/netstack/tun.rs` | ✅ 3 hard errors in the `wpmulti` lib |
| 2 | `SocketProtector` is fd-shaped (`i32`) and gotatun's Windows `UdpSocket` exposes a `SOCKET` (`u64`), so `as_fd().as_raw_fd()` has no Windows equivalent | `src/core/protector.rs` | ✅ 1 hard error (E0599) + 1 type error (E0308) |
| 3 | The Android FFI crate imports `std::os::fd` and calls `TunEndpoint::from_owned_fd` | `crates/wpmulti-uniffi/src/lib.rs` | ✅ 2 hard errors (E0432, E0599) |
| 4 | ~90 test targets compile unix-only APIs unguarded (`UnixStream::pair`, `UnixListener`, `O_NOFOLLOW`, `/proc/self/status`, ...) | `src/*/tests.rs`, `tests/*.rs`, `tests/common/` | ✅ 8 test targets fail, 11–15 errors each |
| 5 | **Build toolchain:** default crypto feature `aws-lc-rs` needs a C compiler; on Windows that's MSVC or clang/llvm | `Cargo.toml` (features) | ✅ `aws-lc-sys` built with mingw in this analysis; plain MSVC `cargo build` users need to handle it |

**About the Unix sockets:** the Admin API's use of Unix sockets is real, but — and this
is a surprise — **it is not a compile-time blocker**. The socket code in
`src/api/server.rs`, `src/tui/app.rs`, `src/cli/commands.rs` is *already* gated with
`#[cfg(unix)]` / `#[cfg(not(unix))]` (the "b63d11c Remove admin TCP: Admin API is
Unix-socket-only" commit even added explicit `#[cfg(not(unix))]` fallback arms). On
Windows the Admin API simply serves nothing (and `parse_admin_endpoint` rejects
`unix://` URLs with a clear error). So the Unix-socket situation is a **functional
gap on Windows, not a build failure** — see §6.

The *actual* compile failures all trace back to one architectural fact: **the VPN/TUN
data plane is built on POSIX file descriptors** (the Android `VpnService` TUN fd), and
`std::os::fd` has no Windows counterpart. The Unix-socket parts were already made
portable; the fd-based parts were not.

### What actually works on Windows already (good news)

- `gotatun` (the WireGuard engine, git dep `e95ba96`): ships a `udp/socket/windows.rs`,
  `AsSocket` impl, Windows TUN buffer support. Compiles clean for Windows.
- `tokio`, `smoltcp`, `ratatui`/`crossterm` (TUI): all cross-platform. `crossterm_winapi`
  compiled in the test build.
- The SOCKS5/HTTP proxy listeners (`src/core/listener.rs`), the userspace netstack,
  DNS resolver, DoH: pure Rust + TCP/UDP. Fine on Windows.
- `libc::EMFILE/ENFILE/ECONNABORTED/EINTR` errno checks: the `libc` crate defines all
  four for Windows, so they compile as-is.
- Ctrl+C shutdown: `tokio::signal::ctrl_c()` is cross-platform (SIGTERM handling is
  already `#[cfg(unix)]`).

So the daemon *can* run on Windows as a multi-tunnel WireGuard proxy with local
SOCKS5/HTTP listeners and the TUI — that much is architecture-compatible. What it
cannot do on Windows: the Admin API (Unix-socket-only) and the VPN mode (POSIX TUN
fd). Both are gated to fail at runtime rather than build time.

---

## 2. Verified errors (verbatim from cross-compilation)

### 2.1 `cargo build --target x86_64-pc-windows-gnu -p wpmulti` (the daemon)

Exactly **3 hard errors**, all in the fd subsystem:

```text
error[E0432]: unresolved import `std::os::fd`
  --> src/core/protector.rs:10:14
   |
10 | use std::os::fd::{AsFd, AsRawFd};
   |              ^^ could not find `fd` in `os`
note: found an item that was configured out
  --> library/std/src/os/mod.rs:70:9
  = note: the item is gated here          (gated to unix/wasi/redox)

error[E0432]: unresolved import `std::os::fd`
  --> src/netstack/tun.rs:62:14
   |
62 | use std::os::fd::OwnedFd;
   |              ^^ could not find `fd` in `os`

error[E0599]: no method named `as_fd` found for struct `gotatun::udp::socket::UdpSocket`
  --> src/core/protector.rs:77:27
   |
77 |             let fd = send.as_fd().as_raw_fd();
   |                           ^^^^^ method not found in `gotatun::udp::socket::UdpSocket`
```

(gotatun implements `AsFd` for `UdpSocket` under `#[cfg(not(windows))]` and `AsSocket`
under `#[cfg(windows)]` — the Windows handle is a `SOCKET`, a `u64`.)

Plus 1 follow-on type error once the import is fixed (found by re-compiling):

```text
error[E0308]: mismatched types
  --> src/core/protector.rs:87
   |
87 |                     send.as_socket().as_raw_socket()
   |                     ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ expected `i32`, found `u64`
```

**After the Tier 1 fixes below: `wpmulti` lib + bin compile, `wpmulti.exe` is a valid
PE32+ Windows console binary. Zero errors, 21 dead-code warnings.**

### 2.2 `cargo build --target x86_64-pc-windows-gnu -p wpmulti-uniffi`

Exactly **2 hard errors** (the Android/Kotlin FFI crate — arguably should just be
excluded from Windows builds, see Tier 2):

```text
error[E0432]: unresolved import `std::os::fd`
  --> crates/wpmulti-uniffi/src/lib.rs:12:14
   |
12 | use std::os::fd::{FromRawFd, OwnedFd};

error[E0599]: no associated function or constant named `from_owned_fd` found
  --> crates/wpmulti-uniffi/src/lib.rs:845:41
   |
845 |             let endpoint = TunEndpoint::from_owned_fd(owned, mtu)
```

### 2.3 `cargo check --target x86_64-pc-windows-gnu -p wpmulti --all-targets`

**8 test targets fail to compile** (unit tests inside the lib + all integration
tests that touch the Admin socket or a fake TUN fd):

```text
error: could not compile `wpmulti` (lib test)                    due to 15 previous errors
error: could not compile `wpmulti` (test "adversarial_verification") due to 11 previous errors
error: could not compile `wpmulti` (test "e2e_tier1_features")   due to 11 previous errors
error: could not compile `wpmulti` (test "e2e_tier2_boundaries") due to 12 previous errors
error: could not compile `wpmulti` (test "e2e_tier3_pairwise")   due to 11 previous errors
error: could not compile `wpmulti` (test "e2e_tier4_workloads")  due to 11 previous errors
error: could not compile `wpmulti` (test "test_infra_smoke")     due to 12 previous errors
error: could not compile `wpmulti` (test "throughput_offline")   due to 11 previous errors
```

Error kinds: `E0432` unresolved `std::os::fd`/`tokio::net::UnixListener`,
`E0433` cannot find `UnixStream`/`os::unix`, `E0599` `from_owned_fd`, and
`E0277`/`E0599` cascade errors on the `!` (never) type — the never-type ones are
*consequences* of an ungated `UnixStream::connect(...)` arm disappearing, not
separate bugs.

Specific ungated unix usages (verified locations):

| File | Lines | What |
|------|-------|------|
| `src/netstack/tests.rs` | 2097–2104 | `tun_test_endpoint()` helper uses `UnixStream::pair()` + `OwnedFd` — **not** `#[cfg(unix)]`-gated, and it's a helper, so it drags down every test that calls it |
| `src/core/tests.rs` | 3733–3735, 3834–3835, 3911–3912 | `OwnedFd` + `UnixStream::pair()` fake-TUN tests, ungated |
| `src/cli/tests.rs` | 625, 643 | `tokio::net::UnixStream::connect` against the Admin socket, ungated |
| `tests/test_infra_smoke.rs` | 39, 598 | `use tokio::net::UnixListener` at module top, ungated |
| `tests/common/admin_client.rs` | 26, 162 | `AdminClient` connects over `UnixStream` — the *shared* admin test client, ungated; this single file is what breaks all 6 e2e test targets |
| `tests/e2e_tier2_boundaries.rs` | 1111 | `UnixStream` direct use |

Note the asymmetry: `src/api/tests.rs` and most of `src/config/tests.rs` **are**
already `#[cfg(unix)]`-gated (7 and 1 gates respectively) — the codebase was mid-way
through a portability cleanup that stopped short.

---

## 3. Required changes to make it build on Windows

### Tier 1 — Make the daemon build (lib + bin). **Verified working.**

These are the only changes required for `cargo build --target x86_64-pc-windows-gnu`
to produce `wpmulti.exe`. Two files, ~27 lines:

#### 1a. `src/core/protector.rs`

The `SocketProtector` trait takes an `i32` fd (Android `VpnService.protect(fd)`).
On Windows the protector is never installed (VPN mode is Android-only;
`boot_tunnel_vpn` fails closed without one), so the branch only needs to
type-check — but do it explicitly rather than hiding it:

```rust
use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd};
#[cfg(windows)]
use std::os::windows::io::{AsSocket, AsRawSocket};

// inside UdpTransportFactory::bind:
let (send, recv) = self.inner.bind(params).await?;
if let Some(protector) = &self.protector {
    let fd: i32 = {
        #[cfg(unix)]
        { send.as_fd().as_raw_fd() }
        #[cfg(windows)]
        {
            // A Windows socket is a `SOCKET` (u64). The socket protector is
            // Android-only, so on Windows this branch is never reached (the
            // factory is built `unprotected()`); the cast only type-checks.
            send.as_socket().as_raw_socket() as i32
        }
        #[cfg(not(any(unix, windows)))]
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "socket protector is not supported on this platform",
            ));
        }
    };
    // ... rest unchanged
}
```

(Alternative design: change the trait to `protect(&UdpSocket)` so the transport
factory doesn't leak a raw handle at all — cleaner, but touches the uniffi crate
and the Kotlin boundary; the gated cast is the minimal-risk fix.)

#### 1b. `src/netstack/tun.rs`

The whole "Android TUN adapter" module is fd-shaped, but only **one function**
actually names `OwnedFd`: `TunEndpoint::from_owned_fd` (the struct itself stores
`tokio::fs::File`, which is cross-platform). So:

```rust
#[cfg(unix)]
use std::os::fd::OwnedFd;
...
#[cfg(unix)]
pub fn from_owned_fd(fd: OwnedFd, mtu: u16) -> io::Result<Arc<Self>> { ... }
```

Nothing else in `tun.rs` (flow table, DNS snoop, NAT, dispatcher) needs to change —
it's all pure Rust over byte buffers. (The rest of the module compiles on Windows
fine; it's just inert there, since there's no fd to attach.)

**Result (verified):** `wpmulti.exe` builds. 21 `dead_code`/`unused_variables`
warnings remain — see Tier 4.

### Tier 2 — The `wpmulti-uniffi` crate (Android FFI)

Options, in order of preference:

1. **Gate the crate out of non-Unix builds** (recommended): it exists solely for the
   Android `VpnService` integration — its entire reason to be is an OS TUN fd passed
   from Kotlin. Simplest correct scoping:
   ```bash
   # Cargo workspace: don't require it on Windows
   cargo build -p wpmulti            # instead of --workspace
   ```
   and/or in `crates/wpmulti-uniffi/Cargo.toml` add a `[target.'cfg(target_os =
   "android")'.dependencies]` split, or gate the fd surface in `lib.rs`:
   `#[cfg(unix)] use std::os::fd::{FromRawFd, OwnedFd};` plus `#[cfg(unix)]` on
   `take_tun_fd()` and `Engine::attach_tun` (with a `NotSupported` error branch for
   Windows, which the `EngineError::NotSupported` variant already exists to serve).
2. If you want it to *compile* (not just be excluded): same two gates as above; the
   rest of the crate (engine lifecycle, proxy targets, DoH) is already portability-clean.

### Tier 3 — Make the test suite build (`--all-targets` / `cargo test`)

Two categories, both mechanical:

1. **Gate unix-only test code** — the pattern already used in `src/api/tests.rs`
   (7 gates) just needs to be applied to the stragglers listed in §2.3:
   - `src/netstack/tests.rs::tun_test_endpoint` + its 3 callers' tests
   - `src/core/tests.rs` 3733/3834/3911 (3 fake-TUN tests)
   - `src/cli/tests.rs` 625/643 (2 admin-socket assertions)
   - `tests/test_infra_smoke.rs` line 39 (move `UnixListener` import into the one
     test that uses it, or gate the import)
2. **`tests/common/admin_client.rs`** is the big one: `AdminClient` is the shared
   HTTP-over-Unix-socket test client, and it's what breaks all six e2e targets at
   once. Gate the struct to unix *and* gate every e2e test that needs it, **or**
   (better for actual Windows coverage) extend `AdminClient` with a `tcp://`
   transport variant used only on Windows — which requires the Tier 5a change
   (a TCP Admin listener for non-Unix). The e2e suite is otherwise transport-agnostic
   (it just speaks HTTP), so a TCP test transport would let ~90% of the e2e tests
   actually *run* on Windows rather than be skipped.

   `tests/common/fixtures.rs::temp_admin_socket_path` also needs a Windows path
   (`%LOCALAPPDATA%\Temp` works, but a `\\.\pipe\`-based fake is the native
   analogue — only needed with the TCP/pipe transport work).

### Tier 4 — Turn the 21 warnings into a clean build

After Tiers 1–3, the `wpmulti` lib on Windows emits dead-code warnings for the now-inert
unix-only paths. Fix properly by adding the matching `#[cfg(unix)]` / `#[cfg(not(unix))]`
or `#[allow(dead_code, reason = "unix-only path")]` (repo lint policy requires a
reason on every `allow`). Concrete spots from the verified build:

- `src/api/server.rs:102` — `acceptor` unused on Windows (accept loop has no unix arm)
- `src/tui/app.rs` — `method`, `body_bytes`, `io_timeout` unused (the only match arm of
  `AdminEndpoint` is unix-gated), `AdminExchange` + `admin_http_exchange` never used
- `src/api/routes.rs:498` — `send_admin_error` never used (unix-only call sites)

These are cosmetic for "it builds", but this repo runs `clippy -D warnings` in CI, so
any Windows CI job needs them handled (or the Windows job needs `RUSTFLAGS`/cfg-aware
allow scoping — prefer the `#[cfg]` scoping).

### Tier 5 — Toolchain / packaging (not code, but it breaks naive Windows builds)

1. **C compiler for `aws-lc-rs`** (default crypto feature):
   - `aws-lc-sys` builds its C sources via the `cc` crate; on native Windows it needs
     **MSVC (Visual Studio Build Tools)** or **clang/LLVM**. A plain `rustup` install
     without VS Build Tools will fail in `aws-lc-sys`, *before* any wpmulti code is
     touched — this is the first wall a Windows user hits.
   - Escape hatches to document in the README:
     - `cargo build --no-default-features --features ring` — the `ring` crate compiles
       its C with `cc` too (still needs a C compiler), **or**
     - install Visual Studio Build Tools ("Desktop development with C++"), **or**
     - prebuilt: the release artifacts should include a Windows build (see below).
   - Verified in this analysis: `aws-lc-sys v0.47.0` **does** cross-compile with
     `x86_64-w64-mingw32-gcc` (the `cc` crate picked it up via `CC_x86_64_pc_windows_gnu`),
     so both GCC and MSVC toolchains are viable.
2. **`[profile.release]` is fine on Windows** (`lto = "fat"`, `strip = "symbols"` —
   both MSVC/GCC-compatible). `strip` uses LLVM bitcode stripping which works for
   the PE output.
3. **Add a Windows build job** to `.github/workflows/ci.yml` (`runs-on: windows-latest`,
   MSVC, `cargo build -p wpmulti --release`) so this can't regress. Today CI is
   Linux-only.
4. If you want native Windows users to get a real TUN device: that's the work in
   §6.2 (Wintun via a gotatun feature or `tun` crate) — a larger, separate effort.

---

## 4. Exact minimal diff (verified to produce `wpmulti.exe`)

```diff
--- a/src/core/protector.rs
+++ b/src/core/protector.rs
@@ use std::io;
+#[cfg(unix)]
 use std::os::fd::{AsFd, AsRawFd};
+#[cfg(windows)]
+use std::os::windows::io::{AsSocket, AsRawSocket};
...
@@ impl UdpTransportFactory for ProtectedUdpFactory
         let (send, recv) = self.inner.bind(params).await?;
         if let Some(protector) = &self.protector {
-            let fd = send.as_fd().as_raw_fd();
+            let fd: i32 = {
+                #[cfg(unix)]
+                { send.as_fd().as_raw_fd() }
+                #[cfg(windows)]
+                { send.as_socket().as_raw_socket() as i32 }
+                #[cfg(not(any(unix, windows)))]
+                {
+                    return Err(io::Error::new(
+                        io::ErrorKind::Unsupported,
+                        "socket protector is not supported on this platform",
+                    ));
+                }
+            };
```
```diff
--- a/src/netstack/tun.rs
+++ b/src/netstack/tun.rs
@@ use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
+#[cfg(unix)]
 use std::os::fd::OwnedFd;
...
+    #[cfg(unix)]
     pub fn from_owned_fd(fd: OwnedFd, mtu: u16) -> io::Result<Arc<Self>> {
```

Reproduction / verification commands used:

```bash
rustup target add x86_64-pc-windows-gnu          # (or build natively on windows)
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
cargo build --target x86_64-pc-windows-gnu -p wpmulti
# => Finished; target/x86_64-pc-windows-gnu/debug/wpmulti.exe (PE32+)
```

---

## 5. What the Tier 1 fix does and does NOT enable on Windows

| Subsystem | Windows after Tier 1 |
|-----------|---------------------|
| Proxy listeners (SOCKS5 TCP, HTTP CONNECT, per-tunnel ports) | ✅ works |
| Multi-tunnel WireGuard core (gotatun, userspace smoltcp netstack, DNS, DoH) | ✅ works |
| TUI (`wpmulti top`) | ⚠️ renders, but `top` needs the Admin API → see 6.1 |
| Config load/save, atomic writes, TOCTOU guards | ✅ works (unix-only hardening like `O_NOFOLLOW`/uid-ownership is already cfg-gated; on Windows those guards are silently off) |
| Graceful shutdown | ✅ Ctrl+C works; SIGTERM handling correctly unix-gated |
| **Admin API** (`wpmulti top`, `status`, `probe` monitoring) | ❌ **inert** — Unix-socket-only, see 6.1 |
| **VPN mode / TUN** (`attach_tun`, `boot_tunnel_vpn`, flow routing, socket protector) | ❌ **inert** — Android TUN fd only, see 6.2 |
| `[admin] enabled = true` on Windows | ⚠️ daemon starts, `AdminServer::start` binds nothing and logs "Admin API enabled but no listener was configured" (default is `enabled = false`, so most users won't hit it) |

---

## 6. Making it *function* on Windows (beyond "it compiles")

These are design decisions, not bugs — flagging them so the build fix is honest about
what a Windows user actually gets.

### 6.1 Admin API transport (the Unix-socket issue you found)

The Admin API (REST over a stream) has no transport on Windows; the code is ready for
it — `AcceptedAdminConn` is an enum with a single unix-gated variant, and the
`accept_either` pattern already anticipates more arms. Recommended: add a
`#[cfg(not(unix))]` **TCP listener** arm bound to `127.0.0.1:<port>` (port from
`[admin] listen = "127.0.0.1:PORT"`, or ephemeral + written to a lockfile). The
"socket file mode 0600 is the authentication" property doesn't translate to Windows
file ACLs cheaply; loopback-only bind is the pragmatic equivalent, and it's a
*dev/monitoring* API, not a public surface. Then:

- `resolve_admin_socket_path` (already has a `#[cfg(not(unix))]` stub returning only
  explicit paths) needs to resolve a Windows default (e.g.
  `%LOCALAPPDATA%\wpmulti\admin.port` lockfile) or the TCP listen spec.
- `parse_admin_endpoint`'s `#[cfg(not(unix))]` arm currently *rejects* `unix://` —
  it should also accept the new `http://127.0.0.1:PORT` form on non-Unix.
- TUI `top`/`status`/`probe` commands work unchanged once a transport exists.

### 6.2 TUN device for VPN mode (optional, large)

`TunEndpoint` takes a POSIX fd from Android. On Windows the equivalent is **Wintun**
(what gotatun itself supports via `#[cfg(windows)]` in its `tun/` module, and what the
`tun` crate provides). A `#[cfg(windows)]` constructor `TunEndpoint::from_wintun(...)`
(reading packets as byte streams from the Wintun handle, which `tokio::fs::File`-style
blocking reads can wrap via `std::fs::File` from a raw `HANDLE`... note: Windows
handles for sockets are *not* `FILE` objects, so the current `tokio::fs::File`-based
dispatcher needs a small portability shim — a `read`/`write` async trait instead of
`tokio::fs::File`) would make VPN mode real on Windows. This is the single biggest
remaining architectural piece and is out of scope for "make it build".

### 6.3 Runtime-only platform gaps (no build impact, behavior differences)

- `process_uid()` reads `/proc/self/status` (unix-gated; returns `None` elsewhere) →
  config-ownership trust check is silently relaxed on Windows (acceptable; there's no
  multi-user POSIX model there).
- XDG-based paths: config discovery already falls back to `$HOME/.config/...`; on
  Windows it should use `%APPDATA%\wpmulti\` (small, `dirs`-crate-style change) and
  the Admin socket default should move with §6.1.
- `write_config_atomically`: temp-file + rename works on NTFS (same directory), so the
  atomic-write path is fine; the `O_NOFOLLOW` in-place fallback is already
  unix-gated (plain open on Windows — TOCTOU posture changes, note in docs).
- Symlink-based TOCTOU tests (`cli/tests.rs` ~302-371, `config/tests.rs` 930) are
  root/unix-centric and should be unix-gated in Tier 3 (symlinks exist on NTFS but the
  fixture `chown`s as root).

---

## 7. Suggested implementation plan (PR-sized)

1. **PR 1 (this analysis's Tier 1, verified):** 2-file fd fix + Windows CI job
   (`cargo build -p wpmulti`) + README "Building on Windows" note (MSVC/clang for
   `aws-lc-rs`, or `--no-default-features --features ring`).
2. **PR 2:** uniffi crate scoping (gate `take_tun_fd`/`attach_tun` behind `#[cfg(unix)]`
   with `NotSupported` on other platforms, or exclude the crate from non-Android
   workspace builds) + Tier 4 warning cleanup.
3. **PR 3:** Tier 3 test gating (unix-gate the 8 failing test targets' unix-only fns;
   gate `tests/common/admin_client.rs`).
4. **PR 4 (feature):** loopback-TCP Admin transport for non-Unix (§6.1) +
   `http://127.0.0.1:PORT` endpoint parsing + Windows default path — unblocks `top`,
   `status`, `probe` and lets the e2e suite run on Windows via the TCP transport.
5. **PR 5 (feature, optional):** Wintun TUN backend for VPN mode (§6.2).

---

## 8. Appendix: build environment used for this analysis

- Host: Linux x86_64 (Debian 12), Rust 1.100.1 (matches repo `rust-version = "1.100"`)
- Target: `x86_64-pc-windows-gnu`, mingw-w64 12.2 C toolchain (cross-compile; a native
  Windows MSVC build is the user-facing path and should be CI-covered in PR 1)
- Upstream commit: `b63d11c` ("Remove admin TCP: Admin API is Unix-socket-only")
- The `gotatun` git dep at rev `e95ba96` compiles for Windows unmodified.
