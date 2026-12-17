# Third-Party Notices & Attributions

`wpmulti` is licensed under the **Mozilla Public License 2.0** ([LICENSE](LICENSE)) and builds upon the following open-source projects and Rust crates.

## Core Upstream Foundations

- **[gotatun](https://github.com/mullvad/gotatun)** (`gotatun`, `gotatun-crypto`, `gotatun-packet`) — Mullvad VPN's userspace WireGuard implementation in Rust (originally forked from Cloudflare's `boringtun`). Licensed under **MPL-2.0**.

  This repository vendors a local fork under `vendor/gotatun` based on
  [pkok1099/gotatun](https://github.com/pkok1099/gotatun) at commit
  `fe45d60530e1e624a27df57535dccd040afe30b9` (a fork of upstream gotatun).
  Local modifications are under MPL-2.0 and include: `DeviceBuilder::unbuffered_ip_pair`,
  reusable safe UDP receive scratch buffers across suspend/resume, separate
  send/receive batch sizes, dropping device/peer locks before blocking sends,
  and resume recovery. The complete local diff is in `docs/gotatun-fork.patch`;
  the original `LICENSE` and `LICENSE-CLOUDFLARE` files are kept at
  `vendor/gotatun/` (upstream has no per-crate license files). The vendored
  workspace members are trimmed to the three crates used here (`gotatun-cli`
  is not vendored) and the upstream `README.md` is copied for workspace metadata.
  For binary distributions, the Corresponding Source of this modified fork is
  the `vendor/gotatun` tree plus `docs/gotatun-fork.patch` at the matching
  `wpmulti` release tag/commit; ship `THIRD_PARTY_NOTICES.md` with the binary and
  point recipients at that source location (MPL-2.0 §3.2).

- **[smoltcp](https://github.com/smoltcp-rs/smoltcp)** — Standalone event-driven TCP/IP stack for embedded and userspace networking. Licensed under **0BSD**.

## Direct Crate Dependencies (runtime)

Versions marked `Cargo.lock` are resolved versions when `Cargo.toml` uses a
compatible range; the lockfile is authoritative. See `Cargo.lock` and the
upstream crate metadata for the full transitive dependency set.

| Crate | Version | License | Repository |
| :--- | :--- | :--- | :--- |
| `base64` | 0.23.1 | MIT OR Apache-2.0 | https://github.com/marshallpierce/rust-base64 |
| `bytes` | 1.12.1 (Cargo.lock) | MIT | https://github.com/tokio-rs/bytes |
| `clap` | 4.6.7 | MIT OR Apache-2.0 | https://github.com/clap-rs/clap |
| `crossterm` | 0.29.0 | MIT | https://github.com/crossterm-rs/crossterm |
| `gotatun` | 0.10.3 (vendored fork) | MPL-2.0 | https://github.com/pkok1099/gotatun |
| `gotatun-crypto` | 0.1.0 (vendored fork) | MPL-2.0 | https://github.com/pkok1099/gotatun |
| `gotatun-packet` | 0.1.0 (vendored fork) | MPL-2.0 | https://github.com/pkok1099/gotatun |
| `ipnetwork` | 0.21.1 | MIT OR Apache-2.0 | https://github.com/achanda/ipnetwork |
| `libc` | 0.2.191 | MIT OR Apache-2.0 | https://github.com/rust-lang/libc |
| `parking_lot` | 0.13.0 | MIT OR Apache-2.0 | https://github.com/Amanieu/parking_lot |
| `rand` | 0.10.4 | MIT OR Apache-2.0 | https://github.com/rust-random/rand |
| `ratatui` | 0.30.2 | MIT | https://github.com/ratatui/ratatui |
| `rustls` | 0.23.46 | Apache-2.0 OR ISC OR MIT | https://github.com/rustls/rustls |
| `serde` | 1.0.229 (Cargo.lock) | MIT OR Apache-2.0 | https://github.com/serde-rs/serde |
| `serde_json` | 1.0.154 (Cargo.lock) | MIT OR Apache-2.0 | https://github.com/serde-rs/json |
| `smallvec` | 1.16.5 (Cargo.lock) | MIT OR Apache-2.0 | https://github.com/servo/rust-smallvec |
| `smoltcp` | 0.14.0 | 0BSD | https://github.com/smoltcp-rs/smoltcp.git |
| `thiserror` | 2.0.21 (Cargo.lock) | MIT OR Apache-2.0 | https://github.com/dtolnay/thiserror |
| `tokio` | 1.54.1 (Cargo.lock) | MIT | https://github.com/tokio-rs/tokio |
| `tokio-rustls` | 0.26.6 (Cargo.lock) | MIT OR Apache-2.0 | https://github.com/rustls/tokio-rustls |
| `toml` | 1.2.1 | MIT OR Apache-2.0 | https://github.com/toml-rs/toml |
| `toml_edit` | 0.22.27 (Cargo.lock) | MIT OR Apache-2.0 | https://github.com/toml-rs/toml |
| `tracing` | 0.1.44 (Cargo.lock) | MIT | https://github.com/tokio-rs/tracing |
| `tracing-subscriber` | 0.3.23 (Cargo.lock) | MIT | https://github.com/tokio-rs/tracing |
| `webpki-roots` | 1.0.12 (Cargo.lock) | CDLA-Permissive-2.0 | https://github.com/rustls/webpki-roots |
| `x25519-dalek` | 3.0.0 (Cargo.lock) | BSD-3-Clause | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/x25519-dalek |
| `zerocopy` | 0.8.63 (Cargo.lock) | BSD-2-Clause OR Apache-2.0 OR MIT | https://github.com/google/zerocopy |

> **Note for binary / mobile distributions**: When distributing compiled binaries or Android AAR/APK builds, generate a full transitive license bundle from `Cargo.lock` using `cargo about` or `cargo license`, and ensure recipients can reach the Corresponding Source for the locally modified gotatun fork (see above).
