# Fixes applied for audit run-2 (wpmulti-rs)

Branch: `audit/run-2-fixes` (7 commits, **not pushed**). Source: `run-2/findings.json` at `b63d11c`.

## Verification

| Check | Result |
|---|---|
| `cargo fmt --check` | OK |
| `cargo clippy --locked --offline --all-targets -- -D warnings` | OK, 0 warnings |
| `cargo nextest run --locked --offline --lib --bins --tests --no-fail-fast` | 608 / 614 passed |
| Per-commit `cargo check --lib --tests` (all 7) | OK |

The 6 failures are environmental and pre-existing (all UDP): the host kernel refuses every `sendto` (`python3 -c 'socket.sendto(b"x",("127.0.0.1",9))'` → `EPERM`). Proven by running the same six on a clean tree: `0 passed, 6 failed`.

## Commits

| # | Commit | Records |
|---|---|---|
| 1 | `b49272d` fix(proxy): rate-limit selection-time credential checks; bound forward writes | P1 + P4 (+P2 guard) |
| 2 | `1f82785` fix(config): reject auth_mode=none with allow_anonymous=false at load | B1 |
| 3 | `5840600` fix(core): recover from a failed listener start instead of latching stopped | P3 |
| 4 | `b208bff` fix(config): bound the .conf open and read against a swapped file | P5 |
| 5 | `1af14b3` fix(netstack): reap completed DNS answer tasks while the dispatcher runs | P6 (+C2 test) |
| 6 | `3494f45` chore(ci,packaging): gate publication on review; let config saves stay atomic | A1 + A2 (+ .so checksum/attest) |
| 7 | `38a1f5f` chore: docs, version parity, ignore the local skill, Sonar fixes | B2, C1, housekeeping |

P1 and P4 share commit 1 because they are coupled through `src/proxy/http.rs`: making `connect_via_router` test-only changes what that file must call, so neither compiles alone. With them separate, the first three commits failed `cargo check`.

## Decisions executed

**A1 (release gate).** `release.yml` publish job now declares `environment: name: release`; required reviewers live in the repository UI. Build flow untouched.

**A2 (Debian save).** `packaging/wpmulti.service`: `ReadWritePaths=/etc/wpmulti` (directory, not the file). `ReadOnlyPaths=/etc/wpmulti` removed because `ProtectSystem=strict` already covers `/etc` and the two directives contradicted each other. Test `test_write_config_atomically_uses_rename_when_parent_is_writable` asserts the inode changes (rename path) and that no `.tmp` survives.

**B1 (`auth_mode=none` + `allow_anonymous=false`).** Rejected at config load in `src/config/toml_config.rs` with a message naming the listener and both fixes. The runtime guard stays as defence in depth for library callers that bypass validation. Behaviour change documented in `docs/proxy-and-api.md`. Four existing test fixtures that build listeners for *unrelated* validations were updated with `allow_anonymous = true`; the none-mode test now asserts the new load error.

**B2 (failed-auth limiting).** Per-IP behaviour kept. New docs section states that a shared NAT budget can lock out neighbours, and lists the mitigations.

**C1 (DoH on Android).** `DOH_SUPPORTED_IN_VPN_MODE = false` in `crates/wpmulti-uniffi/src/lib.rs`; `set_doh_enabled(true)` logs a warning and stays disabled instead of installing a resolver whose queries fall through to plaintext. Signature unchanged so existing Kotlin bindings keep loading. Test added. Follow-up issue text in `/home/hatch/security-audit-skill/wpmulti-rs/run-2/FOLLOW-UPS.md` (Issue 1).

**C2 (cross-tunnel reverse NAT).** Audit only, no behaviour change: verdict **real but not an isolation escalation** — delivery happens (`src/netstack/tun.rs` never compares `TunnelId`), but the peer must know the other tunnel's NAT address and 5-tuple, and under `AllowedIPs = 0.0.0.0/0` it could already inject the same packet. Characterization test `test_tun_reverse_nat_accepts_reply_from_other_tunnel` documents current behaviour. Detail: `/home/hatch/security-audit-skill/wpmulti-rs/run-2/C2-REVERSE-NAT.md`.

**C3 (known gaps).** Accepted, written up as Issue 2 in `/home/hatch/security-audit-skill/wpmulti-rs/run-2/FOLLOW-UPS.md`: the three reload gates that still test `is_started()` only (`src/core/mod.rs:1094`, `:1126`, `:1146`) and the unexecuted `needs_start` reasoning for VPN mode.

**Housekeeping.** Branch + 7 commits, unpushed. `.opencode/skills/security-audit/` in `.gitignore`. `crates/wpmulti-uniffi` version `0.1.0` → `0.2.16-beta` (Cargo.lock updated). SonarCloud manual steps and the run-3 audit note are below.

## Manual actions still needed from the operator

1. **GitHub environment (A1).** Settings → Environments → New environment `release` → Required reviewers → add yourself (and anyone else). Optionally "Prevent self-review" if the plan allows it; see `/home/hatch/security-audit-skill/wpmulti-rs/run-2/SONAR-AND-GITHUB-STEPS.md`.
2. **Tag ruleset (A1, option c).** Settings → Rules → Rulesets → New tag ruleset targeting `v*`, restricting creation to maintainers.
3. **SonarCloud exclusions.** Project Settings → General Settings → Analysis Scope → Source File Exclusions → add `crates/wpmulti-uniffi/generated/**`. Steps in `/home/hatch/security-audit-skill/wpmulti-rs/run-2/SONAR-AND-GITHUB-STEPS.md`.
4. **Push** the branch when you are satisfied (nothing was pushed).
5. **Merge** only after the environment and ruleset exist; otherwise the release job would sit waiting for an approval that has no approver configured.
6. **Issue creation** for `/home/hatch/security-audit-skill/wpmulti-rs/run-2/FOLLOW-UPS.md` (three issue bodies are ready; `gh` was not invoked).
7. **Run-3 audit** of `src/tui` + generated Kotlin, after C1's follow-up lands (recorded as Issue 3).
