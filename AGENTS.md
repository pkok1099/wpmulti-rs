# Agent & Contributor Rules (`wpmulti`)

Every AI agent and contributor working in this repository MUST follow these rules so all changes are consistent, safe, and maintainable.

## 1. Mandatory Verification Before Finishing
Always run after your final edit:
```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo nextest run --locked --lib --bins --tests --no-fail-fast
```
Never report checks as passing unless you ran them after your final edit and observed 0 errors, 0 warnings, and 0 test failures.

Lightweight profile (low-resource machines: ≤4 vCPU, or when the full suite would take very long):
- Use this only when the operator asks for it, or when the change is small and purely local; say which checks you ran and which you skipped.
- Scope the checks to what the change touches:
  ```bash
  cargo fmt --check
  cargo clippy --locked -p <touched-crate> --all-targets -- -D warnings
  cargo nextest run --locked -p <touched-crate> <test-name-filter>
  ```
- `cargo fmt --check` is always cheap and always runs. Clippy and tests may be narrowed to the touched crate and the affected test names.
- Skipping the full suite is a reported gap, not a pass: state explicitly that `--all-targets` clippy and the workspace-wide nextest run were not executed.

Test runner notes:
- Tests run with `cargo-nextest` (install the prebuilt binary from https://get.nexte.st or `cargo install cargo-nextest --locked`), not `cargo test`. Nextest runs each test in its own process and is fail-fast by default, so verification uses `--no-fail-fast` to report every failure like `cargo test` does.
- Bench targets (`benches/performance.rs`) use a custom harness that prints its own banner instead of a test list, so nextest cannot list them: keep them out with `--lib --bins --tests` and run benchmarks with `cargo bench`.
- There are currently no doctests; nextest does not run doctests, so if any are added they need a separate `cargo test --doc` run.

Coverage (optional, informational only):
```bash
cargo llvm-cov nextest --locked --lib --bins --tests --no-fail-fast --summary-only
```
Requires the `llvm-tools` rustup component (`rustup component add llvm-tools-preview`) and `cargo-llvm-cov`. Coverage is a measurement, not a gate: never treat a coverage number as a substitute for the checks above.

## 2. Strict Lint & Code-Size Policy (`clippy.toml` + `Cargo.toml`)
- **No panics in production code (`src/`)**:
  - `unwrap_used = "deny"`, `expect_used = "warn"`, `panic = "warn"`, `indexing_slicing = "warn"`.
  - Use `?`, `let ... else`, `.get(...)`, `.first()`, `.split_once(...)` instead of `.unwrap()` or `slice[i]`.
- **No unsafe or placeholders**:
  - `unsafe_code = "forbid"`, `dbg_macro = "deny"`, `todo = "deny"`, `unimplemented = "deny"`.
- **Async & Concurrency safety**:
  - `await_holding_lock = "deny"`, `large_futures = "warn"`. Never hold `parking_lot` / `std::sync` locks across `.await`.
- **Exhaustive enum matching**:
  - `wildcard_enum_match_arm = "deny"` and `unnested_or_patterns = "deny"`. Match enum variants explicitly so new variants fail to compile until handled.
- **Function & Type Complexity Limits (`clippy.toml`)**:
  - Max lines per function: `100`
  - Max cognitive complexity: `20`
  - Max function arguments: `6` (group related args into a struct or tuple)
  - Max `bool` parameters per function: `2` (use a small options struct or enum)
  - No `#[allow(clippy::...)]` in production code unless genuinely unavoidable (e.g. RFC acronym like `AAAA`); every `#[allow]` must carry `reason = "..."` — enforced by `allow_attributes_without_reason = "deny"` (deny, not forbid: clap derive macros emit a bare `#[allow(clippy::restriction)]` that forbid turns into a hard E0453). Never add an `#[allow]` to silence a lint; fix the code instead.
- Do not edit `Cargo.toml`, `clippy.toml`, or `rustfmt.toml` without the operator's explicit permission.

## 3. Code Organization & Module Boundaries
Keep each module focused and single-purpose:
- `src/config/` — `wpmulti.toml` and WireGuard `.conf` parsing, defaults, and validation.
- `src/core/` — `TunnelManager`, `TunnelRegistry`, `LifecycleController`, `TunnelHealthTracker`/`ActiveProber`, `MultiTenantRouter`, `ListenerManager`.
- `src/netstack/` — Userspace `smoltcp` TCP/UDP stack, `VirtualTunBridge`, and in-tunnel DNS resolver/cache.
- `src/proxy/` — Protocol handlers (SOCKS5 TCP/UDP ASSOCIATE, HTTP CONNECT/forward) and router traits.
- `src/api/` — Admin HTTP REST API routes, server, and Prometheus `/metrics`.
- `src/tui/` — Ratatui UI rendering (`ui.rs`), state (`app.rs`), and log ring buffer (`logs.rs`).
- `src/cli/` — `clap` CLI definitions (`mod.rs`) and command handlers (`commands.rs`).

## 4. Coding Style
- Format with `rustfmt.toml` (`edition = "2024"`, `max_width = 100`, field-init & `?` shorthands).
- Avoid duplicate logic: extract shared helpers instead of copy-pasting blocks.
- Keep docstrings accurate; comment *why* for non-obvious invariants, not *what*.
- Every new feature or bugfix must add or update tests in the corresponding `tests.rs` or `tests/` integration suite.

## 5. Behavioral Guidelines (Karpathy)

Derived from Andrej Karpathy's observations on LLM coding pitfalls (https://github.com/multica-ai/andrej-karpathy-skills). These bias toward caution over speed; for trivial tasks, use judgment.

### 5.1 Think Before Coding
Don't assume. Don't hide confusion. Surface tradeoffs.
- State assumptions explicitly. If uncertain, ask.
- If multiple interpretations exist, present them — don't pick silently.
- If a simpler approach exists, say so. Push back when warranted.
- If something is unclear, stop. Name what's confusing. Ask.

### 5.2 Simplicity First
Minimum code that solves the problem. Nothing speculative.
- No features beyond what was asked.
- No abstractions for single-use code.
- No "flexibility" or "configurability" that wasn't requested.
- No error handling for impossible scenarios.
- If you write 200 lines and it could be 50, rewrite it.
- Ask: "Would a senior engineer say this is overcomplicated?" If yes, simplify.

### 5.3 Surgical Changes
Touch only what you must. Clean up only your own mess.
- Don't "improve" adjacent code, comments, or formatting.
- Don't refactor things that aren't broken.
- Match existing style, even if you'd do it differently.
- If you notice unrelated dead code, mention it — don't delete it.
- Remove imports/variables/functions that YOUR changes made unused.
- Don't remove pre-existing dead code unless asked.
- The test: every changed line should trace directly to the user's request.

### 5.4 Goal-Driven Execution
Define success criteria. Loop until verified.
- Transform tasks into verifiable goals: "Add validation" → "Write tests for invalid inputs, then make them pass"; "Fix the bug" → "Write a test that reproduces it, then make it pass"; "Refactor X" → "Ensure tests pass before and after".
- For multi-step tasks, state a brief plan with a verification check per step.
- Strong success criteria let you loop independently. Weak criteria ("make it work") require constant clarification.

## 6. Efficient Code (Ponytail)

Write the laziest solution that actually works. Full skill: `~/workspace/custom-skills/local-ponytail/SKILL.md` (default intensity: full).

The ladder — stop at the first rung that holds:
1. Does this need to exist at all? Speculative need = skip it, say so in one line. (YAGNI)
2. Already in this codebase? Reuse the existing helper, util, or pattern — look before you write.
3. Stdlib does it? Use it.
4. Native platform feature covers it? Use it.
5. Already-installed dependency solves it? Use it. Never add a new dependency for what a few lines can do (`Cargo.toml` edits need the operator's permission anyway — see §2).
6. Can it be one line? One line.
7. Only then: the minimum code that works.

Rules:
- No unrequested abstractions: no interface with one implementation, no factory for one product, no config for a value that never changes.
- No boilerplate, no scaffolding "for later". Deletion over addition. Boring over clever. Fewest files possible. Shortest working diff wins — but only after understanding the problem: read the code the change touches and trace the real flow first.
- Bug fix = root cause, not symptom: fix once where all callers route through, not a guard in every caller.
- Mark deliberate simplifications with a `ponytail:` comment naming the ceiling and upgrade path (e.g. `// ponytail: O(n) scan, hashmap if this grows`).
- Code first, then at most three short lines: what was skipped, when to add it.

Never simplify away: input validation at trust boundaries, error handling that prevents data loss, security measures, or anything explicitly requested. If the operator insists on the full version, build it.
