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
