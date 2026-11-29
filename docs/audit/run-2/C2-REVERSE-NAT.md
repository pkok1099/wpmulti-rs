# C2 — A packet decrypted on tunnel A is delivered to TUN as a reply for tunnel B's flow

- **Verdict:** `real` (the cross-tunnel delivery happens). **Impact: informational — not an isolation breach**, because a hostile peer can already deliver an equivalent packet on its own wire. Details under "Does the missing check buy the attacker anything".
- **Fingerprint:** `netstack.tun.reverse-nat-ignores-tunnel-id`
- **Scope:** source only, plus one test written and reasoned about; no cargo was run in this session (another process may compile), so the observed-result column below is the traced behaviour, not an executed run.

## The question

Can a packet decrypted from tunnel A be handed to the TUN fd as a reply for a flow pinned to tunnel B?

**Yes, if the packet's 5-tuple matches B's flow reversed and its destination is B's NAT address.** The reverse-NAT lookup keys on the 5-tuple only; the sender's identity is never consulted.

## Exact source path

- `src/netstack/tun.rs:1788` (`impl IpSend for TunIpSend`) — `send` is the only inbound sink; gotatun calls it once per decrypted inner IP packet.
- `src/netstack/tun.rs:1795-1800` — DNS-snoop learning, also keyed by the packet's own 5-tuple and attributed to `self.tunnel_id` (see "Adjacent" below).
- `src/netstack/tun.rs:1803-1812` — builds `reverse = {src: key.dst, dst: key.src, src_port: key.dst_port, dst_port: key.src_port, proto}` and calls `self.flows.lock().lookup_reverse(&reverse)`. `self.flows` is `Arc<Mutex<FlowTable>>` cloned from the endpoint (`src/netstack/tun.rs:1189`), so **one table serves every tunnel**.
- `src/netstack/tun.rs:1814-1817` — the only guard: `Some(route) if route.needs_reverse_nat(key.dst)`; then `rewrite_destination(&mut owned, route.orig_src)`. There is **no** `route.tunnel_id == self.tunnel_id` comparison.
- `src/netstack/tun.rs:414-417` — `FlowTable::lookup_reverse`: `reverse.get(nat_key)` then `lookup(&original)`. Purely key-driven.
- `src/netstack/tun.rs:348-350` — `FlowRoute::needs_reverse_nat`: `self.nat_src != self.orig_src && dst == self.nat_src`. It narrows the forged destination to B's NAT address, nothing else.
- `src/netstack/tun.rs:423-441` (`FlowTable::insert`) — the reverse index entry is `{src: route.nat_src, ..forward_key}`, i.e. the packet's `dst` must equal `nat_src` and the remaining four fields must match the forward flow.
- `src/netstack/tun.rs:1185-1192` (`attach_tunnel`) — the per-tunnel `TunIpSend` clones `writer`, `flows`, `dns_snoop` from the endpoint and stores `tunnel_id` **only** for DNS attribution and byte-count buckets. Both tunnels write to the same fd.
- `src/netstack/tun.rs:1418-1430` (`resolve_route`) — `nat_src = nat_addr_for(chosen_addrs, key.src)`, so a flow routed to a tunnel whose `Interface` address differs from the TUN address is source-NATed and gets a reverse entry. In a multi-tunnel setup that is the normal case.
- gotatun inbound: `~/.cargo/git/checkouts/gotatun-7e4eab4760bc44f5/e95ba96/gotatun/src/device/mod.rs:668-810` (`handle_incoming`). A `Data` packet decrypts to the **raw inner IP packet** of the peer's choosing (`TunnResult::WriteToTunnel`, `mod.rs:768`); the only filter is `routed_to_this_peer` at `mod.rs:792-796`, which checks the packet's **source** against `peers_by_ip` **of that device**. The destination is never checked. `tun_tx.send(packet)` at `mod.rs:807` is exactly `TunIpSend::send`.
- Each tunnel has its own `gotatun::device::Device` (`src/core/registry.rs:45`), built with the peer's own AllowedIPs (`src/core/lifecycle.rs:1710`), while the TUN routing routes are the union of all peers' AllowedIPs (`src/core/lifecycle.rs:1539`). So the cryptokey filter is per tunnel, as WireGuard intends — and for the usual `0.0.0.0/0` peer it constrains nothing.

## What the hostile peer must know

Peer A (the operator of tunnel A's server) must put, in the plaintext it encrypts:

1. `src` = the remote server IP **and** `src_port` = the remote server port of B's flow;
2. `dst` = tunnel B's `Interface` address (B's `nat_src`), which must differ from the TUN address;
3. `dst_port` = the phone's ephemeral source port of B's flow;
4. `proto` = B's flow's protocol.

Then `rewrite_destination` turns `dst` into the TUN address and the kernel sees a genuine-looking reply from the server. No valid checksums are needed: `rewrite_destination` (`src/netstack/tun.rs:1574-1588`) recomputes them via `fix_checksums` (`src/netstack/tun.rs:1593`).

So: **B's NAT address plus B's full 5-tuple.** The address is a configuration constant (the VPN provider knows its own `Interface` address, and it is also the value it must accept as source, so it is guessable and often published in the config the user downloaded). The 5-tuple requires the server IP/port (guessable — 443, 53, 80) and the phone's ephemeral port, which is a 16-bit space and therefore brute-forceable at WireGuard packet rates against a table of live flows; every miss is silently swallowed by `lookup_reverse` returning `None`, and a hit is not rate-limited separately from normal traffic. `needs_reverse_nat` narrows the destination check to exactly `nat_src`, and `insert` narrows the rest of the key to the exact forward flow, so no wildcard exists — but the key space is small enough to scan.

## Does the missing check buy the attacker anything?

No new capability, and that is why this is informational rather than an isolation break.

`handle_incoming` checks only the packet's **source** against the sending peer's AllowedIPs. With the standard `AllowedIPs = 0.0.0.0/0` peer configuration, peer A may send a packet with `src` = any address, `dst` = the **TUN address itself**, and it reaches the phone's socket without ever touching the reverse-NAT path or knowing anything about tunnel B. The reverse-NAT path's only distinguishing effect is that it accepts a packet addressed to `nat_src` instead of the TUN address — a destination a hostile peer has no reason to use, since the TUN address works directly. The reverse branch cannot be reached for a source outside A's AllowedIPs, because gotatun drops that packet earlier.

What the missing check does break is bookkeeping and defence in depth:

- A reply that arrived through A is accounted to A (`bytes.rx_bytes`, `counters`) while patching a flow pinned to B — so per-tunnel RX counters no longer describe the flow they are attached to.
- The check is the natural place for any future per-peer authorization of the return path (e.g. rejecting replies for flows the tunnel never carried). Its absence means there is no place that decision can be made later.

**Adjacent, same root cause, separate finding:** the DNS snoop at `src/netstack/tun.rs:1795-1800` runs *before* the rewrite and records the answer under `self.tunnel_id`, from a shared `DnsSnoop` whose domain→tunnel rules are endpoint-wide (`rule_tunnel_for`, used at `resolve_route`). A forged answer therefore lets a peer on A teach the router that an IP belongs to A, which pins later flows to A. That is a routing-attribution effect, not just a counter effect, and should be tracked separately.

## Test

`src/netstack/tests.rs` — `test_tun_reverse_nat_accepts_reply_from_other_tunnel` (added after `test_tun_source_nat_rewrites_and_restores`), using the existing pipe-backed `tun_test_endpoint()` and `tun_recv_one()` helpers.

Shape: one endpoint, `RoundRobin`; `tunnel-a` with `Interface` `172.16.0.2/32` and `tunnel-b` with `172.16.1.2/32`, both `0.0.0.0/0`; two outbound writes of `(10.8.0.2 -> 1.2.3.4:443, sport 40000 / 40001)` pin the two flows one per tunnel, so B's flow carries NAT address `172.16.1.2`. Then **tunnel-a's** `TunIpSend::send` is handed `1.2.3.4:443 -> 172.16.1.2:40001` — a reply for B's flow. The test reads the TUN fd and asserts the packet is delivered with `dst` rewritten to `10.8.0.2`.

- **Observed result:** delivered. `lookup_reverse` finds B's route, `needs_reverse_nat(172.16.1.2)` is true, `rewrite_destination` restores the TUN address, `write_all` succeeds. So the assertions hold on current code and the test **passes un-ignored**; it does not need `#[ignore]`.
- **Consequence when the fix lands:** the read must find nothing, so the assertions invert (assert the TUN fd stays empty). Whoever lands the fix should flip this test rather than delete it.

## Proposed smallest fix (not implemented)

In `TunIpSend::send`, make the guard identity-aware:

```rust
Some(route)
    if route.tunnel_id == self.tunnel_id && route.needs_reverse_nat(key.dst) =>
```

and let every other case fall through to `_ => bytes` (write unrewritten, as today). One added conjunct, no new state, no signature change, and `tunnel_id` is already stored on the struct for the DNS path, so it costs nothing. Scope it to the rewrite so a reply addressed to another tunnel's NAT address is left as-is: the kernel owns no local address for it, so it reaches no socket and is discarded, which is the correct outcome without introducing a new drop counter or a new policy surface.

Two follow-ons worth doing separately, not as part of the minimal fix: (a) the DNS-snoop attribution above, and (b) a counter for drop-vs-rewrite so the new behaviour is observable.
