//! Proxy connector and routing abstractions.
//!
//! Defines traits and concrete types bridging proxy client requests (SOCKS5 and HTTP CONNECT)
//! to userspace network stacks ([`VirtualNetworkStack`]), direct connections, or multi-tunnel pools.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use smallvec::SmallVec;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::{AuthMode, PoolStrategy};
use crate::netstack::{DEFAULT_CONNECT_TIMEOUT, VirtualNetworkStack, VirtualUdpSocket};

/// Maximum number of candidate IP addresses attempted per resolved domain.
pub(crate) const MAX_CANDIDATE_IPS: usize = 8;

/// Maximum number of tunnel attempts for pool selectors (`round-robin`, `random`, `least-conn`, `auto`, `tag`).
pub(crate) const MAX_POOL_FAILOVER_ATTEMPTS: usize = 3;

/// Maximum total elapsed time spent failing over across pool tunnels for a single connect request.
pub(crate) const MAX_POOL_FAILOVER_BUDGET: Duration = Duration::from_millis(3500);

/// Per-attempt deadline for one pool dial inside the failover budget.
///
/// A live tunnel's handshake + TCP connect normally finishes in well
/// under a second (median ~90 ms in the 2000-request measurement), so
/// 1.25 s leaves ample headroom while guaranteeing the outer failover
/// loop still has budget for two more attempts. A dormant tunnel whose
/// handshake is lost waits 5 s for the WireGuard rekey timer — far
/// past this deadline — so capping the attempt is what lets the race
/// (below) rescue the request instead of burning the whole budget.
pub(crate) const FIRST_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1250);

/// Stagger before hedging a dormant first leg (RFC 8305 Connection
/// Attempt Delay, 250 ms). A live first leg is never hedged: only a
/// dormant or unknown leg gets a second tunnel racing it.
pub(crate) const RACE_STAGGER: Duration = Duration::from_millis(250);

/// Minimum timeout budget allocated to each candidate dial/send attempt while budget remains.
pub(crate) const MIN_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(250);

/// Daemon-generated ids for the race trace (GPT round 12): one
/// `connect_id` per CONNECT, one `race_id` per pool race (each
/// failover attempt runs its own race). Monotonic counters — the id
/// is the join key the client↔daemon join never had, so the parser
/// can group legs and attempts without timestamps.
static NEXT_CONNECT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_RACE_ID: AtomicU64 = AtomicU64::new(1);

/// Default overall timeout budget for validated multi-address UDP datagram sends.
pub(crate) const DEFAULT_UDP_SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// Returns `true` if `v4` is a forbidden IPv4 destination: unspecified
/// (`0.0.0.0/8` — the whole /8, not just `0.0.0.0` itself), loopback,
/// private (RFC1918), link-local, multicast, broadcast, shared/CGNAT
/// (`100.64.0.0/10`), benchmarking (`198.18.0.0/15`), and reserved
/// (`240.0.0.0/4`) (audit run-3 #6).
///
/// The CGNAT/benchmarking/reserved ranges use manual octet checks: the
/// `std` helpers (`is_shared`, `is_benchmarking`, `is_reserved`) are
/// still unstable on this toolchain, and each range is a couple of
/// integer comparisons.
pub(crate) const fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || (o[0] == 100 && o[1] >= 64 && o[1] <= 127)
        || (o[0] == 198 && o[1] >= 18 && o[1] <= 19)
        || o[0] >= 240
}

/// Returns `true` if `ip` is an unsafe/forbidden proxy destination:
/// - IPv4: unspecified (`0.0.0.0/8`), loopback (`127.0.0.0/8`), private/RFC1918 (`10/8`,
///   `172.16/12`, `192.168/16`), link-local (`169.254.0.0/16`), multicast (`224.0.0.0/4`),
///   broadcast (`255.255.255.255`), shared/CGNAT (`100.64.0.0/10`), benchmarking
///   (`198.18.0.0/15`), reserved (`240.0.0.0/4`). Loopback and RFC1918 destinations would reach services
///   on the tunnel peer's loopback/LAN, not the public internet, so a proxy client must
///   not be able to name them (audit run-1,
///   `proxy.destination.ipv4-loopback-rfc1918-not-forbidden`); the CGNAT/benchmarking/
///   reserved ranges are likewise peer-side infrastructure, not public destinations
///   (audit run-3 #6).
/// - IPv6: loopback (`::1`), unspecified (`::`), link-local (`fe80::/10`), Unique Local (`fc00::/7`),
///   multicast (`ff00::/8`), deprecated site-local (`fec0::/10`), IPv4-mapped IPv6 (`::ffff:0:0/96`),
///   NAT64 well-known prefix (`64:ff9b::/96`), 6to4 (`2002::/16`), and Teredo (`2001::/32`)
///   when embedding a forbidden IPv4 address.
pub(crate) const fn is_forbidden_destination_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(v4);
            }
            let segs = v6.segments();
            // Deprecated IPv4-compatible IPv6 (::a.b.c.d, ::/96) embeds an
            // IPv4 address; apply the same IPv4 policy so e.g. ::127.0.0.1
            // or ::10.0.0.1 cannot bypass the destination filter.
            if segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
            {
                let o = v6.octets();
                return is_forbidden_ipv4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
            }
            // NAT64 well-known prefix 64:ff9b::/96
            if segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
            {
                let o = v6.octets();
                let embedded_v4 = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
                return is_forbidden_ipv4(embedded_v4);
            }
            // 6to4 2002::/16: the embedded IPv4 address is segments 1-2.
            if segs[0] == 0x2002 {
                let embedded_v4 = Ipv4Addr::new(
                    (segs[1] >> 8) as u8,
                    segs[1] as u8,
                    (segs[2] >> 8) as u8,
                    segs[2] as u8,
                );
                return is_forbidden_ipv4(embedded_v4);
            }
            // Teredo 2001::/32: the embedded client IPv4 address is the
            // last 32 bits, XORed with 0xffffffff (RFC 4380).
            if segs[0] == 0x2001 && segs[1] == 0 {
                let xored = ((segs[6] as u32) << 16) | (segs[7] as u32);
                let client = !xored;
                let embedded_v4 = Ipv4Addr::new(
                    (client >> 24) as u8,
                    (client >> 16) as u8,
                    (client >> 8) as u8,
                    client as u8,
                );
                return is_forbidden_ipv4(embedded_v4);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfec0
        }
    }
}

/// Parse an IP literal that may appear inside a domain/host field (e.g. `127.0.0.1`, `::1`, `[::1]`).
pub(crate) fn parse_domain_ip_literal(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(v6) = inner.parse::<Ipv6Addr>()
    {
        return Some(IpAddr::V6(v6));
    }
    None
}

/// Validate a target domain name against DNS length limits and unsafe ASCII control/whitespace characters.
pub(crate) fn is_valid_target_domain(domain: &str) -> bool {
    if domain.is_empty()
        || domain
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    let clean = domain.strip_suffix('.').unwrap_or(domain);
    if clean.is_empty() || clean.len() > 253 {
        return false;
    }
    clean
        .split('.')
        .all(|label| !label.is_empty() && label.len() <= 63)
}

/// Target destination requested by a proxy client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    /// Direct IP socket address (IPv4 or IPv6).
    Ip(SocketAddr),
    /// Fully qualified domain name and destination port.
    Domain(String, u16),
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(addr) => write!(f, "{addr}"),
            Self::Domain(domain, port) => write!(f, "{domain}:{port}"),
        }
    }
}

/// Helper trait combining [`AsyncRead`], [`AsyncWrite`], [`Send`], and [`Unpin`].
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncReadWrite for T {}

/// Dynamically dispatched asynchronous bidirectional byte stream.
pub type DynStream = Box<dyn AsyncReadWrite>;

/// Future returned by [`ProxyUdpSocket::recv_from`].
pub type RecvFromFut<'a> =
    Pin<Box<dyn Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>>;

/// Future returned by [`ProxyTunnelTarget::udp_bind`].
pub type UdpBindFut<'a> =
    Pin<Box<dyn Future<Output = io::Result<Box<dyn ProxyUdpSocket>>> + Send + 'a>>;

/// Future returned by [`TunnelRouter::select_tunnel`].
pub type SelectTunnelFut<'a> =
    Pin<Box<dyn Future<Output = io::Result<Arc<dyn ProxyTunnelTarget>>> + Send + 'a>>;

/// Future returned by [`ProxyTunnelTarget::resolve_all_in_tunnel`].
pub type ResolveAllFut<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>>;

/// Trait abstracting a virtual or physical UDP socket used by proxy relays.
pub trait ProxyUdpSocket: Send + Sync {
    /// Send a UDP datagram to the specified destination.
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;

    /// Receive a UDP datagram into the provided buffer.
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> RecvFromFut<'a>;

    /// Returns the bound local port of this UDP socket.
    fn local_port(&self) -> u16;
}

impl ProxyUdpSocket for VirtualUdpSocket {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move { self.send_to(buf, target).await })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>> {
        Box::pin(async move { self.recv_from(buf).await })
    }

    fn local_port(&self) -> u16 {
        self.local_port()
    }
}

impl ProxyUdpSocket for tokio::net::UdpSocket {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move { Self::send_to(self, buf, target).await })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>> {
        Box::pin(async move { Self::recv_from(self, buf).await })
    }

    fn local_port(&self) -> u16 {
        self.local_addr().map_or(0, |a| a.port())
    }
}

/// Abstract tunnel connector capable of establishing TCP streams, binding UDP sockets,
/// and resolving domain names through a WireGuard tunnel.
pub trait ProxyTunnelTarget: Send + Sync {
    /// Connect a TCP stream to the destination IP and port.
    fn tcp_connect<'a>(
        &'a self,
        dst: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<DynStream>> + Send + 'a>>;

    /// Bind a UDP socket in the tunnel.
    fn udp_bind(&self, local_port: u16) -> UdpBindFut<'_>;

    /// Resolve a domain name inside the tunnel.
    fn resolve_in_tunnel<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<IpAddr>> + Send + 'a>>;

    /// Resolve a domain name inside the tunnel, returning all candidate IP addresses.
    fn resolve_all_in_tunnel<'a>(&'a self, domain: &'a str) -> ResolveAllFut<'a> {
        Box::pin(async move { Ok(vec![self.resolve_in_tunnel(domain).await?]) })
    }

    /// Maximum total timeout budget for connecting across candidate addresses.
    fn connect_timeout(&self) -> Duration {
        DEFAULT_CONNECT_TIMEOUT
    }

    /// Optional identifier of the underlying tunnel for deduplicating pool failover attempts.
    fn tunnel_id(&self) -> Option<&str> {
        None
    }

    /// Record that an in-flight attempt through this target was aborted
    /// before it could deliver a verdict — for example, cut off by the
    /// pool failover budget or by a per-candidate connect timeout.
    /// An aborted attempt counts as a failed attempt for
    /// circuit-breaker purposes, so a `HalfOpen` trial resolves as a
    /// failure (back to `Unhealthy` with a fresh cooldown) instead of
    /// lingering undecided forever while every later request burns the
    /// full budget again. The default implementation does nothing;
    /// targets without health tracking keep it.
    fn note_attempt_aborted(&self) {}

    /// Whether this target is backed by a tunnel with a live session
    /// right now — recently proven by real traffic, so selecting it
    /// avoids paying a fresh activation + handshake inside the
    /// caller's failover budget. Pool selection prefers live targets
    /// and falls back to any registered target when none is live. The
    /// default is `false`: targets without liveness knowledge are
    /// eligible but never preferred.
    fn is_live(&self) -> bool {
        false
    }

    /// Live count of smoltcp SYN retransmits observed on this
    /// target's stack (the bridge's `syn_retransmits` counter), or
    /// `None` when the target has no userspace stack to sample (a
    /// direct target, or a test double). The race trace samples this
    /// at leg start and leg end; the delta is the leg's
    /// `tcp_syn_retransmitted_count`. The counter is per-stack, not
    /// per-leg, so concurrent dials on the same tunnel inflate a
    /// leg's delta — the count is a window observation, not an exact
    /// per-leg attribution.
    fn bridge_syn_retransmits(&self) -> Option<u64> {
        None
    }
}

/// Filter out forbidden destination IPs and cap candidates at [`MAX_CANDIDATE_IPS`],
/// preserving the caller's address-family priority ordering.
fn collect_bounded_candidates<I>(iter: I) -> Vec<SocketAddr>
where
    I: IntoIterator<Item = SocketAddr>,
{
    iter.into_iter()
        .filter(|addr| !is_forbidden_destination_ip(addr.ip()))
        .take(MAX_CANDIDATE_IPS)
        .collect()
}

/// Build bounded TCP socket candidates from validated IP addresses while preserving order.
pub(crate) fn bound_candidate_addrs(ips: &[IpAddr], port: u16) -> Vec<SocketAddr> {
    collect_bounded_candidates(ips.iter().copied().map(|ip| SocketAddr::new(ip, port)))
}

/// Filter and bound UDP target socket addresses to [`MAX_CANDIDATE_IPS`] while preserving order.
pub(crate) fn bound_candidate_socket_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    collect_bounded_candidates(addrs.iter().copied())
}

/// Compute the timeout budget for the next candidate attempt given the overall deadline.
///
/// Returns `None` once the total deadline has elapsed.
pub(crate) fn next_attempt_timeout(
    deadline: tokio::time::Instant,
    remaining_attempts: usize,
) -> Option<Duration> {
    let remaining_budget = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining_budget.is_zero() || remaining_attempts == 0 {
        return None;
    }
    let divisor = u32::try_from(remaining_attempts).unwrap_or(u32::MAX);
    let fair_share = remaining_budget / divisor;
    Some(fair_share.max(MIN_ATTEMPT_TIMEOUT).min(remaining_budget))
}

fn empty_candidates_error(was_empty: bool, action: &str) -> io::Error {
    if was_empty {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no candidate IP addresses to {action}"),
        )
    } else {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("all candidate IP addresses for {action} are forbidden"),
        )
    }
}

/// Resolve `domain` via `tunnel` and fail-closed reject if ANY returned IP is forbidden.
pub(crate) async fn resolve_and_validate_domain(
    tunnel: &dyn ProxyTunnelTarget,
    domain: &str,
) -> io::Result<Vec<IpAddr>> {
    let ips = tunnel.resolve_all_in_tunnel(domain).await?;
    if ips.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no IP addresses resolved for '{domain}'"),
        ));
    }
    if ips.iter().copied().any(is_forbidden_destination_ip) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("blocked forbidden destination IP in DNS response for '{domain}'"),
        ));
    }
    Ok(ips)
}

/// Categorized error from [`connect_via_router`] so protocol handlers can emit accurate status codes.
#[derive(Debug)]
pub(crate) enum RouterConnectError {
    SelectTunnel(io::Error),
    ForbiddenDestination(io::Error),
    DnsResolution(io::Error),
    TcpConnect(io::Error),
}

/// Whether a terminal [`RouterConnectError`] deserves the WARN in
/// [`log_terminal_connect_failure`]: only failures no other layer
/// warns about. The listener warns on `TimedOut` errors (that is where
/// the "pool failover budget exceeded" line comes from) and the
/// protocol handlers warn on tunnel-selection failures, so those are
/// excluded here — otherwise one failed connection would emit two WARN
/// lines. A forbidden destination is a deterministic policy rejection,
/// not a proxy failure, so it stays at the listener's debug line.
///
/// `pub(crate)` so the gating can be unit-tested directly.
pub(crate) fn should_warn_terminal_failure(error: &RouterConnectError) -> bool {
    match error {
        RouterConnectError::TcpConnect(e) | RouterConnectError::DnsResolution(e) => {
            e.kind() != io::ErrorKind::TimedOut
        }
        RouterConnectError::SelectTunnel(_) | RouterConnectError::ForbiddenDestination(_) => false,
    }
}

/// Log a terminal proxy-connection failure with enough context to
/// classify it in the next measurement run: which pool/tunnel
/// selector, which target, which tunnels were tried, how many attempts
/// ran, and the error itself. Without this line, a fast TCP refusal
/// or reset (or a DNS failure after all attempts) surfaced only as a
/// debug "connection ended" line with no target or tunnel context —
/// which is why the 0.25s/0.35s failures in the 2000-request
/// measurement could not be classified. One line per failed
/// connection, never per attempt: at the measured 0.15% failure rate
/// this is rare and actionable (WARN), not noise.
fn log_terminal_connect_failure(
    selector: &TunnelSelector,
    target: &TargetAddr,
    tried_ids: &[String],
    attempts: usize,
    error: &RouterConnectError,
) {
    if !should_warn_terminal_failure(error) {
        return;
    }
    let (kind, inner) = match error {
        RouterConnectError::TcpConnect(e) => ("tcp_connect", e),
        RouterConnectError::DnsResolution(e) => ("dns_resolution", e),
        RouterConnectError::SelectTunnel(_) | RouterConnectError::ForbiddenDestination(_) => {
            return;
        }
    };
    tracing::warn!(
        selector = ?selector,
        target = %target,
        tried_tunnels = ?tried_ids,
        attempts = attempts,
        error_kind = kind,
        "proxy connection failed: {inner}"
    );
}

/// Select a tunnel (with failover across healthy pool tunnels on transient DNS/connect failures)
/// and establish a validated TCP stream to `target`.
///
/// Returns the stream plus the id of the tunnel that served the
/// connection (the last id in the attempt list), so protocol handlers
/// can name the tunnel in post-grant session logging — a stream alone
/// carries no tunnel identity — plus the per-CONNECT probe trace
/// (pre-resolve timing, race legs, stage durations), which is also
/// logged at debug on every return.
///
/// `exclude_tunnel` names a tunnel that must never be selected on
/// this call: a zero-response retry re-dials after that tunnel closed
/// the session with no data, so reusing it would replay the request
/// into the same dead session. An excluded tunnel is skipped before
/// dialing (it is not counted as an attempt); the skip is bounded by
/// the attempt budget, so a single-tunnel pool fails fast with
/// `NotConnected` instead of selecting forever. `None` is the
/// ordinary first dial.
///
/// `credentials` are forwarded to [`TunnelRouter::select_tunnel`] so a
/// router can verify them against the tunnel it finally selects.
///
/// Peer-less variant of [`connect_via_router_for_peer`], kept for the
/// in-process tests that drive the connect path without a TCP client.
#[cfg(test)]
pub(crate) async fn connect_via_router(
    router: &Arc<dyn TunnelRouter>,
    selector: &TunnelSelector,
    target: &TargetAddr,
    credentials: Option<(&str, &str)>,
    exclude_tunnel: Option<&str>,
) -> Result<(DynStream, Option<String>, ConnectTrace), RouterConnectError> {
    connect_via_router_for_peer(router, selector, target, credentials, exclude_tunnel, None).await
}

/// The client behind one connect attempt: the credential pair it
/// presented and its source IP. Bundled because the connect path already
/// spends its argument budget on the router, selector, target, exclusion
/// and trace, and because a router that re-verifies the password at
/// selection time needs both together to charge a rejected guess to the
/// source (audit run-2,
/// `proxy.auth.per-tunnel-selection-check-unrate-limited`).
#[derive(Clone, Copy)]
pub(crate) struct Caller<'a> {
    pub credentials: Option<(&'a str, &'a str)>,
    pub peer_ip: Option<IpAddr>,
}

/// [`connect_via_router`] with the client's source IP: a router that
/// re-verifies the presented password at selection time charges a
/// rejection to that IP, so the per-tunnel password cannot be guessed
/// without limit (audit run-2,
/// `proxy.auth.per-tunnel-selection-check-unrate-limited`).
pub(crate) async fn connect_via_router_for_peer(
    router: &Arc<dyn TunnelRouter>,
    selector: &TunnelSelector,
    target: &TargetAddr,
    credentials: Option<(&str, &str)>,
    exclude_tunnel: Option<&str>,
    peer_ip: Option<IpAddr>,
) -> Result<(DynStream, Option<String>, ConnectTrace), RouterConnectError> {
    let started = Instant::now();
    let mut trace = ConnectTrace {
        connect_id: NEXT_CONNECT_ID.fetch_add(1, Ordering::Relaxed),
        started: Some(started),
        ..Default::default()
    };
    let result = connect_via_router_inner(
        router,
        selector,
        target,
        Caller {
            credentials,
            peer_ip,
        },
        exclude_tunnel,
        &mut trace,
    )
    .await;
    trace.total_ms = duration_ms(started, Instant::now());
    log_connect_trace(target, &trace);
    result.map(|(stream, tunnel_id)| (stream, tunnel_id, trace))
}

/// One debug line per CONNECT with the probe trace: pre-resolve timing
/// and the race legs' stage durations and outcomes. The analysis counts
/// these lines by leg outcome and stage duration.
fn log_connect_trace(target: &TargetAddr, trace: &ConnectTrace) {
    tracing::debug!(
        target = %target,
        total_ms = trace.total_ms,
        preresolve_ms = trace.preresolve_ms,
        preresolve_failed = trace.preresolve_failed,
        attempts = trace.attempts,
        winner_leg = ?trace.winner_leg,
        leg1_tunnel = trace.first_leg.tunnel_id.as_deref(),
        leg1_dns_ms = trace.first_leg.dns_ms,
        leg1_tcp_ms = trace.first_leg.tcp_ms,
        leg1_outcome = ?trace.first_leg.outcome,
        leg2_tunnel = trace.second_leg.as_ref().and_then(|leg| leg.tunnel_id.as_deref()),
        leg2_dns_ms = trace.second_leg.as_ref().and_then(|leg| leg.dns_ms),
        leg2_tcp_ms = trace.second_leg.as_ref().and_then(|leg| leg.tcp_ms),
        leg2_outcome = ?trace.second_leg.as_ref().map(|leg| leg.outcome),
        connect_id = trace.connect_id,
        "connect trace"
    );
}

/// Pre-resolve a domain target on the selected live tunnel, and time
/// it for the probe trace.
///
/// The selection runs first so the query egresses only via the tunnel
/// the caller will actually use (audit run-3 #7: the old pre-resolve
/// asked the router for a live target with no selector binding, so the
/// query egressed via whatever warm-list tunnel happened to be live,
/// even for a client whose credentials the selected tunnel rejects).
/// The pre-resolve still only runs on a live tunnel: the singleflight
/// query must never go through a cold tunnel. The measured failure was
/// one cold-tunnel query timing out (1 s DNS deadline vs a handshake
/// that takes longer) and fanning out to 31 waiters in 38 ms — every
/// one of them logging a WARN on attempt 1/3. A pre-resolve on the
/// selected live tunnel populates the shared cache, so the race legs
/// hit the LRU fast-path instead of creating a cell on a cold tunnel;
/// when the domain is already cached this is just the LRU lookup. A
/// pre-resolve failure is best-effort and falls through to the per-leg
/// resolve, so a selected tunnel that is not live behaves exactly as
/// before. The failover deadline is created after this, so the
/// pre-resolve never eats the race budget.
///
/// The selected target is returned so the caller dials its first
/// attempt through the same tunnel: the DNS cache is per-tunnel
/// (audit run-3 #4), so re-selecting for the dial paid the resolve a
/// second time on a different tunnel whose cache the pre-resolve had
/// not populated — measured on Colab pool-all (199 tunnels, 16
/// workers) as 18-19 DNS timeouts per 64-request run. `None` for IP
/// targets (no pre-resolve, selection happens in the dial loop) and
/// when the selection landed on the excluded tunnel.
async fn preresolve_on_selected_live_tunnel(
    router: &Arc<dyn TunnelRouter>,
    selector: &TunnelSelector,
    target: &TargetAddr,
    caller: Caller<'_>,
    exclude_tunnel: Option<&str>,
    trace: &mut ConnectTrace,
) -> Result<Option<Arc<dyn ProxyTunnelTarget>>, RouterConnectError> {
    let TargetAddr::Domain(domain, _) = target else {
        return Ok(None);
    };
    let selected = router
        .select_tunnel_for_peer(selector, caller.credentials, caller.peer_ip)
        .await
        .map_err(RouterConnectError::SelectTunnel)?;
    if selected.tunnel_id() == exclude_tunnel {
        return Ok(None);
    }
    if selected.is_live() {
        let started = Instant::now();
        let preresolved = resolve_and_validate_domain(selected.as_ref(), domain).await;
        trace.preresolve_ms = Some(duration_ms(started, Instant::now()));
        if let Err(e) = preresolved {
            trace.preresolve_failed = true;
            tracing::debug!(
                "live pre-resolve of '{domain}' failed ({}); falling back to per-leg resolve",
                e
            );
        }
    }
    Ok(Some(selected))
}

/// Run one dial without the fix6 race (single-attempt path): fill the
/// trace's first leg from the dial stages and return the stream.
/// `tried_ids` supplies the winner id, as in the race path.
async fn dial_single_attempt(
    target_tunnel: &Arc<dyn ProxyTunnelTarget>,
    target: &TargetAddr,
    attempt: usize,
    max_attempts: usize,
    tried_ids: &[String],
    trace: &mut ConnectTrace,
) -> Result<(DynStream, Option<String>), RouterConnectError> {
    let mut stages = DialStages::default();
    let result =
        connect_target_single(target_tunnel, target, attempt, max_attempts, &mut stages).await;
    let outcome = match &result {
        Ok(_) => LegOutcomeKind::Won,
        Err(err) => leg_outcome_from_error(err),
    };
    trace.first_leg = leg_trace(
        target_tunnel.tunnel_id().map(str::to_string),
        &stages,
        outcome,
    );
    trace.winner_leg = None;
    result.map(|stream| (stream, tried_ids.last().cloned()))
}

/// Terminal failure after the failover loop: the last error, or a
/// pool-empty error when no attempt ran. Logs the WARN the next
/// measurement run classifies on.
fn failover_terminal_error(
    selector: &TunnelSelector,
    target: &TargetAddr,
    tried_ids: &[String],
    attempts_run: usize,
    last_err: Option<RouterConnectError>,
) -> RouterConnectError {
    let err = last_err.unwrap_or_else(|| {
        RouterConnectError::SelectTunnel(io::Error::new(
            io::ErrorKind::NotConnected,
            "no healthy tunnels available in pool",
        ))
    });
    log_terminal_connect_failure(selector, target, tried_ids, attempts_run, &err);
    err
}

/// Inner connect loop for [`connect_via_router`]; fills `trace` as it
/// goes (pre-resolve timing, final attempt's race legs).
#[allow(
    clippy::too_many_lines,
    reason = "connect path keeps pre-resolve, failover loop, hedge launch and trace recording in one flow"
)]
async fn connect_via_router_inner(
    router: &Arc<dyn TunnelRouter>,
    selector: &TunnelSelector,
    target: &TargetAddr,
    caller: Caller<'_>,
    exclude_tunnel: Option<&str>,
    trace: &mut ConnectTrace,
) -> Result<(DynStream, Option<String>), RouterConnectError> {
    // Select and verify the tunnel before any DNS leaves the daemon.
    let mut preselected =
        preresolve_on_selected_live_tunnel(router, selector, target, caller, exclude_tunnel, trace)
            .await?;
    let max_attempts = if matches!(selector, TunnelSelector::ById(_)) {
        1
    } else {
        MAX_POOL_FAILOVER_ATTEMPTS
    };

    let mut last_err: Option<RouterConnectError> = None;
    let mut tried_ids: SmallVec<[String; MAX_POOL_FAILOVER_ATTEMPTS]> = SmallVec::new();
    let mut attempts_run = 0;
    let mut excluded_skips = 0;
    let failover_deadline = tokio::time::Instant::now() + MAX_POOL_FAILOVER_BUDGET;
    for attempt in 0..max_attempts {
        if !within_failover_budget(attempt, failover_deadline) {
            break;
        }
        attempts_run += 1;
        trace.attempts = attempts_run;
        // First attempt dials the pre-resolve tunnel; later attempts select fresh.
        let target_tunnel = match preselected.take() {
            Some(t) => t,
            None => match router
                .select_tunnel_for_peer(selector, caller.credentials, caller.peer_ip)
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    // A credential failure is terminal and must not be masked
                    // by an earlier attempt's error: the client presented
                    // credentials the selected tunnel rejects.
                    if e.kind() == io::ErrorKind::PermissionDenied {
                        return Err(RouterConnectError::SelectTunnel(e));
                    }
                    let err = last_err.unwrap_or(RouterConnectError::SelectTunnel(e));
                    log_terminal_connect_failure(selector, target, &tried_ids, attempts_run, &err);
                    return Err(err);
                }
            },
        };

        if let Some(id) = target_tunnel.tunnel_id() {
            if Some(id) == exclude_tunnel {
                // The pool returned the tunnel this call must not
                // reuse. Select again instead of dialing it; the skip
                // is bounded so a pool with no other tunnel fails
                // fast instead of selecting forever.
                excluded_skips += 1;
                if excluded_skips >= max_attempts {
                    return Err(RouterConnectError::SelectTunnel(io::Error::new(
                        io::ErrorKind::NotConnected,
                        format!("no healthy tunnels available excluding '{id}'"),
                    )));
                }
                continue;
            }
            if tried_ids.iter().any(|prev| prev == id) {
                break;
            }
            tried_ids.push(id.to_string());
        }

        let attempt_res = if max_attempts > 1 {
            let remaining =
                failover_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let race = LegRace {
                router,
                selector,
                target,
                credentials: caller.credentials,
                peer_ip: caller.peer_ip,
                exclude_tunnel,
                deadline: failover_deadline,
                attempt,
                max_attempts,
                race_id: NEXT_RACE_ID.fetch_add(1, Ordering::Relaxed),
                connect_id: trace.connect_id,
                connect_started: trace.started.unwrap_or_else(Instant::now),
            };
            race.race_traced(target_tunnel, &mut tried_ids, trace).await
        } else {
            dial_single_attempt(
                &target_tunnel,
                target,
                attempt,
                max_attempts,
                &tried_ids,
                trace,
            )
            .await
        };

        match attempt_res {
            Ok((stream, winner)) => return Ok((stream, winner)),
            Err(err @ RouterConnectError::ForbiddenDestination(_)) => return Err(err),
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    Err(failover_terminal_error(
        selector,
        target,
        &tried_ids,
        attempts_run,
        last_err,
    ))
}

/// Which leg of a pool race an outcome belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RaceLeg {
    First,
    Second,
}

/// Outcome of one race leg, for the per-CONNECT probe trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum LegOutcomeKind {
    /// The leg never ran (selection failed before any dial).
    #[default]
    NotRun,
    /// The leg's dial completed first and served the connection.
    Won,
    /// The TCP dial failed (refused, reset, unreachable).
    TcpFailed,
    /// The domain resolve failed (timeout or error).
    DnsFailed,
    /// The leg hit the per-leg timeout (1.25 s).
    TimedOut,
    /// The leg was still running when the other leg won; cancelled.
    Aborted,
    /// The destination was rejected by policy.
    Forbidden,
}

impl LegOutcomeKind {
    /// Snake-case name for the race trace line (`leg_terminal_reason`).
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotRun => "not_run",
            Self::Won => "won",
            Self::TcpFailed => "tcp_failed",
            Self::DnsFailed => "dns_failed",
            Self::TimedOut => "timed_out",
            Self::Aborted => "aborted",
            Self::Forbidden => "forbidden",
        }
    }
}

/// Why one race leg launched (race trace `leg_launch_reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum LegLaunchReason {
    /// First leg: starts with the race.
    #[default]
    Immediate,
    /// Hedge leg: the stagger elapsed with the first leg unfinished.
    HedgeStagger,
    /// Hedge leg: the first leg failed fast.
    HedgeFastFailure,
}

impl LegLaunchReason {
    /// Snake-case name for the race trace line.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::HedgeStagger => "hedge_stagger",
            Self::HedgeFastFailure => "hedge_fast_failure",
        }
    }
}

/// Why the hedge leg never launched (race trace
/// `leg2_skipped_reason`). Determined at race completion by
/// [`determine_leg2_skip_reason`]: the hedge-deadline arm is
/// disabled while the first leg is live, so the reason is only
/// knowable once the race has ended and leg1's TCP state at the
/// stagger is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Leg2SkippedReason {
    /// Leg1's TCP connected at or before the stagger elapsed.
    FirstTcpConnected,
    /// Leg1's tunnel was live, so the hedge was suppressed, and its
    /// TCP was still pending when the stagger elapsed.
    FirstTunnelHealthyButTcpPending,
    /// Leg1 terminated (failed or timed out) before the stagger
    /// elapsed while the live-gate suppressed the hedge.
    FirstLegFailedFast,
    /// The hedge selection found no distinct tunnel.
    NoAlternateTunnel,
    /// The race ended before the stagger elapsed with the first leg
    /// neither live nor finished: no limiter explains the
    /// suppression. No global race limiter exists today, so this is
    /// the catch-all for a future limiter — a hedge suppressed for
    /// an unclassified reason surfaces here instead of being
    /// mislabelled as one of the known reasons.
    GlobalRaceLimit,
    /// Leg1 timed out before the stagger could fire: the remaining
    /// failover budget was already shorter than the stagger.
    AttemptBudgetExhausted,
}

impl Leg2SkippedReason {
    /// Snake-case name for the race trace line.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::FirstTcpConnected => "first_tcp_connected",
            Self::FirstTunnelHealthyButTcpPending => "first_tunnel_healthy_but_tcp_pending",
            Self::FirstLegFailedFast => "first_leg_failed_fast",
            Self::NoAlternateTunnel => "no_alternate_tunnel",
            Self::GlobalRaceLimit => "global_race_limit",
            Self::AttemptBudgetExhausted => "attempt_budget_exhausted",
        }
    }
}

/// Inputs to [`determine_leg2_skip_reason`], bundled so the pure
/// function stays under the argument limit. All timestamps are
/// milliseconds since the CONNECT started.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SkipReasonInputs {
    pub(crate) hedge_select_failed: bool,
    pub(crate) first_is_live: bool,
    pub(crate) tcp_connected_at_ms: Option<u64>,
    pub(crate) stagger_elapsed_at_ms: u64,
    pub(crate) first_terminal_at_ms: Option<u64>,
    pub(crate) first_outcome: Option<LegOutcomeKind>,
    pub(crate) first_leg_timeout_ms: u64,
}

/// Decide why leg2 never launched, from the race's end state. Only
/// called when no hedge leg spawned. A leg1 TCP completion at or
/// before the stagger means the hedge was never needed; a leg1 that
/// ended before the stagger means the race was already over; a live
/// first leg still pending at the stagger is the GPT round-12
/// predicate case — the tunnel was healthy but the TCP handshake
/// had not completed.
pub(crate) fn determine_leg2_skip_reason(inputs: &SkipReasonInputs) -> Leg2SkippedReason {
    if inputs.hedge_select_failed {
        return Leg2SkippedReason::NoAlternateTunnel;
    }
    if inputs
        .tcp_connected_at_ms
        .is_some_and(|connected| connected <= inputs.stagger_elapsed_at_ms)
    {
        return Leg2SkippedReason::FirstTcpConnected;
    }
    if inputs
        .first_terminal_at_ms
        .is_some_and(|terminal| terminal < inputs.stagger_elapsed_at_ms)
    {
        match inputs.first_outcome {
            Some(LegOutcomeKind::Won) => return Leg2SkippedReason::FirstTcpConnected,
            Some(LegOutcomeKind::TimedOut)
                if !inputs.first_is_live
                    && inputs.first_leg_timeout_ms
                        < u64::try_from(RACE_STAGGER.as_millis()).unwrap_or(u64::MAX) =>
            {
                return Leg2SkippedReason::AttemptBudgetExhausted;
            }
            _ => return Leg2SkippedReason::FirstLegFailedFast,
        }
    }
    if inputs.first_is_live {
        Leg2SkippedReason::FirstTunnelHealthyButTcpPending
    } else {
        Leg2SkippedReason::GlobalRaceLimit
    }
}

/// Retransmits observed on a leg's tunnel between its start and end
/// bridge-counter samples. `None` when the target exposes no
/// counter (a direct target or test double); saturating so a counter
/// reset can never underflow.
pub(crate) const fn syn_retransmit_delta(start: Option<u64>, end: Option<u64>) -> Option<u64> {
    match (start, end) {
        (Some(start), Some(end)) => Some(end.saturating_sub(start)),
        _ => None,
    }
}

/// One race leg's history (GPT round 12): every leg of every
/// attempt is retained, independently of the per-CONNECT trace
/// (which still keeps only the final attempt's legs). All `*_at`
/// values are milliseconds since the CONNECT started, so the
/// parser can compare legs without a clock.
///
/// Three GPT fields are deliberately ABSENT — they cannot be
/// observed at leg level with the current stack, and are never
/// fabricated. `tcp_syn_emitted_at` is unmeasured because smoltcp
/// emits the SYN inside the interface poll, not in the dial future,
/// and no per-socket emission hook exists (the bridge sees SYNs
/// without leg attribution). `tcp_synack_received_at` is unmeasured
/// because the SYN-ACK is processed inside the stack reactor; the
/// dial future only observes `Established` (`tcp_connected_at`
/// bounds it from above). `tcp_syn_retransmitted_at` is unmeasured
/// because no per-retransmit timestamps exist; the bridge counter
/// only yields a count, so the leg carries
/// `tcp_syn_retransmitted_count` instead (a window sample off the
/// shared per-stack counter).
/// Aborted legs carry no DNS/TCP stage times: their stages die
/// with the aborted task, so those fields stay absent.
#[derive(Debug, Clone, Default)]
pub(crate) struct RaceLegTrace {
    pub(crate) race_id: u64,
    pub(crate) connect_id: u64,
    pub(crate) attempt_index: usize,
    pub(crate) leg_index: usize,
    pub(crate) tunnel_id: Option<String>,
    pub(crate) candidate_selection_source: &'static str,
    pub(crate) leg_launch_reason: LegLaunchReason,
    pub(crate) race_started_at_ms: u64,
    pub(crate) leg_scheduled_at_ms: u64,
    pub(crate) leg_started_at_ms: Option<u64>,
    pub(crate) dns_started_at_ms: Option<u64>,
    pub(crate) dns_completed_at_ms: Option<u64>,
    pub(crate) tunnel_ready_at_ms: Option<u64>,
    pub(crate) tcp_connect_started_at_ms: Option<u64>,
    pub(crate) tcp_syn_retransmitted_count: Option<u64>,
    pub(crate) tcp_connected_at_ms: Option<u64>,
    pub(crate) leg_terminal_at_ms: u64,
    pub(crate) leg_terminal_reason: LegOutcomeKind,
}

/// One race's outcome (GPT round 12): which leg won and when, when
/// the loser was cancelled, and why leg2 never launched. Logged
/// once per race as `race trace`, alongside one `race leg trace`
/// line per leg.
#[derive(Debug, Clone, Default)]
pub(crate) struct RaceSummary {
    pub(crate) race_id: u64,
    pub(crate) connect_id: u64,
    pub(crate) attempt_index: usize,
    pub(crate) race_started_at_ms: u64,
    pub(crate) first_is_live: bool,
    pub(crate) race_winner_leg: Option<RaceLeg>,
    pub(crate) race_winner_at_ms: Option<u64>,
    pub(crate) loser_cancelled_at_ms: Option<u64>,
    pub(crate) leg2_skipped_reason: Option<Leg2SkippedReason>,
}

/// One debug line per race leg, in the structured format the probe
/// scripts parse (`race leg trace`, `tracing` key=value fields).
/// Absent `Option` fields are omitted by the formatter, which the
/// parser reads as unmeasured.
fn log_race_leg_trace(leg: &RaceLegTrace) {
    tracing::debug!(
        race_id = leg.race_id,
        connect_id = leg.connect_id,
        attempt_index = leg.attempt_index,
        leg_index = leg.leg_index,
        tunnel_id = leg.tunnel_id.as_deref(),
        candidate_selection_source = leg.candidate_selection_source,
        leg_launch_reason = leg.leg_launch_reason.as_str(),
        race_started_at = leg.race_started_at_ms,
        leg_scheduled_at = leg.leg_scheduled_at_ms,
        leg_started_at = leg.leg_started_at_ms,
        dns_started_at = leg.dns_started_at_ms,
        dns_completed_at = leg.dns_completed_at_ms,
        tunnel_ready_at = leg.tunnel_ready_at_ms,
        tcp_connect_started_at = leg.tcp_connect_started_at_ms,
        tcp_syn_retransmitted_count = leg.tcp_syn_retransmitted_count,
        tcp_connected_at = leg.tcp_connected_at_ms,
        leg_terminal_at = leg.leg_terminal_at_ms,
        leg_terminal_reason = leg.leg_terminal_reason.as_str(),
        "race leg trace"
    );
}

/// One debug line per race: the winner and the leg2 skip reason.
/// `race_winner_leg` is `first` / `second` / `none`;
/// `leg2_skipped_reason` is omitted when leg2 launched.
fn log_race_summary_trace(summary: &RaceSummary) {
    let winner = match summary.race_winner_leg {
        Some(RaceLeg::First) => "first",
        Some(RaceLeg::Second) => "second",
        None => "none",
    };
    tracing::debug!(
        race_id = summary.race_id,
        connect_id = summary.connect_id,
        attempt_index = summary.attempt_index,
        race_started_at = summary.race_started_at_ms,
        first_is_live = summary.first_is_live,
        race_winner_leg = winner,
        race_winner_at = summary.race_winner_at_ms,
        loser_cancelled_at = summary.loser_cancelled_at_ms,
        leg2_skipped_reason = summary.leg2_skipped_reason.map(Leg2SkippedReason::as_str),
        "race trace"
    );
}

/// Per-leg timing of one pool race leg (probe instrumentation): the
/// fix15 [`DialStages`] reduced to durations, plus the outcome. The
/// durations decide M1 vs M2 per request — a ~1 s TCP stage with fast
/// DNS is an RTO firing (M1); a ~1 s DNS stage is a DNS timeout (M2).
#[derive(Debug, Clone, Default)]
pub(crate) struct LegTrace {
    pub(crate) tunnel_id: Option<String>,
    /// DNS phase (resolve start → complete), if the leg resolved a domain.
    pub(crate) dns_ms: Option<u64>,
    /// TCP phase (connect start → connected), if the leg reached the TCP dial.
    pub(crate) tcp_ms: Option<u64>,
    pub(crate) outcome: LegOutcomeKind,
}

/// The legs of one pool race, filled by [`LegRace::race`] as legs
/// complete. The caller owns it, so the trace survives the race
/// failing (all legs failed) as well as winning.
#[derive(Debug, Default)]
struct RaceTrace {
    winner: Option<RaceLeg>,
    first: Option<LegTrace>,
    second: Option<LegTrace>,
}

/// One CONNECT's probe trace: pre-resolve timing plus the race legs.
/// Logged at debug by [`connect_via_router`] on every return; the
/// analysis counts traces by leg outcome and stage duration. Only the
/// final failover attempt's legs are carried — earlier attempts are
/// already covered by the terminal-failure WARN.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConnectTrace {
    /// Daemon-generated id of this CONNECT (see [`NEXT_CONNECT_ID`]).
    pub(crate) connect_id: u64,
    /// CONNECT start instant, set by [`connect_via_router`]; the
    /// race `*_at` timestamps are offsets from it. Not logged.
    /// `None` only when the trace was built without
    /// `connect_via_router` (tests); the race then falls back to its
    /// own start instant.
    pub(crate) started: Option<Instant>,
    /// Whole `connect_via_router` call (excludes the loopback
    /// accept/greeting prefix, measured 12–14 ms and exonerated in the
    /// P=64 investigation).
    pub(crate) total_ms: u64,
    /// Pre-resolve duration, if a live tunnel was pre-resolved.
    pub(crate) preresolve_ms: Option<u64>,
    /// Whether the pre-resolve failed (falls back to per-leg resolve).
    pub(crate) preresolve_failed: bool,
    /// Failover attempts run.
    pub(crate) attempts: usize,
    /// Which race leg won; `None` on the single-attempt path.
    pub(crate) winner_leg: Option<RaceLeg>,
    pub(crate) first_leg: LegTrace,
    pub(crate) second_leg: Option<LegTrace>,
}

/// Milliseconds between two `Instant`s, saturating at `u64::MAX`.
fn duration_ms(from: Instant, to: Instant) -> u64 {
    u64::try_from(to.saturating_duration_since(from).as_millis()).unwrap_or(u64::MAX)
}

/// Build a leg trace from the fix15 dial stages and the leg's outcome.
fn leg_trace(tunnel_id: Option<String>, stages: &DialStages, outcome: LegOutcomeKind) -> LegTrace {
    let dns_ms = match (stages.dns_started, stages.dns_completed) {
        (Some(started), Some(completed)) => Some(duration_ms(started, completed)),
        _ => None,
    };
    let tcp_ms = match (stages.tcp_connect_started, stages.tcp_connected) {
        (Some(started), Some(connected)) => Some(duration_ms(started, connected)),
        _ => None,
    };
    LegTrace {
        tunnel_id,
        dns_ms,
        tcp_ms,
        outcome,
    }
}

/// Classify a leg's dial error for the trace. A timeout inside a leg
/// is the leg cap (see `LegCompletion::timed_out`); this maps the
/// remaining errors only.
const fn leg_outcome_from_error(err: &RouterConnectError) -> LegOutcomeKind {
    match err {
        RouterConnectError::DnsResolution(_) => LegOutcomeKind::DnsFailed,
        RouterConnectError::ForbiddenDestination(_) => LegOutcomeKind::Forbidden,
        RouterConnectError::TcpConnect(_) | RouterConnectError::SelectTunnel(_) => {
            LegOutcomeKind::TcpFailed
        }
    }
}

/// Store one finished leg's trace in the race trace.
fn store_leg_trace(trace: &mut RaceTrace, leg: RaceLeg, leg_trace: LegTrace) {
    match leg {
        RaceLeg::First => trace.first = Some(leg_trace),
        RaceLeg::Second => trace.second = Some(leg_trace),
    }
}

/// Trace a leg that never finished as aborted (its stages died with
/// its task when the other leg won).
fn aborted_leg_trace(tunnel_id: Option<String>) -> LegTrace {
    LegTrace {
        tunnel_id,
        outcome: LegOutcomeKind::Aborted,
        ..Default::default()
    }
}

impl RaceTrace {
    /// Record a race win: the winner's leg plus, when the loser was
    /// spawned but never finished, its trace as aborted. `loser_trace`
    /// is `None` when there is no loser to trace — the hedge never
    /// started (a fast first leg wins alone, so the second leg stays
    /// `None`) or it already finished (its own trace stands).
    fn record_win(
        &mut self,
        leg: RaceLeg,
        winner_id: Option<String>,
        stages: &DialStages,
        loser_trace: Option<LegTrace>,
    ) {
        self.winner = Some(leg);
        store_leg_trace(self, leg, leg_trace(winner_id, stages, LegOutcomeKind::Won));
        if let Some(loser_trace) = loser_trace {
            let loser = match leg {
                RaceLeg::First => RaceLeg::Second,
                RaceLeg::Second => RaceLeg::First,
            };
            store_leg_trace(self, loser, loser_trace);
        }
    }
}

/// One finished race leg: its dial result, the fix15 stages it passed
/// through, and whether the per-leg timeout cut it off (the timeout arm
/// in `spawn_leg` knows; the error alone cannot tell a leg-cap timeout
/// from an inner TCP timeout). `started_at` is stamped when the dial
/// task first polls, so the leg's start is measured inside the task
/// rather than at spawn time.
struct LegCompletion {
    leg: RaceLeg,
    result: Result<DynStream, RouterConnectError>,
    stages: DialStages,
    timed_out: bool,
}

/// Tries to select a second tunnel distinct from the first leg.
const MAX_RACE_SELECT_TRIES: usize = 3;

/// Everything one pool race needs, bundled so the race helpers stay
/// under the argument limit.
struct LegRace<'a> {
    router: &'a Arc<dyn TunnelRouter>,
    selector: &'a TunnelSelector,
    target: &'a TargetAddr,
    credentials: Option<(&'a str, &'a str)>,
    peer_ip: Option<IpAddr>,
    exclude_tunnel: Option<&'a str>,
    deadline: tokio::time::Instant,
    attempt: usize,
    max_attempts: usize,
    /// Daemon-generated id of this race (see [`NEXT_RACE_ID`]).
    race_id: u64,
    /// Id of the CONNECT this race belongs to.
    connect_id: u64,
    /// CONNECT start instant; race `*_at` timestamps are offsets
    /// from it.
    connect_started: Instant,
}

/// Caller-side record of one race leg: when it was scheduled, why it
/// launched, where its tunnel came from, and what its dial had
/// reached when the race observed it. The dial task's stages (DNS /
/// TCP times) arrive with its completion; an aborted leg has no
/// completion, so only these caller-side facts survive for it.
struct LegRunState {
    scheduled_at: Instant,
    launch_reason: LegLaunchReason,
    selection_source: &'static str,
    /// Bridge SYN-retransmit counter sampled when the leg spawned.
    syn_start: Option<u64>,
    tcp_connected_at: Option<Instant>,
    terminal_at: Option<Instant>,
    outcome: Option<LegOutcomeKind>,
}

impl LegRunState {
    const fn new(
        scheduled_at: Instant,
        launch_reason: LegLaunchReason,
        selection_source: &'static str,
        syn_start: Option<u64>,
    ) -> Self {
        Self {
            scheduled_at,
            launch_reason,
            selection_source,
            syn_start,
            tcp_connected_at: None,
            terminal_at: None,
            outcome: None,
        }
    }
}

/// Mutable state of one running pool race, bundled so the race loop
/// and its completion handler stay under the function-size limit.
struct RaceRun<'a> {
    first: Arc<dyn ProxyTunnelTarget>,
    set: tokio::task::JoinSet<LegCompletion>,
    second: Option<Arc<dyn ProxyTunnelTarget>>,
    first_done: bool,
    second_done: bool,
    hedge_spawned: bool,
    last_err: Option<RouterConnectError>,
    tried_ids: &'a mut SmallVec<[String; MAX_POOL_FAILOVER_ATTEMPTS]>,
    trace: &'a mut RaceTrace,
    race_started: Instant,
    /// Per-leg cap applied to the first leg, for the skip-reason
    /// budget check.
    first_leg_timeout: Duration,
    first_state: LegRunState,
    second_state: Option<LegRunState>,
    /// When the winning leg completed.
    winner_at: Option<Instant>,
    /// When the still-running loser was cancelled (same instant as
    /// the win, when there was a loser to cancel).
    loser_cancelled_at: Option<Instant>,
}

impl LegRace<'_> {
    /// Deadline for one race leg: the remaining failover budget,
    /// capped at [`FIRST_ATTEMPT_TIMEOUT`].
    fn first_leg_timeout(&self) -> Duration {
        self.deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(FIRST_ATTEMPT_TIMEOUT)
    }

    /// Spawn one race leg: the dial bounded by the per-attempt
    /// deadline. A deadline cut resolves the attempt as aborted, so a
    /// HalfOpen trial cannot linger undecided (the same guarantee the
    /// old whole-budget timeout gave, now per leg). The leg's fix15
    /// stages ride back with its result, so the race can trace it.
    /// `timeout` is computed by the caller at spawn time (the
    /// remaining failover budget, capped at
    /// [`FIRST_ATTEMPT_TIMEOUT`]).
    fn spawn_leg(
        &self,
        set: &mut tokio::task::JoinSet<LegCompletion>,
        tunnel: Arc<dyn ProxyTunnelTarget>,
        leg: RaceLeg,
        timeout: Duration,
    ) {
        let target = self.target.clone();
        let attempt = self.attempt;
        let max_attempts = self.max_attempts;
        set.spawn(async move {
            let started_at = Instant::now();
            let mut stages = DialStages {
                started_at: Some(started_at),
                // The tunnel was selected before the leg spawned, so
                // it is ready when the dial task starts.
                tunnel_ready: Some(started_at),
                ..Default::default()
            };
            let dial = tokio::time::timeout(
                timeout,
                connect_target_single(&tunnel, &target, attempt, max_attempts, &mut stages),
            )
            .await;
            if let Ok(result) = dial {
                LegCompletion {
                    leg,
                    result,
                    stages,
                    timed_out: false,
                }
            } else {
                tunnel.note_attempt_aborted();
                LegCompletion {
                    leg,
                    result: Err(RouterConnectError::TcpConnect(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("connect attempt timed out after {timeout:?}"),
                    ))),
                    stages,
                    timed_out: true,
                }
            }
        });
    }

    /// Select a tunnel distinct from the first leg (and from the
    /// excluded tunnel) for the hedge. Retried a few times because
    /// the router may return the first leg again; `None` means no
    /// second leg is available and the first leg runs alone.
    async fn select_distinct(&self, tried_ids: &[String]) -> Option<Arc<dyn ProxyTunnelTarget>> {
        for _ in 0..MAX_RACE_SELECT_TRIES {
            let Ok(target) = self
                .router
                .select_tunnel_for_peer(self.selector, self.credentials, self.peer_ip)
                .await
            else {
                continue;
            };
            let distinct = target.tunnel_id().is_none_or(|id| {
                Some(id) != self.exclude_tunnel && !tried_ids.iter().any(|prev| prev == id)
            });
            if distinct {
                return Some(target);
            }
        }
        None
    }

    /// Where one leg's tunnel came from, for the race trace.
    fn selection_source(&self, target: &Arc<dyn ProxyTunnelTarget>) -> &'static str {
        target.tunnel_id().map_or("unknown", |id| {
            self.router.selection_source(self.selector, id)
        })
    }

    /// Start the hedge leg on a distinct tunnel, if one is available,
    /// recording it so the race can cancel and resolve it on a win.
    /// Returns `false` when no distinct tunnel exists: the caller
    /// records the failed selection for the leg2 skip reason. The
    /// caller still marks the hedge attempted, exactly as before —
    /// a failed selection must not re-arm the stagger.
    async fn spawn_hedge(&self, run: &mut RaceRun<'_>, reason: LegLaunchReason) {
        let scheduled_at = Instant::now();
        let Some(distinct) = self.select_distinct(run.tried_ids).await else {
            return;
        };
        let source = self.selection_source(&distinct);
        let syn_start = distinct.bridge_syn_retransmits();
        let timeout = self.first_leg_timeout();
        self.spawn_leg(
            &mut run.set,
            Arc::clone(&distinct),
            RaceLeg::Second,
            timeout,
        );
        run.second = Some(distinct);
        run.second_state = Some(LegRunState::new(scheduled_at, reason, source, syn_start));
    }

    /// Race the first leg against a hedged second leg and return the
    /// winner's stream and tunnel id.
    ///
    /// The first leg runs with a per-attempt deadline. If it has not
    /// finished after [`RACE_STAGGER`] and its tunnel is not live, a
    /// second leg starts on a different tunnel; the first success
    /// wins and the loser is cancelled at once (its dial future is
    /// dropped, the netstack socket guard removes the socket, and its
    /// trial is resolved as inconclusive). A live first leg is never
    /// hedged — hedging it would only double-spend a healthy tunnel
    /// for a slow target. A leg that fails fast hedges immediately
    /// instead of waiting out the stagger.
    ///
    /// `trace` is filled as legs complete — winner, loser outcome, and
    /// per-leg stage durations — on the winning path and on the
    /// all-legs-failed path alike.
    /// Run the race and fold its trace into the CONNECT trace.
    async fn race_traced(
        &self,
        first: Arc<dyn ProxyTunnelTarget>,
        tried_ids: &mut SmallVec<[String; MAX_POOL_FAILOVER_ATTEMPTS]>,
        trace: &mut ConnectTrace,
    ) -> Result<(DynStream, Option<String>), RouterConnectError> {
        let mut race_trace = RaceTrace::default();
        let result = self.race(first, tried_ids, &mut race_trace).await;
        trace.winner_leg = race_trace.winner;
        trace.first_leg = race_trace.first.take().unwrap_or_default();
        trace.second_leg = race_trace.second.take();
        result
    }

    async fn race(
        &self,
        first: Arc<dyn ProxyTunnelTarget>,
        tried_ids: &mut SmallVec<[String; MAX_POOL_FAILOVER_ATTEMPTS]>,
        trace: &mut RaceTrace,
    ) -> Result<(DynStream, Option<String>), RouterConnectError> {
        let race_started = Instant::now();
        let first_is_live = first.is_live();
        let first_leg_timeout = self.first_leg_timeout();
        let first_syn_start = first.bridge_syn_retransmits();
        // Warm-list membership is read here, with no await between
        // selection and this race, so it still describes the
        // selection (see `TunnelRouter::selection_source`).
        let first_source = self.selection_source(&first);
        let mut run = RaceRun {
            first,
            set: tokio::task::JoinSet::new(),
            second: None,
            first_done: false,
            second_done: false,
            hedge_spawned: false,
            last_err: None,
            tried_ids,
            trace,
            race_started,
            first_leg_timeout,
            first_state: LegRunState::new(
                race_started,
                LegLaunchReason::Immediate,
                first_source,
                first_syn_start,
            ),
            second_state: None,
            winner_at: None,
            loser_cancelled_at: None,
        };
        self.spawn_leg(
            &mut run.set,
            Arc::clone(&run.first),
            RaceLeg::First,
            first_leg_timeout,
        );
        let result = self.run_race_loop(&mut run, first_is_live).await;
        self.finish_race(&run, first_is_live);
        result
    }

    /// Close out one race for the trace: decide why leg2 never
    /// launched (when it did not) and emit the one `race trace`
    /// summary line. Called after the race loop returns, on the
    /// winning path and on the all-legs-failed path alike. Behaviour
    /// is unchanged: this only records and logs.
    fn finish_race(&self, run: &RaceRun<'_>, first_is_live: bool) {
        let race_started_at_ms = duration_ms(self.connect_started, run.race_started);
        let stagger_elapsed_at_ms = race_started_at_ms
            .saturating_add(u64::try_from(RACE_STAGGER.as_millis()).unwrap_or(u64::MAX));
        let leg2_skipped_reason = if run.second_state.is_some() {
            None
        } else {
            // A hedge was attempted but no distinct tunnel was found.
            let hedge_select_failed = run.hedge_spawned && run.second_state.is_none();
            Some(determine_leg2_skip_reason(&SkipReasonInputs {
                hedge_select_failed,
                first_is_live,
                tcp_connected_at_ms: run
                    .first_state
                    .tcp_connected_at
                    .map(|at| duration_ms(self.connect_started, at)),
                stagger_elapsed_at_ms,
                first_terminal_at_ms: run
                    .first_state
                    .terminal_at
                    .map(|at| duration_ms(self.connect_started, at)),
                first_outcome: run.first_state.outcome,
                first_leg_timeout_ms: u64::try_from(run.first_leg_timeout.as_millis())
                    .unwrap_or(u64::MAX),
            }))
        };
        log_race_summary_trace(&RaceSummary {
            race_id: self.race_id,
            connect_id: self.connect_id,
            attempt_index: self.attempt,
            race_started_at_ms,
            first_is_live,
            race_winner_leg: run.trace.winner,
            race_winner_at_ms: run
                .winner_at
                .map(|at| duration_ms(self.connect_started, at)),
            loser_cancelled_at_ms: run
                .loser_cancelled_at
                .map(|at| duration_ms(self.connect_started, at)),
            leg2_skipped_reason,
        });
    }

    /// Run the race loop: join legs as they finish, spawn the hedge on
    /// a slow or failed first leg, and return the winner — or the last
    /// error once every leg is done.
    async fn run_race_loop(
        &self,
        run: &mut RaceRun<'_>,
        first_is_live: bool,
    ) -> Result<(DynStream, Option<String>), RouterConnectError> {
        let hedge_deadline = tokio::time::sleep(RACE_STAGGER);
        tokio::pin!(hedge_deadline);
        loop {
            if run.set.is_empty() {
                break;
            }
            tokio::select! {
                biased;
                res = run.set.join_next() => {
                    let Some(joined) = res else { break };
                    let Ok(completion) = joined else {
                        run.last_err = Some(RouterConnectError::TcpConnect(io::Error::other(
                            "race leg task ended unexpectedly",
                        )));
                        continue;
                    };
                    if let Some(decided) =
                        self.resolve_leg(run, completion, first_is_live).await
                    {
                        return decided;
                    }
                }
                () = &mut hedge_deadline, if !run.hedge_spawned && !first_is_live => {
                    run.hedge_spawned = true;
                    self.spawn_hedge(run, LegLaunchReason::HedgeStagger).await;
                }
            }
        }
        Err(run.last_err.take().unwrap_or_else(|| {
            RouterConnectError::SelectTunnel(io::Error::new(
                io::ErrorKind::NotConnected,
                "no healthy tunnels available in pool",
            ))
        }))
    }

    /// Tunnel id of a leg, from the targets the race holds.
    fn leg_tunnel_id(run: &RaceRun<'_>, leg: RaceLeg) -> Option<String> {
        let target = match leg {
            RaceLeg::First => Some(&run.first),
            RaceLeg::Second => run.second.as_ref(),
        };
        target.and_then(|t| t.tunnel_id().map(str::to_string))
    }

    /// The loser trace for a win: the still-running loser traces as
    /// aborted; a never-spawned hedge and an already-finished loser
    /// leave no loser trace.
    fn win_loser_trace(
        run: &RaceRun<'_>,
        leg: RaceLeg,
        first_id: Option<String>,
    ) -> Option<LegTrace> {
        if leg == RaceLeg::First {
            (run.hedge_spawned && !run.second_done)
                .then(|| aborted_leg_trace(Self::leg_tunnel_id(run, RaceLeg::Second)))
        } else {
            (!run.first_done).then(|| aborted_leg_trace(first_id))
        }
    }

    /// A fast first-leg failure hedges immediately instead of waiting
    /// out the stagger (a live first leg is never hedged).
    async fn maybe_hedge_after_fast_failure(
        &self,
        run: &mut RaceRun<'_>,
        leg: RaceLeg,
        first_is_live: bool,
    ) {
        if leg == RaceLeg::First && !run.hedge_spawned && !first_is_live {
            run.hedge_spawned = true;
            self.spawn_hedge(run, LegLaunchReason::HedgeFastFailure)
                .await;
        }
    }

    /// Resolve one finished leg. Returns `Some` when the race is
    /// decided (a winner, or a forbidden destination); `None` when
    /// racing continues (a failed leg, possibly with the hedge started).
    async fn resolve_leg(
        &self,
        run: &mut RaceRun<'_>,
        completion: LegCompletion,
        first_is_live: bool,
    ) -> Option<Result<(DynStream, Option<String>), RouterConnectError>> {
        let terminal_at = Instant::now();
        let LegCompletion {
            leg,
            result: outcome,
            stages,
            timed_out,
        } = completion;
        let first_id = Self::leg_tunnel_id(run, RaceLeg::First);
        let leg_id = Self::leg_tunnel_id(run, leg);
        match leg {
            RaceLeg::First => run.first_done = true,
            RaceLeg::Second => run.second_done = true,
        }
        match outcome {
            Ok(stream) => {
                run.winner_at = Some(terminal_at);
                self.record_leg_completion(run, leg, &stages, LegOutcomeKind::Won, terminal_at);
                let loser_trace = Self::win_loser_trace(run, leg, first_id.clone());
                self.record_aborted_loser(run, leg, terminal_at);
                run.trace
                    .record_win(leg, leg_id.clone(), &stages, loser_trace);
                abort_loser(
                    &mut run.set,
                    leg,
                    &run.first,
                    run.second.as_ref(),
                    run.first_done,
                    run.second_done,
                );
                Some(match leg {
                    RaceLeg::First => Ok((stream, first_id)),
                    RaceLeg::Second => {
                        if let Some(id) = &leg_id {
                            run.tried_ids.push(id.clone());
                        }
                        Ok((stream, leg_id))
                    }
                })
            }
            Err(err @ RouterConnectError::ForbiddenDestination(_)) => {
                self.record_leg_completion(
                    run,
                    leg,
                    &stages,
                    LegOutcomeKind::Forbidden,
                    terminal_at,
                );
                self.record_aborted_loser(run, leg, terminal_at);
                store_leg_trace(
                    &mut *run.trace,
                    leg,
                    leg_trace(leg_id, &stages, LegOutcomeKind::Forbidden),
                );
                abort_loser(
                    &mut run.set,
                    leg,
                    &run.first,
                    run.second.as_ref(),
                    run.first_done,
                    run.second_done,
                );
                Some(Err(err))
            }
            Err(err) => {
                let outcome = if timed_out {
                    LegOutcomeKind::TimedOut
                } else {
                    leg_outcome_from_error(&err)
                };
                self.record_leg_completion(run, leg, &stages, outcome, terminal_at);
                store_leg_trace(&mut *run.trace, leg, leg_trace(leg_id, &stages, outcome));
                run.last_err = Some(err);
                self.maybe_hedge_after_fast_failure(run, leg, first_is_live)
                    .await;
                None
            }
        }
    }

    /// Record one finished leg's race history: update its caller-side
    /// state, sample the end bridge counter, and emit its one
    /// `race leg trace` line (also retained on the race trace).
    /// `terminal_at` is when the race loop observed the completion;
    /// the dial task's first poll comes from `stages.started_at`.
    fn record_leg_completion(
        &self,
        run: &mut RaceRun<'_>,
        leg: RaceLeg,
        stages: &DialStages,
        outcome: LegOutcomeKind,
        terminal_at: Instant,
    ) {
        let tunnel_id = Self::leg_tunnel_id(run, leg);
        let state = match leg {
            RaceLeg::First => &mut run.first_state,
            RaceLeg::Second => match run.second_state.as_mut() {
                Some(state) => state,
                None => return,
            },
        };
        state.terminal_at = Some(terminal_at);
        state.outcome = Some(outcome);
        state.tcp_connected_at = stages.tcp_connected;
        let end_syn = match leg {
            RaceLeg::First => run.first.bridge_syn_retransmits(),
            RaceLeg::Second => run
                .second
                .as_ref()
                .and_then(ProxyTunnelTarget::bridge_syn_retransmits),
        };
        let leg_trace = RaceLegTrace {
            race_id: self.race_id,
            connect_id: self.connect_id,
            attempt_index: self.attempt,
            leg_index: match leg {
                RaceLeg::First => 0,
                RaceLeg::Second => 1,
            },
            tunnel_id,
            candidate_selection_source: state.selection_source,
            leg_launch_reason: state.launch_reason,
            race_started_at_ms: duration_ms(self.connect_started, run.race_started),
            leg_scheduled_at_ms: duration_ms(self.connect_started, state.scheduled_at),
            leg_started_at_ms: stages
                .started_at
                .map(|at| duration_ms(self.connect_started, at)),
            dns_started_at_ms: stages
                .dns_started
                .map(|at| duration_ms(self.connect_started, at)),
            dns_completed_at_ms: stages
                .dns_completed
                .map(|at| duration_ms(self.connect_started, at)),
            tunnel_ready_at_ms: stages
                .tunnel_ready
                .map(|at| duration_ms(self.connect_started, at)),
            tcp_connect_started_at_ms: stages
                .tcp_connect_started
                .map(|at| duration_ms(self.connect_started, at)),
            tcp_syn_retransmitted_count: syn_retransmit_delta(state.syn_start, end_syn),
            tcp_connected_at_ms: stages
                .tcp_connected
                .map(|at| duration_ms(self.connect_started, at)),
            leg_terminal_at_ms: duration_ms(self.connect_started, terminal_at),
            leg_terminal_reason: outcome,
        };
        log_race_leg_trace(&leg_trace);
    }

    /// Record the still-running loser's race history when the race
    /// is decided: its stages died with its task, so the line
    /// carries only caller-side facts — the dial task's start
    /// instant and its DNS/TCP stages are absent, since only the
    /// task knew them — and the abort as its terminal reason. A
    /// never-spawned or already-finished loser leaves no line.
    fn record_aborted_loser(&self, run: &mut RaceRun<'_>, winner: RaceLeg, terminal_at: Instant) {
        let loser = match winner {
            RaceLeg::First => RaceLeg::Second,
            RaceLeg::Second => RaceLeg::First,
        };
        let spawned = match loser {
            RaceLeg::First => true,
            RaceLeg::Second => run.second_state.is_some(),
        };
        let done = match loser {
            RaceLeg::First => run.first_done,
            RaceLeg::Second => run.second_done,
        };
        if !spawned || done {
            return;
        }
        run.loser_cancelled_at = Some(terminal_at);
        self.record_leg_completion(
            run,
            loser,
            &DialStages::default(),
            LegOutcomeKind::Aborted,
            terminal_at,
        );
    }
}

/// Cancel the still-running leg after the race is decided and resolve
/// its trial as inconclusive: it was cut off mid-flight, so it
/// delivered no verdict about its tunnel. A leg that already finished
/// resolved its own trial and is left alone. The aborted task's dial
/// future is dropped, and the netstack socket guard removes its
/// socket, so no socket or session leaks.
fn abort_loser(
    set: &mut tokio::task::JoinSet<LegCompletion>,
    winner: RaceLeg,
    first: &Arc<dyn ProxyTunnelTarget>,
    second: Option<&Arc<dyn ProxyTunnelTarget>>,
    first_done: bool,
    second_done: bool,
) {
    set.abort_all();
    match winner {
        RaceLeg::First => {
            if !second_done && let Some(loser) = second {
                loser.note_attempt_aborted();
            }
        }
        RaceLeg::Second => {
            if !first_done {
                first.note_attempt_aborted();
            }
        }
    }
}

/// True while the pool-failover budget still allows another attempt.
fn within_failover_budget(attempt: usize, deadline: tokio::time::Instant) -> bool {
    if attempt == 0 {
        return true;
    }
    deadline.saturating_duration_since(tokio::time::Instant::now()) >= MIN_ATTEMPT_TIMEOUT
}

/// One dial attempt through [`connect_target`] that reports its fix15
/// stages to the caller: the fix6 paths (the single-attempt failover
/// arm and the race legs) fill the per-CONNECT probe trace from them.
/// DNS failures warn, as before.
async fn connect_target_single(
    target_tunnel: &Arc<dyn ProxyTunnelTarget>,
    target: &TargetAddr,
    attempt: usize,
    max_attempts: usize,
    stages: &mut DialStages,
) -> Result<DynStream, RouterConnectError> {
    connect_target(target_tunnel, target, attempt, max_attempts, true, stages).await
}

/// Attempt one connection through `target_tunnel` for `target`.
/// `stages` records where one direct dial got to (fix15): the DNS
/// and TCP phases are stamped here, where the dial genuinely passes
/// through them — a stage the dial never reaches stays `None` (an
/// IP target never resolves DNS, a failed dial never connects).
/// Callers with no dial-outcome record (the fix5 re-dial) pass a
/// throwaway default; the fix6 paths use [`connect_target_single`].
async fn connect_target(
    target_tunnel: &Arc<dyn ProxyTunnelTarget>,
    target: &TargetAddr,
    attempt: usize,
    max_attempts: usize,
    warn_dns: bool,
    stages: &mut DialStages,
) -> Result<DynStream, RouterConnectError> {
    match target {
        TargetAddr::Ip(dst_addr) => {
            stages.tcp_connect_started = Some(Instant::now());
            let connected = target_tunnel
                .tcp_connect(*dst_addr)
                .await
                .map_err(RouterConnectError::TcpConnect);
            if connected.is_ok() {
                stages.tcp_connected = Some(Instant::now());
            }
            connected
        }
        TargetAddr::Domain(domain, port) => {
            stages.dns_started = Some(Instant::now());
            match resolve_and_validate_domain(target_tunnel.as_ref(), domain).await {
                Ok(ips) => {
                    stages.dns_completed = Some(Instant::now());
                    stages.tcp_connect_started = Some(Instant::now());
                    let connected = connect_validated_addrs(target_tunnel.as_ref(), &ips, *port)
                        .await
                        .map_err(RouterConnectError::TcpConnect);
                    if connected.is_ok() {
                        stages.tcp_connected = Some(Instant::now());
                    }
                    connected
                }
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    Err(RouterConnectError::ForbiddenDestination(e))
                }
                Err(e) => {
                    // A replay dial is best-effort: its failures are
                    // replay metrics, not WARNs, so the caller
                    // suppresses the DNS warning for it.
                    if warn_dns {
                        tracing::warn!(
                            "Failed to resolve target domain '{}' (attempt {}/{}): {:?}",
                            domain,
                            attempt + 1,
                            max_attempts,
                            e
                        );
                    }
                    Err(RouterConnectError::DnsResolution(e))
                }
            }
        }
    }
}

/// Per-stage timestamps of one direct dial (fix15): when a tunnel
/// was selected, when DNS started and completed, and when the TCP
/// connect started and connected. A stage the dial never reached
/// stays `None`. The dial task copies these into the shared replay
/// timings, so the dial-outcome record carries them as millisecond
/// offsets from the session start.
#[derive(Default)]
pub(crate) struct DialStages {
    /// When the dial task first polled; the tunnel was selected
    /// before the task spawned, so `tunnel_ready` is stamped here
    /// too.
    pub(crate) started_at: Option<Instant>,
    pub(crate) dns_started: Option<Instant>,
    pub(crate) dns_completed: Option<Instant>,
    pub(crate) tunnel_ready: Option<Instant>,
    pub(crate) tcp_connect_started: Option<Instant>,
    pub(crate) tcp_connected: Option<Instant>,
}

/// Dial `target` through exactly one tunnel selected by `selector`,
/// excluding `exclude_tunnel`, without the fix6 dial race and without
/// the pool failover loop: a post-send replay (fix5 retry or the
/// `safe_http_silence_replay`) must not start its own race, or one
/// replay would spend the whole request chain's dial budget on
/// speculative legs. The single dial is capped at
/// [`FIRST_ATTEMPT_TIMEOUT`], the same per-leg cap the race uses, so
/// a slow dormant tunnel fails the replay fast and the primary leg
/// keeps serving. Returns `NotConnected` when no tunnel other than
/// the excluded one exists (a `ById` selector, or a one-tunnel pool),
/// so the caller can tell "no different tunnel" apart from a dial
/// failure. `stages` records where the dial got to (fix15).
#[allow(
    clippy::too_many_arguments,
    reason = "replay dial carries the full connect context (router, selector, target, credentials, exclusion, peer IP, stages)"
)]
pub(crate) async fn connect_direct(
    router: &Arc<dyn TunnelRouter>,
    selector: &TunnelSelector,
    target: &TargetAddr,
    credentials: Option<(&str, &str)>,
    exclude_tunnel: Option<&str>,
    peer_ip: Option<IpAddr>,
    stages: &mut DialStages,
) -> Result<(DynStream, Option<String>), RouterConnectError> {
    for attempt in 1..=MAX_RACE_SELECT_TRIES {
        let target_tunnel = router
            .select_tunnel_for_peer(selector, credentials, peer_ip)
            .await
            .map_err(RouterConnectError::SelectTunnel)?;
        let id = target_tunnel.tunnel_id().map(str::to_string);
        if id.as_deref() == exclude_tunnel {
            continue;
        }
        stages.tunnel_ready = Some(Instant::now());
        let dial = connect_target(
            &target_tunnel,
            target,
            attempt,
            MAX_RACE_SELECT_TRIES,
            false,
            stages,
        );
        return match tokio::time::timeout(FIRST_ATTEMPT_TIMEOUT, dial).await {
            Ok(Ok(stream)) => Ok((stream, id)),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(RouterConnectError::TcpConnect(io::Error::new(
                io::ErrorKind::TimedOut,
                "replay dial timed out",
            ))),
        };
    }
    Err(RouterConnectError::SelectTunnel(io::Error::new(
        io::ErrorKind::NotConnected,
        "no tunnel other than the excluded one",
    )))
}

/// Dial TCP sequentially over validated candidate `IpAddr`s on `port` without re-resolving DNS,
/// using the tunnel's configured connection timeout as the total deadline budget.
pub(crate) async fn connect_validated_addrs(
    tunnel: &dyn ProxyTunnelTarget,
    ips: &[IpAddr],
    port: u16,
) -> io::Result<DynStream> {
    connect_validated_addrs_with_timeout(tunnel, ips, port, tunnel.connect_timeout()).await
}

/// Dial TCP sequentially over at most [`MAX_CANDIDATE_IPS`] validated candidates bounded by
/// `total_timeout` and proportional per-attempt timeout sharing.
pub(crate) async fn connect_validated_addrs_with_timeout(
    tunnel: &dyn ProxyTunnelTarget,
    ips: &[IpAddr],
    port: u16,
    total_timeout: Duration,
) -> io::Result<DynStream> {
    let candidates = bound_candidate_addrs(ips, port);
    if candidates.is_empty() {
        return Err(empty_candidates_error(ips.is_empty(), "connect"));
    }

    let deadline = tokio::time::Instant::now() + total_timeout;
    let total_candidates = candidates.len();
    let mut last_err = None;

    for (idx, dst_addr) in candidates.into_iter().enumerate() {
        let Some(attempt_timeout) = next_attempt_timeout(deadline, total_candidates - idx) else {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "connection attempt deadline exceeded",
                )
            }));
        };

        match tokio::time::timeout(attempt_timeout, tunnel.tcp_connect(dst_addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                // The per-candidate timeout dropped the connect future
                // mid-flight without a verdict; resolve it as a
                // failure (see `note_attempt_aborted`) so a `HalfOpen`
                // trial cannot linger undecided.
                tunnel.note_attempt_aborted();
                last_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connect attempt to {dst_addr} timed out after {attempt_timeout:?}"),
                ));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "all candidate connection attempts failed",
        )
    }))
}

/// Send a UDP datagram sequentially over validated candidate `SocketAddr`s within the default
/// total timeout budget.
pub(crate) async fn send_udp_to_validated_addrs(
    virtual_udp: &dyn ProxyUdpSocket,
    payload: &[u8],
    addrs: &[SocketAddr],
) -> io::Result<()> {
    send_udp_to_validated_addrs_with_timeout(virtual_udp, payload, addrs, DEFAULT_UDP_SEND_TIMEOUT)
        .await
}

/// Send a UDP datagram sequentially over at most [`MAX_CANDIDATE_IPS`] validated candidates
/// bounded by `total_timeout` and proportional per-attempt timeout sharing.
pub(crate) async fn send_udp_to_validated_addrs_with_timeout(
    virtual_udp: &dyn ProxyUdpSocket,
    payload: &[u8],
    addrs: &[SocketAddr],
    total_timeout: Duration,
) -> io::Result<()> {
    let candidates = bound_candidate_socket_addrs(addrs);
    if candidates.is_empty() {
        return Err(empty_candidates_error(addrs.is_empty(), "send UDP"));
    }

    let deadline = tokio::time::Instant::now() + total_timeout;
    let total_candidates = candidates.len();
    let mut last_err = None;

    for (idx, target_sock) in candidates.into_iter().enumerate() {
        let Some(attempt_timeout) = next_attempt_timeout(deadline, total_candidates - idx) else {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "UDP send attempt deadline exceeded",
                )
            }));
        };

        match tokio::time::timeout(attempt_timeout, virtual_udp.send_to(payload, target_sock)).await
        {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("UDP send to {target_sock} timed out after {attempt_timeout:?}"),
                ));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "all candidate UDP send attempts failed",
        )
    }))
}

impl ProxyTunnelTarget for VirtualNetworkStack {
    fn tcp_connect<'a>(
        &'a self,
        dst: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<DynStream>> + Send + 'a>> {
        Box::pin(async move {
            let stream: DynStream = Box::new(self.tcp_connect(dst).await?);
            Ok(stream)
        })
    }

    fn udp_bind<'a>(
        &'a self,
        local_port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn ProxyUdpSocket>>> + Send + 'a>> {
        let res = self.udp_bind(local_port).map(|sock| {
            let boxed: Box<dyn ProxyUdpSocket> = Box::new(sock);
            boxed
        });
        Box::pin(std::future::ready(res))
    }

    fn resolve_in_tunnel<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<IpAddr>> + Send + 'a>> {
        Box::pin(async move { self.resolve_in_tunnel(domain).await })
    }

    fn resolve_all_in_tunnel<'a>(&'a self, domain: &'a str) -> ResolveAllFut<'a> {
        Box::pin(async move { self.resolve_all_in_tunnel(domain).await })
    }

    fn connect_timeout(&self) -> Duration {
        self.connect_timeout()
    }

    fn bridge_syn_retransmits(&self) -> Option<u64> {
        Some(
            self.bridge_counters()
                .syn_retransmits
                .load(Ordering::Relaxed),
        )
    }
}

impl<T: ProxyTunnelTarget + ?Sized> ProxyTunnelTarget for Arc<T> {
    fn tcp_connect<'a>(
        &'a self,
        dst: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<DynStream>> + Send + 'a>> {
        (**self).tcp_connect(dst)
    }

    fn udp_bind<'a>(
        &'a self,
        local_port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn ProxyUdpSocket>>> + Send + 'a>> {
        (**self).udp_bind(local_port)
    }

    fn resolve_in_tunnel<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<IpAddr>> + Send + 'a>> {
        (**self).resolve_in_tunnel(domain)
    }

    fn resolve_all_in_tunnel<'a>(&'a self, domain: &'a str) -> ResolveAllFut<'a> {
        (**self).resolve_all_in_tunnel(domain)
    }

    fn connect_timeout(&self) -> Duration {
        (**self).connect_timeout()
    }

    fn tunnel_id(&self) -> Option<&str> {
        (**self).tunnel_id()
    }

    fn note_attempt_aborted(&self) {
        (**self).note_attempt_aborted();
    }

    fn is_live(&self) -> bool {
        (**self).is_live()
    }

    fn bridge_syn_retransmits(&self) -> Option<u64> {
        (**self).bridge_syn_retransmits()
    }
}

/// Direct host connector bypassing WireGuard tunnels (useful for loopback testing).
#[derive(Debug)]
pub struct DirectTunnelTarget;

impl ProxyTunnelTarget for DirectTunnelTarget {
    fn tcp_connect<'a>(
        &'a self,
        dst: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<DynStream>> + Send + 'a>> {
        Box::pin(async move {
            let stream: DynStream = Box::new(tokio::net::TcpStream::connect(dst).await?);
            Ok(stream)
        })
    }

    fn udp_bind<'a>(
        &'a self,
        local_port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn ProxyUdpSocket>>> + Send + 'a>> {
        Box::pin(async move {
            let bind_addr = SocketAddr::from(([0, 0, 0, 0], local_port));
            let socket: Box<dyn ProxyUdpSocket> =
                Box::new(tokio::net::UdpSocket::bind(bind_addr).await?);
            Ok(socket)
        })
    }

    fn resolve_in_tunnel<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<IpAddr>> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(ip) = domain.parse::<IpAddr>() {
                return Ok(ip);
            }
            let host_port = format!("{domain}:0");
            let mut addrs = tokio::net::lookup_host(&host_port).await?;
            addrs
                .next()
                .map(|s| s.ip())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no addresses found"))
        })
    }

    fn resolve_all_in_tunnel<'a>(&'a self, domain: &'a str) -> ResolveAllFut<'a> {
        Box::pin(async move {
            if let Ok(ip) = domain.parse::<IpAddr>() {
                return Ok(vec![ip]);
            }
            let host_port = format!("{domain}:0");
            let ips: Vec<IpAddr> = tokio::net::lookup_host(&host_port)
                .await?
                .map(|s| s.ip())
                .collect();
            if ips.is_empty() {
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no addresses found",
                ))
            } else {
                Ok(ips)
            }
        })
    }
}

/// Pool strategy keyword parsed from username.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolKeyword {
    Auto,
    Random,
    RoundRobin,
    LeastConn,
}

/// Tunnel selector extracted from client authentication username or connection mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelSelector {
    /// Explicit tunnel ID (e.g., "wgcf-001").
    ById(String),
    /// Tunnel pool strategy keyword ("auto", "random", "round-robin", "least-conn").
    ByKeyword(PoolKeyword),
    /// Group tag selector ("tag:premium").
    ByTag(String),
    /// Default pool strategy selection when unauthenticated or omitted.
    DefaultPool,
}

impl TunnelSelector {
    /// Parse username string into a `TunnelSelector`.
    pub fn parse(username: &str) -> Self {
        let u = username.trim();
        if u.is_empty() || u.eq_ignore_ascii_case("default") {
            return Self::DefaultPool;
        }
        if u.eq_ignore_ascii_case("auto") {
            return Self::ByKeyword(PoolKeyword::Auto);
        }
        if u.eq_ignore_ascii_case("random") {
            return Self::ByKeyword(PoolKeyword::Random);
        }
        if u.eq_ignore_ascii_case("round-robin") || u.eq_ignore_ascii_case("roundrobin") {
            return Self::ByKeyword(PoolKeyword::RoundRobin);
        }
        if u.eq_ignore_ascii_case("least-conn") || u.eq_ignore_ascii_case("leastconn") {
            return Self::ByKeyword(PoolKeyword::LeastConn);
        }
        if let Some(tag) = u.strip_prefix("tag:")
            && !tag.is_empty()
        {
            return Self::ByTag(tag.to_string());
        }
        Self::ById(u.to_string())
    }
}

/// Errors during proxy authentication or tunnel resolution.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyAuthError {
    #[error("Proxy authentication required")]
    AuthRequired,
    #[error("Invalid proxy credentials")]
    InvalidCredentials,
    #[error("Tunnel with ID '{0}' not found")]
    TunnelNotFound(String),
    #[error("No available tunnel in pool")]
    NoAvailableTunnel,
}

/// Core router interface responsible for verifying proxy credentials and selecting
/// a target tunnel connector.
pub trait TunnelRouter: Send + Sync {
    /// Validate client credentials (if provided or required) and return a [`TunnelSelector`].
    fn authenticate(
        &self,
        credentials: Option<(&str, &str)>,
    ) -> Result<TunnelSelector, ProxyAuthError>;

    /// Resolve a [`TunnelSelector`] to an active [`ProxyTunnelTarget`].
    ///
    /// `credentials` are the credentials the client presented at auth
    /// time (the same pair passed to `authenticate`). A router that
    /// enforces per-tunnel passwords verifies them here against the
    /// password of the tunnel the selector finally resolves to, so a
    /// selector that does not name a tunnel (tag, keyword, default pool)
    /// cannot smuggle the global password into a password-protected
    /// tunnel (audit run-1,
    /// `proxy.auth.per-tunnel-password-bypass-via-tag-selector`).
    /// Routers without per-tunnel passwords ignore the argument.
    fn select_tunnel<'a>(
        &'a self,
        selector: &'a TunnelSelector,
        credentials: Option<(&'a str, &'a str)>,
    ) -> SelectTunnelFut<'a>;

    /// [`select_tunnel`](Self::select_tunnel) with the client's source
    /// IP, so a router that re-verifies the presented password against
    /// the tunnel the selector resolved to can charge a rejected guess
    /// to the shared failed-auth limiter (audit run-2,
    /// `proxy.auth.per-tunnel-selection-check-unrate-limited`). Without
    /// the IP the rejection is authoritative but unthrottled, and the
    /// provisional auth-time success has already cleared the source's
    /// record. The default ignores `peer_ip`: routers that do not
    /// verify credentials at selection time have nothing to count.
    fn select_tunnel_for_peer<'a>(
        &'a self,
        selector: &'a TunnelSelector,
        credentials: Option<(&'a str, &'a str)>,
        _peer_ip: Option<IpAddr>,
    ) -> SelectTunnelFut<'a> {
        self.select_tunnel(selector, credentials)
    }

    /// Whether the password check `authenticate` performed for
    /// `selector` is only provisional, i.e. [`select_tunnel`](Self::select_tunnel)
    /// verifies the password again against the tunnel the selector
    /// finally resolves to. When true, a proxy handler must not clear
    /// the source IP's failed-auth record on auth success: the
    /// authoritative check has not run yet (audit run-2,
    /// `proxy.auth.per-tunnel-selection-check-unrate-limited`).
    fn defers_credential_check(&self, _selector: &TunnelSelector) -> bool {
        false
    }

    /// Credential-scope key for failed-auth accounting of `username` at
    /// authentication time.
    ///
    /// The key must identify the *secret being guessed*, not attacker-chosen
    /// input, so that rotating usernames or source IPs cannot reset the
    /// aggregate budget against one password (audit run-1 #40). The default
    /// scopes by username, which is correct for routers whose credentials
    /// are bound to that username. Routers that accept one shared password
    /// for arbitrary usernames (or that check a per-tunnel override selected
    /// by the username) must override this to return the server-derived
    /// identity, e.g. [`tunnel_auth_scope`] for a per-tunnel password or a
    /// constant global scope for a shared password.
    ///
    /// Callers pass this scope to [`FailedAuthLimiter::reserve_attempt`] and
    /// must use the same scope when clearing the record on success. A router
    /// that defers the authoritative check to selection time should also
    /// reserve the resolved tunnel's [`tunnel_auth_scope`] there before
    /// verifying, and convert that reservation to fail/succeed with the
    /// selection outcome.
    fn failed_auth_scope(&self, username: &str) -> String {
        auth_credential_scope(username)
    }

    /// Record a blackhole session on `tunnel_id`: the client sent
    /// its request through this tunnel and received zero response
    /// bytes while the tunnel stayed silent. The router charges
    /// the failure to the tunnel's health so the selector avoids a
    /// tunnel that is currently blackholing. Callers must only
    /// report a tunnel whose request was actually sent and whose
    /// silence was observed — never a client abort before the
    /// first byte. The default is a no-op (pool routers do not
    /// track per-tunnel health).
    fn record_tunnel_blackhole(&self, _tunnel_id: &str) {}

    /// Record one first-byte latency sample (milliseconds) for
    /// `tunnel_id` into the Peak-EWMA. For the hedge-loser
    /// observer: a primary that answered late proved itself slow,
    /// not dead, so its observed latency — not a maximal failure
    /// sample — feeds the score. The default is a no-op.
    fn record_tunnel_rtt(&self, _tunnel_id: &str, _sample_ms: u64) {}

    /// Record a transport failure on `tunnel_id`: the tunnel's
    /// connection died (EOF / reset) before answering. The router
    /// charges the failure to the tunnel's health, but — unlike a
    /// blackhole — does not drop it from the warm list: a dead
    /// connection is not evidence the tunnel is silently
    /// blackholing. The default is a no-op.
    fn record_tunnel_transport_failure(&self, _tunnel_id: &str) {}

    /// Where the tunnel named by `tunnel_id` came from when
    /// `selector` last resolved it, for the race trace's
    /// `candidate_selection_source` field: `"by_id"` for an explicit
    /// tunnel, `"warm_list"` / `"random_pool"` for the Stratified P2C
    /// draws, `"fallback_scan"` for the degraded-pool scan,
    /// `"dedicated"` for a single-tunnel router. The default is
    /// `"unknown"`: routers that do not track the draw (test
    /// doubles) report it. The warm/random split is a membership
    /// check at selection time, not the draw itself — a random-draw
    /// winner that happens to be warm is labelled `"warm_list"`,
    /// which mislabels roughly the warm share of random wins
    /// (~6% at 12 warm of 199 tunnels).
    fn selection_source(&self, _selector: &TunnelSelector, _tunnel_id: &str) -> &'static str {
        "unknown"
    }
}

impl<T: TunnelRouter + ?Sized> TunnelRouter for Arc<T> {
    fn authenticate(
        &self,
        credentials: Option<(&str, &str)>,
    ) -> Result<TunnelSelector, ProxyAuthError> {
        (**self).authenticate(credentials)
    }

    fn select_tunnel<'a>(
        &'a self,
        selector: &'a TunnelSelector,
        credentials: Option<(&'a str, &'a str)>,
    ) -> Pin<Box<dyn Future<Output = io::Result<Arc<dyn ProxyTunnelTarget>>> + Send + 'a>> {
        (**self).select_tunnel(selector, credentials)
    }

    fn select_tunnel_for_peer<'a>(
        &'a self,
        selector: &'a TunnelSelector,
        credentials: Option<(&'a str, &'a str)>,
        peer_ip: Option<IpAddr>,
    ) -> Pin<Box<dyn Future<Output = io::Result<Arc<dyn ProxyTunnelTarget>>> + Send + 'a>> {
        (**self).select_tunnel_for_peer(selector, credentials, peer_ip)
    }

    fn defers_credential_check(&self, selector: &TunnelSelector) -> bool {
        (**self).defers_credential_check(selector)
    }

    fn failed_auth_scope(&self, username: &str) -> String {
        (**self).failed_auth_scope(username)
    }

    fn record_tunnel_blackhole(&self, tunnel_id: &str) {
        (**self).record_tunnel_blackhole(tunnel_id);
    }

    fn record_tunnel_rtt(&self, tunnel_id: &str, sample_ms: u64) {
        (**self).record_tunnel_rtt(tunnel_id, sample_ms);
    }

    fn record_tunnel_transport_failure(&self, tunnel_id: &str) {
        (**self).record_tunnel_transport_failure(tunnel_id);
    }

    fn selection_source(&self, selector: &TunnelSelector, tunnel_id: &str) -> &'static str {
        (**self).selection_source(selector, tunnel_id)
    }
}

/// Router for dedicated per-tunnel ports forwarding all connections to a single tunnel target.
pub struct SingleTunnelRouter {
    target: Arc<dyn ProxyTunnelTarget>,
    tunnel_id: String,
    auth: Option<(String, String)>,
}

impl std::fmt::Debug for SingleTunnelRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleTunnelRouter")
            .field("tunnel_id", &self.tunnel_id)
            .field("has_auth", &self.auth.is_some())
            .finish_non_exhaustive()
    }
}

impl SingleTunnelRouter {
    /// Create a new router for a single tunnel with optional username/password authentication.
    pub fn new(
        tunnel_id: impl Into<String>,
        target: Arc<dyn ProxyTunnelTarget>,
        auth: Option<(String, String)>,
    ) -> Self {
        Self {
            target,
            tunnel_id: tunnel_id.into(),
            auth,
        }
    }
}

/// Maximum input length compared by [`constant_time_eq_str`]: the
/// comparison always iterates exactly this many bytes, so its running
/// time cannot reveal either input's length (audit run-3 #8). Inputs
/// longer than this fail closed — they can never compare equal — which
/// is safe for the short secrets this guards (admin tokens, proxy
/// passwords): it can only reject absurdly long credentials, never
/// accept a wrong one.
const MAX_COMPARED_SECRET_LEN: usize = 256;

/// Constant-time string comparison independent of both inputs' lengths.
///
/// It always iterates exactly [`MAX_COMPARED_SECRET_LEN`] bytes,
/// treating missing bytes as 0, so no length knee is observable (audit
/// run-3 #8: the old loop ran `max(len)` iterations, costing ~+0.8
/// ns/byte past the secret length, with the knee exactly at the secret
/// length). Length (in)equality is folded into the accumulator, never
/// branched on early. Inputs longer than the cap compare unequal.
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let mut diff = usize::from(a.len() != b.len());
    diff |= usize::from(a.len() > MAX_COMPARED_SECRET_LEN);
    diff |= usize::from(b.len() > MAX_COMPARED_SECRET_LEN);
    for i in 0..MAX_COMPARED_SECRET_LEN {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

/// Compare both halves of a credential pair, always running both.
///
/// Combining them with `&&` would skip the password check when the
/// username mismatches, leaking which half failed through timing (audit
/// run-3 #8: ~+13 ns for right-user/wrong-pass vs wrong-user). The `&`
/// below only combines already-computed results.
pub fn credentials_match(presented: (&str, &str), expected: (&str, &str)) -> bool {
    let user_matches = constant_time_eq_str(presented.0, expected.0);
    let pass_matches = constant_time_eq_str(presented.1, expected.1);
    user_matches & pass_matches
}

/// Failed credential attempts tolerated from one source IP inside
/// [`FAILED_AUTH_WINDOW`] before that IP is blocked.
///
/// Audit run-3 #1: 1000 wrong credentials per surface answered
/// immediately, 284–604 guesses/s, no delay or lockout.
pub const MAX_FAILED_AUTH_ATTEMPTS: u32 = 5;

/// Window in which [`MAX_FAILED_AUTH_ATTEMPTS`] failures accumulate
/// for one source IP.
pub const FAILED_AUTH_WINDOW: Duration = Duration::from_secs(300);

/// How long a source IP stays blocked once it reaches
/// [`MAX_FAILED_AUTH_ATTEMPTS`] failures.
///
/// The block is temporary by design: it expires on its own, and one
/// correct credential clears the record outright, so a legitimate
/// operator who mistypes is never locked out permanently.
pub const FAILED_AUTH_BLOCK_DURATION: Duration = Duration::from_secs(60);

/// Failed credential attempts tolerated against one credential scope across
/// *all* source IPs inside [`FAILED_AUTH_WINDOW`] before that credential
/// scope is temporarily blocked (audit run-1 #40).
///
/// The per-IP budget is [`MAX_FAILED_AUTH_ATTEMPTS`] guesses; an attacker
/// rotating source addresses would otherwise get a fresh budget per address.
/// The aggregate budget is deliberately higher than a single IP's so a
/// handful of ordinary typos never reaches it, and its block is short and
/// temporary; every credential scope (per tunnel id / global password) is
/// tracked independently, so exhausting one scope does not lock out others.
pub const MAX_FAILED_AUTH_ATTEMPTS_PER_CREDENTIAL: u32 = 20;

/// How long one credential scope stays blocked after reaching
/// [`MAX_FAILED_AUTH_ATTEMPTS_PER_CREDENTIAL`] failures across source IPs.
///
/// Kept shorter than the per-IP block: the aggregate scope is shared by
/// legitimate clients, so an attacker must not be able to lock a credential
/// out for long. It expires on its own and a valid credential clears it.
pub const FAILED_AUTH_CREDENTIAL_BLOCK_DURATION: Duration = Duration::from_secs(30);

/// Upper bound on tracked (source IP, credential scope) records: once
/// exceeded, expired entries are dropped and the oldest remaining entry is
/// evicted per new scope, so a spray of fresh IPs/usernames cannot grow the
/// map without bound or turn accounting into quadratic work.
const MAX_TRACKED_AUTH_SCOPES: usize = 4096;

/// Per-source-IP and per-credential-scope failed-credential accounting shared
/// by the SOCKS5, HTTP proxy, and Admin surfaces (audit run-3 #1, run-1 #40).
///
/// Failures are scoped (per credential username and per resolved tunnel), so
/// a successful authentication for one tunnel/credential never clears
/// failures recorded against a different protected tunnel. Two budgets are
/// enforced atomically:
///
/// * per `(source IP, scope)`: [`MAX_FAILED_AUTH_ATTEMPTS`] failures inside
///   [`FAILED_AUTH_WINDOW`] block that IP/scope for
///   [`FAILED_AUTH_BLOCK_DURATION`];
/// * per `scope` across every IP: [`MAX_FAILED_AUTH_ATTEMPTS_PER_CREDENTIAL`]
///   failures block that credential scope for
///   [`FAILED_AUTH_CREDENTIAL_BLOCK_DURATION`], so rotating source addresses
///   cannot reset the budget against one password.
///
/// Both budgets also account for reservations in flight. Callers must claim
/// an attempt slot with [`FailedAuthLimiter::reserve_attempt`] *before*
/// comparing the credential, then convert the returned
/// [`FailedAuthAttemptGuard`] to [`FailedAuthAttemptGuard::fail`] or
/// [`FailedAuthAttemptGuard::succeed`]. A reservation that is neither
/// converted releases its in-flight slot without recording an outcome (use
/// [`FailedAuthAttemptGuard::release`] for a provisional credential check
/// that defers the authoritative verification to selection time). The lock
/// is never held across an `.await`: every method is synchronous and short.
///
/// Only attempts that actually present a credential are counted: an
/// anonymous request (or a missing `Authorization` header) presents
/// nothing to guess, so it neither counts nor is blocked.
#[derive(Debug)]
pub struct FailedAuthLimiter {
    max_failures: u32,
    window: Duration,
    block_duration: Duration,
    max_scope_failures: u32,
    scope_block_duration: Duration,
    state: Mutex<LimiterState>,
}

#[derive(Debug, Default)]
struct LimiterState {
    /// `(source IP, scope)` -> failure/in-flight accounting.
    by_ip: HashMap<IpAddr, HashMap<String, FailedAuthState>>,
    /// `scope` -> aggregate failure/in-flight accounting across all IPs.
    by_scope: HashMap<String, FailedAuthState>,
}

/// Failure/reservation record for one accounting key.
#[derive(Debug, Clone, Copy)]
struct FailedAuthState {
    failures: u32,
    window_start: Instant,
    blocked_until: Option<Instant>,
    /// Attempts that passed the limit check and are still being verified.
    /// Counted against the budget so concurrent guesses cannot all pass the
    /// check before any failure is recorded.
    in_flight: u32,
}

impl FailedAuthState {
    const fn new(now: Instant) -> Self {
        Self {
            failures: 0,
            window_start: now,
            blocked_until: None,
            in_flight: 0,
        }
    }

    const fn is_idle(&self) -> bool {
        self.failures == 0 && self.in_flight == 0 && self.blocked_until.is_none()
    }

    /// Reset an expired block/window and report whether one more attempt may
    /// be admitted given `failures + in_flight`.
    fn allows_attempt(&mut self, now: Instant, window: Duration, max_failures: u32) -> bool {
        if let Some(until) = self.blocked_until {
            if now < until {
                return false;
            }
            // Block expired: clean slate, the next attempt starts over.
            self.failures = 0;
            self.window_start = now;
            self.blocked_until = None;
        } else if now.saturating_duration_since(self.window_start) >= window {
            self.failures = 0;
            self.window_start = now;
        } else {
            // Within the window: keep accumulated failures.
        }
        self.failures.saturating_add(self.in_flight) < max_failures
    }

    fn is_blocked(&self, now: Instant) -> bool {
        self.blocked_until.is_some_and(|until| now < until)
    }
}

/// RAII reservation for one credential-verification attempt.
///
/// While this guard is alive the attempt counts against both the per-IP and
/// the per-credential-scope budgets (see [`FailedAuthLimiter`]). Convert it
/// with exactly one of:
///
/// * [`Self::fail`] — the presented credential was rejected;
/// * [`Self::succeed`] — the credential was accepted and the scope's
///   failure record should be cleared;
/// * [`Self::release`] — release the reservation without recording an
///   outcome (e.g. a provisional check whose authoritative verification is
///   deferred to selection time).
///
/// Dropping the guard without converting it releases the reservation without
/// recording an outcome, so an early return or cancelled future can never
/// leak an in-flight slot.
pub struct FailedAuthAttemptGuard<'a> {
    limiter: &'a FailedAuthLimiter,
    ip: IpAddr,
    scope: String,
    completed: bool,
}

impl std::fmt::Debug for FailedAuthAttemptGuard<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FailedAuthAttemptGuard")
            .field("ip", &self.ip)
            .field("scope", &self.scope)
            .field("completed", &self.completed)
            .finish_non_exhaustive()
    }
}

impl FailedAuthAttemptGuard<'_> {
    /// Record that the reserved credential attempt was rejected.
    pub fn fail(mut self) {
        self.completed = true;
        self.limiter.complete_failure(self.ip, &self.scope, true);
    }

    /// Record that the reserved credential attempt succeeded, clearing this
    /// scope's failure record for this IP and across IPs.
    pub fn succeed(mut self) {
        self.completed = true;
        self.limiter.complete_success(self.ip, &self.scope, true);
    }

    /// Release the reserved slot without recording a failure or success.
    pub fn release(mut self) {
        self.completed = true;
        self.limiter.release_reservation(self.ip, &self.scope);
    }
}

impl Drop for FailedAuthAttemptGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.limiter.release_reservation(self.ip, &self.scope);
        }
    }
}

impl Default for FailedAuthLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl FailedAuthLimiter {
    /// Limiter with the production limits.
    pub fn new() -> Self {
        Self {
            max_failures: MAX_FAILED_AUTH_ATTEMPTS,
            window: FAILED_AUTH_WINDOW,
            block_duration: FAILED_AUTH_BLOCK_DURATION,
            max_scope_failures: MAX_FAILED_AUTH_ATTEMPTS_PER_CREDENTIAL,
            scope_block_duration: FAILED_AUTH_CREDENTIAL_BLOCK_DURATION,
            state: Mutex::new(LimiterState::default()),
        }
    }

    /// Limiter with explicit limits (tests: short windows/blocks keep
    /// expiry tests fast instead of waiting out production durations).
    ///
    /// The aggregate per-credential budget defaults to four times
    /// `max_failures` (never below `max_failures`) and uses the same block
    /// duration.
    pub fn with_limits(max_failures: u32, window: Duration, block_duration: Duration) -> Self {
        Self::with_scope_limits(
            max_failures,
            window,
            block_duration,
            max_failures.saturating_mul(4).max(max_failures),
            block_duration,
        )
    }

    /// Limiter with explicit per-IP and per-credential-scope limits.
    pub fn with_scope_limits(
        max_failures: u32,
        window: Duration,
        block_duration: Duration,
        max_scope_failures: u32,
        scope_block_duration: Duration,
    ) -> Self {
        Self {
            max_failures,
            window,
            block_duration,
            max_scope_failures,
            scope_block_duration,
            state: Mutex::new(LimiterState::default()),
        }
    }

    /// Whether any credential scope for `ip` is currently blocked. Expired
    /// blocks/windows are pruned while checking.
    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut state = self.state.lock();
        let Some(scopes) = state.by_ip.get_mut(&ip) else {
            return false;
        };
        let mut blocked = false;
        scopes.retain(|_, entry| match entry.blocked_until {
            Some(until) => {
                if now < until {
                    blocked = true;
                    true
                } else {
                    entry.in_flight > 0
                }
            }
            None => entry.window_start + self.window > now || entry.in_flight > 0,
        });
        if scopes.is_empty() {
            state.by_ip.remove(&ip);
        }
        blocked
    }

    /// Atomically check both budgets and reserve one verification slot for
    /// `(ip, scope)`.
    ///
    /// Returns `None` when the IP/scope or the credential scope is blocked,
    /// or when its budget is already used up by recorded failures plus
    /// attempts still in flight. Otherwise the returned guard must be
    /// converted to [`FailedAuthAttemptGuard::fail`] or
    /// [`FailedAuthAttemptGuard::succeed`] (or [`FailedAuthAttemptGuard::release`]
    /// for a provisional check that will be verified again at selection
    /// time).
    ///
    /// This replaces the racy `is_blocked(ip)` + verify + `note_failure`
    /// sequence: a burst of concurrent connections can now claim at most the
    /// remaining budget before any of them verifies (audit run-1 #45).
    #[allow(
        clippy::significant_drop_tightening,
        reason = "both budget reservations must happen atomically under the single limiter mutex"
    )]
    pub fn reserve_attempt(&self, ip: IpAddr, scope: &str) -> Option<FailedAuthAttemptGuard<'_>> {
        let now = Instant::now();
        let mut state = self.state.lock();
        self.prune_and_bound(&mut state.by_ip, now);
        self.prune_and_bound_scopes(&mut state.by_scope, now);
        // An IP blocked on any scope is refused at auth time; otherwise a
        // source blocked while guessing one tunnel's password could still
        // start sessions on another. Scope-specific failures still only
        // affect their own credential budget.
        if state
            .by_ip
            .get(&ip)
            .is_some_and(|scopes| scopes.values().any(|entry| entry.is_blocked(now)))
        {
            return None;
        }

        let scope_ok = {
            let entry = state
                .by_scope
                .entry(scope.to_owned())
                .or_insert_with(|| FailedAuthState::new(now));
            let allowed = entry.allows_attempt(now, self.window, self.max_scope_failures);
            if allowed {
                entry.in_flight = entry.in_flight.saturating_add(1);
            }
            allowed
        };
        if !scope_ok {
            if state
                .by_scope
                .get(scope)
                .is_some_and(FailedAuthState::is_idle)
            {
                state.by_scope.remove(scope);
            }
            return None;
        }

        let ip_ok = {
            let scopes = state.by_ip.entry(ip).or_default();
            let entry = scopes
                .entry(scope.to_owned())
                .or_insert_with(|| FailedAuthState::new(now));
            let allowed = entry.allows_attempt(now, self.window, self.max_failures);
            if allowed {
                entry.in_flight = entry.in_flight.saturating_add(1);
            }
            allowed
        };
        if !ip_ok {
            // Roll back the aggregate reservation taken above.
            if let Some(entry) = state.by_scope.get_mut(scope) {
                entry.in_flight = entry.in_flight.saturating_sub(1);
            }
            if state
                .by_scope
                .get(scope)
                .is_some_and(FailedAuthState::is_idle)
            {
                state.by_scope.remove(scope);
            }
            if let Some(scopes) = state.by_ip.get_mut(&ip) {
                if scopes.get(scope).is_some_and(FailedAuthState::is_idle) {
                    scopes.remove(scope);
                }
                if scopes.is_empty() {
                    state.by_ip.remove(&ip);
                }
            }
            return None;
        }

        Some(FailedAuthAttemptGuard {
            limiter: self,
            ip,
            scope: scope.to_owned(),
            completed: false,
        })
    }

    /// Legacy whole-IP clear (used by tests and non-scoped callers): clears
    /// every failure record for `ip`.
    pub fn note_success(&self, ip: IpAddr) {
        let mut state = self.state.lock();
        let Some(scopes) = state.by_ip.remove(&ip) else {
            return;
        };
        for (scope, entry) in scopes {
            if let Some(aggregate) = state.by_scope.get_mut(&scope) {
                aggregate.failures = aggregate.failures.saturating_sub(entry.failures);
                if aggregate.failures < self.max_scope_failures {
                    aggregate.blocked_until = None;
                }
            }
            if state
                .by_scope
                .get(&scope)
                .is_some_and(FailedAuthState::is_idle)
            {
                state.by_scope.remove(&scope);
            }
        }
    }

    /// Clear only the failure record for `ip` in `scope`, leaving failures
    /// recorded against other tunnels/credentials untouched.
    pub fn note_success_scoped(&self, ip: IpAddr, scope: &str) {
        self.complete_success(ip, scope, false);
    }

    /// Legacy whole-IP failure record (default scope), used by tests and
    /// non-scoped callers.
    pub fn note_failure(&self, ip: IpAddr) {
        self.note_failure_scoped(ip, "default");
    }

    /// A presented credential was rejected: count it for `(ip, scope)`,
    /// blocking that scope once the threshold is reached inside the window.
    /// An already blocked record keeps its original block — hammering during
    /// the block does not extend it.
    pub fn note_failure_scoped(&self, ip: IpAddr, scope: &str) {
        self.complete_failure(ip, scope, false);
    }

    /// Record one failed attempt against `(ip, scope)` and the aggregate
    /// credential scope. `release_in_flight` converts a reservation held by
    /// the caller; public note methods pass `false`.
    fn complete_failure(&self, ip: IpAddr, scope: &str, release_in_flight: bool) {
        let now = Instant::now();
        let mut state = self.state.lock();
        self.prune_and_bound(&mut state.by_ip, now);
        self.prune_and_bound_scopes(&mut state.by_scope, now);

        // Per-IP accounting.
        let (ip_blocked_now, ip_newly_blocked, ip_failures) = {
            let scopes = state.by_ip.entry(ip).or_default();
            let entry = scopes
                .entry(scope.to_owned())
                .or_insert_with(|| FailedAuthState::new(now));
            if release_in_flight {
                entry.in_flight = entry.in_flight.saturating_sub(1);
            }
            if entry.is_blocked(now) {
                // Already blocked: hammering does not extend the block and
                // must not count toward the aggregate budget either (a
                // single blocked IP must not be able to lock out others).
                (true, false, entry.failures)
            } else {
                if entry.blocked_until.is_some() {
                    // Block expired: clean slate, the next failure starts over.
                    entry.failures = 0;
                    entry.window_start = now;
                    entry.blocked_until = None;
                } else if now.saturating_duration_since(entry.window_start) >= self.window {
                    entry.failures = 0;
                    entry.window_start = now;
                } else {
                    // Within the window: keep accumulated failures.
                }
                entry.failures = entry.failures.saturating_add(1);
                let newly_blocked = entry.failures >= self.max_failures;
                if newly_blocked {
                    entry.blocked_until = Some(now + self.block_duration);
                }
                (false, newly_blocked, entry.failures)
            }
        };

        // Aggregate per-credential-scope accounting.
        let (scope_newly_blocked, scope_failures) = {
            let entry = state
                .by_scope
                .entry(scope.to_owned())
                .or_insert_with(|| FailedAuthState::new(now));
            if release_in_flight {
                entry.in_flight = entry.in_flight.saturating_sub(1);
            }
            if ip_blocked_now || entry.is_blocked(now) {
                (false, entry.failures)
            } else {
                if entry.blocked_until.is_some() {
                    entry.failures = 0;
                    entry.window_start = now;
                    entry.blocked_until = None;
                } else if now.saturating_duration_since(entry.window_start) >= self.window {
                    entry.failures = 0;
                    entry.window_start = now;
                } else {
                    // Within the window: keep accumulated failures.
                }
                entry.failures = entry.failures.saturating_add(1);
                let newly_blocked = entry.failures >= self.max_scope_failures;
                if newly_blocked {
                    entry.blocked_until = Some(now + self.scope_block_duration);
                }
                (newly_blocked, entry.failures)
            }
        };

        // Drop entries that carry no state so a spray of fresh keys cannot
        // retain empty records.
        if let Some(scopes) = state.by_ip.get_mut(&ip) {
            if scopes.get(scope).is_some_and(FailedAuthState::is_idle) {
                scopes.remove(scope);
            }
            if scopes.is_empty() {
                state.by_ip.remove(&ip);
            }
        }
        if state
            .by_scope
            .get(scope)
            .is_some_and(FailedAuthState::is_idle)
        {
            state.by_scope.remove(scope);
        }

        // Release the lock before logging.
        drop(state);
        if ip_newly_blocked {
            tracing::warn!(
                "auth rate limit: {ip} blocked for {}s after {ip_failures} failed attempts",
                self.block_duration.as_secs(),
            );
        }
        if scope_newly_blocked {
            tracing::warn!(
                "auth rate limit: credential scope '{scope}' blocked across source IPs for {}s after {scope_failures} failed attempts",
                self.scope_block_duration.as_secs(),
            );
        }
    }

    /// Record a successful authentication and clear only this scope's failure
    /// record (per IP and across IPs). `release_in_flight` converts a
    /// reservation held by the caller; public note methods pass `false`.
    fn complete_success(&self, ip: IpAddr, scope: &str, release_in_flight: bool) {
        let now = Instant::now();
        let mut state = self.state.lock();
        if let Some(scopes) = state.by_ip.get_mut(&ip) {
            if let Some(entry) = scopes.get_mut(scope) {
                if release_in_flight {
                    entry.in_flight = entry.in_flight.saturating_sub(1);
                }
                entry.failures = 0;
                entry.blocked_until = None;
                entry.window_start = now;
                if entry.in_flight == 0 {
                    scopes.remove(scope);
                }
            }
            if scopes.is_empty() {
                state.by_ip.remove(&ip);
            }
        }
        if let Some(entry) = state.by_scope.get_mut(scope) {
            if release_in_flight {
                entry.in_flight = entry.in_flight.saturating_sub(1);
            }
            entry.failures = 0;
            entry.blocked_until = None;
            entry.window_start = now;
            if entry.in_flight == 0 {
                state.by_scope.remove(scope);
            }
        }
    }

    /// Release a reservation without recording an outcome.
    fn release_reservation(&self, ip: IpAddr, scope: &str) {
        let mut state = self.state.lock();
        if let Some(scopes) = state.by_ip.get_mut(&ip) {
            if let Some(entry) = scopes.get_mut(scope) {
                entry.in_flight = entry.in_flight.saturating_sub(1);
                if entry.is_idle() {
                    scopes.remove(scope);
                }
            }
            if scopes.is_empty() {
                state.by_ip.remove(&ip);
            }
        }
        if let Some(entry) = state.by_scope.get_mut(scope) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
            if entry.is_idle() {
                state.by_scope.remove(scope);
            }
        }
    }

    /// Drop expired records; if the total scope count is still at/above the
    /// cap, evict the oldest record so the map stays bounded.
    fn prune_and_bound(
        &self,
        state: &mut HashMap<IpAddr, HashMap<String, FailedAuthState>>,
        now: Instant,
    ) {
        let mut total: usize = state.values().map(HashMap::len).sum();
        if total >= MAX_TRACKED_AUTH_SCOPES {
            state.retain(|_, scopes| {
                scopes.retain(|_, entry| match entry.blocked_until {
                    Some(until) => until > now || entry.in_flight > 0,
                    None => entry.window_start + self.window > now || entry.in_flight > 0,
                });
                !scopes.is_empty()
            });
            total = state.values().map(HashMap::len).sum();
        }
        while total >= MAX_TRACKED_AUTH_SCOPES {
            let oldest = state
                .iter()
                .flat_map(|(ip, scopes)| {
                    scopes
                        .iter()
                        .map(move |(scope, entry)| (*ip, scope.clone(), entry.window_start))
                })
                .min_by_key(|(_, _, start)| *start);
            let Some((ip, scope, _)) = oldest else {
                break;
            };
            if let Some(scopes) = state.get_mut(&ip) {
                scopes.remove(&scope);
                if scopes.is_empty() {
                    state.remove(&ip);
                }
            }
            total = total.saturating_sub(1);
        }
    }

    /// Drop expired aggregate credential-scope records and keep the map
    /// bounded, mirroring [`Self::prune_and_bound`].
    fn prune_and_bound_scopes(&self, state: &mut HashMap<String, FailedAuthState>, now: Instant) {
        if state.len() >= MAX_TRACKED_AUTH_SCOPES {
            state.retain(|_, entry| match entry.blocked_until {
                Some(until) => until > now || entry.in_flight > 0,
                None => entry.window_start + self.window > now || entry.in_flight > 0,
            });
        }
        while state.len() >= MAX_TRACKED_AUTH_SCOPES {
            let oldest = state
                .iter()
                .filter(|(_, entry)| entry.in_flight == 0)
                .min_by_key(|(_, entry)| entry.window_start)
                .or_else(|| state.iter().min_by_key(|(_, entry)| entry.window_start))
                .map(|(scope, _)| scope.clone());
            let Some(scope) = oldest else {
                break;
            };
            state.remove(&scope);
        }
    }
}

/// Scope key for an authentication-time (username/password) failure.
pub(crate) fn auth_credential_scope(username: &str) -> String {
    format!("user:{username}")
}

/// Scope key for a selection-time failure against a resolved tunnel.
pub(crate) fn tunnel_auth_scope(tunnel_id: &str) -> String {
    format!("tunnel:{tunnel_id}")
}

/// Scope key for a dedicated listener's own credential pair (not the shared
/// per-tunnel password, which would otherwise share its aggregate budget).
pub(crate) fn dedicated_auth_scope(tunnel_id: &str) -> String {
    format!("dedicated:{tunnel_id}")
}

/// Process-wide failed-credential accounting shared by the SOCKS5,
/// HTTP proxy, and Admin surfaces, so guesses spread across surfaces
/// accumulate in one per-IP bucket (audit run-3 #1).
pub static SHARED_FAILED_AUTH_LIMITER: std::sync::LazyLock<FailedAuthLimiter> =
    std::sync::LazyLock::new(FailedAuthLimiter::new);

/// Shared credential check for routers that resolve a [`TunnelSelector`]
/// from optional SOCKS5/HTTP credentials.
///
/// [`MultiTenantRouter`](crate::core::router::MultiTenantRouter) and
/// [`PoolRouter`] authenticate the same way; the only difference is how
/// `AuthMode::None` without credentials behaves: a pool router always falls
/// back to the default pool, while a multi-tenant router requires anonymous
/// access to be enabled (see `none_without_credentials_ok`).
#[derive(Debug)]
pub struct AuthChecker<'a> {
    /// Auth mode selecting which credentials are accepted.
    pub auth_mode: AuthMode,
    /// Optional global password accepted for any selector.
    pub global_password: &'a Option<String>,
    /// Per-tunnel password overrides, keyed by tunnel id.
    pub per_tunnel_passwords: &'a RwLock<HashMap<String, String>>,
    /// Whether requests without credentials may use the default pool.
    pub allow_anonymous: bool,
    /// When true, `AuthMode::None` without credentials always selects the
    /// default pool instead of requiring anonymous access.
    pub none_without_credentials_ok: bool,
}

impl AuthChecker<'_> {
    /// Resolve `credentials` to a tunnel selector under this checker's config.
    pub fn authenticate(
        &self,
        credentials: Option<(&str, &str)>,
    ) -> Result<TunnelSelector, ProxyAuthError> {
        // `AuthMode::None` verifies no password, so `allow_anonymous =
        // false` cannot be honoured by rejecting presented credentials:
        // there is nothing to check them against, and any made-up
        // username/password pair was admitted. The knob can only mean
        // "this listener serves nobody", the fail-closed reading (audit
        // run-2, `proxy.auth.auth-mode-none-allow-anonymous-false-fail-open`).
        if self.auth_mode == AuthMode::None && !self.allow_anonymous {
            return Err(ProxyAuthError::AuthRequired);
        }
        match self.auth_mode {
            AuthMode::None => match credentials {
                Some((user, _pass)) => Ok(TunnelSelector::parse(user)),
                None if self.none_without_credentials_ok => Ok(TunnelSelector::DefaultPool),
                None => self.anonymous_or_required(),
            },
            AuthMode::Global => match credentials {
                None => self.anonymous_or_required(),
                Some((user, pass)) => self.check_global_password(user, pass),
            },
            AuthMode::PerTunnel => match credentials {
                None => self.anonymous_or_required(),
                Some((user, pass)) => {
                    let selector = TunnelSelector::parse(user);
                    self.per_tunnel_password(&selector).map_or_else(
                        || self.check_global_password(user, pass),
                        |tunnel_pass| {
                            if constant_time_eq_str(pass, &tunnel_pass) {
                                Ok(selector)
                            } else {
                                Err(ProxyAuthError::InvalidCredentials)
                            }
                        },
                    )
                }
            },
        }
    }

    /// `DefaultPool` when anonymous access is allowed, else auth is required.
    const fn anonymous_or_required(&self) -> Result<TunnelSelector, ProxyAuthError> {
        if self.allow_anonymous {
            Ok(TunnelSelector::DefaultPool)
        } else {
            Err(ProxyAuthError::AuthRequired)
        }
    }

    /// Check `pass` against the global password, falling back to anonymous access.
    fn check_global_password(
        &self,
        user: &str,
        pass: &str,
    ) -> Result<TunnelSelector, ProxyAuthError> {
        match self.global_password {
            Some(expected_pass) if constant_time_eq_str(pass, expected_pass) => {
                Ok(TunnelSelector::parse(user))
            }
            None if self.allow_anonymous => Ok(TunnelSelector::parse(user)),
            _ => Err(ProxyAuthError::InvalidCredentials),
        }
    }

    /// The configured per-tunnel password for a `ById` selector, if any.
    fn per_tunnel_password(&self, selector: &TunnelSelector) -> Option<String> {
        let TunnelSelector::ById(id) = selector else {
            return None;
        };
        self.per_tunnel_passwords.read().get(id).cloned()
    }
}

impl TunnelRouter for SingleTunnelRouter {
    fn authenticate(
        &self,
        credentials: Option<(&str, &str)>,
    ) -> Result<TunnelSelector, ProxyAuthError> {
        if let Some((expected_user, expected_pass)) = &self.auth {
            match credentials {
                Some((u, p))
                    if credentials_match(
                        (u, p),
                        (expected_user.as_str(), expected_pass.as_str()),
                    ) =>
                {
                    Ok(TunnelSelector::ById(self.tunnel_id.clone()))
                }
                Some(_) => Err(ProxyAuthError::InvalidCredentials),
                None => Err(ProxyAuthError::AuthRequired),
            }
        } else {
            Ok(TunnelSelector::ById(self.tunnel_id.clone()))
        }
    }

    fn failed_auth_scope(&self, _username: &str) -> String {
        if self.auth.is_some() {
            // A dedicated listener's single credential pair is one secret;
            // guessing it from rotating addresses must share one budget.
            dedicated_auth_scope(&self.tunnel_id)
        } else {
            // No password is configured, so any presented credential is
            // accepted; keep the scope distinct and harmless.
            "anonymous".to_string()
        }
    }

    fn select_tunnel<'a>(
        &'a self,
        _selector: &'a TunnelSelector,
        _credentials: Option<(&'a str, &'a str)>,
    ) -> Pin<Box<dyn Future<Output = io::Result<Arc<dyn ProxyTunnelTarget>>> + Send + 'a>> {
        // A dedicated router serves one tunnel whose credentials were
        // already verified by `authenticate`; there is nothing further
        // to check at selection time.
        let target = Arc::clone(&self.target);
        Box::pin(async move { Ok(target) })
    }

    fn selection_source(&self, _selector: &TunnelSelector, _tunnel_id: &str) -> &'static str {
        "dedicated"
    }
}

struct PoolInner {
    tunnels: HashMap<String, Arc<dyn ProxyTunnelTarget>>,
    keys: Vec<String>,
}

/// Router for shared ports managing multiple tunnels with pool strategies and credentials.
pub struct PoolRouter {
    inner: RwLock<PoolInner>,
    strategy: PoolStrategy,
    auth_mode: AuthMode,
    global_password: Option<String>,
    per_tunnel_passwords: RwLock<HashMap<String, String>>,
    allow_anonymous: bool,
    rr_counter: AtomicUsize,
}

impl std::fmt::Debug for PoolRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolRouter")
            .field("strategy", &self.strategy)
            .field("auth_mode", &self.auth_mode)
            .field("allow_anonymous", &self.allow_anonymous)
            .finish_non_exhaustive()
    }
}

/// Tunnel IDs in preference order for pool selection: targets backed
/// by a live session first, so a request does not pay a fresh
/// activation + handshake while live tunnels sit unused. Falls back to
/// the full key list when no target is live, so a fresh pool can still
/// bring tunnels up through real traffic — which is how targets become
/// live in the first place.
fn preferred_pool_ids(inner: &PoolInner) -> Vec<&String> {
    let live: Vec<&String> = inner
        .keys
        .iter()
        .filter(|id| {
            inner
                .tunnels
                .get(*id)
                .is_some_and(ProxyTunnelTarget::is_live)
        })
        .collect();
    if live.is_empty() {
        inner.keys.iter().collect()
    } else {
        live
    }
}

impl PoolRouter {
    /// Create a new pool router with the given strategy and anonymous access flag.
    pub fn new(strategy: PoolStrategy, allow_anonymous: bool) -> Self {
        Self {
            inner: RwLock::new(PoolInner {
                tunnels: HashMap::new(),
                keys: Vec::new(),
            }),
            strategy,
            auth_mode: AuthMode::None,
            global_password: None,
            per_tunnel_passwords: RwLock::new(HashMap::new()),
            allow_anonymous,
            rr_counter: AtomicUsize::new(0),
        }
    }

    /// Set authentication mode and optional global password.
    pub fn with_auth(mut self, auth_mode: AuthMode, global_password: Option<String>) -> Self {
        self.auth_mode = auth_mode;
        self.global_password = global_password;
        self
    }

    /// Configure per-tunnel override passwords used when `AuthMode::PerTunnel` is active.
    pub fn with_per_tunnel_passwords(self, passwords: HashMap<String, String>) -> Self {
        *self.per_tunnel_passwords.write() = passwords;
        self
    }

    /// Register or update a per-tunnel password override.
    pub fn set_tunnel_password(&self, id: impl Into<String>, password: impl Into<String>) {
        self.per_tunnel_passwords
            .write()
            .insert(id.into(), password.into());
    }

    /// Register a tunnel target in this pool.
    pub fn add_tunnel(self: &Arc<Self>, id: impl Into<String>, target: Arc<dyn ProxyTunnelTarget>) {
        let id_str = id.into();
        let mut inner = self.inner.write();
        if !inner.tunnels.contains_key(&id_str) {
            inner.keys.push(id_str.clone());
        }
        inner.tunnels.insert(id_str, target);
    }

    fn pick_pool_tunnel(&self) -> io::Result<(String, Arc<dyn ProxyTunnelTarget>)> {
        let inner = self.inner.read();
        if inner.keys.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "no tunnels registered in pool",
            ));
        }

        let candidates = preferred_pool_ids(&inner);
        let selected_id = match self.strategy {
            PoolStrategy::RoundRobin | PoolStrategy::LeastConn => {
                let idx = self.rr_counter.fetch_add(1, Ordering::Relaxed) % candidates.len();
                candidates.get(idx).copied()
            }
            PoolStrategy::Fallback => candidates.first().copied(),
            PoolStrategy::Random => {
                let idx = (rand::random::<u32>() as usize) % candidates.len();
                candidates.get(idx).copied()
            }
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "selected tunnel not found"))?;

        let id = selected_id.clone();
        let target =
            inner.tunnels.get(selected_id).cloned().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "selected tunnel not found")
            })?;
        drop(inner);
        Ok((id, target))
    }
}

impl PoolRouter {
    /// Enforce a resolved tunnel's per-tunnel override password at
    /// selection time, matching the multi-tenant router (audit run-1).
    fn verify_selected_password(
        &self,
        tunnel_id: &str,
        credentials: Option<(&str, &str)>,
    ) -> io::Result<()> {
        if self.auth_mode != AuthMode::PerTunnel {
            return Ok(());
        }
        let per_tunnel = self.per_tunnel_passwords.read().get(tunnel_id).cloned();
        let expected = per_tunnel.clone().or_else(|| self.global_password.clone());
        let ok = match (expected, credentials) {
            (Some(expected), Some((_, pass))) => constant_time_eq_str(pass, &expected),
            (Some(_), None) if per_tunnel.is_some() => false,
            (None, Some(_)) | (_, None) => self.allow_anonymous,
        };
        if ok {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid proxy credentials for the selected tunnel",
            ))
        }
    }
}

impl TunnelRouter for PoolRouter {
    fn authenticate(
        &self,
        credentials: Option<(&str, &str)>,
    ) -> Result<TunnelSelector, ProxyAuthError> {
        AuthChecker {
            auth_mode: self.auth_mode,
            global_password: &self.global_password,
            per_tunnel_passwords: &self.per_tunnel_passwords,
            allow_anonymous: self.allow_anonymous,
            // A pool router always falls back to the default pool when no
            // credentials are given under `AuthMode::None`.
            none_without_credentials_ok: true,
        }
        .authenticate(credentials)
    }

    fn failed_auth_scope(&self, username: &str) -> String {
        match self.auth_mode {
            AuthMode::None => auth_credential_scope(username),
            AuthMode::Global => "global".to_string(),
            AuthMode::PerTunnel => {
                let selector = TunnelSelector::parse(username);
                if let TunnelSelector::ById(id) = &selector
                    && self.per_tunnel_passwords.read().contains_key(id)
                {
                    return tunnel_auth_scope(id);
                }
                // The check falls back to the shared global password.
                "global".to_string()
            }
        }
    }

    fn select_tunnel<'a>(
        &'a self,
        selector: &'a TunnelSelector,
        credentials: Option<(&'a str, &'a str)>,
    ) -> Pin<Box<dyn Future<Output = io::Result<Arc<dyn ProxyTunnelTarget>>> + Send + 'a>> {
        Box::pin(async move {
            let ensure = |id: &str,
                          target: Arc<dyn ProxyTunnelTarget>|
             -> io::Result<Arc<dyn ProxyTunnelTarget>> {
                self.verify_selected_password(id, credentials)?;
                Ok(target)
            };
            match selector {
                TunnelSelector::ById(id) => {
                    let target = {
                        let inner = self.inner.read();
                        inner.tunnels.get(id).cloned().ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::NotFound,
                                format!("tunnel '{id}' not found in pool"),
                            )
                        })?
                    };
                    ensure(id, target)
                }
                TunnelSelector::ByKeyword(keyword) => {
                    let (id, target) = {
                        let inner = self.inner.read();
                        if inner.keys.is_empty() {
                            return Err(io::Error::new(
                                io::ErrorKind::NotConnected,
                                "no tunnels registered in pool",
                            ));
                        }
                        let candidates = preferred_pool_ids(&inner);
                        let idx = match keyword {
                            PoolKeyword::Random => {
                                (rand::random::<u32>() as usize) % candidates.len()
                            }
                            PoolKeyword::Auto
                            | PoolKeyword::RoundRobin
                            | PoolKeyword::LeastConn => {
                                self.rr_counter.fetch_add(1, Ordering::Relaxed) % candidates.len()
                            }
                        };
                        let id = candidates.get(idx).map(|id| (*id).clone());
                        let target = id
                            .as_ref()
                            .and_then(|id| inner.tunnels.get(id.as_str()))
                            .cloned();
                        drop(inner);
                        match (id, target) {
                            (Some(id), Some(target)) => (id, target),
                            _ => {
                                return Err(io::Error::new(
                                    io::ErrorKind::NotFound,
                                    "tunnel not found",
                                ));
                            }
                        }
                    };
                    ensure(&id, target)
                }
                TunnelSelector::ByTag(tag) => {
                    // Match prefix or substring in registered tunnel IDs
                    let matched = {
                        let inner = self.inner.read();
                        inner
                            .tunnels
                            .iter()
                            .find(|(id, _)| id.contains(tag))
                            .map(|(id, target)| (id.clone(), Arc::clone(target)))
                    };
                    let (id, target) = matched.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("no tunnel found matching tag '{tag}'"),
                        )
                    })?;
                    ensure(&id, target)
                }
                TunnelSelector::DefaultPool => {
                    let (id, target) = self.pick_pool_tunnel()?;
                    ensure(&id, target)
                }
            }
        })
    }

    fn selection_source(&self, selector: &TunnelSelector, _tunnel_id: &str) -> &'static str {
        match selector {
            TunnelSelector::ById(_) => "by_id",
            TunnelSelector::ByTag(_) => "by_tag",
            TunnelSelector::ByKeyword(PoolKeyword::Random) => "random",
            TunnelSelector::ByKeyword(_) => "round_robin",
            TunnelSelector::DefaultPool => match self.strategy {
                PoolStrategy::Random => "random",
                PoolStrategy::Fallback => "fallback_scan",
                PoolStrategy::RoundRobin | PoolStrategy::LeastConn => "round_robin",
            },
        }
    }
}

#[cfg(test)]
mod failed_auth_limiter_tests {
    use super::*;

    fn ip(last_octet: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, last_octet))
    }

    #[test]
    fn reservation_counts_in_flight_attempts_against_the_budget() {
        let limiter =
            FailedAuthLimiter::with_limits(3, Duration::from_secs(60), Duration::from_secs(60));
        let source = ip(2);
        // Claim the whole per-IP budget without recording any failure yet.
        let first = limiter.reserve_attempt(source, "tunnel:a").unwrap();
        let second = limiter.reserve_attempt(source, "tunnel:a").unwrap();
        let third = limiter.reserve_attempt(source, "tunnel:a").unwrap();
        assert!(
            limiter.reserve_attempt(source, "tunnel:a").is_none(),
            "a concurrent burst must not get more slots than the threshold"
        );
        // The aggregate budget is untouched by these three (limit is 4x).
        assert!(limiter.reserve_attempt(ip(3), "tunnel:a").is_some());
        // Dropping an unconverted guard releases its slot without a failure.
        drop(first);
        drop(second);
        drop(third);
        assert!(!limiter.is_blocked(source));
        assert!(limiter.reserve_attempt(source, "tunnel:a").is_some());
    }

    #[test]
    fn reservation_converts_to_failure_and_success() {
        let limiter =
            FailedAuthLimiter::with_limits(2, Duration::from_secs(60), Duration::from_secs(60));
        let source = ip(2);
        limiter.reserve_attempt(source, "tunnel:a").unwrap().fail();
        limiter.reserve_attempt(source, "tunnel:a").unwrap().fail();
        assert!(limiter.is_blocked(source));
        assert!(limiter.reserve_attempt(source, "tunnel:a").is_none());

        let limiter =
            FailedAuthLimiter::with_limits(2, Duration::from_secs(60), Duration::from_secs(60));
        limiter.reserve_attempt(source, "tunnel:a").unwrap().fail();
        assert!(!limiter.is_blocked(source));
        limiter
            .reserve_attempt(source, "tunnel:a")
            .unwrap()
            .succeed();
        assert!(!limiter.is_blocked(source));
        // A success cleared the previous failure's budget.
        limiter.reserve_attempt(source, "tunnel:a").unwrap().fail();
        assert!(!limiter.is_blocked(source));
    }

    #[test]
    fn aggregate_credential_budget_blocks_rotating_source_ips() {
        // Audit run-1 #40: each fresh source IP has its own per-IP budget,
        // but all of them share one budget per credential scope.
        let limiter = FailedAuthLimiter::with_scope_limits(
            5,
            Duration::from_secs(60),
            Duration::from_secs(60),
            3,
            Duration::from_secs(60),
        );
        let scope = "global";
        for source in [ip(10), ip(11), ip(12)] {
            limiter.reserve_attempt(source, scope).unwrap().fail();
        }
        // No individual IP is blocked and the fourth IP is fresh, yet the
        // shared credential scope has exhausted its aggregate budget.
        assert!(!limiter.is_blocked(ip(10)));
        assert!(
            limiter.reserve_attempt(ip(13), scope).is_none(),
            "rotating source IPs must not get a fresh budget against one secret"
        );
        // Other credential scopes remain usable (no global lockout).
        assert!(limiter.reserve_attempt(ip(13), "tunnel:other").is_some());
    }

    #[test]
    fn aggregate_credential_block_expires_and_success_clears_it() {
        let limiter = FailedAuthLimiter::with_scope_limits(
            5,
            Duration::from_secs(60),
            Duration::from_secs(60),
            2,
            Duration::from_millis(100),
        );
        limiter.reserve_attempt(ip(10), "global").unwrap().fail();
        limiter.reserve_attempt(ip(11), "global").unwrap().fail();
        assert!(limiter.reserve_attempt(ip(12), "global").is_none());
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            limiter.reserve_attempt(ip(12), "global").is_some(),
            "the aggregate block must be temporary"
        );

        // A valid credential clears the aggregate failure record.
        let limiter = FailedAuthLimiter::with_scope_limits(
            5,
            Duration::from_secs(60),
            Duration::from_secs(60),
            3,
            Duration::from_secs(60),
        );
        limiter.reserve_attempt(ip(10), "global").unwrap().fail();
        limiter.reserve_attempt(ip(11), "global").unwrap().fail();
        limiter.reserve_attempt(ip(12), "global").unwrap().succeed();
        limiter.reserve_attempt(ip(13), "global").unwrap().fail();
        limiter.reserve_attempt(ip(14), "global").unwrap().fail();
        // Still below the aggregate threshold because success cleared the
        // two earlier failures.
        assert!(limiter.reserve_attempt(ip(15), "global").is_some());
    }

    #[test]
    fn shared_password_routers_derive_one_scope_regardless_of_username() {
        // Global auth accepts any username for the same password; scoping by
        // username would let an attacker rotate usernames to reset the
        // aggregate budget.
        let router = PoolRouter::new(PoolStrategy::RoundRobin, false)
            .with_auth(AuthMode::Global, Some("shared-secret".to_string()));
        assert_eq!(router.failed_auth_scope("alice"), "global");
        assert_eq!(router.failed_auth_scope("bob"), "global");

        let mut overrides = HashMap::new();
        overrides.insert("tunnel-1".to_string(), "tunnel-secret".to_string());
        let router = PoolRouter::new(PoolStrategy::RoundRobin, false)
            .with_auth(AuthMode::PerTunnel, Some("shared-secret".to_string()))
            .with_per_tunnel_passwords(overrides);
        assert_eq!(
            router.failed_auth_scope("tunnel-1"),
            tunnel_auth_scope("tunnel-1")
        );
        assert_eq!(router.failed_auth_scope("tunnel-2"), "global");
        assert_eq!(router.failed_auth_scope("tag:web"), "global");
    }
}
