//! Multi-tunnel registry and memory-efficient tunnel storage.
//!
//! Manages thousands of WireGuard tunnel configurations indexed by unique tunnel IDs.
//! Dormant tunnels consume minimal memory (~500 bytes per tunnel) with zero active sockets,
//! while active tunnels hold running [`gotatun::device::Device`] and [`VirtualNetworkStack`] handles.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::{LifecycleMode, TunnelConfig};
use crate::core::CoreError;
use crate::core::health::{HealthStatus, TunnelHealthTracker};
use crate::core::protector::ProtectedUdpFactory;
use crate::netstack::{
    BridgeIpRecv, BridgeIpSend, DEFAULT_CONNECT_TIMEOUT, TunIpRecv, TunIpSend, VirtualNetworkStack,
};
use crate::proxy::{DynStream, ProxyTunnelTarget, ProxyUdpSocket};

/// A running WireGuard device, in either data-plane mode.
///
/// gotatun's `Device` is generic over its UDP factory and TUN pair,
/// so proxy mode and VPN mode are different types. This enum erases
/// that difference behind the three operations the lifecycle ever
/// calls (`suspend`, `resume`, `force_handshake`); everything else
/// about a tunnel (state, stats, netstack) lives on [`ActiveTunnel`].
pub enum WgDevice {
    /// Daemon proxy mode: default UDP factory, virtual smoltcp bridge.
    Proxy(
        gotatun::device::Device<(
            gotatun::udp::socket::UdpSocketFactory,
            BridgeIpSend,
            BridgeIpRecv,
        )>,
    ),
    /// Android VPN mode: protected UDP factory, shared TUN endpoint.
    Vpn(gotatun::device::Device<(ProtectedUdpFactory, TunIpSend, TunIpRecv)>),
}

impl std::fmt::Debug for WgDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Proxy(_) => f.debug_tuple("WgDevice::Proxy").finish_non_exhaustive(),
            Self::Vpn(_) => f.debug_tuple("WgDevice::Vpn").finish_non_exhaustive(),
        }
    }
}

impl WgDevice {
    /// Suspend the device (no-op when already suspended).
    pub async fn suspend(&self) {
        match self {
            Self::Proxy(device) => device.suspend().await,
            Self::Vpn(device) => device.suspend().await,
        }
    }

    /// Resume a suspended device.
    ///
    /// # Errors
    ///
    /// Returns the gotatun device error when the resume fails.
    pub async fn resume(&self) -> Result<(), gotatun::device::Error> {
        match self {
            Self::Proxy(device) => device.resume().await,
            Self::Vpn(device) => device.resume().await,
        }
    }

    /// Force a WireGuard handshake with one peer.
    ///
    /// # Errors
    ///
    /// Returns the gotatun device error when the peer is unknown or
    /// the handshake cannot start.
    pub async fn force_handshake(
        &self,
        public_key: &x25519_dalek::PublicKey,
    ) -> Result<(), gotatun::device::Error> {
        // Dalek 3 key in, dalek 2 key (gotatun pilah) out: convert
        // through raw bytes at the crate boundary.
        let public_key = gotatun::x25519::PublicKey::from(public_key.to_bytes());
        match self {
            Self::Proxy(device) => device.force_handshake(&public_key).await,
            Self::Vpn(device) => device.force_handshake(&public_key).await,
        }
    }
}

/// Operational state of a WireGuard tunnel in the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TunnelState {
    /// Config loaded in memory; no running device, sockets, or background tasks.
    #[default]
    Dormant,
    /// Currently transitioning from dormant to active.
    Activating,
    /// Fully active: WireGuard device running, smoltcp stack polling, routing traffic.
    Active,
    /// Temporarily suspended by idle teardown: sockets closed and timers stopped.
    Suspended,
}

impl std::fmt::Display for TunnelState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dormant => write!(f, "dormant"),
            Self::Activating => write!(f, "activating"),
            Self::Active => write!(f, "active"),
            Self::Suspended => write!(f, "suspended"),
        }
    }
}

/// EWMA decay time constant, in milliseconds: a failed connect counts
/// as a sample of this value (maximally slow), and latency samples are
/// clamped to at most this value. See [`crate::core::selection`].
pub(crate) const RTT_TAU_MS: u64 = 10_000;

/// Dynamic statistical counters for a single tunnel.
#[derive(Debug, Default)]
pub struct TunnelStats {
    /// Total received payload bytes.
    pub rx_bytes: AtomicU64,
    /// Total transmitted payload bytes.
    pub tx_bytes: AtomicU64,
    /// Currently active proxy connections routed through this tunnel.
    pub active_conns: AtomicUsize,
    /// Cumulative count of all proxy connections served.
    pub total_conns: AtomicU64,
    /// Unix timestamp (seconds) of the latest handshake.
    pub last_handshake: AtomicU64,
    /// Unix timestamp (seconds) when active connections last transitioned to zero.
    pub last_active_at: AtomicU64,
    /// Peak-EWMA of TCP-connect latency in milliseconds (alpha 0.2),
    /// recorded on connect success and as `tau` on tunnel-side
    /// failure. `0` means no sample yet. Selection scores a tunnel
    /// with no sample at a default RTT instead of zero.
    pub rtt_ewma_ms: AtomicU64,
    /// Unix timestamp (seconds) the tunnel was last (re)admitted to
    /// the pool by a boot or resume. `0` means never admitted. The
    /// slow-start weight ramps from this instant; it is deliberately
    /// not refreshed by traffic, so a busy tunnel reaches full weight
    /// instead of ramping forever.
    pub activated_at: AtomicU64,
}

impl TunnelStats {
    /// Create new empty statistics initialized to zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record newly received bytes.
    pub fn add_rx(&self, bytes: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Record newly transmitted bytes.
    pub fn add_tx(&self, bytes: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Update the last handshake timestamp.
    pub fn record_handshake(&self, ts_secs: u64) {
        self.last_handshake.store(ts_secs, Ordering::Relaxed);
    }

    /// Record one TCP-connect latency sample (milliseconds) into the
    /// Peak-EWMA: `ewma = 0.2 * sample + 0.8 * ewma`, with the first
    /// sample taken as-is. The sample is clamped to 1 ms–`tau`
    /// (10 s) first, so a single pathological dial cannot pin the
    /// score at an extreme. Lock-free: concurrent updates retry the
    /// compare-exchange until one wins, so no sample is silently lost.
    /// Only callers with a real dial verdict record here — a cached
    /// DNS answer is not a latency sample.
    pub fn record_rtt_sample(&self, sample_ms: u64) {
        let sample = sample_ms.clamp(1, RTT_TAU_MS);
        let _ = self
            .rtt_ewma_ms
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(if current == 0 {
                    sample
                } else {
                    (sample + 4 * current) / 5
                })
            });
    }

    /// Record a tunnel-side connect failure as a maximally slow
    /// (`tau`) latency sample, so the tunnel's selection score jumps
    /// instead of decaying quietly.
    pub fn record_rtt_failure(&self) {
        self.record_rtt_sample(RTT_TAU_MS);
    }

    /// Record the instant this tunnel was (re)admitted to the pool
    /// (boot or resume). Selection ramps its slow-start weight from
    /// this timestamp.
    pub fn record_activated(&self, ts_secs: u64) {
        self.activated_at.store(ts_secs, Ordering::Relaxed);
    }

    /// Record an active connection increment.
    pub fn inc_conns(&self) {
        self.active_conns.fetch_add(1, Ordering::SeqCst);
        self.total_conns.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an active connection decrement. If active conns hit 0, records `last_active_at`.
    /// Guarded against underflow if called when active_conns is already 0.
    pub fn dec_conns(&self) {
        let mut current = self.active_conns.load(Ordering::SeqCst);
        loop {
            if current == 0 {
                return;
            }
            match self.active_conns.compare_exchange_weak(
                current,
                current - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(prev) => {
                    if prev == 1 {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        self.last_active_at.store(now, Ordering::Relaxed);
                    }
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }
}

/// Handle to an active WireGuard tunnel.
pub struct ActiveTunnel {
    /// Unique identifier for this tunnel.
    pub id: String,
    /// Running WireGuard device.
    pub device: WgDevice,
    /// Userspace smoltcp network stack (proxy mode only).
    ///
    /// `None` in VPN mode: the shared TUN endpoint carries the data
    /// plane and no smoltcp stack is built for the tunnel.
    pub netstack: Option<Arc<VirtualNetworkStack>>,
    /// Shared statistics handle.
    pub stats: Arc<TunnelStats>,
}

impl std::fmt::Debug for ActiveTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveTunnel")
            .field("id", &self.id)
            .field("netstack", &self.netstack)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// Error for proxy-path operations on a tunnel without a netstack.
fn no_netstack_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "tunnel has no userspace netstack (VPN mode)",
    )
}

/// Outcome of an egress probe.
///
/// `Verified` means the data plane was actually proven to carry
/// traffic; `Unverified` means the check could not be performed at
/// all. `Unverified` is deliberately distinct from both success and
/// failure: a caller must neither treat it as egress proof nor
/// condemn the tunnel for it (audit run-1,
/// `core/probe_egress:vpn-mode-noop-success`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressProbeOutcome {
    /// Observed in-tunnel traffic (e.g. a DNS query) succeeded.
    Verified,
    /// No data-plane check is available in this mode (VPN mode has
    /// no smoltcp stack to probe through), so egress is unproven —
    /// not healthy, not failed.
    Unverified,
}

impl ActiveTunnel {
    /// Create a new active tunnel handle. `netstack` is `Some` in
    /// proxy mode and `None` in VPN mode.
    pub fn new(
        id: impl Into<String>,
        device: WgDevice,
        netstack: Option<Arc<VirtualNetworkStack>>,
        stats: Arc<TunnelStats>,
    ) -> Self {
        Self {
            id: id.into(),
            device,
            netstack,
            stats,
        }
    }

    /// Effective IP mode of the tunnel's netstack; `DualStack` when
    /// the tunnel has no netstack (VPN mode), where the mode is
    /// meaningless because no in-tunnel resolution happens.
    pub fn effective_ip_mode(&self) -> crate::config::IpMode {
        self.netstack
            .as_ref()
            .map_or(crate::config::IpMode::DualStack, |netstack| {
                netstack.effective_ip_mode()
            })
    }

    /// Close the netstack when present; no-op in VPN mode.
    pub async fn close_netstack(&self) {
        if let Some(netstack) = &self.netstack {
            netstack.close().await;
        }
    }

    /// Wake the netstack reactor when present; no-op in VPN mode.
    pub fn notify_netstack(&self) {
        if let Some(netstack) = &self.netstack {
            netstack.notify().notify_one();
        }
    }

    /// Probe egress through the netstack when present. In VPN mode
    /// there is no smoltcp egress to probe, so the outcome is
    /// [`EgressProbeOutcome::Unverified`]: the WireGuard handshake
    /// proves the peer answers, not that it forwards traffic, and
    /// callers must not treat "unverified" as proof of egress (nor
    /// as a failure). Previously this returned `Ok(())` in VPN mode,
    /// which the background prober took as egress proof and kept a
    /// handshake-only tunnel Healthy forever.
    pub async fn probe_egress(
        &self,
        timeout: std::time::Duration,
    ) -> io::Result<EgressProbeOutcome> {
        match &self.netstack {
            Some(netstack) => {
                netstack.probe_egress(timeout).await?;
                Ok(EgressProbeOutcome::Verified)
            }
            None => Ok(EgressProbeOutcome::Unverified),
        }
    }

    /// Resolve a domain name inside the tunnel under an explicit [`IpMode`].
    /// Fails with `NotConnected` in VPN mode (no netstack).
    pub fn resolve_in_tunnel_with_mode<'a>(
        &'a self,
        domain: &'a str,
        mode: crate::config::IpMode,
    ) -> Pin<Box<dyn Future<Output = io::Result<IpAddr>> + Send + 'a>> {
        match self.netstack.clone() {
            Some(netstack) => {
                Box::pin(async move { netstack.resolve_in_tunnel_with_mode(domain, mode).await })
            }
            None => Box::pin(async { Err(no_netstack_error()) }),
        }
    }

    /// Resolve a domain name inside the tunnel under an explicit [`IpMode`],
    /// returning all candidate IP addresses.
    /// Fails with `NotConnected` in VPN mode (no netstack).
    pub fn resolve_all_in_tunnel_with_mode<'a>(
        &'a self,
        domain: &'a str,
        mode: crate::config::IpMode,
    ) -> crate::proxy::router::ResolveAllFut<'a> {
        match self.netstack.clone() {
            Some(netstack) => {
                Box::pin(
                    async move { netstack.resolve_all_in_tunnel_with_mode(domain, mode).await },
                )
            }
            None => Box::pin(async { Err(no_netstack_error()) }),
        }
    }
}

impl ProxyTunnelTarget for ActiveTunnel {
    fn tcp_connect<'a>(
        &'a self,
        dst: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<DynStream>> + Send + 'a>> {
        let Some(netstack) = self.netstack.clone() else {
            return Box::pin(async { Err(no_netstack_error()) });
        };
        let stats = Arc::clone(&self.stats);
        Box::pin(async move {
            let stream = netstack.tcp_connect(dst).await?;
            let metered: DynStream = Box::new(MeteredStream {
                inner: Box::new(stream),
                stats,
            });
            Ok(metered)
        })
    }

    fn udp_bind<'a>(
        &'a self,
        local_port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn ProxyUdpSocket>>> + Send + 'a>> {
        let Some(netstack) = self.netstack.clone() else {
            return Box::pin(async { Err(no_netstack_error()) });
        };
        let stats = Arc::clone(&self.stats);
        Box::pin(async move {
            let sock = netstack.udp_bind(local_port).await?;
            let metered: Box<dyn ProxyUdpSocket> =
                Box::new(MeteredUdpSocket { inner: sock, stats });
            Ok(metered)
        })
    }

    fn resolve_in_tunnel<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<IpAddr>> + Send + 'a>> {
        let mode = self.effective_ip_mode();
        self.resolve_in_tunnel_with_mode(domain, mode)
    }

    fn resolve_all_in_tunnel<'a>(
        &'a self,
        domain: &'a str,
    ) -> crate::proxy::router::ResolveAllFut<'a> {
        let mode = self.effective_ip_mode();
        self.resolve_all_in_tunnel_with_mode(domain, mode)
    }

    fn connect_timeout(&self) -> std::time::Duration {
        self.netstack
            .as_ref()
            .map_or(DEFAULT_CONNECT_TIMEOUT, |netstack| {
                netstack.connect_timeout()
            })
    }

    fn bridge_syn_retransmits(&self) -> Option<u64> {
        self.netstack
            .as_ref()
            .and_then(ProxyTunnelTarget::bridge_syn_retransmits)
    }
}

/// A wrapper around a [`DynStream`] that updates tunnel RX and TX statistics.
pub struct MeteredStream {
    pub inner: DynStream,
    pub stats: Arc<TunnelStats>,
}

impl std::fmt::Debug for MeteredStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeteredStream")
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl MeteredStream {
    /// Create a new metered stream.
    pub fn new(inner: DynStream, stats: Arc<TunnelStats>) -> Self {
        Self { inner, stats }
    }
}

impl AsyncRead for MeteredStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if res.is_ready() {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0 {
                self.stats.add_rx(n as u64);
            }
        }
        res
    }
}

impl AsyncWrite for MeteredStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.stats.add_tx(n as u64);
        }
        res
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A wrapper around [`ProxyUdpSocket`] tracking traffic metrics.
pub struct MeteredUdpSocket {
    inner: Box<dyn ProxyUdpSocket>,
    stats: Arc<TunnelStats>,
}

impl std::fmt::Debug for MeteredUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeteredUdpSocket")
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl ProxyUdpSocket for MeteredUdpSocket {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        let stats = Arc::clone(&self.stats);
        Box::pin(async move {
            let n = self.inner.send_to(buf, target).await?;
            stats.add_tx(n as u64);
            Ok(n)
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>> {
        let stats = Arc::clone(&self.stats);
        Box::pin(async move {
            let (n, addr) = self.inner.recv_from(buf).await?;
            stats.add_rx(n as u64);
            Ok((n, addr))
        })
    }

    fn local_port(&self) -> u16 {
        self.inner.local_port()
    }
}

/// An entry in the [`TunnelRegistry`], holding both dormant config and dynamic state.
#[derive(Debug)]
pub struct TunnelEntry {
    /// Unique tunnel ID (e.g., "wgcf-001").
    pub id: String,
    /// WireGuard tunnel configuration (keys, peers, interface).
    pub config: RwLock<TunnelConfig>,
    /// Lifecycle policy (Lazy or AlwaysOn).
    pub lifecycle_mode: LifecycleMode,
    /// Current operational state.
    pub state: RwLock<TunnelState>,
    /// Live statistical counters.
    pub stats: Arc<TunnelStats>,
    /// Live health status and circuit breaker tracker.
    pub health: Arc<TunnelHealthTracker>,
    /// Reference to the active device handle, if currently booted.
    pub active: RwLock<Option<Arc<ActiveTunnel>>>,
    /// Dedicated local port assigned to this tunnel, if any.
    pub assigned_port: RwLock<Option<u16>>,
    /// Mutual exclusion lock ensuring serialized activation/boot per tunnel.
    pub activation_lock: Arc<tokio::sync::Mutex<()>>,
    /// Whether this tunnel is administratively disabled (`true` = off).
    pub disabled: std::sync::atomic::AtomicBool,
    /// Whether a disable is waiting for live sessions to drain: the
    /// tunnel is disabled but still Active because connections are
    /// running; the idle checker suspends it once they drop to zero
    /// (audit run-1, medium).
    pub disable_pending: std::sync::atomic::AtomicBool,
}

impl TunnelEntry {
    /// Construct a new dormant tunnel entry.
    pub fn new(id: impl Into<String>, config: TunnelConfig, lifecycle_mode: LifecycleMode) -> Self {
        let id_str = id.into();
        Self {
            id: id_str,
            config: RwLock::new(config),
            lifecycle_mode,
            state: RwLock::new(TunnelState::Dormant),
            stats: Arc::new(TunnelStats::new()),
            health: Arc::new(TunnelHealthTracker::new()),
            active: RwLock::new(None),
            assigned_port: RwLock::new(None),
            activation_lock: Arc::new(tokio::sync::Mutex::new(())),
            disabled: std::sync::atomic::AtomicBool::new(false),
            disable_pending: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Set assigned dedicated port.
    pub fn with_assigned_port(self, port: u16) -> Self {
        *self.assigned_port.write() = Some(port);
        self
    }

    /// Update the assigned port.
    pub fn set_assigned_port(&self, port: u16) {
        *self.assigned_port.write() = Some(port);
    }

    /// Check if the tunnel is currently in the active state.
    pub fn is_active(&self) -> bool {
        *self.state.read() == TunnelState::Active
    }

    /// Check if the tunnel is administratively disabled.
    pub fn is_disabled(&self) -> bool {
        self.disabled.load(Ordering::Relaxed)
    }

    /// Whether this tunnel has completed at least one WireGuard handshake.
    ///
    /// A tunnel that has never handshaked is unproven: it may be freshly
    /// started (handshake still in flight) or permanently unreachable.
    /// Pool selection prefers proven tunnels so a broken unproven tunnel
    /// cannot burn a real connection's failover budget while proven
    /// tunnels are available; the active prober still proves unproven
    /// tunnels independently.
    pub fn has_handshaked(&self) -> bool {
        self.stats.last_handshake.load(Ordering::Relaxed) > 0
    }

    /// Set whether the tunnel is administratively disabled.
    pub fn set_disabled(&self, disabled: bool) {
        self.disabled.store(disabled, Ordering::Relaxed);
    }

    /// Check whether a disable is waiting for live sessions to drain.
    pub fn is_disable_pending(&self) -> bool {
        self.disable_pending.load(Ordering::Relaxed)
    }

    /// Set whether a disable is waiting for live sessions to drain.
    pub fn set_disable_pending(&self, pending: bool) {
        self.disable_pending.store(pending, Ordering::Relaxed);
    }

    /// Generate a summary snapshot for status APIs and TUI dashboards.
    pub fn summary(&self) -> TunnelSummary {
        let state = *self.state.read();
        let endpoint = self.config.read().peers.first().map(|p| p.endpoint.clone());
        let last_handshake = self.stats.last_handshake.load(Ordering::Relaxed);
        let last_active = self.stats.last_active_at.load(Ordering::Relaxed);

        TunnelSummary {
            id: self.id.clone(),
            state,
            mode: self.lifecycle_mode,
            active_conns: self.stats.active_conns.load(Ordering::Relaxed),
            total_conns: self.stats.total_conns.load(Ordering::Relaxed),
            rx_bytes: self.stats.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.stats.tx_bytes.load(Ordering::Relaxed),
            last_handshake: (last_handshake > 0).then_some(last_handshake),
            last_active_at: (last_active > 0).then_some(last_active),
            assigned_port: *self.assigned_port.read(),
            endpoint,
            health: self.health.current_status(),
            consecutive_failures: self.health.consecutive_failures(),
            cooldown_remaining_secs: self.health.cooldown_remaining_secs(),
            disabled: self.is_disabled(),
            disable_pending: self.is_disable_pending(),
        }
    }
}

/// Aggregate counters for `/status`, computed in one pass without
/// building per-tunnel summaries. See [`TunnelRegistry::aggregate_stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelAggregateStats {
    /// Number of registered tunnels.
    pub total: usize,
    /// Tunnels currently active.
    pub active: usize,
    /// Tunnels currently suspended.
    pub suspended: usize,
    /// Tunnels currently dormant.
    pub dormant: usize,
    /// Administratively disabled tunnels.
    pub disabled: usize,
    /// Health counters.
    pub healthy: usize,
    /// Health counters.
    pub untested: usize,
    /// Health counters.
    pub unhealthy: usize,
    /// Health counters.
    pub half_open: usize,
    /// Health counters.
    pub dead: usize,
    /// Sum of `stats.total_conns`.
    pub total_connections: u64,
    /// Sum of `stats.active_conns`.
    pub active_connections: usize,
    /// Sum of `stats.rx_bytes`.
    pub rx_bytes: u64,
    /// Sum of `stats.tx_bytes`.
    pub tx_bytes: u64,
}

/// Serializable snapshot of tunnel health and metrics.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TunnelSummary {
    /// Unique tunnel ID.
    pub id: String,
    /// Current operational state.
    pub state: TunnelState,
    /// Configured lifecycle mode.
    pub mode: LifecycleMode,
    /// Number of concurrent active proxy connections.
    pub active_conns: usize,
    /// Total cumulative connections served.
    pub total_conns: u64,
    /// Total bytes received through this tunnel.
    pub rx_bytes: u64,
    /// Total bytes transmitted through this tunnel.
    pub tx_bytes: u64,
    /// Timestamp of the last handshake (seconds since UNIX epoch), if any.
    pub last_handshake: Option<u64>,
    /// Timestamp when active connections last dropped to 0, if any.
    pub last_active_at: Option<u64>,
    /// Dedicated local port assigned, if any.
    pub assigned_port: Option<u16>,
    /// Primary WireGuard peer endpoint address.
    pub endpoint: Option<String>,
    /// Health status of the tunnel.
    #[serde(default)]
    pub health: HealthStatus,
    /// Consecutive connection or probe failures.
    #[serde(default)]
    pub consecutive_failures: usize,
    /// Remaining circuit breaker cooldown in seconds.
    #[serde(default)]
    pub cooldown_remaining_secs: u64,
    /// Whether the tunnel is administratively disabled.
    #[serde(default)]
    pub disabled: bool,
    /// Whether a disable is waiting for live sessions to drain (the
    /// tunnel is disabled but still Active with running connections).
    #[serde(default)]
    pub disable_pending: bool,
}

#[derive(Debug)]
struct RegistryInner {
    entries: HashMap<String, Arc<TunnelEntry>>,
    keys: Vec<String>,
}

/// Thread-safe registry holding thousands of tunnel configurations.
#[derive(Debug)]
pub struct TunnelRegistry {
    inner: RwLock<RegistryInner>,
}

impl Default for TunnelRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelRegistry {
    /// Create a new empty registry.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(RegistryInner {
                entries: HashMap::new(),
                keys: Vec::new(),
            }),
        }
    }

    /// Register a new tunnel entry. Fails if a tunnel with the same ID already exists.
    pub fn register(&self, entry: TunnelEntry) -> Result<Arc<TunnelEntry>, CoreError> {
        let id = entry.id.clone();
        let arc_entry = Arc::new(entry);
        {
            let mut inner = self.inner.write();
            if inner.entries.contains_key(&id) {
                return Err(CoreError::DuplicateTunnel(id));
            }
            inner.keys.push(id.clone());
            inner.entries.insert(id, Arc::clone(&arc_entry))
        };
        Ok(arc_entry)
    }

    /// Replace an existing tunnel entry or register a new one.
    pub fn replace(&self, entry: TunnelEntry) -> Arc<TunnelEntry> {
        let mut inner = self.inner.write();
        let id = entry.id.clone();
        let arc_entry = Arc::new(entry);
        if !inner.entries.contains_key(&id) {
            inner.keys.push(id.clone());
        }
        inner.entries.insert(id, Arc::clone(&arc_entry));
        arc_entry
    }

    /// Look up a tunnel entry by its unique ID.
    pub fn get(&self, id: &str) -> Option<Arc<TunnelEntry>> {
        let inner = self.inner.read();
        inner.entries.get(id).cloned()
    }

    /// Look up a tunnel entry by its registered sequential index.
    pub fn get_by_index(&self, index: usize) -> Option<Arc<TunnelEntry>> {
        let inner = self.inner.read();
        inner
            .keys
            .get(index)
            .and_then(|id| inner.entries.get(id))
            .cloned()
    }

    /// Look up a tunnel ID by its registered sequential index without cloning all IDs.
    pub fn id_by_index(&self, index: usize) -> Option<String> {
        let inner = self.inner.read();
        inner.keys.get(index).cloned()
    }

    /// Find the tunnel ID with the least active connections in a single scan.
    pub fn least_conn_id(&self) -> Option<String> {
        let mut min_conns = usize::MAX;
        let mut chosen = None;
        {
            let inner = self.inner.read();
            for (id, entry) in &inner.entries {
                let conns = entry.stats.active_conns.load(Ordering::Relaxed);
                if conns < min_conns {
                    min_conns = conns;
                    chosen = Some(id.clone());
                }
            }
        }
        chosen
    }

    /// Return all registered tunnel IDs in insertion order.
    pub fn all_ids(&self) -> Vec<String> {
        let inner = self.inner.read();
        inner.keys.clone()
    }

    /// Return registered tunnel IDs whose health status is routable.
    pub fn healthy_ids(&self) -> Vec<String> {
        let inner = self.inner.read();
        inner
            .keys
            .iter()
            .filter(|k| {
                inner
                    .entries
                    .get(*k)
                    .is_some_and(|entry| entry.health.can_route())
            })
            .cloned()
            .collect()
    }

    /// Return all registered tunnel entries.
    pub fn all_entries(&self) -> Vec<Arc<TunnelEntry>> {
        let inner = self.inner.read();
        inner
            .keys
            .iter()
            .filter_map(|k| inner.entries.get(k).cloned())
            .collect()
    }

    /// Total count of tunnels registered in memory.
    pub fn count(&self) -> usize {
        let inner = self.inner.read();
        inner.keys.len()
    }

    /// Total count of tunnels currently in the [`TunnelState::Active`] state.
    pub fn active_count(&self) -> usize {
        let inner = self.inner.read();
        inner
            .entries
            .values()
            .filter(|entry| entry.is_active())
            .count()
    }

    /// Remove a tunnel from the registry by its ID.
    pub fn remove(&self, id: &str) -> Option<Arc<TunnelEntry>> {
        let mut inner = self.inner.write();
        let entry = inner.entries.remove(id);
        if entry.is_some() {
            inner.keys.retain(|k| k != id);
        }
        entry
    }

    /// Allocation-free aggregate counters for the `/status` endpoint.
    ///
    /// `/status` only needs fourteen totals; building N [`TunnelSummary`]
    /// values for it cloned every id, endpoint and state snapshot just to
    /// count them. This walks the entries once and allocates nothing.
    pub fn aggregate_stats(&self) -> TunnelAggregateStats {
        let inner = self.inner.read();
        let mut agg = TunnelAggregateStats::default();
        for entry in inner.entries.values() {
            agg.total += 1;
            let state = *entry.state.read();
            match state {
                TunnelState::Dormant => agg.dormant += 1,
                TunnelState::Activating => {}
                TunnelState::Active => agg.active += 1,
                TunnelState::Suspended => agg.suspended += 1,
            }
            if entry.is_disabled() {
                agg.disabled += 1;
            }
            match entry.health.current_status() {
                HealthStatus::Healthy => agg.healthy += 1,
                HealthStatus::Untested => agg.untested += 1,
                HealthStatus::Unhealthy => agg.unhealthy += 1,
                HealthStatus::HalfOpen => agg.half_open += 1,
                HealthStatus::Dead => agg.dead += 1,
            }
            agg.total_connections += entry.stats.total_conns.load(Ordering::Relaxed);
            agg.active_connections += entry.stats.active_conns.load(Ordering::Relaxed);
            agg.rx_bytes += entry.stats.rx_bytes.load(Ordering::Relaxed);
            agg.tx_bytes += entry.stats.tx_bytes.load(Ordering::Relaxed);
        }
        drop(inner);
        agg
    }

    /// Count tunnels in `Active` or `Activating` state except `exclude_id`.
    ///
    /// Used by `LifecycleController::enforce_max_active_tunnels` on every
    /// activation: the previous implementation cloned a `Vec<Arc<...>>`
    /// of all entries just to count, under the eviction lock.
    pub(crate) fn count_active_or_activating_excluding(&self, exclude_id: &str) -> usize {
        let inner = self.inner.read();
        inner
            .entries
            .values()
            .filter(|entry| {
                entry.id != exclude_id
                    && matches!(
                        *entry.state.read(),
                        TunnelState::Active | TunnelState::Activating
                    )
            })
            .count()
    }

    /// Generate summary statistics snapshots for all tunnels.
    pub fn get_stats(&self) -> Vec<TunnelSummary> {
        let inner = self.inner.read();
        inner
            .keys
            .iter()
            .filter_map(|k| inner.entries.get(k))
            .map(|entry| entry.summary())
            .collect()
    }

    /// Clear all entries from the registry.
    pub fn clear(&self) {
        let mut inner = self.inner.write();
        inner.entries.clear();
        inner.keys.clear();
    }
}
