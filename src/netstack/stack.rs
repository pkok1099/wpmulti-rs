//! Virtual smoltcp network stack and Tokio reactor event loop.
//!
//! Provides [`VirtualNetworkStack`], managing the userspace Layer 3 smoltcp interface,
//! IP routing table, socket set, and asynchronous reactor background task.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::time::Duration as StdDuration;

use parking_lot::Mutex;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::Socket;
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::socket::udp::{
    PacketBuffer as UdpPacketBuffer, PacketMetadata as UdpPacketMetadata, Socket as UdpSocket,
};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv4Cidr, Ipv6Address, Ipv6Cidr,
};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::config::WgInterfaceConfig;
use crate::netstack::bridge::{BridgeCounters, VirtualTunBridge};
use crate::netstack::dns::{DnsLruCache, InTunnelDnsResolver};
use crate::netstack::stream::{VirtualTcpStream, VirtualUdpSocket, to_smoltcp_endpoint};

/// TCP socket receive buffer size (256 KiB).
///
/// smoltcp derives the advertised window scale from this buffer
/// (`rx_cap_log2 - 16`), so the previous 64 KiB meant scale 0 and a
/// hard 64 KiB/RTT throughput ceiling per connection. Measured on
/// Colab (2 vCPU): tunnel throughput 0.8-1.83 MBps at only ~9-17%
/// of one daemon core while direct reached 31 MBps — a window/
/// latency ceiling, not CPU. 256 KiB gives scale 2 and a 256 KiB
/// advertised window. Cost: the buffer is allocated per connection.
pub const TCP_RX_BUF_SIZE: usize = 256 * 1024;
/// TCP socket transmit buffer size (64 KiB). Kept smaller than RX:
/// download dominates the measured workload, and TX only bounds how
/// much upload is queued ahead of the peer's advertised window.
pub const TCP_TX_BUF_SIZE: usize = 65536;
/// Default UDP socket packet queue capacity (16 datagrams).
pub const UDP_PACKET_QUEUE_CAPACITY: usize = 16;
/// Default UDP payload buffer size (64 KiB).
pub const UDP_PAYLOAD_BUF_SIZE: usize = 65536;
/// Default connection timeout.
pub const DEFAULT_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(15);
/// Maximum concurrent sockets in `SocketSet` to prevent unbounded buffer allocation.
pub const MAX_ACTIVE_SOCKETS: usize = 4096;

/// Waker slot index for per-socket shutdown wakeup notifications.
#[derive(Debug, Clone, Copy)]
pub(crate) enum WakerSlot {
    Recv = 0,
    Send = 1,
}

/// Shared inner network stack state protected by a fast synchronous mutex.
pub struct StackInner {
    pub iface: Interface,
    pub sockets: SocketSet<'static>,
    /// Handles currently in `sockets`. Every stream read/write and the
    /// reactor's reap pass need to know whether a handle is still live;
    /// scanning `sockets` for that was O(#sockets) on every poll (thousands
    /// of comparisons per chunk once a daemon holds many connections), so
    /// the set mirrors the set's handles instead.
    pub(crate) live: HashSet<SocketHandle>,
    /// Local ports bound by the sockets in `sockets`, with how many sockets
    /// hold each one: an explicit `udp_bind(port)` may bind the same port
    /// twice, and releasing one of them must not free the port the other
    /// still holds. `alloc_free_ephemeral_port` used to recompute this by
    /// scanning every socket for every candidate port.
    pub(crate) ports_in_use: HashMap<u16, u16>,
    /// Port recorded when each socket was indexed, so removing a socket is
    /// exact even when the socket can no longer report its own endpoint (an
    /// aborted TCP socket may already be closed while still in the set).
    /// Also lets the invariant test check `ports_in_use` against the holders
    /// it was derived from.
    pub(crate) port_of_socket: HashMap<SocketHandle, u16>,
    /// Number of sockets in `sockets`, kept in step with `live` so the
    /// `MAX_ACTIVE_SOCKETS` cap never walks the set either.
    pub(crate) socket_count: usize,
    pub pending_reap: Vec<SocketHandle>,
    pub shutdown: bool,
    pub shutdown_wakers: HashMap<SocketHandle, [Option<std::task::Waker>; 2]>,
    pub local_v4: Option<Ipv4Addr>,
    pub local_v6: Option<Ipv6Addr>,
    pub effective_ip_mode: crate::config::IpMode,
}

/// Whether a deferred-reap socket has finished closing and may be removed.
fn socket_reapable(sockets: &SocketSet<'_>, handle: SocketHandle) -> bool {
    match sockets.get::<Socket<'_>>(handle) {
        Socket::Tcp(s) => matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait),
        Socket::Udp(_) | Socket::Dns(_) => true,
    }
}

/// Remove `handle` from the socket set and from the index that mirrors it.
/// Returns `false` (and changes nothing) when the handle was already gone.
///
/// Free function rather than a method because the reactor reaches the same
/// fields through a disjoint `&mut` split, where a `&mut self` call is not
/// available; both paths must keep the index in step identically.
fn remove_indexed_socket(
    sockets: &mut SocketSet<'_>,
    live: &mut HashSet<SocketHandle>,
    ports_in_use: &mut HashMap<u16, u16>,
    port_of_socket: &mut HashMap<SocketHandle, u16>,
    handle: SocketHandle,
) -> bool {
    if !live.remove(&handle) {
        return false;
    }
    if let Some(port) = port_of_socket.remove(&handle)
        && let Some(holders) = ports_in_use.get_mut(&port)
    {
        *holders = holders.saturating_sub(1);
        if *holders == 0 {
            ports_in_use.remove(&port);
        }
    }
    sockets.remove(handle);
    true
}

impl StackInner {
    /// Whether `handle` is still in the socket set. O(1), and the reason
    /// `sockets.iter().any(..)` no longer appears on any poll path.
    pub(crate) fn is_live(&self, handle: SocketHandle) -> bool {
        self.live.contains(&handle)
    }

    /// Index a socket just added to `sockets`, bound to `port` (0 = unbound).
    pub(crate) fn note_socket_added(&mut self, handle: SocketHandle, port: u16) {
        self.live.insert(handle);
        self.socket_count = self.live.len();
        if port != 0 {
            self.port_of_socket.insert(handle, port);
            *self.ports_in_use.entry(port).or_insert(0) += 1;
        }
    }

    /// Remove `handle`, its port reference and its liveness index. Removing
    /// a handle that is already gone is a no-op instead of a panic.
    pub(crate) fn remove_socket(&mut self, handle: SocketHandle) {
        if remove_indexed_socket(
            &mut self.sockets,
            &mut self.live,
            &mut self.ports_in_use,
            &mut self.port_of_socket,
            handle,
        ) {
            self.socket_count = self.live.len();
        }
    }
}

/// Register a waker to be notified when the network stack shuts down (bounded by active sockets).
pub(crate) fn register_shutdown_waker(
    wakers: &mut HashMap<SocketHandle, [Option<std::task::Waker>; 2]>,
    handle: SocketHandle,
    slot: WakerSlot,
    waker: &std::task::Waker,
) {
    let entry = wakers.entry(handle).or_insert([None, None]);
    let idx = slot as usize;
    if let Some(target) = entry.get_mut(idx)
        && !target.as_ref().is_some_and(|w| w.will_wake(waker))
    {
        *target = Some(waker.clone());
    }
}

impl std::fmt::Debug for StackInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StackInner").finish_non_exhaustive()
    }
}

/// DNS configuration for a virtual network stack.
///
/// `shared_cache` is the cache this stack's resolver uses. The
/// lifecycle hands every tunnel boot the same shared front cache
/// ([`StackDnsConfig::with_shared_cache`]), so an answer learned
/// through one tunnel is reusable through another with the same
/// upstream scope — a deliberate reversal of the audit run-3 #4
/// per-tunnel separation, with upstream-scope keying as mitigation.
/// [`StackDnsConfig::new`] still builds a private cache for tests
/// and local stacks.
#[derive(Debug)]
pub struct StackDnsConfig {
    /// Fallback DNS server used when the tunnel `.conf` omits `DNS`.
    pub fallback: SocketAddr,
    /// Resolution strategy (`TunnelOnly`, `TunnelFirst`, `Host`).
    pub strategy: crate::config::toml_config::DnsStrategy,
    /// DNS cache this stack's resolver uses (the shared front cache
    /// in production; private when built with [`StackDnsConfig::new`]).
    pub shared_cache: Arc<DnsLruCache>,
}

impl StackDnsConfig {
    /// Build DNS config with a fresh private cache.
    pub fn new(fallback: SocketAddr, strategy: crate::config::toml_config::DnsStrategy) -> Self {
        Self {
            fallback,
            strategy,
            shared_cache: Arc::new(DnsLruCache::new(2048)),
        }
    }

    /// Build DNS config sharing one explicitly supplied cache with
    /// other stacks built from the same instance (the lifecycle's
    /// front cache in production — see [`StackDnsConfig`]).
    pub const fn with_shared_cache(
        fallback: SocketAddr,
        strategy: crate::config::toml_config::DnsStrategy,
        shared_cache: Arc<DnsLruCache>,
    ) -> Self {
        Self {
            fallback,
            strategy,
            shared_cache,
        }
    }
}

/// Userspace virtual network stack attached to a WireGuard tunnel.
#[derive(Debug)]
pub struct VirtualNetworkStack {
    inner: Arc<Mutex<StackInner>>,
    notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    reactor_handle: Mutex<Option<JoinHandle<()>>>,
    configured_addresses: Vec<ipnetwork::IpNetwork>,
    next_ephemeral_port: AtomicU16,
    dns_resolver: InTunnelDnsResolver,
    connect_timeout_ms: AtomicU64,
    /// Probe counters shared with the bridge the reactor owns.
    bridge_counters: Arc<BridgeCounters>,
}

const fn compute_effective_ip_mode(
    mode: crate::config::IpMode,
    has_v4: bool,
    has_v6: bool,
) -> crate::config::IpMode {
    match (mode, has_v4, has_v6) {
        (crate::config::IpMode::DualStack, true, false) => crate::config::IpMode::Ipv4Only,
        (crate::config::IpMode::DualStack, false, true) => crate::config::IpMode::Ipv6Only,
        _ => mode,
    }
}

fn configure_default_routes(
    iface: &mut Interface,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
) -> io::Result<()> {
    let _ = iface.routes_mut().remove_default_ipv4_route();
    if let Some(v4_ip) = local_v4 {
        let octets = v4_ip.octets();
        let gateway = if octets[3] == 1 {
            Ipv4Address::new(octets[0], octets[1], octets[2], 2)
        } else {
            Ipv4Address::new(octets[0], octets[1], octets[2], 1)
        };
        iface
            .routes_mut()
            .add_default_ipv4_route(gateway)
            .map_err(|e| io::Error::other(format!("add default ipv4 route failed: {e:?}")))?;
    }

    let _ = iface.routes_mut().remove_default_ipv6_route();
    if let Some(v6_ip) = local_v6 {
        let default_gw = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let gateway = if v6_ip == default_gw {
            Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)
        } else {
            default_gw
        };
        iface
            .routes_mut()
            .add_default_ipv6_route(gateway)
            .map_err(|e| io::Error::other(format!("add default ipv6 route failed: {e:?}")))?;
    }
    Ok(())
}

fn apply_iface_ip_mode(
    iface: &mut Interface,
    addresses: &[ipnetwork::IpNetwork],
    ip_mode: crate::config::IpMode,
) -> io::Result<(crate::config::IpMode, Option<Ipv4Addr>, Option<Ipv6Addr>)> {
    let mut local_v4 = None;
    let mut local_v6 = None;

    iface.update_ip_addrs(|ip_addrs| {
        ip_addrs.clear();
        for net in addresses {
            match net {
                ipnetwork::IpNetwork::V4(v4) if ip_mode != crate::config::IpMode::Ipv6Only => {
                    let cidr = IpCidr::Ipv4(Ipv4Cidr::new(v4.ip(), v4.prefix()));
                    if ip_addrs.push(cidr).is_err() {
                        tracing::warn!(
                            "Failed to add IPv4 address {}: interface address list full",
                            v4
                        );
                    } else if local_v4.is_none() {
                        local_v4 = Some(v4.ip());
                    } else {
                        // Address stored and first IPv4 already recorded.
                    }
                }
                ipnetwork::IpNetwork::V6(v6) if ip_mode != crate::config::IpMode::Ipv4Only => {
                    let cidr = IpCidr::Ipv6(Ipv6Cidr::new(v6.ip(), v6.prefix()));
                    if ip_addrs.push(cidr).is_err() {
                        tracing::warn!(
                            "Failed to add IPv6 address {}: interface address list full",
                            v6
                        );
                    } else if local_v6.is_none() {
                        local_v6 = Some(v6.ip());
                    } else {
                        // Address stored and first IPv6 already recorded.
                    }
                }
                ipnetwork::IpNetwork::V4(_) | ipnetwork::IpNetwork::V6(_) => {}
            }
        }
    });

    configure_default_routes(iface, local_v4, local_v6)?;
    let effective = compute_effective_ip_mode(ip_mode, local_v4.is_some(), local_v6.is_some());
    Ok((effective, local_v4, local_v6))
}

fn select_local_ip(
    dst: SocketAddr,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
) -> io::Result<IpAddr> {
    match dst {
        SocketAddr::V4(_) => Ok(IpAddr::V4(local_v4.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "interface does not have an IPv4 address configured",
            )
        })?)),
        SocketAddr::V6(_) => Ok(IpAddr::V6(local_v6.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "interface does not have an IPv6 address configured",
            )
        })?)),
    }
}

/// Rejects destinations that can never be reached inside the virtual stack:
/// loopback addresses (`127.0.0.0/8`, `::1`, and IPv4-mapped `::ffff:127.0.0.1`).
///
/// Per RFC 1122 Section 3.2.1.3 loopback traffic must never leave the host, so
/// WireGuard never carries it: a packet to a loopback destination either has no
/// route in the tunnel interface or is dropped by the peer's `AllowedIPs` filter.
/// Without this guard such a connect/send would hang until the (much longer)
/// handshake timeout instead of failing fast, and it keeps destination handling
/// symmetric with the IPv6 loopback block in the proxy layer's
/// `is_forbidden_destination_ip`.
pub(crate) fn reject_loopback_dst(dst: SocketAddr) -> io::Result<()> {
    let loopback = match dst.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                true
            } else if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback()
            } else {
                // IPv4-compatible ::a.b.c.d (::/96): treat an embedded
                // loopback IPv4 as loopback too.
                let segs = v6.segments();
                segs[0] == 0
                    && segs[1] == 0
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0
                    && Ipv4Addr::new(
                        v6.octets()[12],
                        v6.octets()[13],
                        v6.octets()[14],
                        v6.octets()[15],
                    )
                    .is_loopback()
            }
        }
    };
    if loopback {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("loopback destination {dst} is not reachable through the tunnel"),
        ));
    }
    Ok(())
}

impl VirtualNetworkStack {
    /// Construct a new virtual network stack from WireGuard interface configuration
    /// and a [`VirtualTunBridge`] in `DualStack` mode.
    pub fn new(config: &WgInterfaceConfig, bridge: VirtualTunBridge) -> Result<Self, io::Error> {
        Self::new_with_mode(config, bridge, crate::config::IpMode::DualStack, false)
    }

    /// Construct a new virtual network stack with an explicit [`IpMode`] and IPv6 DNS preference.
    pub fn new_with_mode(
        config: &WgInterfaceConfig,
        bridge: VirtualTunBridge,
        ip_mode: crate::config::IpMode,
        prefer_ipv6: bool,
    ) -> Result<Self, io::Error> {
        let dns = StackDnsConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            crate::config::toml_config::DnsStrategy::TunnelOnly,
        );
        Self::new_with_options(
            config,
            bridge,
            ip_mode,
            prefer_ipv6,
            &dns,
            DEFAULT_CONNECT_TIMEOUT,
        )
    }

    /// Construct a new [`VirtualNetworkStack`] with explicit IP mode, DNS fallback/strategy,
    /// and connection timeout.
    pub fn new_with_options(
        config: &WgInterfaceConfig,
        mut bridge: VirtualTunBridge,
        ip_mode: crate::config::IpMode,
        prefer_ipv6: bool,
        dns: &StackDnsConfig,
        connect_timeout: StdDuration,
    ) -> Result<Self, io::Error> {
        let notify = bridge.notify_handle();
        // Take the counters before the bridge moves into the reactor:
        // the stack is the handle the metrics endpoint reads them from.
        let bridge_counters = bridge.counters();

        // 1. Configure smoltcp interface with Medium::Ip
        let mut iface_config = Config::new(HardwareAddress::Ip);
        iface_config.random_seed = rand::random::<u64>();

        let mut iface = Interface::new(iface_config, &mut bridge, SmolInstant::now());

        // 2. Configure IP addresses and point-to-point default routes filtered by IpMode
        if config.addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface has no IP addresses configured",
            ));
        }

        let (effective_ip_mode, local_v4, local_v6) =
            apply_iface_ip_mode(&mut iface, &config.addresses, ip_mode)?;

        if local_v4.is_none() && local_v6.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("interface has no usable IP addresses for ip_mode {ip_mode:?}"),
            ));
        }

        // 3. Initialize SocketSet with owned storage
        let sockets = SocketSet::new(vec![]);
        let inner = Arc::new(Mutex::new(StackInner {
            iface,
            sockets,
            live: HashSet::new(),
            ports_in_use: HashMap::new(),
            port_of_socket: HashMap::new(),
            socket_count: 0,
            pending_reap: Vec::new(),
            shutdown: false,
            shutdown_wakers: HashMap::new(),
            local_v4,
            local_v6,
            effective_ip_mode,
        }));

        // 4. Spawn background reactor event loop
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let reactor_inner = Arc::clone(&inner);
        let reactor_notify = Arc::clone(&notify);
        let reactor_handle = tokio::spawn(async move {
            run_reactor(reactor_inner, bridge, reactor_notify, shutdown_rx).await;
        });

        let initial_port = 49152 + (rand::random::<u16>() % 1000);
        let resolver = InTunnelDnsResolver::with_fallback_and_cache(
            &config.dns,
            dns.fallback,
            Arc::clone(&dns.shared_cache),
        );
        resolver.set_ip_mode(effective_ip_mode);
        resolver.set_prefer_ipv6(prefer_ipv6);
        resolver.set_dns_strategy(dns.strategy);
        let timeout_ms = (connect_timeout.as_millis().min(u128::from(u64::MAX)) as u64).max(1);
        Ok(Self {
            inner,
            notify,
            shutdown_tx,
            reactor_handle: Mutex::new(Some(reactor_handle)),
            configured_addresses: config.addresses.clone(),
            next_ephemeral_port: AtomicU16::new(initial_port),
            dns_resolver: resolver,
            connect_timeout_ms: AtomicU64::new(timeout_ms),
            bridge_counters,
        })
    }

    /// Access the shared inner stack state.
    pub const fn inner(&self) -> &Arc<Mutex<StackInner>> {
        &self.inner
    }

    /// Configure whether dual-stack domain resolution prefers IPv6 (`AAAA`) over IPv4 (`A`).
    pub fn set_prefer_ipv6(&self, prefer: bool) {
        self.dns_resolver.set_prefer_ipv6(prefer);
    }

    /// Configure the DNS resolution strategy (`TunnelOnly`, `TunnelFirst`, `Host`).
    pub fn set_dns_strategy(&self, strategy: crate::config::toml_config::DnsStrategy) {
        self.dns_resolver.set_dns_strategy(strategy);
    }

    /// Configure the fallback DNS server used when the tunnel `.conf` omits `DNS`.
    pub fn set_dns_fallback(&self, fallback: SocketAddr) {
        self.dns_resolver.set_dns_fallback(fallback);
    }

    /// Update the active [`IpMode`] within the address families provisioned on this interface.
    pub fn set_ip_mode(&self, mode: crate::config::IpMode) {
        let mut inner = self.inner.lock();
        match apply_iface_ip_mode(&mut inner.iface, &self.configured_addresses, mode) {
            Ok((effective, local_v4, local_v6)) => {
                inner.local_v4 = local_v4;
                inner.local_v6 = local_v6;
                inner.effective_ip_mode = effective;
                drop(inner);
                self.dns_resolver.set_ip_mode(effective);
                self.notify.notify_one();
            }
            Err(e) => {
                tracing::warn!("Failed to apply live ip_mode {mode:?}: {e}");
            }
        }
    }

    /// Update the TCP connection handshake timeout dynamically.
    pub fn set_connect_timeout(&self, timeout: StdDuration) {
        let ms = (timeout.as_millis().min(u128::from(u64::MAX)) as u64).max(1);
        self.connect_timeout_ms.store(ms, Ordering::Relaxed);
    }

    /// Return the configured TCP connection handshake timeout.
    pub fn connect_timeout(&self) -> StdDuration {
        StdDuration::from_millis(self.connect_timeout_ms.load(Ordering::Relaxed))
    }

    /// Per-stack probe counters (TCP SYN retransmits, bridge
    /// backpressure). Shared with the bridge the reactor owns, so
    /// reads here observe the live values.
    pub const fn bridge_counters(&self) -> &Arc<BridgeCounters> {
        &self.bridge_counters
    }

    /// Access the wakeup notification handle.
    pub const fn notify(&self) -> &Arc<Notify> {
        &self.notify
    }

    /// Primary active IPv4 address for the current `IpMode`, if any.
    pub fn local_v4(&self) -> Option<Ipv4Addr> {
        self.inner.lock().local_v4
    }

    /// Primary active IPv6 address for the current `IpMode`, if any.
    pub fn local_v6(&self) -> Option<Ipv6Addr> {
        self.inner.lock().local_v6
    }

    /// Allocate the next local ephemeral port in range [49152..=65535].
    pub fn alloc_ephemeral_port(&self) -> u16 {
        let val = self.next_ephemeral_port.fetch_add(1, Ordering::Relaxed);
        49152 + (val % 16384)
    }

    /// Allocate an ephemeral port that is not currently used by any socket
    /// in `ports_in_use` (the index `note_socket_added`/`remove_socket` keep).
    /// O(1) per candidate instead of a scan over every socket, and the scan
    /// itself used to run under the stack-wide mutex that the reactor needs.
    pub(crate) fn alloc_free_ephemeral_port(ports_in_use: &HashMap<u16, u16>) -> io::Result<u16> {
        let start = 49152 + (rand::random::<u16>() % 16384);
        for offset in 0..1024u16 {
            let port = 49152 + ((start - 49152 + offset) % 16384);
            if !ports_in_use.contains_key(&port) {
                return Ok(port);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no free ephemeral port available",
        ))
    }

    /// Initiate an asynchronous TCP connection to the destination address.
    pub async fn tcp_connect(&self, dst: SocketAddr) -> Result<VirtualTcpStream, io::Error> {
        // Pre-validate protocol compatibility before allocating socket buffers.
        reject_loopback_dst(dst)?;
        let _ = select_local_ip(dst, self.local_v4(), self.local_v6())?;

        // Allocate socket buffers
        let rx_buf = TcpSocketBuffer::new(vec![0u8; TCP_RX_BUF_SIZE]);
        let tx_buf = TcpSocketBuffer::new(vec![0u8; TCP_TX_BUF_SIZE]);
        let mut socket = TcpSocket::new(rx_buf, tx_buf);

        // Low latency configuration
        socket.set_nagle_enabled(false);
        socket.set_ack_delay(None);

        let remote_endpoint: IpEndpoint = to_smoltcp_endpoint(dst);

        // Initiate connection under lock with collision-free ephemeral port
        let (handle, local_port, local_ip) = {
            let mut inner = self.inner.lock();
            if inner.shutdown {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "network stack is shut down",
                ));
            }
            let local_ip = select_local_ip(dst, inner.local_v4, inner.local_v6)?;
            if inner.socket_count >= MAX_ACTIVE_SOCKETS {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "maximum active virtual sockets reached",
                ));
            }
            let port = Self::alloc_free_ephemeral_port(&inner.ports_in_use)?;
            let cx = inner.iface.context();
            socket
                .connect(cx, remote_endpoint, port)
                .map_err(|e| io::Error::other(format!("tcp connect failed: {e:?}")))?;
            let handle = inner.sockets.add(socket);
            inner.note_socket_added(handle, port);
            drop(inner);
            (handle, port, local_ip)
        };
        let mut guard = ConnectSocketGuard {
            inner: Arc::clone(&self.inner),
            notify: Arc::clone(&self.notify),
            handle: Some(handle),
        };
        let local_addr = SocketAddr::new(local_ip, local_port);

        // Wake reactor to transmit SYN packet
        self.notify.notify_one();

        // Wait for connection handshake completion (with timeout)
        let connect_fut = wait_tcp_handshake(&self.inner, handle);

        match tokio::time::timeout(self.connect_timeout(), connect_fut).await {
            Ok(Ok(())) => {
                guard.handle = None;
                Ok(VirtualTcpStream::new(
                    handle,
                    Arc::clone(&self.inner),
                    Arc::clone(&self.notify),
                    local_addr,
                    dst,
                ))
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection timed out",
            )),
        }
    }

    /// Bind a virtual UDP socket to the specified local port with custom buffer sizing.
    pub fn udp_bind_with_size(
        &self,
        local_port: u16,
        rx_buf_size: usize,
        tx_buf_size: usize,
        queue_capacity: usize,
    ) -> Result<VirtualUdpSocket, io::Error> {
        let rx_meta = vec![UdpPacketMetadata::EMPTY; queue_capacity];
        let rx_buf = vec![0u8; rx_buf_size];
        let tx_meta = vec![UdpPacketMetadata::EMPTY; queue_capacity];
        let tx_buf = vec![0u8; tx_buf_size];

        let rx_buffer = UdpPacketBuffer::new(rx_meta, rx_buf);
        let tx_buffer = UdpPacketBuffer::new(tx_meta, tx_buf);
        let mut socket = UdpSocket::new(rx_buffer, tx_buffer);

        let (handle, port) = {
            let mut inner = self.inner.lock();
            if inner.shutdown {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "network stack is shut down",
                ));
            }
            if inner.socket_count >= MAX_ACTIVE_SOCKETS {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "maximum active virtual sockets reached",
                ));
            }
            let port = if local_port == 0 {
                Self::alloc_free_ephemeral_port(&inner.ports_in_use)?
            } else {
                local_port
            };
            socket.bind(port).map_err(|e| {
                io::Error::new(io::ErrorKind::AddrInUse, format!("udp bind failed: {e:?}"))
            })?;
            let handle = inner.sockets.add(socket);
            inner.note_socket_added(handle, port);
            drop(inner);
            (handle, port)
        };

        self.notify.notify_one();
        Ok(VirtualUdpSocket::new(
            handle,
            Arc::clone(&self.inner),
            Arc::clone(&self.notify),
            port,
        ))
    }

    /// Bind a virtual UDP socket to the specified local port using default buffer sizes.
    pub fn udp_bind(&self, local_port: u16) -> Result<VirtualUdpSocket, io::Error> {
        self.udp_bind_with_size(
            local_port,
            UDP_PAYLOAD_BUF_SIZE,
            UDP_PAYLOAD_BUF_SIZE,
            UDP_PACKET_QUEUE_CAPACITY,
        )
    }

    /// Access the stack's in-tunnel DNS resolver.
    pub const fn dns_resolver(&self) -> &InTunnelDnsResolver {
        &self.dns_resolver
    }

    /// Effective IP mode supported by this stack's configured interface addresses.
    pub fn effective_ip_mode(&self) -> crate::config::IpMode {
        self.dns_resolver.ip_mode()
    }

    /// Resolve a domain name inside the WireGuard tunnel.
    pub async fn resolve_in_tunnel(&self, domain: &str) -> Result<IpAddr, io::Error> {
        self.dns_resolver.resolve(self, domain).await
    }

    /// Resolve a domain name inside the WireGuard tunnel using an explicit [`IpMode`].
    pub async fn resolve_in_tunnel_with_mode(
        &self,
        domain: &str,
        mode: crate::config::IpMode,
    ) -> Result<IpAddr, io::Error> {
        let effective = if mode == crate::config::IpMode::DualStack {
            self.dns_resolver.ip_mode()
        } else {
            mode
        };
        self.dns_resolver
            .resolve_with_mode(self, domain, effective)
            .await
    }

    /// Resolve a domain name inside the WireGuard tunnel, returning all candidate IP addresses.
    pub async fn resolve_all_in_tunnel(&self, domain: &str) -> Result<Vec<IpAddr>, io::Error> {
        self.dns_resolver.resolve_all(self, domain).await
    }

    /// Resolve a domain name inside the WireGuard tunnel using an explicit [`IpMode`],
    /// returning all candidate IP addresses.
    pub async fn resolve_all_in_tunnel_with_mode(
        &self,
        domain: &str,
        mode: crate::config::IpMode,
    ) -> Result<Vec<IpAddr>, io::Error> {
        let effective = if mode == crate::config::IpMode::DualStack {
            self.dns_resolver.ip_mode()
        } else {
            mode
        };
        self.dns_resolver
            .resolve_all_with_mode(self, domain, effective)
            .await
    }

    /// Verify actual data-plane egress through the tunnel via an uncached in-tunnel DNS probe.
    pub async fn probe_egress(&self, timeout: StdDuration) -> Result<(), io::Error> {
        self.dns_resolver.probe_egress(self, timeout).await
    }

    /// Cleanly shutdown the virtual network stack and stop the reactor.
    pub async fn close(&self) {
        let wakers = {
            let mut inner = self.inner.lock();
            inner.shutdown = true;
            std::mem::take(&mut inner.shutdown_wakers)
        };
        for pair in wakers.into_values() {
            for waker in pair.into_iter().flatten() {
                waker.wake();
            }
        }
        let _ = self.shutdown_tx.send(true);
        self.notify.notify_one();

        let handle = self.reactor_handle.lock().take();
        if let Some(h) = handle {
            let _ = h.await;
        }
    }
}

impl Drop for VirtualNetworkStack {
    fn drop(&mut self) {
        let wakers = {
            let mut inner = self.inner.lock();
            inner.shutdown = true;
            std::mem::take(&mut inner.shutdown_wakers)
        };
        for pair in wakers.into_values() {
            for waker in pair.into_iter().flatten() {
                waker.wake();
            }
        }
        let _ = self.shutdown_tx.send(true);
        self.notify.notify_one();
        let handle = self.reactor_handle.lock().take();
        if let Some(h) = handle {
            h.abort();
        }
    }
}

async fn wait_tcp_handshake(
    inner: &Arc<Mutex<StackInner>>,
    handle: SocketHandle,
) -> io::Result<()> {
    let inner_clone = Arc::clone(inner);
    std::future::poll_fn(|cx| {
        let mut inner = inner_clone.lock();
        if inner.shutdown {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "network stack is shut down",
            )));
        }
        if !inner.is_live(handle) {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tcp socket handle not found in socket set",
            )));
        }
        let poll_res = match inner.sockets.get_mut::<TcpSocket<'_>>(handle).state() {
            tcp::State::Established => std::task::Poll::Ready(Ok(())),
            tcp::State::SynSent => {
                inner
                    .sockets
                    .get_mut::<TcpSocket<'_>>(handle)
                    .register_send_waker(cx.waker());
                register_shutdown_waker(
                    &mut inner.shutdown_wakers,
                    handle,
                    WakerSlot::Send,
                    cx.waker(),
                );
                std::task::Poll::Pending
            }
            tcp::State::Closed => std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "connection refused by peer",
            ))),
            state @ (tcp::State::Listen
            | tcp::State::SynReceived
            | tcp::State::FinWait1
            | tcp::State::FinWait2
            | tcp::State::CloseWait
            | tcp::State::Closing
            | tcp::State::LastAck
            | tcp::State::TimeWait) => std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("connection failed in state: {state:?}"),
            ))),
        };
        drop(inner);
        poll_res
    })
    .await
}

async fn wait_zero_delay(
    consecutive_zero_delays: &mut u32,
    notify: &Notify,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    *consecutive_zero_delays = consecutive_zero_delays.saturating_add(1);
    if *consecutive_zero_delays <= 8 {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => !*shutdown_rx.borrow(),
            () = tokio::task::yield_now() => true,
        }
    } else {
        // Back off briefly when TX is backpressured to avoid 100% CPU spin
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => !*shutdown_rx.borrow(),
            () = notify.notified() => true,
            () = tokio::time::sleep(StdDuration::from_millis(1)) => true,
        }
    }
}

async fn wait_reactor_step(
    delay: Option<smoltcp::time::Duration>,
    consecutive_zero_delays: &mut u32,
    notify: &Notify,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    match delay {
        Some(smol_dur) if smol_dur.total_micros() == 0 => {
            wait_zero_delay(consecutive_zero_delays, notify, shutdown_rx).await
        }
        Some(smol_dur) => {
            *consecutive_zero_delays = 0;
            let wait_ms = smol_dur.total_millis().clamp(1, 500);
            let sleep_dur = StdDuration::from_millis(wait_ms);
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => !*shutdown_rx.borrow(),
                () = notify.notified() => true,
                () = tokio::time::sleep(sleep_dur) => true,
            }
        }
        None => {
            *consecutive_zero_delays = 0;
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => !*shutdown_rx.borrow(),
                () = notify.notified() => true,
            }
        }
    }
}

/// Core Tokio reactor loop driving smoltcp `Interface::poll`.
async fn run_reactor(
    inner: Arc<Mutex<StackInner>>,
    mut device: VirtualTunBridge,
    notify: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tracing::debug!("smoltcp reactor loop started");
    let mut consecutive_zero_delays = 0u32;

    loop {
        let now = SmolInstant::now();
        let delay = {
            let mut guard = inner.lock();
            // Field-level split rather than `guard.iface`: `iface.poll` needs
            // `&mut device` plus `&mut sockets` at once, which disjoint field
            // borrows allow but a method call on the guard does not.
            {
                let StackInner { iface, sockets, .. } = &mut *guard;
                let _ = iface.poll(now, &mut device, sockets);
            }
            if !guard.pending_reap.is_empty() {
                // Removal goes through `remove_socket`, so a reaped socket
                // releases its liveness/port index exactly like a dropped
                // one; the reap predicate only borrows the socket set.
                let pending = std::mem::take(&mut guard.pending_reap);
                let mut still_pending = Vec::with_capacity(pending.len());
                for handle in pending {
                    if !guard.is_live(handle) {
                        guard.shutdown_wakers.remove(&handle);
                        continue;
                    }
                    if socket_reapable(&guard.sockets, handle) {
                        guard.remove_socket(handle);
                        guard.shutdown_wakers.remove(&handle);
                    } else {
                        still_pending.push(handle);
                    }
                }
                guard.pending_reap = still_pending;
            }
            // Delay after the reap pass, so it reflects the socket set the
            // next poll will actually see. The explicit drop ends the lock
            // before `wait_reactor_step` awaits.
            let delay = {
                let StackInner { iface, sockets, .. } = &mut *guard;
                iface.poll_delay(now, sockets)
            };
            drop(guard);
            delay
        };

        if !wait_reactor_step(
            delay,
            &mut consecutive_zero_delays,
            &notify,
            &mut shutdown_rx,
        )
        .await
        {
            break;
        }
    }

    tracing::debug!("smoltcp reactor loop stopped");
}

struct ConnectSocketGuard {
    inner: Arc<Mutex<StackInner>>,
    notify: Arc<Notify>,
    handle: Option<SocketHandle>,
}

impl Drop for ConnectSocketGuard {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            {
                let mut inner = self.inner.lock();
                if inner.is_live(h) {
                    inner.sockets.get_mut::<TcpSocket<'_>>(h).abort();
                    inner.remove_socket(h);
                }
                inner.shutdown_wakers.remove(&h)
            };
            self.notify.notify_one();
        }
    }
}
