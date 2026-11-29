//! Minimal userspace TCP stack for outbound connections in VPN mode.
//!
//! A VPN-mode tunnel has no per-tunnel [`VirtualNetworkStack`]: its
//! phone-side traffic crosses the shared TUN fd and is routed by
//! [`TunEndpoint`]. DNS-over-HTTPS still needs a TCP connection to its
//! resolver, so this module attaches a small smoltcp stack to the
//! endpoint as a *local sink*:
//!
//! * Outbound packets come out of the smoltcp bridge
//!   ([`BridgeIpRecv`]) and are injected into the endpoint's normal
//!   routing path, so the endpoint's route resolver, usable checker,
//!   and per-tunnel source NAT pick and address the tunnel exactly as
//!   for phone traffic.
//! * Inbound packets the endpoint routes back to the stack's synthetic
//!   address are handed to a registered sink instead of the TUN fd
//!   ([`TunEndpoint::register_local_sink`]) and fed into the bridge.
//!
//! The stack therefore needs no WireGuard device of its own and no
//! hand-written TCP state machine.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use gotatun::packet::PacketBufPool;
use gotatun::tun::{IpRecv, IpSend};
use ipnetwork::IpNetwork;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use x25519_dalek::StaticSecret;
use zerocopy::IntoBytes;

use crate::config::{IpMode, WgInterfaceConfig};
use crate::netstack::bridge::{
    BridgeIpRecv, BridgeIpSend, DEFAULT_CHANNEL_CAPACITY, VirtualTunBridge,
};
use crate::netstack::stack::{DEFAULT_CONNECT_TIMEOUT, StackDnsConfig, VirtualNetworkStack};
use crate::netstack::tun::{LocalSink, TunEndpoint};
use crate::proxy::router::DynStream;

/// Synthetic local address of the outbound TCP stack. The tunnel's
/// source NAT rewrites it to the chosen tunnel's `Interface` address,
/// and reverse NAT delivers the replies back here.
///
/// ponytail: fixed /32 shared by every engine; a tunnel whose
/// `AllowedIPs` actually carries `10.255.255.254/32` would collide.
/// Make it configurable if that ever shows up in practice.
const LOCAL_STACK_ADDR: Ipv4Addr = Ipv4Addr::new(10, 255, 255, 254);

/// Packet buffers retained by each pump's pool.
const PUMP_PACKET_POOL_CAPACITY: usize = 16;

/// Outbound TCP stack attached to a shared [`TunEndpoint`].
///
/// Dropping the stack aborts its pumps and unregisters the local sink,
/// so no packets are delivered to a dead stack afterwards.
pub struct LocalTcpStack {
    stack: VirtualNetworkStack,
    /// Kept for its `Drop`: unregisters the sink address.
    _sink: LocalSink,
    sink_pump: JoinHandle<()>,
    inject_pump: JoinHandle<()>,
}

impl std::fmt::Debug for LocalTcpStack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalTcpStack")
            .field("local_addr", &LOCAL_STACK_ADDR)
            .finish_non_exhaustive()
    }
}

impl LocalTcpStack {
    /// Attach a fresh outbound TCP stack to `endpoint`.
    ///
    /// Must be called from inside a tokio runtime: the smoltcp reactor
    /// and both pumps are spawned tasks.
    ///
    /// # Errors
    ///
    /// Returns `AlreadyExists` when another stack is already registered
    /// for the synthetic address, or the stack build error when the
    /// smoltcp interface cannot be configured.
    pub fn attach(endpoint: Arc<TunEndpoint>) -> io::Result<Self> {
        let addr = IpAddr::V4(LOCAL_STACK_ADDR);
        let (sink, receiver) = endpoint.register_local_sink(addr)?;
        let mtu = endpoint.mtu();
        let (bridge, bridge_send, bridge_recv) =
            VirtualTunBridge::new(mtu, DEFAULT_CHANNEL_CAPACITY);
        let config = WgInterfaceConfig {
            // The stack reads only addresses/dns/mtu; no handshake uses
            // this key.
            private_key: StaticSecret::from([0u8; 32]),
            addresses: vec![
                IpNetwork::new(addr, 32)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?,
            ],
            dns: Vec::new(),
            listen_port: None,
            mtu,
        };
        let dns = StackDnsConfig::new(
            SocketAddr::from(([1, 1, 1, 1], 53)),
            crate::config::toml_config::DnsStrategy::TunnelOnly,
        );
        let stack = VirtualNetworkStack::new_with_options(
            &config,
            bridge,
            IpMode::Ipv4Only,
            false,
            &dns,
            DEFAULT_CONNECT_TIMEOUT,
        )?;

        let sink_pump = tokio::spawn(forward_sink_packets(receiver, bridge_send));
        let inject_pump = tokio::spawn(forward_bridge_packets(endpoint, bridge_recv));

        Ok(Self {
            stack,
            _sink: sink,
            sink_pump,
            inject_pump,
        })
    }

    /// Open a TCP connection to `dst` through the endpoint's tunnels.
    ///
    /// # Errors
    ///
    /// Returns the stack's connect error (no route in the stack,
    /// timeout, socket-table full) as-is.
    pub async fn tcp_connect(&self, dst: SocketAddr) -> io::Result<DynStream> {
        let stream = self.stack.tcp_connect(dst).await?;
        Ok(Box::new(stream))
    }
}

impl Drop for LocalTcpStack {
    fn drop(&mut self) {
        self.sink_pump.abort();
        self.inject_pump.abort();
    }
}

/// Feed packets delivered to the local sink into the smoltcp bridge.
async fn forward_sink_packets(mut receiver: mpsc::Receiver<Vec<u8>>, mut ip_send: BridgeIpSend) {
    let pool = PacketBufPool::<4096>::new(PUMP_PACKET_POOL_CAPACITY);
    while let Some(bytes) = receiver.recv().await {
        let mut raw = pool.get();
        raw.buf_mut().resize(bytes.len(), 0);
        raw.buf_mut().copy_from_slice(&bytes);
        match raw.try_into_ip() {
            Ok(packet) => {
                if ip_send.send(packet).await.is_err() {
                    break;
                }
            }
            Err(e) => {
                tracing::debug!("local TCP stack: dropping malformed inbound packet: {e}");
            }
        }
    }
}

/// Inject packets produced by the smoltcp bridge into the endpoint's
/// routing path.
async fn forward_bridge_packets(endpoint: Arc<TunEndpoint>, mut ip_recv: BridgeIpRecv) {
    let mut pool = PacketBufPool::<4096>::new(PUMP_PACKET_POOL_CAPACITY);
    loop {
        let Ok(packets) = ip_recv.recv(&mut pool).await else {
            break;
        };
        for packet in packets {
            let bytes: &[u8] = (*packet).as_bytes();
            endpoint.inject_local_packet(bytes, &pool);
        }
    }
}
