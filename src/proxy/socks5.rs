//! SOCKS5 Proxy Protocol Engine (RFC 1928 & RFC 1929).
//!
//! Implements RFC 1928 greeting handshake, RFC 1929 username/password authentication,
//! TCP stream tunneling via `CMD_CONNECT`, and UDP datagram relaying via `CMD_UDP_ASSOCIATE`.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::proxy::router::{
    ConnectTrace, DynStream, ProxyTunnelTarget, ProxyUdpSocket, RouterConnectError,
    SHARED_FAILED_AUTH_LIMITER, TargetAddr, TunnelRouter, TunnelSelector, bound_candidate_addrs,
    connect_via_router_for_peer, is_forbidden_destination_ip, is_valid_target_domain,
    parse_domain_ip_literal, resolve_and_validate_domain, send_udp_to_validated_addrs,
};

// SOCKS Protocol Versions
pub const SOCKS5_VERSION: u8 = 0x05;
pub const RFC1929_VERSION: u8 = 0x01;

// Authentication Methods (RFC 1928 Section 3)
pub const METHOD_NO_AUTH: u8 = 0x00;
pub const METHOD_GSSAPI: u8 = 0x01;
pub const METHOD_USER_PASS: u8 = 0x02;
pub const METHOD_NO_ACCEPTABLE: u8 = 0xFF;

// Command Codes (RFC 1928 Section 4)
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_BIND: u8 = 0x02;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

// Address Types (RFC 1928 Section 5)
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

// Reply Codes (RFC 1928 Section 6)
pub const REP_SUCCESS: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_CONN_NOT_ALLOWED: u8 = 0x02;
pub const REP_NETWORK_UNREACHABLE: u8 = 0x03;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONN_REFUSED: u8 = 0x05;
pub const REP_TTL_EXPIRED: u8 = 0x06;
pub const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ADDR_NOT_SUPPORTED: u8 = 0x08;

/// Encodes a [`TargetAddr`] into SOCKS5 address format `[ATYP, ADDR, PORT]`.
pub fn encode_target_addr(target: &TargetAddr, buf: &mut Vec<u8>) {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(domain, port) => {
            buf.push(ATYP_DOMAIN);
            let bytes = domain.as_bytes();
            let len = bytes.len().min(255);
            buf.push(len as u8);
            if let Some(slice) = bytes.get(..len) {
                buf.extend_from_slice(slice);
            }
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
}

fn copy_into_at(dst: &mut [u8], offset: usize, src: &[u8]) -> bool {
    dst.get_mut(offset..offset + src.len()).is_some_and(|slot| {
        slot.copy_from_slice(src);
        true
    })
}

/// Encodes a [`TargetAddr`] into a pre-allocated slice in SOCKS5 format, returning the number of bytes written.
pub fn encode_target_addr_slice(target: &TargetAddr, buf: &mut [u8]) -> usize {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            if let Some(slot) = buf.get_mut(0) {
                *slot = ATYP_IPV4;
            }
            copy_into_at(buf, 1, &v4.ip().octets());
            copy_into_at(buf, 5, &v4.port().to_be_bytes());
            7
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            if let Some(slot) = buf.get_mut(0) {
                *slot = ATYP_IPV6;
            }
            copy_into_at(buf, 1, &v6.ip().octets());
            copy_into_at(buf, 17, &v6.port().to_be_bytes());
            19
        }
        TargetAddr::Domain(domain, port) => {
            let bytes = domain.as_bytes();
            let len = bytes.len().min(255);
            if let Some(slot) = buf.get_mut(0) {
                *slot = ATYP_DOMAIN;
            }
            if let Some(slot) = buf.get_mut(1) {
                *slot = len as u8;
            }
            if let Some(src) = bytes.get(..len) {
                copy_into_at(buf, 2, src);
            }
            copy_into_at(buf, 2 + len, &port.to_be_bytes());
            4 + len
        }
    }
}

/// Writes RFC 1928 SOCKS5 UDP header `[RSV 2B, FRAG 1B, ATYP, ADDR, PORT]` into a pre-allocated slice.
pub fn write_socks5_udp_header(target: &TargetAddr, out: &mut [u8]) -> usize {
    copy_into_at(out, 0, &[0x00, 0x00, 0x00]);
    let addr_len = out
        .get_mut(3..)
        .map_or(0, |rest| encode_target_addr_slice(target, rest));
    3 + addr_len
}

/// Sends a formatted SOCKS5 reply `[VER, REP, RSV, ATYP, BND.ADDR, BND.PORT]`.
pub async fn send_socks5_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    rep: u8,
    bnd_addr: SocketAddr,
) -> io::Result<()> {
    let mut reply = [0u8; 32];
    let len = {
        let [ver, code, rsv, rest @ ..] = &mut reply;
        *ver = SOCKS5_VERSION;
        *code = rep;
        *rsv = 0x00;
        encode_target_addr_slice(&TargetAddr::Ip(bnd_addr), rest)
    };
    if let Some(frame) = reply.get(..3 + len) {
        writer.write_all(frame).await?;
    }
    writer.flush().await
}

/// Parses an RFC 1928 UDP datagram: `[RSV 2B, FRAG 1B, ATYP 1B, DST.ADDR, DST.PORT, Payload]`.
pub fn parse_socks5_udp_packet(buf: &[u8]) -> Option<(TargetAddr, &[u8])> {
    let &[_, _, frag, atyp, ref rest @ ..] = buf else {
        return None;
    };
    // frag is FRAG (fragment index); we drop non-zero fragments as standalone is standard
    if frag != 0 {
        return None;
    }

    let (target, payload) = match atyp {
        ATYP_IPV4 => {
            let (addr_bytes, payload) = rest.split_at_checked(4)?;
            let ip_octets: [u8; 4] = addr_bytes.try_into().ok()?;
            let (port_bytes, payload) = payload.split_at_checked(2)?;
            let port_octets: [u8; 2] = port_bytes.try_into().ok()?;
            let port = u16::from_be_bytes(port_octets);
            if port == 0 {
                return None;
            }
            let addr = SocketAddrV4::new(Ipv4Addr::from(ip_octets), port);
            (TargetAddr::Ip(SocketAddr::V4(addr)), payload)
        }
        ATYP_DOMAIN => {
            let (&len_byte, after_len) = rest.split_first()?;
            let len = len_byte as usize;
            if len == 0 {
                return None;
            }
            let (domain_bytes, after_domain) = after_len.split_at_checked(len)?;
            let domain = String::from_utf8(domain_bytes.to_vec()).ok()?;
            let (port_bytes, payload) = after_domain.split_at_checked(2)?;
            let port_octets: [u8; 2] = port_bytes.try_into().ok()?;
            let port = u16::from_be_bytes(port_octets);
            if port == 0 {
                return None;
            }
            if let Some(ip) = parse_domain_ip_literal(&domain) {
                (TargetAddr::Ip(SocketAddr::new(ip, port)), payload)
            } else if is_valid_target_domain(&domain) {
                (TargetAddr::Domain(domain, port), payload)
            } else {
                return None;
            }
        }
        ATYP_IPV6 => {
            let (addr_bytes, after_addr) = rest.split_at_checked(16)?;
            let ip_octets: [u8; 16] = addr_bytes.try_into().ok()?;
            let (port_bytes, payload) = after_addr.split_at_checked(2)?;
            let port_octets: [u8; 2] = port_bytes.try_into().ok()?;
            let port = u16::from_be_bytes(port_octets);
            if port == 0 {
                return None;
            }
            let addr = SocketAddrV6::new(Ipv6Addr::from(ip_octets), port, 0, 0);
            (TargetAddr::Ip(SocketAddr::V6(addr)), payload)
        }
        _ => return None,
    };

    Some((target, payload))
}

/// Encapsulates a payload into an RFC 1928 UDP relay datagram.
pub fn build_socks5_udp_packet(target: &TargetAddr, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(10 + payload.len());
    pkt.push(0x00); // RSV
    pkt.push(0x00); // RSV
    pkt.push(0x00); // FRAG: 0
    encode_target_addr(target, &mut pkt);
    pkt.extend_from_slice(payload);
    pkt
}

/// Core SOCKS5 connection handler.
///
/// Accepts an incoming client stream, executes the greeting and authentication handshake,
/// processes commands (`CONNECT` or `UDP ASSOCIATE`), and routes traffic to the virtual tunnel.
#[cfg(test)]
pub(crate) async fn handle_socks5<S>(stream: S, router: Arc<dyn TunnelRouter>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handle_socks5_with_addrs(stream, router, None, None).await
}

async fn read_rfc1929_credentials<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> io::Result<(String, String)> {
    let mut auth_ver = [0u8; 2];
    stream.read_exact(&mut auth_ver).await?;
    if auth_ver[0] != RFC1929_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported RFC 1929 auth version: 0x{:02X}", auth_ver[0]),
        ));
    }

    if auth_ver[1] == 0 {
        stream.write_all(&[RFC1929_VERSION, 0x01]).await?;
        stream.flush().await?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty RFC 1929 username",
        ));
    }
    let mut uname_buf = vec![0u8; auth_ver[1] as usize];
    stream.read_exact(&mut uname_buf).await?;

    let mut plen_buf = [0u8; 1];
    stream.read_exact(&mut plen_buf).await?;
    let mut pass_buf = vec![0u8; plen_buf[0] as usize];
    if !pass_buf.is_empty() {
        stream.read_exact(&mut pass_buf).await?;
    }

    let (Ok(username), Ok(password)) = (
        std::str::from_utf8(&uname_buf),
        std::str::from_utf8(&pass_buf),
    ) else {
        stream.write_all(&[RFC1929_VERSION, 0x01]).await?;
        stream.flush().await?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-UTF-8 RFC 1929 credentials",
        ));
    };

    Ok((username.to_string(), password.to_string()))
}

async fn negotiate_socks5_auth<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    router: &Arc<dyn TunnelRouter>,
    peer_ip: Option<IpAddr>,
) -> io::Result<(TunnelSelector, Option<(String, String)>)> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS5_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported SOCKS version: 0x{:02X}", header[0]),
        ));
    }

    let nmethods = header[1] as usize;
    if nmethods == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no authentication methods offered by client",
        ));
    }

    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    let chosen_method = if methods.contains(&METHOD_USER_PASS) {
        METHOD_USER_PASS
    } else if methods.contains(&METHOD_NO_AUTH) && router.authenticate(None).is_ok() {
        METHOD_NO_AUTH
    } else {
        METHOD_NO_ACCEPTABLE
    };

    stream.write_all(&[SOCKS5_VERSION, chosen_method]).await?;
    stream.flush().await?;

    if chosen_method == METHOD_NO_ACCEPTABLE {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no acceptable authentication method agreed upon",
        ));
    }

    if chosen_method != METHOD_USER_PASS {
        return router
            .authenticate(None)
            .map(|sel| (sel, None))
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("anonymous access not permitted: {e}"),
                )
            });
    }

    let (username, password) = read_rfc1929_credentials(stream).await?;

    // Reserve an attempt slot atomically before verifying the credential:
    // `is_blocked` followed by verification was a check-then-act race in
    // which concurrent connections could all pass the check before any
    // failure was recorded (audit run-1 #45). The scope is the
    // server-derived credential/tunnel identity, so rotating source IPs
    // also consume one shared budget per secret (audit run-1 #40).
    let scope = router.failed_auth_scope(&username);
    let reservation = peer_ip.map(|ip| SHARED_FAILED_AUTH_LIMITER.reserve_attempt(ip, &scope));

    // A rate-limited source gets the same 0x01 rejection as a wrong
    // password, without its credential being verified at all (audit
    // run-3 #1): the reply must not reveal whether the IP is blocked
    // or the guess was merely wrong.
    if matches!(reservation, Some(None)) {
        stream.write_all(&[RFC1929_VERSION, 0x01]).await?;
        stream.flush().await?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "authentication rate limited",
        ));
    }

    match router.authenticate(Some((&username, &password))) {
        Ok(sel) => {
            if let Some(guard) = reservation.flatten() {
                // A provisional acceptance must not clear the source IP's
                // record: the authoritative per-tunnel check, which can
                // still reject these credentials, runs at selection time
                // (audit run-2,
                // `proxy.auth.per-tunnel-selection-check-unrate-limited`).
                // Release the slot without recording an outcome; the
                // integrator reserves the resolved tunnel's scope there.
                if router.defers_credential_check(&sel) {
                    guard.release();
                } else {
                    guard.succeed();
                }
            }
            stream.write_all(&[RFC1929_VERSION, 0x00]).await?;
            stream.flush().await?;
            // The credentials travel with the selector: the router
            // verifies them again against the tunnel the selector
            // finally resolves to (see `TunnelRouter::select_tunnel`).
            Ok((sel, Some((username, password))))
        }
        Err(err) => {
            if let Some(guard) = reservation.flatten() {
                guard.fail();
            }
            tracing::debug!("SOCKS5 RFC 1929 authentication rejected: {:?}", err);
            stream.write_all(&[RFC1929_VERSION, 0x01]).await?;
            stream.flush().await?;
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "authentication rejected",
            ))
        }
    }
}

async fn read_socks5_command<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> io::Result<(u8, TargetAddr)> {
    let mut cmd_hdr = [0u8; 4];
    stream.read_exact(&mut cmd_hdr).await?;
    if cmd_hdr[0] != SOCKS5_VERSION || cmd_hdr[2] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid version or reserved byte in SOCKS5 command request",
        ));
    }

    let cmd = cmd_hdr[1];
    let target = match cmd_hdr[3] {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            if len_buf[0] == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty domain string",
                ));
            }
            let mut dom_buf = vec![0u8; len_buf[0] as usize];
            stream.read_exact(&mut dom_buf).await?;
            let domain = String::from_utf8(dom_buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain string"))?;
            let mut port_buf = [0u8; 2];
            stream.read_exact(&mut port_buf).await?;
            let port = u16::from_be_bytes(port_buf);
            if let Some(ip) = parse_domain_ip_literal(&domain) {
                TargetAddr::Ip(SocketAddr::new(ip, port))
            } else if is_valid_target_domain(&domain) {
                TargetAddr::Domain(domain, port)
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid domain name in SOCKS5 request",
                ));
            }
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[0..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            TargetAddr::Ip(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)))
        }
        other => {
            let dummy_addr = SocketAddr::from(([0, 0, 0, 0], 0));
            let _ = send_socks5_reply(stream, REP_ADDR_NOT_SUPPORTED, dummy_addr).await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported address type 0x{other:02X}"),
            ));
        }
    };

    Ok((cmd, target))
}

/// Core SOCKS5 connection handler with explicit local and peer IP addresses from the TCP control socket.
///
/// When `local_ip` and `peer_ip` are provided, `UDP ASSOCIATE` binds the relay socket to `local_ip`
/// (returning a non-unspecified `BND.ADDR`) and restricts the first UDP datagram to `peer_ip`.
pub async fn handle_socks5_with_addrs<S>(
    mut stream: S,
    router: Arc<dyn TunnelRouter>,
    local_ip: Option<IpAddr>,
    peer_ip: Option<IpAddr>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let handshake_timeout = std::time::Duration::from_secs(30);
    let (selector, credentials) = tokio::time::timeout(
        handshake_timeout,
        negotiate_socks5_auth(&mut stream, &router, peer_ip),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 auth timed out"))??;
    let cred_refs = credentials
        .as_ref()
        .map(|(user, pass)| (user.as_str(), pass.as_str()));
    let (cmd, target) = tokio::time::timeout(handshake_timeout, read_socks5_command(&mut stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 command timed out"))??;

    match cmd {
        CMD_CONNECT => {
            let port = match &target {
                TargetAddr::Ip(addr) => addr.port(),
                TargetAddr::Domain(_, p) => *p,
            };
            if port == 0 {
                let dummy_addr = SocketAddr::from(([0, 0, 0, 0], 0));
                let _ = send_socks5_reply(&mut stream, REP_GENERAL_FAILURE, dummy_addr).await;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "CONNECT target port cannot be 0",
                ));
            }
            handle_connect(stream, router, &selector, target, cred_refs, peer_ip).await
        }
        CMD_UDP_ASSOCIATE => {
            let initial_client = match target {
                TargetAddr::Ip(addr) if !addr.ip().is_unspecified() && addr.port() != 0 => {
                    Some(addr)
                }
                TargetAddr::Ip(_) | TargetAddr::Domain(_, _) => None,
            };
            handle_udp_associate(
                stream,
                router,
                UdpAssociateRequest {
                    selector: &selector,
                    local_ip,
                    peer_ip,
                    initial_client,
                    credentials: cred_refs,
                },
            )
            .await
        }
        other => {
            let dummy_addr = SocketAddr::from(([0, 0, 0, 0], 0));
            let _ = send_socks5_reply(&mut stream, REP_CMD_NOT_SUPPORTED, dummy_addr).await;
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported SOCKS5 command 0x{other:02X}"),
            ))
        }
    }
}

/// Reply code for a tunnel-selection failure: a bad name (`NotFound`) is
/// a general failure, while an empty pool (`NotConnected` — the selector
/// is valid but no tunnel is healthy right now) is network unreachable,
/// so a client can tell "you mistyped the name" apart from "all tunnels
/// are down". A tunnel that exists but cannot connect reports host
/// unreachable instead (see `handle_connect` below).
fn select_failure_rep(e: &io::Error) -> u8 {
    // `std::io::ErrorKind` is `#[non_exhaustive]` with ~40 variants; map all others to general failure.
    #[allow(
        clippy::wildcard_enum_match_arm,
        reason = "io::ErrorKind is non_exhaustive with ~40 variants; map all others to general failure"
    )]
    match e.kind() {
        io::ErrorKind::NotConnected => REP_NETWORK_UNREACHABLE,
        _ => REP_GENERAL_FAILURE,
    }
}

/// Executes SOCKS5 `CMD_CONNECT` TCP stream tunneling.
async fn handle_connect<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    router: Arc<dyn TunnelRouter>,
    selector: &TunnelSelector,
    target: TargetAddr,
    credentials: Option<(&str, &str)>,
    peer_ip: Option<IpAddr>,
) -> io::Result<()> {
    let dummy_addr = SocketAddr::from(([0, 0, 0, 0], 0));

    if let TargetAddr::Ip(addr) = &target
        && is_forbidden_destination_ip(addr.ip())
    {
        let _ = send_socks5_reply(&mut stream, REP_CONN_NOT_ALLOWED, dummy_addr).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("blocked forbidden destination IP: {}", addr.ip()),
        ));
    }

    let (tunnel_stream, mut tunnel_id, _connect_trace): (DynStream, Option<String>, ConnectTrace) =
        match connect_via_router_for_peer(&router, selector, &target, credentials, None, peer_ip)
            .await
        {
            Ok(s) => s,
            Err(RouterConnectError::SelectTunnel(e)) => {
                tracing::warn!("Failed to select tunnel for {:?}: {}", selector, e);
                // A tunnel that cannot even be selected is a server-side
                // failure: a bad name reports general failure, an empty pool
                // reports network unreachable (see `select_failure_rep`).
                let _ = send_socks5_reply(&mut stream, select_failure_rep(&e), dummy_addr).await;
                return Err(e);
            }
            Err(RouterConnectError::ForbiddenDestination(e)) => {
                // A forbidden destination is a deterministic policy
                // rejection, not a proxy failure — but it is still a
                // failed connection from the client's view, and without
                // this line a fast failure leaves no daemon-side trace at
                // all (the listener only warns on timeouts, and no other
                // layer logs this arm).
                tracing::info!(
                    selector = ?selector,
                    target = %target,
                    "SOCKS5 CONNECT rejected: forbidden destination: {e}"
                );
                let _ = send_socks5_reply(&mut stream, REP_CONN_NOT_ALLOWED, dummy_addr).await;
                return Err(e);
            }
            Err(RouterConnectError::DnsResolution(e)) => {
                let _ = send_socks5_reply(&mut stream, REP_HOST_UNREACHABLE, dummy_addr).await;
                return Err(e);
            }
            Err(RouterConnectError::TcpConnect(e)) => {
                // `std::io::ErrorKind` is `#[non_exhaustive]` with ~40 variants; map all others to general failure.
                #[allow(
                    clippy::wildcard_enum_match_arm,
                    reason = "io::ErrorKind is non_exhaustive with ~40 variants; map all others to general failure"
                )]
                let rep = match e.kind() {
                    io::ErrorKind::ConnectionRefused => REP_CONN_REFUSED,
                    // A timeout while connecting through a tunnel means the
                    // peer never completed its WireGuard handshake, i.e. the
                    // host is unreachable — not that a packet's TTL expired.
                    // TTL expiry never applies to this userspace stack, and
                    // reporting 0x04 here keeps the reply code stable for
                    // the same failure (DNS failure already reports 0x04).
                    io::ErrorKind::TimedOut | io::ErrorKind::AddrNotAvailable => {
                        REP_HOST_UNREACHABLE
                    }
                    _ => REP_GENERAL_FAILURE,
                };
                let _ = send_socks5_reply(&mut stream, rep, dummy_addr).await;
                return Err(e);
            }
        };

    // Send SOCKS5 success reply
    send_socks5_reply(&mut stream, REP_SUCCESS, dummy_addr).await?;

    // Bidirectional streaming, ending when either side closes or the
    // session idles past CONNECT_IDLE_TIMEOUT (audit run-1,
    // `wpmulti/proxy:established-connect-no-idle-timeout`). A session
    // that ends with no response bytes from the target is retried
    // once through a different tunnel (see
    // `copy_bidirectional_with_zero_response_retry`); if it still
    // ends with no response bytes, it is a failed session even
    // though the copy returns `Ok` — log it before returning, or
    // the client's "empty reply" leaves no trace.
    // A `ById` selector names exactly one tunnel, so there is no
    // different tunnel for either the zero-response retry or the
    // silence replay to re-dial: both would fail to select and the
    // retry prefix (up to 64 KiB + a lock/copy per upload chunk) would
    // be pure overhead. Skip the retry context in that case, which
    // also disables the per-chunk prefix capture.
    let retry = (!matches!(selector, TunnelSelector::ById(_))).then(|| {
        crate::proxy::ZeroResponseRetry::new(
            &router,
            selector,
            &target,
            credentials,
            "SOCKS5",
            Vec::new(),
        )
        .with_peer_ip(peer_ip)
    });
    let outcome = crate::proxy::copy_bidirectional_with_zero_response_retry(
        &mut stream,
        tunnel_stream,
        crate::proxy::CONNECT_IDLE_TIMEOUT,
        retry,
        &mut tunnel_id,
    )
    .await;
    crate::proxy::log_connect_session_end(
        "SOCKS5",
        selector,
        &target,
        tunnel_id.as_deref(),
        &outcome,
    );
    // Zero response bytes from a client-chosen target are destination-
    // controlled: do not charge the tunnel's shared health here (a client
    // could otherwise poison any tunnel by naming a silent target). Tunnel
    // health is learned from active probes and guarded replay paths.
    outcome.result?;

    Ok(())
}

#[cfg(test)]
mod udp_idle_tests {
    use super::*;
    use crate::proxy::router::DirectTunnelTarget;
    use std::future::Future;
    use std::pin::Pin;
    use std::time::Duration;

    /// Virtual tunnel-side UDP socket that accepts sends and never delivers a
    /// reply, so only client-side traffic can affect the idle deadline.
    struct NeverReplyUdp;

    impl ProxyUdpSocket for NeverReplyUdp {
        fn send_to<'a>(
            &'a self,
            buf: &'a [u8],
            _target: SocketAddr,
        ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
            Box::pin(async move { Ok(buf.len()) })
        }

        fn recv_from<'a>(
            &'a self,
            _buf: &'a mut [u8],
        ) -> Pin<Box<dyn Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>> {
            Box::pin(std::future::pending())
        }

        fn local_port(&self) -> u16 {
            0
        }
    }

    fn valid_client_udp_packet() -> Vec<u8> {
        // RSV(2) FRAG(0) ATYP(IPv4) 93.184.216.34:8080 payload "hi"
        vec![
            0x00, 0x00, 0x00, 0x01, 93, 184, 216, 34, 0x1F, 0x90, b'h', b'i',
        ]
    }

    async fn start_relay(
        idle_timeout: Duration,
        initial_client: Option<SocketAddr>,
    ) -> (
        tokio::task::JoinHandle<io::Result<()>>,
        SocketAddr,
        tokio::io::DuplexStream,
    ) {
        let (client_ctrl, mut server_ctrl) = tokio::io::duplex(64);
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let task = tokio::spawn(async move {
            run_udp_relay_loop_with_timeout(
                &mut server_ctrl,
                relay,
                Box::new(NeverReplyUdp),
                Arc::new(DirectTunnelTarget),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                initial_client,
                idle_timeout,
            )
            .await
        });
        (task, relay_addr, client_ctrl)
    }

    #[tokio::test]
    async fn rejected_datagrams_do_not_refresh_udp_idle_deadline() {
        // Audit run-1 #66: the association is pinned to a client address; a
        // different source (e.g. a remote endpoint that learned the relay
        // port) hammers it with datagrams. They are rejected, so the idle
        // deadline must still fire.
        let pinned: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (task, relay_addr, _client_ctrl) =
            start_relay(Duration::from_millis(250), Some(pinned)).await;
        let attacker = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = tokio::spawn(async move {
            let packet = valid_client_udp_packet();
            for _ in 0..12 {
                let _ = attacker.send_to(&packet, relay_addr).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let joined = tokio::time::timeout(Duration::from_millis(600), task)
            .await
            .expect("rejected traffic must not keep the association alive");
        assert!(joined.unwrap().is_ok());
        sender.abort();
    }

    #[tokio::test]
    async fn valid_datagrams_keep_udp_association_alive_until_idle() {
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let (task, relay_addr, _client_ctrl) =
            start_relay(Duration::from_millis(250), Some(client_addr)).await;
        let sender = tokio::spawn(async move {
            let packet = valid_client_udp_packet();
            let _ = client.send_to(&packet, relay_addr).await;
            for _ in 0..6 {
                tokio::time::sleep(Duration::from_millis(80)).await;
                let _ = client.send_to(&packet, relay_addr).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            !task.is_finished(),
            "accepted client datagrams must refresh the idle deadline"
        );
        sender.await.unwrap();
        let joined = tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .expect("association must still tear down after valid traffic stops");
        assert!(joined.unwrap().is_ok());
    }
}

/// What a `CMD_UDP_ASSOCIATE` request carries from the SOCKS5 handshake
/// into the relay session: the resolved selector, the control socket's
/// addresses, and the credentials presented at auth time (verified again
/// against the tunnel the selector resolves to).
struct UdpAssociateRequest<'a> {
    selector: &'a TunnelSelector,
    local_ip: Option<IpAddr>,
    peer_ip: Option<IpAddr>,
    initial_client: Option<SocketAddr>,
    credentials: Option<(&'a str, &'a str)>,
}

/// Executes SOCKS5 `CMD_UDP_ASSOCIATE` UDP relay session.
async fn handle_udp_associate<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    router: Arc<dyn TunnelRouter>,
    req: UdpAssociateRequest<'_>,
) -> io::Result<()> {
    let dummy_addr = SocketAddr::from(([0, 0, 0, 0], 0));

    // Resolve tunnel; the peer IP makes a selection-time credential
    // rejection count against that source (audit run-2,
    // `proxy.auth.per-tunnel-selection-check-unrate-limited`).
    let target_tunnel = match router
        .select_tunnel_for_peer(req.selector, req.credentials, req.peer_ip)
        .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("Failed to select tunnel for {:?}: {}", req.selector, e);
            // Same split as CONNECT above (see `select_failure_rep`).
            let _ = send_socks5_reply(&mut stream, select_failure_rep(&e), dummy_addr).await;
            return Err(e);
        }
    };

    // Bind local Tokio UDP relay socket on the control socket's local IP (fallback to loopback)
    let bind_ip = match req.local_ip {
        Some(ip) if !ip.is_unspecified() => ip,
        _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    let bind_addr = SocketAddr::new(bind_ip, 0);
    let relay_socket = match tokio::net::UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(
                "Failed to bind Tokio UDP relay socket on {}: {}",
                bind_addr,
                e
            );
            let _ = send_socks5_reply(&mut stream, REP_GENERAL_FAILURE, dummy_addr).await;
            return Err(e);
        }
    };
    let mut relay_addr = relay_socket.local_addr()?;
    if relay_addr.ip().is_unspecified() {
        let fallback_ip = if relay_addr.is_ipv6() {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        relay_addr.set_ip(fallback_ip);
    }

    // Bind virtual UDP socket inside the tunnel
    let virtual_udp = match target_tunnel.udp_bind(0).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("Failed to bind virtual UDP socket in tunnel: {}", e);
            let _ = send_socks5_reply(&mut stream, REP_GENERAL_FAILURE, dummy_addr).await;
            return Err(e);
        }
    };

    // Respond with bound relay address
    send_socks5_reply(&mut stream, REP_SUCCESS, relay_addr).await?;

    // Run UDP relay session driven by the TCP control connection lifecycle
    run_udp_relay_loop(
        &mut stream,
        relay_socket,
        virtual_udp,
        target_tunnel,
        req.peer_ip,
        req.initial_client,
    )
    .await
}

/// Normalizes IPv4-mapped IPv6 addresses to IPv4 for consistent peer IP comparison.
const fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

const MAX_UDP_DNS_TASKS: usize = 16;

/// UDP port used for DNS: replies from a DNS server must also carry a
/// TXID the client actually used (see [`ExpectedUdpReplies`]).
const DNS_PORT: u16 = 53;

/// Destinations a UDP ASSOCIATE session's client actually asked for, so
/// tunnel replies can be checked against them (audit run-1,
/// `socks5-udp-relay-unvalidated-tunnel-reply-source`).
///
/// Before this, every datagram arriving on the session's unconnected
/// virtual socket was forwarded to the client stamped with the
/// datagram sender's address, so any host able to address the tunnel
/// interface could inject a spoofed reply (e.g. a forged DNS answer
/// from the real resolver's IP:53). Now a reply is forwarded only when
/// its source matches a destination the client sent to in this session;
/// for port 53 the reply must additionally carry a DNS TXID from an
/// outstanding query to that server, and each TXID is single-use.
///
/// Non-DNS destinations stay expected for the session: several queries
/// to one server may be in flight at once, so a reply cannot consume
/// the entry. A spoof is therefore still possible from a destination
/// the client already contacted, but no longer from an arbitrary
/// sender.
/// Cap on per-session outstanding destinations / DNS TXIDs. One client can
/// otherwise grow these sets without bound by sending to unique destinations.
const MAX_UDP_EXPECTED_ADDRS: usize = 256;
const MAX_UDP_EXPECTED_DNS_TXIDS: usize = 256;

#[derive(Debug, Default)]
struct BoundedSet<T: std::hash::Hash + Eq + Clone> {
    set: HashSet<T>,
    order: VecDeque<T>,
    cap: usize,
}

impl<T: std::hash::Hash + Eq + Clone> BoundedSet<T> {
    fn with_cap(cap: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn insert(&mut self, value: T) {
        if !self.set.insert(value.clone()) {
            return;
        }
        while self.order.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        self.order.push_back(value);
    }

    fn contains(&self, value: &T) -> bool {
        self.set.contains(value)
    }

    fn remove(&mut self, value: &T) -> bool {
        self.set.remove(value)
    }
}

#[derive(Debug)]
pub(crate) struct ExpectedUdpReplies {
    /// Destinations the client sent datagrams to (any port), bounded.
    addrs: BoundedSet<SocketAddr>,
    /// (server, DNS TXID) pairs for datagrams sent to port 53, bounded.
    dns_txids: BoundedSet<(SocketAddr, u16)>,
}

impl Default for ExpectedUdpReplies {
    fn default() -> Self {
        Self {
            addrs: BoundedSet::with_cap(MAX_UDP_EXPECTED_ADDRS),
            dns_txids: BoundedSet::with_cap(MAX_UDP_EXPECTED_DNS_TXIDS),
        }
    }
}

impl ExpectedUdpReplies {
    /// Record a datagram the client sent to `addr`.
    pub(crate) fn note_sent(&mut self, addr: SocketAddr, payload: &[u8]) {
        self.addrs.insert(addr);
        if addr.port() == DNS_PORT
            && let Some(txid_bytes) = payload.get(..2)
            && let Ok(txid) = <[u8; 2]>::try_from(txid_bytes)
        {
            self.dns_txids.insert((addr, u16::from_be_bytes(txid)));
        }
    }

    /// True when a datagram from `peer` with `payload` answers an
    /// outstanding request: any datagram from a contacted destination,
    /// and for port 53 only one carrying an outstanding TXID (which is
    /// consumed, so a replayed answer is dropped).
    pub(crate) fn is_expected(&mut self, peer: SocketAddr, payload: &[u8]) -> bool {
        if peer.port() == DNS_PORT {
            if let Some(txid_bytes) = payload.get(..2)
                && let Ok(txid) = <[u8; 2]>::try_from(txid_bytes)
            {
                return self.dns_txids.remove(&(peer, u16::from_be_bytes(txid)));
            }
            return false;
        }
        self.addrs.contains(&peer)
    }
}

/// Reusable pool of datagram payload buffers for the UDP ASSOCIATE domain path.
///
/// A domain-targeted datagram must be owned by the spawned DNS-resolution task,
/// but a fresh heap allocation per datagram is wasteful: the pool hands out a
/// `BytesMut` whose allocation is returned after the resolved datagram is
/// dispatched, so steady-state traffic reuses the same few buffers. The copy
/// from the session `relay_buf` into the pooled buffer remains (that buffer is
/// reused per session, so the payload cannot be borrowed across the await) —
/// only the fresh heap allocation per datagram goes away.
///
/// The pool keeps at most `MAX_UDP_DNS_TASKS` buffers, the same bound as
/// in-flight DNS tasks; further released buffers are dropped instead of
/// retained, so retained memory stays bounded.
#[derive(Default)]
pub(crate) struct UdpPayloadPool {
    free: Vec<BytesMut>,
}

impl UdpPayloadPool {
    /// Copies `payload` into a pooled buffer and returns it as shared `Bytes`.
    pub(crate) fn take(&mut self, payload: &[u8]) -> Bytes {
        let mut buf = self.free.pop().unwrap_or_default();
        buf.clear();
        buf.put_slice(payload);
        buf.freeze()
    }

    /// Returns a dispatched payload's buffer to the pool, if there is room.
    pub(crate) fn release(&mut self, payload: Bytes) {
        if self.free.len() >= MAX_UDP_DNS_TASKS {
            return;
        }
        if let Ok(buf) = payload.try_into_mut() {
            self.free.push(buf);
        }
    }
}

struct UdpRelayCtx<'a> {
    client_udp_addr: &'a mut Option<SocketAddr>,
    normalized_expected_ip: Option<IpAddr>,
    virtual_udp: &'a dyn ProxyUdpSocket,
    target_tunnel: &'a Arc<dyn ProxyTunnelTarget>,
    dns_tasks: &'a mut tokio::task::JoinSet<()>,
    dns_tx: &'a tokio::sync::mpsc::Sender<(Vec<SocketAddr>, Bytes)>,
    payload_pool: &'a mut UdpPayloadPool,
    expected: &'a mut ExpectedUdpReplies,
}

async fn forward_client_udp_datagram(
    packet: &[u8],
    from_addr: SocketAddr,
    ctx: &mut UdpRelayCtx<'_>,
) -> bool {
    if let Some(expected_addr) = *ctx.client_udp_addr {
        if expected_addr != from_addr {
            tracing::warn!(
                "Ignoring UDP packet from unexpected source {}; expected locked source {}",
                from_addr,
                expected_addr
            );
            return false;
        }
    } else if let Some(expected_ip) = ctx.normalized_expected_ip
        && normalize_ip(from_addr.ip()) != expected_ip
    {
        tracing::warn!(
            "Rejecting UDP associate packet from {} (does not match control TCP peer IP {})",
            from_addr,
            expected_ip
        );
        return false;
    } else {
        // Source matches (or is not locked yet); accept the packet.
    }

    let Some((target_addr, payload)) = parse_socks5_udp_packet(packet) else {
        return false;
    };
    if ctx.client_udp_addr.is_none() {
        *ctx.client_udp_addr = Some(from_addr);
    }
    match target_addr {
        TargetAddr::Ip(addr) => {
            if is_forbidden_destination_ip(addr.ip()) {
                false
            } else {
                // Record the destination before sending, so the reply
                // can be checked against it (see `ExpectedUdpReplies`).
                ctx.expected.note_sent(addr, payload);
                let _ = ctx.virtual_udp.send_to(payload, addr).await;
                true
            }
        }
        TargetAddr::Domain(dom, port) => {
            if ctx.dns_tasks.len() >= MAX_UDP_DNS_TASKS {
                tracing::debug!(
                    "Dropping UDP datagram for '{}': DNS resolution queue full",
                    dom
                );
                return false;
            }
            let tunnel = Arc::clone(ctx.target_tunnel);
            let tx = ctx.dns_tx.clone();
            let payload_owned = ctx.payload_pool.take(payload);
            ctx.dns_tasks.spawn(async move {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    resolve_and_validate_domain(tunnel.as_ref(), &dom),
                )
                .await
                {
                    Ok(Ok(ips)) => {
                        let addrs = bound_candidate_addrs(&ips, port);
                        let _ = tx.send((addrs, payload_owned)).await;
                    }
                    Ok(Err(e)) => {
                        tracing::warn!("Failed to resolve UDP target domain '{}': {}", dom, e);
                    }
                    Err(_) => {
                        tracing::warn!("Timed out resolving UDP target domain '{}'", dom);
                    }
                }
            });
            true
        }
    }
}

async fn forward_virtual_to_relay(
    payload: &[u8],
    peer_addr: SocketAddr,
    client_udp_addr: Option<SocketAddr>,
    out_pkt_buf: &mut [u8],
    relay_socket: &tokio::net::UdpSocket,
) -> bool {
    let Some(c_addr) = client_udp_addr else {
        return false;
    };
    let hdr_len = write_socks5_udp_header(&TargetAddr::Ip(peer_addr), out_pkt_buf);
    if let Some(dst) = out_pkt_buf.get_mut(hdr_len..hdr_len + payload.len()) {
        dst.copy_from_slice(payload);
        if let Some(frame) = out_pkt_buf.get(..hdr_len + payload.len()) {
            return relay_socket.send_to(frame, c_addr).await.is_ok();
        }
    }
    false
}

async fn dispatch_resolved_udp_datagram(
    virtual_udp: &dyn ProxyUdpSocket,
    payload: &[u8],
    addrs: &[SocketAddr],
    expected: &mut ExpectedUdpReplies,
) {
    // Record every resolved destination before sending, so replies can
    // be checked against them (see `ExpectedUdpReplies`).
    for addr in addrs {
        expected.note_sent(*addr, payload);
    }
    if let Err(e) = send_udp_to_validated_addrs(virtual_udp, payload, addrs).await {
        tracing::debug!("UDP relay send to validated candidates failed: {:?}", e);
    }
}

/// Grace period for the first UDP datagram of an ASSOCIATE session
/// (audit run-1, `src/proxy/socks5.rs:UDP_ASSOCIATE_IP_ONLY_FIRST_DATAGRAM_LOCK`):
/// while the session is unpinned, any sender on the control peer's IP
/// can win the race for the first datagram, so the window is bounded to
/// this instead of the full 5-minute idle timeout. A client that
/// declares its UDP address in the ASSOCIATE request is pinned to that
/// exact address from the start and is unaffected. Residual risk: a
/// same-IP attacker racing inside the grace window can still hijack
/// the session — the protocol cannot authenticate the first datagram of
/// an undeclared client, whose UDP port legitimately differs from its
/// TCP control port, so exact pinning to the control peer is not
/// possible for that case.
const UDP_FIRST_DATAGRAM_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// Sleep duration for the first-datagram grace branch: the time left
/// until the grace deadline while the session is unpinned; once the
/// session is pinned the branch is parked far in the future (the idle
/// timeout ends the session first).
pub(crate) fn udp_first_datagram_grace_sleep(
    pinned: bool,
    deadline: tokio::time::Instant,
) -> std::time::Duration {
    if pinned {
        std::time::Duration::from_secs(3600)
    } else {
        deadline.saturating_duration_since(tokio::time::Instant::now())
    }
}

/// True when the first-datagram grace period expired while the session
/// is still unpinned (see `UDP_FIRST_DATAGRAM_GRACE`): no datagram
/// arrived in time, so the session is closed instead of waiting the
/// full idle timeout for a hijacker.
fn udp_first_datagram_expired(client_udp_addr: Option<SocketAddr>) -> bool {
    if client_udp_addr.is_none() {
        tracing::debug!(
            "SOCKS5 UDP ASSOCIATE relay closed: no datagram within first-datagram grace period"
        );
        true
    } else {
        false
    }
}
/// Relay one datagram received on the virtual socket, but only when it
/// answers a destination this session asked for; anything else (e.g. a
/// spoofed source) is dropped, never stamped into a SOCKS5 header for
/// the client (audit run-1, `socks5-udp-relay-unvalidated-tunnel-reply-source`).
async fn forward_virtual_datagram(
    payload: &[u8],
    peer_addr: SocketAddr,
    client_udp_addr: Option<SocketAddr>,
    expected: &mut ExpectedUdpReplies,
    out_pkt_buf: &mut [u8],
    relay_socket: &tokio::net::UdpSocket,
) -> bool {
    if expected.is_expected(peer_addr, payload) {
        forward_virtual_to_relay(
            payload,
            peer_addr,
            client_udp_addr,
            out_pkt_buf,
            relay_socket,
        )
        .await
    } else {
        tracing::warn!(
            "Dropping tunnel UDP datagram from unexpected source {}; no outstanding request to it in this session",
            peer_addr
        );
        false
    }
}

/// Handle one datagram received on the client-facing relay socket.
/// Returns `(continue_loop, valid_activity)`: `continue_loop` is false on a
/// socket error, and `valid_activity` is true only when the datagram passed
/// source/destination checks and was forwarded (or queued for a domain
/// target), so rejected datagrams do not refresh the idle deadline.
async fn handle_relay_recv(
    relay_res: io::Result<(usize, SocketAddr)>,
    relay_buf: &[u8],
    ctx: &mut UdpRelayCtx<'_>,
) -> (bool, bool) {
    let Ok((n, from_addr)) = relay_res else {
        tracing::debug!("Tokio UDP relay socket recv error: {:?}", relay_res.err());
        return (false, false);
    };
    let forwarded = match relay_buf.get(..n) {
        Some(pkt) => forward_client_udp_datagram(pkt, from_addr, ctx).await,
        None => false,
    };
    (true, forwarded)
}

/// Handle one datagram received on the virtual (tunnel) socket.
/// Returns `(continue_loop, valid_activity)`: only a reply that passed
/// [`ExpectedUdpReplies`] and was actually forwarded to the client counts as
/// activity.
async fn handle_virtual_recv(
    virtual_res: io::Result<(usize, SocketAddr)>,
    virtual_buf: &[u8],
    client_udp_addr: Option<SocketAddr>,
    expected: &mut ExpectedUdpReplies,
    out_pkt_buf: &mut [u8],
    relay_socket: &tokio::net::UdpSocket,
) -> (bool, bool) {
    let Ok((n, peer_addr)) = virtual_res else {
        tracing::debug!("Virtual UDP socket recv error: {:?}", virtual_res.err());
        return (false, false);
    };
    let forwarded = match virtual_buf.get(..n) {
        Some(payload) => {
            forward_virtual_datagram(
                payload,
                peer_addr,
                client_udp_addr,
                expected,
                out_pkt_buf,
                relay_socket,
            )
            .await
        }
        None => false,
    };
    (true, forwarded)
}

/// Loops relaying UDP datagrams between client and tunnel until client TCP closes.
async fn run_udp_relay_loop<S: AsyncRead + Unpin>(
    control_stream: &mut S,
    relay_socket: tokio::net::UdpSocket,
    virtual_udp: Box<dyn ProxyUdpSocket>,
    target_tunnel: Arc<dyn ProxyTunnelTarget>,
    expected_client_ip: Option<IpAddr>,
    initial_client: Option<SocketAddr>,
) -> io::Result<()> {
    run_udp_relay_loop_with_timeout(
        control_stream,
        relay_socket,
        virtual_udp,
        target_tunnel,
        expected_client_ip,
        initial_client,
        std::time::Duration::from_mins(5),
    )
    .await
}

/// [`run_udp_relay_loop`] with an explicit idle timeout, so tests can exercise
/// idle teardown without waiting the production five minutes.
#[allow(
    clippy::too_many_arguments,
    reason = "testable relay loop mirrors run_udp_relay_loop plus an explicit idle timeout"
)]
#[allow(
    clippy::cognitive_complexity,
    reason = "single relay loop handles both directions, idle timeout, client-source binding and expected-reply validation"
)]
async fn run_udp_relay_loop_with_timeout<S: AsyncRead + Unpin>(
    control_stream: &mut S,
    relay_socket: tokio::net::UdpSocket,
    virtual_udp: Box<dyn ProxyUdpSocket>,
    target_tunnel: Arc<dyn ProxyTunnelTarget>,
    expected_client_ip: Option<IpAddr>,
    initial_client: Option<SocketAddr>,
    idle_timeout: std::time::Duration,
) -> io::Result<()> {
    let relay_socket = Arc::new(relay_socket);
    let mut tcp_byte = [0u8; 1];
    let mut client_udp_addr: Option<SocketAddr> = initial_client.filter(|addr| {
        expected_client_ip.is_none_or(|exp| normalize_ip(addr.ip()) == normalize_ip(exp))
    });
    let normalized_expected_ip = expected_client_ip.map(normalize_ip);

    let mut relay_buf = vec![0u8; 65536];
    let mut virtual_buf = vec![0u8; 65536];
    let mut out_pkt_buf = vec![0u8; 65536 + 32];
    let mut dns_tasks = tokio::task::JoinSet::new();
    let (dns_tx, mut dns_rx) = tokio::sync::mpsc::channel::<(Vec<SocketAddr>, Bytes)>(64);
    let mut payload_pool = UdpPayloadPool::default();
    // Destinations the client actually asked for in this session; only
    // replies matching them are relayed back (audit run-1,
    // `socks5-udp-relay-unvalidated-tunnel-reply-source`).
    let mut expected = ExpectedUdpReplies::default();
    // First datagram must arrive within the grace window (see
    // `UDP_FIRST_DATAGRAM_GRACE`); after that an unpinned session is
    // closed instead of waiting the full idle timeout for a hijacker.
    let first_datagram_deadline = tokio::time::Instant::now() + UDP_FIRST_DATAGRAM_GRACE;
    // Idle deadline is based on the last *accepted* activity, not on every
    // received datagram: rejected packets must not keep the association
    // alive indefinitely (audit run-1 #66).
    let mut last_valid_activity = tokio::time::Instant::now();

    loop {
        while let Some(res) = dns_tasks.try_join_next() {
            let _ = res;
        }
        let grace =
            udp_first_datagram_grace_sleep(client_udp_addr.is_some(), first_datagram_deadline);
        let idle_deadline = last_valid_activity + idle_timeout;
        tokio::select! {
            () = tokio::time::sleep_until(idle_deadline) => {
                tracing::debug!("SOCKS5 UDP ASSOCIATE relay timed out after {:?} of inactivity", idle_timeout);
                break;
            }
            () = tokio::time::sleep(grace) => {
                if udp_first_datagram_expired(client_udp_addr) {
                    break;
                }
            }
            tcp_res = control_stream.read(&mut tcp_byte) => {
                if !matches!(tcp_res, Ok(1..)) {
                    tracing::debug!("SOCKS5 UDP ASSOCIATE control connection closed by client");
                    break;
                }
            }

            Some((target_socks, payload)) = dns_rx.recv() => {
                dispatch_resolved_udp_datagram(virtual_udp.as_ref(), &payload, &target_socks, &mut expected).await;
                payload_pool.release(payload);
            }

            relay_res = relay_socket.recv_from(&mut relay_buf) => {
                let mut ctx = UdpRelayCtx {
                    client_udp_addr: &mut client_udp_addr,
                    normalized_expected_ip,
                    virtual_udp: virtual_udp.as_ref(),
                    target_tunnel: &target_tunnel,
                    dns_tasks: &mut dns_tasks,
                    dns_tx: &dns_tx,
                    payload_pool: &mut payload_pool,
                    expected: &mut expected,
                };
                let (continue_loop, activity) =
                    handle_relay_recv(relay_res, &relay_buf, &mut ctx).await;
                if activity {
                    last_valid_activity = tokio::time::Instant::now();
                }
                if !continue_loop {
                    break;
                }
            }

            virtual_res = virtual_udp.recv_from(&mut virtual_buf) => {
                let (continue_loop, activity) = handle_virtual_recv(
                    virtual_res,
                    &virtual_buf,
                    client_udp_addr,
                    &mut expected,
                    &mut out_pkt_buf,
                    &relay_socket,
                )
                .await;
                if activity {
                    last_valid_activity = tokio::time::Instant::now();
                }
                if !continue_loop {
                    break;
                }
            }
        }
    }

    Ok(())
}
