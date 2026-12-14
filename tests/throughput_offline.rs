//! Offline throughput test for the SOCKS5 proxy data plane.
//!
//! Everything is fake/local — no internet, no real WireGuard peer, no real
//! DNS server:
//!
//! * **Fake DNS**: [`FakeDnsTarget`] answers every domain instantly with the
//!   TEST-NET-1 stand-in (`192.0.2.1`, see [`TEST_ECHO_IP`]); the TCP dial
//!   then redirects to the loopback echo listener, exactly like
//!   [`EchoRedirectTarget`] does for TCP.
//! * **Fake requests**: synthetic payloads (deterministic byte pattern) are
//!   pumped through SOCKS5 CONNECT and echoed back by a loopback server.
//! * **Measurement**: wall time + process CPU time (`/proc/self/stat`,
//!   Linux) are reported, so a throughput optimisation can be judged by
//!   "same Mbps at less CPU" instead of by wall time alone.
//!
//! Run it with output visible:
//!
//! ```sh
//! cargo test --test throughput_offline -- --nocapture
//! ```
//!
//! Tune the load with env vars (defaults: 8 connections x 8 MiB, 64 KiB
//! chunks): `THROUGHPUT_CONNECTIONS`, `THROUGHPUT_BYTES_PER_CONN`,
//! `THROUGHPUT_CHUNK_BYTES`.
//!
//! The test asserts correctness only (every byte echoed back, fake DNS was
//! actually used). It asserts no throughput floor: CI runners vary too much
//! for a threshold to be meaningful — read the printed numbers instead.

#![allow(
    unreachable_pub,
    unused_qualifications,
    trivial_casts,
    clippy::pedantic,
    clippy::nursery,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::large_futures,
    clippy::type_complexity,
    clippy::wildcard_enum_match_arm,
    clippy::too_many_arguments,
    reason = "test builds: fixtures and helpers need looser lints"
)]
#![warn(clippy::too_many_lines, clippy::cognitive_complexity)]

mod common;

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{METHOD_NO_AUTH, Socks5TestClient, TEST_ECHO_IP};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wpmulti::proxy::{
    DirectTunnelTarget, DynStream, ProxyTunnelTarget, ProxyUdpSocket, SingleTunnelRouter,
    TunnelRouter, handle_socks5_with_addrs,
};

/// Domain the load generator CONNECTs to. It does not exist anywhere; the
/// fake DNS below answers it instantly.
const FAKE_DOMAIN: &str = "echo.fake";

/// Overall wall-clock budget for the load phase. A hang must fail the test
/// instead of hanging CI forever.
const LOAD_TIMEOUT: Duration = Duration::from_secs(120);

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

/// Tunnel target with **fake DNS**: every domain resolves instantly to the
/// TEST-NET-1 stand-in (which passes the destination guard), and the TCP
/// dial redirects to the loopback echo listener regardless of the named
/// destination. No real resolver is ever consulted.
struct FakeDnsTarget {
    echo: SocketAddr,
    dns_queries: AtomicUsize,
    direct: DirectTunnelTarget,
}

impl FakeDnsTarget {
    fn new(echo: SocketAddr) -> Self {
        Self {
            echo,
            dns_queries: AtomicUsize::new(0),
            direct: DirectTunnelTarget,
        }
    }

    fn dns_queries(&self) -> usize {
        self.dns_queries.load(Ordering::Relaxed)
    }
}

impl ProxyTunnelTarget for FakeDnsTarget {
    fn tcp_connect<'a>(
        &'a self,
        _dst: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<DynStream>> + Send + 'a>> {
        let echo = self.echo;
        Box::pin(async move {
            let stream: DynStream = Box::new(TcpStream::connect(echo).await?);
            Ok(stream)
        })
    }

    fn udp_bind<'a>(
        &'a self,
        local_port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn ProxyUdpSocket>>> + Send + 'a>> {
        self.direct.udp_bind(local_port)
    }

    fn resolve_in_tunnel<'a>(
        &'a self,
        _domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<IpAddr>> + Send + 'a>> {
        self.dns_queries.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move { Ok(TEST_ECHO_IP) })
    }

    fn resolve_all_in_tunnel<'a>(
        &'a self,
        _domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        self.dns_queries.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move { Ok(vec![TEST_ECHO_IP]) })
    }
}

/// Process CPU time (user + system) in seconds, from `/proc/self/stat`
/// fields 14+15. Linux-only; `None` elsewhere. `CLK_TCK` is 100 on Linux.
fn proc_cpu_seconds() -> Option<f64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // After `(comm)`: fields[0] is stat field 3 (state), so utime (14)
    // is fields[11] and stime (15) is fields[12].
    let utime: f64 = fields.get(11)?.parse().ok()?;
    let stime: f64 = fields.get(12)?.parse().ok()?;
    Some((utime + stime) / 100.0)
}

/// One `/proc/self/status` number in kB (`VmRSS`, `VmHWM`), `None` off Linux.
fn proc_status_kb(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            // `/proc/self/status` menulis `VmRSS:\t   1234 kB`; buang titik duanya.
            return rest
                .trim_start_matches(':')
                .split_whitespace()
                .next()?
                .parse()
                .ok();
        }
    }
    None
}

/// Latency of the request/response round trip measured on one proxy session.
struct LatencyStats {
    rounds: usize,
    p50_ms: f64,
    p99_ms: f64,
}

/// Nearest-rank percentile (ms) of already-sorted durations.
fn percentile_ms(sorted: &[Duration], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let last = sorted.len() - 1;
    let idx = ((last as f64) * p).round() as usize;
    sorted
        .get(idx)
        .map_or(f64::NAN, |d| d.as_secs_f64() * 1000.0)
}

/// Ping-pong latency probe: one SOCKS5 session, `rounds` write+read pairs of
/// `payload` bytes. Run after the bulk phase so it never perturbs throughput;
/// it is what gives the A/B table its p50/p99 columns.
async fn run_latency_probe(
    proxy_addr: SocketAddr,
    echo_port: u16,
    rounds: usize,
    payload: usize,
) -> LatencyStats {
    if rounds == 0 {
        return LatencyStats {
            rounds: 0,
            p50_ms: f64::NAN,
            p99_ms: f64::NAN,
        };
    }
    let mut client = Socks5TestClient::connect(proxy_addr)
        .await
        .expect("latency client connected");
    client
        .greeting(&[METHOD_NO_AUTH])
        .await
        .expect("latency greeting");
    let stream = client
        .cmd_connect_domain(FAKE_DOMAIN, echo_port)
        .await
        .expect("latency CONNECT");
    let (mut rd, mut wr) = stream.into_split();
    let mut buf = vec![0u8; payload];
    fill_chunk(&mut buf, 0);
    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        wr.write_all(&buf).await.expect("latency write");
        rd.read_exact(&mut buf).await.expect("latency read");
        samples.push(start.elapsed());
    }
    samples.sort();
    LatencyStats {
        rounds,
        p50_ms: percentile_ms(&samples, 0.50),
        p99_ms: percentile_ms(&samples, 0.99),
    }
}

/// Deterministic payload chunk: byte `i` is `(offset + i) mod 251`, so the
/// reader can verify content without storing the whole stream.
fn fill_chunk(buf: &mut [u8], offset: usize) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((offset + i) % 251) as u8;
    }
}

fn verify_chunk(buf: &[u8], offset: usize) {
    for (i, b) in buf.iter().enumerate() {
        assert_eq!(
            *b,
            ((offset + i) % 251) as u8,
            "echoed payload corrupted at offset {}",
            offset + i
        );
    }
}

async fn run_load(
    proxy_addr: SocketAddr,
    echo_port: u16,
    connections: usize,
    bytes_per_conn: usize,
    chunk: usize,
    received: Arc<AtomicUsize>,
) -> usize {
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..connections {
        let received = Arc::clone(&received);
        tasks.spawn(async move {
            let mut client = Socks5TestClient::connect(proxy_addr).await.unwrap();
            client.greeting(&[METHOD_NO_AUTH]).await.unwrap();
            let stream = client
                .cmd_connect_domain(FAKE_DOMAIN, echo_port)
                .await
                .unwrap();
            let (mut rd, mut wr) = stream.into_split();

            let total = bytes_per_conn;
            let writer = tokio::spawn(async move {
                let mut buf = vec![0u8; chunk];
                let mut sent = 0usize;
                while sent < total {
                    let n = (total - sent).min(chunk);
                    fill_chunk(&mut buf[..n], sent);
                    wr.write_all(&buf[..n]).await.unwrap();
                    sent += n;
                }
                wr.shutdown().await.unwrap();
            });
            let reader = tokio::spawn(async move {
                let mut buf = vec![0u8; chunk];
                let mut received_bytes = 0usize;
                while received_bytes < total {
                    let n = (total - received_bytes).min(chunk);
                    rd.read_exact(&mut buf[..n]).await.unwrap();
                    verify_chunk(&buf[..n], received_bytes);
                    received_bytes += n;
                    received.fetch_add(n, Ordering::Relaxed);
                }
                received_bytes
            });
            let (w, r) = tokio::join!(writer, reader);
            w.unwrap();
            r.unwrap()
        });
    }
    let mut total = 0usize;
    while let Some(res) = tasks.join_next().await {
        total += res.unwrap();
    }
    total
}

/// Loopback echo server: reads everything and writes it back.
async fn spawn_echo_server() -> SocketAddr {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = echo_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut rd, mut wr) = stream.into_split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            });
        }
    });
    echo_addr
}

/// SOCKS5 proxy backed by the fake-DNS tunnel target.
async fn spawn_proxy_server(target: Arc<FakeDnsTarget>) -> SocketAddr {
    let router_target = Arc::clone(&target) as Arc<dyn ProxyTunnelTarget>;
    let router: Arc<dyn TunnelRouter> = Arc::new(SingleTunnelRouter::new(
        "throughput-offline",
        router_target,
        None,
    ));
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer_addr)) = proxy_listener.accept().await else {
                return;
            };
            let router = Arc::clone(&router);
            tokio::spawn(async move {
                let local_ip = stream.local_addr().ok().map(|a| a.ip());
                let _ =
                    handle_socks5_with_addrs(stream, router, local_ip, Some(peer_addr.ip())).await;
            });
        }
    });
    proxy_addr
}

/// Prints received-bytes progress every 5 s until the load finishes.
fn start_progress_reporter(
    received: Arc<AtomicUsize>,
    expected_total: usize,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let start = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let got = received.load(Ordering::Relaxed);
            eprintln!(
                "[throughput-offline] progress: {got}/{expected_total} bytes ({:.1}%) after {:.1}s",
                got as f64 / expected_total as f64 * 100.0,
                start.elapsed().as_secs_f64()
            );
            if got >= expected_total {
                return;
            }
        }
    })
}

fn print_report(
    connections: usize,
    bytes_per_conn: usize,
    chunk: usize,
    cpus: usize,
    dns_queries: usize,
    total_bytes: usize,
    elapsed: Duration,
    cpu_before: Option<f64>,
    cpu_after: Option<f64>,
    latency: &LatencyStats,
) {
    let secs = elapsed.as_secs_f64();
    let mbps = (total_bytes as f64 * 8.0) / (secs * 1_000_000.0);
    let rss_kb = proc_status_kb("VmRSS");
    let rss_peak_kb = proc_status_kb("VmHWM");
    println!(
        "[throughput-offline] connections={connections} bytes_per_conn={bytes_per_conn} chunk={chunk} cpus={cpus}"
    );
    println!("[throughput-offline] fake DNS queries served: {dns_queries}");
    println!(
        "[throughput-offline] total={total_bytes} bytes elapsed={secs:.3}s throughput={mbps:.1} Mbps ({:.1} Mbps/conn)",
        mbps / connections as f64
    );
    let cpu_wall_pct = match (cpu_before, cpu_after) {
        (Some(before), Some(after)) => {
            let cpu = after - before;
            println!(
                "[throughput-offline] process CPU={cpu:.2}s cpu/wall={:.0}% (all cores); {:.0}% of one core per core-count",
                cpu / secs * 100.0,
                cpu / secs / cpus as f64 * 100.0
            );
            Some(cpu / secs * 100.0)
        }
        _ => {
            println!("[throughput-offline] process CPU: unavailable (not Linux /proc)");
            None
        }
    };
    println!(
        "[throughput-offline] latency rounds={} p50={:.3} ms p99={:.3} ms",
        latency.rounds, latency.p50_ms, latency.p99_ms
    );

    // Baris mesin-terbaca untuk skrip A/B (scripts/perf-ab.sh): `RESULT key=value`.
    println!("RESULT scenario=lokal_proxy_relay");
    println!("RESULT connections={connections}");
    println!("RESULT bytes_per_conn={bytes_per_conn}");
    println!("RESULT chunk={chunk}");
    println!("RESULT total_bytes={total_bytes}");
    println!("RESULT elapsed_s={secs:.4}");
    println!("RESULT mbps={mbps:.3}");
    println!("RESULT cpus={cpus}");
    match cpu_wall_pct {
        Some(pct) => println!("RESULT cpu_wall_pct={pct:.2}"),
        None => println!("RESULT cpu_wall_pct=n/a"),
    }
    match rss_kb {
        Some(kb) => println!("RESULT rss_kb={kb}"),
        None => println!("RESULT rss_kb=n/a"),
    }
    match rss_peak_kb {
        Some(kb) => println!("RESULT rss_peak_kb={kb}"),
        None => println!("RESULT rss_peak_kb=n/a"),
    }
    println!("RESULT latency_rounds={}", latency.rounds);
    println!("RESULT p50_ms={:.3}", latency.p50_ms);
    println!("RESULT p99_ms={:.3}", latency.p99_ms);
    println!("RESULT dns_queries={dns_queries}");
    println!("RESULT loadavg={}", loadavg());
    println!("RESULT commit={}", commit_id());
}

/// `/proc/loadavg` field 1, untuk ditolak skrip A/B bila > 0.5.
fn loadavg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(str::to_string))
        .unwrap_or_else(|| "n/a".to_string())
}

/// Commit yang diukur: `WPMULTI_COMMIT` bila diset skrip, selain itu `unknown`
/// (test binary tidak boleh memanggil `git`).
fn commit_id() -> String {
    std::env::var("WPMULTI_COMMIT").unwrap_or_else(|_| "unknown".to_string())
}

#[tokio::test]
async fn offline_socks5_connect_throughput() {
    let connections = env_usize("THROUGHPUT_CONNECTIONS", 8);
    let bytes_per_conn = env_usize("THROUGHPUT_BYTES_PER_CONN", 8 * 1024 * 1024);
    let chunk = env_usize("THROUGHPUT_CHUNK_BYTES", 64 * 1024);
    let latency_rounds = env_usize("THROUGHPUT_LATENCY_ROUNDS", 200);
    let latency_payload = env_usize("THROUGHPUT_LATENCY_BYTES", 4096);
    assert_eq!(
        bytes_per_conn % chunk,
        0,
        "bytes per conn must be a multiple of the chunk size"
    );

    let echo_addr = spawn_echo_server().await;
    let target = Arc::new(FakeDnsTarget::new(echo_addr));
    let proxy_addr = spawn_proxy_server(Arc::clone(&target)).await;

    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let cpu_before = proc_cpu_seconds();
    let received = Arc::new(AtomicUsize::new(0));
    let expected_total = connections * bytes_per_conn;
    let reporter = start_progress_reporter(Arc::clone(&received), expected_total);
    let start = Instant::now();
    let total_bytes = tokio::time::timeout(
        LOAD_TIMEOUT,
        run_load(
            proxy_addr,
            echo_addr.port(),
            connections,
            bytes_per_conn,
            chunk,
            Arc::clone(&received),
        ),
    )
    .await
    .expect("throughput load timed out");
    reporter.abort();
    let elapsed = start.elapsed();
    let cpu_after = proc_cpu_seconds();

    assert_eq!(total_bytes, expected_total, "echoed byte count mismatch");
    assert!(
        target.dns_queries() >= connections,
        "fake DNS was not exercised: {} queries for {} connections",
        target.dns_queries(),
        connections
    );
    let latency = run_latency_probe(
        proxy_addr,
        echo_addr.port(),
        latency_rounds,
        latency_payload,
    )
    .await;
    print_report(
        connections,
        bytes_per_conn,
        chunk,
        cpus,
        target.dns_queries(),
        total_bytes,
        elapsed,
        cpu_before,
        cpu_after,
        &latency,
    );
}
