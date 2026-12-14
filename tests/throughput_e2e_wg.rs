//! Harness throughput LOKAL end-to-end: SOCKS5 -> `MultiTenantRouter` ->
//! `LifecycleController` (gotatun `Device`) -> `VirtualTunBridge` -> smoltcp ->
//! `MockWireGuardPeer` (peer WireGuard in-process lewat UDP loopback) -> echo.
//!
//! Ini satu-satunya harness di repo yang mengukur **seluruh** jalur data produksi
//! tanpa root/TUN: paket benar-benar melewati enkripsi/dekripsi WireGuard,
//! bridge, dan smoltcp. Dipakai untuk angka A/B butir netstack/bridge/gotatun
//! (skenario "(a) LOKAL" di `docs/perf-plan.md` §2).
//!
//! Dijalankan eksplisit (tidak ikut `cargo nextest`, karena `#[ignore]` dan
//! bukan gerbang kebenaran):
//!
//! ```sh
//! cargo test --release --test throughput_e2e_wg -- --ignored --nocapture
//! E2E_CONNECTIONS=4 E2E_ROUNDS=512 E2E_CHUNK_BYTES=4096 \
//!   cargo test --release --test throughput_e2e_wg -- --ignored --nocapture
//! ```
//!
//! Output memuat `RESULT key=value` yang diparse `scripts/perf-ab.sh --mode lokal`
//! (key-nya sengaja sama dengan `throughput_offline` supaya bisa dibandingkan).
//!
//! Catatan kejujuran: mock peer hanya meng-echo payload TCP tanpa congestion
//! control sungguhan, jadi angka absolut di sini **bukan** plafon produksi —
//! yang sah adalah perbandingan A/B pada mesin yang sama (loadavg <= 0.5).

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
    clippy::too_many_lines,
    reason = "test builds: harness setup, fixtures and RESULT reporting need looser lints"
)]
#![warn(clippy::cognitive_complexity)]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use base64::Engine;
use common::{METHOD_NO_AUTH, MockWireGuardPeer, Socks5TestClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use wpmulti::config::{LifecycleMode, PoolStrategy, load_tunnel_config_from_str};
use wpmulti::core::{LifecycleController, MultiTenantRouter, TunnelEntry, TunnelRegistry};
use wpmulti::proxy::{TunnelRouter, run_socks5_listener};

/// Tujuan CONNECT: alamat publik TEST-NET-1 (lolos guard loopback/RFC1918).
/// Mock peer meng-echo TCP per 4-tuple, jadi alamat ini tidak perlu nyata.
const DST_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const DST_PORT: u16 = 8080;
/// Alamat klien di dalam tunnel (harus cocok dengan `Address`) .
const CLIENT_V4: &str = "10.0.0.2/32";

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// `.conf` klien yang menunjuk mock peer; kunci privat tetap agar semua varian
/// memakai biaya kripto yang sama.
fn make_conf(mock_endpoint: SocketAddr, mock_pubkey: &[u8; 32]) -> String {
    format!(
        "[Interface]\n\
         PrivateKey = {}\n\
         Address = {CLIENT_V4}\n\
         DNS = 192.0.2.1\n\
         MTU = 1420\n\
         \n\
         [Peer]\n\
         PublicKey = {}\n\
         AllowedIPs = 0.0.0.0/0\n\
         Endpoint = {mock_endpoint}\n\
         PersistentKeepalive = 25\n",
        b64(&[9u8; 32]),
        b64(mock_pubkey),
    )
}

/// Process CPU time (user+system) dari `/proc/self/stat` (Linux; `CLK_TCK`=100).
fn proc_cpu_seconds() -> Option<f64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    let utime: f64 = fields.get(11)?.parse().ok()?;
    let stime: f64 = fields.get(12)?.parse().ok()?;
    Some((utime + stime) / 100.0)
}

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

/// SOCKS5 listener yang memakai router produksi (bukan router test).
async fn spawn_socks5(router: Arc<dyn TunnelRouter>) -> SocketAddr {
    // Listener produksi, bukan `handle_socks5_with_addrs` langsung: jalur
    // produksi memanggil `set_client_nodelay` (TCP_NODELAY) pada socket klien.
    // Tanpa itu, Nagle + delayed-ACK kernel menambah ~40 ms per round dan
    // mengubah harness menjadi latency-bound yang artifisial.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("socks5 listener bind");
    let addr = listener.local_addr().expect("socks5 local addr");
    tokio::spawn(async move {
        let _ = run_socks5_listener(listener, router).await;
    });
    addr
}

/// Satu koneksi: `rounds` kali tulis `chunk` byte lalu baca echo-nya.
///
/// Sengaja ping-pong (bukan bulk satu arah): `MockWireGuardPeer` hanya
/// meng-echo payload per paket dan tidak punya congestion control/window
/// management, jadi bulk satu arah yang langsung di-FIN membuat smoltcp
/// menutup sesi sebelum echo terakhir kembali (terbukti "early eof" saat
/// harness ini pertama dijalankan). Ping-pong tetap mengukur jalur penuh
/// (SOCKS5 -> router -> gotatun -> bridge -> smoltcp -> WireGuard -> mock),
/// hanya bentuk bebannya round-trip-bound; angka absolutnya bukan plafon bulk.
async fn one_connection(proxy: SocketAddr, rounds: usize, chunk: usize) -> usize {
    let mut client = Socks5TestClient::connect(proxy)
        .await
        .expect("socks5 connect");
    client
        .greeting(&[METHOD_NO_AUTH])
        .await
        .expect("socks5 greeting");
    let stream = client
        .cmd_connect_ipv4(DST_IP, DST_PORT)
        .await
        .expect("socks5 CONNECT");
    let (mut rd, mut wr) = stream.into_split();
    let mut out = vec![b'w'; chunk];
    let mut echo = vec![0u8; chunk];
    let mut total = 0usize;
    for round in 0..rounds {
        // Isi berbeda tiap round supaya paket tidak identik.
        out[0] = (round % 251) as u8;
        wr.write_all(&out).await.expect("write payload");
        rd.read_exact(&mut echo).await.expect("read echo");
        total += chunk;
    }
    total
}

async fn run_load(proxy: SocketAddr, connections: usize, rounds: usize, chunk: usize) -> usize {
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..connections {
        tasks.spawn(one_connection(proxy, rounds, chunk));
    }
    let mut total = 0usize;
    while let Some(res) = tasks.join_next().await {
        total += res.expect("connection task");
    }
    total
}

/// Ping-pong 4 KiB lewat sesi yang sama: p50/p99 round-trip.
async fn latency_probe(proxy: SocketAddr, rounds: usize, payload: usize) -> (usize, f64, f64) {
    if rounds == 0 {
        return (0, f64::NAN, f64::NAN);
    }
    let mut client = Socks5TestClient::connect(proxy)
        .await
        .expect("latency socks5 connect");
    client.greeting(&[METHOD_NO_AUTH]).await.expect("greeting");
    let stream = client
        .cmd_connect_ipv4(DST_IP, DST_PORT)
        .await
        .expect("latency CONNECT");
    let (mut rd, mut wr) = stream.into_split();
    let buf = vec![b'l'; payload];
    let mut samples = Vec::with_capacity(rounds);
    let mut echo = vec![0u8; payload];
    for _ in 0..rounds {
        let start = Instant::now();
        wr.write_all(&buf).await.expect("latency write");
        rd.read_exact(&mut echo).await.expect("latency read");
        samples.push(start.elapsed());
    }
    samples.sort();
    let pct = |p: f64| {
        let idx = ((samples.len() - 1) as f64 * p).round() as usize;
        samples
            .get(idx)
            .map_or(f64::NAN, |d| d.as_secs_f64() * 1000.0)
    };
    (rounds, pct(0.50), pct(0.99))
}

fn loadavg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(str::to_string))
        .unwrap_or_else(|| "n/a".to_string())
}

fn commit_id() -> String {
    std::env::var("WPMULTI_COMMIT").unwrap_or_else(|_| "unknown".to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "harness A/B: jalankan eksplisit dengan `cargo test --release --test throughput_e2e_wg -- --ignored --nocapture`"]
async fn lokal_e2e_wg_throughput() {
    let connections = env_usize("E2E_CONNECTIONS", 4);
    let rounds = env_usize("E2E_ROUNDS", 512);
    let chunk = env_usize("E2E_CHUNK_BYTES", 4096);
    let latency_rounds = env_usize("E2E_LATENCY_ROUNDS", 200);
    let latency_bytes = env_usize("E2E_LATENCY_BYTES", 4096);
    // 1. Peer WireGuard in-process (loopback UDP) + tunnel config yang menunjuknya.
    let mock = MockWireGuardPeer::start_ephemeral()
        .await
        .expect("mock wireguard peer");
    let tunnel =
        load_tunnel_config_from_str("e2e-01", &make_conf(mock.endpoint(), &mock.public_key()))
            .expect("parse tunnel config");
    let registry = Arc::new(TunnelRegistry::new());
    registry
        .register(TunnelEntry::new("e2e-01", tunnel, LifecycleMode::Lazy))
        .expect("register tunnel");
    let lifecycle = LifecycleController::new(
        Arc::clone(&registry),
        Duration::from_secs(60),
        Duration::from_secs(1),
    );
    let router: Arc<dyn TunnelRouter> = Arc::new(MultiTenantRouter::new(
        lifecycle,
        Arc::clone(&registry),
        PoolStrategy::RoundRobin,
        true,
    ));
    let proxy = spawn_socks5(router).await;

    // 2. Warmup: aktivasi tunnel + handshake tidak boleh masuk angka.
    let warmup = run_load(proxy, 1, 8, chunk).await;
    assert_eq!(warmup, 8 * chunk, "warmup echo tidak lengkap");
    assert!(
        mock.stats().tcp_bytes_echoed.load(Ordering::Relaxed) > 0,
        "tidak ada byte yang melewati tunnel WireGuard (mock peer tidak menerima data)"
    );

    // 3. Fase ukur.
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let cpu_before = proc_cpu_seconds();
    let start = Instant::now();
    let total = run_load(proxy, connections, rounds, chunk).await;
    let elapsed = start.elapsed();
    let cpu_after = proc_cpu_seconds();
    assert_eq!(total, connections * rounds * chunk, "byte echo tidak cocok");

    // 4. Latensi (pada sesi baru, setelah beban selesai).
    let (rounds, p50_ms, p99_ms) = latency_probe(proxy, latency_rounds, latency_bytes).await;

    let secs = elapsed.as_secs_f64();
    let mbps = (total as f64 * 8.0) / (secs * 1_000_000.0);
    let cpu_wall_pct = match (cpu_before, cpu_after) {
        (Some(a), Some(b)) => {
            let cpu = b - a;
            Some(cpu / secs * 100.0)
        }
        _ => None,
    };
    println!("[throughput-e2e-wg] conns={connections} rounds={rounds} chunk={chunk} cpus={cpus}");
    println!(
        "[throughput-e2e-wg] total={total} bytes elapsed={secs:.3}s throughput={mbps:.1} Mbps"
    );
    println!(
        "[throughput-e2e-wg] mock: tcp_bytes_echoed={} tcp_syn={}",
        mock.stats().tcp_bytes_echoed.load(Ordering::Relaxed),
        mock.stats().tcp_syn_received.load(Ordering::Relaxed)
    );

    // 5. Baris mesin-terbaca untuk scripts/perf-ab.sh.
    println!("RESULT scenario=lokal_e2e_wg");
    println!("RESULT connections={connections}");
    println!("RESULT rounds={rounds}");
    println!("RESULT chunk={chunk}");
    println!("RESULT total_bytes={total}");
    println!("RESULT elapsed_s={secs:.4}");
    println!("RESULT mbps={mbps:.3}");
    println!("RESULT cpus={cpus}");
    match cpu_wall_pct {
        Some(pct) => println!("RESULT cpu_wall_pct={pct:.2}"),
        None => println!("RESULT cpu_wall_pct=n/a"),
    }
    match proc_status_kb("VmRSS") {
        Some(kb) => println!("RESULT rss_kb={kb}"),
        None => println!("RESULT rss_kb=n/a"),
    }
    match proc_status_kb("VmHWM") {
        Some(kb) => println!("RESULT rss_peak_kb={kb}"),
        None => println!("RESULT rss_peak_kb=n/a"),
    }
    println!("RESULT latency_rounds={rounds}");
    println!("RESULT p50_ms={p50_ms:.3}");
    println!("RESULT p99_ms={p99_ms:.3}");
    println!(
        "RESULT wireguard_bytes={}",
        mock.stats().tcp_bytes_echoed.load(Ordering::Relaxed)
    );
    println!("RESULT loadavg={}", loadavg());
    println!("RESULT commit={}", commit_id());

    // 6. Teardown: hentikan peer (tunnel + reactor ikut berhenti saat runtime drop).
    mock.stop().await;
}
