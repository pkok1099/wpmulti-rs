//! Performance benchmarks for the wpmulti hot paths.
//!
//! ## Cara pakai
//!
//! ```sh
//! cargo bench                       # semua target, 5 sampel
//! BENCH_SAMPLES=7 cargo bench       # median dari 7 sampel
//! BENCH_SCALE=4 cargo bench         # 4x iterasi (target berat)
//! ```
//!
//! Setiap target mencetak satu baris mesin-terbaca
//! `BENCH <name> median_ns_per_op=... ops_per_s=... mb_per_s=... samples=... iters=...`
//! lalu tabel ringkasan di akhir. Skrip A/B (`scripts/perf-ab.sh`) mem-parse baris itu.
//!
//! ## Metodologi (kenapa begini)
//!
//! - **Warmup** sebelum pengukuran: iterasi pertama menanggung page-fault, cache
//!   yang belum hangat, dan alokasi pertama, yang tidak mewakili steady state.
//! - **Median beberapa sampel**, bukan satu angka: mesin 2 vCPU dipakai bersama,
//!   jadi satu sampel bisa tersentuh jitter. min/max ikut dicetak supaya sebaran
//!   terlihat; A/B hanya sah kalau median berbeda > 5% dan sebaran tidak tumpang
//!   tindih.
//! - **`std::hint::black_box`** pada input dan output: tanpa itu LLVM boleh
//!   mengoptimasi seluruh loop jadi nol.
//! - **Tidak ada `format!`, `Instant::now()`, atau I/O di dalam loop terukur**:
//!   keduanya akan mengukur dirinya sendiri, bukan kode yang dituju. Semua string
//!   input disiapkan sebelum loop.
//! - `nproc`/`loadavg` dicetak di awal: angka yang diambil saat mesin sibuk
//!   (`loadavg > 0.5`) tidak sah untuk A/B (lihat `docs/perf-plan.md` §8).
//!
//! ## Batas yang diketahui
//!
//! - `copy_limited_idle`/`forward_chunked_body` (`src/proxy/http.rs`) dan
//!   `PerIpConnTracker` (`src/core/listener.rs`) `pub(crate)`, jadi tidak bisa
//!   dipanggil dari bench; dampaknya diukur lewat harness throughput (jalur
//!   listener), bukan di sini.
//! - Bukti "scan liveness O(n) di jalur poll" (T2/N1) butuh koneksi TCP
//!   established dengan peer; bench ini mengukur bagian yang bisa dipanggil tanpa
//!   peer — indeks socket + alokasi port ephemeral lewat `udp_bind` (target
//!   `stack_udp_bind_idle_*`, termasuk `_4094` = kasus terburuk tepat di bawah
//!   `MAX_ACTIVE_SOCKETS`). `stack_connect_churn` (ns per `tcp_connect`+drop)
//!   **tidak bisa** diukur di sini: `tcp_connect` menunggu handshake sampai
//!   `connect_timeout`, jadi angka ns/connect akan didominasi timer, bukan indeks.
//!   Churn connect penuh diukur di harness e2e dengan mock peer.
//! - `ip_tracker` (C6) juga `pub(crate)`; biaya acquire/release ada di jalur
//!   accept dan diukur di harness throughput, bukan di bench mikro.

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
    clippy::print_stdout,
    reason = "bench code: measurement harnesses need looser lints"
)]
#![warn(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::collections::HashMap;
use std::hint::black_box;
use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, Instant};

use etherparse::PacketBuilder;
use gotatun::packet::PacketBufPool;
use gotatun::tun::{IpRecv, IpSend};
use smoltcp::phy::{Device, RxToken, TxToken};
use tokio::io::AsyncReadExt;
use x25519_dalek::{PublicKey, StaticSecret};

use wpmulti::config::{LifecycleMode, MainConfig, PoolStrategy, TunnelConfig, WgInterfaceConfig};
use wpmulti::config::{TuiSortField, WgPeerConfig};
use wpmulti::core::lifecycle::LifecycleController;
use wpmulti::core::registry::{TunnelEntry, TunnelRegistry};
use wpmulti::core::router::MultiTenantRouter;
use wpmulti::netstack::bridge::{DEFAULT_MTU, VirtualTunBridge};
use wpmulti::netstack::dns::{DnsLruCache, QueryType, build_query};
use wpmulti::netstack::stack::VirtualNetworkStack;
use wpmulti::proxy::http::read_http_request_headers_buffered;
use wpmulti::proxy::{PoolKeyword, TunnelRouter, TunnelSelector};
use wpmulti::tui::TuiTab;
use wpmulti::tui::ui::draw_dashboard;
use wpmulti::{TuiApp, TuiDataSource, TunnelManager, generate_prometheus_metrics};

// ---------------------------------------------------------------------------
// Harness: warmup + N sampel + median + baris mesin-terbaca
// ---------------------------------------------------------------------------

/// Satu baris hasil bench.
struct Row {
    name: &'static str,
    iters: u64,
    median_ns: f64,
    min_ns: f64,
    max_ns: f64,
    bytes_per_op: u64,
}

impl Row {
    fn ops_per_s(&self) -> f64 {
        if self.median_ns <= 0.0 {
            return f64::INFINITY;
        }
        1_000_000_000.0 / self.median_ns
    }

    fn mb_per_s(&self) -> Option<f64> {
        (self.bytes_per_op > 0 && self.median_ns > 0.0).then(|| {
            (self.bytes_per_op as f64) / (self.median_ns / 1_000_000_000.0) / (1024.0 * 1024.0)
        })
    }
}

/// Env knob positif; nilai 0/non-angka jatuh ke `default`.
fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

fn samples() -> usize {
    env_u64("BENCH_SAMPLES", 5) as usize
}

/// Iterasi per sampel untuk target ini (dikali `BENCH_SCALE`).
fn iters_for(base: u64) -> u64 {
    base.saturating_mul(env_u64("BENCH_SCALE", 1))
}

fn ns_per_op(elapsed: Duration, iters: u64) -> f64 {
    elapsed.as_secs_f64() * 1e9 / iters as f64
}

/// Susun `Row` dari waktu per-sampel (ns/op); `per_op` diurutkan di sini.
fn row_from(name: &'static str, iters: u64, bytes_per_op: u64, per_op: &mut [f64]) -> Row {
    per_op.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median_ns = match per_op.len() {
        0 => f64::NAN,
        1 => per_op[0],
        n if n % 2 == 1 => per_op[n / 2],
        n => (per_op[n / 2 - 1] + per_op[n / 2]) / 2.0,
    };
    Row {
        name,
        iters,
        median_ns,
        min_ns: per_op.first().copied().unwrap_or(f64::NAN),
        max_ns: per_op.last().copied().unwrap_or(f64::NAN),
        bytes_per_op,
    }
}

/// Ukur `op` sinkron: warmup 1 sampel + `samples()` sampel.
fn measure(name: &'static str, iters: u64, bytes_per_op: u64, mut op: impl FnMut()) -> Row {
    let sample_count = samples();
    for _ in 0..iters {
        op();
    }
    let mut per_op = Vec::with_capacity(sample_count);
    for _ in 0..sample_count {
        let start = Instant::now();
        for _ in 0..iters {
            op();
        }
        per_op.push(ns_per_op(start.elapsed(), iters));
    }
    row_from(name, iters, bytes_per_op, &mut per_op)
}

fn print_row(row: &Row) {
    let mb = row
        .mb_per_s()
        .map_or("n/a".to_string(), |v| format!("{v:.2}"));
    println!(
        "BENCH {} median_ns_per_op={:.1} ops_per_s={:.0} mb_per_s={} samples={} iters={} min_ns={:.1} max_ns={:.1}",
        row.name,
        row.median_ns,
        row.ops_per_s(),
        mb,
        samples(),
        row.iters,
        row.min_ns,
        row.max_ns
    );
}

fn print_summary(rows: &[Row]) {
    println!("\n===============================================================================");
    println!("                            BENCHMARK SUMMARY                                   ");
    println!("===============================================================================");
    println!(
        "| {:<30} | {:>10} | {:>15} | {:>12} |",
        "Target", "iterasi", "median ns/op", "ops/s"
    );
    println!("|{:-<32}|{:-<12}|{:-<17}|{:-<14}|", "", "", "", "");
    for row in rows {
        println!(
            "| {:<30} | {:>10} | {:>15.1} | {:>12.0} |",
            row.name,
            row.iters,
            row.median_ns,
            row.ops_per_s()
        );
    }
    println!("===============================================================================");
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn wg_iface_config() -> WgInterfaceConfig {
    WgInterfaceConfig {
        private_key: StaticSecret::from([7u8; 32]),
        addresses: vec!["172.16.0.2/32".parse().unwrap()],
        dns: vec!["1.1.1.1".parse().unwrap()],
        listen_port: None,
        mtu: 1420,
    }
}

fn make_bench_tunnel_config(id: &str) -> TunnelConfig {
    let peer = WgPeerConfig {
        public_key: PublicKey::from([8u8; 32]),
        endpoint: "127.0.0.1:51820".to_string(),
        allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
        preshared_key: None,
        persistent_keepalive: None,
    };
    TunnelConfig {
        id: id.to_string(),
        interface: wg_iface_config(),
        peers: vec![peer],
    }
}

/// Baseline 1-byte read loop untuk pembanding parser header HTTP.
async fn baseline_read_http_headers<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> std::io::Result<(String, String, String, HashMap<String, String>)> {
    let mut buf = Vec::with_capacity(512);
    let mut single = [0u8; 1];
    loop {
        let n = reader.read(&mut single).await?;
        if n == 0 {
            break;
        }
        buf.push(single[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let uri = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Ok((method, uri, version, headers))
}

fn make_http_request() -> Vec<u8> {
    b"GET http://example.com/api/v1/resource HTTP/1.1\r\n\
      Host: example.com\r\n\
      User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\
      Accept: application/json, text/plain, */*\r\n\
      Accept-Encoding: gzip, deflate, br\r\n\
      Authorization: Basic dXNlcjpwYXNz\r\n\
      Proxy-Connection: keep-alive\r\n\r\n"
        .to_vec()
}

/// Satu config WARP-like seperti beban 245 tunnel.
const WGCF_CONF: &str = "[Interface]\n\
PrivateKey = AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=\n\
Address = 172.16.0.2/32\n\
Address = 2606:4700:110:8524:5b27:35a3:e0e7:4816/128\n\
DNS = 1.1.1.1, 1.0.0.1\n\
MTU = 1280\n\
\n\
[Peer]\n\
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\n\
AllowedIPs = 0.0.0.0/0\n\
AllowedIPs = ::/0\n\
Endpoint = engage.cloudflareclient.com:2408\n\
PersistentKeepalive = 25\n";

/// 245 tunnel di manager: dipakai target status/metrics/TUI.
fn make_manager_245() -> TunnelManager {
    let tunnels: Vec<TunnelConfig> = (1..=245)
        .map(|i| make_bench_tunnel_config(&format!("wgcf-{i:03}")))
        .collect();
    TunnelManager::new(MainConfig::default(), tunnels).expect("manager dengan 245 tunnel")
}

// ---------------------------------------------------------------------------
// Target benchmark
// ---------------------------------------------------------------------------

/// Bridge: (a) smoltcp TX -> WireGuard RX, (b) WireGuard TX -> smoltcp RX.
async fn bench_bridge(sample_count: usize) -> Vec<Row> {
    let packet_count = iters_for(20_000);
    let builder = PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64).udp(1234, 5678);
    let mut raw_packet = Vec::new();
    builder
        .write(&mut raw_packet, b"BENCHMARK_PAYLOAD_DATA")
        .unwrap();
    let packet_size = raw_packet.len() as u64;
    let (mut bridge, mut bridge_tx, mut bridge_rx) = VirtualTunBridge::new(DEFAULT_MTU, 1024);
    let mut pool = PacketBufPool::<4096>::new(64);
    // Timestamp tetap: `Device::{receive,transmit}` mengabaikannya, dan clock
    // read di dalam loop akan mengukur jam, bukan bridge.
    let ts = smoltcp::time::Instant::from_millis(0);

    let mut per_op = Vec::with_capacity(sample_count);
    for sample in 0..=sample_count {
        let start = Instant::now();
        for _ in 0..packet_count {
            let token = bridge.transmit(ts).expect("tx token");
            token.consume(raw_packet.len(), |buf| {
                buf.copy_from_slice(black_box(&raw_packet));
            });
            // Batch drain seperti reactor: `IpRecv::recv` mengembalikan iterator.
            black_box(bridge_rx.recv(&mut pool).await.expect("rx batch").count());
        }
        if sample > 0 {
            per_op.push(ns_per_op(start.elapsed(), packet_count));
        }
    }

    let mut per_op_rx = Vec::with_capacity(sample_count);
    for sample in 0..=sample_count {
        let start = Instant::now();
        for _ in 0..packet_count {
            let mut pkt = pool.get();
            pkt.truncate(raw_packet.len());
            pkt.copy_from_slice(black_box(&raw_packet));
            let ip_pkt = pkt.try_into_ip().expect("valid ip packet");
            bridge_tx.send(ip_pkt).await.expect("bridge ip send");
            let (rx_token, _tx) = bridge.receive(ts).expect("rx token");
            rx_token.consume(|buf| {
                black_box(buf.len());
            });
        }
        if sample > 0 {
            per_op_rx.push(ns_per_op(start.elapsed(), packet_count));
        }
    }

    // Token TX murni: acquire token + `consume` 64 byte, tanpa menunggu channel.
    // Ini biaya per paket yang dibayar reactor pada jalur keluar; token RX
    // (yang butuh satu paket benar-benar terantre di channel masuk) diukur
    // `bridge_wg_to_smoltcp` di atas.
    let mut per_op_tok = Vec::with_capacity(sample_count);
    let small = 64usize;
    for sample in 0..=sample_count {
        let start = Instant::now();
        for i in 0..packet_count {
            let tx = bridge.transmit(ts).expect("tx token");
            tx.consume(small, |buf| {
                black_box(buf.len());
            });
            // Jaga channel TX tetap lapang: drain tiap 16 token.
            if i % 16 == 0 {
                black_box(bridge_rx.recv(&mut pool).await.expect("rx batch").count());
            }
        }
        if sample > 0 {
            per_op_tok.push(ns_per_op(start.elapsed(), packet_count));
        }
    }

    vec![
        row_from(
            "bridge_smoltcp_to_wg",
            packet_count,
            packet_size,
            &mut per_op,
        ),
        row_from(
            "bridge_wg_to_smoltcp",
            packet_count,
            packet_size,
            &mut per_op_rx,
        ),
        row_from(
            "bridge_tx_token",
            packet_count,
            small as u64,
            &mut per_op_tok,
        ),
    ]
}

/// HTTP header parsing: chunked-buffered vs baseline 1-byte read.
async fn bench_http_headers(sample_count: usize) -> Vec<Row> {
    let http_req = make_http_request();
    let iterations = iters_for(5_000);
    let bytes = http_req.len() as u64;

    let mut baseline = Vec::with_capacity(sample_count);
    for sample in 0..=sample_count {
        let start = Instant::now();
        for _ in 0..iterations {
            let mut cursor = Cursor::new(black_box(&http_req));
            black_box(baseline_read_http_headers(&mut cursor).await.unwrap());
        }
        if sample > 0 {
            baseline.push(ns_per_op(start.elapsed(), iterations));
        }
    }

    let mut chunked = Vec::with_capacity(sample_count);
    for sample in 0..=sample_count {
        let start = Instant::now();
        for _ in 0..iterations {
            let mut cursor = Cursor::new(black_box(&http_req));
            black_box(
                read_http_request_headers_buffered(&mut cursor)
                    .await
                    .unwrap(),
            );
        }
        if sample > 0 {
            chunked.push(ns_per_op(start.elapsed(), iterations));
        }
    }

    vec![
        row_from(
            "http_headers_baseline_1byte",
            iterations,
            bytes,
            &mut baseline,
        ),
        row_from("http_headers_chunked_1k", iterations, bytes, &mut chunked),
    ]
}

/// Router: pemilihan tunnel di pool 245 (jalur P2C default RoundRobin).
async fn bench_router(sample_count: usize) -> Vec<Row> {
    let registry = Arc::new(TunnelRegistry::new());
    for i in 1..=245 {
        let tid = format!("wgcf-{i:03}");
        let entry = TunnelEntry::new(&tid, make_bench_tunnel_config(&tid), LifecycleMode::Lazy);
        registry.register(entry).unwrap();
    }
    let lifecycle = LifecycleController::new(
        Arc::clone(&registry),
        Duration::from_secs(60),
        Duration::from_secs(1),
    );
    let router = MultiTenantRouter::new(
        Arc::clone(&lifecycle),
        Arc::clone(&registry),
        PoolStrategy::RoundRobin,
        true,
    );
    let selector = TunnelSelector::ByKeyword(PoolKeyword::RoundRobin);
    let selections = iters_for(20_000);
    let mut per_op = Vec::with_capacity(sample_count);
    for sample in 0..=sample_count {
        let start = Instant::now();
        for _ in 0..selections {
            black_box(router.select_tunnel(&selector, None).await.unwrap());
        }
        if sample > 0 {
            per_op.push(ns_per_op(start.elapsed(), selections));
        }
    }
    vec![row_from(
        "router_select_p2c_245",
        selections,
        0,
        &mut per_op,
    )]
}

/// DNS: cache hit (normalisasi key + update LRU) dan encoding wire query.
fn bench_dns() -> Vec<Row> {
    let cache = DnsLruCache::new(4096);
    let domains: Vec<String> = (0..100)
        .map(|i| format!("host-{i}.internal.example.org"))
        .collect();
    for domain in &domains {
        cache.insert(domain, vec!["93.184.216.34".parse().unwrap()], 300);
    }
    let mut idx = 0usize;
    let hit = measure("dns_cache_hit", iters_for(50_000), 0, || {
        let key = &domains[idx % domains.len()];
        idx += 1;
        let _ = black_box(cache.get(black_box(key)));
    });

    // Miss: domain yang tidak pernah di-insert (panjang sama, <= 96 byte).
    let miss_domains: Vec<String> = (0..100)
        .map(|i| format!("absent-{i}.internal.example.org"))
        .collect();
    let mut idx = 0usize;
    let miss = measure("dns_cache_miss", iters_for(20_000), 0, || {
        let key = &miss_domains[idx % miss_domains.len()];
        idx += 1;
        let _ = black_box(cache.get(black_box(key)));
    });

    let enc_domains: Vec<String> = (0..500)
        .map(|i| format!("test-{i}.domain.example.com"))
        .collect();
    let mut idx = 0usize;
    let enc = measure("dns_query_encode", iters_for(20_000), 0, || {
        let key = &enc_domains[idx % enc_domains.len()];
        idx += 1;
        let _ = black_box(build_query(black_box(key), QueryType::A, 0x1234).expect("enc"));
    });
    vec![hit, miss, enc]
}

/// `udp_bind` saat `SocketSet` sudah berisi N socket: biaya indeks socket +
/// alokasi port ephemeral (`stack.rs::alloc_free_ephemeral_port`).
async fn bench_stack_bind_scaling(sample_count: usize) -> Vec<Row> {
    let mut rows = Vec::new();
    for idle in [0usize, 64, 256, 1024, 2048, 4094] {
        let (bridge, _ip_send, _ip_recv) = VirtualTunBridge::new(DEFAULT_MTU, 64);
        let stack =
            VirtualNetworkStack::new(&wg_iface_config(), bridge).expect("virtual network stack");
        let mut keep = Vec::with_capacity(idle);
        for _ in 0..idle {
            keep.push(
                stack
                    .udp_bind_with_size(0, 4096, 4096, 4)
                    .expect("idle udp socket"),
            );
        }
        let name: &'static str = match idle {
            0 => "stack_udp_bind_idle_0",
            64 => "stack_udp_bind_idle_64",
            256 => "stack_udp_bind_idle_256",
            1024 => "stack_udp_bind_idle_1024",
            2048 => "stack_udp_bind_idle_2048",
            _ => "stack_udp_bind_idle_4094",
        };
        let iters = iters_for(500);
        let mut per_op = Vec::with_capacity(sample_count);
        for sample in 0..=sample_count {
            let start = Instant::now();
            for _ in 0..iters {
                let socket = stack
                    .udp_bind_with_size(black_box(0), 4096, 4096, 4)
                    .expect("udp bind");
                black_box(socket.local_port());
                drop(socket);
            }
            if sample > 0 {
                per_op.push(ns_per_op(start.elapsed(), iters));
            }
        }
        rows.push(row_from(name, iters, 0, &mut per_op));
        drop(keep);
        stack.close().await;
    }
    rows
}

/// Snapshot status (`get_tunnel_stats`) dan scrape `/metrics`, 245 tunnel.
fn bench_status_metrics() -> Vec<Row> {
    let manager = make_manager_245();
    let status = measure("status_snapshot_245", iters_for(2_000), 0, || {
        black_box(manager.get_tunnel_stats());
    });
    let metrics = measure("metrics_scrape_245", iters_for(1_000), 0, || {
        black_box(generate_prometheus_metrics(&manager));
    });
    vec![status, metrics]
}

/// TUI: satu frame penuh dengan 245 tunnel, dan tab log 1000 baris.
fn bench_tui() -> Vec<Row> {
    let manager = make_manager_245();
    let mut app = TuiApp::new(
        TuiDataSource {
            admin_url: String::new(),
        },
        TuiSortField::Id,
    );
    app.set_tunnels(manager.get_tunnel_stats());
    let backend = ratatui::backend::TestBackend::new(200, 50);
    let mut terminal = ratatui::Terminal::new(backend).expect("test terminal");
    let overview = measure("tui_frame_245", iters_for(200), 0, || {
        terminal
            .draw(|frame| draw_dashboard(frame, &mut app))
            .expect("draw frame");
        black_box(terminal.backend().buffer());
    });

    app.set_tab(TuiTab::Logs);
    app.remote_logs = (0..1000)
        .map(|i| {
            format!(
                "2026-12-14T06:00:{:02}Z INFO tunnel wgcf-{:03} {i} sample log line",
                i % 60,
                i % 245
            )
        })
        .collect();
    let logs = measure("tui_frame_logs_1000", iters_for(200), 0, || {
        terminal
            .draw(|frame| draw_dashboard(frame, &mut app))
            .expect("draw frame");
        black_box(terminal.backend().buffer());
    });
    vec![overview, logs]
}

/// Parsing `.conf` (bentuk file WARP: 2 Address, 2 AllowedIPs, endpoint).
fn bench_wg_conf() -> Vec<Row> {
    vec![measure("wg_conf_parse", iters_for(5_000), 0, || {
        black_box(wpmulti::config::parse_wg_conf(black_box(WGCF_CONF)).unwrap());
    })]
}

#[tokio::main]
async fn main() {
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let loadavg = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    println!("===============================================================================");
    println!("                       WPMULTI PERFORMANCE BENCHMARKS");
    println!("===============================================================================");
    println!(
        "nproc={cpus} samples={} warmup=1 loadavg={}",
        samples(),
        loadavg.trim()
    );
    println!("Jika loadavg > 0.5, angka tidak sah untuk A/B (docs/perf-plan.md §8).\n");

    let sample_count = samples();
    let mut rows = Vec::new();
    rows.extend(bench_bridge(sample_count).await);
    rows.extend(bench_http_headers(sample_count).await);
    rows.extend(bench_router(sample_count).await);
    rows.extend(bench_dns());
    rows.extend(bench_stack_bind_scaling(sample_count).await);
    rows.extend(bench_status_metrics());
    rows.extend(bench_tui());
    rows.extend(bench_wg_conf());

    println!();
    for row in &rows {
        print_row(row);
    }
    print_summary(&rows);
}
