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
    clippy::print_stdout,
    clippy::too_many_lines,
    reason = "diagnostic example: probes and prints RSS attribution"
)]

//! Memory attribution probe: build N copies of one component and report RSS.
//!
//! Usage: `cargo run --release --example memprobe -- <mode> <n>`
//!
//! Modes: pool_lazy, pool_new, bridge, stack, device, device_suspended.

use std::net::IpAddr;
use std::str::FromStr;

use wpmulti::config::{IpMode, WgInterfaceConfig};
use wpmulti::netstack::bridge::{DEFAULT_CHANNEL_CAPACITY, VirtualTunBridge};
use wpmulti::netstack::dns::DnsLruCache;
use wpmulti::netstack::stack::{StackDnsConfig, VirtualNetworkStack};

fn rss_kb() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("pool_lazy");
    let n: usize = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(100);

    let before = rss_kb();
    match mode {
        "pool_lazy" => {
            let mut keep = Vec::new();
            for _ in 0..n {
                let pool = gotatun::packet::PacketBufPool::<4096>::new_lazy(4000);
                keep.push(pool);
            }
            std::hint::black_box(&keep);
            println!(
                "pool_lazy n={n} rss_before={before}kB rss_after={}kB delta={}kB",
                rss_kb(),
                rss_kb().saturating_sub(before)
            );
        }
        "pool_new" => {
            let mut keep = Vec::new();
            for _ in 0..n {
                keep.push(gotatun::packet::PacketBufPool::<4096>::new(16));
            }
            std::hint::black_box(&keep);
            println!(
                "pool_new n={n} rss_before={before}kB rss_after={}kB delta={}kB",
                rss_kb(),
                rss_kb().saturating_sub(before)
            );
        }
        "bridge" => {
            let mut keep = Vec::new();
            for _ in 0..n {
                keep.push(VirtualTunBridge::new(1420, DEFAULT_CHANNEL_CAPACITY));
            }
            std::hint::black_box(&keep);
            println!(
                "bridge n={n} rss_before={before}kB rss_after={}kB delta={}kB",
                rss_kb(),
                rss_kb().saturating_sub(before)
            );
        }
        "stack" => {
            let key = x25519_dalek::StaticSecret::from([7u8; 32]);
            let mut keep = Vec::new();
            let cache = DnsLruCache::new(2048);
            let dns = StackDnsConfig::with_shared_cache(
                "1.1.1.1:53".parse().unwrap(),
                wpmulti::config::DnsStrategy::TunnelOnly,
                std::sync::Arc::new(cache),
            );
            for _ in 0..n {
                let iface = WgInterfaceConfig {
                    private_key: key.clone(),
                    addresses: vec!["10.0.0.2/32".parse().unwrap()],
                    dns: vec![IpAddr::from_str("1.1.1.1").unwrap()],
                    listen_port: None,
                    mtu: 1420,
                };
                let (bridge, _tx, _rx) = VirtualTunBridge::new(1420, DEFAULT_CHANNEL_CAPACITY);
                let ns = VirtualNetworkStack::new_with_options(
                    &iface,
                    bridge,
                    IpMode::DualStack,
                    false,
                    &dns,
                    std::time::Duration::from_secs(10),
                )
                .expect("stack");
                keep.push(ns);
            }
            // Let the reactor tasks park.
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            println!(
                "stack n={n} rss_before={before}kB rss_after={}kB delta={}kB",
                rss_kb(),
                rss_kb().saturating_sub(before)
            );
        }
        "device" | "device_suspended" | "device_unbuffered" | "device_unbuffered_suspended" => {
            use gotatun::device::{DeviceBuilder, Peer};
            let unbuffered = mode.starts_with("device_unbuffered");
            let suspended = mode.ends_with("_suspended");
            let key = gotatun::x25519::StaticSecret::from([7u8; 32]);
            let peer_pub = gotatun::x25519::PublicKey::from([9u8; 32]);
            let mut keep = Vec::new();
            for i in 0..n {
                let (bridge, tx, rx) = VirtualTunBridge::new(1420, DEFAULT_CHANNEL_CAPACITY);
                std::hint::black_box(&bridge);
                let peer = Peer::new(peer_pub).with_endpoint(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    20000 + (i % 1000) as u16,
                )));
                let device = DeviceBuilder::new()
                    .with_default_udp()
                    .with_ip_pair(tx, rx)
                    .with_private_key(key.clone())
                    .with_peers(vec![peer])
                    .unbuffered_ip_pair(unbuffered)
                    .suspended(suspended)
                    .build()
                    .await
                    .expect("device");
                keep.push((bridge, device));
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            println!(
                "{mode} n={n} rss_before={before}kB rss_after={}kB delta={}kB",
                rss_kb(),
                rss_kb().saturating_sub(before)
            );
        }
        other => println!("unknown mode {other}"),
    }
}
