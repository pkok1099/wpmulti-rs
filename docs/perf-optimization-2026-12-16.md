# Optimasi Overhead & RAM — wpmulti-rs (2026-12-16/17)

Snapshot: `wpmulti v0.2.16-beta`. Lingkup: overhead CPU/RAM per tunnel dan
per koneksi, startup, control plane, dan validasi data-path. Semua perubahan
diverifikasi dengan build, test, benchmark/RSS, soak test, dan review 13
sub-agen dengan peran berbeda.

## 0. Ringkasan akhir

| Area | Sebelum | Sesudah |
|---|---|---|
| RSS marginal per tunnel aktif (daemon, mock) | ~158 KiB | **~85 KiB** (device ~73 KiB + stack ~7 KiB + sisa) |
| RSS 100 tunnel eager (daemon) | 23.044 KiB | **15.768 KiB** |
| RSS 1000 tunnel lazy (shared listener) | ~9.7–12.4 MiB (tergantung listener) | **~10.9 MiB** (194 config: ~8.2 MiB) |
| Startup sampai listener siap/`start()` return | 199 config nyata 7.1 s; 1000 mock 7.6 s; 100 eager 35.1 s | **0.12 s / 0.41 s / 0.08 s** |
| Warm-up/probe tail | memblokir startup | berjalan background (~durasi lama) |
| `/status` 1000 tunnel (curl unix socket, 5 sampel) | median 0.749 ms | **median 0.436 ms** |
| Per koneksi streaming (relay buffers) | 2×64 KiB = 128 KiB | **2×16 KiB = 32 KiB** |
| Koneksi SUSPEND/RESUME churn | RSS melonjak **~25.6 MiB per resume** (bug GRO slab) | **stabil** (~8–10 MiB) setelah fix |
| Throughput E2E mock | 168 / 274 Mbps (1 / 4 koneksi) | 164 / 272 Mbps (dalam noise) |
| WARP nyata 50 MB | ~20–33 MB/s, 0.66–0.83 core | sama (CPU/byte dalam noise) |

## 1. Metode dan batas

Host uji: 2 vCPU, 7.5 GiB RAM, kernel 6.8 (container). `net.core.rmem_max`
tidak bisa dibaca/diubah; dari `ss -m` nilainya 208 KiB (kedua nilai SO_RCVBUF
lama dan baru ter-clamp identik sehingga perubahan kernel buffer tidak terukur
di sini). Tidak ada `perf`, heaptrack, atau Miri; atribusi memakai
`examples/memprobe.rs`, `/proc/<pid>/status` (VmRSS/VmHWM), `smaps`, dan
A/B e2e loopback (`tests/throughput_e2e_wg.rs`). Angka RSS adalah RSS proses
(termasuk mock peer pada harness), bukan daemon-only; angka WARP memakai
tunnel nyata (Cloudflare WARP, profil klon).

## 2. Perubahan yang diterapkan

### 2.1 Tahap 1–3 (memory/CPU/control plane)
- **Lazy bridge packet pool** (`src/netstack/bridge.rs`): `PacketBufPool::new_lazy(16)`
  alih-alih `new(16)` — menghapus 64 KiB pre-faulted per bridge/tunnel aktif.
- **Listener permits setelah accept** (`src/core/listener.rs`): permit global (4096),
  per-listener (4096), dan slot per-IP (256) diambil **non-blocking** (`try_acquire`)
  setelah `accept()`. Sebelumnya permit diambil sebelum `accept()` sehingga listener idle
  memarkir permit: 1000 tunnel (2000 loop) memakai separuh anggaran 4096, dan pada 5000
  tunnel mayoritas port tidak pernah `accept()`. Koneksi yang melewati budget kini
  langsung ditutup; tidak ada fd accepted-di-luar-cap.
- **Lazy secondary replay buffer** (`src/proxy/replay.rs`): buffer secondary leg
  dialokasikan hanya saat leg benar-benar tiba.
- **Peta SYN dibatasi** (`src/netstack/bridge.rs`): generation reset saat penuh (biaya
  `retain` O(n) per SYN dihapus) dan kapasitas HashMap di-shrink (tidak menahan ~200 KiB
  buckets).
- **Reused recv batch** (`src/netstack/bridge.rs`): `BridgeIpRecv` menyimpan `Vec` batch.
- **UDP socket buffers** (`src/core/lifecycle.rs`): request 1 MiB RX / 512 KiB TX (dari
  2 MiB / 1 MiB). Linux menggandakan request (clamp `rmem_max` dulu); plafon kernel turun
  6 → 3 MiB per tunnel aktif pada host tuned. **Belum terverifikasi** di host ini (clamp
  identik); risiko kehilangan burst pada throughput tinggi perlu dipantau.
- **Relay read buffer 16 KiB** (`src/proxy/mod.rs`): `RELAY_BUF_SIZE` 64 → 16 KiB.
  Dua arah = 32 KiB (bukan 128 KiB) per sesi; buffer di-zero saat alokasi (bukan lazy
  page seperti sempat diklaim). Biaya siklus read/write naik ~4× tetapi tidak terukur
  sebagai regresi pada e2e (1 koneksi median 149→152 Mbps; 4 koneksi 274→280 Mbps).
  Validasi WAN/high-BDP belum dilakukan.
- **`ById` skip retry context** (`src/proxy/{socks5,http}.rs`): selector `ById` (port
  dedicated / `<id>`) tidak mungkin re-dial ke tunnel lain, jadi `ZeroResponseRetry`
  (prefix 64 KiB + lock/copy per chunk upload) tidak dibuat. Perilaku sesi sama; metrik
  replay/debug log untuk mode dedicated tidak lagi dihitung (perubahan observabilitas).
- **DNS**: cache scope string di-pre-render dan disimpan bersama server list di satu
  `RwLock<DnsUpstreams>` (`src/netstack/dns.rs`); lookup mengambil snapshot key+server
  atomik (menghapus TOCTOU saat `set_dns_fallback`), satu alokasi key per lookup.
- **Control plane**: `/status` memakai `TunnelRegistry::aggregate_stats()` (14 total,
  satu pass tanpa `TunnelSummary`; 0.75 → 0.44 ms @1000 tunnel); `/metrics` menulis
  label ter-escape langsung ke buffer (tanpa 12×N `String`); `reload()` scan direktori
  di `spawn_blocking`; `enforce_max_active_tunnels` menghitung tanpa clone `Vec<Arc>`;
  `TunnelAggregateStats` di-reexport dari crate root.
- **Vendored gotatun** (`vendor/gotatun`, patch lengkap `docs/gotatun-fork.patch`,
  dependency path langsung di `Cargo.toml`):
  - `DeviceBuilder::unbuffered_ip_pair(true)` (default false; hanya proxy mode):
    `handle_incoming`/`handle_outgoing` menerima `IpSend`/`IpRecv` langsung via
    `DirectIpSend`/`DirectIpRecv` dengan owned mutex guard (timeout 5 s), menghapus 2 task
    + 2 channel hop per tunnel. VPN/Android tetap memakai jalur buffered.
  - **Deadlock fix**: `handle_incoming` melepas device read lock + peer mutex sebelum
    `tun_tx.send(...).await` dan sebelum loop `udp_tx.send_to(...).await` (sebelumnya
    backpressure bridge TX-full bisa wedge permanen dengan unbuffered pair).
  - **Resume recovery**: `Device::resume` membangun koneksi juga bila `suspended=false`
    tetapi `connection=None` (resume yang dibatalkan), mencegah tunnel Active tanpa
    koneksi.
  - **GRO receive slab** (`udp/socket/linux.rs`): batch receive dipisah
    `MAX_RECV_MESSAGES=16` dari batch send (`MAX_PACKET_COUNT=100`, Android tidak
    terdampak). Slab 16×256 KiB = **4 MiB virtual per koneksi device aktif** (dari 100
    slot = 25 MiB), dialokasikan zeroed dengan aman, dan **disimpan di
    `DeviceState::buffered_udp_recv_buf`** (dikembalikan task saat suspend/abort) sehingga
    suspend/resume memakai ulang slab yang sama. `MSG_TRUNC`/cmsg error men-drop datagram
    alih-alih panic. Tidak ada `BytesMut::set_len` atas memori uninitialized.
- **Startup & lifecycle** (`src/core/mod.rs`, `src/cli/commands.rs`,
  `crates/wpmulti-uniffi/src/lib.rs`):
  - Urutan: lifecycle.start → eager boots → bind listeners → spawn background
    `run_warm_up` (complement 8 tunnel staggered, probe, eager probe, lalu
    `prober.start()`). Prober tidak lagi memulai tick pertama bersamaan dengan warm-up.
  - `warm_up_done: watch::Sender<bool>` untuk `wait_for_warm_up()` yang idempoten dan aman
    untuk banyak waiter tanpa mengambil JoinHandle; `cancel_warm_up()` abort + await,
    dipanggil `stop_with_drain_timeout` dan `graceful_shutdown` CLI. `start_inner`
    membatalkan handle lama bila start diulang.
  - Android `Engine::start()` menunggu `wait_for_warm_up()` (mempertahankan kontrak lama;
    VPN tidak punya aktivasi on-demand saat TUN route miss). `attach_tun` memasang endpoint
    sebelum `set_vpn_mode(true)`.

## 3. Pengukuran kunci

| Skenario | Hasil |
|---|---|
| Startup sampai `Daemon running`/`start()` return | 199 config nyata (dedicated): **119 ms**; 1000 mock lazy (2000 dedicated listener): **413 ms**; 100 eager: **76 ms** |
| Warm-up tail | tetap berjalan background; `wait_for_warm_up()` (test/Android) menunggu selesai |
| RSS 40 tunnel found (kemarin, round 1) | 40 tunnel aktif: 16.6 MiB (dari baseline 18.6 MiB) |
| RSS 100 eager (round 2) | 16.404 → **15.768 KiB** |
| `memprobe device 100` idle | 8.728 → **7.288 KiB** (unbuffered), plus 4 MiB **virtual** GRO slab per device |
| Suspend/resume single tunnel (final) | 5 siklus: `warp=on`, state `Suspended` tiap idle, RSS 7.6→8.6 MiB (tidak ada lompatan 25 MiB/resume) |
| E2E mock bulk (round 1 vs round 2/3) | 1 koneksi median 168→164 Mbps; 4 koneksi 274→272 Mbps (noise) |
| WARP nyata 3×50 MB | 20.6–26.7 MB/s; CPU daemon 0.66–0.70 core (sebelumnya 0.71–0.83) |
| `/status` 1000 tunnel | 0.749 → 0.436 ms median (5 sampel curl unix socket, topology shared listener) |
| `/metrics` 1000 tunnel | output 692 KB; ~3.4–3.7 ms (didominasi format teks) |
| Idle 100 eager | 0.55% satu core (timer gotatun 250 ms; percobaan 1 s hanya 0.40% → dibatalkan) |

Catatan metode: klaim "throughput tidak berubah" berbasis median 3–5 rep di host
2 vCPU yang dipakai bersama (mock peer in-process ikut memakai CPU); bukan uji
non-inferiority formal. `/status` diukur lewat curl (overhead proses ikut terhitung).
Relay 16 KiB dan SO_RCVBUF belum diuji di WAN/host tuned.

## 4. Temuan soak & review 13 sub-agen

Review dilakukan paralel oleh 13 sub-agen dengan peran: security, async/concurrency,
netstack/data-path, memory/allocator, lifecycle/startup, API/compatibility, QA/test,
build/release/licensing, performance-methodology, red-team/adversarial, maintainer/code
quality, dokumentasi, dan Android/UniFFI.

Temuan utama dan tindak lanjut:

| Temuan (severity) | Status |
|---|---|
| GRO receive slab 100×256 KiB = 25 MiB zeroed per koneksi device → RSS melonjak ~25.6 MiB per suspend/resume (ditemukan saat smoke soak; 90 s → ~500 MiB) | **Fixed**: safe zeroed slab 16 slot (4 MiB VA) + reuse `RecvBufSlot` di `DeviceState`; diverifikasi churn test & soak |
| Unsafe `BytesMut::set_len` atas memori uninitialized (UB; semua reviewer) | **Fixed**: diganti `BytesMut::zeroed` + reuse slot; tidak ada unsafe baru |
| Deadlock `handle_incoming` menahan device/peer lock saat `tun_tx.send().await` dengan unbuffered pair + bridge TX-full gate | **Fixed**: lock di-drop sebelum await; `WriteToNetwork` juga collect lalu drop lock sebelum `udp_tx.send_to` |
| Warm-up handle diambil `wait_for_warm_up`, `stop()` tidak await, `graceful_shutdown` tidak batal warm-up, Android `Engine::start` mengembalikan lebih awal, race `attach_tun` | **Fixed**: watch completion, handle tetap dimiliki manager, `cancel_warm_up()` abort+await di stop/graceful, Engine.start menunggu warm-up, endpoint dipasang sebelum `vpn_mode` |
| Accepted socket menunggu permit di luar cap (global/per-IP) | **Fixed**: `try_acquire` non-blocking setelah accept; koneksi lebih ditutup |
| DNS scope/server update di dua lock (TOCTOU) | **Fixed**: satu `RwLock<DnsUpstreams>` + snapshot atomik; test baru |
| Prober immediate first tick balapan dengan warm-up probe pass | **Fixed**: `prober.start()` dipindah ke akhir `run_warm_up` |
| Resume dibatalkan meninggalkan `suspended=false` tanpa connection | **Fixed** di gotatun `Device::resume` |
| Lock TUN tanpa timeout di set_up unbuffered | **Fixed**: timeout 5 s yang mengembalikan error |
| `MAX_PACKET_COUNT` 100→16 ikut mengurangi batch send (termasuk Android) | **Fixed**: dipisah `MAX_RECV_MESSAGES=16` vs `MAX_PACKET_COUNT=100` |
| Patch gotatun stale, vendor belum di-track, `[patch]` tidak berlaku untuk external consumer, README vendor hilang, notices salah | **Fixed**: deps path langsung, patch lengkap `docs/gotatun-fork.patch`, README disalin, THIRD_PARTY_NOTICES diperbarui |
| Docs tidak akurat (startup order, `unknown`→`untested`, `wpmulti.toml.example` admin key invalid, relay lazy claim, jumlah counter) | **Fixed** (dokumentasi diperbarui) |
| `IpRecvEither::recv` boxing iterator per batch (VPN ikut kena) | **Diterima** (low; kandidat optimasi lanjutan) |
| TCP RX/TX 256+64 KiB per koneksi (tradeoff window scale), UDP ASSOCIATE ~320 KiB, smoltcp linear socket scan, router `/tunnels` polling, vendor tests/clippy tidak masuk CI | **Diterima sebagai batas/pekerjaan lanjutan** |

## 5. Validasi akhir (soak + fungsional)

### Soak 60 menit (final, 2026-12-17 01:25–02:25 CST)

Daemon: `wpmulti` release final, satu tunnel WARP nyata (`wgcf-001`, profil asli
Cloudflare WARP), dedicated SOCKS5 :10000 / HTTP :20000, shared SOCKS5 :11080 /
HTTP :11081 (pool `wgcf-001`), admin socket `/tmp/wp-soak.sock`, `idle_timeout`
10 s, `probe_interval` 600 s. Worker: `scripts/soak/soak.py` (1 request/detik ke
`https://www.cloudflare.com/cdn-cgi/trace`; tiap 60 s menguji HTTP dedicated,
shared anon/named SOCKS5, shared HTTP; tiap 5 menit download 1 MiB; tiap 10
menit siklus suspend/resume; tiap 20 menit `POST /reload`).

| Hasil | Nilai |
|---|---|
| Durasi | 3600 s (steps 3405) |
| Request loop utama | **3404/3405 berhasil** (99.97%; 1 kegagalan: Cloudflare reset) |
| HTTP dedicated (tiap 60 s) | **56/56** |
| Shared SOCKS5 anon / named / HTTP named | **56/56**, **56/56**, **56/56** |
| Download 1 MiB (tiap 5 menit) | **11/11** |
| Siklus suspend/resume | **5/5** (sebelum resume benar-benar `suspended`; setelah resume request `warp=on`; idle lagi → `suspended`) |
| Hot reload via admin | **2/2 sukses** (`{"reloaded":1,...,"status":"reloaded"}`; counter worker awalnya salah mengharapkan `"status":"ok"`, sudah diperbaiki di script) |
| RSS daemon | 8724–10180 KiB (8.5–9.9 MiB); akhir 10016 KiB (9.8 MiB), VmHWM 10024 KiB |
| fd / thread | 15–16 fd, 3 thread |
| Kesehatan | healthy 1, unhealthy 0, dead 0 sepanjang soak |
| Log WARN/ERROR | 20 WARN, 0 ERROR; semuanya `CONNECT session failed after grant: Connection reset by peer` dari origin Cloudflare |

Catatan: soak memakai **satu** profil WARP karena 40 file `.conf` yang diberikan
identik (satu kunci/privilese WireGuard); beberapa tunnel klon yang aktif/berprobe
bersamaan berkompetisi pada endpoint WARP yang sama (terlihat sebagai timeout
handshake/rate-limit saat restart berulang). Ini keterbatasan profil klon, bukan
regresi kode. Sebelum soak ini, daemon 40 profil klon juga menjalani ~45 menit
dengan 0.4% request gagal (sebelum fix review terakhir, binary berbeda); angka
di atas adalah validasi pada kode final.

### Uji fungsional tambahan (final)
- 5 siklus suspend/resume single-tunnel (idle 3 s): 5/5 `warp=on`, state
  `Suspended` setelah idle, RSS 7.6 → 8.6 MiB (tanpa lompatan 25 MiB/resume).
- **SOCKS5 UDP ASSOCIATE nyata lewat WARP** (config `wgcf-001` yang sama):
  associative request granted, DNS query via UDP relay ke `1.1.1.1:53`,
  `8.8.8.8:53`, `1.0.0.1:53` — 3/3 reply valid (`rcode=0`, 2 answer
  records). Ukuran buffer UDP tidak diubah; risiko datagram besar tetap
  seperti didokumentasikan.
- Churn 20 tunnel klon setelah fix GRO slab: RSS tetap ~10–12 MiB (sebelumnya
  melonjak ~25.6 MiB per resume hingga ~500 MiB dalam 90 s).
- Review 13 sub-agen + 6 agen verifikasi ulang read-only; semua temuan high
  yang bisa diperbaiki sudah diperbaiki dan direcheck (lihat §4).

## 6. Verifikasi otomatis (setelah edit terakhir)

| Gerbang | Hasil |
|---|---|
| `cargo fmt --check` | OK |
| `cargo clippy --locked --offline --all-targets -- -D warnings` | OK, 0 warning |
| `cargo nextest run --locked --offline --lib --bins --tests --no-fail-fast` | **633 lulus, 0 gagal, 1 skipped** |
| `cargo test --locked --offline -p wpmulti-uniffi` | **19 lulus** (4 lib + 8 engine + 7 tun_routing) |
| `cargo build --release --offline` | OK |

## 7. Reproduksi

```bash
# verifikasi
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo nextest run --locked --offline --lib --bins --tests --no-fail-fast
cargo test --locked --offline -p wpmulti-uniffi

# atribusi memori
cargo run --release --example memprobe -- bridge 1000
cargo run --release --example memprobe -- device 100
cargo run --release --example memprobe -- device_unbuffered 100
cargo run --release --example memprobe -- stack 100

# e2e throughput/RSS
cargo test --release --test throughput_e2e_wg --no-run
# jalankan binary .../throughput_e2e_wg-* --ignored --nocapture
# soak: scripts/soak/soak.py + scripts/soak/soak.toml.example (lihat §5)
```

Batas kejujuran: hasil WARP bergantung pada edge/colo dan profil klon; angka
RSS harness termasuk mock peer; `perf` tidak tersedia sehingga klaim CPU
berbasis wall-clock/ticks; perubahan TCP RX, UDP ASSOCIATE, SO_RCVBUF pada host
tuned, dan WAN latency tinggi belum divalidasi.
