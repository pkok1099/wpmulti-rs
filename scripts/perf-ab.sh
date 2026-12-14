#!/usr/bin/env bash
# A/B harness untuk klaim performa wpmulti-rs.
#
# Semua angka yang dipakai untuk menerima/menolak satu butir optimasi HARUS berasal
# dari skrip ini (atau perintah identik yang dicatat manual), bukan dari `time`
# sekali jalan. Diport dari VM perf commit 499c9da sebagai alat ukur.
#
# Mode:
#   lokal  A/B dua binary test `throughput_offline` (relay proxy lewat loopback,
#          TANPA gotatun/netstack). Metrik: Mbps, cpu/wall, RSS, p50/p99.
#   e2e    A/B dua binary test `throughput_e2e_wg` (jalur penuh: SOCKS5 -> router ->
#          lifecycle -> gotatun Device -> bridge -> smoltcp -> mock peer). Sama
#          metriknya; dijalankan dengan `--ignored`.
#   bench  A/B dua binary `performance` bench (satu binary per commit). Metrik:
#          median ns/op + ops/s per target.
#   wan    Skenario WAN: jalankan daemon release melawan 245 config WARP asli
#          (engage.cloudflareclient.com:2408), ukur throughput SOCKS5/HTTP nyata,
#          CPU/RSS daemon, dan p50/p99 request kecil. Satu atau dua binary.
#
# Contoh (A/B resmi, baseline b63d11c vs kandidat):
#   git worktree add /tmp/wpmulti-bench/base b63d11c
#   (cd /tmp/wpmulti-bench/base && CARGO_TARGET_DIR=$PWD/target \
#        CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=stable cargo build --release --locked \
#        --test throughput_offline)
#   (cd $PWD && CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=stable \
#        cargo build --release --locked --test throughput_offline)
#   scripts/perf-ab.sh --mode lokal \
#       --a-bin "$(scripts/perf-ab.sh --print-bin lokal /tmp/wpmulti-bench/base)" \
#       --b-bin "$(scripts/perf-ab.sh --print-bin lokal $PWD)" \
#       --runs 5
#
# WAN (butuh bench/wpmulti.toml + bench/confs):
#   scripts/perf-ab.sh --mode wan --a-bin <daemon-lama> --b-bin <daemon-baru> --runs 3
#   scripts/perf-ab.sh --mode wan --a-bin <daemon> --runs 3        # satu varian
#
# Aturan yang ditegakkan skrip ini:
#   - menolak jalan bila `loadavg` > 0.5 atau ada `cargo`/`rustc` aktif (mesin 2 vCPU),
#   - mencetak commit/nproc/loadavg bersama hasil, supaya angka bisa diaudit,
#   - menjalankan run berselang-seling A B A B ... lalu melaporkan median + min/max,
#   - menandai selisih < 5% sebagai "no change" (bukan kemenangan).
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(dirname "$SCRIPT_DIR")
BENCH_DIR=${WPMULTI_BENCH_DIR:-/tmp/wpmulti-bench}
MODE=""
RUNS=5
A_BIN=""
B_BIN=""
CONF_DIR="$BENCH_DIR"
SOCKS_ADDR="127.0.0.1:11080"
PAYLOAD_MB=25
LATENCY_ROUNDS=30
FORCE=0
PRINT_BIN=""
PRINT_REPO=""

die() { printf 'perf-ab: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,40p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE=${2:?}; shift 2 ;;
    --runs) RUNS=${2:?}; shift 2 ;;
    --a-bin) A_BIN=${2:?}; shift 2 ;;
    --b-bin) B_BIN=${2:?}; shift 2 ;;
    --conf-dir) CONF_DIR=${2:?}; shift 2 ;;
    --socks) SOCKS_ADDR=${2:?}; shift 2 ;;
    --mb) PAYLOAD_MB=${2:?}; shift 2 ;;
    --latency-rounds) LATENCY_ROUNDS=${2:?}; shift 2 ;;
    --print-bin) PRINT_BIN=${2:?}; PRINT_REPO=${3:?}; shift 3 ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "argumen tidak dikenal: $1 (lihat --help)" ;;
  esac
done

# `--print-bin <lokal|bench> <dir-repo>`: cari binary hasil build di direktori itu.
if [ -n "$PRINT_BIN" ]; then
  case "$PRINT_BIN" in
    lokal) pattern="throughput_offline-*" ;;
    e2e) pattern="throughput_e2e_wg-*" ;;
    bench) pattern="performance-*" ;;
    *) die "--print-bin hanya 'lokal', 'e2e', atau 'bench'" ;;
  esac
  find "$PRINT_REPO/target/release/deps" -maxdepth 1 -name "$pattern" -type f -perm -u+x 2>/dev/null |
    sort | tail -1 || true
  exit 0
fi

[ -n "$MODE" ] || die "--mode wajib (lokal|bench|wan)"
command -v python3 >/dev/null || die "python3 dibutuhkan untuk agregasi"
command -v curl >/dev/null || die "curl dibutuhkan (mode wan)"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/perf-ab.XXXXXX")
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

if [ -d "$REPO_DIR/.git" ]; then
  COMMIT=$(git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)
else
  COMMIT=${WPMULTI_COMMIT:-unknown}
fi
NPROC=$(nproc 2>/dev/null || echo "?")
LOADAVG=$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo "n/a")

guard_idle() {
  local busy=""
  if pgrep -x cargo >/dev/null 2>&1; then busy="$busy cargo"; fi
  if pgrep -x rustc >/dev/null 2>&1; then busy="$busy rustc"; fi
  if [ "$FORCE" -ne 1 ]; then
    [ -z "$busy" ] || die "ada proses build aktif:$busy — hentikan dulu (mesin hanya 2 vCPU)"
    awk -v l="$LOADAVG" 'BEGIN { if (l+0 > 0.5) exit 1 }' ||
      die "loadavg $LOADAVG > 0.5 — angka akan tercemar; ulangi saat mesin idle (atau --force)"
  fi
}

header() {
  printf 'perf-ab: mode=%s runs=%s commit=%s nproc=%s loadavg=%s\n' \
    "$MODE" "$RUNS" "$COMMIT" "$NPROC" "$LOADAVG"
  printf 'perf-ab: kebijakan: loadavg<=0.5, tidak ada cargo/rustc aktif, run berselang-seling, selisih <5%% = no change\n\n'
}

# --- lokal: jalankan binary test throughput_offline satu kali --------------------
run_lokal_once() {
  local bin=$1 out=$2
  # Konfigurasi beban dibuat identik antar varian.
  THROUGHPUT_CONNECTIONS=${THROUGHPUT_CONNECTIONS:-8} \
  THROUGHPUT_BYTES_PER_CONN=${THROUGHPUT_BYTES_PER_CONN:-8388608} \
  THROUGHPUT_CHUNK_BYTES=${THROUGHPUT_CHUNK_BYTES:-65536} \
  THROUGHPUT_LATENCY_ROUNDS=${THROUGHPUT_LATENCY_ROUNDS:-200} \
  WPMULTI_COMMIT="$COMMIT" \
    "$bin" --nocapture >"$out" 2>&1 || die "binary throughput_offline gagal: $bin (lihat $out)"
  grep -E '^RESULT ' "$out" >"$out.result" || die "tidak ada baris RESULT dari $bin"
}

# --- e2e: jalankan binary test throughput_e2e_wg (mock peer) satu kali ----------
run_e2e_once() {
  local bin=$1 out=$2
  E2E_CONNECTIONS=${E2E_CONNECTIONS:-4} \
  E2E_ROUNDS=${E2E_ROUNDS:-512} \
  E2E_CHUNK_BYTES=${E2E_CHUNK_BYTES:-4096} \
  E2E_LATENCY_ROUNDS=${E2E_LATENCY_ROUNDS:-200} \
  WPMULTI_COMMIT="$COMMIT" \
    "$bin" --ignored --nocapture >"$out" 2>&1 || die "binary throughput_e2e_wg gagal: $bin (lihat $out)"
  grep -E '^RESULT ' "$out" >"$out.result" || die "tidak ada baris RESULT dari $bin"
}

# --- bench: jalankan binary performance bench satu kali -------------------------
run_bench_once() {
  local bin=$1 out=$2
  BENCH_SAMPLES=${BENCH_SAMPLES:-5} "$bin" >"$out" 2>&1 ||
    die "binary performance bench gagal: $bin (lihat $out)"
  grep -E '^BENCH ' "$out" >"$out.result" || die "tidak ada baris BENCH dari $bin"
}

# --- wan: satu run daemon + curl -----------------------------------------------
start_daemon() {
  local bin=$1 log=$2
  "$bin" run -c "$CONF_DIR/wpmulti.toml" -d "$CONF_DIR/confs" >"$log" 2>&1 &
  DAEMON_PID=$!
  local host=${SOCKS_ADDR%:*} port=${SOCKS_ADDR##*:}
  local tries=0
  while [ "$tries" -lt 120 ]; do
    if timeout 1 bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null; then return 0; fi
    kill -0 "$DAEMON_PID" 2>/dev/null || die "daemon mati saat start (lihat $log)"
    sleep 0.5
    tries=$((tries + 1))
  done
  die "port $SOCKS_ADDR tidak terbuka dalam 60 s (lihat $log)"
}

stop_daemon() {
  if [ -n "${DAEMON_PID:-}" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
    kill "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  DAEMON_PID=""
}

proc_ticks() { awk '{print $14 + $15}' "/proc/$1/stat" 2>/dev/null || echo 0; }
proc_rss_kb() { awk '/VmRSS/{print $2}' "/proc/$1/status" 2>/dev/null || echo "n/a"; }
proc_hwm_kb() { awk '/VmHWM/{print $2}' "/proc/$1/status" 2>/dev/null || echo "n/a"; }

run_wan_once() {
  local bin=$1 tag=$2 out=$3
  DAEMON_PID=""
  start_daemon "$bin" "$out.daemon.log"
  local ticks0 rss_before rss_after hwm ticks1 t_start t_end wall cpu_s speed i
  ticks0=$(proc_ticks "$DAEMON_PID")
  rss_before=$(proc_rss_kb "$DAEMON_PID")
  local url="https://speed.cloudflare.com/__down?bytes=$((PAYLOAD_MB * 1024 * 1024))"
  : >"$out.speeds"
  : >"$out.lat"
  t_start=$(date +%s.%N)
  for i in 1 2 3; do
    speed=$(curl -sS --max-time 180 --socks5-hostname "$SOCKS_ADDR" \
      -o /dev/null -w '%{speed_download}' "$url") || die "curl (run $tag-$i) gagal"
    echo "$speed" >>"$out.speeds"
  done
  # Latensi request kecil (1 KiB) lewat proxy: p50/p99 dari time_total.
  for _ in $(seq 1 "$LATENCY_ROUNDS"); do
    curl -sS --max-time 30 --socks5-hostname "$SOCKS_ADDR" \
      -o /dev/null -w '%{time_total}\n' \
      "https://speed.cloudflare.com/__down?bytes=1024" >>"$out.lat" || true
  done
  t_end=$(date +%s.%N)
  ticks1=$(proc_ticks "$DAEMON_PID")
  rss_after=$(proc_rss_kb "$DAEMON_PID")
  hwm=$(proc_hwm_kb "$DAEMON_PID")
  wall=$(awk -v a="$t_start" -v b="$t_end" 'BEGIN { printf "%.3f", b - a }')
  cpu_s=$(awk -v a="$ticks0" -v b="$ticks1" 'BEGIN { printf "%.2f", (b - a) / 100.0 }')
  python3 - "$out.speeds" "$out.lat" "$cpu_s" "$wall" "$rss_before" "$rss_after" "$hwm" \
    >"$out.result" <<'PY'
import statistics, sys
speeds_file, lat_file, cpu_s, wall, rss_before, rss_after, hwm = sys.argv[1:8]
speeds = [float(x.strip()) for x in open(speeds_file) if x.strip()]
lat = sorted(float(x.strip()) * 1000.0 for x in open(lat_file) if x.strip())
mbps = (statistics.median(speeds) * 8.0 / 1_000_000.0) if speeds else float("nan")
cpu, wall = float(cpu_s), float(wall)
pct = (cpu / wall * 100.0) if wall > 0 else float("nan")
def pctile(p):
    return lat[round((len(lat) - 1) * p)] if lat else float("nan")
print(f"RESULT mbps={mbps:.3f}")
print(f"RESULT cpu_wall_pct={pct:.2f}")
print(f"RESULT rss_kb={rss_after}")
print(f"RESULT rss_before_kb={rss_before}")
print(f"RESULT rss_peak_kb={hwm}")
print(f"RESULT latency_rounds={len(lat)}")
print(f"RESULT p50_ms={pctile(0.50):.3f}")
print(f"RESULT p99_ms={pctile(0.99):.3f}")
print(f"RESULT elapsed_s={wall:.3f}")
PY
  stop_daemon
}

# --- jalankan A/B berselang-seling ---------------------------------------------
guard_idle
header

[ -n "$A_BIN" ] || die "--a-bin wajib"
[ -x "$A_BIN" ] || die "--a-bin bukan executable: $A_BIN"
if [ -n "$B_BIN" ]; then
  [ -x "$B_BIN" ] || die "--b-bin bukan executable: $B_BIN"
else
  B_BIN="$A_BIN"   # satu varian: hanya stabilitas yang diukur
fi

i=1
while [ "$i" -le "$RUNS" ]; do
  for tag in A B; do
    bin=$A_BIN
    [ "$tag" = "B" ] && bin=$B_BIN
    out="$WORK/$MODE-$tag-$i.txt"
    case "$MODE" in
      lokal) run_lokal_once "$bin" "$out" ;;
      e2e) run_e2e_once "$bin" "$out" ;;
      bench) run_bench_once "$bin" "$out" ;;
      wan) run_wan_once "$bin" "$tag" "$out" ;;
      *) die "--mode tidak dikenal: $MODE" ;;
    esac
    # rename, bukan copy: pola glob `{mode}-{tag}-*.result` tidak boleh
    # menangkap dua file untuk satu run.
    mv -f "$out.result" "$WORK/$MODE-$tag-$i.result"
    printf 'perf-ab: %s run %d/%d [%s] selesai\n' "$MODE" "$i" "$RUNS" "$tag"
  done
  i=$((i + 1))
done

# --- agregasi + tabel ----------------------------------------------------------
python3 - "$MODE" "$RUNS" "$COMMIT" "$NPROC" "$LOADAVG" "$WORK" "$A_BIN" "$B_BIN" <<'PY'
import glob, os, statistics, sys

mode, runs, commit, nproc, loadavg, work, a_bin, b_bin = sys.argv[1:9]
runs = int(runs)

def load(tag):
    """{key: [values]} untuk satu tag, dari file RESULT/BENCH per run."""
    data = {}
    for path in sorted(glob.glob(os.path.join(work, f"{mode}-{tag}-*.result"))):
        for line in open(path):
            parts = line.split()
            if not parts:
                continue
            if parts[0] == "BENCH":
                name = parts[1]
                for tok in parts[2:]:
                    if "=" not in tok:
                        continue
                    k, v = tok.split("=", 1)
                    if k in ("median_ns_per_op", "ops_per_s", "mb_per_s"):
                        data.setdefault(f"{name}.{k}", []).append(v)
            elif parts[0] in ("RESULT",):
                for tok in parts[1:]:
                    if "=" not in tok:
                        continue
                    k, v = tok.split("=", 1)
                    data.setdefault(k, []).append(v)
    return data

def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None

def median(vals):
    xs = [num(v) for v in vals]
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else None

a, b = load("A"), load("B")
keys = sorted(set(a) | set(b))

# Metadata konteks: bukan metrik performa, jadi tidak diberi delta/verdict.
CONTEXT = {
    "scenario", "loadavg", "commit", "cpus", "connections", "chunk",
    "bytes_per_conn", "rounds", "total_bytes", "latency_rounds", "wireguard_bytes",
    "dns_queries",
}
ctx_keys = [k for k in keys if k in CONTEXT]
metric_keys = [k for k in keys if k not in CONTEXT]

print(f"\n## A/B {mode} — commit={commit} nproc={nproc} loadavg={loadavg} runs={runs}")
print()
label_a, label_b = os.path.basename(a_bin), os.path.basename(b_bin)
if label_a == label_b:
    label_b = label_b + " (sama)"

# Peringatan yang membuat angka tidak sah, bukan sekadar catatan.
scen = set(a.get("scenario", []) + b.get("scenario", []))
if len(scen) > 1:
    print(f"PERINGATAN: skenario berbeda antar varian: {sorted(scen)}")
for key in ("loadavg", "commit"):
    va = median(a.get(key, []))
    print(f"info: {key} A={a.get(key, ['n/a'])[0] if a.get(key) else 'n/a'}"
          f" B={b.get(key, ['n/a'])[0] if b.get(key) else 'n/a'}")

print()
print(f"| metrik | A: {label_a} | B: {label_b} | delta | verdict |")
print("|---|---|---|---|---|")
for k in metric_keys:
    ma, mb = median(a.get(k, [])), median(b.get(k, []))
    if ma is None and mb is None:
        continue
    def fmt(x):
        return "n/a" if x is None else (f"{x:.3f}" if abs(x) < 1000 else f"{x:.0f}")
    if ma and mb and ma != 0:
        delta = (mb - ma) / abs(ma) * 100.0
        # Metrik yang lebih kecil lebih baik (ns/op, p99, cpu, rss).
        lower_better = any(s in k for s in ("ns_per_op", "p99", "p50", "cpu_wall", "rss", "elapsed"))
        gain = -delta if lower_better else delta
        if abs(delta) < 5.0:
            verdict = "no change (<5%)"
        elif gain > 0:
            verdict = f"+{gain:.1f}% lebih baik"
        else:
            verdict = f"{gain:.1f}% LEBIH BURUK"
        delta_s = f"{delta:+.1f}%"
    else:
        delta_s, verdict = "n/a", "n/a"
    print(f"| {k} | {fmt(ma)} | {fmt(mb)} | {delta_s} | {verdict} |")
if ctx_keys:
    print()
    print("Konteks (bukan metrik): " + ", ".join(
        f"{k}={b.get(k, a.get(k, ['n/a']))[0] if (b.get(k) or a.get(k)) else 'n/a'}"
        for k in ctx_keys))
print()
print("Catatan: selisih <5% = no change. Angka hanya sah bila loadavg<=0.5 dan tidak ada "
      "cargo/rustc aktif selama run. Skenario WAN dipengaruhi jarak ke edge Cloudflare "
      "(VM ini ~1.6 ms dari edge) — angka WAN di sini optimistis untuk pengguna nyata.")
PY
