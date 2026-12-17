#!/usr/bin/env python3
"""60-minute soak: real WARP tunnel(s) via dedicated + shared listeners.

Main loop drives ONE tunnel (wgcf-001, dedicated SOCKS5 :10000) once per
second so cloned WireGuard profiles do not fight each other on the WARP
endpoint. Every 10 minutes it also runs an idle suspend/resume cycle on
wgcf-002 (:10001): request -> wait for Suspended -> request (resume) ->
wait for Suspended, verifying lazy lifecycle and memory stability.
"""
import json, os, pathlib, subprocess, time, datetime, urllib.parse

DURATION_MAIN = int(os.environ.get("SOAK_DURATION", "3600"))
ADMIN = "/tmp/wp-soak.sock"
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
DL = "https://speed.cloudflare.com/__down?bytes=1048576"
LOG = pathlib.Path("/tmp/soak-worker.log")
stats = {
    "started": datetime.datetime.now().isoformat(timespec="seconds"),
    "planned_duration_s": DURATION_MAIN,
    "requests_total": 0, "requests_ok": 0, "requests_fail": 0,
    "http_ok": 0, "http_fail": 0,
    "shared_anon_ok": 0, "shared_anon_fail": 0,
    "shared_named_ok": 0, "shared_named_fail": 0,
    "shared_http_ok": 0, "shared_http_fail": 0,
    "downloads_ok": 0, "downloads_fail": 0,
    "reloads_ok": 0, "reloads_fail": 0,
    "suspend_resume_cycles": 0, "suspend_resume_ok": 0,
    "rss_min_kb": None, "rss_max_kb": None, "rss_last_kb": None,
    "fds_min": None, "fds_max": None,
    "status_samples": [], "failures": [], "cycles": [],
}

def log(msg):
    line = f"{datetime.datetime.now().strftime('%H:%M:%S')} {msg}"
    print(line, flush=True)
    with LOG.open("a") as f:
        f.write(line + "\n")

def curl(args, timeout=30):
    try:
        p = subprocess.run(["curl", "-sS", "--max-time", str(timeout)] + args,
                           capture_output=True, text=True, timeout=timeout + 5)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"

def trace_via(proxy):
    rc, out, err = curl(["-x", proxy, TRACE], timeout=25)
    return (rc == 0 and "warp=on" in out), out if not (rc == 0 and "warp=on" in out) else ""

def admin_get(path):
    rc, out, _ = curl(["--unix-socket", ADMIN, f"http://localhost{path}"], timeout=10)
    return rc, out

def admin_post_json(path):
    rc, out, _ = curl([
        "--unix-socket", ADMIN, "-X", "POST",
        "-H", "Content-Type: application/json",
        f"http://localhost{path}",
    ], timeout=15)
    return rc, out

def tunnel_state(pid_name):
    rc, out = admin_get("/tunnels?state=active")
    try:
        active = {t["id"] for t in json.loads(out)} if rc == 0 else set()
    except Exception:
        active = set()
    rc2, out2 = admin_get("/tunnels?state=suspended")
    try:
        susp = {t["id"] for t in json.loads(out2)} if rc2 == 0 else set()
    except Exception:
        susp = set()
    if pid_name in active:
        return "active"
    if pid_name in susp:
        return "suspended"
    return "dormant"

def proc_stats(pid):
    try:
        st = pathlib.Path(f"/proc/{pid}/status").read_text()
        rss = None
        for line in st.splitlines():
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
        return rss, len(os.listdir(f"/proc/{pid}/fd"))
    except Exception:
        return None, None

def fail(kind, detail=""):
    stats["failures"].append({"t": datetime.datetime.now().isoformat(timespec="seconds"),
                              "kind": kind, "detail": str(detail)[:250]})
    if len(stats["failures"]) > 100:
        stats["failures"] = stats["failures"][-100:]

def main():
    pid = int(pathlib.Path("/tmp/soak.pid").read_text().strip())
    start = time.monotonic()
    next_tick = start
    step = 0
    log(f"soak start duration={DURATION_MAIN}s daemon_pid={pid}")
    # warm-up: one request through wgcf-001 so the first sample is meaningful.
    ok, detail = trace_via("socks5h://wgcf-001:soakpass@127.0.0.1:10000")
    log(f"warmup ok={ok} {detail[:120]}")
    while time.monotonic() - start < DURATION_MAIN:
        cycle_every = int(os.environ.get("SOAK_CYCLE_STEP", "600"))
        if step > 0 and step % cycle_every == 0:
            # Suspend/resume cycle on the single real tunnel: pause long
            # enough for idle_timeout (10s) to suspend it, verify state, then
            # request (resume) twice, verifying suspension after each request.
            cycle_ok = True
            time.sleep(13)
            state_before = tunnel_state("wgcf-001")
            if state_before != "suspended":
                cycle_ok = False
                fail("cycle-not-suspended-before", state_before)
            ok1, d1 = trace_via("socks5h://wgcf-001:soakpass@127.0.0.1:10000")
            if not ok1:
                cycle_ok = False
                fail("cycle-first-request", d1)
            time.sleep(13)
            st_susp1 = tunnel_state("wgcf-001")
            if st_susp1 != "suspended":
                cycle_ok = False
                fail("cycle-not-suspended-1", st_susp1)
            ok2, d2 = trace_via("socks5h://wgcf-001:soakpass@127.0.0.1:10000")
            if not ok2:
                cycle_ok = False
                fail("cycle-resume-request", d2)
            time.sleep(13)
            st_susp2 = tunnel_state("wgcf-001")
            if st_susp2 != "suspended":
                cycle_ok = False
                fail("cycle-not-suspended-2", st_susp2)
            stats["suspend_resume_cycles"] += 1
            if cycle_ok:
                stats["suspend_resume_ok"] += 1
            stats["cycles"].append({"t": int(time.monotonic() - start),
                                    "before": state_before, "after_first": st_susp1,
                                    "after_resume": st_susp2, "ok": cycle_ok})
            log(f"cycle ok={cycle_ok} before={state_before} susp1={st_susp1} susp2={st_susp2}")
            next_tick = time.monotonic()  # reset 1s schedule after the pause

        # 1 req/s through wgcf-001 dedicated SOCKS5 port.
        ok, detail = trace_via("socks5h://wgcf-001:soakpass@127.0.0.1:10000")
        stats["requests_total"] += 1
        if ok:
            stats["requests_ok"] += 1
        else:
            stats["requests_fail"] += 1
            fail("socks5:10000", detail)

        if step > 0 and step % 60 == 0:
            ok, detail = trace_via("http://wgcf-001:soakpass@127.0.0.1:20000")
            stats["http_ok" if ok else "http_fail"] += 1
            if not ok: fail("http:20000", detail)
            ok, detail = trace_via("socks5h://127.0.0.1:11080")
            stats["shared_anon_ok" if ok else "shared_anon_fail"] += 1
            if not ok: fail("shared-anon-socks", detail)
            ok, detail = trace_via("socks5h://wgcf-001:soakpass@127.0.0.1:11080")
            stats["shared_named_ok" if ok else "shared_named_fail"] += 1
            if not ok: fail("shared-named-socks", detail)
            ok, detail = trace_via("http://wgcf-001:soakpass@127.0.0.1:11081")
            stats["shared_http_ok" if ok else "shared_http_fail"] += 1
            if not ok: fail("shared-named-http", detail)
            rss, fds = proc_stats(pid)
            if rss is not None:
                stats["rss_last_kb"] = rss
                stats["rss_min_kb"] = rss if stats["rss_min_kb"] is None else min(stats["rss_min_kb"], rss)
                stats["rss_max_kb"] = rss if stats["rss_max_kb"] is None else max(stats["rss_max_kb"], rss)
                stats["fds_min"] = fds if stats["fds_min"] is None else min(stats["fds_min"], fds)
                stats["fds_max"] = fds if stats["fds_max"] is None else max(stats["fds_max"], fds)
            rc, out = admin_get("/status")
            if rc == 0:
                try:
                    st = json.loads(out)
                    stats["status_samples"].append({
                        "t": int(time.monotonic() - start),
                        "active": st.get("active_tunnels"), "suspended": st.get("suspended_tunnels"),
                        "dormant": st.get("dormant_tunnels"), "active_conns": st.get("active_connections"),
                        "total_conns": st.get("total_connections"), "rx": st.get("rx_bytes"),
                        "tx": st.get("tx_bytes"), "healthy": st.get("healthy_tunnels"),
                        "unhealthy": st.get("unhealthy_tunnels"), "dead": st.get("dead_tunnels"),
                    })
                except Exception as e:
                    fail("status", e)
            else:
                fail("status-http", f"rc={rc}")

        if step > 0 and step % 300 == 0:
            try:
                p = subprocess.run(["curl", "-s", "--max-time", "40", "-o", "/dev/null",
                                    "-w", "%{size_download}", "-x",
                                    "socks5h://wgcf-001:soakpass@127.0.0.1:10000", DL],
                                   capture_output=True, text=True, timeout=45)
                ok = p.returncode == 0 and p.stdout.strip() == "1048576"
            except Exception:
                ok = False
            stats["downloads_ok" if ok else "downloads_fail"] += 1
            if not ok: fail("download:10000", "failed")

        if step > 0 and step % 1200 == 0:
            rc, out = admin_post_json("/reload")
            ok = rc == 0 and '"status":"reloaded"' in out
            stats["reloads_ok" if ok else "reloads_fail"] += 1
            log(f"reload rc={rc} out={out[:160]}")

        step += 1
        next_tick += 1
        delay = next_tick - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        elif delay < -5:
            next_tick = time.monotonic()
    stats["ended"] = datetime.datetime.now().isoformat(timespec="seconds")
    stats["steps"] = step
    stats["elapsed_s"] = int(time.monotonic() - start)
    pathlib.Path("/tmp/soak-summary.json").write_text(json.dumps(stats, indent=1))
    log(f"soak end steps={step} req_ok={stats['requests_ok']} req_fail={stats['requests_fail']} "
        f"rss={stats['rss_min_kb']}..{stats['rss_max_kb']}kB cycles={stats['suspend_resume_ok']}/{stats['suspend_resume_cycles']}")

if __name__ == "__main__":
    main()
