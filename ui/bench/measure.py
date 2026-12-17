#!/usr/bin/env python3
"""Measures UI apps that follow the listbench protocol. Linux only, stdlib only.

An app follows the protocol when it shows the 10,000-row history list, prints
`FIRST_FRAME_EPOCH_MS <ms>` once its first frame is on screen, reads
BENCH_MODE (idle, anim, select) and BENCH_SECS, and in anim and select
prints `FRAMES <n> ...` when it exits.

    python3 ui/bench/measure.py --app scui=ui/target/release/listbench \
        --app gpui=/path/to/gpui-list --trials 3 --out results.json

Each app may be given as name=path or name=path:ENV=value,ENV=value.

What is measured, per app and mode, over --trials runs (median and range):
- startup_ms: from just before the process starts to its first frame.
- idle (no input after the first frame, --idle-secs long, after a settle):
  rss_mb, peak_rss_mb, threads, cpu_pct (one core = 100) and wakeups_per_s
  (context switches of all threads per second).
- anim and select: cpu_ms_per_frame (process CPU time from first frame to
  exit, divided by frames), fps and peak_rss_mb.

Process CPU time counts every thread, so when the GPU is a software one
(llvmpipe, lavapipe), GPU work shows up here as CPU time. Say so when you
report numbers from such a machine.
"""

import argparse
import json
import os
import signal
import statistics
import subprocess
import sys
import threading
import time

TICK = os.sysconf("SC_CLK_TCK")


def cpu_secs(pid):
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / TICK


def status(pid):
    out = {}
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            k, _, v = line.partition(":")
            out[k] = v.strip()
    return out


def ctx_switches(pid):
    total = 0
    for tid in os.listdir(f"/proc/{pid}/task"):
        try:
            s = status(f"{pid}/task/{tid}")
        except FileNotFoundError:
            continue
        total += int(s["voluntary_ctxt_switches"]) + int(s["nonvoluntary_ctxt_switches"])
    return total


def kb_to_mb(v):
    return int(v.split()[0]) / 1024


class Run:
    """One process, with its output read on a thread."""

    def __init__(self, path, env, timeout):
        self.first = None
        self.cpu_at_first = None
        self.frames = None
        self.lines = []
        self.seen = threading.Event()
        self.timeout = timeout
        self.t0_ms = time.time() * 1000
        self.proc = subprocess.Popen(
            [path], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.proc.stdout:
            self.lines.append(line.rstrip())
            parts = line.split()
            if parts[:1] == ["FIRST_FRAME_EPOCH_MS"] and self.first is None:
                self.first = float(parts[1])
                try:
                    self.cpu_at_first = cpu_secs(self.proc.pid)
                except FileNotFoundError:
                    pass
                self.seen.set()
            elif parts[:1] == ["FRAMES"]:
                self.frames = int(parts[1])

    def wait_first(self):
        if not self.seen.wait(self.timeout):
            self.kill()
            raise RuntimeError("no first frame; output:\n" + "\n".join(self.lines[-20:]))
        return self.first - self.t0_ms

    def kill(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()


def idle_trial(path, env, settle, secs, timeout):
    env = dict(env, BENCH_MODE="idle")
    env.pop("BENCH_SECS", None)
    run = Run(path, env, timeout)
    try:
        startup = run.wait_first()
        time.sleep(settle)
        pid = run.proc.pid
        c0, w0, t0 = cpu_secs(pid), ctx_switches(pid), time.monotonic()
        time.sleep(secs)
        c1, w1, t1 = cpu_secs(pid), ctx_switches(pid), time.monotonic()
        st = status(pid)
        return {
            "startup_ms": startup,
            "rss_mb": kb_to_mb(st["VmRSS"]),
            "peak_rss_mb": kb_to_mb(st["VmHWM"]),
            "threads": int(st["Threads"]),
            "cpu_pct": 100 * (c1 - c0) / (t1 - t0),
            "wakeups_per_s": (w1 - w0) / (t1 - t0),
        }
    finally:
        run.kill()


def busy_trial(path, env, mode, secs, timeout):
    env = dict(env, BENCH_MODE=mode, BENCH_SECS=str(secs))
    run = Run(path, env, timeout)
    try:
        startup = run.wait_first()
        _, _, usage = os.wait4(run.proc.pid, 0)
        run.proc.returncode = 0
        time.sleep(0.1)  # let the reader thread see FRAMES
        if not run.frames:
            raise RuntimeError("no FRAMES line; output:\n" + "\n".join(run.lines[-20:]))
        total = usage.ru_utime + usage.ru_stime
        busy = total - (run.cpu_at_first or 0)
        return {
            "startup_ms": startup,
            "cpu_ms_per_frame": 1000 * busy / run.frames,
            "fps": run.frames / secs,
            "peak_rss_mb": usage.ru_maxrss / 1024,
        }
    finally:
        run.kill()


def summarize(trials):
    out = {}
    for key in trials[0]:
        vals = [t[key] for t in trials]
        out[key] = {"median": statistics.median(vals), "min": min(vals), "max": max(vals)}
    return out


def parse_app(spec):
    name, _, rest = spec.partition("=")
    path, _, envs = rest.partition(":")
    extra = dict(e.split("=", 1) for e in envs.split(",") if e)
    return name, path, extra


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--app", action="append", required=True, help="name=path[:ENV=v,...]")
    ap.add_argument("--trials", type=int, default=3)
    ap.add_argument("--modes", default="idle,anim,select")
    ap.add_argument("--idle-secs", type=float, default=10)
    ap.add_argument("--settle-secs", type=float, default=2)
    ap.add_argument("--busy-secs", type=float, default=5)
    ap.add_argument("--timeout", type=float, default=60)
    ap.add_argument("--out", help="write results here as JSON")
    a = ap.parse_args()

    results = {}
    for spec in a.app:
        name, path, extra = parse_app(spec)
        env = dict(os.environ, **extra)
        for mode in a.modes.split(","):
            trials = []
            for i in range(a.trials):
                if mode == "idle":
                    t = idle_trial(path, env, a.settle_secs, a.idle_secs, a.timeout)
                else:
                    t = busy_trial(path, env, mode, a.busy_secs, a.timeout)
                print(f"{name} {mode} trial {i + 1}: " + json.dumps({k: round(v, 2) for k, v in t.items()}), flush=True)
                trials.append(t)
            results.setdefault(name, {})[mode] = summarize(trials)
    report = {"trials": a.trials, "cpus": os.cpu_count(), "results": results}
    if a.out:
        with open(a.out, "w") as f:
            json.dump(report, f, indent=1)
    json.dump(report, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
