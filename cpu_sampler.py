import argparse
import json
import os
import sys
import time

TICKS = os.sysconf("SC_CLK_TCK")
PAGE_KB = os.sysconf("SC_PAGE_SIZE") // 1024
NCPU = os.cpu_count() or 1
MODES = ["user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"]
BUSY_MODES = ["user", "nice", "system", "irq", "softirq", "steal"]


def read_stat():
    with open("/proc/stat") as f:
        parts = f.readline().split()
    return [int(x) for x in parts[1:9]]


def read_proc(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            tail = f.read().rsplit(")", 1)[1].split()
        with open(f"/proc/{pid}/statm") as f:
            rss_pages = int(f.read().split()[1])
    except (OSError, IndexError, ValueError):
        return None
    return int(tail[11]) + int(tail[12]), int(tail[13]) + int(tail[14]), rss_pages * PAGE_KB


def pct(values, q):
    if not values:
        return 0.0
    s = sorted(values)
    return round(s[min(len(s) - 1, int(round(q * (len(s) - 1))))], 2)


def mean(values):
    return round(sum(values) / len(values), 2) if values else 0.0


def parse_track(items):
    out = {}
    for item in items or []:
        label, _, pid = item.partition(":")
        if pid.strip().isdigit():
            out[label] = int(pid)
    return out


def parse_args():
    p = argparse.ArgumentParser(
        description="Semplovanje sistemskog CPU-a i CPU-a po procesu")
    p.add_argument("--duration", type=float, default=120.0)
    p.add_argument("--interval", type=float, default=5.0)
    p.add_argument("--track", action="append", metavar="LABEL:PID")
    p.add_argument("--label", default="")
    p.add_argument("--out", default="cpu.jsonl")
    return p.parse_args()


def main():
    args = parse_args()
    tracked = parse_track(args.track)
    log = open(args.out, "w")

    def record(rec):
        log.write(json.dumps(rec) + "\n")
        log.flush()

    record({"kind": "start", "ts": time.time(), "label": args.label,
            "ncpu": NCPU, "interval": args.interval,
            "tracked": {k: v for k, v in tracked.items()}})

    busy = []
    modes = {m: [] for m in BUSY_MODES}
    proc_cpu = {k: [] for k in tracked}
    proc_rss = {k: [] for k in tracked}

    prev_stat = read_stat()
    prev_proc = {k: read_proc(v) for k, v in tracked.items()}
    prev_t = time.monotonic()
    start = prev_t

    while time.monotonic() - start < args.duration:
        time.sleep(max(0.0, prev_t + args.interval - time.monotonic()))
        now = time.monotonic()
        stat = read_stat()
        delta = [a - b for a, b in zip(stat, prev_stat)]
        total = sum(delta)
        if total <= 0:
            prev_stat, prev_t = stat, now
            continue

        idle_all = delta[3] + delta[4]
        sample = {"kind": "sample", "ts": time.time(),
                  "t_rel": round(now - start, 1),
                  "busy": round(100.0 * (total - idle_all) / total, 2)}
        busy.append(sample["busy"])
        for i, m in enumerate(MODES):
            if m in modes:
                v = round(100.0 * delta[i] / total, 2)
                sample[m] = v
                modes[m].append(v)

        for label, pid in tracked.items():
            cur = read_proc(pid)
            old = prev_proc.get(label)
            if cur and old:
                used = (cur[0] - old[0]) / TICKS
                core = 100.0 * used / (now - prev_t)
                sample[f"{label}_cpu"] = round(core, 2)
                sample[f"{label}_rss_kb"] = cur[2]
                proc_cpu[label].append(round(core, 2))
                proc_rss[label].append(cur[2])
            prev_proc[label] = cur

        record(sample)
        prev_stat, prev_t = stat, now

    summary = {"kind": "summary", "ts": time.time(), "label": args.label,
               "ncpu": NCPU, "samples": len(busy),
               "busy_mean": mean(busy), "busy_med": pct(busy, 0.5),
               "busy_p95": pct(busy, 0.95)}
    for m, vals in modes.items():
        summary[f"{m}_med"] = pct(vals, 0.5)
    for label in tracked:
        if proc_cpu[label]:
            summary[f"{label}_cpu_med"] = pct(proc_cpu[label], 0.5)
            summary[f"{label}_cpu_mean"] = mean(proc_cpu[label])
            summary[f"{label}_rss_kb_med"] = pct(proc_rss[label], 0.5)
            summary[f"{label}_rss_kb_max"] = max(proc_rss[label])
    record(summary)
    log.close()

    parts = [f"CPU sistema {summary['busy_med']:.1f} % ({NCPU} jezgara)"]
    for label in tracked:
        key = f"{label}_cpu_med"
        if key in summary:
            parts.append(f"{label} {summary[key]:.1f} %")
    print("  " + ", ".join(parts), file=sys.stderr)


if __name__ == "__main__":
    main()
