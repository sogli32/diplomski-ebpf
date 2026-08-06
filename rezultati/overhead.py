"""Tabela overhead-a iz sekcije 7.2, iz merenja sa instrumentacijom i bez nje.

  python3 rezultati/overhead.py
  python3 rezultati/overhead.py --scenarios baseline burst
"""

import argparse
import json
import os
import sys

RESULTS_DIR = os.path.dirname(os.path.abspath(__file__))
SCENARIOS = ["baseline", "new-peer", "burst", "payload", "ramp"]
SERVICES = ["backend", "storage", "storage-alt"]


def load(path, kind):
    if not os.path.exists(path):
        return None
    with open(path) as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("kind") == kind:
                return rec
    return None


def rel(instr, base):
    if base in (None, 0) or instr is None:
        return None
    return 100.0 * (instr - base) / base


def fmt(value, unit="", digits=1):
    if value is None:
        return "-"
    return f"{value:.{digits}f}{unit}"


def fmt_rel(value):
    if value is None:
        return "-"
    return f"{value:+.1f} %"


def services_cpu(summary):
    if summary is None:
        return None
    vals = [summary[f"{s}_cpu_med"] for s in SERVICES
            if f"{s}_cpu_med" in summary]
    return round(sum(vals), 2) if vals else None


def collect(scen, results_dir):
    cpu_i = load(os.path.join(results_dir, f"cpu-{scen}.jsonl"), "summary")
    cpu_b = load(os.path.join(results_dir, f"cpu-{scen}-noagent.jsonl"), "summary")
    run_i = load(os.path.join(results_dir, f"run-{scen}.jsonl"), "run_end")
    run_b = load(os.path.join(results_dir, f"run-{scen}-noagent.jsonl"), "run_end")
    if not (cpu_i and cpu_b and run_i and run_b):
        return None
    return {"scen": scen, "cpu_i": cpu_i, "cpu_b": cpu_b,
            "run_i": run_i, "run_b": run_b}


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results-dir", default=RESULTS_DIR)
    ap.add_argument("--scenarios", nargs="+", default=SCENARIOS)
    args = ap.parse_args()

    rows = [r for r in (collect(s, args.results_dir) for s in args.scenarios) if r]
    if not rows:
        print("nema parova cpu-<scenario>.jsonl i cpu-<scenario>-noagent.jsonl "
              "- pusti ./merenja.sh", file=sys.stderr)
        sys.exit(1)

    ncpu = rows[0]["cpu_i"].get("ncpu", 1)
    print(f"sistem sa {ncpu} jezgara, medijane po prozoru od 5 s\n")

    print("CPU sistema, u procentima ukupnog kapaciteta")
    print("%-12s%12s%12s%10s%10s" % ("scenario", "sa instr.", "bez instr.",
                                     "razlika", "sum p95"))
    for r in rows:
        i, b = r["cpu_i"]["busy_med"], r["cpu_b"]["busy_med"]
        noise = max(r["cpu_i"]["busy_p95"] - i, r["cpu_b"]["busy_p95"] - b)
        print("%-12s%12s%12s%10s%10s" % (
            r["scen"], fmt(i, " %"), fmt(b, " %"),
            f"{i - b:+.2f}", fmt(noise, "", 2)))

    print("\nCPU po procesu, u procentima jednog jezgra")
    print("%-12s%10s%14s%14s%10s" % ("scenario", "agent", "servisi sa",
                                     "servisi bez", "razlika"))
    for r in rows:
        agent = r["cpu_i"].get("agent_cpu_med")
        si, sb = services_cpu(r["cpu_i"]), services_cpu(r["cpu_b"])
        diff = f"{si - sb:+.2f}" if (si is not None and sb is not None) else "-"
        print("%-12s%10s%14s%14s%10s" % (
            r["scen"], fmt(agent, " %"), fmt(si, " %"), fmt(sb, " %"), diff))

    print("\nLatencija demo aplikacije, u milisekundama")
    print("%-12s%18s%18s%12s%12s" % ("scenario", "p95 sa / bez",
                                     "p99 sa / bez", "ovh p95", "ovh p99"))
    for r in rows:
        i, b = r["run_i"], r["run_b"]
        print("%-12s%18s%18s%12s%12s" % (
            r["scen"],
            f"{i['p95']:.2f} / {b['p95']:.2f}",
            f"{i['p99']:.2f} / {b['p99']:.2f}",
            fmt_rel(rel(i["p95"], b["p95"])),
            fmt_rel(rel(i["p99"], b["p99"]))))

    print("\nMemorija agenta, u megabajtima")
    print("%-12s%12s%12s" % ("scenario", "RSS med", "RSS max"))
    for r in rows:
        med = r["cpu_i"].get("agent_rss_kb_med")
        top = r["cpu_i"].get("agent_rss_kb_max")
        print("%-12s%12s%12s" % (
            r["scen"],
            fmt(med / 1024 if med else None, "", 1),
            fmt(top / 1024 if top else None, "", 1)))

    print("\nThroughput, postignuti zahtevi u sekundi")
    print("%-12s%12s%12s%10s" % ("scenario", "sa instr.", "bez instr.", "razlika"))
    for r in rows:
        i, b = r["run_i"]["achieved_rate"], r["run_b"]["achieved_rate"]
        print("%-12s%12s%12s%10s" % (
            r["scen"], fmt(i, "", 2), fmt(b, "", 2), fmt_rel(rel(i, b))))

    print("\nKolona 'sum p95' je razmak izmedju medijane i p95 sistemskog CPU-a")
    print("u istom merenju, dakle prirodno rasipanje. Razlika koja je manja od")
    print("nje nije razdvojena od suma.")


if __name__ == "__main__":
    main()
