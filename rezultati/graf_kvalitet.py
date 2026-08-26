import argparse
import json
import os
import re
import sys

RESULTS_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(RESULTS_DIR))

import graph

SCENARIOS = ["baseline", "new-peer", "burst", "payload", "ramp"]
PORTS = {9600: "backend", 9601: "storage", 9602: "storage-alt"}
BASE_NODES = ("klijent", "backend", "storage")
BASE_EDGES = (("klijent", "backend"), ("backend", "storage"))
ALT_NODE = "storage-alt"
ALT_EDGE = ("backend", "storage-alt")
WITH_ALT = {"new-peer"}

ANOMALOUS = {"new-peer", "burst", "payload"}

NODE_RE = re.compile(r'^\s*"([^"]+)"\s*\[(.*)\];\s*$')
EDGE_RE = re.compile(r'^\s*"([^"]+)"\s*->\s*"([^"]+)"\s*\[(.*)\];\s*$')
ATTR_RE = re.compile(r'(\w+)="?([^",\]]+)"?')


def parse_dot(path):
    """{cvor: alarmiran}, [{src, dst, count, alert}]"""
    nodes, edges = {}, []
    with open(path) as f:
        for line in f:
            m = EDGE_RE.match(line)
            if m:
                attrs = dict(ATTR_RE.findall(m.group(3)))
                edges.append({"src": m.group(1), "dst": m.group(2),
                              "count": int(attrs.get("label", 0)),
                              "alert": attrs.get("color") == graph.EDGE_ALERT})
                continue
            m = NODE_RE.match(line)
            if m:
                attrs = dict(ATTR_RE.findall(m.group(2)))
                nodes[m.group(1)] = attrs.get("fillcolor") == graph.ALERT_FILL
    return nodes, edges


def role(node):
    for port, name in PORTS.items():
        if node.endswith(f":{port}"):
            return name
    return "klijent" if re.search(r"/\d+$", node) else None


def load_run(path):
    if not os.path.exists(path):
        return None
    with open(path) as f:
        recs = [json.loads(line) for line in f if line.strip()]
    end = [r for r in recs if r["kind"] == "run_end"]
    start = [r for r in recs if r["kind"] == "run_start"]
    return {"phases": [r for r in recs if r["kind"] == "phase"],
            "duration": start[0]["duration"] if start else 0.0,
            "end": end[0] if end else None}


def time_at(count, phases, duration):
    marks = [(p["t_rel"], p["rate"]) for p in phases]
    if not marks:
        return None
    done = 0.0
    for (t0, rate), (t1, _) in zip(marks, marks[1:] + [(duration, 0.0)]):
        if rate <= 0:
            continue
        if done + rate * (t1 - t0) >= count:
            return t0 + (count - done) / rate
        done += rate * (t1 - t0)
    return None


def collect(scen, results_dir):
    dot = os.path.join(results_dir, f"graf-{scen}.dot")
    if not os.path.exists(dot):
        return None
    nodes, edges = parse_dot(dot)
    run = load_run(os.path.join(results_dir, f"run-{scen}.jsonl"))

    roles = {n: role(n) for n in nodes}
    seen = {}
    spurious = []
    for node, r in roles.items():
        if r is None or r in seen:
            spurious.append(node)
        else:
            seen[r] = node

    expected_nodes = set(BASE_NODES) | ({ALT_NODE} if scen in WITH_ALT else set())
    expected_edges = set(BASE_EDGES) | ({ALT_EDGE} if scen in WITH_ALT else set())

    by_pair = {}
    edge_spurious = []
    for e in edges:
        pair = (roles.get(e["src"]), roles.get(e["dst"]))
        if None in pair or pair not in expected_edges:
            edge_spurious.append(e)
        else:
            by_pair[pair] = e

    inflow = by_pair.get(("klijent", "backend"), {}).get("count", 0)
    outflow = sum(e["count"] for pair, e in by_pair.items()
                  if pair[0] == "backend")

    return {"scen": scen, "nodes": nodes, "edges": edges, "run": run,
            "roles": roles, "seen": seen, "spurious": spurious,
            "expected_nodes": expected_nodes, "expected_edges": expected_edges,
            "by_pair": by_pair, "edge_spurious": edge_spurious,
            "inflow": inflow, "outflow": outflow,
            "alerted": [n for n, on in nodes.items() if on],
            "alert_edges": [e for e in edges if e["alert"]]}


def topology(rows):
    print("Rekonstrukcija topologije, u odnosu na poznat lanac")
    print("%-12s%18s%18s%10s%10s%10s" % ("scenario", "cvorovi TP/FP/FN",
                                         "grane TP/FP/FN", "ulaz", "izlaz",
                                         "nesklad"))
    for r in rows:
        n_tp = len(set(r["seen"]) & r["expected_nodes"])
        n_fn = len(r["expected_nodes"] - set(r["seen"]))
        e_tp = len(set(r["by_pair"]) & r["expected_edges"])
        e_fn = len(r["expected_edges"] - set(r["by_pair"]))
        print("%-12s%18s%18s%10d%10d%10s" % (
            r["scen"],
            f"{n_tp} / {len(r['spurious'])} / {n_fn}",
            f"{e_tp} / {len(r['edge_spurious'])} / {e_fn}",
            r["inflow"], r["outflow"], f"{r['outflow'] - r['inflow']:+d}"))

    lost = [n for r in rows for n in r["spurious"]]
    if lost:
        print("\n  cvorovi van poznate topologije: " + ", ".join(sorted(set(lost))))
    print("\nUlaz je tezina grane klijent -> backend, izlaz zbir grana koje")
    print("izlaze iz backend-a. Backend po zahtevu otvara tacno jednu konekciju")
    print("ka storage-u, pa je nesklad razlicit od nule greska rekonstrukcije.")


def weights(rows):
    print("\nVernost tezine grane, klijent -> backend")
    print("%-12s%10s%14s%12s%24s" % ("scenario", "tezina", "ground truth",
                                     "odstupanje", "trenutak snimanja"))
    for r in rows:
        run = r["run"]
        if not run or not run["end"]:
            print("%-12s%10d%14s%12s%24s" % (r["scen"], r["inflow"], "-", "-", "-"))
            continue
        ok = run["end"]["ok"]
        if r["scen"] not in ANOMALOUS:
            diff = 100.0 * (r["inflow"] - ok) / ok if ok else 0.0
            print("%-12s%10d%14d%12s%24s" % (
                r["scen"], r["inflow"], ok, f"{diff:+.1f} %", "kraj prolaza"))
            continue
        t_cap = time_at(r["inflow"], run["phases"], run["duration"])
        t_phase = next((p["t_rel"] for p in run["phases"]
                        if p["phase"] == r["scen"]), None)
        when = "-"
        if t_cap is not None and t_phase is not None:
            when = f"{t_cap - t_phase:+.1f} s od prelaska"
        print("%-12s%10d%14s%12s%24s" % (
            r["scen"], r["inflow"],
            f"{t_cap:.1f} s" if t_cap is not None else "-", "-", when))
    print("\nU scenarijima sa anomalijom merenja.sh hvata graf u trenutku prvog")
    print("aktivnog alarma, pa se tezina prevodi u vreme preko poznatog rasporeda")
    print("stopa. Ta kolona je zato merenje kasnjenja detekcije, ne greske.")
    print("Za burst se uzima zadata stopa; postignuta je oko 2 % niza, pa je")
    print("njegov trenutak snimanja donja granica.")


def anomaly(rows):
    base = next((r for r in rows if r["scen"] == "baseline"), None)
    base_pairs = set(base["by_pair"]) if base else set()
    row = "%-12s%26s%26s%20s%10s"
    print("\nIzdvajanje anomalije u slici")
    print(row % ("scenario", "nova grana", "obojena grana", "oznacen cvor",
                 "udeo"))
    for r in rows:
        added = [f"{a} -> {b}" for a, b in sorted(set(r["by_pair"]) - base_pairs)]
        painted = []
        for e in r["alert_edges"]:
            src, dst = r["roles"].get(e["src"]), r["roles"].get(e["dst"])
            painted.append(f"{src} -> {dst}")
        marked = [r["roles"].get(n) or n for n in sorted(r["alerted"])]
        total = sum(e["count"] for e in r["edges"]) or 1
        share = sum(e["count"] for e in r["alert_edges"])
        print(row % (
            r["scen"], ", ".join(added) or "-", ", ".join(painted) or "-",
            ", ".join(marked) or "-",
            f"{100.0 * share / total:.1f} %" if r["alert_edges"] else "-"))
    print("\nAnomalija koja je promena topologije (new-peer) vidi se kao nova grana")
    print("i jedina je obojena; anomalije intenziteta i obrasca ne menjaju")
    print("topologiju, pa se u slici vide kao oznacen cvor.")


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results-dir", default=RESULTS_DIR)
    ap.add_argument("--scenarios", nargs="+", default=SCENARIOS)
    args = ap.parse_args()

    rows = [r for r in (collect(s, args.results_dir) for s in args.scenarios) if r]
    if not rows:
        print(f"nema graf-<scenario>.dot u {args.results_dir} "
              "- pusti ./merenja.sh", file=sys.stderr)
        sys.exit(1)

    print(f"kvalitet komunikacione slike, {args.results_dir}, "
          f"{len(rows)} scenarija\n")
    topology(rows)
    weights(rows)
    anomaly(rows)


if __name__ == "__main__":
    main()
