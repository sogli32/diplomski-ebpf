"""Offline ponavljanje detekcije nad snimljenim tragom vremenskih prozora.

  python3 rezultati/replay.py sweep              9.3 - FP/DR pri raznim pragovima
  python3 rezultati/replay.py zastita            8   - klizanje praga bez zastite
  python3 rezultati/replay.py sirina             sirina generickog observera
"""

import argparse
import gzip
import json
import os
import sys
from collections import deque

RESULTS_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(RESULTS_DIR))

import evaluacija
from detection import (AnomalyDetector, TYPE_NEW_PEER, TYPE_INTENSITY,
                       TYPE_PATTERN)
from model import ObservationWindow, ProcessInstance, Snapshot

SCENARIOS = ["baseline", "new-peer", "burst", "payload", "ramp"]
SCOPE_PORTS = {9600, 9601, 9602}
THRESHOLDS = [1.5, 2.0, 3.0, 5.0, 8.0, 12.0, 20.0, 30.0]
ALERT_TYPE = {"new_peer": TYPE_NEW_PEER, "intensity": TYPE_INTENSITY,
              "pattern": TYPE_PATTERN}
SYMBOL = {"active": "A", "acknowledged": "K", "resolved": "R", "expired": "E"}


def set_results_dir(path):
    global RESULTS_DIR
    RESULTS_DIR = os.path.abspath(path)


def trace_path(scen):
    path = os.path.join(RESULTS_DIR, f"windows-{scen}.jsonl")
    return path + ".gz" if os.path.exists(path + ".gz") else path


def run_path(scen):
    return os.path.join(RESULTS_DIR, f"run-{scen}.jsonl")


def _open(path):
    return gzip.open(path, "rt") if path.endswith(".gz") else open(path)


def windows(path):
    by_end = {}
    with _open(path) as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            by_end.setdefault(rec["end"], []).append(rec)

    out = []
    for end in sorted(by_end):
        processes = []
        for rec in by_end[end]:
            w = ObservationWindow(
                start=rec["start"], end=rec["end"],
                event_counts=rec["events"],
                bytes_sent=rec["bytes_sent"], bytes_recv=rec["bytes_recv"],
                new_peers=rec["new_peers"],
                new_peer_labels=tuple(rec["new_peer_labels"]),
            )
            p = ProcessInstance(
                tgid=rec["tgid"], start_ts=rec["start"], started_exact=False,
                comm=rec["comm"], listen_ports=set(rec["listen_ports"]),
                last_seen=rec["end"],
            )
            p.window_history = deque([w], maxlen=12)
            processes.append(p)
        out.append((end, Snapshot(total_events=0, processes_seen=len(processes),
                                  processes=processes, edges=[])))
    return out


def replay(scen, k=None, freeze=True, scope=SCOPE_PORTS):
    kw = {}
    if k is not None:
        kw = {"intensity_k": k, "pattern_k": k}
    det = AnomalyDetector(observed_ports=scope, freeze_ref=freeze, **kw)
    timeline, states, margins = [], [], {}
    for end, snap in windows(trace_path(scen)):
        det.evaluate(snap, end)
        alerts = det.stats()["all"]
        timeline.append((end, {al.type.lower() for al in alerts
                               if al.status == "active"
                               and (not scope or al.node in evaluacija.NODES)}))
        states.append((end, [(al.type, al.node, al.status) for al in alerts]))
        for al in alerts:
            if al.status == "active" and al.baseline > 0:
                ratio = al.observed / al.baseline
                margins[al.type] = max(margins.get(al.type, 0.0), ratio)
    return timeline, states, margins


def sample(timeline, start, end, W=evaluacija.W):
    out = {}
    i, current = 0, set()
    ts = int(start)
    while ts <= int(end) + W:
        while i < len(timeline) and timeline[i][0] <= ts:
            current = timeline[i][1]
            i += 1
        if current:
            out[int(ts)] = set(current)
        ts += W
    return out


def available(scenarios):
    found = [s for s in scenarios
             if os.path.exists(trace_path(s)) and os.path.exists(run_path(s))]
    if not found:
        print("nema tragova prozora u rezultati/ - pusti ./merenja.sh",
              file=sys.stderr)
        sys.exit(1)
    for s in scenarios:
        if s not in found:
            print(f"  preskacem {s}: nema windows-{s}.jsonl ili run-{s}.jsonl",
                  file=sys.stderr)
    return found


def sweep(args):
    scenarios = available(args.scenarios)
    print(f"prag se primenjuje na obe relativne heuristike "
          f"(INTENSITY i PATTERN), {len(scenarios)} scenarija\n")
    print("%6s%6s%5s%5s%5s%6s%9s%8s" % (
        "K", "anom", "TP", "FN", "FP", "TN", "DR", "FPR"))
    for k in args.thresholds:
        cache = {s: replay(s, k=k)[0] for s in scenarios}
        rows = evaluacija.evaluate([run_path(s) for s in scenarios],
                                   lambda scen, s, e: sample(cache[scen], s, e))
        r = evaluacija.report(rows, table=False)
        t = r["tot"]
        print("%6.1f%6d%5d%5d%5d%6d%9s%8.3f" % (
            k, t["TP"] + t["FN"], t["TP"], t["FN"], t["FP"], t["TN"],
            f"{r['det_scen']}/{r['anom_scen']}", r["fpr"]))

    print("\nmargina detekcije - koliko je izmerena vrednost bila iznad reference")
    print("u trenutku alarma, pri podrazumevanom pragu:\n")
    for s in scenarios:
        margins = replay(s)[2]
        if not margins:
            continue
        desc = ", ".join(f"{t.lower()} {v:.1f}x" for t, v in sorted(margins.items()))
        print(f"  {s:<12} {desc}")
    print("\nDR je na nivou scenarija, FPR na nivou prozora.")
    print("Ovde se meri sam detektor; tabela 7.3 ide preko Prometheusa i zato")
    print("ukljucuje jos do jedan scrape interval kasnjenja opservacije.")


def protection(args):
    scen = args.scenario
    if not os.path.exists(trace_path(scen)):
        print(f"nema {trace_path(scen)}", file=sys.stderr)
        sys.exit(1)
    typ = ALERT_TYPE[evaluacija.EXPECTED[scen]]

    variants = []
    for freeze in (True, False):
        _, states, _ = replay(scen, freeze=freeze)
        variants.append(states)

    counts = {}
    for states in variants:
        for _, state in states:
            for t, node, status in state:
                if t == typ and status == "active":
                    counts[node] = counts.get(node, 0) + 1
    if not counts:
        print(f"u tragu nema {typ} alarma za {scen}")
        return
    target = max(counts, key=counts.get)

    print(f"scenario {scen}, alarm {typ} nad {target}, "
          f"{len(variants[0])} prozora po 5 s")
    print("A = aktivan, R = povucen, E = istekao, . = nema alarma\n")
    for label, states in zip(("sa zastitom ", "bez zastite "), variants):
        strip = ""
        for _, state in states:
            status = next((s for t, n, s in state if t == typ and n == target), None)
            strip += SYMBOL.get(status, ".")
        print(f"{label}: {strip}")
    print("\nBez zastite se anomalne vrednosti posle REF_WINDOWS prozora ugrade "
          "u referencu\ni alarm se sam povuce iako anomalija traje.")


def breadth(args):
    scen = args.scenario
    if not os.path.exists(trace_path(scen)):
        print(f"nema {trace_path(scen)}", file=sys.stderr)
        sys.exit(1)
    _, states, _ = replay(scen, scope=None)
    by_node = {}
    for _, state in states:
        for t, node, status in state:
            if status == "active":
                by_node.setdefault(node, {}).setdefault(t, 0)
                by_node[node][t] += 1

    observed = {n for n in by_node if n in evaluacija.NODES}
    others = {n for n in by_node if n not in evaluacija.NODES}
    print(f"scenario {scen}, bez zadatog opsega posmatranja, "
          f"{len(states)} prozora\n")
    print(f"cvorova sa bar jednim aktivnim alarmom : {len(by_node)}")
    print(f"  posmatrana aplikacija                : {len(observed)}")
    print(f"  nepovezani procesi                   : {len(others)}\n")
    for node in sorted(others, key=lambda n: -sum(by_node[n].values()))[:15]:
        types = ", ".join(f"{t.lower()}x{c}" for t, c in sorted(by_node[node].items()))
        print(f"  {node:<28} {types}")
    print("\nSvi su tehnicki tacni - zato se detekcija ogranicava na "
          "EBPF_OBSERVED_PORTS.")


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results-dir", default=RESULTS_DIR,
                    help="direktorijum sa tragovima")
    sub = ap.add_subparsers(dest="mode", required=True)

    s = sub.add_parser("sweep", help="9.3 - DR i FPR pri razlicitim pragovima")
    s.add_argument("--thresholds", type=float, nargs="+", default=THRESHOLDS)
    s.add_argument("--scenarios", nargs="+", default=SCENARIOS)
    s.set_defaults(fn=sweep)

    z = sub.add_parser("zastita", help="8 - klizanje praga bez zastite reference")
    z.add_argument("--scenario", default="payload", choices=SCENARIOS)
    z.set_defaults(fn=protection)

    w = sub.add_parser("sirina", help="alarmi bez zadatog opsega posmatranja")
    w.add_argument("--scenario", default="baseline", choices=SCENARIOS)
    w.set_defaults(fn=breadth)

    args = ap.parse_args()
    set_results_dir(args.results_dir)
    args.fn(args)


if __name__ == "__main__":
    main()
