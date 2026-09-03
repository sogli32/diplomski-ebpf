

import argparse
import gzip
import json
import os
import sys

RESULTS_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(RESULTS_DIR))

from detection import INTENSITY_K, ST_ACTIVE, TYPE_INTENSITY, AnomalyDetector, median
from replay import SCOPE_PORTS, windows
SERIES = ["s1", "s2", "s3"]
SCENARIOS = ["baseline", "new-peer", "burst", "payload", "ramp"]

W, H = 720, 340
PAD_L, PAD_R, PAD_T, PAD_B = 62, 18, 28, 46

INK = "#2C2C2A"
GRID = "#DEDCD4"
AXIS = "#5F5E5A"
GREEN = "#0F6E56"
RED = "#A32D2D"
GRAY = "#888780"


def load(path):
    if not os.path.exists(path):
        return []
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt") as f:
        return [json.loads(l) for l in f if l.strip()]


def trace_path(results_dir, scen):
    p = os.path.join(results_dir, f"windows-{scen}.jsonl")
    return p + ".gz" if os.path.exists(p + ".gz") else p


def nice_ticks(lo, hi, count=5):
    span = hi - lo or 1.0
    raw = span / count
    mag = 10 ** int(f"{raw:e}".split("e")[1])
    step = min((m * mag for m in (1, 2, 2.5, 5, 10) if m * mag >= raw), default=mag)
    start = step * int(lo / step)
    out = []
    v = start
    while v <= hi + step / 2:
        if v >= lo - step / 2:
            out.append(round(v, 10))
        v += step
    return out


class Chart:
    def __init__(self, xlo, xhi, ylo, yhi, xlabel, ylabel):
        self.xlo, self.xhi, self.ylo, self.yhi = xlo, xhi, ylo, yhi
        self.parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
            f'viewBox="0 0 {W} {H}" font-family="Helvetica, Arial, sans-serif">',
            f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>',
        ]
        self.xlabel, self.ylabel = xlabel, ylabel

    def px(self, x):
        f = (x - self.xlo) / (self.xhi - self.xlo or 1)
        return PAD_L + f * (W - PAD_L - PAD_R)

    def py(self, y):
        f = (y - self.ylo) / (self.yhi - self.ylo or 1)
        return H - PAD_B - f * (H - PAD_T - PAD_B)

    def text(self, x, y, s, size=11, anchor="middle", fill=INK, weight="normal"):
        self.parts.append(
            f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" text-anchor="{anchor}" '
            f'fill="{fill}" font-weight="{weight}">{s}</text>')

    def axes(self, xticks, yticks, xfmt=str, yfmt=str):
        # Zaokruzen korak ume da prebaci gornju granicu, pa bi oznaka pala van okvira.
        xticks = [v for v in xticks if self.xlo <= v <= self.xhi]
        yticks = [v for v in yticks if self.ylo <= v <= self.yhi]
        for v in yticks:
            y = self.py(v)
            self.parts.append(f'<line x1="{PAD_L}" y1="{y:.1f}" x2="{W - PAD_R}" '
                              f'y2="{y:.1f}" stroke="{GRID}" stroke-width="1"/>')
            self.text(PAD_L - 8, y + 3.5, yfmt(v), anchor="end", fill=AXIS)
        for v in xticks:
            x = self.px(v)
            self.text(x, H - PAD_B + 16, xfmt(v), fill=AXIS)
        self.parts.append(f'<line x1="{PAD_L}" y1="{H - PAD_B}" x2="{W - PAD_R}" '
                          f'y2="{H - PAD_B}" stroke="{AXIS}" stroke-width="1"/>')
        self.text(PAD_L + (W - PAD_L - PAD_R) / 2, H - 10, self.xlabel, size=11, fill=AXIS)
        self.parts.append(
            f'<text x="14" y="{PAD_T + (H - PAD_T - PAD_B) / 2:.1f}" font-size="11" '
            f'text-anchor="middle" fill="{AXIS}" '
            f'transform="rotate(-90 14 {PAD_T + (H - PAD_T - PAD_B) / 2:.1f})">'
            f'{self.ylabel}</text>')

    def line(self, points, color, width=2.0, dash=None):
        d = " ".join(f"{self.px(x):.1f},{self.py(y):.1f}" for x, y in points)
        s = f' stroke-dasharray="{dash}"' if dash else ""
        self.parts.append(f'<polyline points="{d}" fill="none" stroke="{color}" '
                          f'stroke-width="{width}"{s} stroke-linejoin="round"/>')

    def dots(self, points, color, r=3.0):
        for x, y in points:
            self.parts.append(f'<circle cx="{self.px(x):.1f}" cy="{self.py(y):.1f}" '
                              f'r="{r}" fill="{color}"/>')

    def bars(self, points, color, bw):
        for x, y in points:
            x0 = self.px(x) - bw / 2
            y0 = self.py(y)
            self.parts.append(f'<rect x="{x0:.1f}" y="{y0:.1f}" width="{bw:.1f}" '
                              f'height="{H - PAD_B - y0:.1f}" fill="{color}"/>')

    def legend(self, entries):
        x = PAD_L + 6
        for label, color in entries:
            self.parts.append(f'<rect x="{x}" y="{PAD_T - 18}" width="18" height="3" '
                              f'fill="{color}"/>')
            self.text(x + 24, PAD_T - 12, label, size=11, anchor="start")
            x += 30 + 7.0 * len(label)

    def save(self, path):
        self.parts.append("</svg>")
        with open(path, "w") as f:
            f.write("\n".join(self.parts) + "\n")
        print("  " + path)


def chart_cpu(results_dir, out):
    a = [r for r in load(os.path.join(results_dir, "cpu-baseline.jsonl"))
         if r.get("kind") == "sample"]
    b = [r for r in load(os.path.join(results_dir, "cpu-baseline-noagent.jsonl"))
         if r.get("kind") == "sample"]
    if not a or not b:
        return
    sa = [(r["t_rel"], r["busy"]) for r in a]
    sb = [(r["t_rel"], r["busy"]) for r in b]
    hi = max(v for _, v in sa + sb)
    c = Chart(0, max(t for t, _ in sa + sb), 0, hi * 1.25,
              "време од почетка сценарија [s]", "заузеће процесора [%]")
    c.axes(nice_ticks(0, max(t for t, _ in sa)), nice_ticks(0, hi * 1.25),
           xfmt=lambda v: f"{v:.0f}", yfmt=lambda v: f"{v:.2f}")
    c.line(sb, GRAY, 2.0)
    c.line(sa, GREEN, 2.0)
    c.dots(sa, GREEN, 2.2)
    c.dots(sb, GRAY, 2.2)
    c.legend([("са инструментацијом", GREEN), ("без инструментације", GRAY)])
    c.save(out)


def chart_p50(results_dir, out):
    """Uparena razlika P50; ide preko svih serija, results_dir se ignorise."""
    base = os.path.dirname(os.path.abspath(results_dir))
    pairs = []
    for si, s in enumerate(SERIES):
        for gi, scen in enumerate(SCENARIOS):
            i = load(os.path.join(base, s, f"run-{scen}.jsonl"))
            n = load(os.path.join(base, s, f"run-{scen}-noagent.jsonl"))
            ri = next((r for r in i if r.get("kind") == "run_end"), None)
            rn = next((r for r in n if r.get("kind") == "run_end"), None)
            if ri and rn:
                pairs.append((gi, si, round(ri["p50"] - rn["p50"], 3)))
    if not pairs:
        return
    vals = [v for _, _, v in pairs]
    c = Chart(-0.5, len(SCENARIOS) - 0.5, min(0, min(vals)) - 0.1, max(vals) * 1.25,
              "", "разлика медијане латенције [ms]")
    c.axes([], nice_ticks(0, max(vals) * 1.25), yfmt=lambda v: f"{v:.2f}")
    y0 = c.py(0)
    c.parts.append(f'<line x1="{PAD_L}" y1="{y0:.1f}" x2="{W - PAD_R}" y2="{y0:.1f}" '
                   f'stroke="{AXIS}" stroke-width="1.2"/>')
    off = {0: -0.16, 1: 0.0, 2: 0.16}
    for gi, si, v in pairs:
        c.dots([(gi + off[si], v)], GREEN, 4.0)
    for gi, scen in enumerate(SCENARIOS):
        c.text(c.px(gi), H - PAD_B + 16, scen, fill=AXIS)
    c.text(W - PAD_R - 4, PAD_T - 12, "свих 15 парова изнад нуле", size=11,
           anchor="end", fill=GREEN, weight="bold")
    c.save(out)


def chart_windows(results_dir, out, scen="burst", node="python3:9600"):
    path = trace_path(results_dir, scen)
    if not os.path.exists(path):
        return
    det = AnomalyDetector(observed_ports=SCOPE_PORTS)
    n, ref, alarm_at = [], [], None
    for i, (end, snap) in enumerate(windows(path)):
        state = det._state.get(node)
        ref.append(median(state.ref_events) if state else 0.0)
        det.evaluate(snap, end)
        proc = next((p for p in snap.processes if p.node_id == node), None)
        n.append(proc.window_history[-1].total_events if proc else 0)
        if alarm_at is None and any(
                al.type == TYPE_INTENSITY and al.node == node
                and al.status == ST_ACTIVE for al in det.stats()["all"]):
            alarm_at = i
    if not n:
        return
    k = INTENSITY_K

    hi = max(n)
    c = Chart(-0.5, len(n) - 0.5, 0, hi * 1.2,
              "редни број временског прозора", "број догађаја у прозору")
    c.axes(nice_ticks(0, len(n) - 1), nice_ticks(0, hi * 1.2),
           xfmt=lambda v: f"{v:.0f}", yfmt=lambda v: f"{v:.0f}")
    bw = (W - PAD_L - PAD_R) / (len(n) + 2)
    c.bars(list(enumerate(n)), GRAY, bw)
    if alarm_at is not None:
        c.bars([(i, v) for i, v in enumerate(n)
                if alarm_at <= i and v > k * ref[i]], RED, bw)
    c.line([(i, k * r) for i, r in enumerate(ref) if r > 0], RED, 1.6, dash="5 4")
    c.line([(i, r) for i, r in enumerate(ref) if r > 0], GREEN, 1.6)
    if alarm_at is not None:
        x = c.px(alarm_at)
        c.parts.append(f'<line x1="{x:.1f}" y1="{PAD_T}" x2="{x:.1f}" '
                       f'y2="{H - PAD_B}" stroke="{RED}" stroke-width="1" '
                       f'stroke-dasharray="2 3"/>')
        c.text(x + 5, PAD_T + 10, "аларм", size=11, anchor="start",
               fill=RED, weight="bold")
    c.legend([("број догађаја", GRAY), ("референца (медијана)", GREEN),
              (f"праг = {k:g} × референца", RED)])
    c.save(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results-dir", default=os.path.join(RESULTS_DIR, "s2"))
    args = ap.parse_args()
    d = os.path.abspath(args.results_dir)
    print(f"grafike iz {d}")
    chart_cpu(d, os.path.join(d, "grafik-cpu.svg"))
    chart_p50(d, os.path.join(d, "grafik-p50.svg"))
    chart_windows(d, os.path.join(d, "grafik-prozori.svg"))


if __name__ == "__main__":
    main()
