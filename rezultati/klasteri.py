import argparse
import glob
import json
import os

RESULTS_DIR = os.path.dirname(os.path.abspath(__file__))
SERIES = ["s1", "s2", "s3"]
RAZMAK = 4.0
PROBNI = [2.0, 2.5, 3.0, 3.5, 4.0, 4.5, 5.0, 6.0]


def run_end(path):
    with open(path) as f:
        for line in f:
            if not line.strip():
                continue
            word = json.loads(line)
            if word.get("kind") == "run_end":
                return word
    return None


def series(results_dir, series):
    out = []
    for s in series:
        for path in sorted(glob.glob(os.path.join(results_dir, s, "run-*.jsonl"))):
            word = run_end(path)
            if word is None:
                continue
            name = os.path.basename(path)[4:-6]
            out.append({"serija": s, "prolaz": name,
                        "p50": word["p50"], "p95": word["p95"], "p99": word["p99"]})
    return out


def group(values, space):
    if not values:
        return []
    s = sorted(values)
    groups = [[s[0]]]
    for prethodna, tekuca in zip(s, s[1:]):
        if tekuca - prethodna > space:
            groups.append([])
        groups[-1].append(tekuca)
    return groups


def width(g):
    return max(g) - min(g)


def table(name, values, space):
    groups = group(values, space)
    print(f"\n{name}, {len(values)} prolazaka, prag razmaka {space:g} ms")
    print("  grupa   opseg [ms]          sirina   prolazaka   udeo")
    for i, g in enumerate(groups, 1):
        udeo = 100.0 * len(g) / len(values)
        print(f"  {i:>5}   {min(g):>6.1f} - {max(g):<6.1f}    {width(g):>5.1f}   "
              f"{len(g):>9}   {udeo:>4.0f} %")
    print(f"  ukupno grupa: {len(groups)}")
    if len(groups) > 1:
        razmaci = [min(b) - max(a) for a, b in zip(groups, groups[1:])]
        print(f"  najmanji razmak izmedju grupa: {min(razmaci):.1f} ms")
    return groups


def group_differences(rows):
    per_key = {(r["serija"], r["prolaz"]): r for r in rows}
    out = []
    for (serija, prolaz), r in per_key.items():
        if prolaz.endswith("-noagent"):
            continue
        pair = per_key.get((serija, prolaz + "-noagent"))
        if pair:
            out.append(round(r["p50"] - pair["p50"], 3))
    return out


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results-dir", default=RESULTS_DIR)
    ap.add_argument("--serije", nargs="+", default=SERIES)
    ap.add_argument("--razmak", type=float, default=RAZMAK,
                    help="razmak koji zapocinje novu grupu, u ms")
    args = ap.parse_args()

    rows = series(os.path.abspath(args.results_dir), args.serije)
    if not rows :
        print("nema podataka")
        return 1

    print(f"serije: {', '.join(args.serije)}")
    g95 = table("P95", [r["p95"] for r in rows], args.razmak)
    g50 = table("P50", [r["p50"] for r in rows], args.razmak)
    p95 = [r["p95"] for r in rows]
    print("\nOsetljivost na izbor praga")
    print("  prag [ms]   " + "".join(f"{p:>6.1f}" for p in PROBNI))
    print("  grupa       " + "".join(f"{len(group(p95, p)):>6}" for p in PROBNI))

    differences = group_differences(rows)
    if differences and len(g95) > 1:
        med = sorted(differences)[len(differences) // 2]
        najmanji = min(min(b) - max(a) for a, b in zip(g95, g95[1:]))
        print(f"\nMedijana uparene razlike P50: {med:+.2f} ms, {len(differences)} parova")
        print(f"Najmanji razmak izmedju grupa P95: {najmanji:.1f} ms")
        print(f"Razmak je {najmanji / abs(med):.0f} puta veci od merene razlike.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
