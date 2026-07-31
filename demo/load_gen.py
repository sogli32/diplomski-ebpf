import argparse
import sys
import time
import requests

BACKEND_URL = "http://127.0.0.1:9600/work"


def parse_args():
    p = argparse.ArgumentParser(description="Load generator - demo scenariji")
    p.add_argument("--rate", type=float, default=2.0, help="zahteva u sekundi (default 2)")
    p.add_argument("--duration", type=float, default=60.0, help="trajanje u sekundama (default 60)")
    p.add_argument("--scenario", choices=["baseline", "new-peer", "burst"], default="baseline",help="baseline=9.1, new-peer=9.2, burst=9.3")
    p.add_argument("--warmup", type=float, default=30.0,help="new-peer: kada se prebacuje na novo odrediste")
    p.add_argument("--burst-start", type=float, default=20.0,help="burst: sekunda kad pocinje nagli skok")
    p.add_argument("--burst-duration", type=float, default=10.0,help="burst: koliko traje skok")
    p.add_argument("--burst-rate", type=float, default=20.0,help="burst: stopa tokom skoka (zahteva/s)")
    return p.parse_args()


def main():
    args = parse_args()
    interval = 1.0 / args.rate
    end_time = time.monotonic() + args.duration
    sent, ok, failed = 0, 0, 0
    print(f"salje ka {BACKEND_URL}, stopa={args.rate}/s,trajanje {args.duration}s",
          file=sys.stderr)
    start_time = time.monotonic()

    while time.monotonic() < end_time:
        t0 = time.monotonic()
        sent += 1
        elapsed_total = t0 - start_time

        if (args.scenario == "burst"
                and args.burst_start <= elapsed_total < args.burst_start + args.burst_duration):
            current_interval = 1.0 / args.burst_rate
        else:
            current_interval = interval

        if args.scenario == "new-peer" and elapsed_total >= args.warmup:
            url = BACKEND_URL + "?target=alt"
        else:
            url = BACKEND_URL

        try:
            r = requests.get(url, timeout=5)
            ok += 1 if r.status_code == 200 else 0
        except requests.RequestException as exc:
            failed += 1
            print(f"greska: {exc}", file=sys.stderr)

        elapsed = time.monotonic() - t0
        time.sleep(max(0, current_interval - elapsed))

    print(f"gotovo: poslato={sent} ok={ok} neuspesno={failed}", file=sys.stderr)


if __name__ == "__main__":
    main()