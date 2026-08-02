import os
import sys
import time
from collector import Collector
from model import CommunicationModel
from server import AgentServer
from detection import AnomalyDetector
from window_trace import WindowTrace

PERF_POLL_TIMEOUT_MS=200
WINDOW_INTERVAL_S=5.0

# Prazno znaci da se detekcija primenjuje na sve procese.
# EBPF_OBSERVED_PORTS=9600,9601,9602 je ogranicava na posmatranu aplikaciju.
OBSERVED_PORTS={int(x) for x in os.environ.get("EBPF_OBSERVED_PORTS","").split(",")
                if x.strip().isdigit()}

TRACE_PATH=os.environ.get("EBPF_WINDOW_TRACE","").strip()

def print_summary(snap,detector:AnomalyDetector)->None:
    print(f"\n events: {snap.total_events}   " f"procceses: {len(snap.processes)} branches: {len(snap.edges)}")
    for proc in sorted(snap.processes, key=lambda p: p.last_seen, reverse=True)[:10]:  print(f"  {proc.label:<20} {dict(proc.event_counts)} "
              f"peers={len(proc.peers)} prozora={len(proc.window_history)}")
    for al in detector.stats()["all"]:
        if al.status=="active":
            print(f" !! {al.type:<10} {al.node:<18} {al.reason} ")
def main() ->int:
    model=CommunicationModel()
    collector=Collector()
    detector=AnomalyDetector(observed_ports=OBSERVED_PORTS)
    server=AgentServer(model,port=9500,lost_getter=lambda:lost_total, detector=detector)
    tracer=WindowTrace(TRACE_PATH) if TRACE_PATH else None
    lost_total=0

    def on_lost(count:int)->None:
        nonlocal lost_total
        lost_total+=count
        print(f"!! lost {count} events (total {lost_total})", file=sys.stderr)

    print("translating and loading eBPF program...", file=sys.stderr)
    try:
        collector.start(on_event=model.add_event, on_lost=on_lost)
    except PermissionError as exc:
        print(f"error: {exc}\n run with sudo", file=sys.stderr)
        return 1
    print(f"agent ran, window is {WINDOW_INTERVAL_S}s ", file=sys.stderr)
    if tracer:
        print(f"trag prozora: {TRACE_PATH}", file=sys.stderr)
    server.start()
    next_window=time.monotonic()+WINDOW_INTERVAL_S
    try:
        while True:
            collector.poll(timeout_ms=PERF_POLL_TIMEOUT_MS)
            now=time.monotonic()
            if now>=next_window:
                for sample in collector.read_traffic_window():
                    model.add_traffic_sample(sample)
                window_end=time.time()
                model.close_window(window_end)
                snap=model.snapshot()
                detector.evaluate(snap,window_end)
                if tracer:
                    tracer.write(snap,window_end)
                print_summary(snap, detector)
                next_window=now+WINDOW_INTERVAL_S
    except KeyboardInterrupt:
        print_summary(model.snapshot(), detector)
        print(f"\n stopped. Lost events: {lost_total}",file=sys.stderr)
    finally:
        server.stop()
        if tracer:
            tracer.close()
    return 0

if __name__=="__main__":
    sys.exit(main())
