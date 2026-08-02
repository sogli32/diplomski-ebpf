import json


class WindowTrace:
    def __init__(self, path: str) -> None:
        self._f = open(path, "a", buffering=1)

    def write(self, snap, window_end: float) -> None:
        for p in snap.processes:
            if not p.window_history:
                continue
            w = p.window_history[-1]
            if w.end != window_end:
                continue
            self._f.write(json.dumps({
                "start": round(w.start, 3),
                "end": round(w.end, 3),
                "node": p.node_id,
                "tgid": p.tgid,
                "comm": p.comm,
                "listen_ports": sorted(p.listen_ports),
                "events": dict(w.event_counts),
                "bytes_sent": w.bytes_sent,
                "bytes_recv": w.bytes_recv,
                "new_peers": w.new_peers,
                "new_peer_labels": list(w.new_peer_labels),
            }) + "\n")

    def close(self) -> None:
        self._f.close()
