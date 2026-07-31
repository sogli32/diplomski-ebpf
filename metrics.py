from events import DIR_OUT
from model import Snapshot

CONTENT_TYPE="text/plain; version=0.0.4; charset=utf-8"

DEFAULT_MAX_EDGES=200

def escape_label(value: str)->str:
    return (value.replace("\\","\\\\").replace('"','\\"').replace("\n","\\n"))

def _labels(**pairs)->str:
    if not pairs:
        return ""
    inner=",".join(f'{k}="{escape_label(str(v))}"' for k,v in pairs.items())
    return "{"+inner+"}"

def render(snap: Snapshot, lost_total: int=0, max_edges: int=DEFAULT_MAX_EDGES)->str:
    out=[]

    def metric(name:str, help_text: str,mtype:str)->None:
        out.append(f"# HELP {name} {help_text}")
        out.append(f"# TYPE {name} {mtype}")

    metric("ebpf_events_total","Ukupan broj obradjenih dogadjaja","counter")
    out.append(f"ebpf_events_total {snap.total_events}")

    metric("ebpf_events_lost_total","Dogadjaji koje je kernel odbacio jer user-space nije stigao","counter")
    out.append(f"ebpf_events_lost_total {lost_total}")

    metric("ebpf_processes", "Broj pracenih instanci procesa","gauge")
    out.append(f"ebpf_processes {len(snap.processes)}")

    metric("ebpf_edges", "Broj grana u modelu komunikacije", "gauge")
    out.append(f"ebpf_edges {len(snap.edges)}")

    metric("ebpf_process_events_total", "Broj dogadjaja po procesu i tipu dogadjaja", "counter")
    for p in snap.processes:
        for ev_type,count in p.event_counts.items():
            lbl=_labels(comm=p.comm,tgid=p.tgid,type=ev_type.lower())
            out.append(f"ebpf_process_events_total{lbl} {count}")

    metric("ebpf_process_peers", "Broj razlicitih udaljenih adresa sa kojima proces komunicira","gauge")
    for p in snap.processes:
        lbl=_labels(comm=p.comm,tgid=p.tgid)
        out.append(f"ebpf_process_peers{lbl} {len(p.peers)}")

    metric("ebpf_process_window_events", "Broj dogadjaja u poslednjem vrem prozoru", "gauge")
    for p in snap.processes:
        if p.window_history:
            lbl=_labels(comm=p.comm,tgid=p.tgid)
            out.append(f"ebpf_process_window_events{lbl} " f"{p.window_history[-1].total_events}")

    edges=sorted(snap.edges,key=lambda e:e.count,reverse=True)
    exported=edges[:max_edges]
    truncated=len(edges)-len(exported)

    def edge_labels(e):
        return _labels(comm=e.comm,direction="out" if e.direction==DIR_OUT else "in", peer=e.peer_ip, port=e.port)

    metric("ebpf_edge_connections_total","Broj konekcija po grani modela komunikacije", "counter")
    for e in exported:
        out.append(f"ebpf_edge_connections_total{edge_labels(e)} {e.count}")

    metric("ebpf_edge_bytes_sent_total", "Ukupno poslatih bajtova po grani","counter")
    for e in exported:
        out.append(f"ebpf_edge_bytes_sent_total{edge_labels(e)} {e.bytes_sent}")

    metric("ebpf_edge_bytes_recv_total", "Ukupno primljenih bajtova po grani","counter")
    for e in exported:
        out.append(f"ebpf_edge_bytes_recv_total{edge_labels(e)} {e.bytes_recv}")

    metric("ebpf_edge_instances","Broj razlicitih instanci procesa koje su doprinele grani","gauge")
    for e in exported:
        out.append(f"ebpf_edge_instances{edge_labels(e)} {len(e.pids_seen)}")

    metric("ebpf_edges_truncated","Grane izostavljene iz izvoza zbog ogranicenja kardinalnosti", "gauge")
    out.append(f"ebpf_edges_truncated {truncated}")

    out.append("")
    return "\n".join(out)
    