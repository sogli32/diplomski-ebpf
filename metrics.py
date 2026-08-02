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

def render(snap: Snapshot, lost_total: int=0, max_edges: int=DEFAULT_MAX_EDGES,detector=None)->str:
    out=[]

    def metric(name:str, help_text: str,mtype:str)->None:
        out.append(f"# HELP {name} {help_text}")
        out.append(f"# TYPE {name} {mtype}")

    def proc_labels(p):
        return _labels(node=p.node_id,comm=p.comm,tgid=p.tgid)

    metric("ebpf_events_total","Ukupan broj obradjenih dogadjaja","counter")
    out.append(f"ebpf_events_total {snap.total_events}")

    metric("ebpf_events_lost_total","Dogadjaji koje je kernel odbacio jer user-space nije stigao","counter")
    out.append(f"ebpf_events_lost_total {lost_total}")

    metric("ebpf_processes","Broj pracenih instanci procesa","gauge")
    out.append(f"ebpf_processes {len(snap.processes)}")

    metric("ebpf_processes_seen_total","Ukupan broj procesa koje je sistem identifikovao","counter")
    out.append(f"ebpf_processes_seen_total {snap.processes_seen}")

    metric("ebpf_edges","Broj grana u modelu komunikacije","gauge")
    out.append(f"ebpf_edges {len(snap.edges)}")

    # Veza je otvorena ako je registrovano uspostavljanje, a jos nije zatvaranje.
    metric("ebpf_connections_open","Broj trenutno otvorenih mreznih veza","gauge")
    out.append(f"ebpf_connections_open "
               f"{sum(max(0,e.count-e.closed_count) for e in snap.edges)}")

    metric("ebpf_process_events_total","Broj dogadjaja po procesu i tipu dogadjaja","counter")
    for p in snap.processes:
        for ev_type,count in p.event_counts.items():
            lbl=_labels(node=p.node_id,comm=p.comm,tgid=p.tgid,type=ev_type.lower())
            out.append(f"ebpf_process_events_total{lbl} {count}")

    metric("ebpf_process_peers","Broj jedinstvenih odredista (ip:port) ka kojima proces otvara odlazne konekcije","gauge")
    for p in snap.processes:
        out.append(f"ebpf_process_peers{proc_labels(p)} {len(p.peers)}")

    metric("ebpf_process_listening","Port na kome proces prihvata dolazne konekcije","gauge")
    for p in snap.processes:
        for port in sorted(p.listen_ports):
            lbl=_labels(node=p.node_id,comm=p.comm,tgid=p.tgid,port=port)
            out.append(f"ebpf_process_listening{lbl} 1")

    metric("ebpf_process_window_events","Broj dogadjaja u poslednjem zatvorenom vremenskom prozoru","gauge")
    for p in snap.processes:
        if p.window_history:
            out.append(f"ebpf_process_window_events{proc_labels(p)} {p.window_history[-1].total_events}")

    metric("ebpf_process_new_peers","Broj novih odredista u poslednjem zatvorenom prozoru","gauge")
    for p in snap.processes:
        if p.window_history:
            out.append(f"ebpf_process_new_peers{proc_labels(p)} {p.window_history[-1].new_peers}")

    metric("ebpf_process_window_bytes","Bajtova u poslednjem zatvorenom prozoru, po smeru","gauge")
    for p in snap.processes:
        if p.window_history:
            w=p.window_history[-1]
            ls=_labels(node=p.node_id,comm=p.comm,tgid=p.tgid,direction="sent")
            lr=_labels(node=p.node_id,comm=p.comm,tgid=p.tgid,direction="recv")
            out.append(f"ebpf_process_window_bytes{ls} {w.bytes_sent}")
            out.append(f"ebpf_process_window_bytes{lr} {w.bytes_recv}")

    edges=sorted(snap.edges,key=lambda e:e.count,reverse=True)
    exported=edges[:max_edges]
    truncated=len(edges)-len(exported)

    def edge_labels(e):
        return _labels(node=e.node,direction="out" if e.direction==DIR_OUT else "in",peer=e.peer_ip,port=e.port)

    metric("ebpf_edge_connections_total","Broj konekcija po grani modela komunikacije","counter")
    for e in exported:
        out.append(f"ebpf_edge_connections_total{edge_labels(e)} {e.count}")

    metric("ebpf_edge_bytes_sent_total","Ukupno poslatih bajtova po grani","counter")
    for e in exported:
        out.append(f"ebpf_edge_bytes_sent_total{edge_labels(e)} {e.bytes_sent}")

    metric("ebpf_edge_bytes_recv_total","Ukupno primljenih bajtova po grani","counter")
    for e in exported:
        out.append(f"ebpf_edge_bytes_recv_total{edge_labels(e)} {e.bytes_recv}")

    metric("ebpf_edge_connections_open","Broj trenutno otvorenih veza po grani","gauge")
    for e in exported:
        out.append(f"ebpf_edge_connections_open{edge_labels(e)} {max(0,e.count-e.closed_count)}")

    metric("ebpf_edge_instances","Broj razlicitih instanci procesa koje su doprinele grani","gauge")
    for e in exported:
        out.append(f"ebpf_edge_instances{edge_labels(e)} {len(e.pids_seen)}")

    metric("ebpf_edges_truncated","Grane izostavljene iz izvoza zbog ogranicenja kardinalnosti","gauge")
    out.append(f"ebpf_edges_truncated {truncated}")

    if detector is not None:
        d=detector.stats()
        metric("ebpf_anomalies_total","Broj detektovanih anomalija po tipu","counter")
        for typ,n in d["anomalies"].items():
            out.append(f"ebpf_anomalies_total{_labels(type=typ.lower())} {n}")

        metric("ebpf_alerts_total","Broj generisanih upozorenja po tipu","counter")
        for typ,n in d["alerts"].items():
            out.append(f"ebpf_alerts_total{_labels(type=typ.lower())} {n}")

        metric("ebpf_alert_active","Alarm u statusu active (1) po tipu i komponenti","gauge")
        for al in d["all"]:
            lbl=_labels(type=al.type.lower(),node=al.node,status=al.status)
            out.append(f"ebpf_alert_active{lbl} {1 if al.status=='active' else 0}")

    out.append("")
    return "\n".join(out)