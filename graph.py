import subprocess

from events import DIR_OUT

LOCAL_IPS={"127.0.0.1","0.0.0.0"}
MAX_PENWIDTH=6.0
ENGINE="twopi"

FILL={"service":"#E1F5EE","client":"#F1EFE8","external":"#FFFFFF"}
LINE={"service":"#0F6E56","client":"#5F5E5A","external":"#B4B2A9"}
FONT={"service":"#04342C","client":"#2C2C2A","external":"#5F5E5A"}
ALERT_FILL,ALERT_LINE,ALERT_FONT="#FCEBEB","#A32D2D","#501313"
EDGE_NORMAL,EDGE_ALERT="#888780","#E24B4A"

def _esc(value)->str:
    return str(value).replace("\\","\\\\").replace('"','\\"')

def seed_nodes(snap,ports=None):
    return {p.node_id for p in snap.processes if not ports or (p.listen_ports & ports)}

def _collect(snap,detector,ports=None):
    listen_index={}
    known={}
    for p in snap.processes:
        known[p.node_id]="service" if p.listen_ports else "client"
        for port in p.listen_ports:
            listen_index[port]=p.node_id
    seeds=seed_nodes(snap,ports)
    alerted={}
    alert_edges=set()
    if detector is not None:
        for al in detector.stats()["all"]:
            if al.status!="active":
                continue
            alerted[al.node]=al.type
            if al.peer:
                alert_edges.add((al.node,al.peer))

    nodes=set()
    links=[]
    for e in snap.edges:
        if e.direction==DIR_OUT:
            label=f"{e.peer_ip}:{e.port}"
            src,dst=e.node,listen_index.get(e.port,label)
            anom=(e.node,label) in alert_edges
        else:
            if e.peer_ip in LOCAL_IPS:
                continue
            src,dst,anom=e.peer_ip,e.node,False
        if ports and src not in seeds and dst not in seeds:
            continue
        nodes.add(src)
        nodes.add(dst)
        links.append((src,dst,e.count,anom))
    for nid in seeds:
        if known.get(nid)=="service":
            nodes.add(nid)
    return nodes,links,alerted,known

def to_dot(snap,detector=None,ports=None)->str:
    nodes,links,alerted,known=_collect(snap,detector,ports)
    degree={}
    for src,dst,_,_ in links:
        degree[src]=degree.get(src,0)+1
        degree[dst]=degree.get(dst,0)+1
    out=["digraph komunikacija {",
         '  bgcolor="transparent";',
         '  overlap=false;',
         '  splines=true;',
         '  sep="+12";',
         '  ranksep="2.2 equally";',
         '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=10];',
         '  edge [fontname="Helvetica", fontsize=9];']
    if degree:
        out.append(f'  root="{_esc(max(degree,key=degree.get))}";')
    for nid in sorted(nodes):
        kind=known.get(nid,"external")
        fill,line,font=FILL[kind],LINE[kind],FONT[kind]
        if nid in alerted:
            fill,line,font=ALERT_FILL,ALERT_LINE,ALERT_FONT
        out.append(f'  "{_esc(nid)}" [fillcolor="{fill}", color="{line}", fontcolor="{font}"];')
    top=max([c for _,_,c,_ in links] or [1])
    for src,dst,count,anom in sorted(links,key=lambda x:-x[2]):
        width=1.0+MAX_PENWIDTH*(count/top)
        color=EDGE_ALERT if anom else EDGE_NORMAL
        out.append(f'  "{_esc(src)}" -> "{_esc(dst)}" 'f'[penwidth={width:.1f}, label="{count}", 'f'color="{color}", fontcolor="{color}"];')
    out.append("}")
    return "\n".join(out)+"\n"

def to_svg(dot_text:str)->bytes:
    done=subprocess.run([ENGINE,"-Tsvg"],input=dot_text.encode("utf-8"),capture_output=True,timeout=10)
    if done.returncode!=0:
        raise RuntimeError(done.stderr.decode("utf-8","replace"))
    return done.stdout