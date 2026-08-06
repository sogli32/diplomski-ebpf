import threading
import time
from dataclasses import dataclass, field, replace
from typing import  Deque, Dict, Set, List
from collections import Counter,deque
from events import DIR_OUT,EV_EXEC,EV_CONNECT,EV_ACCEPT, EV_CLOSE,EV_NAMES

PROCESS_TTL_S=60.0
LISTENER_TTL_S=1800.0
EDG_TTL_S=300.0
RECENT_EVENT=200

@dataclass(frozen=True)
class Endpoint:
    ip:str
    port:int

    @property
    def label(self)->str:
        return f"{self.ip}:{self.port}"

@dataclass(frozen=True)
class ObservationWindow:
    start:float
    end:float
    event_counts:Dict[str,int]
    bytes_sent:int
    bytes_recv:int
    new_peers:int
    new_peer_labels:tuple=()

    @property
    def duration_s(self)->float:
        return self.end - self.start

    @property
    def total_events(self)->int:
        return sum(self.event_counts.values())

@dataclass
class ProcessInstance:
    tgid:int
    start_ts:float
    started_exact:bool
    comm:str=""
    filename:str=""
    uid:int=0
    last_seen:float=0.0
    event_counts: Counter=field(default_factory=Counter)
    peers: Set[Endpoint]=field(default_factory=set)
    listen_ports: Set[int]=field(default_factory=set)
    window_history: Deque[ObservationWindow]=field(default_factory=lambda: deque(maxlen=12))

    _win_event_counts: Counter=field(default_factory=Counter)
    _win_bytes_sent:int=0
    _win_bytes_recv:int=0
    _win_new_peers: int=0
    _win_new_peer_labels: List[str]=field(default_factory=list)

    @property
    def identity(self)->tuple:
        return(self.tgid,self.start_ts)

    @property
    def label(self)->str:
        return self.node_id
    @property
    def node_id(self)->str:
        if self.listen_ports:
            return f"{self.comm}:{min(self.listen_ports)}"
        return f"{self.comm}/{self.tgid}"
    
@dataclass
class CommunicationEdge:
    node:str
    direction:int
    peer_ip:str
    port:int
    count:int=0
    bytes_sent:int=0
    bytes_recv:int=0
    total_duration_ns:int=0
    closed_count:int=0
    first_seen:float=0.0
    last_seen:float=0.0
    pids_seen: Set[int]=field(default_factory=set)

    @property
    def peer_label(self)->str:
        return f"{self.peer_ip}:{self.port}"
    
    @property
    def avg_duration_s(self)->float:
        if self.closed_count==0:
            return 0.0
        return (self.total_duration_ns/self.closed_count)/1e9
@dataclass
class Snapshot:
    total_events: int
    processes_seen:int
    processes: List[ProcessInstance]
    edges: List[CommunicationEdge]

class CommunicationModel:
    def __init__(self) -> None:
        self.processes_seen=0
        self.processes: Dict[tuple, ProcessInstance]={}
        self.edges: Dict[tuple, CommunicationEdge]={}
        self._tgid_to_identity: Dict[int, tuple]={}
        self.total_events=0
        self._lock=threading.Lock()
        self._window_start=time.time()
        self.recent: Deque[float]=deque(maxlen=RECENT_EVENT)

    def add_event(self, ev) -> None:
        with self._lock:
            self.total_events += 1
            proc = self._resolve_process(ev)
            proc.last_seen = ev.wall_ts
            proc.event_counts[EV_NAMES.get(ev.type, "?")] += 1
            proc._win_event_counts[EV_NAMES.get(ev.type, "?")] += 1
            if ev.is_network_event:
                self._update_edge(ev, proc)
            self.recent.appendleft(self._format(ev,proc))
    def _resolve_process(self,ev)->ProcessInstance:
        if ev.type==EV_EXEC:
            identity=(ev.tgid,ev.wall_ts)
            proc=ProcessInstance(
                tgid=ev.tgid,
                start_ts=ev.wall_ts,
                started_exact=True,
                comm=ev.comm,
                filename=ev.filename,
                uid=ev.uid,
            )
            self.processes[identity]=proc
            self._tgid_to_identity[ev.tgid]=identity
            self.processes_seen+=1
            return proc
        identity=self._tgid_to_identity.get(ev.tgid)
        if identity is not None:
            return self.processes[identity]
        identity=(ev.tgid,ev.wall_ts)
        proc=ProcessInstance(tgid=ev.tgid,start_ts=ev.wall_ts,started_exact=False,comm=ev.comm,uid=ev.uid)
        self.processes[identity]=proc
        self._tgid_to_identity[ev.tgid]=identity
        self.processes_seen+=1
        return proc

    def _update_edge(self,ev,proc)->None:
        if ev.type==EV_ACCEPT:
            proc.listen_ports.add(ev.lport)
        key=(proc.node_id,ev.direction,ev.peer_ip,ev.service_port)
        edge=self.edges.get(key)
        if edge is None:
            edge=CommunicationEdge(
                node=proc.node_id,
                direction=ev.direction,
                peer_ip=ev.peer_ip,
                port=ev.service_port,
                first_seen=ev.wall_ts,
            )
            self.edges[key]=edge
        edge.last_seen=ev.wall_ts
        edge.pids_seen.add(proc.tgid)
        if ev.type in (EV_CONNECT,EV_ACCEPT):
            edge.count+=1
            if ev.type==EV_CONNECT and ev.direction==DIR_OUT:
                peer=Endpoint(ev.peer_ip,ev.rport)
                if peer not in proc.peers:
                            proc.peers.add(peer)
                            proc._win_new_peers+=1
                            proc._win_new_peer_labels.append(peer.label)
        elif ev.type==EV_CLOSE:
            edge.closed_count+=1
            edge.total_duration_ns+=ev.duration_ns
            edge.bytes_sent+=ev.bytes_sent
            edge.bytes_recv+=ev.bytes_recv
        
            
    def add_traffic_sample(self, sample) -> None:
        with self._lock:
            identity = self._tgid_to_identity.get(sample.tgid)
            if identity is None:
                return
            proc = self.processes[identity]
            proc._win_bytes_sent += sample.bytes_sent
            proc._win_bytes_recv += sample.bytes_recv

    def close_window(self, now: float = None) -> None:
        now = now if now is not None else time.time()
        with self._lock:
            start = self._window_start
            for proc in self.processes.values():
                active=(proc._win_event_counts or proc._win_bytes_sent or proc._win_bytes_recv or proc._win_new_peers)
                if not active and not proc.window_history:
                    continue 
                window = ObservationWindow(
                    start=start, end=now,
                    event_counts=dict(proc._win_event_counts),
                    bytes_sent=proc._win_bytes_sent,
                    bytes_recv=proc._win_bytes_recv,
                    new_peers=proc._win_new_peers,
                    new_peer_labels=tuple(proc._win_new_peer_labels),
                )
                proc.window_history.append(window)
                proc._win_event_counts = Counter()
                proc._win_bytes_sent = 0
                proc._win_bytes_recv = 0
                proc._win_new_peers = 0
                proc._win_new_peer_labels = []
            stale=[ident for ident,p in self.processes.items()
                if now-p.last_seen>(LISTENER_TTL_S if p.listen_ports else PROCESS_TTL_S)]
            for ident in stale:
                proc=self.processes.pop(ident)
                if self._tgid_to_identity.get(proc.tgid)==ident:
                    del self._tgid_to_identity[proc.tgid]
            stale_edges=[key for key,e in self.edges.items() if now-e.last_seen>EDG_TTL_S]
            for key in stale_edges:
                del self.edges[key]
            self._window_start = now

    def snapshot(self):
        with self._lock:
            return Snapshot(
                total_events=self.total_events,
                processes_seen=self.processes_seen,
                processes=[replace(p,peers=set(p.peers),listen_ports=set(p.listen_ports),
                   event_counts=Counter(p.event_counts),
                   window_history=deque(p.window_history,maxlen=p.window_history.maxlen))
                    for p in self.processes.values()],
                edges=[replace(e,pids_seen=set(e.pids_seen)) for e in self.edges.values()],
            )
    def _format(self,ev,proc)->str:
        when=time.strftime("%H:%M:%S",time.localtime(ev.wall_ts))
        if not ev.is_network_event:
            return f"{when}  {EV_NAMES.get(ev.type,'?'):<8} {proc.node_id:<18} {ev.filename}"
        arrow="->" if ev.direction==DIR_OUT else "<-"
        peer=f"{ev.peer_ip}:{ev.service_port}"
        tail=""
        if ev.type==EV_CLOSE:
            tail=f"  {ev.duration_ns/1e6:.0f}ms tx={ev.bytes_sent} rx={ev.bytes_recv}"
        return (f"{when}  {EV_NAMES.get(ev.type,'?'):<8} {proc.node_id:<18} "
                f"{arrow} {peer:<22}{tail}")

    def recent_events(self)->list:
        with self._lock:
            return list(self.recent)