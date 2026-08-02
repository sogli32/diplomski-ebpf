import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List

WARMUP_WINDOWS=3    
REF_WINDOWS=8 
MIN_REF=3           
MIN_EVENTS=20
MIN_BASE=10
INTENSITY_K=3.0
PATTERN_K=3.0         
RESOLVE_WINDOWS=2    
ALERT_TTL_S=300.0     

TYPE_NEW_PEER="NEW_PEER"
TYPE_INTENSITY="INTENSITY"
TYPE_PATTERN="PATTERN"
ALL_TYPES=(TYPE_NEW_PEER,TYPE_INTENSITY,TYPE_PATTERN)

ST_ACTIVE="active"
ST_RESOLVED="resolved"
ST_EXPIRED="expired"
ST_ACK="acknowledged"

# Alarm koji korisnik potvrdi i dalje prati stanje: moze da se povuce ili
# istekne, ali se ne prijavljuje ponovo dok anomalija traje.
OTVORENI=(ST_ACTIVE,ST_ACK)

def median(values)->float:
    if not values:
        return 0.0
    s=sorted(values)
    n=len(s)
    return s[n//2] if n%2 else (s[n//2-1]+s[n//2])/2.0

@dataclass
class Alert:
    type:str
    node:str
    tgid:int
    reason:str
    observed:float
    baseline:float
    first_ts:float
    last_ts:float
    status:str=ST_ACTIVE
    count:int=1
    peer:str=""

@dataclass
class _ProcState:
    ref_events: List[float]=field(default_factory=list)
    ref_ratio: List[float]=field(default_factory=list)
    clean_streak: Dict[str,int]=field(default_factory=dict)
    windows_seen:int=0

class AnomalyDetector:
    def __init__(self,observed_ports=None,intensity_k=INTENSITY_K,
                 pattern_k=PATTERN_K,freeze_ref=True)->None:
        self.observed_ports=set(observed_ports or ())
        self.intensity_k=intensity_k
        self.pattern_k=pattern_k
        self.freeze_ref=freeze_ref
        self.alerts: Dict[tuple,Alert]={}
        self.anomalies_total={t:0 for t in ALL_TYPES}
        self.alerts_total={t:0 for t in ALL_TYPES}
        self._state: Dict[str,_ProcState]={}
        self._lock=threading.Lock()

    # Prazan opseg znaci da se ocenjuju svi procesi (genericki observer).
    # Zadat opseg ogranicava detekciju na komponente koje slusaju na tim
    # portovima, cime merenje prestaje da zavisi od ostatka sistema.
    def _in_scope(self,p)->bool:
        if not self.observed_ports:
            return True
        return bool(p.listen_ports & self.observed_ports)

    def evaluate(self,snap,now:float=None)->None:
        now=now if now is not None else time.time()
        with self._lock:
            live=set()
            for p in snap.processes:
                if not p.window_history or not self._in_scope(p):
                    continue
                live.add(p.node_id)
                self._eval_process(p,p.window_history[-1],now)
            for node in [n for n in self._state if n not in live]:
                del self._state[node]
            for al in self.alerts.values():
                if al.status in OTVORENI and now-al.last_ts>ALERT_TTL_S:
                    al.status=ST_EXPIRED

    def acknowledge(self,typ:str,node:str)->bool:
        with self._lock:
            al=self.alerts.get((typ.upper(),node))
            if al is None or al.status!=ST_ACTIVE:
                return False
            al.status=ST_ACK
            return True

    def _eval_process(self,p,w,now)->None:
        st=self._state.setdefault(p.node_id,_ProcState())
        st.windows_seen+=1
        events=float(w.total_events)
        ratio=(w.bytes_sent+w.bytes_recv)/events if events>0 else 0.0
        warm=st.windows_seen>WARMUP_WINDOWS
        fired=set()

        # 6.1 novi komunikacioni partner
        if warm and w.new_peers>0:
            labels=", ".join(w.new_peer_labels) or "?"
            self._raise(TYPE_NEW_PEER,p,now,float(w.new_peers),0.0,
                        f"prvi put otvara konekciju ka {labels}",
                        peer=w.new_peer_labels[0] if w.new_peer_labels else "")
            fired.add(TYPE_NEW_PEER)

        # 6.2 intenzitet komunikacije
        base=median(st.ref_events)
        if (warm and len(st.ref_events)>=MIN_REF and events>=MIN_EVENTS
                and base>=MIN_BASE and events>self.intensity_k*base):
            self._raise(TYPE_INTENSITY,p,now,events,base,
                        f"{events:.0f} dogadjaja u prozoru, referenca {base:.0f} "
                        f"({events/base:.1f}x, prag {self.intensity_k}x)")
            fired.add(TYPE_INTENSITY)

        # 6.3 promena obrasca ponasanja
        rbase=median(st.ref_ratio)
        if (warm and len(st.ref_ratio)>=MIN_REF and events>=MIN_EVENTS
                and rbase>0 and ratio>self.pattern_k*rbase):
            self._raise(TYPE_PATTERN,p,now,ratio,rbase,
                        f"{ratio:.0f} B po dogadjaju, referenca {rbase:.0f} "
                        f"({ratio/rbase:.1f}x, prag {self.pattern_k}x)")
            fired.add(TYPE_PATTERN)

        if events>0 and (not self.freeze_ref or TYPE_INTENSITY not in fired):
            st.ref_events.append(events)
            del st.ref_events[:-REF_WINDOWS]
        if events>0 and (not self.freeze_ref or TYPE_PATTERN not in fired):
            st.ref_ratio.append(ratio)
            del st.ref_ratio[:-REF_WINDOWS]

        for typ in ALL_TYPES:
            al=self.alerts.get((typ,p.node_id))
            if al is None or al.status not in OTVORENI or typ in fired:
                continue
            st.clean_streak[typ]=st.clean_streak.get(typ,0)+1
            if st.clean_streak[typ]>=RESOLVE_WINDOWS:
                al.status=ST_RESOLVED
                al.last_ts=now

    def _raise(self,typ,p,now,observed,baseline,reason,peer="")->None:
        self.anomalies_total[typ]+=1
        self._state[p.node_id].clean_streak[typ]=0
        key=(typ,p.node_id)
        al=self.alerts.get(key)
        if al is not None and al.status in OTVORENI:
            al.last_ts=now
            al.count+=1
            al.observed=observed
            al.baseline=baseline
            al.reason=reason
            al.peer=peer
            return
        self.alerts_total[typ]+=1
        self.alerts[key]=Alert(type=typ,node=p.node_id,tgid=p.tgid,reason=reason,
                               observed=observed,baseline=baseline,peer=peer,
                               first_ts=now,last_ts=now)

    def stats(self)->dict:
        with self._lock:
            return {"anomalies":dict(self.anomalies_total),
                    "alerts":dict(self.alerts_total),
                    "all":list(self.alerts.values())}