import json
import sys
import urllib.parse
import urllib.request

PROM="http://localhost:9090"
NODES={"python3:9600","python3:9601","python3:9602"}
W=5.0
TOL=1
EXPECTED={"baseline":None,"ramp":None,"new-peer":"new_peer",
          "burst":"intensity","payload":"pattern"}

def load(path):
    recs=[json.loads(l) for l in open(path) if l.strip()]
    start=next(r["ts"] for r in recs if r["kind"]=="run_start")
    end=next(r["ts"] for r in recs if r["kind"]=="run_end")
    phases=[(r["ts"],r["phase"]) for r in recs if r["kind"]=="phase"]
    return recs[0]["scenario"],start,end,phases

def anomalous(scen,phases,end):
    if scen=="new-peer":
        t=[ts for ts,ph in phases if ph=="new-peer"]
        return (t[0],t[0]+W) if t else None
    if scen=="burst":
        b=[ts for ts,ph in phases if ph=="burst"]
        if not b: return None
        after=[ts for ts,ph in phases if ph=="baseline" and ts>b[0]]
        return (b[0],after[0] if after else end)
    if scen=="payload":
        t=[ts for ts,ph in phases if ph=="payload"]
        return (t[0],end) if t else None
    return None

def active(start,end):
    """{sekunda: set(tipova alarma aktivnih nad posmatranim komponentama)}"""
    u=PROM+"/api/v1/query_range?"+urllib.parse.urlencode(
        {"query":"ebpf_alert_active","start":int(start),"end":int(end)+int(W),"step":int(W)})
    d=json.load(urllib.request.urlopen(u,timeout=10))
    out={}
    for s in d["data"]["result"]:
        if s["metric"].get("node") not in NODES:
            continue
        typ=s["metric"].get("type")
        for ts,v in s["values"]:
            if float(v)>0:
                out.setdefault(int(ts),set()).add(typ)
    return out

def score(scen,start,end,phases,alerts):
    iv=anomalous(scen,phases,end)
    exp=EXPECTED[scen]
    c={"TP":0,"FN":0,"FP":0,"TN":0,"NEUTRAL":0}
    hit=False
    t=start; n=0
    while t<end:
        n+=1
        fired=set()
        for ts,types in alerts.items():
            if t<=ts<t+W: fired|=types
        is_anom=bool(iv) and iv[0]<=t<iv[1]
        # Prozor koji preseca prelazak faze sadrzi i normalan i anomalan
        # saobracaj, pa je bodovanje u bilo kom smeru proizvoljno.
        # Takvi prozori se iskljucuju iz ocene, ne racunaju se ni u brojilac
        # ni u imenilac.
        granicni=(bool(iv) and not is_anom
                  and (iv[0]-TOL*W)<=t<(iv[1]+TOL*W))
        if granicni:
            c["NEUTRAL"]+=1
        elif is_anom:
            if exp in fired: c["TP"]+=1; hit=True
            else: c["FN"]+=1
        else:
            if fired: c["FP"]+=1
            else: c["TN"]+=1
        t+=W
    return c,n,hit,bool(iv)

def evaluate(paths,alerts_fn):
    rows=[]
    for p in paths:
        scen,start,end,phases=load(p)
        rows.append((scen,)+score(scen,start,end,phases,alerts_fn(scen,start,end)))
    return rows

def report(rows,table=True):
    tot={"TP":0,"FN":0,"FP":0,"TN":0,"NEUTRAL":0}
    det_scen=0; anom_scen=0
    if table:
        print("%-12s%8s%6s%5s%5s%5s%5s%6s  %s" % (
            "scenario","prozora","anom","TP","FN","FP","TN","gran","detektovan"))
    for scen,c,n,hit,has_anom in rows:
        if has_anom: anom_scen+=1; det_scen+=1 if hit else 0
        for k in tot: tot[k]+=c[k]
        if table:
            mark="da" if hit else ("ne" if has_anom else "-")
            print(f"{scen:<12}{n:>8}{c['TP']+c['FN']:>6}{c['TP']:>5}{c['FN']:>5}"
                  f"{c['FP']:>5}{c['TN']:>5}{c['NEUTRAL']:>6}  {mark}")

    dr_s=det_scen/anom_scen if anom_scen else 0.0
    dr_w=tot["TP"]/(tot["TP"]+tot["FN"]) if tot["TP"]+tot["FN"] else 0.0
    fpr=tot["FP"]/(tot["FP"]+tot["TN"]) if tot["FP"]+tot["TN"] else 0.0
    if table:
        print()
        print(f"Detection Rate (scenario) = {det_scen}/{anom_scen} = {dr_s:.2f}")
        print(f"Detection Rate (prozor)   = {tot['TP']}/{tot['TP']+tot['FN']} = {dr_w:.2f}")
        print(f"False Positive Rate       = {tot['FP']}/{tot['FP']+tot['TN']} = {fpr:.3f}")
    return {"det_scen":det_scen,"anom_scen":anom_scen,"dr_scen":dr_s,
            "dr_win":dr_w,"fpr":fpr,"tot":tot}

def main(paths):
    report(evaluate(paths,lambda scen,start,end: active(start,end)))

if __name__=="__main__":
    main(sys.argv[1:])