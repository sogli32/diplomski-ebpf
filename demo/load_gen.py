import argparse
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests

BACKEND="http://127.0.0.1:9600/work"

def parse_args():
    p=argparse.ArgumentParser(description="Load generator - demo scenariji")
    p.add_argument("--scenario",choices=["baseline","new-peer","burst","payload","ramp"],default="baseline",
                   help="baseline=9.1, new-peer=9.2, burst=9.3, payload=9.4, ramp=9.5")
    p.add_argument("--rate",type=float,default=2.0,help="zahteva u sekundi")
    p.add_argument("--duration",type=float,default=60.0,help="trajanje u sekundama")
    p.add_argument("--warmup",type=float,default=30.0,help="new-peer: kada se prelazi na alt")
    p.add_argument("--burst-start",type=float,default=20.0)
    p.add_argument("--burst-duration",type=float,default=10.0)
    p.add_argument("--burst-rate",type=float,default=50.0)
    p.add_argument("--workers",type=int,default=32)
    p.add_argument("--payload-size",type=int,default=100000,help="payload scenario 9.4: velicina u bajtovima")
    p.add_argument("--ramp-to",type=float,default=10.0,help="ramp scenario 9.5: krajnja stopa linearnog povecanja")
    p.add_argument("--events",default="run.jsonl",help="fajl sa ground-truth zapisom")
    return p.parse_args()

def phase_at(args,t):
    if args.scenario=="burst" and args.burst_start<=t<args.burst_start+args.burst_duration:
        return "burst",args.burst_rate,BACKEND
    if args.scenario=="new-peer" and t>=args.warmup:
        return "new-peer",args.rate,BACKEND+"?target=alt"
    if args.scenario=="payload" and t>=args.warmup:
        return "payload",args.rate,f"{BACKEND}?size={args.payload_size}"
    if args.scenario=="ramp":
        frac=min(1.0,t/args.duration)
        return "ramp",args.rate+(args.ramp_to-args.rate)*frac,BACKEND
    return "baseline",args.rate,BACKEND

def pct(values,q):
    if not values:
        return 0.0
    s=sorted(values)
    i=min(len(s)-1,int(round(q*(len(s)-1))))
    return round(s[i],2)

def main():
    args=parse_args()
    lat=[]
    counts={"ok":0,"fail":0}
    lock=threading.Lock()
    log=open(args.events,"w")

    def record(kind,**fields):
        rec={"ts":time.time(),"kind":kind,"scenario":args.scenario}
        rec.update(fields)
        line=json.dumps(rec)
        log.write(line+"\n")
        log.flush()
        print(line,file=sys.stderr)

    def fire(url):
        t0=time.monotonic()
        try:
            r=requests.get(url,timeout=5)
            ms=(time.monotonic()-t0)*1000
            with lock:
                lat.append(ms)
                counts["ok" if r.status_code==200 else "fail"]+=1
        except requests.RequestException:
            with lock:
                counts["fail"]+=1

    start=time.monotonic()
    record("run_start",duration=args.duration,rate=args.rate)
    phase=None
    next_send=start
    next_sample=start

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        while True:
            now=time.monotonic()
            t=now-start
            if t>=args.duration:
                break
            name,rate,url=phase_at(args,t)
            if name!=phase:
                phase=name
                record("phase",phase=name,rate=rate,url=url,t_rel=round(t,2))
            if now>=next_send:
                pool.submit(fire,url)
                next_send=max(now,next_send)+1.0/rate
            else:
                time.sleep(min(0.005,next_send-now))
            if now>=next_sample:
                            record("rate",rate=round(rate,2),t_rel=round(t,1))
                            next_sample=now+10.0

    sent=counts["ok"]+counts["fail"]
    record("run_end",ok=counts["ok"],fail=counts["fail"],
           achieved_rate=round(sent/args.duration,2),
           p50=pct(lat,0.50),p95=pct(lat,0.95),p99=pct(lat,0.99))
    log.close()

if __name__=="__main__":
    main()