import sys
import time
import requests
from flask import Flask,jsonify

PORT=int(sys.argv[1]) if len(sys.argv)>1 else 9600
STORAGE_PORT=int(sys.argv[2]) if len(sys.argv)>2 else 9601
STORAGE_URL=f"http://127.0.0.1:{STORAGE_PORT}/"

app=Flask(__name__)

@app.get("/work")
def work():
    t0=time.monotonic()
    r=requests.get(STORAGE_URL,timeout=5)
    elapsed_ms=(time.monotonic()-t0)*1000
    return jsonify(status="ok", storage_status=r.json()["status"],storage_latency_ms=round(elapsed_ms,2))

if __name__=="__main__":
    print(f"backend servis na 127.0.0.1:{PORT}, storage na {STORAGE_URL}",file=sys.stderr)
    app.run(host="127.0.0.1",port=PORT)

    