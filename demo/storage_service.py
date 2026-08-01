import sys
import time

from flask import Flask, jsonify, request

PORT=int(sys.argv[1]) if len(sys.argv)>1 else 9601
DELAY_S=0.02

app=Flask(__name__)

@app.get("/")
def read():
    size=int(request.args.get("size",0))
    time.sleep(DELAY_S)
    return jsonify(status="ok",payload="x"*size)

if __name__=="__main__":
    print(f"storage servis na 127.0.0.1:{PORT}", file=sys.stderr)
    app.run(host="127.0.0.1",port=PORT)