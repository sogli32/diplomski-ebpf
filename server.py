import threading
import graph
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable
from urllib.parse import urlparse, parse_qs

import metrics
from model import CommunicationModel

CT_PROM="text/plain; version=0.0.4; charset=utf-8"
CT_DOT="text/vnd.graphviz; charset=utf-8"
CT_SVG="image/svg+xml; charset=utf-8"
CT_TXT="text/plain; charset=utf-8"
CT_HTML="text/html; charset=utf-8"
CT_JSON="application/json; charset=utf-8"
UI_PATH=os.path.join(os.path.dirname(os.path.abspath(__file__)),"ui.html")

class AgentServer:
    def __init__(self,model:CommunicationModel, port: int=9500, host:str="0.0.0.0", lost_getter: Callable[[],int]=lambda:0,max_edges: int=metrics.DEFAULT_MAX_EDGES, detector=None):
        self.model=model
        self.port=port
        self.host=host
        self.lost_getter=lost_getter
        self.max_edges=max_edges
        self._httpd=None
        self._thread=None
        self.detector=detector
    def _metrics_body(self)->bytes:
        snap=self.model.snapshot()
        return metrics.render(snap,self.lost_getter(),self.max_edges,self.detector).encode("utf-8")
    def _dot_body(self,ports=None)->bytes:
        return graph.to_dot(self.model.snapshot(),self.detector,ports).encode("utf-8")
    def _svg_body(self,ports=None)->bytes:
        return graph.to_svg(graph.to_dot(self.model.snapshot(),self.detector,ports))
    def start(self)->None:
        outer=self

        class Handler(BaseHTTPRequestHandler):
            protocol_version="HTTP/1.1"

            def do_GET(self):
                parsed=urlparse(self.path)
                path=parsed.path
                raw=parse_qs(parsed.query).get("ports",[""])[0]
                ports={int(x) for x in raw.split(",") if x.strip().isdigit()} or None
                try:
                    if path=="/metrics":
                        body,ctype=outer._metrics_body(),CT_PROM
                    elif path=="/":
                        body,ctype=outer._ui_body(),CT_HTML
                    elif path=="/state":
                        body,ctype=outer._state_body(ports),CT_JSON
                    elif path=="/graph.dot":
                        body,ctype=outer._dot_body(ports),CT_DOT
                    elif path=="/graph.svg":
                        body,ctype=outer._svg_body(ports),CT_SVG
                    elif path=="/events":
                        body,ctype=outer._events_body(),CT_TXT
                    else:
                        self.send_error(404)
                        return
                except Exception as exc:
                    self.send_error(500,str(exc))
                    return
                self.send_response(200)
                self.send_header("Content-Type",ctype)
                self.send_header("Content-Length",str(len(body)))
                self.send_header("Cache-Control","no-store")
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                parsed=urlparse(self.path)
                if parsed.path!="/ack" or outer.detector is None:
                    self.send_error(404)
                    return
                q=parse_qs(parsed.query)
                typ=q.get("type",[""])[0]
                node=q.get("node",[""])[0]
                ok=outer.detector.acknowledge(typ,node) if typ and node else False
                body=b'{"ok":true}' if ok else b'{"ok":false}'
                self.send_response(200 if ok else 404)
                self.send_header("Content-Type",CT_JSON)
                self.send_header("Content-Length",str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self,*args):
                pass
        self._httpd=ThreadingHTTPServer((self.host,self.port), Handler)
        self._thread=threading.Thread(target=self._httpd.serve_forever,daemon=True)
        self._thread.start()
    def stop(self)->None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
    def _events_body(self)->bytes:
        return "\n".join(self.model.recent_events()).encode("utf-8")
    def _ui_body(self)->bytes:
        with open(UI_PATH,"rb") as f:
            return f.read()
    def _state_body(self,ports=None)->bytes:
        snap=self.model.snapshot()
        seeds=graph.seed_nodes(snap,ports)
        alerts=[]
        if self.detector is not None:
            for al in self.detector.stats()["all"]:
                if ports and al.node not in seeds:
                    continue
                alerts.append({"type":al.type,"node":al.node,"reason":al.reason,
                               "status":al.status,"count":al.count,"ts":al.last_ts})
        return json.dumps({"processes":len(snap.processes),"edges":len(snap.edges),
                           "events":snap.total_events,"lost":self.lost_getter(),
                           "alerts":alerts,
                           "events_recent":self.model.recent_events()}).encode("utf-8")
