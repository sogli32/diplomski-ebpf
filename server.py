import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

import metrics
from model import CommunicationModel

CT_PROM="text/plain; version=0.0.4; charset=utf-8"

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
    def start(self)->None:
        outer=self

        class Handler(BaseHTTPRequestHandler):
            protocol_version="HTTP/1.1"

            def do_GET(self):
                if self.path.split("?")[0] not in ("/metrics","/"):
                    self.send_error(404)
                    return
                body=outer._metrics_body()
                self.send_response(200)
                self.send_header("Content-Type",CT_PROM)
                self.send_header("Content-Length",str(len(body)))
                self.send_header("Cache-Control", "no-store")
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

