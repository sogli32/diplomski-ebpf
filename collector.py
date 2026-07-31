import os
import socket
import struct
import time
from dataclasses import dataclass
from bcc import BPF
from events import Event


BPF_SRC=os.path.join(os.path.dirname(os.path.abspath(__file__)), "ebpf_collector.c")


def _ipv4(addr: int) -> str:
    return socket.inet_ntop(socket.AF_INET, struct.pack("I", addr))

@dataclass(frozen=True)
class TrafficSample:
    window_end:float
    tgid: int
    peer_ip: str
    peer_port: int
    bytes_sent: int
    bytes_recv: int

class Collector:
    def __init__(self):
        self._bpf=None

    def start(self,on_event,on_lost=None)->None:
        if(os.getuid()!=0):
            raise PermissionError("This script must be run as root.")
        self._bpf=BPF(src_file=BPF_SRC,cflags=["-Wno-macro-redefined"])
        self._bpf.attach_kprobe(event="tcp_v4_connect",fn_name="trace_connect_entry")
        self._bpf.attach_kretprobe(event="tcp_v4_connect",fn_name="trace_connect_return")
        self._bpf.attach_kretprobe(event="inet_csk_accept",fn_name="trace_accept_return")
        self._bpf["events"].open_perf_buffer(lambda cpu,data,size: self._handle_raw(data,on_event),lost_cb=on_lost, page_cnt=64)

    def poll(self, timeout_ms: int = 200) -> None:
        self._bpf.perf_buffer_poll(timeout=timeout_ms)
        
    def _handle_raw(self,data,on_event)->None:
        raw=self._bpf["events"].event(data)
        on_event(Event(
            ts_ns=raw.ts_ns,
            wall_ts=time.time(),
            tgid=raw.tgid,
            pid=raw.pid,
            uid=raw.uid,
            type=raw.type,
            comm=raw.comm.decode("utf-8", "replace"),
            direction=raw.direction,
            laddr=_ipv4(raw.laddr),
            lport=raw.lport,
            raddr=_ipv4(raw.raddr),
            rport=raw.rport,
            duration_ns=raw.duration_ns,
            bytes_sent=raw.bytes_sent,
            bytes_recv=raw.bytes_recv,
            ret=raw.ret,
            filename=raw.filename.decode("utf-8", "replace").rstrip("\x00")
        ))

    def read_traffic_window(self)->list:
        now = time.time()
        merged = {}
        for k,v in self._bpf["send_bytes"].items():
            key=(k.tgid, _ipv4(k.raddr), k.rport)
            merged.setdefault(key, [0,0])[0] += v.value

        for k,v in self._bpf["recv_bytes"].items():
            key=(k.tgid, _ipv4(k.raddr), k.rport)
            merged.setdefault(key, [0,0])[1] += v.value

        self._bpf["send_bytes"].clear()
        self._bpf["recv_bytes"].clear()
        return [TrafficSample(window_end=now,tgid=tgid,peer_ip=peer_ip,peer_port=peer_port,bytes_sent=bytes_sent,bytes_recv=bytes_recv) for (tgid, peer_ip, peer_port), (bytes_sent, bytes_recv) in merged.items()]