import os 
import sys
import socket
import struct
from bcc import BPF

DIR_OUT=0
DIR_IN=1

src=sys.argv[1] if len(sys.argv)>1 else "ebpf_collector.c"

if(os.getuid()!=0):
    print("This script must be run as root.")
    sys.exit(1)
print("Loading BPF program...")
b=BPF(src_file=src,cflags=["-Wno-macro-redefined"])
print("BPF clang OK")
print("Attaching probes...")
b.attach_kprobe(event="tcp_v4_connect",fn_name="trace_connect_entry")
b.attach_kretprobe(event="tcp_v4_connect",fn_name="trace_connect_return")
b.attach_kretprobe(event="inet_csk_accept",fn_name="trace_accept_return")
print("Probes attached. Waiting for events...")

def on_event(cpu, data, size):
    event=b["events"].event(data)
    local = "%s:%d" % (ipv_4(event.laddr), event.lport)
    remote = "%s:%d" % (ipv_4(event.raddr), event.rport)
    comm = event.comm.decode("utf-8", "replace")

    if event.direction == DIR_OUT:
        dir, whom , to = "IZLAZ", local, remote
    else:
        dir, whom  , to = "ULAZ", remote, local

    print("%-6s %7d %-16s %-21s -> %s" % (dir, event.tgid, comm, whom, to))


def on_lost(count):
    print("Lost %d events" % (count))

def ipv_4(addr):
    return socket.inet_ntop(socket.AF_INET, struct.pack("I", addr))


b["events"].open_perf_buffer(on_event, lost_cb=on_lost)

while True:
    b.perf_buffer_poll()


