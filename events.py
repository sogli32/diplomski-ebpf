from dataclasses import dataclass

DIR_OUT, DIR_IN=0, 1
DIR_NAMES={DIR_OUT: "OUT", DIR_IN: "IN"}

EV_EXEC, EV_CONNECT, EV_ACCEPT, EV_CLOSE, EV_SYSCALL= 1,2,3,4,5
EV_NAMES={EV_EXEC: "EXEC", EV_CONNECT: "CONNECT", EV_ACCEPT: "ACCEPT", EV_CLOSE: "CLOSE", EV_SYSCALL: "SYSCALL"}

NETWORK_EVENT_TYPES=frozenset({EV_CONNECT, EV_ACCEPT, EV_CLOSE})

@dataclass(frozen=True)
class Event:
    ts_ns: int
    wall_ts: float
    tgid: int
    pid: int
    uid: int
    type: int
    comm: str
    direction: int
    laddr: str
    lport: int
    raddr: str
    rport: int
    duration_ns: int
    bytes_sent: int
    bytes_recv: int
    ret: int
    filename: str

    @property
    def direction_name(self)->str:
        return DIR_NAMES.get(self.direction, "?")

    @property
    def type_name(self)->str:
        return EV_NAMES.get(self.type, "?")

    @property
    def is_network_event(self)->bool:
        return self.type in NETWORK_EVENT_TYPES

    @property
    def is_success(self)->bool:
        return self.ret == 0

    @property
    def peer_ip(self)->str:
        return self.raddr 
    @property
    def service_port(self)->int:

        if not self.is_network_event:
            return 0
        return self.rport if self.direction==DIR_OUT else self.lport