#include <net/sock.h>
#include <uapi/linux/ptrace.h>
#include <linux/tcp.h>
#include <bcc/proto.h>

#define DIR_OUT 0 
#define DIR_IN  1
#define EV_EXEC     1
#define EV_CONNECT  2
#define EV_ACCEPT   3
#define EV_CLOSE    4
#define EV_SYSCALL  5

struct net_event
{
    u64 ts_ns;
    u32 tgid;
    u32 pid;
    u32 uid;
    u8  type;          
    u8  direction;
    s32 ret;           
    u32 laddr;
    u32 raddr;
    u16 lport;
    u16 rport;
    u64 bytes_sent;    
    u64 bytes_recv;
    u64 duration_ns;
    char comm[TASK_COMM_LEN];
    char filename[128];
};

struct owner_t
{
    u32 tgid;
    u8 direction;
    char comm[TASK_COMM_LEN];
};

struct traffic_key
{
    u32 tgid;
    u32 raddr;
    u16 rport;
};

BPF_HASH(sock_owner,struct sock *, struct owner_t);
BPF_HASH(birth, struct sock *, u64);
BPF_PERF_OUTPUT(events);
BPF_HASH(active_connects,u64,struct sock*); 
BPF_HASH(send_bytes, struct traffic_key); 
BPF_HASH(recv_bytes, struct traffic_key); 


static __always_inline
int fill_traffic_key(struct traffic_key *key, struct sock *skp)
{
    u16 family=0;
    bpf_probe_read_kernel(&family,sizeof(family),&skp->__sk_common.skc_family);
    if(family!=AF_INET)
        return -1;
    key->tgid = bpf_get_current_pid_tgid() >> 32;
    bpf_probe_read_kernel(&key->raddr,sizeof(key->raddr),&skp->__sk_common.skc_daddr);
    u16 rport=0;
    bpf_probe_read_kernel(&rport,sizeof(rport),&skp->__sk_common.skc_dport);
    key->rport=ntohs(rport);
    return 0;
}

int kprobe__tcp_sendmsg(struct pt_regs *ctx, struct sock *skp, struct msghdr *msg, size_t size)
{
    struct traffic_key key = {};
    if (fill_traffic_key(&key, skp) < 0)
        return 0;
    send_bytes.increment(key, size);
    return 0;
}

int kprobe__tcp_cleanup_rbuf(struct pt_regs *ctx, struct sock *skp, int copied)
{
    if(copied <= 0)
        return 0;
    struct traffic_key key = {};
    if (fill_traffic_key(&key, skp) < 0)
        return 0;
    recv_bytes.increment(key, copied);
    return 0;
}

static __always_inline
void fill_common(struct net_event *ev, u8 type)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    ev->ts_ns = bpf_ktime_get_ns();
    ev->tgid  = pid_tgid >> 32;
    ev->pid   = (u32) pid_tgid;
    ev->uid   = (u32) bpf_get_current_uid_gid();
    ev->type  = type;
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
}

static __always_inline
int submit_event(struct pt_regs *ctx,struct sock *skp,u8 type,u8 direction,s32 ret)
{
    u16 family=0;
    bpf_probe_read_kernel(&family,sizeof(family),&skp->__sk_common.skc_family);
    if(family!=AF_INET)
        return 0;
    struct net_event ev={};
    fill_common(&ev,type);
    ev.ret  = ret;
    ev.direction = direction;
    bpf_probe_read_kernel(&ev.laddr,sizeof(ev.laddr),&skp->__sk_common.skc_rcv_saddr);
    bpf_probe_read_kernel(&ev.raddr,sizeof(ev.raddr),&skp->__sk_common.skc_daddr);
    bpf_probe_read_kernel(&ev.lport,sizeof(ev.lport),&skp->__sk_common.skc_num);
    u16 rport=0;
    bpf_probe_read_kernel(&rport,sizeof(rport),&skp->__sk_common.skc_dport);
    ev.rport=ntohs(rport);
    struct owner_t own={};
    own.tgid=ev.tgid;
    own.direction=direction;
    __builtin_memcpy(&own.comm,&ev.comm,sizeof(ev.comm));
    sock_owner.update(&skp,&own);
    events.perf_submit(ctx,&ev,sizeof(ev));
    return 0;
}

static __always_inline
void apply_owner(struct net_event *ev, struct sock *sk)
{
    struct owner_t *own = sock_owner.lookup(&sk);
    if (own == 0)
        return;
    ev->tgid = own->tgid;
    ev->direction = own->direction;
    bpf_probe_read_kernel(&ev->comm, sizeof(ev->comm), &own->comm);
    sock_owner.delete(&sk);
}

static __always_inline
void read_tcp_bytes(struct net_event *ev, struct sock *sk)
{
    struct tcp_sock *tp = (struct tcp_sock *)sk;
    ev->bytes_recv = tp->bytes_received;
    ev->bytes_sent = tp->bytes_acked;
}


int trace_connect_entry(struct pt_regs *ctx,struct sock *skp)
{
    u64 pid_tgid=bpf_get_current_pid_tgid();
    active_connects.update(&pid_tgid,&skp);
    return 0;
}

int trace_connect_return(struct pt_regs *ctx)
{
    u64 pid_tgid=bpf_get_current_pid_tgid();
    struct sock **skpp=active_connects.lookup(&pid_tgid);
    if(skpp==0)
        return 0;
    active_connects.delete(&pid_tgid);
    s32 ret = PT_REGS_RC(ctx);
    return submit_event(ctx,*skpp,EV_CONNECT,DIR_OUT,ret);
}

int trace_accept_return(struct pt_regs *ctx)
{
    struct sock *newsk=(struct sock *) PT_REGS_RC(ctx);
    if(newsk==NULL)
        return 0;
    return submit_event(ctx,newsk,EV_ACCEPT,DIR_IN,0);
}

TRACEPOINT_PROBE(sched, sched_process_exec)
{
    struct net_event ev = {};
    fill_common(&ev, EV_EXEC);
    TP_DATA_LOC_READ_CONST(&ev.filename, filename, sizeof(ev.filename));
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

TRACEPOINT_PROBE(sock, inet_sock_set_state)
{
    if (args->protocol != IPPROTO_TCP)
        return 0;
    if (args->family != AF_INET)
        return 0;

    struct sock *sk = (struct sock *)args->skaddr;

    if(args->newstate<TCP_FIN_WAIT1) //FILTERING
    {
        u64 ts=bpf_ktime_get_ns();
        birth.update(&sk,&ts);
    }

    if(args->newstate!=TCP_CLOSE) //CLOSE
        return 0;
    
    u64 *tsp=birth.lookup(&sk); //Duration
    if(tsp==0)
    {
        sock_owner.delete(&sk);
        return 0;
    }
    u64 duration=bpf_ktime_get_ns()-*tsp;
    birth.delete(&sk);

    struct net_event ev = {};
    fill_common(&ev, EV_CLOSE);
    ev.duration_ns = duration;

    apply_owner(&ev, sk);
    read_tcp_bytes(&ev, sk);

    __builtin_memcpy(&ev.laddr, args->saddr, sizeof(ev.laddr));
    __builtin_memcpy(&ev.raddr, args->daddr, sizeof(ev.raddr));
    ev.lport = args->sport;
    ev.rport = args->dport;

    if (args->oldstate == TCP_SYN_SENT)
        ev.ret = -1;

    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}
/*demo system call probe za potpun collector, 
moguce promeniti u daljoj implementaicji  za drugi poziv*/
TRACEPOINT_PROBE(syscalls, sys_enter_openat)
{
    struct net_event ev = {};
    fill_common(&ev, EV_SYSCALL);
    bpf_probe_read_user_str(&ev.filename, sizeof(ev.filename),(void *)args->filename);
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}