#include <net/sock.h>
#include <uapi/linux/ptrace.h>
#include <bcc/proto.h>
#define DIR_OUT 0 
#define DIR_IN  1

struct net_event
{
    u64 ts_net;
    u32 tgid;
    u32 pid;
    u32 uid;
    u32 laddr;
    u32 raddr;
    u16 lport;
    u16 rport;
    u8 direction;
    char comm[TASK_COMM_LEN];
};

BPF_PERF_OUTPUT(events);
BPF_HASH(active_connects,u64,struct sock*);



int trace_connect_entry(struct pt_regs *ctx,struct sock *skp)
{
    u64 pid_tgid=bpf_get_current_pid_tgid();
    active_connects.update(&pid_tgid,&skp);
    return 0;
}

static __always_inline
int submit_event(struct pt_regs *ctx,struct sock *skp,u8 direction)
{
    u16 family=0;
    bpf_probe_read_kernel(&family,sizeof(family),&skp->__sk_common.skc_family);
    if(family!=AF_INET)
        return 0;
    struct net_event ev={};
    u64 pid_tgid=bpf_get_current_pid_tgid();
    ev.ts_net=bpf_ktime_get_ns();
    ev.tgid=pid_tgid>>32;
    ev.pid=(u32)pid_tgid;
    ev.uid=(u32)bpf_get_current_uid_gid();
    ev.direction = direction;
    bpf_probe_read_kernel(&ev.laddr,sizeof(ev.laddr),&skp->__sk_common.skc_rcv_saddr);
    bpf_probe_read_kernel(&ev.raddr,sizeof(ev.raddr),&skp->__sk_common.skc_daddr);
    bpf_probe_read_kernel(&ev.lport,sizeof(ev.lport),&skp->__sk_common.skc_num);
    u16 rport=0;
    bpf_probe_read_kernel(&rport,sizeof(rport),&skp->__sk_common.skc_dport);
    ev.rport=ntohs(rport);
    bpf_get_current_comm(&ev.comm,sizeof(ev.comm));
    events.perf_submit(ctx,&ev,sizeof(ev));
    return 0;
}

int trace_connect_return(struct pt_regs *ctx)
{
    u64 pid_tgid=bpf_get_current_pid_tgid();
    struct sock **skpp=active_connects.lookup(&pid_tgid);
    if(skpp==0)
        return 0;
    active_connects.delete(&pid_tgid);
    if(PT_REGS_RC(ctx)!=0)
        return 0;
    return submit_event(ctx,*skpp,DIR_OUT);
}
int trace_accept_return(struct pt_regs *ctx)
{
    struct sock *newsk=(struct sock *) PT_REGS_RC(ctx);
    if(newsk==NULL)
        return 0;
    return submit_event(ctx,newsk,DIR_IN);
}