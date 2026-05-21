//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <string.h>

#define TASK_COMM_LEN 16
#define CONTAINER_ID_LEN 64

struct event {
    __u32 pid;
    __u32 tgid;
    __u64 cgroup_id;
    char comm[TASK_COMM_LEN];
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u8 is_accept;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);
    __type(value, struct event);
} connecting SEC(".maps");

static __inline void fill_event(struct event *evt, struct sock *sk)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    evt->pid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
    evt->tgid = bpf_get_current_pid_tgid() >> 32;
    evt->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));
    BPF_CORE_READ_INTO(&evt->saddr, sk, __sk_common.skc_rcv_saddr);
    BPF_CORE_READ_INTO(&evt->daddr, sk, __sk_common.skc_daddr);
    BPF_CORE_READ_INTO(&evt->sport, sk, __sk_common.skc_num);
    BPF_CORE_READ_INTO(&evt->dport, sk, __sk_common.skc_dport);
    evt->dport = __builtin_bswap16(evt->dport);
}

SEC("kprobe/tcp_connect")
int BPF_KPROBE(tcp_connect, struct sock *sk)
{
    struct event evt = {};
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    fill_event(&evt, sk);
    evt.is_accept = 0;
    bpf_map_update_elem(&connecting, &pid_tgid, &evt, BPF_ANY);
    return 0;
}

SEC("kretprobe/tcp_connect")
int BPF_KRETPROBE(tcp_connect_ret, int ret)
{
    struct event *evt;
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    if (ret != 0) {
        bpf_map_delete_elem(&connecting, &pid_tgid);
        return 0;
    }

    evt = bpf_map_lookup_elem(&connecting, &pid_tgid);
    if (!evt) {
        return 0;
    }

    bpf_ringbuf_output(&events, evt, sizeof(*evt), 0);
    bpf_map_delete_elem(&connecting, &pid_tgid);
    return 0;
}

SEC("kprobe/tcp_accept")
int BPF_KPROBE(tcp_accept, struct sock *sk)
{
    struct event evt = {};
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    fill_event(&evt, sk);
    evt.is_accept = 1;
    bpf_map_update_elem(&connecting, &pid_tgid, &evt, BPF_ANY);
    return 0;
}

SEC("kretprobe/tcp_accept")
int BPF_KRETPROBE(tcp_accept_ret, struct sock *newsk)
{
    struct event *evt;
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    if (!newsk) {
        bpf_map_delete_elem(&connecting, &pid_tgid);
        return 0;
    }

    evt = bpf_map_lookup_elem(&connecting, &pid_tgid);
    if (!evt) {
        return 0;
    }

    BPF_CORE_READ_INTO(&evt->sport, newsk, __sk_common.skc_num);
    BPF_CORE_READ_INTO(&evt->dport, newsk, __sk_common.skc_dport);
    evt->dport = __builtin_bswap16(evt->dport);
    BPF_CORE_READ_INTO(&evt->saddr, newsk, __sk_common.skc_rcv_saddr);
    BPF_CORE_READ_INTO(&evt->daddr, newsk, __sk_common.skc_daddr);

    bpf_ringbuf_output(&events, evt, sizeof(*evt), 0);
    bpf_map_delete_elem(&connecting, &pid_tgid);
    return 0;
}

char _license[] SEC("license") = "GPL";
