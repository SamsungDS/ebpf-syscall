#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "hla_struct_types.h"

#ifndef READ_ONCE
#define READ_ONCE(x)  (*(const volatile typeof(x) *)&(x))
#endif
#ifndef WRITE_ONCE
#define WRITE_ONCE(x, v)  (*(volatile typeof(x) *)&(x) = (v))
#endif

#define HASH_SIZE 262144

/* On kernels where nvme_core is a module, its types are absent from
 * vmlinux.h. Declare minimal CO-RE mirrors in that case. Kernels with
 * nvme_core built in already provide the real declarations in vmlinux.h.
 * The Makefile detects that latter case and defines
 * VMLINUX_HAS_NVME_TYPES. */
#ifndef VMLINUX_HAS_NVME_TYPES 
/* run ls /sys/kernel/btf | grep nvme 
 * If it shows nvme_core, get struct from module BPF by running
 *   bpftool btf dump file /sys/kernel/btf/nvme_core format c --base
 *  and copy struct definitions here.
 * If nvme_core is not listed, use the format file by running
 *   sudo cat /sys/kernel/tracing/events/nvme/nvme_setup_cmd/format */

struct trace_event_raw_nvme_setup_cmd  {
    __u64 __common;          /* struct trace_entry, 8 bytes */
    char  disk[32];
    int   ctrl_id;
    int   qid;
    __u8  opcode;
    __u8  flags;
    __u8  fctype;
    __u16 cid;
    __u32 nsid;
    __u8  metadata;
    __u8  cdw10[24];
}; 
_Static_assert(offsetof(struct trace_event_raw_nvme_setup_cmd, cdw10) == 61, 
    "Wrong offset of cdw10. See nvme_core definition on your machine");

#endif /* VMLINUX_HAS_NVME_TYPES */

// Ring buffer for detailed events
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 8 * 1024 * 1024);
} events SEC(".maps");

// tracked_pids[pid]
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, __u32);
	__type(value, __u8);
} tracked_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH); 
    __uint(max_entries, 1024);
    __type(key, __u32); 
    __type(value, __u8); 
} scoped_dev SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH); 
    __uint(max_entries, 1024);
    __type(key, __u32); 
    __type(value, __u8); 
} scoped_major SEC(".maps");

// rank[pid]
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, __u32);
    __type(value, __u64);
} rank SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, struct ds_key);
    __type(value, struct issue_rec);
} issue SEC(".maps");

// gi_idx[tid]
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, __u32);
	__type(value, __s64);
} gi_idx SEC(".maps");

// gi_wid[tid]
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, __u32);
	__type(value, __s64);
} gi_wid SEC(".maps");

// gi_in[tid]
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, __u32);
	__type(value, __u8);
} gi_in SEC(".maps");

// cur_op[tid]
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, __u32);
	__type(value, __s64);
} cur_op SEC(".maps");

// cur_op_in[tid]
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, __u32);
	__type(value, __u8);
} cur_op_in SEC(".maps");

/* Using instead of BPF_MAP_TYPE_HASH so that entries that remain stale 
 * are evicted before hash fills up completely. Entries can become stale as
 * completion event is supposed to delete based on (dev, sector) key, but
 * completion event may not fire as a bio can be merged into another request and
 * a completion can be dispatched by an untracked thread
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, struct ds_key);
    __type(value, __u64);
} q_ns SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, struct ds_key);
    __type(value, __u64);
} qmaj_ns SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, struct ds_key);
    __type(value, __u64);
} g_ns SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, struct ds_key);
    __type(value, __u64);
} i_ns SEC(".maps");

// scoped_ino[s_dev,ino]
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HASH_SIZE);
    __type(key, struct ino_key);
    __type(value, __u8);
} scoped_ino SEC(".maps");

volatile __u64 block_rq_issue_seen;
volatile __u64 block_rq_issue_unstamped;
volatile __u64 block_rq_complete_emitted;
volatile __u64 block_rq_requeue_seen;
volatile __u8 scope_active;

/*block_io events cover only IO submitted by tracked tasks
 *some IO can be caused by the workload, but be sumbitted by kernel threads,
 *for example writeback after torch.save 
 *To attribute the block-level IO of those writes to the workload, inode at 
 * submit time would be needed: bio → page → mapping → inode */
volatile __u64 block_rq_complete_seen;
volatile __u64 block_rq_complete_no_issue;

#ifdef VMLINUX_HAS_PG_HEAD
/* Local "flavors" of struct folio. libbpf drops the ___suffix and matches
 * them to the kernel's real struct folio, so they compile even when the
 * real struct in vmlinux.h lacks the field. 
 * Never write folio->_flags_1 or folio->_folio_order directly. */
struct folio___old_order { unsigned char _folio_order; }
    __attribute__((preserve_access_index));
struct folio___flags1    { unsigned long _flags_1; }
    __attribute__((preserve_access_index));

static __always_inline int folio_is_large(struct folio *f)
{
    unsigned long flags = 0;
    
    /* PG_head is a bit number that depends on the kernel config, so take
     * it from the running kernel's enum with CO-RE. */
    if (!bpf_core_enum_value_exists(enum pageflags, PG_head))
        return 0;
    
    /* flags is the first word of struct folio. Its C type changed
     * (unsigned long -> memdesc_flags_t { unsigned long f; }) but not its
     * offset or size, so read the word without naming the type. */
    if (bpf_probe_read_kernel(&flags, sizeof(flags), f))
        return 0;
    _Static_assert(offsetof(struct folio, flags) == 0,
               "folio->flags must be the first word");    
    
    return (flags >> bpf_core_enum_value(enum pageflags, PG_head)) & 1;
}

static __always_inline __u32 folio_order_of(struct folio *f)
{
    if (!f || !folio_is_large(f))
        return 0;

    struct folio___old_order *o = (void *)f;
    if (bpf_core_field_exists(o->_folio_order))
        return BPF_CORE_READ(o, _folio_order);

    struct folio___flags1 *g = (void *)f;
    if (bpf_core_field_exists(g->_flags_1))
        return BPF_CORE_READ(g, _flags_1) & 0xff;

    return 0;   /* layout unknown: report order 0, never a wrong number */
}
#else /*VMLINUX_HAS_PG_HEAD*/
#warning "PG_head undefined by Linux Kernel, cannot use folio_order_of(), defaulting to 0"
#endif /*VMLINUX_HAS_PG_HEAD*/

// used to store ERR_STR_LEN-char long errors
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 16);
} errstr SEC(".maps");
volatile __u64 errstr_logged;
volatile __u64 errstr_dropped;

static __always_inline void logerr(const char *msg)
{
    char *s = bpf_ringbuf_reserve(&errstr, ERR_STR_LEN, 0);
    if (!s) {
        __sync_fetch_and_add(&errstr_dropped, 1);
        return;
    }
    
    __sync_fetch_and_add(&errstr_logged, 1);
    bpf_probe_read_kernel_str(s, ERR_STR_LEN, msg);
    bpf_ringbuf_submit(s, 0);
}

static __always_inline __u32 get_pid()
{
    return bpf_get_current_pid_tgid() >> 32;
}

static __always_inline __u32 get_tid()
{
    return (__u32)bpf_get_current_pid_tgid();
}

static __always_inline bool dev_in_scope(__u32 dev)
{
    __u32 major = dev >> 20;
    if (!scope_active)
        return true;
    return bpf_map_lookup_elem(&scoped_dev, &dev) ||
           bpf_map_lookup_elem(&scoped_major, &major);
}

/* filter by: !@scope_active || @scoped_ino[s_dev, ino] || @scoped_dev[s_dev] || @scoped_major[s_dev >> 20] */
static __always_inline bool page_in_scope(__u64 ino, __u32 s_dev)
{
    if (!scope_active)
        return true;
    
    struct ino_key k;
    __builtin_memset(&k, 0, sizeof(k));
    k.s_dev = s_dev;
    k.ino = ino;
    __u32 major = s_dev >> 20;
    return bpf_map_lookup_elem(&scoped_ino, &k) ||
           bpf_map_lookup_elem(&scoped_dev, &s_dev) ||
           bpf_map_lookup_elem(&scoped_major, &major);
}

static __always_inline void get_ctx(__u32 tid, __u32 pid, struct ctx_stamp *c)
{
    __builtin_memset(c, 0, sizeof(*c));
    __s64 *idx = bpf_map_lookup_elem(&gi_idx, &tid);
    __s64 *wid = bpf_map_lookup_elem(&gi_wid, &tid);
    __s64 *op  = bpf_map_lookup_elem(&cur_op, &tid);
    __u8  *gin = bpf_map_lookup_elem(&gi_in, &tid);
    __u8  *opin = bpf_map_lookup_elem(&cur_op_in, &tid);
    __u64 *rk  = bpf_map_lookup_elem(&rank, &pid);

    if (idx)  c->idx = *idx;
    if (wid)  c->wid = *wid;
    if (op)   c->op = *op;
    if (gin)  c->in_getitem = *gin;
    if (opin) c->in_op = *opin;
    c->src_rank = (rk ? (__s64)*rk : 0) - 1;   /* rank is stored as rank+1 */
}

/* map lookup that returns 0 when the key is missing, like a bpftrace map read */
static __always_inline __u64 ns_or_zero(void *map, const struct ds_key *k)
{
    __u64 *v = bpf_map_lookup_elem(map, k);
    return v ? *v : 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_sched_process_fork, struct task_struct *parent, struct task_struct *child)
{
    /* use current pid in order to catch forks from other threads than main one*/
    /* see also sched_process_exit */
    const __u32 pid = get_pid();
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;
    
    /* identify whether here comes a new process or only a new thread */
    /*  as we are not interested in threads, but processes */
    /* a process has kernel "pid" = thread id */
    __u32 child_pid  = BPF_CORE_READ(child, pid);   
    __u32 child_tgid = BPF_CORE_READ(child, tgid);
    if (child_pid != child_tgid)
        return 0;                                    

    /* pass-on parent process rank to child process */
    __u64 *p_rank = bpf_map_lookup_elem(&rank, &pid);      /* pid = parent's tgid */
    if (p_rank) {
        __u64 r = *p_rank;
        bpf_map_update_elem(&rank, &child_tgid, &r, BPF_ANY);   /* child = new process id */
    }
    
    const __u8 one = 1;
    bpf_map_update_elem(&tracked_pids, &child_tgid, &one, BPF_ANY);
    
    return 0;
}

/* added to clear tracked_pids of unused entries so that it does not fill up */
/* also fixes gi_*, cur_op* clearing */
SEC("tp/sched/sched_process_exit")
int on_sched_process_exit(void *ctx)
{
    const __u32 pid = get_pid();        /* process id (tgid) */
    const __u32 tid = get_tid();        /* id of the exiting thread */

    /* Cheap gate: this fires on every thread exit on the machine. */
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;

    /* Per-thread context: a recycled tid must not inherit stale state. */
    bpf_map_delete_elem(&gi_idx, &tid);
    bpf_map_delete_elem(&gi_wid, &tid);
    bpf_map_delete_elem(&gi_in, &tid);
    bpf_map_delete_elem(&cur_op, &tid);
    bpf_map_delete_elem(&cur_op_in, &tid);

    /* For the leader thread (tid == pid) this removes the process entry.
     * For another thread it removes the dead entry that the fork probe
     * adds when a thread is created. Missing keys are ignored. */
    bpf_map_delete_elem(&tracked_pids, &tid);
    if (tid == pid)
        bpf_map_delete_elem(&rank, &pid);
    return 0;
}

SEC("tp/block/block_bio_queue")
int on_block_bio_queue(struct trace_event_raw_block_bio *ctx)
{
    const __u32 pid = get_pid();
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;
    if (!dev_in_scope(ctx->dev))
        return 0;

    __u64 now = bpf_ktime_get_ns();

    struct ds_key k;
    __builtin_memset(&k, 0, sizeof(k));
    k.dev = ctx->dev;
    k.sector = ctx->sector;
    bpf_map_update_elem(&q_ns, &k, &now, BPF_ANY);

    /* multipath fallback: key by (major, sector) */
    struct ds_key kmaj;
    __builtin_memset(&kmaj, 0, sizeof(kmaj));
    ///paired with block_rq_complete
    kmaj.dev = ctx->dev >> 20;
    kmaj.sector = ctx->sector;
    bpf_map_update_elem(&qmaj_ns, &kmaj, &now, BPF_ANY);
    return 0;
}

SEC("tp/block/block_getrq")
int on_block_getrq(struct trace_event_raw_block_bio *ctx)
{
    const __u32 pid = get_pid();
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;
    if (!dev_in_scope(ctx->dev))
        return 0;

    struct ds_key k;
    __builtin_memset(&k, 0, sizeof(k));
    k.dev = ctx->dev;
    k.sector = ctx->sector;

    __u64 now = bpf_ktime_get_ns();
    bpf_map_update_elem(&g_ns, &k, &now, BPF_ANY);
    return 0;
}

//TODO: Claude suggested: 
// The insert often runs in a kworker or after a requeue, not in the issuing thread. 
// In that case the PID is not tracked and the stamp is skipped. ts_insert then prints 0
SEC("tp/block/block_rq_insert")
int on_block_rq_insert(struct trace_event_raw_block_rq *ctx)
{
    const __u32 pid = get_pid();
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;
    if (!dev_in_scope(ctx->dev))
        return 0;

    struct ds_key k;
    __builtin_memset(&k, 0, sizeof(k));
    k.dev = ctx->dev;
    k.sector = ctx->sector;

    __u64 now = bpf_ktime_get_ns();
    bpf_map_update_elem(&i_ns, &k, &now, BPF_ANY);
    return 0;
}

SEC("tp/block/block_rq_complete")
int on_block_rq_complete(struct trace_event_raw_block_rq_completion *ctx)
{
    struct ds_key k;
    __builtin_memset(&k, 0, sizeof(k));
    k.dev = ctx->dev;
    k.sector = ctx->sector;

    /* filter: @issue_ns[dev, sector] && scope */
    if (!dev_in_scope(ctx->dev))
        return 0;    
    __sync_fetch_and_add(&block_rq_complete_seen, 1);
    struct issue_rec *rec = bpf_map_lookup_elem(&issue, &k);
    if (!rec) {
        __sync_fetch_and_add(&block_rq_complete_no_issue, 1);
        return 0;
    }

    /* queue ts: exact (dev, sector) stamp first, then (major, sector) for NVMe multipath */
    __u64 ts_queue = ns_or_zero(&q_ns, &k);
    if (ts_queue == 0) {
        struct ds_key kmaj;
        __builtin_memset(&kmaj, 0, sizeof(kmaj));
        //paired with block_bio_queue writes
        kmaj.dev = ctx->dev >> 20;
        kmaj.sector = ctx->sector;
        ts_queue = ns_or_zero(&qmaj_ns, &kmaj);
    }

    struct block_io_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        logerr("failed to alloc block_rq_complete event");
        //no return intentionally, in order to delete issue so that no leak exists
    } else {
        e->ev_type = BLOCK_IO_EVENT;
        e->ts_queue = ts_queue;
        e->ts_getrq = ns_or_zero(&g_ns, &k);
        e->ts_insert = ns_or_zero(&i_ns, &k);
        e->ts_issue = rec->ns;
        e->ts_complete = bpf_ktime_get_ns();
        e->sector = ctx->sector;
        e->dev = ctx->dev;
        e->nr_sector = ctx->nr_sector;
        e->bytes = rec->bytes;
        e->error = ctx->error;
        e->cpu = rec->cpu;
        e->tid = rec->tid;
        e->tgid = rec->tgid;
        __builtin_memset(e->rwbs, 0, sizeof(e->rwbs));
        bpf_probe_read_kernel(e->rwbs, sizeof(ctx->rwbs), ctx->rwbs);
        e->c.idx = rec->idx;
        e->c.wid = rec->wid;
        e->c.op = rec->op;
        e->c.src_rank = (__s64)rec->rank - 1;   /* rank is stored as rank+1 */
        e->c.in_getitem = rec->in_getitem;
        e->c.in_op = rec->in_op;
        __builtin_memset(e->c.pad, 0, sizeof(e->c.pad));
        bpf_ringbuf_submit(e, 0);
        __sync_fetch_and_add(&block_rq_complete_emitted, 1);
    }

    /* The event is complete: remove every stamp for this (dev, sector). */
    struct ds_key kmaj2;
    __builtin_memset(&kmaj2, 0, sizeof(kmaj2));
    kmaj2.dev = ctx->dev >> 20;
    kmaj2.sector = ctx->sector;
    bpf_map_delete_elem(&q_ns, &k);
    bpf_map_delete_elem(&qmaj_ns, &kmaj2);
    bpf_map_delete_elem(&g_ns, &k);
    bpf_map_delete_elem(&i_ns, &k);
    bpf_map_delete_elem(&issue, &k);
    
    return 0;
}

SEC("tp/block/block_rq_requeue")
int on_block_rq_requeue(struct trace_event_raw_block_rq_requeue *ctx)
{
    const __u32 tid = get_tid();
    const __u32 pid = get_pid();
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;
    if (!dev_in_scope(ctx->dev))
        return 0;

    __sync_fetch_and_add(&block_rq_requeue_seen, 1);

    struct rq_requeue_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        logerr("failed to alloc block_rq_requeue event");
        return 0;
    }
    e->ev_type = BLOCK_REQUEUE_EVENT;
    e->tid = tid;
    e->tgid = pid;
    e->cpu = bpf_get_smp_processor_id();
    e->ts = bpf_ktime_get_ns();
    e->dev = ctx->dev;
    e->sector = ctx->sector;
    e->nr_sector = ctx->nr_sector;
    __builtin_memset(e->rwbs, 0, sizeof(e->rwbs));
    bpf_probe_read_kernel(e->rwbs, sizeof(ctx->rwbs), ctx->rwbs);
    get_ctx(tid, pid, &e->c);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/filemap/mm_filemap_add_to_page_cache")
int on_mm_filemap_add_to_page_cache(struct trace_event_raw_mm_filemap_op_page_cache *ctx)
{
    const __u32 tid = get_tid();
    const __u32 pid = get_pid();
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;

    __u64 ino   = ctx->i_ino;
    __u32 s_dev = ctx->s_dev;
    if (!page_in_scope(ino, s_dev))
        return 0;

    struct mmap_fill_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        logerr("failed to alloc mm_filemap_add_to_page_cache event");
        return 0;
    }
    e->ev_type = MMAP_FILL_EVENT;
    e->tid = tid;
    e->tgid = pid;
    e->ts = bpf_ktime_get_ns();
    e->i_ino = ino;
    e->index = ctx->index;
    e->s_dev = s_dev;
    e->order = ctx->order;
    get_ctx(tid, pid, &e->c);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

/*TODO: Claude suggested a tracepoint may exist in vmlinux.h (btf_trace_page_cache_async_ra and btf_trace_page_cache_sync_ra)
        If it exists, it is more stable than a kprobe, but its arguments differ (inode, index, ra, req_count)
        Introduced starting with kernel v6.18
 */
static __always_inline int emit_readahead(struct readahead_control *ractl,
                                          unsigned long req_count,
                                          __u8 variant)
{
    const __u32 tid = get_tid();
    const __u32 pid = get_pid();
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;
    
    __u64 ino   = BPF_CORE_READ(ractl, mapping, host, i_ino);
    __u32 s_dev = BPF_CORE_READ(ractl, mapping, host, i_sb, s_dev);
    if (!page_in_scope(ino, s_dev))
        return 0;
    
    struct ra_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        logerr("failed to alloc readahead event");
        return 0;
    }
    e->ev_type = PAGE_CACHE_RA_EVENT;
    e->tid = tid;
    e->tgid = pid;
    e->variant = variant;                   /* 0 = sync, 1 = async */
    e->pad[0] = e->pad[1] = e->pad[2] = 0;
    e->ts = bpf_ktime_get_ns();
    e->i_ino = ino;
    e->index = BPF_CORE_READ(ractl, _index);
    e->nr_pages = req_count;
    get_ctx(tid, pid, &e->c);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* page_cache_sync_ra(ractl, req_count) */
SEC("kprobe/page_cache_sync_ra")
int BPF_KPROBE(on_page_cache_sync_ra,
               struct readahead_control *ractl,
               unsigned long req_count)
{
    return emit_readahead(ractl, req_count, 0);
}

/* page_cache_async_ra(ractl, folio, req_count) */
SEC("kprobe/page_cache_async_ra")
int BPF_KPROBE(on_page_cache_async_ra,
               struct readahead_control *ractl,
               struct folio *folio,
               unsigned long req_count)
{
    return emit_readahead(ractl, req_count, 1);
}

SEC("tp_btf/writeback_dirty_folio")
int BPF_PROG(on_writeback_dirty_folio, struct folio *folio, struct address_space *mapping)
{
    const __u32 tid = get_tid();
    const __u32 pid = get_pid();
    
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;
    
    __u64 ino = 0;
    __u32 s_dev = 0;
    if (mapping) {
        ino   = BPF_CORE_READ(mapping, host, i_ino);
        s_dev = BPF_CORE_READ(mapping, host, i_sb, s_dev);
    }
    
    struct ino_key k;
    __builtin_memset(&k, 0, sizeof(k));
    k.s_dev = s_dev;
    k.ino = ino;
    if (scope_active && !bpf_map_lookup_elem(&scoped_ino, &k))
        return 0;
    
    struct wb_dirty_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        logerr("failed to alloc writeback_dirty_folio event");
        return 0;
    }
    e->ev_type = WB_DIRTY_EVENT;
    e->tid = tid;
    e->tgid = pid;
    e->pad = 0;
    e->ts = bpf_ktime_get_ns();
    e->i_ino = ino;
#ifdef VMLINUX_HAS_PG_HEAD    
    e->order = folio_order_of(folio);
#else
    e->order = 0;
#endif    
    get_ctx(tid, pid, &e->c);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/block/block_rq_issue")
int on_block_rq_issue(struct trace_event_raw_block_rq *ctx)
{
    const __u32 tid = get_tid();
    const __u32 pid = get_pid();
    if (!bpf_map_lookup_elem(&tracked_pids, &pid)) {
        return 0;
    }
    if (!dev_in_scope(ctx->dev)) {
        return 0;
    }
    
    struct ds_key k;
    __builtin_memset(&k, 0, sizeof(k));
    k.dev = ctx->dev;  
    k.sector = ctx->sector;
    
    struct issue_rec r;  
    __builtin_memset(&r, 0, sizeof(r));
    r.ns = bpf_ktime_get_ns();
    r.tid = tid;
    r.tgid = pid;
    r.cpu = bpf_get_smp_processor_id();
    r.bytes = ctx->bytes;
    
    __s64 *gi_idx_v = bpf_map_lookup_elem(&gi_idx, &tid);
    if (gi_idx_v) {
        r.idx = *gi_idx_v;
    }
    __s64 *gi_wid_v = bpf_map_lookup_elem(&gi_wid, &tid);
    if (gi_wid_v) {
        r.wid = *gi_wid_v;    
    }
    __u8 *gi_in_v = bpf_map_lookup_elem(&gi_in, &tid);
    if (gi_in_v) {
        r.in_getitem = *gi_in_v;
    }
    __u64 *rank_v = bpf_map_lookup_elem(&rank, &pid);
    if (rank_v) {
        r.rank = *rank_v;
    }
    __s64 *cur_op_v = bpf_map_lookup_elem(&cur_op, &tid);
    if (cur_op_v) {
        r.op = *cur_op_v; 
    }
    __u8 *cur_op_in_v = bpf_map_lookup_elem(&cur_op_in, &tid);
    if (cur_op_in_v) {
        r.in_op = *cur_op_in_v;     
    }
    
    /*
     * Map-full detection. The stamps above share one key, so if the insert
     * failed (maps at capacity) this bio's completion cannot match and the
     * whole record is lost.
     * See also expired_issue_cnt in _monitor.c
     */
    if (bpf_map_update_elem(&issue, &k, &r, BPF_ANY)) {
        __sync_fetch_and_add(&block_rq_issue_unstamped, 1);
    }
    
    __sync_fetch_and_add(&block_rq_issue_seen, 1);
        
    return 0;
}

SEC("uprobe")
int BPF_UPROBE(on_so_set_rank, __s64 arg0)
{
    const __u32 pid = get_pid();
    const __u8 one = 1;
    const __u64 r = (__u64)arg0 + 1;     /* rank is stored as rank+1 */

    bpf_map_update_elem(&tracked_pids, &pid, &one, BPF_ANY);
    bpf_map_update_elem(&rank, &pid, &r, BPF_ANY);
    return 0;
}

SEC("uprobe")
int BPF_UPROBE(on_so_scope_dev, long dev)
{
    const __u32 pid = get_pid();
    const __u8 one = 1;

    /* Self-register, ungated: under a container the training process has
     * no tracked ancestor, so it registers itself here. */
    bpf_map_update_elem(&tracked_pids, &pid, &one, BPF_ANY);

    /* The dev id we receive is 64-bit; ours is 32-bit. Reject a value that would
     * be truncated, so it cannot match another device by accident. */
    if ((__u64)dev >> 32) {
        logerr("dev id larger than 32 bits");
        return 0;
    }
    
    __u32 d = (__u32)dev;
    __u32 major = d >> 20;
    bpf_map_update_elem(&scoped_dev, &d, &one, BPF_ANY);
    bpf_map_update_elem(&scoped_major, &major, &one, BPF_ANY);

    /* Set last, so another CPU never sees scope_active = 1 with empty maps. */
    scope_active = 1;
    return 0;
}

SEC("uprobe")
int BPF_UPROBE(on_so_scope_inode, long dev, long ino)
{
    const __u32 pid = get_pid();
    const __u8 one = 1;

    /* Self-register, ungated (same reason as so_scope_dev). */
    bpf_map_update_elem(&tracked_pids, &pid, &one, BPF_ANY);

    struct ino_key k;
    __builtin_memset(&k, 0, sizeof(k));
    //this transformation for dev is needed because diff dev encoding is applied for:
    //      enable.py lines 141-142 (major << 20) | minor (used by on_so_scope_dev)
    //      posix_fallback.py line 252 (used here)
    //TODO: if storage_overlay/marker.py scope_inode is changed into 
    //  lib.so_scope_inode((os.major(dev) << 20) | os.minor(dev), int(ino))
    // then we can use here k.s_dev = (__u32)dev;
    //On the other hand, Claude also thinks btrfs may not give same dev info from python and kernel...
     __u64 d = (__u64)dev;
    __u32 major = ((d >> 8) & 0xfff) | ((d >> 32) & 0xfffff000);
    __u32 minor = (d & 0xff) | ((d >> 12) & 0xffffff00);
    k.s_dev = (major << 20) | minor;
    k.ino = ino;
    bpf_map_update_elem(&scoped_ino, &k, &one, BPF_ANY);

    /* Set last, so another CPU never sees scope_active = 1 with an empty map. */
    scope_active = 1;
    return 0;
}

SEC("uprobe")
int BPF_UPROBE(on_so_op_exit, long op_id)
{
    const __u32 pid = get_pid();
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;

    const __u32 tid = get_tid();
    const __u8 zero = 0;
    bpf_map_update_elem(&cur_op_in, &tid, &zero, BPF_ANY);
    return 0;
}

SEC("uprobe")
int BPF_UPROBE(on_so_op_enter, long op_id)
{
    const __u32 pid = get_pid();
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;

    const __u32 tid = get_tid();
    const __s64 op = op_id;
    const __u8 one = 1;
    bpf_map_update_elem(&cur_op, &tid, &op, BPF_ANY);
    bpf_map_update_elem(&cur_op_in, &tid, &one, BPF_ANY);
    return 0;
}

SEC("uprobe")
int BPF_UPROBE(on_so_getitem_enter, long idx, long worker_id)
{
    const __u32 pid = get_pid();
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;
    
    const __u32 tid = get_tid();
    const __s64 i = idx;
    const __s64 w = worker_id;
    const __u8 one = 1;
    bpf_map_update_elem(&gi_idx, &tid, &i, BPF_ANY);
    bpf_map_update_elem(&gi_wid, &tid, &w, BPF_ANY);
    bpf_map_update_elem(&gi_in, &tid, &one, BPF_ANY);
    
    return 0;   
}

SEC("uprobe")
int BPF_UPROBE(on_so_getitem_exit, long idx, long worker_id)
{
    const __u32 pid = get_pid();
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;

    const __u32 tid = get_tid();
    const __u8 zero = 0;
    bpf_map_update_elem(&gi_in, &tid, &zero, BPF_ANY);
    return 0;
}

SEC("tp/nvme/nvme_setup_cmd")
int on_nvme_setup_cmd(struct trace_event_raw_nvme_setup_cmd *ctx)
{
    /* filter: opcode 0x01 (write) or 0x02 (read). No PID gate, no scope. */
    __u8 opcode = ctx->opcode;
    if (opcode != 0x01 && opcode != 0x02)
        return 0;

    /* cdw10..cdw12 are the first 12 bytes of the command-dword array.
     * Array fields in the context need a helper (see the requeue probe). */
    __u8 b[12];
    __builtin_memset(b, 0, sizeof(b));
    bpf_probe_read_kernel(b, sizeof(b), ctx->cdw10);

    __u32 cdw10 = (__u32)b[0] | ((__u32)b[1] << 8) | ((__u32)b[2] << 16) | ((__u32)b[3] << 24);
    __u32 cdw11 = (__u32)b[4] | ((__u32)b[5] << 8) | ((__u32)b[6] << 16) | ((__u32)b[7] << 24);
    __u32 cdw12 = (__u32)b[8] | ((__u32)b[9] << 8) | ((__u32)b[10] << 16) | ((__u32)b[11] << 24);

    struct nvme_io_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        logerr("failed to alloc nvme_setup_cmd event");
        return 0;
    }
    const __u32 tid = get_tid();
    const __u32 pid = get_pid();

    e->ev_type = NVME_IO_EVENT;
    e->tid = tid;
    e->tgid = pid;
    e->ts_setup = bpf_ktime_get_ns();
    e->slba = ((__u64)cdw11 << 32) | cdw10;
    e->nlb = cdw12 & 0xFFFF;
    e->ctrl_id = ctx->ctrl_id;
    e->qid = ctx->qid;
    e->cid = ctx->cid;
    e->nsid = ctx->nsid;
    e->opcode = opcode;
    e->pad0[0] = e->pad0[1] = e->pad0[2] = 0;
    __builtin_memset(e->disk, 0, sizeof(e->disk));
    bpf_probe_read_kernel(e->disk, sizeof(e->disk) - 1, ctx->disk);
    get_ctx(tid, pid, &e->c);
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}


char _license[] SEC("license") = "GPL";