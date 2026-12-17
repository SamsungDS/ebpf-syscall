#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <ctype.h>
#include <limits.h>

#include <sys/utsname.h>
#include <poll.h>
#include <sys/syscall.h>
#include <linux/types.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "hla_monitor.skel.h"

#include "hla_struct_types.h"

#define OUTPUT_FORMAT "F1"
#define OUTPUT_V_MAJOR 0
#define OUTPUT_V_MINOR 1

/* eBPF event ring buffer polling sleep timeout, in milliseconds */
#define RING_BUF_POLL_SLEEP_MS 200

/*Entries in BPF issue map are deleted when older than X seconds 
 *Their expiration is polled from monitor every Y seconds
 */
#define ISSUE_MAP_OLD_AGE_SEC 60ULL
#define ISSUE_MAP_POLL_AGE_SEC 10

/*Periodic output of Health information*/
#define HEALTH_POLL_SEC 5

#define MSG_ERR_PREFIX "hla_monitor ERROR"
#define MSG_WARN_PREFIX "hla_monitor WARNING"
#define MSG_INFO_PREFIX "hla_monitor INFO"

struct monitor_info {
    /*input args*/
    const char             *solib_path;
    FILE                   *jsonl_fd;
    unsigned int            root_pid; /*same type as key of tracked_pidsin BFP file*/
    
    /*output args*/
    
    struct hla_monitor_bpf *skel;
    struct ring_buffer     *rb;
    
    /*entries removed from issue map, as older than ISSUE_MAP_OLD_AGE_SEC*/
    unsigned long long      expired_issue_cnt; 
    
    /*so uprobes*/
    struct bpf_link        *so_getitem_enter_link;
    struct bpf_link        *so_set_rank_link;
    struct bpf_link        *so_scope_dev_link;
    struct bpf_link        *so_scope_inode_link;
    struct bpf_link        *so_op_exit_link;
    struct bpf_link        *so_op_enter_link;
    struct bpf_link        *so_getitem_exit_link;
    
    long                    page_size;
};

const char *LIBSTORAGE_OVERLAY_MARKER_PATH_DEFAULT 
    = "./build/libstorage_overlay_marker.so";
const char *JSONL_FILE_DEFAULT    
    = "./hla_monitor_log.jsonl";

/*Limit number of deletes from issue map in one pass, just for memory consumption reasons*/
#define ISSUE_MAP_TO_DELETE_ARR_SZ 50
static struct ds_key issue_map_to_delete_arr[ISSUE_MAP_TO_DELETE_ARR_SZ];
static volatile sig_atomic_t stop;

static void on_sig(int s) 
{ 
    (void)s; 
    fprintf(stderr, "%s: received SIGNAL\n", MSG_INFO_PREFIX);
    stop = 1; 
}

/* Returns a pidfd, or -1 on error (errno = ESRCH if the process is already gone). */
static int open_pidfd(unsigned int pid)
{
    return (int)syscall(SYS_pidfd_open, pid, 0);
}

/* Returns non-zero if process has exited */
static int pidfd_exited(int pidfd)
{
    struct pollfd p = { .fd = pidfd, .events = POLLIN };
    return poll(&p, 1, 0) > 0 && (p.revents & POLLIN);
}

/* true if the running kernel is at least major.minor; unknown counts as too old */
static int kernel_at_least(int want_major, int want_minor)
{
    struct utsname u;
    int major = 0, minor = 0;
    if (uname(&u) != 0 || sscanf(u.release, "%d.%d", &major, &minor) != 2)
        return 0;
    return major > want_major || (major == want_major && minor >= want_minor);
}

static void emit_ready(FILE *fd, unsigned int root_pid)
{
    fprintf(fd,
        "{\"event_type\": \"sidecar_ready\", \"root_pid\": %u}\n",
        root_pid);
    fflush(fd);
}

static void emit_capture_info(FILE *fd, struct monitor_info *minfo)
{
    if (!minfo)
        return;
    
    fprintf(fd,
        "{\"event_type\": \"capture_info\", "
        "\"format\": \"%s\", "
        "\"version\": \"%d.%d\", "
        "\"page_size\": %ld}\n",
        OUTPUT_FORMAT,
        OUTPUT_V_MAJOR, OUTPUT_V_MINOR,
        minfo->page_size);
}

static void emit_clock_anchor(FILE *fd, char *phase)
{
    struct timespec mono, real;
    clock_gettime(CLOCK_MONOTONIC, &mono);
    clock_gettime(CLOCK_REALTIME, &real);
    fprintf(fd,
        "{\"event_type\": \"clock_anchor\", \"phase\": \"%s\", \"realtime_ns\": %llu, "
        "\"monotonic_ns\": %llu}\n",
        phase,
        (unsigned long long)real.tv_sec * 1000000000ULL + real.tv_nsec,
        (unsigned long long)mono.tv_sec * 1000000000ULL + mono.tv_nsec);
}

/* The count is approximate. 
 * Probes insert and delete while you walk the map. 
 * If the current key is deleted, bpf_map_get_next_key restarts from first key 
 */
static unsigned int count_keys_by_ds_key(int fd, unsigned int cap)
{
    struct ds_key cur, next;
    unsigned int n = 0;
    int rc = bpf_map_get_next_key(fd, NULL, &next);
    while (rc == 0 && n < cap) { /* cap stops a restart loop */
        n++; 
        cur = next; 
        rc = bpf_map_get_next_key(fd, &cur, &next); 
    }
    return n;
}
 
static unsigned int count_issue_keys(struct hla_monitor_bpf *skel)
{
    int fd = bpf_map__fd(skel->maps.issue);
    const unsigned int cap = bpf_map__max_entries(skel->maps.issue);
    
    return count_keys_by_ds_key(fd, cap);
}

static unsigned int count_q_keys(struct hla_monitor_bpf *skel)
{
    int fd = bpf_map__fd(skel->maps.q_ns);
    const unsigned int cap = bpf_map__max_entries(skel->maps.q_ns);
    
    return count_keys_by_ds_key(fd, cap);
}

static unsigned int count_qmaj_keys(struct hla_monitor_bpf *skel)
{
    int fd = bpf_map__fd(skel->maps.qmaj_ns);
    const unsigned int cap = bpf_map__max_entries(skel->maps.qmaj_ns);
    
    return count_keys_by_ds_key(fd, cap);
}

static unsigned int count_g_keys(struct hla_monitor_bpf *skel)
{
    int fd = bpf_map__fd(skel->maps.g_ns);
    const unsigned int cap = bpf_map__max_entries(skel->maps.g_ns);
    
    return count_keys_by_ds_key(fd, cap);
}

static unsigned int count_i_keys(struct hla_monitor_bpf *skel)
{
    int fd = bpf_map__fd(skel->maps.i_ns);
    const unsigned int cap = bpf_map__max_entries(skel->maps.i_ns);
    
    return count_keys_by_ds_key(fd, cap);
}

static void evict_old_issues(struct monitor_info *minfo)
{
    if (!minfo)
        return;
    
    struct timespec mono;
    clock_gettime(CLOCK_MONOTONIC, &mono);
    if ((unsigned long long)mono.tv_sec < ISSUE_MAP_OLD_AGE_SEC) {
        return;
    }
    unsigned long long time_limit_ns = ((unsigned long long)mono.tv_sec - ISSUE_MAP_OLD_AGE_SEC) * 1000000000ULL + mono.tv_nsec;
    
    struct hla_monitor_bpf *skel = minfo->skel;
    const int fd = bpf_map__fd(skel->maps.issue);
    const unsigned int cap = bpf_map__max_entries(skel->maps.issue);
    struct ds_key cur, next;
    int to_delete_cnt;
    struct issue_rec rec;
    unsigned int n, passes = 0;
    
    do {
        to_delete_cnt = 0;
        n = 0;
        int rc = bpf_map_get_next_key(fd, NULL, &next);
        while (rc == 0 && n < cap) { /* cap stops a restart loop */
            n++;
            cur = next; 
            rc = bpf_map_get_next_key(fd, &cur, &next); 
            
            if (bpf_map_lookup_elem(fd, &cur, &rec) != 0)    /* gone since the walk began */
                continue;
                
            if (rec.ns < time_limit_ns) {
                memset(&issue_map_to_delete_arr[to_delete_cnt],0,sizeof(issue_map_to_delete_arr[to_delete_cnt]));
                issue_map_to_delete_arr[to_delete_cnt].dev = cur.dev;
                issue_map_to_delete_arr[to_delete_cnt].sector = cur.sector;
                to_delete_cnt++;
                if (to_delete_cnt >= ISSUE_MAP_TO_DELETE_ARR_SZ) {
                    break;
                }
            }
        }
        
        int i;
        for (i = 0; i < to_delete_cnt; i++) {
            if (bpf_map_lookup_elem(fd, &issue_map_to_delete_arr[i], &rec) == 0 && rec.ns < time_limit_ns) {
                if (bpf_map_delete_elem(fd, &issue_map_to_delete_arr[i]) == 0) {
                    minfo->expired_issue_cnt++;
                }
            }
        }
        passes++;
    } while (to_delete_cnt >= ISSUE_MAP_TO_DELETE_ARR_SZ && passes < 10);
}

/* Capture self-report.
 *
 * (dev, sector) maps only ever grow when an issue's completion fails to match, so a
 * rising count indicates a leak and a count pinned near max_map_keys means block_io has
 * stopped. @issue_ns stands in for the ten sibling @issue_* maps, which are inserted and
 * deleted in lockstep with it.
 *
 * include_counters must be true to count number of items in hashes
 *
 * If counting every time, with a full map (262144 keys), the walk would make
 *  262144 syscalls every 5 seconds...
 */
static void emit_capture_health(
    FILE *fd, 
    struct monitor_info *minfo,
    bool include_counters)
{
    struct timespec mono;
    int issue_cnt = -1, keys_q_cnt = -1, keys_qmaj_cnt = -1, keys_g_cnt = -1, keys_i_cnt = -1;
    
    if (!minfo || !minfo->skel) {
        return;
    }
    
    clock_gettime(CLOCK_MONOTONIC, &mono);
    if (include_counters) {
        issue_cnt = count_issue_keys(minfo->skel);
        keys_q_cnt = count_q_keys(minfo->skel);
        keys_qmaj_cnt = count_qmaj_keys(minfo->skel);
        keys_g_cnt = count_g_keys(minfo->skel);
        keys_i_cnt = count_i_keys(minfo->skel);
    }
    
    fprintf(fd,
        "{\"event_type\": \"capture_health\", \"ts\": %llu, \"max_map_keys\": %u, "
        "\"keys_issue\": %d, \"keys_q\": %d, \"keys_qmaj\": %d, \"keys_g\": %d, \"keys_i\": %d, "
        "\"block_rq_issue_seen\": %llu, \"block_rq_issue_unstamped\": %llu, "
        "\"block_rq_complete_emitted\": %llu, \"block_rq_requeue_seen\": %llu, "
        "\"block_rq_complete_seen\": %llu, \"block_rq_complete_no_issue\": %llu, "
        "\"expired_issue_cnt\": %llu, "
        "\"errstr_logged\": %llu, \"errstr_dropped\": %llu}\n",
        (unsigned long long)mono.tv_sec * 1000000000ULL + mono.tv_nsec,
        bpf_map__max_entries(minfo->skel->maps.issue),
        issue_cnt, keys_q_cnt, keys_qmaj_cnt, keys_g_cnt, keys_i_cnt, 
        (unsigned long long)minfo->skel->bss->block_rq_issue_seen,
        (unsigned long long)minfo->skel->bss->block_rq_issue_unstamped,
        (unsigned long long)minfo->skel->bss->block_rq_complete_emitted,
        (unsigned long long)minfo->skel->bss->block_rq_requeue_seen,
        (unsigned long long)minfo->skel->bss->block_rq_complete_seen,
        (unsigned long long)minfo->skel->bss->block_rq_complete_no_issue,
        minfo->expired_issue_cnt,
        minfo->skel->bss->errstr_logged, minfo->skel->bss->errstr_dropped);
        
    fflush(fd);
}

static int handle_errstr(
    void *ctx, 
    void *data, 
    size_t sz)
{
    char buf[ERR_STR_LEN + 1]; 
    
    struct monitor_info *minfo = (struct monitor_info *)ctx;
    
    if (minfo == NULL ||
        minfo->jsonl_fd == NULL ||
        data == NULL ||
        sz != ERR_STR_LEN) {
        fprintf(stderr, "%s: invalid BPF errstr received\n", MSG_ERR_PREFIX);
        return 0;
    }
    
    memcpy(buf, data, sz);
    buf[ERR_STR_LEN] = 0;
    fprintf(stderr, "%s: BPF error: %s", MSG_ERR_PREFIX, buf);
    fprintf(minfo->jsonl_fd, "{\"event_type\": \"error_msg\", \"error\": \"%s\"}\n", buf);
    
    return 0;
}

static int handle_event(
    void *ctx, 
    void *data, 
    size_t sz)
{
    struct monitor_info *minfo = (struct monitor_info *)ctx;
    unsigned int ev_type = *(const unsigned int *)data;
    
    if (minfo == NULL ||
        minfo->jsonl_fd == NULL ||
        data == NULL ||
        sz < sizeof(unsigned int)) {
        fprintf(stderr, "%s: invalid BPF event received\n", MSG_ERR_PREFIX);
        return 0;
    }
    
    switch (ev_type) { 
        case WB_DIRTY_EVENT:
            if (sz >= sizeof(struct wb_dirty_event)) {
                const struct wb_dirty_event *e = data;
                fprintf(minfo->jsonl_fd,
                    "{\"event_type\": \"writeback_dirty\", \"ts\": %llu, \"i_ino\": %llu, "
                    "\"bytes\": %ld, \"tid\": %u, \"tgid\": %u, \"in_getitem\": %u, "
                    "\"idx\": %lld, \"worker_id\": %lld, \"in_op\": %u, \"op_id\": %lld, "
                    "\"src_rank\": %lld}\n",
                    e->ts, e->i_ino, minfo->page_size << e->order, e->tid, e->tgid, e->c.in_getitem,
                    e->c.idx, e->c.wid, e->c.in_op, e->c.op, e->c.src_rank);
            }
            break;
        case PAGE_CACHE_RA_EVENT:
            if (sz >= sizeof(struct ra_event)) {
                const struct ra_event *e = data;
                fprintf(minfo->jsonl_fd,
                    "{\"event_type\": \"readahead\", \"variant\": \"%s\", \"ts\": %llu, "
                    "\"i_ino\": %llu, \"index\": %llu, \"nr_pages\": %llu, \"tid\": %u, "
                    "\"tgid\": %u, \"in_getitem\": %u, \"idx\": %lld, \"worker_id\": %lld, "
                    "\"in_op\": %u, \"op_id\": %lld, \"src_rank\": %lld}\n",
                    e->variant ? "async" : "sync", e->ts, e->i_ino, e->index,
                    e->nr_pages, e->tid, e->tgid, e->c.in_getitem, e->c.idx,
                    e->c.wid, e->c.in_op, e->c.op, e->c.src_rank);
            }
            break;
        case MMAP_FILL_EVENT:
            if (sz >= sizeof(struct mmap_fill_event)) {
                const struct mmap_fill_event *e = data;
                fprintf(minfo->jsonl_fd,
                    "{\"event_type\": \"mmap_fill\", \"ts\": %llu, \"i_ino\": %llu, "
                    "\"s_dev\": %u, \"index\": %llu, \"bytes\": %ld, \"tid\": %u, "
                    "\"tgid\": %u, \"in_getitem\": %u, \"idx\": %lld, \"worker_id\": %lld, "
                    "\"in_op\": %u, \"op_id\": %lld, \"src_rank\": %lld}\n",
                    e->ts, e->i_ino, e->s_dev, e->index, minfo->page_size << e->order, e->tid, e->tgid,
                    e->c.in_getitem, e->c.idx, e->c.wid, e->c.in_op, e->c.op,
                    e->c.src_rank);
            }
            break;
        case BLOCK_REQUEUE_EVENT:
            if (sz >= sizeof(struct rq_requeue_event)) {
                const struct rq_requeue_event *e = data;
                fprintf(minfo->jsonl_fd,
                    "{\"event_type\": \"block_requeue\", \"ts\": %llu, \"dev\": \"%u:%u\", "
                    "\"sector\": %llu, \"nr_sectors\": %u, \"rwbs\": \"%s\", \"cpu\": %u, "
                    "\"tid\": %u, \"tgid\": %u, \"in_getitem\": %u, \"idx\": %lld, "
                    "\"worker_id\": %lld, \"in_op\": %u, \"op_id\": %lld, \"src_rank\": %lld}\n",
                    e->ts, e->dev >> 20, e->dev & 0xfffff, e->sector, e->nr_sector,
                    e->rwbs, e->cpu, e->tid, e->tgid, e->c.in_getitem, e->c.idx,
                    e->c.wid, e->c.in_op, e->c.op, e->c.src_rank);
            }
            break;
        case BLOCK_IO_EVENT:
            if (sz >= sizeof(struct block_io_event)) {
                const struct block_io_event *e = data;
                fprintf(minfo->jsonl_fd,
                    "{\"event_type\": \"block_io\", \"ts_queue\": %llu, \"ts_getrq\": %llu, "
                    "\"ts_insert\": %llu, \"ts_issue\": %llu, \"ts_complete\": %llu, "
                    "\"dev\": \"%u:%u\", \"sector\": %llu, \"nr_sectors\": %u, \"bytes\": %u, "
                    "\"rwbs\": \"%s\", \"error\": %d, \"cpu\": %u, \"tid\": %u, \"tgid\": %u, "
                    "\"in_getitem\": %u, \"idx\": %lld, \"worker_id\": %lld, \"in_op\": %u, "
                    "\"op_id\": %lld, \"src_rank\": %lld}\n",
                    e->ts_queue, e->ts_getrq, e->ts_insert, e->ts_issue, e->ts_complete,
                    e->dev >> 20, e->dev & 0xfffff, e->sector, e->nr_sector, e->bytes,
                    e->rwbs, e->error, e->cpu, e->tid, e->tgid, e->c.in_getitem,
                    e->c.idx, e->c.wid, e->c.in_op, e->c.op, e->c.src_rank);
            }
            break;
        case NVME_IO_EVENT:
            if (sz >= sizeof(struct nvme_io_event)) {
                const struct nvme_io_event *e = data;
                fprintf(minfo->jsonl_fd,
                    "{\"event_type\": \"nvme_io\", \"ts_setup\": %llu, \"ts_complete\": 0, "
                    "\"disk\": \"%s\", \"ctrl_id\": %d, \"qid\": %d, \"cid\": %d, "
                    "\"opcode\": %u, \"nsid\": %u, \"slba\": %llu, \"nlb\": %llu, "
                    "\"status\": 0, \"result\": 0, \"retries\": 0, \"tid\": %u, \"tgid\": %u, "
                    "\"in_getitem\": %u, \"idx\": %lld, \"worker_id\": %lld, \"in_op\": %u, "
                    "\"op_id\": %lld, \"src_rank\": %lld}\n",
                    e->ts_setup, e->disk, e->ctrl_id, e->qid, e->cid, e->opcode,
                    e->nsid, e->slba, e->nlb, e->tid, e->tgid, e->c.in_getitem,
                    e->c.idx, e->c.wid, e->c.in_op, e->c.op, e->c.src_rank);
            }
            break;
            
        case NVME_IO_EVENT2_CMD:
            if (sz >= sizeof(struct tp_cmd_event)) {
                const struct tp_cmd_event *e = data;
                fprintf(minfo->jsonl_fd,
                    "{\"event_type\": \"nvme_io_cmd\", \"ts_setup\": %llu, "
                    "\"disk\": \"%s\", \"qid\": %d, \"cid\": %d, "
                    "\"opcode\": %u, \"nsid\": %u, \"slba\": %llu, \"nlb\": %u, "
                    "\"tid\": %u, \"tgid\": %u, "
                    "\"in_getitem\": %u, \"idx\": %lld, \"worker_id\": %lld, \"in_op\": %u, "
                    "\"op_id\": %lld, \"kseq\": %llu, \"src_rank\": %lld}\n",
                    e->ts, e->disk, e->qid, e->cid, e->nvme_opcode,
                    e->nsid, e->slba, e->nlb_zero, e->tid, e->tgid, e->c.in_getitem,
                    e->c.idx, e->c.wid, e->c.in_op, e->c.op, e->kseq, e->c.src_rank);
            }
            break;
        case NVME_IO_EVENT2_CMP:
            if (sz >= sizeof(struct tp_cmp_event)) {
                const struct tp_cmp_event *e = data;
                fprintf(minfo->jsonl_fd,
                    "{\"event_type\": \"nvme_io_cmp\", \"ts_complete\": %llu, \"lat_ns\": %llu, "
                    "\"disk\": \"%s\", \"qid\": %d, \"cid\": %d, \"nsid\": %u, "
                    "\"status\": %u, \"result\": %llu, \"retries\": %u, "
                    "\"kseq\": %llu}\n",
                    e->ts, e->lat_ns, e->disk, e->qid, e->cid, 
                    e->nsid, e->status, e->result, e->retries, e->kseq);
            }
            break;
            
        default:
            fprintf(stderr, "%s: invalid event %u received\n", 
                            MSG_ERR_PREFIX, ev_type);
            break;
    }
    
    return 0;
}

int setup_so_uprobes(struct monitor_info *minfo)
{
    if (minfo == NULL ||
        minfo->solib_path == NULL) {
        fprintf(stderr, "%s: invalid args in setup_so_uprobes()\n",
                        MSG_ERR_PREFIX); 
        return 1;
    }
    
    /* so_getitem_enter */
    LIBBPF_OPTS(
        /* opts (of type struct bpf_uprobe_opts) gets defined by this */
        bpf_uprobe_opts, so_getitem_enter_opts, 
        /* no slashes = library is resolved by LD_LIBRARY_PATH search paths */
        .func_name = "so_getitem_enter", 
        .retprobe = false);
    minfo->so_getitem_enter_link = bpf_program__attach_uprobe_opts(
        minfo->skel->progs.on_so_getitem_enter, -1 /* -1 = all processes */,
        minfo->solib_path, 0, &so_getitem_enter_opts);
        
    /* so_set_rank */
    LIBBPF_OPTS(
        bpf_uprobe_opts, so_set_rank_opts,
        .func_name = "so_set_rank",
        .retprobe = false);
    minfo->so_set_rank_link = bpf_program__attach_uprobe_opts(
        minfo->skel->progs.on_so_set_rank, -1,
        minfo->solib_path, 0, &so_set_rank_opts);
        
    /* so_scope_dev */
    LIBBPF_OPTS(
        bpf_uprobe_opts, so_scope_dev_opts,
        .func_name = "so_scope_dev",
        .retprobe = false);
    minfo->so_scope_dev_link = bpf_program__attach_uprobe_opts(
        minfo->skel->progs.on_so_scope_dev, -1,
        minfo->solib_path, 0, &so_scope_dev_opts);
        
    /* so_scope_inode */
    LIBBPF_OPTS(
        bpf_uprobe_opts, so_scope_inode_opts,
        .func_name = "so_scope_inode",
        .retprobe = false);
    minfo->so_scope_inode_link = bpf_program__attach_uprobe_opts(
        minfo->skel->progs.on_so_scope_inode, -1,
        minfo->solib_path, 0, &so_scope_inode_opts);
        
    /* so_op_exit */
    LIBBPF_OPTS(
        bpf_uprobe_opts, so_op_exit_opts,
        .func_name = "so_op_exit",
        .retprobe = false);
    minfo->so_op_exit_link = bpf_program__attach_uprobe_opts(
        minfo->skel->progs.on_so_op_exit, -1,
        minfo->solib_path, 0, &so_op_exit_opts);
        
    /* so_op_enter */
    LIBBPF_OPTS(
        bpf_uprobe_opts, so_op_enter_opts,
        .func_name = "so_op_enter",
        .retprobe = false);
    minfo->so_op_enter_link = bpf_program__attach_uprobe_opts(
        minfo->skel->progs.on_so_op_enter, -1,
        minfo->solib_path, 0, &so_op_enter_opts);
        
    /* so_getitem_exit */
    LIBBPF_OPTS(
        bpf_uprobe_opts, so_getitem_exit_opts,
        .func_name = "so_getitem_exit",
        .retprobe = false);
    minfo->so_getitem_exit_link = bpf_program__attach_uprobe_opts(
        minfo->skel->progs.on_so_getitem_exit, -1,
        minfo->solib_path, 0, &so_getitem_exit_opts);
        
    if (!minfo->so_getitem_enter_link ||
        !minfo->so_set_rank_link ||
        !minfo->so_scope_dev_link ||
        !minfo->so_scope_inode_link ||
        !minfo->so_op_exit_link ||
        !minfo->so_op_enter_link ||
        !minfo->so_getitem_exit_link) {
        fprintf(stderr, "%s: .so attach failed (is STORAGE_OVERLAY_MARKER_PATH "
                "environ var set?)\n",
                MSG_ERR_PREFIX);
        return 2;
    }
    
    return 0;
}

/* returns 0 for success, cleans mess up in case of failure */
int setup_monitor(struct monitor_info *minfo)
{
    if (minfo == NULL) {
        return 1;
    }
    if (minfo->solib_path == NULL ||
        minfo->jsonl_fd == NULL) {
        fprintf(stderr, "%s: invalid args in setup_monitor()\n",
                        MSG_ERR_PREFIX); 
        return 1;
    }
    
    minfo->skel = hla_monitor_bpf__open(); /* allocates memory */
    if (!minfo->skel) { 
        fprintf(stderr, "%s: BPF open failed\n", MSG_ERR_PREFIX); 
        return 1; 
    }
    
    if (!kernel_at_least(5, 16)) {
        fprintf(stderr, "%s: kernel < 5.16, nvme_setup_cmd probe disabled. Aborting\n",
                MSG_ERR_PREFIX);
        //bpf_program__set_autoload(minfo->skel->progs.on_nvme_setup_cmd, false);
        return 2;
    }
    
    minfo->expired_issue_cnt = 0;
    /*BEGIN block from .bt, see also root_pid below, after load*/
    /* set plain vars */
    minfo->skel->bss->block_rq_issue_seen = 0;
    minfo->skel->bss->block_rq_issue_unstamped = 0;
    minfo->skel->bss->block_rq_complete_emitted = 0;
    minfo->skel->bss->block_rq_requeue_seen = 0;
    if (hla_monitor_bpf__load(minfo->skel)) {
        fprintf(stderr, "%s: BPF load failed (need root + tracepoints in BTF)\n",
                MSG_ERR_PREFIX);
        hla_monitor_bpf__destroy(minfo->skel);
        minfo->skel = NULL;
        return 2;
    }
    /* set root_pid into BPF, this must be done after load */
    fprintf(stderr, "%s: received root_pid %u\n", MSG_INFO_PREFIX, minfo->root_pid);
    const unsigned char oneC = 1; /*same type as value of tracked_pidsin BFP file*/
    if (bpf_map_update_elem(bpf_map__fd(minfo->skel->maps.tracked_pids), 
            &minfo->root_pid, &oneC, BPF_ANY)) {
        fprintf(stderr, "%s: could not initialize tracked_pids in BPF\n",
                MSG_ERR_PREFIX);
        hla_monitor_bpf__destroy(minfo->skel);
        minfo->skel = NULL;
        return 2;
    }
    if (hla_monitor_bpf__attach(minfo->skel)) {
        fprintf(stderr, "%s: BPF attach failed (need root + tracepoints in BTF)\n",
                MSG_ERR_PREFIX);
        hla_monitor_bpf__destroy(minfo->skel);
        minfo->skel = NULL;
        return 2;
    }
    
    if (setup_so_uprobes(minfo) != 0) {
        bpf_link__destroy(minfo->so_getitem_enter_link);
        bpf_link__destroy(minfo->so_set_rank_link);
        minfo->so_getitem_enter_link = NULL;
        minfo->so_set_rank_link = NULL;
        hla_monitor_bpf__destroy(minfo->skel);
        minfo->skel = NULL;
        return 3;
    }
    
    minfo->rb = ring_buffer__new(bpf_map__fd(minfo->skel->maps.events), 
        handle_event, minfo, NULL);
    if (!minfo->rb) { 
        fprintf(stderr, "%s: BPF ringbuf failed\n", MSG_ERR_PREFIX); 
        hla_monitor_bpf__destroy(minfo->skel); 
        minfo->skel = NULL;
        return 2; 
    }
    
    if (ring_buffer__add(minfo->rb, bpf_map__fd(minfo->skel->maps.errstr),
        handle_errstr, minfo) < 0) {
        fprintf(stderr, "%s: BPF ringbuf failed\n", MSG_ERR_PREFIX); 
        ring_buffer__free(minfo->rb);
        hla_monitor_bpf__destroy(minfo->skel); 
        minfo->skel = NULL;
        return 2; 
    }
    
    minfo->page_size = sysconf(_SC_PAGESIZE);
    if (minfo->page_size <= 0) {
        minfo->page_size = 4096;
    }

    return 0;
}

void teardown_monitor(struct monitor_info *minfo)
{
    if (minfo == NULL) {
        return;
    }
    
    ring_buffer__free(minfo->rb);    
    bpf_link__destroy(minfo->so_getitem_enter_link);
    bpf_link__destroy(minfo->so_set_rank_link);
    hla_monitor_bpf__destroy(minfo->skel);
}

/* returns 0 for success 
 * writes into root_pid and jsonl_path
 */
int parse_cmdline_args(
    int argc, 
    char **argv,
    unsigned int *root_pid,
    const char **jsonl_path,
    const char **so_path
    )
{
    char received_root_pid = 0;
    if (argc < 2 ||
        root_pid == NULL ||
        jsonl_path == NULL) {
        fprintf(stderr, "%s: Invalid cmd line, use %s -h for help\n", 
                MSG_ERR_PREFIX, argv[0]);
        return 1;
    }

    for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
			fprintf(stderr, "%s: usage: %s --root_pid PID "
                            "[--jsonl PATH/FILE.jsonl] [--marker_so PATH/FILE.so]\n", 
                            MSG_INFO_PREFIX, argv[0]);
			return 1;
		} else if (!strcmp(argv[i], "--root_pid") && ((i+1) < argc)) {
            *root_pid = (unsigned int)atoi(argv[++i]);
            received_root_pid = 1;
        }
		else if (!strcmp(argv[i], "--jsonl") && ((i+1) < argc)) {
            *jsonl_path = argv[++i];
        }
        else if (!strcmp(argv[i], "--marker_so") && ((i+1) < argc)) {
            *so_path = argv[++i];
        }
		else { 
            fprintf(stderr, "%s: unknown arg %s\n", MSG_WARN_PREFIX, argv[i]); 
            return 2; 
        }
	}
    if (!received_root_pid) {
        fprintf(stderr, "%s: --root_pid is a mandatory arg\n", MSG_ERR_PREFIX); 
        return 2; 
    }

    return 0;
}

int main(
    int argc, 
    char **argv)
{
    FILE *jsonl_fd;
    const char *jsonl = JSONL_FILE_DEFAULT;
    const char *solib_path = getenv("STORAGE_OVERLAY_MARKER_PATH");
    unsigned int root_pid;
    
    if (parse_cmdline_args(argc, argv, &root_pid , &jsonl, &solib_path) != 0) {
        return 1;
    }
    
    fprintf(stderr, "%s: Monitor format %s version %d.%d\n",
            MSG_INFO_PREFIX, OUTPUT_FORMAT, OUTPUT_V_MAJOR, OUTPUT_V_MINOR);
    
    jsonl_fd = fopen(jsonl, "w");
    if (!jsonl_fd) { 
        fprintf(stderr, "%s: log file open failed\n", MSG_ERR_PREFIX); 
        return 1;
    }
    
    if (solib_path == NULL) {
        solib_path = LIBSTORAGE_OVERLAY_MARKER_PATH_DEFAULT;
    }
    
    struct monitor_info minfo = {0};
    minfo.solib_path = solib_path;
    minfo.jsonl_fd = jsonl_fd;
    minfo.root_pid = root_pid;
    if (setup_monitor(&minfo) != 0) {
        return 1;
    }
    fprintf(stderr, "%s: attached\n", MSG_INFO_PREFIX);
    
    signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
    
    /* monitor root-pid existence at monitor startup */
    int root_pidfd = open_pidfd(root_pid);
    if (root_pidfd < 0) {
        if (errno == ESRCH) {
            fprintf(stderr, "%s: root pid %u not active "
                            "at monitor start\n", MSG_WARN_PREFIX, root_pid);
        } 
        else {
            fprintf(stderr, "%s: cannot watch root pid (error %s)\n",
                            MSG_WARN_PREFIX, strerror(errno));
        }
        stop = 1; /* nothing to monitor */
    }
    
    /*jsonl-formatted stdout is expected to be consumed for ready and periodic
     *health events, BPF and clock_synch entries are output directly to 
     *jsonl file, progress and errors are expected on stderr
     */
    emit_ready(stdout, root_pid);
    emit_clock_anchor(jsonl_fd, "start");
    emit_capture_info(jsonl_fd, &minfo);
    time_t t0 = time(NULL), last_health = t0, last_issue_sweep = t0;
    
    while (!stop) {
        int n = ring_buffer__poll(minfo.rb, RING_BUF_POLL_SLEEP_MS);
        if (n < 0 && n != -EINTR) {
            break;
        }
        if (root_pidfd >= 0 && pidfd_exited(root_pidfd)) {
            fprintf(stderr, "%s: root pid exited; stopping this monitor\n", 
                    MSG_INFO_PREFIX);
            ring_buffer__consume(minfo.rb);    /* drain events already queued */
            break;
        }
        
        time_t now = time(NULL);
        if (difftime(now, last_issue_sweep) >= ISSUE_MAP_POLL_AGE_SEC) { 
            evict_old_issues(&minfo);
            last_issue_sweep = now; 
        }
        if (difftime(now, last_health) >= HEALTH_POLL_SEC)  { 
            emit_capture_health(stdout, &minfo, true); 
            last_health = now; 
        }
    }
    if (root_pidfd >= 0)
        close(root_pidfd);
    
    /*display tracked PIDs at exit*/
    {
        int fd = bpf_map__fd(minfo.skel->maps.tracked_pids);
        const unsigned int cap = bpf_map__max_entries(minfo.skel->maps.tracked_pids);
        __u32 cur, next;
        __u8 val;
        unsigned int n = 0;
        
        fprintf(stderr, "%s: tracked_pids at exit:", MSG_INFO_PREFIX);
        int rc = bpf_map_get_next_key(fd, NULL, &next);
        while (rc == 0 && n < cap) {      /* cap stops a restart loop, see below */
            if (bpf_map_lookup_elem(fd, &next, &val) == 0)
                fprintf(stderr, " %u", next);
            n++;
            cur = next;
            rc = bpf_map_get_next_key(fd, &cur, &next);
        }
        fprintf(stderr, " (%u entries)\n", n);
    }
    
    emit_clock_anchor(jsonl_fd, "end");
    emit_capture_health(jsonl_fd, &minfo, true);
    emit_capture_health(stdout, &minfo, true);
    
    teardown_monitor(&minfo);
    
    fclose(jsonl_fd);
    
    fprintf(stderr, "%s: finished succesfully\n", MSG_INFO_PREFIX);
    
    return 0;
}
