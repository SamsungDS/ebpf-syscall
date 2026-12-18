#ifndef HLA_STRUCT_TYPES__H
#define HLA_STRUCT_TYPES__H

#define ERR_STR_LEN 128

#define WB_DIRTY_EVENT 1
#define PAGE_CACHE_RA_EVENT 2
#define MMAP_FILL_EVENT 3
#define BLOCK_REQUEUE_EVENT 4
#define BLOCK_IO_EVENT 5
#define NVME_IO_EVENT 6

/*as this is used as key for BPF map, padding and zeroing it are important*/
struct ino_key {
    __u32 s_dev;
    __u32 pad;                  /* always 0 */
    __u64 ino;
};

/*as this is used as key for BPF map, padding and zeroing it are important*/
struct ds_key {
    __u32 dev;
    __u32 pad;                  /* always 0 */
    __u64 sector;
};

struct ctx_stamp {
    __s64 idx;                  /* @gi_idx[tid]   */
    __s64 wid;                  /* @gi_wid[tid]   */
    __s64 op;                   /* @cur_op[tid]   */
    __s64 src_rank;             /* @rank[pid] - 1 */
    __u8  in_getitem;           /* @gi_in[tid]    */
    __u8  in_op;                /* @cur_op_in[tid] */
    __u8  pad[6];
};                              /* 40 bytes */

struct mmap_fill_event {
    __u32 ev_type;              /* MMAP_FILL_EVENT */
    __u32 tid;
    __u64 ts;
    __u64 i_ino;
    __u64 index;
    __u32 s_dev;
    __u32 tgid;
    __u32 order;
     __u32 pad;                  /* always 0 */
    struct ctx_stamp c;
};                              /* 88 bytes, no implicit padding */

struct nvme_io_event {
    __u32 ev_type;              /* NVME_IO_EVENT */
    __u32 tid;
    __u64 ts_setup;
    __u64 slba;                 /* starting LBA, from cdw10/cdw11 */
    __u64 nlb;                  /* zero-based block count, cdw12 & 0xFFFF */
    __s32 ctrl_id;
    __s32 qid;
    __s32 cid;
    __u32 nsid;
    __u32 tgid;
    __u8  opcode;
    __u8  pad0[3];
    char  disk[32];
    struct ctx_stamp c;
};                              /* 128 bytes, no implicit padding */

struct block_io_event {
    __u32 ev_type;              /* BLOCK_IO_EVENT */
    __u32 tid;                  /* from the issue record */
    __u64 ts_queue;
    __u64 ts_getrq;
    __u64 ts_insert;
    __u64 ts_issue;
    __u64 ts_complete;
    __u64 sector;
    __u32 dev;
    __u32 nr_sector;
    __u32 bytes;                /* issue-time bytes, as in the .bt */
    __s32 error;
    __u32 cpu;                  /* issue-time cpu */ //TODO: why capturing it?
    __u32 tgid;
    char  rwbs[16];
    struct ctx_stamp c;
};                              /* 136 bytes, no implicit padding */

struct rq_requeue_event {
    __u32 ev_type;              /* BLOCK_REQUEUE_EVENT */
    __u32 tid;
    __u64 ts;
    __u64 sector;
    __u32 dev;                  /* kernel dev_t: major = dev >> 20, minor = dev & 0xfffff */
    __u32 nr_sector;
    __u32 tgid;
    __u32 cpu;                  //TODO: why capturing it?
    char  rwbs[16];             /* 10 bytes copied, rest zero */
    struct ctx_stamp c;
};                              /* 96 bytes, no implicit padding */

struct issue_rec {
    __u64 ns;                   /* @issue_ns, from bpf_ktime_get_ns() */
    __s64 idx;                  /* @issue_idx */
    __s64 wid;                  /* @issue_wid */
    __s64 op;                   /* @issue_op */
    __u64 rank;                 /* @issue_rank (rank + 1, as in the .bt) */
    __u32 tid;                  /* @issue_tid */
    __u32 tgid;                 /* @issue_tgid */
    __u32 cpu;                  /* @issue_cpu */ //TODO: why capturing it?
    __u32 bytes;                /* @issue_bytes */
    __u8  in_getitem;           /* @issue_in */
    __u8  in_op;                /* @issue_op_in */
    __u8  pad2[6];
};

struct wb_dirty_event {
    __u32 ev_type;              /* WB_DIRTY_EVENT */
    __u32 tid;
    __u64 ts;
    __u64 i_ino;
    __u32 tgid;
    __u32 pad;
    __u32 order;
    __u32 pad2;                 /* always 0 */
    struct ctx_stamp c;
};                              /* 80 bytes, no implicit padding */

struct ra_event {
    __u32 ev_type;              /* PAGE_CACHE_RA_EVENT */
    __u32 tid;
    __u64 ts;
    __u64 i_ino;
    __u64 index;                /* ractl->_index */
    __u64 nr_pages;             /* req_count */
    __u32 tgid;
    __u8  variant;              /* 0 = sync, 1 = async */
    __u8  pad[3];
    struct ctx_stamp c;
};                              /* 88 bytes, no implicit padding */

#endif /* HLA_STRUCT_TYPES__H */