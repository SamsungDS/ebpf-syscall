//go:build ignore
//
// nvme_tp_monitor.bpf.c — driver-level NVMe command capture via the nvme
// tracepoints (tp_btf/nvme_setup_cmd + tp_btf/nvme_complete_rq).
//
// Why this exists alongside nvme_uring_cmd_monitor: the tracepoints fire for
// EVERY nvme request regardless of submission path — io_uring_cmd
// passthrough, GDS/nvidia-fs, POSIX file IO, block IO — so transports with no
// io_uring user_data channel (NIXL/GDS, POSIX backends) become traceable with
// the same JSONL dialect. The cost: no user_data, so no in-band trace_id —
// object attribution happens offline by LBA-range join against the semantic
// trace (kvio2perfetto --join-by-offset). It also double-covers the
// passthrough path, cross-validating the uring monitor's completion latencies
// from an independent hook.
//
// Pairing: hash map keyed on the struct request pointer — inserted at setup,
// lookup+delete at complete, latency computed in kernel (same pattern as the
// uring monitor's ioucmd map).
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EV_CMD 0
#define EV_CMP 1

/* On kernels where nvme_core is a module, its types are absent from
 * vmlinux.h. Declare minimal CO-RE mirrors in that case. Kernels with
 * nvme_core built in already provide the real declarations in vmlinux.h.
 * The Makefile detects that latter case and defines
 * NVMETP_VMLINUX_HAS_NVME_TYPES. */
#ifndef NVMETP_VMLINUX_HAS_NVME_TYPES
struct nvme_common_command {
	__u8  opcode;
	__u8  flags;
	__u16 command_id;
	__u32 nsid;
} __attribute__((preserve_access_index));

struct nvme_rw_command {
	__u8  opcode;
	__u64 slba;
	__u16 length;
	__u16 control;
} __attribute__((preserve_access_index));

struct nvme_dsm_cmd {
	__u8  opcode;
	__u32 nr;
	__u32 attributes;
} __attribute__((preserve_access_index));

struct nvme_command {
	union {
		struct nvme_common_command common;
		struct nvme_rw_command rw;
		struct nvme_dsm_cmd dsm;
	};
} __attribute__((preserve_access_index));

struct nvme_request {
	struct nvme_command *cmd;
	__u16 status;
	__u8  retries;
} __attribute__((preserve_access_index));
#endif

/* NVM command set opcodes that the decoder treats by name.  The read
 * and write family carries an LBA range in rw.slba and rw.length.
 * Flush carries no range and no data.  Dataset Management carries a
 * count of 16-byte range descriptors, not an LBA range of its own, so
 * rw.slba and rw.length are not read for it. */
#define NVME_OP_FLUSH        0x00
#define NVME_OP_WRITE        0x01
#define NVME_OP_READ         0x02
#define NVME_OP_WRITE_UNCOR  0x04
#define NVME_OP_COMPARE      0x05
#define NVME_OP_WRITE_ZEROES 0x08
#define NVME_OP_DSM          0x09
#define NVME_OP_VERIFY       0x0c
#define NVME_OP_ZONE_APPEND  0x7d

/* What the decoder read from the command; reported per record so a
 * consumer never has to guess whether slba and nlb mean anything. */
#define GEOM_NONE  0   /* no range decoded: flush, or an opcode not listed */
#define GEOM_RANGE 1   /* slba and nlb are the command's LBA range */
#define GEOM_DSM   2   /* dsm_nr and dsm_attr are valid; no single range */

struct tp_cmd_event {
	__u32 ev_type;      /* EV_CMD */
	__u32 nsid;
	__u64 ts;
	__u64 slba;         /* rw.slba (0 for non-rw commands) */
	__u32 nlb_zero;     /* rw.length (zero-based) */
	__u32 hwq;          /* req->mq_hctx->queue_num */
	__s32 cid;          /* req->tag */
	__u8  nvme_opcode;
	__u8  geom;         /* GEOM_* */
	__u16 control;      /* rw.control, CPU order; valid when geom == GEOM_RANGE */
	char  disk[16];     /* req->q->disk->disk_name, e.g. nvme1n1 */
	__u64 kseq;         /* per-capture command number assigned at setup */
	__u32 dsm_nr;       /* zero-based descriptor count; valid for GEOM_DSM */
	__u32 dsm_attr;     /* DSM attributes; bit 2 is deallocate */
};

struct tp_cmp_event {
	__u32 ev_type;      /* EV_CMP */
	__u32 status;       /* nvme_request status (0 = success) */
	__u64 ts;
	__u64 lat_ns;
	__u32 hwq;
	__s32 cid;
	__u64 kseq;         /* the setup record this completion belongs to */
	__u32 nsid;
	__u8  retries;      /* nvme_request.retries at completion */
	__u8  _pad[3];
	char  disk[16];
};

/* What the setup probe keeps for the completion probe.  Carrying the
 * command number, namespace and disk across lets a completion name its
 * own setup record, so a consumer does not pair by (hwq, cid), a key
 * the driver reuses. */
struct inflight_val {
	__u64 ts;
	__u64 kseq;
	__u32 nsid;
	char  disk[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 * 1024 * 1024);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);           /* struct request pointer */
	__type(value, struct inflight_val);
} inflight SEC(".maps");

__u64 dropped;
__u64 inflight_fail;    /* setups that could not be remembered: no completion follows */
__u64 next_kseq;
volatile const char targ_disk[16];   /* empty = capture all disks */

SEC("tp_btf/nvme_setup_cmd")
int BPF_PROG(nvme_setup, struct request *req, struct nvme_command *cmd)
{
	if (!req || !cmd)
		return 0;   /* tp_btf args are _or_null — verifier requires the check */

	char disk[16] = {};
	struct gendisk *d = BPF_CORE_READ(req, q, disk);
	if (d)
		bpf_probe_read_kernel_str(disk, sizeof(disk), d->disk_name);
	/* in-kernel disk filter: a request that never enters the inflight map
	 * emits neither cmd nor cmp — foreign disks (the OS drive) cannot leak
	 * into either stream or pollute latency distributions. */
	if (targ_disk[0]) {
		for (int i = 0; i < 16; i++) {
			if (targ_disk[i] != disk[i])
				return 0;
			if (!targ_disk[i])
				break;
		}
	}

	__u64 now = bpf_ktime_get_ns();
	__u64 key = (__u64)(unsigned long)req;
	struct inflight_val val = {};
	val.ts = now;
	val.kseq = __sync_fetch_and_add(&next_kseq, 1);
	val.nsid = BPF_CORE_READ(cmd, common.nsid);
	__builtin_memcpy(val.disk, disk, sizeof(val.disk));
	if (bpf_map_update_elem(&inflight, &key, &val, BPF_ANY))
		__sync_fetch_and_add(&inflight_fail, 1);

	struct tp_cmd_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		__sync_fetch_and_add(&dropped, 1);
		return 0;
	}
	e->ev_type = EV_CMD;
	e->ts = now;
	e->nvme_opcode = BPF_CORE_READ(cmd, common.opcode);
	e->nsid = val.nsid;
	e->kseq = val.kseq;
	e->slba = 0;
	e->nlb_zero = 0;
	e->control = 0;
	e->dsm_nr = 0;
	e->dsm_attr = 0;
	e->geom = GEOM_NONE;
	switch (e->nvme_opcode) {
	case NVME_OP_WRITE:
	case NVME_OP_READ:
	case NVME_OP_WRITE_UNCOR:
	case NVME_OP_COMPARE:
	case NVME_OP_WRITE_ZEROES:
	case NVME_OP_VERIFY:
	case NVME_OP_ZONE_APPEND:
		e->slba = BPF_CORE_READ(cmd, rw.slba);
		e->nlb_zero = BPF_CORE_READ(cmd, rw.length);
		e->control = BPF_CORE_READ(cmd, rw.control);
		e->geom = GEOM_RANGE;
		break;
	case NVME_OP_DSM:
		e->dsm_nr = BPF_CORE_READ(cmd, dsm.nr);
		e->dsm_attr = BPF_CORE_READ(cmd, dsm.attributes);
		e->geom = GEOM_DSM;
		break;
	default:
		break;
	}
	e->hwq = BPF_CORE_READ(req, mq_hctx, queue_num);
	e->cid = BPF_CORE_READ(req, tag);
	__builtin_memcpy(e->disk, disk, sizeof(e->disk));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/nvme_complete_rq")
int BPF_PROG(nvme_complete, struct request *req)
{
	if (!req)
		return 0;
	__u64 key = (__u64)(unsigned long)req;
	struct inflight_val *v = bpf_map_lookup_elem(&inflight, &key);
	if (!v)
		return 0;
	__u64 now = bpf_ktime_get_ns();

	struct tp_cmp_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		__sync_fetch_and_add(&dropped, 1);
		bpf_map_delete_elem(&inflight, &key);
		return 0;
	}
	e->ev_type = EV_CMP;
	e->ts = now;
	e->lat_ns = now - v->ts;
	e->kseq = v->kseq;
	e->nsid = v->nsid;
	__builtin_memcpy(e->disk, v->disk, sizeof(e->disk));
	e->hwq = BPF_CORE_READ(req, mq_hctx, queue_num);
	e->cid = BPF_CORE_READ(req, tag);
	/* struct nvme_request is the driver pdu directly after the request;
	 * go via a scalar address (trusted-ptr arithmetic is prohibited) with a
	 * CO-RE-relocated struct size. */
	__u64 pdu = (__u64)(unsigned long)req + bpf_core_type_size(struct request);
	e->status = BPF_CORE_READ((struct nvme_request *)pdu, status);
	e->retries = BPF_CORE_READ((struct nvme_request *)pdu, retries);
	bpf_ringbuf_submit(e, 0);
	bpf_map_delete_elem(&inflight, &key);
	return 0;
}

char _license[] SEC("license") = "GPL";
