// nvme_tp_monitor.c — userspace loader for the nvme-tracepoint capture.
// Streams driver-level NVMe commands as JSON Lines in the same dialect as
// nvme_uring_cmd_monitor (nvme_cmd / nvme_cmp / clock_anchor / drops), for
// transports that never touch io_uring_cmd (NIXL/GDS, POSIX file IO) and as
// an independent cross-check of the uring monitor's latencies.
//
// Differences from the uring monitor's output: no user_data (attribute
// offline by LBA-range join), a "disk" field (e.g. nvme1n1) for device
// identity, and pairing metadata cid/hwq on both records. --disk NAME drops
// everything not on that disk (OS-disk noise).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <ctype.h>
#include <limits.h>
#include <bpf/libbpf.h>
#include "nvme_tp_monitor.skel.h"

#define EV_CMD 0
#define EV_CMP 1

struct tp_cmd_event {
	unsigned int ev_type;
	unsigned int nsid;
	unsigned long long ts;
	unsigned long long slba;
	unsigned int nlb_zero;
	unsigned int hwq;
	int cid;
	unsigned char nvme_opcode;
	unsigned char geom;
	unsigned short control;
	char disk[16];
	unsigned long long kseq;
	unsigned int dsm_nr;
	unsigned int dsm_attr;
};

#define GEOM_NONE  0
#define GEOM_RANGE 1
#define GEOM_DSM   2

/* rw.control bits, NVM command set: bit 14 is Force Unit Access. */
#define NVME_RW_FUA (1u << 14)
/* Dataset Management attribute bit 2 asks the drive to deallocate. */
#define NVME_DSMGMT_AD (1u << 2)
/* One Dataset Management range descriptor is 16 bytes of host data. */
#define NVME_DSM_RANGE_BYTES 16ULL

struct tp_cmp_event {
	unsigned int ev_type;
	unsigned int status;
	unsigned long long ts;
	unsigned long long lat_ns;
	unsigned int hwq;
	int cid;
	unsigned long long kseq;
	unsigned int nsid;
	unsigned char retries;
	unsigned char _pad[3];
	char disk[16];
};

static volatile sig_atomic_t stop;
static void on_sig(int s) { (void)s; stop = 1; }
static FILE *out;
static unsigned lba_size;
static const char *disk_filter;
static const char *lba_source;
static unsigned long long command_seq;

static int discover_lba_size(const char *disk, unsigned *size)
{
	char path[256];
	FILE *file;

	for (const char *p = disk; *p; p++) {
		if (!isalnum((unsigned char)*p))
			return -EINVAL;
	}
	if (snprintf(path, sizeof(path),
		     "/sys/class/block/%s/queue/logical_block_size", disk) >=
	    (int)sizeof(path))
		return -ENAMETOOLONG;
	file = fopen(path, "r");
	if (!file)
		return -errno;
	if (fscanf(file, "%u", size) != 1) {
		fclose(file);
		return -EINVAL;
	}
	fclose(file);
	if (!*size || (*size & (*size - 1)))
		return -EINVAL;
	return 0;
}

static const char *nvme_op(unsigned char op)
{
	switch (op) {
	case 0x01: return "write";
	case 0x02: return "read";
	case 0x00: return "flush";
	case 0x04: return "write_uncor";
	case 0x05: return "compare";
	case 0x08: return "write_zeroes";
	case 0x09: return "dsm";
	case 0x0c: return "verify";
	case 0x7d: return "zone_append";
	default:   return "other";
	}
}

/* Host data the command transfers.  Only read, write, compare and zone
 * append move the LBA range's bytes; write zeroes, verify and write
 * uncorrectable name a range and move nothing; flush moves nothing; a
 * Dataset Management command moves its range descriptors. */
static unsigned long long data_len_of(const struct tp_cmd_event *e,
				      unsigned long long range_bytes)
{
	switch (e->nvme_opcode) {
	case 0x01: case 0x02: case 0x05: case 0x7d:
		return range_bytes;
	case 0x09:
		return ((unsigned long long)e->dsm_nr + 1) * NVME_DSM_RANGE_BYTES;
	default:
		return 0;
	}
}

static int handle_event(void *ctx, void *data, size_t sz)
{
	(void)ctx;
	if (sz < sizeof(unsigned int))
		return 0;
	unsigned int ev_type = *(const unsigned int *)data;

	if (ev_type == EV_CMD && sz >= sizeof(struct tp_cmd_event)) {
		const struct tp_cmd_event *e = data;
		if (disk_filter && strncmp(e->disk, disk_filter, sizeof(e->disk)))
			return 0;
		/* nlb and bytes describe the LBA range and are zero when the
		 * command has none; data_len is the host data transferred. */
		unsigned long long nlb = e->geom == GEOM_RANGE ?
			(unsigned long long)e->nlb_zero + 1 : 0;
		unsigned long long range_bytes = nlb * lba_size;
		const char *geom = e->geom == GEOM_RANGE ? "range" :
				   e->geom == GEOM_DSM ? "dsm" : "none";
		fprintf(out,
			"{\"event_type\":\"nvme_cmd\",\"disk\":\"%s\",\"nsid\":%u,"
			"\"seq\":%llu,\"kseq\":%llu,"
			"\"nvme_opcode\":%u,\"op_name\":\"%s\",\"geom\":\"%s\","
			"\"slba\":%llu,\"nlb\":%llu,"
			"\"bytes\":%llu,\"data_len\":%llu,",
			e->disk, e->nsid, command_seq++, e->kseq,
			e->nvme_opcode, nvme_op(e->nvme_opcode), geom,
			e->slba, nlb, range_bytes, data_len_of(e, range_bytes));
		if (e->geom == GEOM_RANGE)
			fprintf(out, "\"control\":%u,\"fua\":%s,",
				e->control, (e->control & NVME_RW_FUA) ? "true" : "false");
		if (e->geom == GEOM_DSM)
			fprintf(out,
				"\"dsm_ranges\":%llu,\"dsm_attr\":%u,\"deallocate\":%s,",
				(unsigned long long)e->dsm_nr + 1, e->dsm_attr,
				(e->dsm_attr & NVME_DSMGMT_AD) ? "true" : "false");
		fprintf(out, "\"hwq\":%u,\"cid\":%d,\"ts\":%llu}\n",
			e->hwq, e->cid, e->ts);
	} else if (ev_type == EV_CMP && sz >= sizeof(struct tp_cmp_event)) {
		const struct tp_cmp_event *e = data;
		/* kseq names the setup record this completion belongs to; pair
		 * by it.  hwq and cid stay for older consumers, but the driver
		 * reuses that pair. */
		fprintf(out,
			"{\"event_type\":\"nvme_cmp\",\"disk\":\"%s\",\"nsid\":%u,"
			"\"kseq\":%llu,\"status\":%u,\"retries\":%u,\"lat_ns\":%llu,"
			"\"hwq\":%u,\"cid\":%d,\"ts\":%llu}\n",
			e->disk, e->nsid, e->kseq, e->status, e->retries, e->lat_ns,
			e->hwq, e->cid, e->ts);
	}
	return 0;
}

static void emit_anchor(void)
{
	struct timespec mono, real;
	clock_gettime(CLOCK_MONOTONIC, &mono);
	clock_gettime(CLOCK_REALTIME, &real);
	fprintf(out,
		"{\"event_type\":\"clock_anchor\",\"monotonic_ns\":%llu,"
		"\"realtime_ns\":%llu}\n",
		(unsigned long long)mono.tv_sec * 1000000000ULL + mono.tv_nsec,
		(unsigned long long)real.tv_sec * 1000000000ULL + real.tv_nsec);
	fflush(out);
}

int main(int argc, char **argv)
{
	int dur = 0;
	const char *jsonl = NULL;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--dur") && i+1 < argc) dur = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--jsonl") && i+1 < argc) jsonl = argv[++i];
		else if (!strcmp(argv[i], "--lba-size") && i+1 < argc) {
			char *end;
			unsigned long parsed;

			errno = 0;
			parsed = strtoul(argv[++i], &end, 0);
			if (errno || *end || !parsed || parsed > UINT_MAX ||
			    (parsed & (parsed - 1))) {
				fprintf(stderr,
					"--lba-size must be a positive power of two\n");
				return 2;
			}
			lba_size = (unsigned)parsed;
			lba_source = "argument";
		}
		else if (!strcmp(argv[i], "--disk") && i+1 < argc) disk_filter = argv[++i];
		else if (!strcmp(argv[i], "--help")) {
			fprintf(stderr,
				"usage: %s [--dur S] [--jsonl PATH] "
				"[--lba-size N] [--disk nvme1n1]\n"
				"       --disk discovers the LBA size from sysfs; "
				"otherwise --lba-size is required\n", argv[0]);
			return 0;
		} else { fprintf(stderr, "unknown arg %s\n", argv[i]); return 2; }
	}
	if (disk_filter) {
		if (!*disk_filter) {
			fprintf(stderr, "--disk must be an NVMe block-device name\n");
			return 2;
		}
		for (const char *p = disk_filter; *p; p++) {
			if (!isalnum((unsigned char)*p)) {
				fprintf(stderr, "--disk must be an NVMe block-device name\n");
				return 2;
			}
		}
	}
	if (!lba_size) {
		int error;

		if (!disk_filter) {
			fprintf(stderr,
				"specify --disk to discover its LBA size, or pass --lba-size\n");
			return 2;
		}
		error = discover_lba_size(disk_filter, &lba_size);
		if (error) {
			fprintf(stderr, "cannot discover LBA size for %s: %s\n",
				disk_filter, strerror(-error));
			return 2;
		}
		lba_source = "sysfs";
	}

	out = stdout;
	if (jsonl) { out = fopen(jsonl, "w"); if (!out) { perror("fopen"); return 1; } }

	struct nvme_tp_monitor_bpf *skel = nvme_tp_monitor_bpf__open();
	if (!skel) { fprintf(stderr, "open failed\n"); return 1; }
	if (disk_filter) {
		strncpy((char *)skel->rodata->targ_disk, disk_filter,
			sizeof(skel->rodata->targ_disk) - 1);
	}
	if (nvme_tp_monitor_bpf__load(skel) || nvme_tp_monitor_bpf__attach(skel)) {
		fprintf(stderr, "load/attach failed (need root + nvme tracepoints in BTF)\n");
		nvme_tp_monitor_bpf__destroy(skel);
		return 1;
	}

	struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if (!rb) { fprintf(stderr, "ringbuf failed\n"); nvme_tp_monitor_bpf__destroy(skel); return 1; }

	signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
	fprintf(stderr, "nvme_tp_monitor: attached (lba=%u, disk=%s)\n",
		lba_size, disk_filter ? disk_filter : "all");

	if (disk_filter)
		fprintf(out,
			"{\"event_type\":\"capture_meta\","
			"\"schema_version\":1,\"emitter\":\"nvme_tp_monitor\","
			"\"lba_bytes\":%u,\"lba_source\":\"%s\","
			"\"disk_filter\":true,\"disk\":\"%s\"}\n",
			lba_size, lba_source, disk_filter);
	else
		fprintf(out,
			"{\"event_type\":\"capture_meta\","
			"\"schema_version\":1,\"emitter\":\"nvme_tp_monitor\","
			"\"lba_bytes\":%u,\"lba_source\":\"%s\","
			"\"disk_filter\":false,\"disk\":null}\n",
			lba_size, lba_source);
	emit_anchor();
	time_t t0 = time(NULL), last_anchor = t0;
	while (!stop) {
		int n = ring_buffer__poll(rb, 200);
		if (n < 0 && n != -EINTR) break;
		time_t now = time(NULL);
		if (difftime(now, last_anchor) >= 10) { emit_anchor(); last_anchor = now; }
		if (dur && difftime(now, t0) >= dur) break;
	}
	ring_buffer__free(rb);
	fprintf(out,
		"{\"event_type\":\"drops\",\"dropped\":%llu,"
		"\"inflight_fail\":%llu,\"commands_seen\":%llu}\n",
		(unsigned long long)skel->bss->dropped,
		(unsigned long long)skel->bss->inflight_fail,
		(unsigned long long)skel->bss->next_kseq);
	nvme_tp_monitor_bpf__destroy(skel);
	if (jsonl) fclose(out);
	fprintf(stderr, "nvme_tp_monitor: done\n");
	return 0;
}
