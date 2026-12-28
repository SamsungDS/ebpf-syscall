/* SPDX-License-Identifier: GPL-2.0 */
/* Marker shared library for the storage_overlay eBPF sidecar.
 *
 * The exported functions are no-ops at runtime. They exist solely
 * as stable symbols for bpftrace uprobe attach. Arguments are read out
 * of the calling convention by the bpftrace script (arg0, arg1).
 *
 * so_getitem_* / so_op_* bracket storage_op boundaries so kernel events
 * can be stamped with the active (idx, worker_id, op_id).
 *
 * so_scope_inode / so_scope_dev seed the dataset's inodes and block
 * device into the sidecar's capture scope, so kernel-event probes keep
 * only dataset I/O and drop everything else.
 *
 * The asm volatile barrier discourages inlining, tail-merging, or
 * elision. -O0 -fno-inline at the Makefile level reinforces this.
 *
 * Mirrors nucleon/keytorch:dataloader-replay-0
 *   python/keytorch/block_capture/marker.c in shape; symbols renamed
 * with the so_ prefix to match storage_overlay's namespace.
 */

void so_getitem_enter(long idx, long worker_id) {
    (void)idx;
    (void)worker_id;
    asm volatile("" ::: "memory");
}

void so_getitem_exit(long idx, long worker_id) {
    (void)idx;
    (void)worker_id;
    asm volatile("" ::: "memory");
}

void so_op_enter(long op_id) {
    (void)op_id;
    asm volatile("" ::: "memory");
}

void so_op_exit(long op_id) {
    (void)op_id;
    asm volatile("" ::: "memory");
}

void so_scope_inode(long dev, long ino) {
    (void)dev;
    (void)ino;
    asm volatile("" ::: "memory");
}

void so_scope_dev(long dev) {
    (void)dev;
    asm volatile("" ::: "memory");
}

/* Register the calling process's rank so the sidecar can
 * attribute each kernel event to the rank that issued it.
 * */
void so_set_rank(long rank) {
    (void)rank;
    asm volatile("" ::: "memory");
}
