/* SPDX-License-Identifier: Apache-2.0 OR (GPL-2.0-only WITH Linux-syscall-note) */
/*
 * HarmonyOS HMFS ioctl semantic compatibility layer for mainline Linux 6.18 F2FS.
 *
 * Maps HarmonyOS user-space HMFS-specific 0xf5xx ioctls (verified against
 * 207.0.0.115 storage_daemon, libsqlite.z.so, libinstalls.z.so,
 * libstorage_common_utils.z.so, libel5_filekey_manager_api.z.so,
 * libinitfiemap_shared.z.so, and libsys_installer.z.so) onto standard F2FS
 * in-memory/on-disk semantics without altering any exported kernel ABI/KMI
 * structure or introducing non-standard F2FS superblock/inode layout changes.
 */
#ifndef __F2FS_HMFS_IOCTL_COMPAT_H__
#define __F2FS_HMFS_IOCTL_COMPAT_H__

/* User-space UAPI integer types (__u8, __u16, __u32, __u64) via linux/types.h
 * compatible across glibc, Android Bionic, and OpenHarmony musl toolchains.
 */
#include <linux/types.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/ioctl.h>
#ifndef F2FS_IOCTL_MAGIC
#define F2FS_IOCTL_MAGIC 0xf5
#endif

/*
 * Verified 32-bit HMFS ioctl command numbers in HarmonyOS NEXT 7.0 user space:
 *
 * 1. Node stream/compression flags (libsqlite, libinstalls, libstorage_common_utils,
 *    distributeddata DB_TaskExecutor):
 *    - GET: 0x8004f546 = _IOR(0xf5, 0x46, __u32)
 *    - SET: 0x8004f547 = _IOR(0xf5, 0x47, __u32) [emitted as 0x8004f546 + 1]
 *           0x4004f547 = _IOW(0xf5, 0x47, __u32) [canonical _IOW form]
 *
 * 2. Extended 16-byte filesystem resize (libsys_installer, updater_binary_lite):
 *    - 0x4010f510 = _IOW(0xf5, 0x10, struct hmfs_compat_resize_req)
 *
 * 3. Patch/fiemap extent stabilization (init, libinitfiemap_shared, updater):
 *    - 0x0000f51f = _IO(0xf5, 0x1f)
 *    - 0xc004f520 = _IOWR(0xf5, 0x20, __u32)
 *
 * 4. SDP / ECE 13-byte policy metadata (storage_daemon):
 *    - SET: 0x400df550 = _IOW(0xf5, 0x50, struct hmfs_compat_sdp_policy)
 *    - GET: 0x800df551 = _IOR(0xf5, 0x51, struct hmfs_compat_sdp_policy)
 *
 * 5. EL5 12-byte directory/file lock policy metadata (el5_filekey_manager, libinstalls):
 *    - SET: 0x400cf554 = _IOW(0xf5, 0x54, struct hmfs_compat_el5_policy)
 *    - GET: 0x800cf555 = _IOR(0xf5, 0x55, struct hmfs_compat_el5_policy)
 *
 * 6. Installer post-write sync/flush barrier (libsys_installer):
 *    - 0x0000f55d = _IO(0xf5, 0x5d)
 */

struct hmfs_compat_resize_req {
	__u64 target_blocks;
	__u64 flags;
};

struct hmfs_compat_sdp_policy {
	__u8 raw[13];
} __attribute__((packed));

struct hmfs_compat_el5_policy {
	__u8 raw[12];
} __attribute__((packed));

#define HMFS_IOC_RESIZE_FS_EX		_IOW(F2FS_IOCTL_MAGIC, 0x10, struct hmfs_compat_resize_req)
#define HMFS_IOC_FLUSH_PATCH_META	_IO(F2FS_IOCTL_MAGIC, 0x1f)
#define HMFS_IOC_PREPARE_PATCH_SPACE	_IOWR(F2FS_IOCTL_MAGIC, 0x20, __u32)
#define HMFS_IOC_GET_NODE_FLAGS		_IOR(F2FS_IOCTL_MAGIC, 0x46, __u32)
#define HMFS_IOC_SET_NODE_FLAGS_LEGACY	_IOR(F2FS_IOCTL_MAGIC, 0x47, __u32)
#define HMFS_IOC_SET_NODE_FLAGS		_IOW(F2FS_IOCTL_MAGIC, 0x47, __u32)
#define HMFS_IOC_SET_SDP_POLICY		_IOW(F2FS_IOCTL_MAGIC, 0x50, struct hmfs_compat_sdp_policy)
#define HMFS_IOC_GET_SDP_POLICY		_IOR(F2FS_IOCTL_MAGIC, 0x51, struct hmfs_compat_sdp_policy)
#define HMFS_IOC_SET_EL5_POLICY		_IOW(F2FS_IOCTL_MAGIC, 0x54, struct hmfs_compat_el5_policy)
#define HMFS_IOC_GET_EL5_POLICY		_IOR(F2FS_IOCTL_MAGIC, 0x55, struct hmfs_compat_el5_policy)
#define HMFS_IOC_SYNC_INSTALL_META	_IO(F2FS_IOCTL_MAGIC, 0x5d)

/* HMFS logical node flag bits observed in HarmonyOS user space */
#define HMFS_NODE_FL_COLD_STREAM	0x00000001U
#define HMFS_NODE_FL_HOT_NOCOMP		0x00000002U
#define HMFS_NODE_FL_COMPRESSED		0x00000004U
#define HMFS_NODE_FL_PINNED		0x00000008U
#define HMFS_NODE_FL_INLINE_PROTECT	0x00000010U
#define HMFS_NODE_FL_VALID_MASK		0x0000ffffU

#define HMFS_XATTR_NAME_SDP		"hmfs.sdp"
#define HMFS_XATTR_NAME_EL5		"hmfs.el5"

/*
 * Pure semantic helpers shared between kernel F2FS and host sanitizer tests.
 */
static inline bool hmfs_compat_is_supported_cmd(unsigned int cmd)
{
	switch (cmd) {
	case HMFS_IOC_RESIZE_FS_EX:
	case HMFS_IOC_FLUSH_PATCH_META:
	case HMFS_IOC_PREPARE_PATCH_SPACE:
	case HMFS_IOC_GET_NODE_FLAGS:
	case HMFS_IOC_SET_NODE_FLAGS_LEGACY:
	case HMFS_IOC_SET_NODE_FLAGS:
	case HMFS_IOC_SET_SDP_POLICY:
	case HMFS_IOC_GET_SDP_POLICY:
	case HMFS_IOC_SET_EL5_POLICY:
	case HMFS_IOC_GET_EL5_POLICY:
	case HMFS_IOC_SYNC_INSTALL_META:
		return true;
	default:
		return false;
	}
}

static inline __u32 hmfs_compat_encode_node_flags(bool is_hot, bool is_nocomp,
						  bool is_cold, bool is_compressed,
						  bool is_pinned)
{
	__u32 out = 0;

	if (is_hot || is_nocomp)
		out |= HMFS_NODE_FL_HOT_NOCOMP;
	if (is_cold && !(out & HMFS_NODE_FL_HOT_NOCOMP))
		out |= HMFS_NODE_FL_COLD_STREAM;
	if (is_compressed)
		out |= HMFS_NODE_FL_COMPRESSED;
	if (is_pinned)
		out |= HMFS_NODE_FL_PINNED;
	return out;
}

static inline int hmfs_compat_validate_node_flags(__u32 req_flags,
						  bool *want_hot_nocomp,
						  bool *want_cold)
{
	if (req_flags & ~HMFS_NODE_FL_VALID_MASK)
		return -22; /* -EINVAL */
	if ((req_flags & HMFS_NODE_FL_HOT_NOCOMP) &&
	    (req_flags & HMFS_NODE_FL_COMPRESSED))
		return -22; /* -EINVAL: mutually exclusive hot-db vs compressed */

	*want_hot_nocomp = !!(req_flags & HMFS_NODE_FL_HOT_NOCOMP);
	*want_cold = !!(req_flags & HMFS_NODE_FL_COLD_STREAM) && !(*want_hot_nocomp);
	return 0;
}

static inline bool hmfs_compat_flexible_ssr_should_engage(unsigned int free_secs,
							  unsigned int base_thresh_secs,
							  unsigned int dirty_segs,
							  unsigned int total_segs,
							  unsigned int free_segs)
{
	if (free_secs <= base_thresh_secs)
		return true;
	if (total_segs == 0)
		return false;
	/*
	 * Smoothly engage SSR before hitting the hard cliff when dirty data/node
	 * segments exceed 25% of volume capacity and free segments drop below 50%.
	 */
	if (dirty_segs >= (total_segs >> 2) && free_segs < (total_segs >> 1))
		return true;
	return false;
}

/* Kernel-side implementation lives in UniOHOS-Devices/<vendor>-<soc>-kernel (GPL-2.0-only). */

#endif /* __F2FS_HMFS_IOCTL_COMPAT_H__ */
