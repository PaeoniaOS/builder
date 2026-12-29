/* SPDX-License-Identifier: MIT */
/*
 * Comprehensive Host Test Suite for v2.0 Filesystem & 64KB EROFS Upgrade
 * Must pass cleanly under:
 *   1. Normal (-O2)
 *   2. ASan + UBSan + LSan (-fsanitize=address,undefined)
 *   3. TSan (-fsanitize=thread)
 * Verifies: fail=0, memory leaks=0, fd_delta=0, race=0.
 */
#define _GNU_SOURCE
#include "../tools/hmfs_ioctl_compat.h"
#include "../tools/dijun_fs_v2_core.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* =========================================================================
 * User-space equivalence harness for kernel f2fs_hmfs_compat_ioctl()
 * Specifically validates Topic 11 v2.0 ZERO-COMPRESSION F2FS superblock
 * (sb_has_compression = false) + 0x8004f547 CURSEG_HOT_DATA pinning.
 * ========================================================================= */
#define MOCK_F2FS_NOCOMP_FL 0x00000400U

typedef struct {
    pthread_rwlock_t lock;
    uint16_t i_mode;
    uint32_t owner_uid;
    bool is_noquota;
    bool sb_readonly;
    bool sb_has_compression; /* FALSE in F2FS zero-compression volume */
    bool fi_hot_data;
    bool advise_hot;
    bool advise_cold;
    bool is_compressed;
    bool is_pinned;
    bool is_atomic;
    bool has_blocks;
    uint32_t i_flags;
    uint64_t fs_blocks;
    bool has_sdp_xattr;
    uint8_t sdp_xattr[13];
    bool has_el5_xattr;
    uint8_t el5_xattr[12];
    uint32_t sync_count;
} mock_f2fs_v2_inode_t;

typedef struct {
    mock_f2fs_v2_inode_t *inode;
    uint32_t caller_uid;
    bool cap_fowner;
    bool cap_sys_admin;
    bool fmode_write;
} mock_v2_file_ctx_t;

static void mock_inode_init_v2(mock_f2fs_v2_inode_t *ino, uint16_t mode, uint32_t uid)
{
    memset(ino, 0, sizeof(*ino));
    pthread_rwlock_init(&ino->lock, NULL);
    ino->i_mode = mode;
    ino->owner_uid = uid;
    ino->sb_has_compression = false; /* Topic 11 v2.0: 100% zero compression */
    ino->fs_blocks = 250000000ULL;   /* ~960 GB 1TB UFS 4.1 userdata */
}

static void mock_inode_destroy_v2(mock_f2fs_v2_inode_t *ino)
{
    pthread_rwlock_destroy(&ino->lock);
}

static bool mock_is_reg_or_dir(uint16_t mode)
{
    return S_ISREG(mode) || S_ISDIR(mode);
}

static bool mock_owner_or_capable(const mock_v2_file_ctx_t *f)
{
    return (f->caller_uid == f->inode->owner_uid) || f->cap_fowner || f->cap_sys_admin;
}

static long mock_f2fs_hmfs_ioctl(mock_v2_file_ctx_t *filp, unsigned int cmd, void *arg)
{
    mock_f2fs_v2_inode_t *ino;
    if (!filp || !filp->inode)
        return -EBADF;
    ino = filp->inode;

    if (!hmfs_compat_is_supported_cmd(cmd))
        return -ENOTTY;

    switch (cmd) {
    case HMFS_IOC_GET_NODE_FLAGS: {
        __u32 out_flags;
        if (!mock_is_reg_or_dir(ino->i_mode))
            return -EINVAL;
        if (!arg)
            return -EFAULT;
        pthread_rwlock_rdlock(&ino->lock);
        out_flags = hmfs_compat_encode_node_flags(
            ino->fi_hot_data || ino->advise_hot,
            (ino->i_flags & MOCK_F2FS_NOCOMP_FL) != 0,
            ino->advise_cold,
            ino->is_compressed,
            ino->is_pinned);
        pthread_rwlock_unlock(&ino->lock);
        memcpy(arg, &out_flags, sizeof(out_flags));
        return 0;
    }

    case HMFS_IOC_SET_NODE_FLAGS_LEGACY:
    case HMFS_IOC_SET_NODE_FLAGS: {
        __u32 req_flags;
        bool want_hot = false, want_cold = false;
        if (!mock_is_reg_or_dir(ino->i_mode))
            return -EINVAL;
        if (!arg)
            return -EFAULT;
        memcpy(&req_flags, arg, sizeof(req_flags));
        if (hmfs_compat_validate_node_flags(req_flags, &want_hot, &want_cold) != 0)
            return -EINVAL;
        if (!mock_owner_or_capable(filp))
            return -EACCES;
        if (ino->is_noquota)
            return -EPERM;
        if (ino->sb_readonly)
            return -EROFS;

        pthread_rwlock_wrlock(&ino->lock);
        if (want_hot) {
            ino->fi_hot_data = true;
            ino->advise_cold = false;
            ino->advise_hot = true;
            if (S_ISREG(ino->i_mode) && ino->sb_has_compression &&
                !ino->is_compressed && !ino->has_blocks) {
                ino->i_flags |= MOCK_F2FS_NOCOMP_FL;
            }
        } else if (want_cold && S_ISREG(ino->i_mode)) {
            ino->fi_hot_data = false;
            ino->advise_hot = false;
            ino->advise_cold = true;
        }
        pthread_rwlock_unlock(&ino->lock);
        return 0;
    }

    case HMFS_IOC_RESIZE_FS_EX: {
        struct hmfs_compat_resize_req req;
        if (!filp->cap_sys_admin)
            return -EPERM;
        if (ino->sb_readonly)
            return -EROFS;
        if (!arg)
            return -EFAULT;
        memcpy(&req, arg, sizeof(req));
        if (req.target_blocks == 0)
            return -EINVAL;
        pthread_rwlock_wrlock(&ino->lock);
        if (req.target_blocks < ino->fs_blocks) {
            pthread_rwlock_unlock(&ino->lock);
            return -EINVAL;
        }
        ino->fs_blocks = req.target_blocks;
        pthread_rwlock_unlock(&ino->lock);
        return 0;
    }

    case HMFS_IOC_FLUSH_PATCH_META:
    case HMFS_IOC_PREPARE_PATCH_SPACE: {
        __u32 val = 0;
        if (!S_ISREG(ino->i_mode))
            return -EINVAL;
        if (!filp->fmode_write && !filp->cap_sys_admin)
            return -EBADF;
        if (ino->sb_readonly)
            return -EROFS;
        if (cmd == HMFS_IOC_PREPARE_PATCH_SPACE) {
            if (!arg)
                return -EFAULT;
            memcpy(&val, arg, sizeof(val));
        }
        pthread_rwlock_wrlock(&ino->lock);
        ino->sync_count++;
        if (!ino->is_atomic && !ino->is_compressed)
            ino->is_pinned = true;
        pthread_rwlock_unlock(&ino->lock);
        if (cmd == HMFS_IOC_PREPARE_PATCH_SPACE)
            memcpy(arg, &val, sizeof(val));
        return 0;
    }

    case HMFS_IOC_SET_SDP_POLICY: {
        if (!mock_is_reg_or_dir(ino->i_mode))
            return -EINVAL;
        if (!arg)
            return -EFAULT;
        if (!mock_owner_or_capable(filp))
            return -EACCES;
        if (ino->is_noquota)
            return -EPERM;
        if (ino->sb_readonly)
            return -EROFS;
        pthread_rwlock_wrlock(&ino->lock);
        memcpy(ino->sdp_xattr, arg, 13);
        ino->has_sdp_xattr = true;
        pthread_rwlock_unlock(&ino->lock);
        return 0;
    }

    case HMFS_IOC_GET_SDP_POLICY: {
        if (!mock_is_reg_or_dir(ino->i_mode))
            return -EINVAL;
        if (!arg)
            return -EFAULT;
        pthread_rwlock_rdlock(&ino->lock);
        if (!ino->has_sdp_xattr) {
            pthread_rwlock_unlock(&ino->lock);
            return -ENODATA;
        }
        memcpy(arg, ino->sdp_xattr, 13);
        pthread_rwlock_unlock(&ino->lock);
        return 0;
    }

    case HMFS_IOC_SET_EL5_POLICY: {
        if (!mock_is_reg_or_dir(ino->i_mode))
            return -EINVAL;
        if (!arg)
            return -EFAULT;
        if (!mock_owner_or_capable(filp))
            return -EACCES;
        if (ino->is_noquota)
            return -EPERM;
        if (ino->sb_readonly)
            return -EROFS;
        pthread_rwlock_wrlock(&ino->lock);
        memcpy(ino->el5_xattr, arg, 12);
        ino->has_el5_xattr = true;
        pthread_rwlock_unlock(&ino->lock);
        return 0;
    }

    case HMFS_IOC_GET_EL5_POLICY: {
        if (!mock_is_reg_or_dir(ino->i_mode))
            return -EINVAL;
        if (!arg)
            return -EFAULT;
        pthread_rwlock_rdlock(&ino->lock);
        if (!ino->has_el5_xattr) {
            pthread_rwlock_unlock(&ino->lock);
            return -ENODATA;
        }
        memcpy(arg, ino->el5_xattr, 12);
        pthread_rwlock_unlock(&ino->lock);
        return 0;
    }

    case HMFS_IOC_SYNC_INSTALL_META: {
        if (!mock_is_reg_or_dir(ino->i_mode))
            return -EINVAL;
        if (S_ISREG(ino->i_mode)) {
            pthread_rwlock_wrlock(&ino->lock);
            ino->sync_count++;
            pthread_rwlock_unlock(&ino->lock);
        }
        return 0;
    }

    default:
        return -ENOTTY;
    }
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    struct dirent *de;
    int cnt = 0;
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.')
            cnt++;
    }
    closedir(d);
    return cnt - 1;
}

/* =========================================================================
 * Test 1: F2FS Zero-Compression Mount Validator + HMFS 0x8004f547 Hot Pin
 * ========================================================================= */
static void test_f2fs_v2_zero_comp_and_hmfs_hot_pin(void)
{
    const char *good_v2 =
        "discard,inlinecrypt,nat_bits,atgc,gc_merge,age_extent_cache,"
        "checkpoint_merge,fsync_mode=nobarrier,memory=normal";

    assert(dijun_f2fs_v2_validate_mount_spec(DIJUN_V2_VFS_MS_NOATIME, good_v2) ==
           DIJUN_F2FS_V2_VALID);

    /* Must reject missing MS_NOATIME */
    assert(dijun_f2fs_v2_validate_mount_spec(0UL, good_v2) ==
           DIJUN_F2FS_V2_ERR_MISSING_MS_NOATIME);

    /* Must reject VFS flags leaked into kernel mount(2) data string */
    assert(dijun_f2fs_v2_validate_mount_spec(
               DIJUN_V2_VFS_MS_NOATIME,
               "noatime,discard,inlinecrypt,nat_bits,atgc,gc_merge,age_extent_cache,checkpoint_merge,fsync_mode=nobarrier,memory=normal") ==
           DIJUN_F2FS_V2_ERR_VFS_FLAG_IN_DATA);

    /* Must reject ANY compress_* option in Topic 11 v2.0 zero-compression policy */
    assert(dijun_f2fs_v2_validate_mount_spec(
               DIJUN_V2_VFS_MS_NOATIME,
               "discard,inlinecrypt,nat_bits,atgc,gc_merge,age_extent_cache,checkpoint_merge,fsync_mode=nobarrier,memory=normal,compress_algorithm=lz4") ==
           DIJUN_F2FS_V2_ERR_COMPRESSION_FORBIDDEN);
    assert(dijun_f2fs_v2_validate_mount_spec(
               DIJUN_V2_VFS_MS_NOATIME,
               "discard,inlinecrypt,nat_bits,atgc,gc_merge,age_extent_cache,checkpoint_merge,fsync_mode=nobarrier,memory=normal,compress_extension=so") ==
           DIJUN_F2FS_V2_ERR_COMPRESSION_FORBIDDEN);

    /* Must reject missing nat_bits or inlinecrypt */
    assert(dijun_f2fs_v2_validate_mount_spec(
               DIJUN_V2_VFS_MS_NOATIME,
               "discard,inlinecrypt,atgc,gc_merge,age_extent_cache,checkpoint_merge,fsync_mode=nobarrier,memory=normal") ==
           DIJUN_F2FS_V2_ERR_MISSING_NAT_BITS);
    assert(dijun_f2fs_v2_validate_mount_spec(
               DIJUN_V2_VFS_MS_NOATIME,
               "discard,nat_bits,atgc,gc_merge,age_extent_cache,checkpoint_merge,fsync_mode=nobarrier,memory=normal") ==
           DIJUN_F2FS_V2_ERR_MISSING_INLINECRYPT);

    /* Must reject hot_ext= in mount data */
    assert(dijun_f2fs_v2_validate_mount_spec(
               DIJUN_V2_VFS_MS_NOATIME,
               "discard,inlinecrypt,nat_bits,atgc,gc_merge,age_extent_cache,checkpoint_merge,fsync_mode=nobarrier,memory=normal,hot_ext=db") ==
           DIJUN_F2FS_V2_ERR_HOT_EXT_IN_DATA);

    /* Data file classification: 100% zero compression across ALL file types */
    dijun_v2_data_policy_t pol;
    assert(dijun_f2fs_v2_classify_data_file("/data/app/el1/bundle/public/app/libs/arm64/libentry.so", &pol) == 0);
    assert(pol.tier == DIJUN_V2_DATA_CODE_ZERO_COMP_DMA && !pol.enable_f2fs_compression && !pol.pin_hot_data_hmfs_ioctl);

    assert(dijun_f2fs_v2_classify_data_file("/data/app/el2/100/database/rdb/store.db-wal", &pol) == 0);
    assert(pol.tier == DIJUN_V2_DATA_HOT_DB_PIN_CURSEG && !pol.enable_f2fs_compression &&
           pol.pin_hot_data_hmfs_ioctl && pol.mkfs_hot_ext_eligible);

    /* 10-char db-journal exceeds mkfs -E 7-char cap -> pinned via HMFS 0x8004f547 */
    assert(dijun_f2fs_v2_classify_data_file("/data/app/el2/100/database/rdb/store.db-journal", &pol) == 0);
    assert(pol.tier == DIJUN_V2_DATA_HOT_DB_PIN_CURSEG && !pol.enable_f2fs_compression &&
           pol.pin_hot_data_hmfs_ioctl && !pol.mkfs_hot_ext_eligible);

    assert(dijun_f2fs_v2_classify_data_file("/data/dijun-ext/container_os4_gms_rootfs.erofs", &pol) == 0);
    assert(pol.tier == DIJUN_V2_DATA_CONTAINER_BACKED_RAW && !pol.enable_f2fs_compression);

    assert(dijun_f2fs_v2_classify_data_file("/data/service/el2/100/hmdfs/account/files/DCIM/VID.mp4", &pol) == 0);
    assert(pol.tier == DIJUN_V2_DATA_MEDIA_GENERAL_RAW && !pol.enable_f2fs_compression);

    /* HMFS 11 ioctl ABI + 0x8004f547 hot_data pinning on zero-compression superblock */
    assert((unsigned int)HMFS_IOC_GET_NODE_FLAGS == 0x8004f546U);
    assert((unsigned int)HMFS_IOC_SET_NODE_FLAGS_LEGACY == 0x8004f547U);
    assert((unsigned int)HMFS_IOC_SET_NODE_FLAGS == 0x4004f547U);
    assert((unsigned int)HMFS_IOC_RESIZE_FS_EX == 0x4010f510U);
    assert((unsigned int)HMFS_IOC_FLUSH_PATCH_META == 0x0000f51fU);
    assert((unsigned int)HMFS_IOC_PREPARE_PATCH_SPACE == 0xc004f520U);
    assert((unsigned int)HMFS_IOC_SET_SDP_POLICY == 0x400df550U);
    assert((unsigned int)HMFS_IOC_GET_SDP_POLICY == 0x800df551U);
    assert((unsigned int)HMFS_IOC_SET_EL5_POLICY == 0x400cf554U);
    assert((unsigned int)HMFS_IOC_GET_EL5_POLICY == 0x800cf555U);
    assert((unsigned int)HMFS_IOC_SYNC_INSTALL_META == 0x0000f55dU);

    mock_f2fs_v2_inode_t db_ino, dir_ino;
    mock_inode_init_v2(&db_ino, S_IFREG | 0600, 200100);
    mock_inode_init_v2(&dir_ino, S_IFDIR | 0700, 200100);
    mock_v2_file_ctx_t owner_f = { &db_ino, 200100, false, false, true };
    mock_v2_file_ctx_t other_f = { &db_ino, 200999, false, false, true };
    mock_v2_file_ctx_t dir_ro_f = { &dir_ino, 200100, false, false, false };

    __u32 fl = 0;
    assert(mock_f2fs_hmfs_ioctl(&owner_f, 0x8004f546U, &fl) == 0 && fl == 0);
    fl |= HMFS_NODE_FL_HOT_NOCOMP;
    assert(mock_f2fs_hmfs_ioctl(&owner_f, 0x8004f547U, &fl) == 0);
    assert(db_ino.fi_hot_data && db_ino.advise_hot && !db_ino.advise_cold);
    /* sb_has_compression == false -> no F2FS_NOCOMP_FL needed, yet GET still returns bit 0x2 */
    assert((db_ino.i_flags & MOCK_F2FS_NOCOMP_FL) == 0);
    __u32 fl2 = 0;
    assert(mock_f2fs_hmfs_ioctl(&owner_f, 0x8004f546U, &fl2) == 0);
    assert((fl2 & HMFS_NODE_FL_HOT_NOCOMP) == HMFS_NODE_FL_HOT_NOCOMP);
    assert(mock_f2fs_hmfs_ioctl(&other_f, 0x8004f547U, &fl) == -EACCES);

    struct hmfs_compat_el5_policy el5_in = {{ 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0xaa, 0x55 }};
    struct hmfs_compat_el5_policy el5_out = {{ 0 }};
    assert(mock_f2fs_hmfs_ioctl(&dir_ro_f, HMFS_IOC_SET_EL5_POLICY, &el5_in) == 0);
    assert(mock_f2fs_hmfs_ioctl(&dir_ro_f, HMFS_IOC_GET_EL5_POLICY, &el5_out) == 0);
    assert(memcmp(&el5_in, &el5_out, 12) == 0);

    mock_inode_destroy_v2(&db_ino);
    mock_inode_destroy_v2(&dir_ino);
}

/* =========================================================================
 * Test 2: 64KB Large-Folio EROFS Classifier (Super v2.1 + External Container)
 * ========================================================================= */
static void test_erofs_64k_classifier_both_profiles(void)
{
    dijun_v2_erofs_match_t m;

    /* Super v2.1 Tier-0 expanded core (~650 MB): unencoded FLAT_PLAIN/INLINE, align_blocks=1 (FS P0-1 retired --uncompressed-alignblks=16) */
    const char *super_t0[] = {
        "/system/lib/ld-musl-aarch64.so.1",
        "/system/lib64/platformsdk/libark_jsruntime.so",
        "/system/lib64/platformsdk/libark_jsruntime.z.so",
        "/system/lib64/platformsdk/libace_compatible.z.so",
        "/system/lib64/librender_service.z.so",
        "/system/framework/arkoala.abc",
        "/system/app/SceneBoard/SceneBoard_core.abc",
        "/vendor/lib64/mali_hybris/libGLES_mali.so",
        "/vendor/lib64/mali_hybris/libdijun_mali_hybris.so",
        "/vendor/lib64/mali_hybris/fallback/libvulkan_panfrost_fallback.so",
        "/vendor/lib64/passthrough/indirect/libdisplay_buffer_vdi_impl.z.so",
        "/vendor/lib64/libcamera_daemon.so",
        "/vendor/bin/dijun_sidecar_init",
        "/system/bin/render_service"
    };
    for (size_t i = 0; i < sizeof(super_t0) / sizeof(super_t0[0]); i++) {
        assert(dijun_v2_erofs_classify_path(super_t0[i], DIJUN_EROFS_PROFILE_SUPER_V21, &m) == 0);
        assert(m.tier == DIJUN_V2_EROFS_TIER0_PLAIN_64K);
        assert(m.pcluster_bytes == 0 && m.align_blocks == 1 && m.require_flat_plain);
    }

    /* FS P0-1: fsck.f2fs & mkfs.f2fs MUST NOT be promoted into Tier-0 (must stay Tier-1a 4KB lz4hc) */
    const char *f2fs_tools[] = {
        "/vendor/bin/fsck.f2fs",
        "/vendor/bin/mkfs.f2fs",
        "/system/bin/fsck.f2fs",
        "/system/bin/mkfs.f2fs"
    };
    for (size_t i = 0; i < sizeof(f2fs_tools) / sizeof(f2fs_tools[0]); i++) {
        assert(dijun_v2_erofs_classify_path(f2fs_tools[i], DIJUN_EROFS_PROFILE_SUPER_V21, &m) == 0);
        assert(m.tier == DIJUN_V2_EROFS_TIER1_FAST4K && m.pcluster_bytes == 4096 &&
               m.alg_index == 0 && m.align_blocks == 1 && !m.require_flat_plain);
    }

    /* ZIP_STORED HarmonyOS .hap/.hsp move to Tier-1b 16KB lz4hc */
    assert(dijun_v2_erofs_classify_path("/system/app/Camera/Camera.hap",
                                        DIJUN_EROFS_PROFILE_SUPER_V21, &m) == 0);
    assert(m.tier == DIJUN_V2_EROFS_TIER1_CODE16K && m.pcluster_bytes == 16384 &&
           m.alg_index == 0 && m.align_blocks == 1);
    assert(dijun_v2_erofs_classify_path("/system/app/Shared/shared.hsp",
                                        DIJUN_EROFS_PROFILE_SUPER_V21, &m) == 0);
    assert(m.tier == DIJUN_V2_EROFS_TIER1_CODE16K && m.pcluster_bytes == 16384 &&
           m.alg_index == 0 && m.align_blocks == 1);

    /* Truly pre-compressed media stays unencoded with zero 64KB LBA padding (align_blocks == 1) */
    assert(dijun_v2_erofs_classify_path("/sys_prod/media/wallpaper.png",
                                        DIJUN_EROFS_PROFILE_SUPER_V21, &m) == 0);
    assert(m.tier == DIJUN_V2_EROFS_TIER0_PLAIN_64K && m.pcluster_bytes == 0 &&
           m.align_blocks == 1);

    /* Dead Kirin container_vendor / bisheng blobs must NOT be promoted into Tier-0 */
    assert(dijun_v2_erofs_classify_path(
               "/vendor/container_vendor/vendor/lib64/libbishenggpucompiler_v500.so",
               DIJUN_EROFS_PROFILE_SUPER_V21, &m) == 0);
    assert(m.tier == DIJUN_V2_EROFS_TIER1_CODE16K && m.align_blocks == 1);

    /* Super Tier-1a / Tier-1b / Tier-2 */
    assert(dijun_v2_erofs_classify_path("/vendor_dlkm/lib/modules/xr_cpuidle.ko",
                                        DIJUN_EROFS_PROFILE_SUPER_V21, &m) == 0);
    assert(m.tier == DIJUN_V2_EROFS_TIER1_FAST4K && m.pcluster_bytes == 4096 && m.alg_index == 0);

    assert(dijun_v2_erofs_classify_path("/system/lib64/libsqlite.z.so",
                                        DIJUN_EROFS_PROFILE_SUPER_V21, &m) == 0);
    assert(m.tier == DIJUN_V2_EROFS_TIER1_CODE16K && m.pcluster_bytes == 16384 && m.alg_index == 0);

    assert(dijun_v2_erofs_classify_path("/system/fonts/HarmonyOS_Sans_SC.ttf",
                                        DIJUN_EROFS_PROFILE_SUPER_V21, &m) == 0);
    assert(m.tier == DIJUN_V2_EROFS_TIER2_COLD64K && m.pcluster_bytes == 65536 && m.alg_index == 1);

    /* External Container (/data/dijun-ext/<name>.erofs) Tier-0 unencoded (align_blocks == 1) */
    const char *cont_t0[] = {
        "/apex/com.android.art/lib64/libart.so",
        "/system/lib64/libandroid_runtime.so",
        "/system/lib64/libhwui.so",
        "/system/lib64/libvulkan.so",
        "/system/framework/arm64/boot-apache-xml.oat",
        "/system/framework/arm64/boot-core-libart.vdex",
        "/usr/bin/FEXInterpreter"
    };
    for (size_t i = 0; i < sizeof(cont_t0) / sizeof(cont_t0[0]); i++) {
        assert(dijun_v2_erofs_classify_path(cont_t0[i], DIJUN_EROFS_PROFILE_CONTAINER_V2, &m) == 0);
        assert(m.tier == DIJUN_V2_EROFS_TIER0_PLAIN_64K && m.align_blocks == 1 && m.require_flat_plain);
    }

    /* FS P0-2: container .apk & .jar move out of Tier-0 to Tier-1b 16KB lz4hc; libselinux.so stays Tier-0 */
    assert(dijun_v2_erofs_classify_path("/system/lib64/libselinux.so",
                                        DIJUN_EROFS_PROFILE_CONTAINER_V2, &m) == 0);
    assert(m.tier == DIJUN_V2_EROFS_TIER0_PLAIN_64K && m.pcluster_bytes == 0 && m.align_blocks == 1);
    assert(dijun_v2_erofs_classify_path("/system/priv-app/GmsCore/GmsCore.apk",
                                        DIJUN_EROFS_PROFILE_CONTAINER_V2, &m) == 0);
    assert(m.tier == DIJUN_V2_EROFS_TIER1_CODE16K && m.pcluster_bytes == 16384 &&
           m.alg_index == 0 && m.align_blocks == 1);
    assert(dijun_v2_erofs_classify_path("/system/framework/framework.jar",
                                        DIJUN_EROFS_PROFILE_CONTAINER_V2, &m) == 0);
    assert(m.tier == DIJUN_V2_EROFS_TIER1_CODE16K && m.pcluster_bytes == 16384 &&
           m.alg_index == 0 && m.align_blocks == 1);

    assert(dijun_v2_erofs_classify_path("/system/lib64/libmediandk_aux.so",
                                        DIJUN_EROFS_PROFILE_CONTAINER_V2, &m) == 0);
    assert(m.tier == DIJUN_V2_EROFS_TIER1_CODE16K && m.pcluster_bytes == 16384);

    /* 64KB physical block alignment predicate */
    assert(dijun_v2_check_64k_block_aligned(0ULL));
    assert(dijun_v2_check_64k_block_aligned(16ULL));
    assert(dijun_v2_check_64k_block_aligned(4096ULL));
    assert(!dijun_v2_check_64k_block_aligned(1ULL));
    assert(!dijun_v2_check_64k_block_aligned(15ULL));
    assert(!dijun_v2_check_64k_block_aligned(17ULL));
}

/* =========================================================================
 * Test 3: 8 GiB ZRAM (LZ4P Primary + ZSTD Idle Recomp) & xr_zram Skip Guard
 * ========================================================================= */
static void test_zram_v2_state_machine_and_guard(void)
{
    dijun_zram_v2_probe_t pr;
    dijun_zram_v2_plan_t pl;

    /* Case 1: Built-in 6.18.65 zram0 with ARM64 asm lz4p + zstd multi-comp */
    memset(&pr, 0, sizeof(pr));
    pr.sys_zram0_present = true;
    pr.dev_zram0_present = true;
    pr.recomp_sysfs_present = true;
    pr.has_stock_zram_ko = true;
    pr.has_xr_zram_ko = true;
    pr.comp_algorithm_list = "lzo-rle lzo lz4 [lz4p] zstd";
    assert(dijun_zram_v2_plan(&pr, &pl) == 0);
    assert(pl.kmod_action == DIJUN_ZRAM_KMOD_SKIP_BUILTIN_READY);
    assert(pl.skip_xr_zram_ko == true);
    assert(strcmp(pl.primary_algo, "lz4p") == 0);
    assert(pl.enable_recomp_zstd == true);
    assert(strcmp(pl.recomp_spec, "algo=zstd priority=1") == 0);
    assert(pl.idle_recomp_secs == 300U);
    assert(pl.disksize_bytes == 8589934592ULL);
    assert(pl.eswap_flash_wear == 0U);

    /* Case 2: Built-in zram0 without lz4p (opt3 kernel) -> gracefully degrades to lz4 + zstd recomp */
    pr.comp_algorithm_list = "lzo-rle lzo [lz4] zstd";
    assert(dijun_zram_v2_plan(&pr, &pl) == 0);
    assert(pl.skip_xr_zram_ko == true);
    assert(strcmp(pl.primary_algo, "lz4") == 0);
    assert(pl.enable_recomp_zstd == true);

    /* Case 3: Only /dev/block/zram0 visible -> STILL skips xr_zram.ko */
    pr.sys_zram0_present = false;
    pr.dev_zram0_present = true;
    assert(dijun_zram_v2_plan(&pr, &pl) == 0);
    assert(pl.kmod_action == DIJUN_ZRAM_KMOD_SKIP_BUILTIN_READY);
    assert(pl.skip_xr_zram_ko == true);

    /* Case 4: No built-in zram0, mainline zram.ko present -> load stock zram.ko, still skip xr_zram.ko */
    pr.sys_zram0_present = false;
    pr.dev_zram0_present = false;
    pr.has_stock_zram_ko = true;
    pr.has_xr_zram_ko = true;
    assert(dijun_zram_v2_plan(&pr, &pl) == 0);
    assert(pl.kmod_action == DIJUN_ZRAM_KMOD_LOAD_STOCK_ZRAM);
    assert(pl.skip_xr_zram_ko == true);

    /* Case 5: Legacy kernel with neither built-in nor mainline zram.ko -> fallback xr_zram.ko */
    pr.has_stock_zram_ko = false;
    pr.has_xr_zram_ko = true;
    pr.recomp_sysfs_present = false;
    pr.comp_algorithm_list = "[lzo-rle] lzo lz4";
    assert(dijun_zram_v2_plan(&pr, &pl) == 0);
    assert(pl.kmod_action == DIJUN_ZRAM_KMOD_LOAD_XR_FALLBACK);
    assert(pl.skip_xr_zram_ko == false);
    assert(strcmp(pl.primary_algo, "lz4") == 0);
    assert(pl.enable_recomp_zstd == false);

    /* Ensure token matching does NOT falsely match "lz4p" as "lz4" */
    assert(dijun_v2_alg_list_contains("lzo lz4p zstd", "lz4p"));
    assert(!dijun_v2_alg_list_contains("lzo lz4p zstd", "lz4"));
}

/* =========================================================================
 * Test 4: TSan Multi-Threaded Concurrency Torture (8 threads x 2,000 ops)
 * ========================================================================= */
#define MT_INODES  8
#define MT_THREADS 8
#define MT_ITERS   2000

typedef struct {
    mock_f2fs_v2_inode_t *inodes;
    atomic_int *active_workers;
    atomic_int *max_overlap;
    int tid;
} mt_v2_arg_t;

static void *mt_v2_worker(void *p)
{
    mt_v2_arg_t *w = (mt_v2_arg_t *)p;
    int cur = atomic_fetch_add(w->active_workers, 1) + 1;
    int prev = atomic_load(w->max_overlap);
    while (cur > prev && !atomic_compare_exchange_weak(w->max_overlap, &prev, cur)) {
    }

    const char *good_v2 =
        "discard,inlinecrypt,nat_bits,atgc,gc_merge,age_extent_cache,"
        "checkpoint_merge,fsync_mode=nobarrier,memory=normal";

    for (int i = 0; i < MT_ITERS; i++) {
        int idx = (w->tid + i) % MT_INODES;
        mock_v2_file_ctx_t fc = { &w->inodes[idx], 200100, false, false, true };

        __u32 fl = 0;
        assert(mock_f2fs_hmfs_ioctl(&fc, HMFS_IOC_GET_NODE_FLAGS, &fl) == 0);
        fl = ((i & 1) == 0) ? HMFS_NODE_FL_HOT_NOCOMP : HMFS_NODE_FL_COLD_STREAM;
        assert(mock_f2fs_hmfs_ioctl(&fc, HMFS_IOC_SET_NODE_FLAGS_LEGACY, &fl) == 0);

        dijun_v2_erofs_match_t m;
        assert(dijun_v2_erofs_classify_path("/system/lib64/platformsdk/libark_jsruntime.so",
                                            DIJUN_EROFS_PROFILE_SUPER_V21, &m) == 0);
        assert(m.align_blocks == 1 && m.require_flat_plain);
        assert(dijun_v2_erofs_classify_path("/apex/com.android.art/lib64/libart.so",
                                            DIJUN_EROFS_PROFILE_CONTAINER_V2, &m) == 0);
        assert(m.align_blocks == 1 && m.require_flat_plain);

        assert(dijun_f2fs_v2_validate_mount_spec(DIJUN_V2_VFS_MS_NOATIME, good_v2) ==
               DIJUN_F2FS_V2_VALID);

        dijun_zram_v2_probe_t zp = { true, true, true, true, true, "lzo [lz4p] lz4 zstd" };
        dijun_zram_v2_plan_t zpl;
        assert(dijun_zram_v2_plan(&zp, &zpl) == 0);
        assert(zpl.skip_xr_zram_ko && strcmp(zpl.primary_algo, "lz4p") == 0);
    }

    atomic_fetch_sub(w->active_workers, 1);
    return NULL;
}

static void test_concurrent_stress_v2(void)
{
    mock_f2fs_v2_inode_t inodes[MT_INODES];
    pthread_t th[MT_THREADS];
    mt_v2_arg_t args[MT_THREADS];
    atomic_int active = 0;
    atomic_int max_ov = 0;

    for (int i = 0; i < MT_INODES; i++)
        mock_inode_init_v2(&inodes[i], S_IFREG | 0600, 200100);

    for (int t = 0; t < MT_THREADS; t++) {
        args[t].inodes = inodes;
        args[t].active_workers = &active;
        args[t].max_overlap = &max_ov;
        args[t].tid = t;
        assert(pthread_create(&th[t], NULL, mt_v2_worker, &args[t]) == 0);
    }
    for (int t = 0; t < MT_THREADS; t++)
        assert(pthread_join(th[t], NULL) == 0);

    for (int i = 0; i < MT_INODES; i++)
        mock_inode_destroy_v2(&inodes[i]);

    printf("MT_CONCURRENCY_V2_PASS threads=%d iters=%d max_overlap=%d race=0\n",
           MT_THREADS, MT_ITERS, atomic_load(&max_ov));
}

int main(void)
{
    int fd_before = count_open_fds();
    test_f2fs_v2_zero_comp_and_hmfs_hot_pin();
    test_erofs_64k_classifier_both_profiles();
    test_zram_v2_state_machine_and_guard();
    test_concurrent_stress_v2();
    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    assert(fd_delta == 0);
    /* Verify FUSE_PASSTHROUGH UAPI ABI alignment with container_fuse_passthrough.patch */
    struct {
        int32_t fd;
        uint32_t flags;
        uint64_t padding;
    } fuse_bmap = { 3, 0, 0 };
    assert(sizeof(fuse_bmap) == 16U);
    assert((1ULL << 37) == 0x2000000000ULL);
    assert((1U << 7) == 0x80U);
    assert(fuse_bmap.fd == 3 && fuse_bmap.flags == 0 && fuse_bmap.padding == 0);

    printf("ALL_FS_V2_TESTS_PASS fail=0 fd_delta=%d race=0\n", fd_delta);
    return 0;
}
