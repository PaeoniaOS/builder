/* SPDX-License-Identifier: MIT */
/*
 * dijun Topic 11 v2.0 Cross-Layer Filesystem, 64KB Large-Folio EROFS,
 * Zero-Compression Inlinecrypt F2FS v2, and Built-in LZ4P+ZSTD ZRAM Core Engine.
 *
 * Pure C11 header-clean implementation (thread-safe, zero global mutable state).
 * Shared by AArch64 device CLI (dijun_fs_v2_tool), host validator, and
 * Normal / ASan+UBSan+LSan / TSan sanitizer test suites.
 */
#ifndef DIJUN_FS_V2_CORE_H
#define DIJUN_FS_V2_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline int dijun_v2_ascii_tolower(int c)
{
    return (c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c;
}

static inline int dijun_v2_ascii_strcasecmp(const char *a, const char *b)
{
    unsigned char ca, cb;
    while (*a && *b) {
        ca = (unsigned char)dijun_v2_ascii_tolower((unsigned char)*a++);
        cb = (unsigned char)dijun_v2_ascii_tolower((unsigned char)*b++);
        if (ca != cb)
            return (int)ca - (int)cb;
    }
    return dijun_v2_ascii_tolower((unsigned char)*a) -
           dijun_v2_ascii_tolower((unsigned char)*b);
}

static inline char *dijun_v2_next_comma_tok(char **cursor)
{
    char *start;
    char *comma;
    if (!cursor || !*cursor || **cursor == '\0')
        return NULL;
    start = *cursor;
    comma = strchr(start, ',');
    if (comma) {
        *comma = '\0';
        *cursor = comma + 1;
    } else {
        *cursor = start + strlen(start);
    }
    return start;
}

static inline const char *dijun_v2_basename_ptr(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

static inline const char *dijun_v2_ext_ptr(const char *base)
{
    const char *dot = strrchr(base, '.');
    if (!dot || dot == base || dot[1] == '\0')
        return NULL;
    return dot + 1;
}

static inline bool dijun_v2_has_suffix_ci(const char *str, const char *sfx)
{
    size_t sl = strlen(str);
    size_t xl = strlen(sfx);
    if (sl < xl)
        return false;
    return dijun_v2_ascii_strcasecmp(str + sl - xl, sfx) == 0;
}

static inline bool dijun_v2_has_prefix(const char *str, const char *pfx)
{
    return strncmp(str, pfx, strlen(pfx)) == 0;
}

static inline bool dijun_v2_contains_ci(const char *hay, const char *needle)
{
    size_t nl;
    const char *p;
    if (!hay || !needle || *needle == '\0')
        return false;
    nl = strlen(needle);
    for (p = hay; *p != '\0'; p++) {
        size_t i = 0;
        while (i < nl && p[i] != '\0' &&
               dijun_v2_ascii_tolower((unsigned char)p[i]) ==
               dijun_v2_ascii_tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nl)
            return true;
    }
    return false;
}

/* =========================================================================
 * 1. Layer 1: LZ4 Legacy Ramdisk Frame Validator (magic 02 21 4c 18)
 * ========================================================================= */
#define DIJUN_V2_LZ4_LEGACY_MAGIC_LE 0x184c2102U
#define DIJUN_V2_LZ4_LEGACY_MAX_BLK  (8U * 1024U * 1024U)

typedef enum {
    DIJUN_V2_L1_OK = 0,
    DIJUN_V2_L1_ERR_NULL = -1,
    DIJUN_V2_L1_ERR_TOO_SMALL = -2,
    DIJUN_V2_L1_ERR_BAD_MAGIC = -3,
    DIJUN_V2_L1_ERR_TRUNCATED_BLOCK = -4,
    DIJUN_V2_L1_ERR_OVERSIZED_BLOCK = -5,
    DIJUN_V2_L1_ERR_EMPTY_STREAM = -6
} dijun_v2_l1_status_t;

static inline uint32_t dijun_v2_read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline dijun_v2_l1_status_t dijun_v2_l1_verify_lz4_legacy(
    const uint8_t *buf, size_t len, uint32_t *out_blocks)
{
    size_t off = 0;
    uint32_t blocks = 0;

    if (!buf)
        return DIJUN_V2_L1_ERR_NULL;
    if (len < 8)
        return DIJUN_V2_L1_ERR_TOO_SMALL;
    if (dijun_v2_read_le32(buf) != DIJUN_V2_LZ4_LEGACY_MAGIC_LE)
        return DIJUN_V2_L1_ERR_BAD_MAGIC;

    off = 4;
    while (off < len) {
        uint32_t csize;
        if (len - off < 4)
            return DIJUN_V2_L1_ERR_TRUNCATED_BLOCK;
        csize = dijun_v2_read_le32(buf + off);
        off += 4;
        if (csize == DIJUN_V2_LZ4_LEGACY_MAGIC_LE)
            continue;
        if (csize == 0 || csize > DIJUN_V2_LZ4_LEGACY_MAX_BLK)
            return DIJUN_V2_L1_ERR_OVERSIZED_BLOCK;
        if (len - off < (size_t)csize)
            return DIJUN_V2_L1_ERR_TRUNCATED_BLOCK;
        off += (size_t)csize;
        blocks++;
    }

    if (blocks == 0)
        return DIJUN_V2_L1_ERR_EMPTY_STREAM;
    if (out_blocks)
        *out_blocks = blocks;
    return DIJUN_V2_L1_OK;
}

/* =========================================================================
 * 2. Layer 2 & 4: 64KB Large-Folio (PTE_CONT) EROFS Classifier
 *    - Profile 0: super v2.1 (~650 MB Tier-0 unencoded direct mmap, align_blocks=1)
 *    - Profile 1: /data/dijun-ext/<name>.erofs external container (libart/oat/vdex)
 * ========================================================================= */
#define DIJUN_EROFS_BLK_BYTES       4096U
#define DIJUN_EROFS_PTE_CONT_BLKS   16U
#define DIJUN_EROFS_PTE_CONT_BYTES  65536U

typedef enum {
    DIJUN_EROFS_PROFILE_SUPER_V21 = 0,
    DIJUN_EROFS_PROFILE_CONTAINER_V2 = 1
} dijun_erofs_profile_t;

typedef enum {
    DIJUN_V2_EROFS_TIER0_PLAIN_64K = 0, /* 0B pcluster, unencoded FLAT_PLAIN/INLINE, align_blocks=1 */
    DIJUN_V2_EROFS_TIER1_FAST4K = 1,    /* 4KB pcluster, alg 0 (lz4hc,12): bin & .ko */
    DIJUN_V2_EROFS_TIER1_CODE16K = 2,   /* 16KB pcluster, alg 0 (lz4hc,12): regular libs/.abc */
    DIJUN_V2_EROFS_TIER2_COLD64K = 3    /* 64KB pcluster, alg 1 (zstd,15): fonts/models/cfgs */
} dijun_v2_erofs_tier_t;

typedef struct {
    dijun_v2_erofs_tier_t tier;
    uint32_t pcluster_bytes;
    uint32_t alg_index;
    uint32_t align_blocks; /* 1 (4KB) across all tiers since FS P0-1 retired --uncompressed-alignblks=16 */
    bool require_flat_plain;
    const char *tier_name;
    const char *reason;
} dijun_v2_erofs_match_t;

static inline bool dijun_v2_check_64k_block_aligned(uint64_t phys_blkaddr)
{
    return (phys_blkaddr % (uint64_t)DIJUN_EROFS_PTE_CONT_BLKS) == 0ULL;
}

static inline bool dijun_v2_is_precompressed_ext_for_profile(
    const char *ext, dijun_erofs_profile_t profile)
{
    static const char *const media_exts[] = {
        "png", "jpg", "jpeg", "webp", "gif", "heic", "heif", "avif",
        "mp4", "mkv", "webm", "mov", "m4a", "mp3", "aac", "ogg", "flac", "opus",
        "zip", "gz", "xz", "zst", "lz4", "bz2", "7z", "erofs", "apex"
    };
    size_t i;
    if (!ext)
        return false;
    for (i = 0; i < sizeof(media_exts) / sizeof(media_exts[0]); i++) {
        if (dijun_v2_ascii_strcasecmp(ext, media_exts[i]) == 0)
            return true;
    }
    /* FS P0-2: container .apk/.jar hold ZIP_STORED payloads and move to Tier-1b 16KB lz4hc */
    if (profile == DIJUN_EROFS_PROFILE_SUPER_V21 &&
        dijun_v2_ascii_strcasecmp(ext, "apk") == 0) {
        return true;
    }
    return false;
}

static inline bool dijun_v2_is_precompressed_ext(const char *ext)
{
    return dijun_v2_is_precompressed_ext_for_profile(ext, DIJUN_EROFS_PROFILE_SUPER_V21);
}

static inline bool dijun_v2_path_in_bin_dir(const char *norm_path)
{
    return dijun_v2_has_prefix(norm_path, "bin/") ||
           dijun_v2_has_prefix(norm_path, "sbin/") ||
           strstr(norm_path, "/bin/") != NULL ||
           strstr(norm_path, "/sbin/") != NULL;
}

static inline bool dijun_v2_is_code_or_exec_ext(const char *base, const char *ext)
{
    if (dijun_v2_has_suffix_ci(base, ".z.so") ||
        dijun_v2_has_suffix_ci(base, ".so") ||
        strstr(base, ".so.") != NULL) {
        return true;
    }
    if (!ext)
        return false;
    return dijun_v2_ascii_strcasecmp(ext, "abc") == 0 ||
           dijun_v2_ascii_strcasecmp(ext, "an") == 0 ||
           dijun_v2_ascii_strcasecmp(ext, "oat") == 0 ||
           dijun_v2_ascii_strcasecmp(ext, "odex") == 0 ||
           dijun_v2_ascii_strcasecmp(ext, "vdex") == 0 ||
           dijun_v2_ascii_strcasecmp(ext, "art") == 0 ||
           dijun_v2_ascii_strcasecmp(ext, "elf") == 0;
}

/*
 * Super v2.1 expanded Tier-0 (~650 MB hot code / runtime / GPU / SceneBoard / Sidecar).
 * Excludes legacy Kirin container_vendor/hisilicon dead blobs slated for pruning.
 */
static inline bool dijun_v2_is_super_tier0_hot(const char *norm_path, const char *base,
                                               const char *ext)
{
    static const char *const hot_daemons[] = {
        "init", "samgr", "render_service", "foundation", "appspawn",
        "nwebspawn", "cjappspawn", "storage_daemon", "hilogd", "hdf_devmgr",
        "audio_server", "camera_service", "multimodalinput", "accountmgr",
        "param_watcher", "dijun_sidecar_init", "dijun_ril_bridge",
        "dijun_xring_perf_daemon", "dijun_smart_chg_daemon",
        "dijun_typec_audio_router"
    };
    static const char *const hot_prefixes[] = {
        "ld-musl-aarch64", "linker64", "libc.so", "libc++.so",
        "libhilog", "libipc_", "libbeget", "libutils.z.so",
        "libsec_shared", "libeventhandler", "libsamgr",
        /* ArkTS / JS / ETS / AceUI / ArkWeb / Arkoala / V8 core */
        "libark_jsruntime", "libark_jsoptimizer", "libark_llvmcodegen",
        "libarkruntime", "libarkcompiler", "libarkui", "libarkweb",
        "libnweb", "libace_compatible", "libace_napi", "libets_runtime",
        "libArkoalaNative", "libv8_shared", "stub.an",
        /* Render / Graphics / Skia / DDGR / Rosen / Window / SceneBoard core */
        "librender_service", "lib2d_graphics", "libskia", "libddgr", "librosen",
        "libwm", "libwms", "libdm", "libwindow_", "libscene_board",
        "libsceneboard", "libvsync", "libsurface", "libdisplay_manager",
        /* Mali / PanVK / Vulkan / Gallium / EGL / GLES / VDI / VPU */
        "libdijun_", "libGLES_mali", "libvulkan_", "libgallium",
        "libEGL_", "libGLESv2", "libGLESv3", "libpanfrost", "libpanvk",
        "libdisplay_composer_vdi", "libdisplay_buffer_vdi",
        "libOMX_Core", "libvpu_", "libmedia_codec", "libohosffmpeg",
        /* Core ability / bundle / data / audio / camera / comm / input / security / sidecar */
        "libabilityms", "libbms", "libarkdata_db_core", "libmedialibrary_data_extension",
        "libcamera_daemon", "libcamera_service", "libcamera_framework",
        "libips_core", "libaudio_policy", "libaudio_service", "libaudio_renderer",
        "libaudio_capturer", "libaudio_client", "libtelephony_", "libril_",
        "libbt_", "libwifi_", "libmmi_", "libmmi-server", "libmultimodal", "libinputmethod",
        "libpowermgr", "libxpowerservice", "libbattery", "libhuks", "libuserauth",
        "libfingerprint", "libfaceid"
    };
    size_t i;

    /* Never promote Kirin legacy container_vendor or bisheng dead blobs into Tier-0 */
    if (strstr(norm_path, "container_vendor/") != NULL ||
        dijun_v2_contains_ci(base, "bisheng") ||
        dijun_v2_contains_ci(base, "maleoon") ||
        dijun_v2_contains_ci(base, "hvgr")) {
        return false;
    }

    /* Core system daemons */
    if (dijun_v2_path_in_bin_dir(norm_path)) {
        for (i = 0; i < sizeof(hot_daemons) / sizeof(hot_daemons[0]); i++) {
            if (strcmp(base, hot_daemons[i]) == 0)
                return true;
        }
    }

    /* SceneBoard / Framework / ArkUI hot .abc bytecode */
    if (ext && dijun_v2_ascii_strcasecmp(ext, "abc") == 0) {
        if (strstr(norm_path, "framework/") != NULL ||
            strstr(norm_path, "etc/abc/") != NULL ||
            dijun_v2_contains_ci(norm_path, "sceneboard") ||
            dijun_v2_contains_ci(norm_path, "systemui") ||
            dijun_v2_contains_ci(norm_path, "launcher")) {
            return true;
        }
    }

    /* Hot runtime / render / GPU / VDI / Sidecar shared libraries */
    if (dijun_v2_is_code_or_exec_ext(base, ext)) {
        if (strstr(norm_path, "mali_hybris/") != NULL ||
            strstr(norm_path, "passthrough/indirect/") != NULL ||
            dijun_v2_contains_ci(norm_path, "sceneboard")) {
            /* Exclude giant Kirin Ascend/Bisheng blobs already filtered above */
            if (!dijun_v2_contains_ci(base, "ascendc") &&
                !dijun_v2_contains_ci(base, "npucore_elementary")) {
                return true;
            }
        }
        for (i = 0; i < sizeof(hot_prefixes) / sizeof(hot_prefixes[0]); i++) {
            if (dijun_v2_has_prefix(base, hot_prefixes[i]))
                return true;
        }
    }

    return false;
}

/*
 * External Container (/data/dijun-ext/<name>.erofs) Tier-0 64KB large-folio rules:
 * ART (libart.so), core boot-*.oat / .vdex / .art, Bionic libc/linker64,
 * Android runtime, HWUI/Skia/Vulkan/EGL/Binder, FEX/Box64 JIT cores.
 */
static inline bool dijun_v2_is_container_tier0_hot(const char *norm_path, const char *base,
                                                   const char *ext)
{
    static const char *const cont_prefixes[] = {
        "linker64", "libc.so", "libc++.so", "libm.so", "libdl.so", "libselinux.so",
        "libart.so", "libartbase.so", "libartpalette", "libdexfile.so",
        "libopenjdk", "libnativebridge", "libandroid_runtime",
        "libbinder.so", "libbinder_ndk.so", "libhwui.so", "libskia",
        "libEGL", "libGLESv2", "libGLESv3", "libvulkan", "libGLES_mali",
        "libgui.so", "libui.so", "libsurfaceflinger", "libutils.so",
        "libcutils.so", "liblog.so", "libicui18n.so", "libicuuc.so",
        "FEXInterpreter", "box64", "ld-linux-aarch64"
    };
    size_t i;

    /* Core framework boot classpath AOT images (.oat / .vdex / .art) */
    if (ext && (dijun_v2_ascii_strcasecmp(ext, "oat") == 0 ||
                dijun_v2_ascii_strcasecmp(ext, "vdex") == 0 ||
                dijun_v2_ascii_strcasecmp(ext, "art") == 0)) {
        if (strstr(norm_path, "framework/") != NULL ||
            dijun_v2_has_prefix(base, "boot-") ||
            dijun_v2_has_prefix(base, "services.")) {
            return true;
        }
    }

    for (i = 0; i < sizeof(cont_prefixes) / sizeof(cont_prefixes[0]); i++) {
        if (dijun_v2_has_prefix(base, cont_prefixes[i]))
            return true;
    }

    return false;
}

static inline int dijun_v2_erofs_classify_path(
    const char *raw_path,
    dijun_erofs_profile_t profile,
    dijun_v2_erofs_match_t *out)
{
    const char *p;
    const char *base;
    const char *ext;
    bool is_hot = false;

    if (!raw_path || !out)
        return -22; /* -EINVAL */

    p = raw_path;
    while (*p == '/' || (p[0] == '.' && p[1] == '/')) {
        if (*p == '/')
            p++;
        else
            p += 2;
    }
    if (*p == '\0')
        return -22;

    base = dijun_v2_basename_ptr(p);
    ext = dijun_v2_ext_ptr(base);

    if (profile == DIJUN_EROFS_PROFILE_SUPER_V21) {
        is_hot = dijun_v2_is_super_tier0_hot(p, base, ext);
    } else {
        is_hot = dijun_v2_is_container_tier0_hot(p, base, ext);
    }

    if (is_hot) {
        out->tier = DIJUN_V2_EROFS_TIER0_PLAIN_64K;
        out->pcluster_bytes = 0;
        out->alg_index = 0;
        out->align_blocks = 1;
        out->require_flat_plain = true;
        out->tier_name = (profile == DIJUN_EROFS_PROFILE_SUPER_V21)
                             ? "TIER0_SUPER_64K_PTE_CONT"
                             : "TIER0_CONTAINER_64K_PTE_CONT";
        out->reason = "uncompressed_iomap_large_folio_no_lba_pad";
        return 0;
    }

    if (dijun_v2_is_precompressed_ext_for_profile(ext, profile)) {
        out->tier = DIJUN_V2_EROFS_TIER0_PLAIN_64K;
        out->pcluster_bytes = 0;
        out->alg_index = 0;
        out->align_blocks = 1;
        out->require_flat_plain = true;
        out->tier_name = "TIER0_PRECOMPRESSED_EXEMPT";
        out->reason = "already_compressed_media_or_pkg_no_lba_pad";
        return 0;
    }

    /* Tier-1a: Kernel modules (.ko) & executables in bin/sbin (incl. fsck.f2fs/mkfs.f2fs) -> 4KB lz4hc */
    if ((ext && dijun_v2_ascii_strcasecmp(ext, "ko") == 0) ||
        (!ext && dijun_v2_path_in_bin_dir(p)) ||
        (dijun_v2_path_in_bin_dir(p) && ext &&
         dijun_v2_ascii_strcasecmp(ext, "sh") != 0 &&
         dijun_v2_ascii_strcasecmp(ext, "cfg") != 0 &&
         dijun_v2_ascii_strcasecmp(ext, "json") != 0 &&
         dijun_v2_ascii_strcasecmp(ext, "xml") != 0)) {
        out->tier = DIJUN_V2_EROFS_TIER1_FAST4K;
        out->pcluster_bytes = 4096;
        out->alg_index = 0;
        out->align_blocks = 1;
        out->require_flat_plain = false;
        out->tier_name = "TIER1_EXEC_KO_4K_LZ4HC12";
        out->reason = "exec_or_kmod_zero_read_amplification";
        return 0;
    }

    /* Tier-1b: ZIP_STORED packages (.hap/.hsp in super, .apk/.jar in container), shared libs & bytecode -> 16KB lz4hc */
    if (dijun_v2_is_code_or_exec_ext(base, ext) ||
        (ext && profile == DIJUN_EROFS_PROFILE_SUPER_V21 &&
         (dijun_v2_ascii_strcasecmp(ext, "hap") == 0 ||
          dijun_v2_ascii_strcasecmp(ext, "hsp") == 0)) ||
        (ext && profile == DIJUN_EROFS_PROFILE_CONTAINER_V2 &&
         (dijun_v2_ascii_strcasecmp(ext, "apk") == 0 ||
          dijun_v2_ascii_strcasecmp(ext, "jar") == 0))) {
        out->tier = DIJUN_V2_EROFS_TIER1_CODE16K;
        out->pcluster_bytes = 16384;
        out->alg_index = 0;
        out->align_blocks = 1;
        out->require_flat_plain = false;
        out->tier_name = "TIER1_LIB_ABC_16K_LZ4HC12";
        out->reason = "code_pkg_and_bytecode_16k_lz4hc";
        return 0;
    }

    /* Tier-2: Cold static assets (fonts, ICU, models, configs) -> 64KB zstd,15 */
    out->tier = DIJUN_V2_EROFS_TIER2_COLD64K;
    out->pcluster_bytes = 65536;
    out->alg_index = 1;
    out->align_blocks = 1;
    out->require_flat_plain = false;
    out->tier_name = "TIER2_STATIC_64K_ZSTD15";
    out->reason = "cold_static_asset_64k_zstd15";
    return 0;
}

/* =========================================================================
 * 3. Layer 3: Mainline 6.18.65 /data F2FS v2 Zero-Compression Policy
 *    - 100% ZERO compression (no compress_* allowed!) for 4.2 GB/s inlinecrypt DMA
 *    - Mandatory nat_bits + discard + inlinecrypt + atgc + gc_merge +
 *      age_extent_cache + checkpoint_merge + fsync_mode=nobarrier + memory=normal
 *    - Strict VFS MS_NOATIME separation (never inside mount(2) data string)
 *    - Hot databases pinned to CURSEG_HOT_DATA via mkfs -E + HMFS ioctl 0x8004f547
 * ========================================================================= */
#define DIJUN_V2_F2FS_EXT_MAX_LEN 7U
#define DIJUN_V2_VFS_MS_NOATIME   0x0400UL

typedef enum {
    DIJUN_F2FS_V2_VALID = 0,
    DIJUN_F2FS_V2_ERR_NULL = -1,
    DIJUN_F2FS_V2_ERR_MISSING_MS_NOATIME = -2,
    DIJUN_F2FS_V2_ERR_VFS_FLAG_IN_DATA = -3,
    DIJUN_F2FS_V2_ERR_HOT_EXT_IN_DATA = -4,
    DIJUN_F2FS_V2_ERR_COMPRESSION_FORBIDDEN = -5,
    DIJUN_F2FS_V2_ERR_MISSING_DISCARD = -6,
    DIJUN_F2FS_V2_ERR_MISSING_INLINECRYPT = -7,
    DIJUN_F2FS_V2_ERR_MISSING_NAT_BITS = -8,
    DIJUN_F2FS_V2_ERR_MISSING_ATGC = -9,
    DIJUN_F2FS_V2_ERR_MISSING_GC_MERGE = -10,
    DIJUN_F2FS_V2_ERR_MISSING_AGE_EXTENT = -11,
    DIJUN_F2FS_V2_ERR_MISSING_CP_MERGE = -12,
    DIJUN_F2FS_V2_ERR_WRONG_FSYNC_MODE = -13,
    DIJUN_F2FS_V2_ERR_WRONG_MEMORY_MODE = -14,
    DIJUN_F2FS_V2_ERR_UNKNOWN_PARAM = -15
} dijun_f2fs_v2_mount_err_t;

typedef enum {
    DIJUN_V2_DATA_HOT_DB_PIN_CURSEG = 0,      /* .db/.db-wal/.db-shm/.db-journal: 0 comp + HOT_DATA */
    DIJUN_V2_DATA_CONTAINER_BACKED_RAW = 1,   /* /data/dijun-ext/<name>.erofs: 0 comp + BACKED_BY_FILE */
    DIJUN_V2_DATA_CODE_ZERO_COMP_DMA = 2,     /* .so/.abc/.oat/.vdex: 0 comp hardware DMA mmap */
    DIJUN_V2_DATA_MEDIA_GENERAL_RAW = 3       /* media & general user files: 0 comp 4.2GB/s DMA */
} dijun_v2_data_tier_t;

typedef struct {
    dijun_v2_data_tier_t tier;
    bool enable_f2fs_compression;   /* Always false in Topic 11 v2.0 */
    bool pin_hot_data_hmfs_ioctl;   /* True for db/db-wal/db-shm/db-journal (0x8004f547) */
    bool mkfs_hot_ext_eligible;     /* True when ext len <= 7 (db/db-wal/db-shm) */
    const char *tier_name;
    const char *policy_note;
} dijun_v2_data_policy_t;

static inline bool dijun_v2_is_vfs_flag_token(const char *key)
{
    static const char *const vfs_tokens[] = {
        "noatime", "atime", "nodiratime", "diratime", "relatime", "strictatime",
        "rw", "ro", "nosuid", "suid", "nodev", "dev", "noexec", "exec",
        "sync", "async", "remount", "mand", "nomand"
    };
    size_t i;
    for (i = 0; i < sizeof(vfs_tokens) / sizeof(vfs_tokens[0]); i++) {
        if (strcmp(key, vfs_tokens[i]) == 0)
            return true;
    }
    return false;
}

static inline bool dijun_v2_is_f2fs_compress_param(const char *key)
{
    return strcmp(key, "compress_algorithm") == 0 ||
           strcmp(key, "compress_log_size") == 0 ||
           strcmp(key, "compress_extension") == 0 ||
           strcmp(key, "nocompress_extension") == 0 ||
           strcmp(key, "compress_chksum") == 0 ||
           strcmp(key, "compress_mode") == 0 ||
           strcmp(key, "compress_cache") == 0;
}

static inline bool dijun_v2_is_known_618_f2fs_key(const char *key)
{
    static const char *const keys[] = {
        "background_gc", "disable_roll_forward", "norecovery", "discard", "nodiscard",
        "no_heap", "heap", "user_xattr", "nouser_xattr", "acl", "noacl",
        "active_logs", "disable_ext_identify", "inline_xattr", "noinline_xattr",
        "inline_xattr_size", "inline_data", "noinline_data", "inline_dentry",
        "noinline_dentry", "flush_merge", "noflush_merge", "barrier", "nobarrier",
        "fastboot", "extent_cache", "noextent_cache", "data_flush", "reserve_root",
        "reserve_node", "resgid", "resuid", "mode", "lazytime", "nolazytime",
        "quota", "noquota", "usrquota", "grpquota", "prjquota", "nat_bits",
        "alloc_mode", "fsync_mode", "inlinecrypt", "checkpoint", "checkpoint_merge",
        "nocheckpoint_merge", "atgc", "gc_merge", "nogc_merge",
        "discard_unit", "memory", "age_extent_cache", "errors", "lookup_mode"
    };
    size_t i;
    for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        if (strcmp(key, keys[i]) == 0)
            return true;
    }
    return false;
}

static inline dijun_f2fs_v2_mount_err_t dijun_f2fs_v2_validate_mount_spec(
    unsigned long vfs_mountflags, const char *mount_data)
{
    char buf[2048];
    size_t dlen;
    char *tok;
    char *cursor;
    bool saw_discard = false;
    bool saw_inlinecrypt = false;
    bool saw_nat_bits = false;
    bool saw_atgc = false;
    bool saw_gc_merge = false;
    bool saw_age_extent = false;
    bool saw_cp_merge = false;
    bool saw_fsync_nobarrier = false;
    bool saw_memory_normal = false;

    if (!mount_data)
        return DIJUN_F2FS_V2_ERR_NULL;
    if ((vfs_mountflags & DIJUN_V2_VFS_MS_NOATIME) == 0)
        return DIJUN_F2FS_V2_ERR_MISSING_MS_NOATIME;

    dlen = strlen(mount_data);
    if (dlen == 0 || dlen >= sizeof(buf))
        return DIJUN_F2FS_V2_ERR_UNKNOWN_PARAM;

    memcpy(buf, mount_data, dlen + 1);
    cursor = buf;
    while ((tok = dijun_v2_next_comma_tok(&cursor)) != NULL) {
        char *eq = strchr(tok, '=');
        const char *key = tok;
        const char *val = NULL;
        if (eq) {
            *eq = '\0';
            val = eq + 1;
        }
        if (*key == '\0')
            continue;

        if (dijun_v2_is_vfs_flag_token(key))
            return DIJUN_F2FS_V2_ERR_VFS_FLAG_IN_DATA;
        if (strcmp(key, "hot_ext") == 0)
            return DIJUN_F2FS_V2_ERR_HOT_EXT_IN_DATA;
        if (dijun_v2_is_f2fs_compress_param(key))
            return DIJUN_F2FS_V2_ERR_COMPRESSION_FORBIDDEN;
        if (!dijun_v2_is_known_618_f2fs_key(key))
            return DIJUN_F2FS_V2_ERR_UNKNOWN_PARAM;

        if (strcmp(key, "discard") == 0) {
            saw_discard = true;
        } else if (strcmp(key, "inlinecrypt") == 0) {
            saw_inlinecrypt = true;
        } else if (strcmp(key, "nat_bits") == 0) {
            saw_nat_bits = true;
        } else if (strcmp(key, "atgc") == 0) {
            saw_atgc = true;
        } else if (strcmp(key, "gc_merge") == 0) {
            saw_gc_merge = true;
        } else if (strcmp(key, "age_extent_cache") == 0) {
            saw_age_extent = true;
        } else if (strcmp(key, "checkpoint_merge") == 0) {
            saw_cp_merge = true;
        } else if (strcmp(key, "fsync_mode") == 0) {
            if (!val || strcmp(val, "nobarrier") != 0)
                return DIJUN_F2FS_V2_ERR_WRONG_FSYNC_MODE;
            saw_fsync_nobarrier = true;
        } else if (strcmp(key, "memory") == 0) {
            if (!val || strcmp(val, "normal") != 0)
                return DIJUN_F2FS_V2_ERR_WRONG_MEMORY_MODE;
            saw_memory_normal = true;
        }
    }

    if (!saw_discard)
        return DIJUN_F2FS_V2_ERR_MISSING_DISCARD;
    if (!saw_inlinecrypt)
        return DIJUN_F2FS_V2_ERR_MISSING_INLINECRYPT;
    if (!saw_nat_bits)
        return DIJUN_F2FS_V2_ERR_MISSING_NAT_BITS;
    if (!saw_atgc)
        return DIJUN_F2FS_V2_ERR_MISSING_ATGC;
    if (!saw_gc_merge)
        return DIJUN_F2FS_V2_ERR_MISSING_GC_MERGE;
    if (!saw_age_extent)
        return DIJUN_F2FS_V2_ERR_MISSING_AGE_EXTENT;
    if (!saw_cp_merge)
        return DIJUN_F2FS_V2_ERR_MISSING_CP_MERGE;
    if (!saw_fsync_nobarrier)
        return DIJUN_F2FS_V2_ERR_WRONG_FSYNC_MODE;
    if (!saw_memory_normal)
        return DIJUN_F2FS_V2_ERR_WRONG_MEMORY_MODE;

    return DIJUN_F2FS_V2_VALID;
}

static inline int dijun_f2fs_v2_classify_data_file(
    const char *path, dijun_v2_data_policy_t *out)
{
    const char *base;
    const char *ext;

    if (!path || !out)
        return -22;

    memset(out, 0, sizeof(*out));
    out->enable_f2fs_compression = false; /* Topic 11 v2.0: 100% zero compression */

    base = dijun_v2_basename_ptr(path);
    ext = dijun_v2_ext_ptr(base);

    if ((ext && dijun_v2_ascii_strcasecmp(ext, "erofs") == 0) ||
        strstr(path, "/dijun-ext/") != NULL) {
        out->tier = DIJUN_V2_DATA_CONTAINER_BACKED_RAW;
        out->pin_hot_data_hmfs_ioctl = false;
        out->mkfs_hot_ext_eligible = false;
        out->tier_name = "CONTAINER_BACKED_RAW";
        out->policy_note = "zero_comp_backed_by_file_direct_mount";
        return 0;
    }

    if (ext && (dijun_v2_ascii_strcasecmp(ext, "db") == 0 ||
                dijun_v2_ascii_strcasecmp(ext, "db-wal") == 0 ||
                dijun_v2_ascii_strcasecmp(ext, "db-shm") == 0 ||
                dijun_v2_ascii_strcasecmp(ext, "db-journal") == 0 ||
                dijun_v2_ascii_strcasecmp(ext, "sqlite") == 0 ||
                dijun_v2_ascii_strcasecmp(ext, "wal") == 0)) {
        out->tier = DIJUN_V2_DATA_HOT_DB_PIN_CURSEG;
        out->pin_hot_data_hmfs_ioctl = true;
        out->mkfs_hot_ext_eligible = (strlen(ext) <= DIJUN_V2_F2FS_EXT_MAX_LEN);
        out->tier_name = "HOT_DB_CURSEG_PIN";
        out->policy_note = out->mkfs_hot_ext_eligible
                               ? "zero_comp_mkfs_E_and_hmfs_0x8004f547_hot_data"
                               : "zero_comp_hmfs_0x8004f547_hot_data_over7char";
        return 0;
    }

    if (dijun_v2_is_code_or_exec_ext(base, ext)) {
        out->tier = DIJUN_V2_DATA_CODE_ZERO_COMP_DMA;
        out->pin_hot_data_hmfs_ioctl = false;
        out->mkfs_hot_ext_eligible = false;
        out->tier_name = "CODE_ZERO_COMP_DMA";
        out->policy_note = "zero_comp_inlinecrypt_direct_mmap_no_cpages";
        return 0;
    }

    out->tier = DIJUN_V2_DATA_MEDIA_GENERAL_RAW;
    out->pin_hot_data_hmfs_ioctl = false;
    out->mkfs_hot_ext_eligible = false;
    out->tier_name = "MEDIA_GENERAL_RAW";
    out->policy_note = "zero_comp_ufs41_4200mbs_inlinecrypt_dma";
    return 0;
}

/* =========================================================================
 * 4. Layer 5: 8GB ZRAM (LZ4P Primary + ZSTD Idle Recomp) & xr_zram Guard
 * ========================================================================= */
#define DIJUN_ZRAM_V2_DEFAULT_BYTES     8589934592ULL /* 8 GiB pure RAM */
#define DIJUN_ZRAM_V2_DEFAULT_IDLE_SECS 300U          /* >= 5 min idle */

typedef enum {
    DIJUN_ZRAM_KMOD_SKIP_BUILTIN_READY = 0, /* /sys/block/zram0 or /dev/block/zram0 already ready */
    DIJUN_ZRAM_KMOD_LOAD_STOCK_ZRAM = 1,    /* built-in absent, load mainline zram.ko */
    DIJUN_ZRAM_KMOD_LOAD_XR_FALLBACK = 2,   /* fallback to xr_zram.ko only when no zram0 */
    DIJUN_ZRAM_KMOD_NONE_AVAILABLE = 3
} dijun_zram_kmod_action_t;

typedef struct {
    bool sys_zram0_present;
    bool dev_zram0_present;
    bool recomp_sysfs_present;
    bool has_stock_zram_ko;
    bool has_xr_zram_ko;
    const char *comp_algorithm_list;
} dijun_zram_v2_probe_t;

typedef struct {
    dijun_zram_kmod_action_t kmod_action;
    bool skip_xr_zram_ko;
    const char *primary_algo;       /* "lz4p" preferred -> "lz4" fallback */
    bool enable_recomp_zstd;        /* true if recomp_algorithm exists */
    const char *recomp_spec;        /* "algo=zstd priority=1" */
    uint32_t idle_recomp_secs;      /* >= 300 */
    uint64_t disksize_bytes;        /* 8 GiB */
    uint32_t eswap_flash_wear;      /* strictly 0 */
    const char *reason;
} dijun_zram_v2_plan_t;

static inline bool dijun_v2_alg_list_contains(const char *list, const char *alg)
{
    size_t alen;
    const char *p;
    if (!list || !alg || *alg == '\0')
        return false;
    alen = strlen(alg);
    p = list;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            p++;
        if (*p == '\0')
            break;
        const char *tok_start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
            p++;
        size_t tlen = (size_t)(p - tok_start);
        if (tlen >= 2 && tok_start[0] == '[' && tok_start[tlen - 1] == ']') {
            tok_start++;
            tlen -= 2;
        }
        if (tlen == alen && memcmp(tok_start, alg, alen) == 0)
            return true;
    }
    return false;
}

static inline int dijun_zram_v2_plan(
    const dijun_zram_v2_probe_t *probe,
    dijun_zram_v2_plan_t *out)
{
    if (!probe || !out)
        return -22;

    memset(out, 0, sizeof(*out));
    out->disksize_bytes = DIJUN_ZRAM_V2_DEFAULT_BYTES;
    out->idle_recomp_secs = DIJUN_ZRAM_V2_DEFAULT_IDLE_SECS;
    out->eswap_flash_wear = 0U;

    /* Guard rule: if built-in zram0 is present, NEVER load xr_zram.ko */
    if (probe->sys_zram0_present || probe->dev_zram0_present) {
        out->kmod_action = DIJUN_ZRAM_KMOD_SKIP_BUILTIN_READY;
        out->skip_xr_zram_ko = true;
        out->reason = "builtin_zram0_ready_skip_xr_zram_zero_eexist";
    } else if (probe->has_stock_zram_ko) {
        out->kmod_action = DIJUN_ZRAM_KMOD_LOAD_STOCK_ZRAM;
        out->skip_xr_zram_ko = true;
        out->reason = "fallback_mainline_zram_ko_skip_xr_zram";
    } else if (probe->has_xr_zram_ko) {
        out->kmod_action = DIJUN_ZRAM_KMOD_LOAD_XR_FALLBACK;
        out->skip_xr_zram_ko = false;
        out->reason = "legacy_fallback_xr_zram_ko_only_when_builtin_absent";
    } else {
        out->kmod_action = DIJUN_ZRAM_KMOD_NONE_AVAILABLE;
        out->skip_xr_zram_ko = true;
        out->reason = "no_zram_backend_available";
    }

    /* Primary compressor selection: built-in ARM64 asm lz4p > lz4 > zstd > lzo-rle */
    if (dijun_v2_alg_list_contains(probe->comp_algorithm_list, "lz4p")) {
        out->primary_algo = "lz4p";
    } else if (dijun_v2_alg_list_contains(probe->comp_algorithm_list, "lz4")) {
        out->primary_algo = "lz4";
    } else if (dijun_v2_alg_list_contains(probe->comp_algorithm_list, "zstd")) {
        out->primary_algo = "zstd";
    } else if (dijun_v2_alg_list_contains(probe->comp_algorithm_list, "lzo-rle")) {
        out->primary_algo = "lzo-rle";
    } else {
        out->primary_algo = "lz4";
    }

    /* Secondary idle recompression: algo=zstd priority=1 when CONFIG_ZRAM_MULTI_COMP=y */
    if (probe->recomp_sysfs_present &&
        (probe->comp_algorithm_list == NULL ||
         probe->comp_algorithm_list[0] == '\0' ||
         dijun_v2_alg_list_contains(probe->comp_algorithm_list, "zstd"))) {
        out->enable_recomp_zstd = true;
        out->recomp_spec = "algo=zstd priority=1";
    } else {
        out->enable_recomp_zstd = false;
        out->recomp_spec = "";
    }

    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_FS_V2_CORE_H */
