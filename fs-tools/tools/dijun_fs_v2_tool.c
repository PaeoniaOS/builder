/* SPDX-License-Identifier: MIT */
/*
 * dijun_fs_v2_tool: Cross-Platform CLI Utility for Topic 11 v2.0 Verification
 *
 * Subcommands:
 *   --classify-erofs <path> [--container]
 *   --emit-compress-hints <out_file> [--two-col] [--container]
 *   --validate-f2fs-v2-mount <vfs_flags_hex> <mount_data_str>
 *   --classify-data-v2 <path>
 *   --plan-zram-v2 <sys_ready:0|1> <dev_ready:0|1> <recomp_ready:0|1> <alg_list>
 *   --check-erofs-align <phys_blkaddr>
 *   --verify-l1-lz4 <path>
 */
#include "dijun_fs_v2_core.h"
#include <stdlib.h>

static int emit_super_hints(FILE *fp, bool two_col)
{
    fprintf(fp, "# SPDX-License-Identifier: MIT\n");
    fprintf(fp, "# dijun super v2.1 64KB Large-Folio (PTE_CONT) 3-Tier Hot/Warm/Cold EROFS Rules\n");
    fprintf(fp, "# NOTE (FS P0-1, 2026-12-05): arch/arm64/mm/contpte.c:459 confirms ARM64 PTE_CONT\n");
    fprintf(fp, "# checks only virtual address & RAM PFN (independent of disk LBA alignment).\n");
    fprintf(fp, "# Legacy patch 0004 (--uncompressed-alignblks=16) is retired to eliminate\n");
    fprintf(fp, "# 246.50 MiB of zero-padding holes across slot images; hot code remains\n");
    fprintf(fp, "# uncompressed (pcluster=0, unencoded FLAT_PLAIN/FLAT_INLINE -> mapping_set_large_folios()).\n");
    fprintf(fp, "# fsck.f2fs and mkfs.f2fs MUST remain in Tier-1a (4096 lz4hc), NEVER Tier-0.\n");
    fprintf(fp, "#\n");
    fprintf(fp, "# Recommended mkfs.erofs CLIs (erofs-utils 1.9.4 + patch 0003):\n");
    fprintf(fp, "#   --fast-dev (daily iteration, full multi-core without -Ededupe):\n");
    fprintf(fp, "#     mkfs.erofs --workers=16 -b4096 -C65536 -zlz4hc,level=6:zstd,level=6 \\\n");
    fprintf(fp, "#                -Eztailpacking --compress-hints=<this_file>\n");
    fprintf(fp, "#   --release (milestone archive, note -Ededupe runs single-threaded in 1.9.4):\n");
    fprintf(fp, "#     mkfs.erofs --workers=1 -b4096 -C65536 -zlz4hc,level=12:zstd,level=15 \\\n");
    fprintf(fp, "#                -Ededupe,ztailpacking --compress-hints=<this_file>\n");
    fprintf(fp, "#\n");
    fprintf(fp, "# Tier-0 (~650 MB hot code + pre-compressed media/pkg): 0B pcluster = unencoded (4KB block aligned, zero 64KB LBA padding)\n");
    fprintf(fp, "# 1) Core linker, musl, IPC, HILOG & base system libs\n");
    fprintf(fp, "0 ^/?(.*/)?(linker64|ld-musl-aarch64.*\\.so(\\.1)?|libc\\.so|libc\\+\\+\\.so|libhilog.*\\.so|libipc_.*\\.z\\.so|libbeget.*\\.z\\.so|libutils\\.z\\.so|libsec_shared\\.z\\.so|libeventhandler\\.z\\.so|libsamgr.*\\.z\\.so)$\n");
    fprintf(fp, "# 2) ArkTS / JS / ETS / AceUI / ArkWeb / Arkoala / V8 runtime core\n");
    fprintf(fp, "0 ^/?(.*/)?(libark_jsruntime.*\\.so|libark_jsoptimizer\\.so|libark_llvmcodegen\\.so|libarkruntime\\.so|libarkcompiler.*\\.so|libarkui.*\\.so|libarkweb.*\\.so|libnweb.*\\.so|libace_compatible.*\\.z\\.so|libace_napi.*\\.so|libets_runtime.*\\.so|libArkoalaNative.*\\.so|libv8_shared\\.so|stub\\.an)$\n");
    fprintf(fp, "# 3) Render / Graphics / Skia / DDGR / Rosen / Window / SceneBoard core libs & framework .abc\n");
    fprintf(fp, "0 ^/?(.*/)?(librender_service.*\\.z\\.so|lib2d_graphics.*\\.z\\.so|libskia.*\\.so|libddgr.*\\.so|librosen.*\\.so|libwms?.*\\.z\\.so|libdm.*\\.z\\.so|libwindow_.*\\.so|libscene_?board.*\\.so|libvsync.*\\.so|libsurface.*\\.so|libdisplay_manager.*\\.so)$\n");
    fprintf(fp, "0 ^/?(.*/)?(framework|etc/abc/framework)/.*\\.abc$\n");
    fprintf(fp, "0 ^/?.*(SceneBoard|sceneboard|SystemUI|Launcher).*\\.(abc|z\\.so|so)$\n");
    fprintf(fp, "# 4) Mali / PanVK / Vulkan / Gallium / EGL / GLES / VDI / VPU hardware stack\n");
    fprintf(fp, "0 ^/?(.*/)?(libdijun_.*\\.so|libGLES_mali\\.so|libvulkan_.*\\.so|libgallium.*\\.so|libEGL_.*\\.so|libGLESv[23].*\\.so|libpanfrost.*\\.so|libpanvk.*\\.so|libdisplay_(composer|buffer)_vdi.*\\.so|libOMX_Core.*\\.so|libvpu_.*\\.so|libmedia_codec.*\\.so|libohosffmpeg.*\\.so)$\n");
    fprintf(fp, "0 ^/?(.*/)?mali_hybris/.*\\.so(\\.[0-9]+)*$\n");
    fprintf(fp, "# 5) High-frequency ability/bundle/arkdata/camera/audio/telephony/input/security/sidecar libs & core daemons\n");
    fprintf(fp, "0 ^/?(.*/)?(libabilityms\\.z\\.so|libbms\\.z\\.so|libarkdata_db_core\\.z\\.so|libmedialibrary_data_extension\\.z\\.so|libcamera_(daemon|service|framework).*\\.so|libips_core\\.so|libaudio_(policy|service|renderer|capturer|client).*\\.so|libtelephony_.*\\.so|libril_.*\\.so|libbt_.*\\.so|libwifi_.*\\.so|libmmi[_-].*\\.so|libmultimodal.*\\.so|libinputmethod.*\\.so|libpowermgr.*\\.so|libxpowerservice.*\\.so|libbattery.*\\.so|libhuks.*\\.so|libuserauth.*\\.so|libfingerprint.*\\.so|libfaceid.*\\.so)$\n");
    fprintf(fp, "0 ^/?((system|vendor)/)?s?bin/(init|samgr|render_service|foundation|appspawn|nwebspawn|cjappspawn|storage_daemon|hilogd|hdf_devmgr|audio_server|camera_service|multimodalinput|accountmgr|param_watcher|dijun_sidecar_init|dijun_ril_bridge|dijun_xring_perf_daemon|dijun_smart_chg_daemon|dijun_typec_audio_router)$\n");
    fprintf(fp, "# 6) Truly pre-compressed media, archives & nested EROFS containers (exempt from recompression)\n");
    fprintf(fp, "0 ^/?.*\\.(png|jpg|jpeg|webp|gif|heic|heif|avif|mp4|mkv|webm|mov|m4a|mp3|aac|ogg|flac|opus|zip|gz|xz|zst|lz4|bz2|7z|erofs|apk|apex)$\n");

    if (two_col) {
        fprintf(fp, "# Tier-1a (4KB lz4hc,12): remaining executables & kernel modules (.ko)\n");
        fprintf(fp, "4096 ^/?((system|vendor|sys_prod|chip_prod|vendor_dlkm)/)?(s?bin)/[^/]+$\n");
        fprintf(fp, "4096 ^/?.*\\.ko$\n");
        fprintf(fp, "# Tier-1b (16KB lz4hc,12): ZIP_STORED .hap/.hsp packages + remaining shared libraries & bytecode\n");
        fprintf(fp, "16384 ^/?.*\\.(hap|hsp|z\\.so|so(\\.[0-9]+)*|abc|an|odex|vdex|oat|art|elf)$\n");
        fprintf(fp, "# Tier-2 (64KB): cold static assets (fonts, ICU, models, configs)\n");
        fprintf(fp, "65536 ^/?.*$\n");
    } else {
        fprintf(fp, "# Tier-1a (4KB alg 0 = lz4hc,12): remaining executables & kernel modules (.ko)\n");
        fprintf(fp, "4096 0 ^/?((system|vendor|sys_prod|chip_prod|vendor_dlkm)/)?(s?bin)/[^/]+$\n");
        fprintf(fp, "4096 0 ^/?.*\\.ko$\n");
        fprintf(fp, "# Tier-1b (16KB alg 0 = lz4hc,12): ZIP_STORED .hap/.hsp packages + remaining shared libraries & bytecode\n");
        fprintf(fp, "16384 0 ^/?.*\\.(hap|hsp|z\\.so|so(\\.[0-9]+)*|abc|an|odex|vdex|oat|art|elf)$\n");
        fprintf(fp, "# Tier-2 (64KB alg 1 = zstd,15): cold static assets (fonts, ICU, models, configs)\n");
        fprintf(fp, "65536 1 ^/?.*$\n");
    }
    return 0;
}

static int emit_container_hints(FILE *fp, bool two_col)
{
    fprintf(fp, "# SPDX-License-Identifier: MIT\n");
    fprintf(fp, "# dijun External Container (/data/dijun-ext/*.erofs) 64KB Large-Folio EROFS Rules\n");
    fprintf(fp, "# Paired with CONFIG_EROFS_FS_BACKED_BY_FILE=y + CONFIG_FUSE_PASSTHROUGH=y\n");
    fprintf(fp, "# Note: Android-only canonical file is bsp/anco-runtime/configs/erofs_compress_hints_anco_v2.txt\n");
    fprintf(fp, "# Tier-0 (0B pcluster = unencoded, zero 64KB LBA padding): ART, boot AOT, Bionic, HWUI, Vulkan, FEX/Box64\n");
    fprintf(fp, "0 ^/?(.*/)?(linker64|ld-linux-aarch64.*\\.so(\\.[0-9]+)*|libc\\.so|libc\\+\\+\\.so|libm\\.so|libdl\\.so|libselinux\\.so)$\n");
    fprintf(fp, "0 ^/?(.*/)?(libart\\.so|libartbase\\.so|libartpalette.*\\.so|libdexfile\\.so|libopenjdk.*\\.so|libnativebridge.*\\.so|libandroid_runtime\\.so)$\n");
    fprintf(fp, "0 ^/?(.*/)?(libbinder\\.so|libbinder_ndk\\.so|libhwui\\.so|libskia.*\\.so|libEGL.*\\.so|libGLESv[23].*\\.so|libvulkan.*\\.so|libGLES_mali\\.so|libgui\\.so|libui\\.so|libsurfaceflinger.*\\.so|libutils\\.so|libcutils\\.so|liblog\\.so|libicui18n\\.so|libicuuc\\.so)$\n");
    fprintf(fp, "0 ^/?(.*/)?(FEXInterpreter|box64)$\n");
    fprintf(fp, "0 ^/?.*(framework/.*|boot-[^/]+|services)\\.(oat|vdex|art)$\n");
    fprintf(fp, "0 ^/?.*\\.(png|jpg|jpeg|webp|gif|heic|heif|avif|mp4|mkv|webm|mov|m4a|mp3|aac|ogg|flac|opus|zip|gz|xz|zst|lz4|bz2|7z|erofs|apex)$\n");

    if (two_col) {
        fprintf(fp, "# Tier-1a (4KB lz4hc): container executables\n");
        fprintf(fp, "4096 ^/?((system|vendor|system_ext|product|usr)/)?(s?bin)/[^/]+$\n");
        fprintf(fp, "# Tier-1b (16KB lz4hc): .apk/.jar packages + remaining shared libraries & dex/oat\n");
        fprintf(fp, "16384 ^/?.*\\.(apk|jar|so(\\.[0-9]+)*|odex|vdex|oat|art|elf)$\n");
        fprintf(fp, "# Tier-2 (64KB): cold static assets\n");
        fprintf(fp, "65536 ^/?.*$\n");
    } else {
        fprintf(fp, "# Tier-1a (4KB alg 0 = lz4hc): container executables\n");
        fprintf(fp, "4096 0 ^/?((system|vendor|system_ext|product|usr)/)?(s?bin)/[^/]+$\n");
        fprintf(fp, "# Tier-1b (16KB alg 0 = lz4hc): .apk/.jar packages + remaining shared libraries & dex/oat\n");
        fprintf(fp, "16384 0 ^/?.*\\.(apk|jar|so(\\.[0-9]+)*|odex|vdex|oat|art|elf)$\n");
        fprintf(fp, "# Tier-2 (64KB alg 1 = zstd): cold static assets\n");
        fprintf(fp, "65536 1 ^/?.*$\n");
    }
    return 0;
}

static int emit_hints_file(const char *out_path, bool two_col, bool container)
{
    FILE *fp = fopen(out_path, "w");
    if (!fp)
        return 1;
    if (container)
        emit_container_hints(fp, two_col);
    else
        emit_super_hints(fp, two_col);
    if (fclose(fp) != 0)
        return 1;
    return 0;
}

static int verify_l1_file(const char *path)
{
    FILE *fp = fopen(path, "rb");
    long sz;
    uint8_t *buf;
    size_t rd;
    uint32_t blocks = 0;
    dijun_v2_l1_status_t st;

    if (!fp)
        return 1;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return 1;
    }
    sz = ftell(fp);
    if (sz <= 0 || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return 1;
    }
    buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) {
        fclose(fp);
        return 1;
    }
    rd = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    if (rd != (size_t)sz) {
        free(buf);
        return 1;
    }
    st = dijun_v2_l1_verify_lz4_legacy(buf, rd, &blocks);
    free(buf);
    if (st != DIJUN_V2_L1_OK) {
        fprintf(stderr, "L1_LZ4_INVALID err=%d\n", (int)st);
        return 1;
    }
    printf("L1_LZ4_VALID bytes=%zu blocks=%u magic=02214c18\n", rd, blocks);
    return 0;
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage:\n"
            "  %s --classify-erofs <path> [--container]\n"
            "  %s --emit-compress-hints <out_file> [--two-col] [--container]\n"
            "  %s --validate-f2fs-v2-mount <vfs_flags_hex> <mount_data_str>\n"
            "  %s --classify-data-v2 <path>\n"
            "  %s --plan-zram-v2 <sys_ready:0|1> <dev_ready:0|1> <recomp_ready:0|1> <alg_list>\n"
            "  %s --check-erofs-align <phys_blkaddr>\n"
            "  %s --verify-l1-lz4 <path>\n",
            prog, prog, prog, prog, prog, prog, prog);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        print_usage(argv[0]);
        return 2;
    }

    if (strcmp(argv[1], "--classify-erofs") == 0) {
        dijun_erofs_profile_t prof = DIJUN_EROFS_PROFILE_SUPER_V21;
        dijun_v2_erofs_match_t m;
        if (argc >= 4 && strcmp(argv[3], "--container") == 0)
            prof = DIJUN_EROFS_PROFILE_CONTAINER_V2;
        if (dijun_v2_erofs_classify_path(argv[2], prof, &m) != 0)
            return 1;
        printf("tier=%s pcluster=%u alg=%u align_blks=%u flat_plain=%d reason=%s\n",
               m.tier_name, m.pcluster_bytes, m.alg_index,
               m.align_blocks, m.require_flat_plain ? 1 : 0, m.reason);
        return 0;
    }

    if (strcmp(argv[1], "--emit-compress-hints") == 0) {
        bool two_col = false;
        bool container = false;
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "--two-col") == 0)
                two_col = true;
            else if (strcmp(argv[i], "--container") == 0)
                container = true;
        }
        return emit_hints_file(argv[2], two_col, container);
    }

    if (strcmp(argv[1], "--validate-f2fs-v2-mount") == 0) {
        char *endp = NULL;
        unsigned long vflags;
        dijun_f2fs_v2_mount_err_t err;
        if (argc < 4)
            return 2;
        vflags = strtoul(argv[2], &endp, 0);
        if (!endp || *endp != '\0')
            return 2;
        err = dijun_f2fs_v2_validate_mount_spec(vflags, argv[3]);
        if (err != DIJUN_F2FS_V2_VALID) {
            fprintf(stderr, "F2FS_V2_MOUNT_INVALID code=%d\n", (int)err);
            return 1;
        }
        printf("F2FS_V2_MOUNT_VALID vfs_flags=0x%lx compression=0 nat_bits=1 inlinecrypt=1\n",
               vflags);
        return 0;
    }

    if (strcmp(argv[1], "--classify-data-v2") == 0) {
        dijun_v2_data_policy_t pol;
        if (dijun_f2fs_v2_classify_data_file(argv[2], &pol) != 0)
            return 1;
        printf("data_tier=%s compress=%d hmfs_hot_ioctl=%d mkfs_hot_ext=%d note=%s\n",
               pol.tier_name,
               pol.enable_f2fs_compression ? 1 : 0,
               pol.pin_hot_data_hmfs_ioctl ? 1 : 0,
               pol.mkfs_hot_ext_eligible ? 1 : 0,
               pol.policy_note);
        return 0;
    }

    if (strcmp(argv[1], "--plan-zram-v2") == 0) {
        dijun_zram_v2_probe_t pr;
        dijun_zram_v2_plan_t pl;
        if (argc < 6)
            return 2;
        memset(&pr, 0, sizeof(pr));
        pr.sys_zram0_present = (atoi(argv[2]) != 0);
        pr.dev_zram0_present = (atoi(argv[3]) != 0);
        pr.recomp_sysfs_present = (atoi(argv[4]) != 0);
        pr.has_stock_zram_ko = true;
        pr.has_xr_zram_ko = true;
        pr.comp_algorithm_list = argv[5];
        if (dijun_zram_v2_plan(&pr, &pl) != 0)
            return 1;
        printf("primary=%s recomp_zstd=%d recomp_spec=\"%s\" skip_xr_zram=%d idle_secs=%u disksize=%llu eswap=%u reason=%s\n",
               pl.primary_algo,
               pl.enable_recomp_zstd ? 1 : 0,
               pl.recomp_spec,
               pl.skip_xr_zram_ko ? 1 : 0,
               pl.idle_recomp_secs,
               (unsigned long long)pl.disksize_bytes,
               pl.eswap_flash_wear,
               pl.reason);
        return 0;
    }

    if (strcmp(argv[1], "--check-erofs-align") == 0) {
        char *endp = NULL;
        unsigned long long blk = strtoull(argv[2], &endp, 0);
        if (!endp || *endp != '\0')
            return 2;
        bool ok = dijun_v2_check_64k_block_aligned((uint64_t)blk);
        printf("blkaddr=%llu mod16=%llu aligned_64k=%d\n",
               blk, blk % 16ULL, ok ? 1 : 0);
        return ok ? 0 : 1;
    }

    if (strcmp(argv[1], "--verify-l1-lz4") == 0) {
        return verify_l1_file(argv[2]);
    }

    print_usage(argv[0]);
    return 2;
}
