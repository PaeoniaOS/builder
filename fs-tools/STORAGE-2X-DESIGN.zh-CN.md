[English](STORAGE-2X-DESIGN.md) | **简体中文**

# dijun 存储 2 倍容量误报根因反汇编铁证与零 LUN 依赖根治方案

> 适用机型：小米 15S Pro（`dijun` / XRING O1，含 256GB / 512GB / 1TB / 2TB 全容量 SKU）
> 适用镜像：`local-build/mainline-final-release-20261206/images/system_b.img`
> 目标双库：
> - `/system/lib64/libstorage_manager.z.so`（`991,280 B`，原 SHA-256 `6e14dc4f04948626...`，Build-ID `b72725930c18834ab40d049555f97ce8`）
> - `/system/lib64/libstorage_space_manager.z.so`（`354,040 B`，原 SHA-256 `457dacd06c98b818...`，Build-ID `64ced851ada0ac966494eb0117dd0c39`）

---

## 1. 反汇编铁证：为什么 1TB 显 2TB、512GB 显 1TB

`system_b.img` 中不存在独立的 `/system/bin/storage_manager` 可执行文件或 `libstorage_service_storage_manager.z.so`；存储服务由 `/system/bin/sa_main` 分别加载上述两枚共享库（SA 5003 `storage_manager` 与按需拉起 `StorageSpaceMgr`）。`@ohos.file.storageStatistics.getTotalSize()` / `getTotalSizeSync()` 均为无系统权限门槛的三方公开 API。

对两枚 `.so` 反汇编（`llvm-objdump -d --demangle`）得到完全一致的双分支逻辑：

1. **计算原始容量**：
   - `libstorage_manager.z.so::StorageTotalStatusService::GetTotalSize`（`0xbe82c..0xbeea8`）与 `libstorage_space_manager.z.so::StorageTotalStatusService::GetTotalSize`（`0x475b8..0x479c4`）均先调用 `GetSizeOfPath("/data", 0, D)` 与 `GetSizeOfPath("/", 0, R)`，求和得到 `rawSize = D + R`。
2. **与硬编码十进制阈值 `0x000000ee6b280001`（`1,024,000,000,001 B` = `1024 GB + 1 B`）比较**（`0xbe920..0xbe934` / `0x4765c..0x47670`）：
   - **分支 A（`rawSize <= 1,024,000,000,000`）**：完全不读块设备，直接走 OpenHarmony 十进制 2 次幂档位 `GetRoundSize(rawSize)`（`0x8ef78` / `0x46f64`），步长为 `{1, 2, ..., 512, 1024, 2048} * 10^9 B`。
     - **华为原厂 M90PM（HMFS 约 5% OP + 更大系统分区）**：512GB 机型 `rawSize <= 512 GB`、1TB 机型 `rawSize <= 1024 GB`，始终落在分支 A，精确返回 `512,000,000,000 B` 与 `1,024,000,000,000 B`。
     - **小米 15S Pro 512GB（F2FS 0.14% 极低 OP + `super` 仅 11.27 GB）**：512GB UFS 实盘 `rawSize` 约 `518..537 GB`（严格大于十进制 `512 GB` 且小于 `1024 GB + 1`），落入分支 A 直接被十进制 `GetRoundSize` 向上翻倍为 **`1,024,000,000,000 B`（1 TB）**——连系统设置和三方 App 同时显 2 倍！
   - **分支 B（`rawSize >= 1,024,000,000,001`）**：原厂代码读 `/proc/bootdevice/size`，早先 `M4-r8b` 补丁将其改为硬编码 `/sys/block/sdc/size`（`0x3756e` / `0x16428`），执行 `((sectors * 512 + 5e8) / 1e9) * 1e9`。
     - **小米 15S Pro 1TB（美光 `MT001TAYAX8U4001`）**：`userdata` `D = 1,043,639,271,424 B`（`1,043.64 GB`），`rawSize = 1,047.05 GB >= 1024 GB + 1`，读 `/sys/block/sdc/size`（`2,065,874,944` 扇区 = `1,057.73 GB`）后回报 **`1,058,000,000,000 B`（1,058 GB）**。三方硬件检测应用（如 `DeviceInfoX`）收到 `1,058 GB > 1,024 GB` 后按十进制 2 次幂档位直接进位为 **`2,048 GB = 2 TB`**！
     - **FS P0-4 隐蔽灾难（UFS LUN 乱序）**：硬编码 `/sys/block/sdc/size` 违背本仓 FS P0-4 防 UFS LUN 异步漂移红线；当 LUN2/LUN3 枚举顺序互换（曾在 `boot_54` 实测 `sdc` 为 `320 MiB`）时，盲读 `sdc` 会算出 `0 GB`；若读失败回落十进制 `GetRoundSize` 则直接报 `2,048 GB`。

---

## 2. 纠偏：`GetMetaDataSize` 658 次 `ret=13600408` 真实根因

反汇编 `libstorage_manager.z.so::StorageStatusManager::GetMetaDataSize(long&)`（`0xbd300..0xbd828`）证实：

- 该函数**从未读取 `/dev/block/bootdevice/by-name/userdata`**（补软链无法消除该报错！）。
- 它通过 `StorageDaemonCommunication::GetDataSizeByPath`（`0xbd3f8` / `0xbd4a8`）先后查询华为 HMFS 专属 sysfs 节点：
  1. `"/sys/fs/hmfs/userdata"`（`0x38714`）+ `"/main_blkaddr"`（`0x36781`）
  2. `"/sys/fs/hmfs/userdata"`（`0x38714`）+ `"/ovp_chunks"`（`0x361e7`）
- 在 F2FS/ext4 上 `/sys/fs/hmfs/userdata` 不存在，`storage_daemon` 返回 `13600408`（`0x00cf8698`），触发 `GetMetaDataSize`（`0xbd618`）与调用方 `GetFreeSize`（`0xbf5b4`）、`GetSystemDataSize`（`0xbdadc`）重复刷错误日志。
- `GetMetaDataSize` 失败后 `GetFreeSize` 安全跳过 HMFS 元数据补偿，不影响 `GetTotalSize()` 数值。

---

## 3. 耦合不变量：为何不能只钳位 `GetTotalSize()`

在低 OP 的 1TB（`D = 1,043.64 GB > N = 1,024 GB`）和 512GB 美光（`D = 514.77 GB > N = 512 GB`）机型上，如果仅把 `GetTotalSize()` 改为标称 `N = 1024 GB / 512 GB` 而不联动修 `GetSystemSize()` 与 `GetFreeSize()`，会立刻触发两处回归：

1. **`GetSystemSize()` 报错归零**：`0xbe584` / `0x47b40` 检查 `dataTotalSize (D) > roundSize (N)`，一旦 `D > N` 即跳转错误处理（`0xbe798` / `0x47c84`）打印 ERROR 并将 `*systemSize = 0`。
2. **`GetFreeSize() > GetTotalSize()` 导致已用空间为负**：空盘或刚进系统时 `F = statvfs("/data").free` 约 `1,037.04 GB > 1,024 GB`，系统设置计算 `已用 = TotalSize - FreeSize = -13.04 GB`！

---

## 4. 零副作用、零 LUN 依赖全 SKU 根治方案（Scheme Y）

本方案以纯原地 ARM64 机器码补丁（不增减 ELF 体积、不改段表、不引入 `LD_PRELOAD`、不新增任何 sysfs syscall 以保持 Day-0 `SELinux Enforcing=1` 零 AVC）同步修补双库：

### 4.1 `GetRoundSize()` 与 `GetTotalSize()`：彻底拔除 `/sys/block/sdc/size`，按 GiB（`2^30`）对齐标称十进制字节

- **保留小容量兼容性（`size <= 1,000,000,000 B`）**：沿用 OpenHarmony 原版十进制 2 次幂对齐（含负值契约：`libstorage_manager` 返回 `1000`，`libstorage_space_manager` 返回 `0`）。
- **大容量二进制 GiB 分档（`size > 1,000,000,000 B`）**：
  ```
  q       = (size - 1) >> 30               // 向上取整所需的二进制 GiB 索引
  shift   = 64 - clz(q)                    // 正数 64 位下 shift 恒在 [0..33]
  tier_gb = 1ULL << shift                  // 1, 2, ..., 256, 512, 1024, 2048, ...
  N       = tier_gb * 1,000,000,000ULL     // 华为原厂与三方检测 App 兼容的十进制标称字节
  ```
  - 数学防溢出证明：`size <= INT64_MAX` 时 `q <= 0x1ffffffff`，`shift <= 33`，最大乘积 `2^33 * 10^9 = 8.5899e18 < INT64_MAX (9.223e18)`，全 `int64_t` 定义域零溢出。
  - **为什么输出 `tier_gb * 10^9` 而非 `tier_gb * 1024^3`**：
    - 反汇编证明华为原厂 `GetRoundSize()` 与 `0x000000ee6b280001` 阈值均以 `10^9` 为标称字节基数（原厂 1TB 机精确回报 `1,024,000,000,000 B`）。
    - 若改为 `1024 * 1024^3 = 1,099,511,627,776 B`，三方按十进制 `10^9` 进位 2 次幂的 ROM 识别 App（如 `DeviceInfoX`）看到 `1,099.51 GB > 1,024 GB` 仍会翻倍显示 `2 TB`！
- **`GetTotalSize()` 彻底旁路 `/sys/block/sdc/size`**：
  - `libstorage_manager.z.so`（`0xbe920`）与 `libstorage_space_manager.z.so`（`0x47670`）直接对 `rawSize = D + R` 调用补丁版 `GetRoundSize(rawSize)`，完全不执行 `LoadStringFromFile("/sys/block/sdc/size")` 与 `atoll()`，100% 免疫 UFS LUN 乱序与读盘失败。

| SKU | 典型 `rawSize = D + R` | 二进制 GiB | 补丁前回报 | 补丁后回报 (`GetTotalSize`) | 三方 App 判定 |
| --- | --- | --- | --- | --- | --- |
| 256GB (低 OP / 常规 OP) | `243..261 GB` | `226..243 GiB` | `256 GB` / `512 GB` | `256,000,000,000 B` (`256 GB`) | `256 GB` |
| 512GB 三星/华为常规 OP | `501 GB` | `467 GiB` | `512 GB` | `512,000,000,000 B` (`512 GB`) | `512 GB` |
| 512GB 美光 dijun 低 OP | `518..537 GB` | `482..500 GiB` | **`1,024 GB` (2x BUG)** | `512,000,000,000 B` (`512 GB`) | `512 GB` |
| 1TB 华为原厂 HMFS | `982 GB` | `915 GiB` | `1,024 GB` | `1,024,000,000,000 B` (`1024 GB`) | `1 TB` |
| 1TB 美光 dijun 实机 | `1,047.05 GB` | `975.14 GiB` | **`1,058 GB` -> 三方 2 TB** | `1,024,000,000,000 B` (`1024 GB`) | `1 TB` |
| 2TB (低 OP / 常规 OP) | `1,954..2,091 GB` | `1,820..1,948 GiB` | `2,048..2,116 GB` | `2,048,000,000,000 B` (`2048 GB`) | `2 TB` |

### 4.2 `GetSystemSize()` 与 `GetFreeSize()`：纯 `statvfs` 守恒缩放（零可变全局状态、零 LUN 读取）

- **当 `D <= N`（华为原厂与常规 OP 机型）**：100% 走原厂分支零改动（`SystemSize = N - D`，`FreeSize = F`）。
- **当 `D > N`（dijun 低 OP 512GB / 1TB / 2TB）**：取 `P = D + R`（均来自真实 `statvfs`，恒有 `P >= D > N > 0`），统一通过无栈叶子函数 `scale_bytes(val, N, P)`（含 `umulh` 64 位乘法溢出检测与宽位兜底，全 `int64_t` 零回绕）计算：
  ```
  常规路径 (<= 256 TiB, 4 KiB 精度): (((val >> 12) * (N >> 20)) / ((P + 0xfffff) >> 20)) << 12
  宽位兜底 (> 256 TiB, 全 int64_t):  (((val >> 32) * (N >> 32)) / ((P + 0xffffffff) >> 32)) << 32
  ```
  - `GetSystemSize()`：`val = R`（`statvfs("/").total`）；若 `statvfs("/")` 异常失败则安全回落 `0` 且不报 ERROR。
    - 1TB dijun 实机：`SystemSize = 3,334,926,336 B`（`3.33 GB`），走原厂正常汇总路径（`0xbe594` / `0x47b50`），零 ERROR。
  - `GetFreeSize()`：先将待缩放值钳位至 `min(*freeSize, D)`（防止低 OP 叠加 HMFS `metaSize` 补偿时超出 `D` 导致 `FreeSize > N`），再执行 `scale_bytes(val, N, P)`。
    - 1TB 空盘（`F = 1,043.64 GB`）：`FreeSize = 1,020.66 GB`，`已用 = TotalSize - FreeSize = 3.34 GB >= SystemSize`。
    - 1TB 刚开机 OOBE（`F = 1,037.04 GB`）：`FreeSize = 1,014.21 GB`，`已用 = 9.79 GB`（系统 `3.33 GB` + 用户 `6.46 GB`）。
    - 1TB 满盘（`F = 0`）：`FreeSize = 0 B`，`已用 = 1,024.00 GB`。
  - **守恒定理**（对全正 `int64_t` 定义域恒成立且零 64 位乘法溢出）：
    - `0 <= FreeSize <= min(*freeSize, D) * (N / P) <= F`（绝不虚报可用空间导致下载写爆磁盘）
    - `SystemSize + FreeSize <= (R + D) * (N / P) = P * (N / P) = N`（`TotalSize - FreeSize` 永不为负，即使低 OP + HMFS 元数据补偿同时存在亦严格守恒）

### 4.3 非 HMFS `GetMetaDataSize` 优雅清噪（零 SELinux 风险）

利用 `GetTotalSize` 旁路后完全不可达的 `.text` 死区（`libstorage_manager.z.so:0xbebb4..0xbecdc` 与 `libstorage_space_manager.z.so:0x477d8..0x47910`，经全库 `.text` 分支扫描证实除已改写的死入口外零活体引用），仅新增 6 条指令检查：

- `GetMetaDataSize`（`0xbd400`）收到 `storage_daemon` 返回 `ret == 13600408`（`0x00cf8698`，非 HMFS 节点不存在）时，保持 `*metaDataSize = 0`、将返回码置为 `0` 并跳转原厂清理标签 `0xbd61c`（完整释放 `std::string` 与 `shared_ptr`、零内存泄漏、零新增 syscall、Day-0 `Enforcing=1` 零 AVC）；其他真实 IPC 错误仍原样打印 ERROR 日志并返回原错误码；HMFS 真机行为 100% 保留。
- 联动将 `GetFreeSize`（`0xbf47c`）与 `GetSystemDataSize`（`0xbd948`）在 `w0 == 0 && metaDataSize <= 0` 时直接跳过 ERROR 日志分支，彻底清零 658+ 次冗余错误刷屏。

---

## 5. 外部调用边界说明（`statvfs` 直调场景判据）

本补丁彻底根治通过 `@ohos.file.storageStatistics` 与 `StorageSpaceManager`（覆盖系统设置、文件管理及绝大多数鸿蒙检测应用）查询总容量/系统占用/可用空间的 2 倍误报与负值问题，且**不损失用户任何 1 字节真实 `/data` 可用空间**。

**诚实边界**：若极少数三方 App 完全绕过 `storageStatistics.getTotalSize()`，直接对自身沙箱目录执行 `@ohos.file.statvfs.getTotalSize(context.filesDir)`（调用底层 `statvfs("/data")`）并对 `1,043.64 GB` 按十进制 2 次幂进位，则内核 `statvfs` 仍如实返回物理分区大小 `1,043.64 GB`（`> 1,024 GB`）。该边界**不可**通过静默缩容 F2FS OP（`-o 3`..`-o 5`，会白白吞掉约 `30 GB` 用户可用空间）来强行规避。

**上机一条命令客观定界判据**（真机打开该三方 App 时抓 `hilog`）：

```sh
hdc shell "hilog -x | grep -E 'GetTotalSize|GetSizeOfPath|StorageManager'"
```

- 若打开该 App 时出现 `GetTotalSize` 日志（回显 `roundSize=1024000000000`），即证明其走 `storage_manager` / `StorageSpaceMgr`，本补丁 100% 生效。
- 若完全无 `GetTotalSize` 日志却仍显示 2TB，则客观证明该 App 绕过存储服务直调 `statvfs` 并误用十进制 2 次幂估算，属 App 自身缺陷而非系统服务上报错误。
