# SPTM 研究现状与卡点（iPhone 13 mini / iOS 27.2）

更新时间：2026-12-28 23:30（Asia/Shanghai）
设备：iPhone 13 mini（iPhone14,4，A15），iOS 27.2（24B119）
对比对象：iOS 27.3（24C69）
相关文档：`sptm-272-273-diff.md`（逐条 diff 记录）、`vnode-linklock-CVE-2026-132409.md`（另一条线）、`sptm-bypass-status.md`（早期状态汇总）

---

## 0. 一句话进度

- **已有**：设备侧 krw（Terminus ANE 漏洞，`KRW PROOF PASS`，capabilities 0xfef）。
- **静态**：27.2→27.3 的 SPTM 固件只改了两处 T8110 DART 校验（DAPF 类型 + 中间层 TTE 守卫 + TTE 0xd 位）；27.2 完全没有这套逻辑。
- **没做到**：还不能证明这处差异可被利用（触发路径不明），也没有拿到“krw → 控制流 / kcall”的下一步原语。
- **结论**：尚未有任何可用的 SPTM bypass。公开资料中 27.2 及以后也没有已知 SPTM bypass。

---

## 1. 目标与范围

- 只研究 iPhone 13 mini（A15）的 iOS 27.2（24B119）。
- 目标：找到 SPTM（Software Protected Trust Monitor）层面的绕过，或能从“已有 krw”推进到更强能力的路径。
- SPTM 保护的东西（XNU/苹果文档与演讲公认）：
  - 页表（AP 的 stage-2/页表操作）
  - 凭据、entitlements、trust cache、代码签名相关数据
  - RO zone（`zalloc_ro_mut` 那条路）
  - DART 的映射：协处理器能映射哪些物理页，必须经过 SPTM
- 现实含义（alfiecg POC2026 演讲原话）：**“If you can write to a page table, you have an automatic PPL/SPTM bypass”**；而在 SPTM 之后，**“A lot of attack surface is behind a kernel function calling primitive (PAC bypass)”**。

---

## 2. 手上有的能力

| 能力 | 状态 |
|---|---|
| 内核读/写（krw） | 有（Terminus，ANE HWX parser plane ID OOB） |
| 内核函数调用（kcall / 控流） | **没有**（需要 PAC bypass） |
| 设备控制（安装/启动/日志） | 有（Mac + pymobiledevice3，USB） |
| 重编/签名探针 | 有（Mac 上 clang + /tmp/sdkx/iPhoneOS.sdk + 签名脚本） |
| 静态分析环境 | Windows：`D:\ios-vuln-lab`（SPTM/TXM 固件、kernelcache、符号、工具） |

---

## 3. 27.2 → 27.3 SPTM 固件差异（核心发现）

### 3.1 固件提取

- 来自 IPSW：`Firmware/sptm.t8110.release.im4p`、`Firmware/txm.iphoneos.release.im4p`
- 27.2 与 27.3 各一份；im4p 负载为 `bvx2`（LZFSE），`ipsw decomp <file> -a lzfse -o <out>` 解开
- 体积：SPTM 1,212,448 B；TXM 557,088 B
- **没有符号**（nsyms=1）——全部靠函数指纹（mnemonic hash）比对

### 3.2 真正变化的函数（全固件比对后）

27.3 里只有两个 T8110 DART 校验相关函数是实质改动：

| 27.3 地址 | 指令数 | 对应的 27.2 地址 | 备注 |
|---|---|---|---|
| `0xfffffff0270c9c9c` | 596 | `0xfffffff0270c9b38` | 中间层 TTE 校验（新增守卫） |
| `0xfffffff0270ca9b4` | 696 | 27.2 对应 `0xfffffff0270ca7e0`（688 条） | leaf/表项构造（新增 0xd 位） |

（其余约 13 个小改动函数没有逐条深入。）

### 3.3 `state+0xbf4` = DART 实例类型

- 初始化函数 `t8110dart_init_instance`（27.3 `0xfffffff0270c3e50`，1225 条；与 27.2 的 `0xfffffff0270c3cec` 相同）从实例描述符 `[x8+8]` 取 `w23`，对取值分类：
  - ≤ 0x2ff：接受 `0x100` / `0x101` / `0x200..0x204`
  - > 0x2ff：接受 `0x300` / `0x302`
- DeviceTree 里 `instance` 属性字符串：`DART` / `DAPF` / `SMMU` / `UMMS`
- 设备树中有 **20 个 `dart,t8110` 节点**，其中带 `dapf-instance-*` 的 6 个：`dart-aop`、`dart-pmp`、`dart-mtp`、`dart-isp`、`dart-ave`、`dart-ane`
- **因此 `type >= 0x300` 对应的就是 DAPF 实例**（0x300/0x302 两个子类）。

### 3.4 27.3 新增的 TTE 守卫

27.3 的 596 条函数中：

```
if (level != start && (tte & 0xc) != 0xc && (type >= 0x300))  panic
```

- 断言字符串：`target_level` / `level` / `ttes[level]->raw`
- 该检查位于访问 `state+0xbf4`（类型）之后
- **27.2 的对应函数完全不读 `state+0xbf4`**（反汇编里没有对 +0xbf4 的访问）——真正缺少类型区分
- 27.3 的 696 条函数还会：**type > 0x2ff 时给 TTE 或上 0xd**（`tte |= 0xd`）；27.2 从不写 0xd/0xc 这种 TTE 位

推断：DAPF 实例的 TTE 需要特定的“权限/叶子”编码（`0xc` 两位），27.3 才加入；27.2 的 DAPF DART 页表项缺这两位。**这是不是一个可利用的缺陷，尚未证明。**

### 3.5 内核侧（XNU）相应改动（27.2 → 27.3）

- XNU 函数 diff：2340 个改动，其中 286 个是有名字的
- 与 DART/IOMMU 相关的改动：
  - `t8110dart_map`（3324→3316）、`t8110dart_unmap`（1460→1448）、`t8110dart_init`（4472→4460）、`t8110dart_iovmfree`
  - `pmap_enter_options_internal`、`pmap_construct_pte`、`pmap_alloc_iommu_page`、`pmap_free_iommu_page`、`pmap_ref_iommu_table`、`pmap_txm_allocate_page`
- XNU → SPTM 的调法：`pmap_iommu_map`（`0xfffffff00a3a2400`）、`pmap_iommu_unmap`（`0xfffffff00a3a24d4`）、`pmap_iommu_init`（`0xfffffff00a3a2320`）都是薄封装：`ldr x9,[x0]; ldr x9,[x9,#0x30]; blraa x9, x17`，x17 带 PAC 判别子（map `#0x325e`、init `#0x7813`）
  - 实现闭源在 libsptm；kernelcache 里没有 “sptm” 符号
- 另外两个改动（可能和 CVE-2026-113926 有关，见第 6 节）：
  - `pmap_ro_zone_memcpy_internal`（27.2 调 `0xfffffff00aa6320c` → 27.3 调 `0xfffffff00a3dbf90`，且 `w1=0x100`）
  - `pmap_ro_zone_atomic_op_internal`（同样模式）

### 3.6 DAPF 是什么（Linux `apple-dart.c` 佐证）

- DAPF = DART 的**寄存器级地址过滤**（不是页表）：每个 entry 0x40 字节，`+0x08 start`、`+0x10 end`、`+0x20 r20`、`+0x00 config=0x31`；`DAPF_LOCK=0x208`
- 有 `apple_dart_dapf_replay`：设备 power-off 恢复后按 DT 的 `dapf-ranges` 重写
- 与 DT 对得上：6 个带 `dapf-instance` 的 DART 就是 SPTM 里的 DAPF 类型实例

---

## 4. 已排除的方向（别重复踩）

- **TXM**：27.2→27.3 只改版本号/QA（1640→1642 函数），不涉及安全逻辑
- **SPTM ptrauth**：`0xfffffff0270f3710` 两版完全一致
- **XNU 具名函数**：286 个具名改动里没有 PAC 相关（只有 IPsec `key_*` 之类）
- **SmartIO（silentIO）**：A15 的 `Firmware/SmartIOFirmware_ASCv5.im4p` 确实是 arm64、**0 条 PAC 指令**，但 DT 显示 `iommu-parent = [101] = /arm-io/dart-sio/mapper-sio` → SmartIO 的 DMA 走 **dart-sio（SPTM 管的 DART）**，外部“silentIO 能直接 DMA 改 SPTM 页”的说法存疑；SPTM 固件里也没有 smartio 字符串
- **UAT Dekker/TLBI race**：据 rowanwang67 的仓库，修复在 **iOS 27.2 beta 3（24B5099f）**；我们的 27.2（24B119）比 beta3 新 → 该漏洞已修，不能再用（另一个仓库 IvanIVGrozny 也是同一结论）
- **DART TOCTOU 文字分析**（reyyanbereka2010-dotcom）已被 rowanwang67 指为混淆了版本特征，可信度低

---

## 5. 前人研究（截至 2026-12-28）

- **alfiecg @ POC2026《Breaking the last line of defence》**：复盘 Coruna 的 4 个 PPL/SPTM bypass：
  - Quark（A12–A14，CoreSight/DBGWRAP；16.6 起映射被拦）
  - Gallium（A12–A16，AGX L2 cache 注入；CVE-2023-38606；A15/A16 在 16.5.1 修）
  - Sparrow（A13–A16，PPL `pmap_iommu_ioctl_internal` 双重读取；17.4 修）
  - Rocket（≤17.3.1，AGX hibernation TTBR1 + RTKit；CVE-2024-23296；AGX 18.1 起有 PAC）
  - **结论原话**：“SPTM even more so than PPL… no known bypasses patched since iOS 16”；“A lot of attack surface is behind a kernel function calling primitive (PAC bypass)”
- **rowanwang67/sptm-uat-tlbi-race-analysis**：iOS 27.2 beta 3 的 UAT Dekker 锁 + GMMU TLBI 校验修复（SPTM + AGX 固件 + DT 三组件）；在 A15 27.0 上做过真机验证（26 秒 56k 次压测无 panic）；**明确“still no working SPTM bypass or PoC”**
- **IvanIVGrozny/iOS27.0.1-SPTM-Research**：27.0.1→27.2 的 UAT 修复分析，同样无 PoC
- **无公开的 27.2/27.3 SPTM bypass**。

---

## 6. 当前卡点（详细）

### 卡点 1：DAPF/TTE 差异“看到了，但用不上”

1. 我们只知道 27.3 加了“DAPF 类型判断 + 中间层 TTE 0xc 守卫 + 写 0xd 位”，**不知道 27.2 下什么情况会走到违规状态**。
2. 要“制造一次 DART map/unmap 让 SPTM 校验”，必须让内核调 `pmap_iommu_*` → 它通过**函数指针表 + PAC 签名调用**（`blraa x9, x17`）到 SPTM。
   - 我们只有 krw，**没有控流/kcall**，所以无法主动去调。
   - 从用户态走的自然路径（IOKit/ANE/AVE 的 DMA 请求）都经过内核自己的参数校验，能不能被摆到“违规 TTE”的状态，还没找到办法。
3. 页表本身在 SPTM 保护下（我们写 ucred 都直接 kernel data abort panic），更不可能自己造页表项。

### 卡点 2：CVE-2026-113926（“有 krw 可绕 PAC”）修复点未定位

- 27.3 公告里写的是：*“An app with arbitrary kernel read and write capability may be able to bypass Pointer Authentication”*（Kernel，27.3 修）。
- 我们的候选：`pmap_ro_zone_memcpy_internal` / `pmap_ro_zone_atomic_op_internal` 的 27.3 改动（`zalloc_ro_mut` → `pmap_ro_zone_*`，RO zone 写路径）。
  - 27.3 新 helper `0xfffffff00a3dbf90` 多了按 `w1` 位（0x100）的分类检查（对全局地址范围/表比较；`0xfffffff00a3d9810`、`0xfffffff00aa9e038` 等查表函数）
  - 27.2 旧 helper `0xfffffff00aa6320c` 只做“按地址在 RO 区表里查条目算偏移”
- **但这只是关联**：没证明 27.2 的旧路径可被“krw + 用户可控参数”滥用；也没有 `zalloc_ro_mut` 的可达参数路径证据（调用方参数来自内核自己的流程）。
- 没有任何外部资料确认这个 CVE 的具体修复函数。

### 卡点 3：缺“内核函数调用”（kcall）能力

- 这是最大的结构性障碍：SPTM 的校验都在“内核 → SPTM”的调用里。
- 没有 kcall，就无法：
  - 主动触发 DART map/unmap 去碰 DAPF 校验
  - 验证 `pmap_ro_zone_*` 是否可写 RO 区
  - 做任何“拿 krw 换更强能力”的实验
- 现有 krw 只能改数据（且很多关键数据在 RO zone / SPTM 页里，一写就 panic）。

### 卡点 4：vnode link-lock UAF（CVE-2026-132409）真机打不出来

- 静态上很确定：27.3 给 `vnode_link_lock` 加了 `VL_SUSPENDED` 门 + `v_owner` PAC；27.2 没有。
- 真机探针已跑 5 个版本（rmdir/rename、chmod、fchmod、两级 lookup 同名字、fresh 名字），**每轮 60 秒都没有 panic 或 crash report**。
- 问题：
  - UAF 未必“当场 panic”，可能静默；我们没有 reclaim → 没有可观测 oracle
  - 竞态窗口判定改了好几轮（namei→authorize 路径、dp_authorized 缓存），仍可能没命中
  - 没有 kcall 也做不了“强制置 VL_SUSPENDED 后观察”的对照实验

### 卡点 5：流程与环境

- 探针每次要 Mac 开着重编/签名（约 1 分钟）+ 安装 + 60 秒运行 + 拉日志；一轮 ~3-4 分钟。
- 一旦 panic，设备会重启到锁屏，**我无法远程输入密码**（需要你手动解锁；密码 110615）。
- **任何需要重启或会让设备锁屏的实验，都得先问过你**。

---

## 7. 下一步候选（按“价值/可能性”）

1. **继续挖 CVE-2026-113926 的修复点**：静态更仔细地比 `pmap_ro_zone_*` 的 27.2/27.3（旧 helper 是否真的少校验、缺的是什么），并看 `zalloc_ro_mut_*` 的调用方有没有用户可达的路径。
2. **SPTM DART**：继续理解 27.2 在 DAPF 实例下的 TTE 语义（0xc 是什么），判断“自然路径上是否可能造出 27.3 会拦的 TTE”。
3. **其他 27.3 Kernel CVE**（132460 整数下溢、132534/132439 race、132463 double free、132537/145403 UAF、132416 布局泄露）：对照 diff 找适合“已有 krw”利用的。
4. **vnode 那条**：换 oracle（用 krw 读 vnode 状态）或者换更激进的条件（给目录挂多个引用 etc.）。
5. 若都走不通：如实记录负面结果，SPTM 27.2 在 A15 上目前没有可用的公开路线。

---

## 8. 关键地址/文件索引

| 项 | 位置 |
|---|---|
| SPTM 27.2 固件 | `D:\ios-vuln-lab\extracted\sptm-27.2-24B119.bin` |
| SPTM 27.3 固件 | `D:\ios-vuln-lab\extracted\sptm-27.3-24C69.bin` |
| TXM 27.2 / 27.3 | `D:\ios-vuln-lab\extracted\txm-27.2-24B119.bin` / `txm-27.3-24C69.bin` |
| kernelcache 27.2 / 27.3（raw） | `D:\ios-vuln-lab\extracted\kc_27.2_iphone14.raw` / `kc_27.3_iphone14.raw` |
| XNU 函数 diff | `D:\ios-vuln-lab\extracted\xnu_funcs_v2.pkl` |
| 符号表（27.2/27.3） | `D:\ios-vuln-lab\extracted\sym_signed_27.{2,3}\kc_*.raw.symbols.json` |
| DeviceTree（27.2） | `D:\ios-vuln-lab\extracted\dt272.json` |
| 逐条 diff 记录 | `docs/sptm-272-273-diff.md` |
| vnode 那条线的文档 | `docs/vnode-linklock-CVE-2026-132409.md` |
| 探针源码 | `D:\ios-vuln-lab\terminus\src\vnode_probe.c` |
| 探针日志 | `D:\ios-vuln-lab\logs\vnode-probe-run*.log` |

## 9. 参考链接

- alfiecg POC2026 演讲：https://www.powerofcommunity.net/uploads/2026/slides/d00277a3449e0323.pdf
- rowanwang67/sptm-uat-tlbi-race-analysis：https://github.com/rowanwang67/sptm-uat-tlbi-race-analysis
- IvanIVGrozny/iOS27.0.1-SPTM-Research：https://github.com/IvanIVGrozny/iOS27.0.1-SPTM-Research
- Vladekbrov/tvos273-root（vnode link-lock / CVE-2026-132409）：https://github.com/Vladekbrov/tvos273-root
- Apple iOS 27.3 security：https://support.apple.com/zh-cn/150141
- Linux Apple DART 驱动（DAPF 佐证）：`D:\ios-vuln-lab\tools\apple-dart.c`
