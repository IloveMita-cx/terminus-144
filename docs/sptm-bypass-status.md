# SPTM bypass 研究状态（iPhone 13 mini / A15 / iOS 27.2 24B119）

时间：2026-12-28 04:45（夜间自动分析）

## 0. 手头条件
- Terminus KRW 在 iPhone14,4 / 27.2 / 24B119 上 PASS（kernel I/O conformance passed）
- 已有 data-only 读写实验：**能读**（allproc→proc→proc_ro→ucred→csflags）；**能写**（bulk session 内 kwritebuf 改 `proc+0x60 p_pid` 514→515，krw 读回确认）
- 已知禁区：写 `ucred+0x1c`（uid）→ Kernel data abort → panic（2026-12-27 23:57:14，`panic-full-...-235714.0002.ips`，任务 aned，AppleH11ANEInterface）
- 设备：Mac 192.168.1.193；`/tmp/terminus_src`；`/tmp/ave2sign/Terminus-signed.ipa`；app 带统一图标（深蓝底白 T 青点环）

## 1. 已确认（solid）
### SPTM 27.2 → 27.3 diff
- SPTM 611→613 函数、TXM 1640→1642
- 真正改动: `sptm_t8110dart_*` 两个函数
  - 27.3 `0xfffffff0270c9c9c`（596 条）vs 27.2 `0xfffffff0270c9b38`（568 条）
  - 27.3 `0xfffffff0270ca9b4`（696 条）vs 27.2 的 688 条
- `state+0xbf4` = **DART 实例类型**（不是 SID）：允许 0x100/0x101/0x200..0x204/0x300/0x302；0x300/0x302 = DAPF 类
- 27.3 新守卫（在 TTE walk 中间层）：
  `if (level != start && (tte & 0xc) != 0xc && type >= 0x300) panic(...)`
  断言字符串：`target_level`、`level`、`ttes[level]->raw`、`t8110dart_validation.h`
- 27.3 在 696 那个函数：`type > 0x2ff` 时 TTE 多 OR 0xd 位
- 27.2 对应位置没有这些检查/分支
- 推断函数名：`sptm_t8110dart_map_table` / `unmap_table` 一类

### 设备树（27.2，iPhone14,4）
- 20 个 `dart,t8110` 节点；DAPF 实例在 6 个上：`dart-aop / pmp / mtp / isp / ave / ane`
- DAPF 切片字段：start/end/r20/unk.../r0h/r0l
- sio（SmartIO）：节点 `sio`（compatible `iop,ascwrap-v4`，device_type sio，role SIO），children iop-sio-nub / sio-dma / dart-sio / mapper-sio / admac-sio；**iommu-parent = dart-sio 的 mapper**

### 27.3 内核侧
- t8110dart_map/unmap/init、pmap_ro_zone_memcpy_internal、pmap_ro_zone_atomic_op_internal、pmap_alloc/free_iommu_page、pmap_ref_iommu_table 等有改
- pmap_ro_zone_memcpy_internal 380→364：27.2 调 0xfffffff00aa6320c → 27.3 调 0xfffffff00a3dbf90（x0, w1=0x100）

### 其它排查（负结果）
- TXM 27.2→27.3 字符串只变版本号/QA automation；函数 10 新 9 去
- XNU 286 个具名改动函数里无 PAC 相关（只有 IPsec key_*）
- SPTM ptrauth 相关函数（0xfffffff0270f3710）两版相同
- SmartIO 固件：A15 `SmartIOFirmware_ASCv5.im4p`，纯 arm64 (cpu 0x100000c)、0 PAC
- 但 DT 显示 sio DMA 走 `dart-sio` → 外部“SPTM 不管 SmartIO”的说法存疑，这条线很可能不成立

## 2. 外部资料
- reyyanbereka2010-dotcom/sptm-dart-diff：27.0.1→27.2 DART TOCTOU race 修复（已含在 27.2）
- AzozzALFiras/iOS-Research：SmartIO (silentIO) SPTM bypass（27.0.1/A18），前提 krw；我们复核存疑
- Proteas SPTM notes：SPTM strings（sptm_t8110dart_*，VIOLATION_T8110_DART_*）
- Snapintosh sptm-dart.c：DART TTE 格式（TABLE_ADDRESS=0x3ffffffc00 等）
- Apple 27.3 advisory：Kernel CVE-2026-113926 “An app with arbitrary kernel read and write capability may be able to bypass Pointer Authentication”（修复点尚未定位）

## 3. 死路
- mach_port_kobject → addr=0
- sysctl_root 是函数不是数据
- ucred 写 → panic（只读保护）
- SmartIO（大概）

## 4. 未解 / 下一步
1. 27.3 DAPF 守卫对应的 27.2 缺陷是什么：哪条路径能产生 `level != start && (tte & 0xc) != 0xc` 的中间层 TTE（尤其 DAPF 类型）
2. 27.2 继续 walk 的后果（是否会拿 `tte<<4` 当下一级表地址越界/任意表）
3. 内核侧（Terminus KRW）能否触发；若能 → 写独立 DARTProbe/SmartIOProbe 验证
4. 27.3 的 krw→PAC bypass 修复点仍未找到（XNU 2340 个未命名改动函数/kext 面）
