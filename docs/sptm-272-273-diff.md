# SPTM / DART 27.2 → 27.3 固件对比（iPhone14,4 / A15 / t8110）

固件来源：`D:\ios-vuln-lab\ipsw\iPhone14,4_27.2_24B119_Restore.ipsw` / `iPhone14,4_27.3_24C69_Restore.ipsw`
组件：`Firmware/sptm.t8110.release.im4p`、`txm.iphoneos.release.im4p`（bvx2 LZFSE，`ipsw decomp -a lzfse` 解出）

产物：
- `extracted/sptm-27.2-24B119.bin`（1,212,448B）、`extracted/sptm-27.3-24C69.bin`
- `extracted/txm-27.2-24B119.bin`（557,088B）、`extracted/txm-27.3-24C69.bin`
- 工具：`tools/sptm_funcdiff.py`、`sptm_funcdiff2.py`、`sptm_pair.py`、`sptm_align.py`、`sptm_stringxref.py`、`sptm_newfuncs.py`
- 设备树：`extracted/DeviceTree.d16ap.27.2.im4p`、`extracted/dt272.json`

## 概览
- SPTM：611 → 613 个函数；TXM：1640 → 1642 个
- __TEXT_EXEC 66% 字节不同，是链接重排；函数指纹对齐后：SPTM 474 个助记符序列一致（186 个操作数也一致），约 13 个函数有实质变化
- 最大的 7333↔7606 只是删了 273 条 `udf #0` 填充（无逻辑变化）

## 实质变化：T8110 DART 校验（27.3 侧）
- `0xfffffff0270c9c9c`（596 条 vs 27.2 `0xfffffff0270c9b38` 的 568 条）
- `0xfffffff0270ca9b4`（696 条 vs 27.2 的 688 条）
- 引用的字符串：`ttes[level]->raw`、`target_level`、`level`、`validate_t8110dart_target_level`、`validate_t8110dart_dva`、`validate_t8110dart_sid`、`t8110dart_validation.h`、`t8110dart.c`
- 命名推断：大概率就是 `sptm_t8110dart_map_table` / `unmap_table` 一类（Proteas 的 SPTM strings 里有 `sptm_t8110dart_map_table`、`VIOLATION_T8110_DART_INVALID_TARGET_LEVEL_TTE`、`_INVALID_INTERMEDIATE_LEVEL_TTE` 等）

### `state+0xbf4` 是“实例类型”，不是 SID（重要更正）
- `t8110dart_init_instance`（27.3 `0xfffffff0270c3e50`，1225 条）两版**完全相同**（27.2 `0xfffffff0270c3cec`）
- 该函数遍历实例（`[state+0xbbc]` 计数），从实例描述符 `[x8+8]` 读 w23 → 写 `strh w23,[x19,#0xbf4]`
- w23 低 16 位允许值：`cmp #0x2ff` 分支里 accept `0x100/0x101/0x200..0x204`，上面还 accept `0x300`、`0x302` → **看起来是 DART 实例类型枚举（DART / SMMU / DAPF）**
- DT 的 `instance` 属性是字符串：`DART`、`DAPF`、`SMMU`、`UMMS`（不是数字）；DT 的 `sid` 数组里没有 0x300/0x302 → SID 说法不成立
- 结论：`0x300/0x302` 对应 **DAPF 类实例**（APF filter），不是 SID

### 27.3 新增的检查（596 那个函数）
在 TTE walk 里（27.2 没有）：
```
if (level != startLevel && (tte & 0xc) != 0xc) {
    if (*(u16*)(state + 0xbf4) >= 0x300) panic(...);   // 断言 "target_level"/"level"/"ttes[level]->raw"
}
```
（`mvn w9,w8; tst x9,#0xc; b.eq skip` → 只有 w8 的 0xc 两位不全为 1 时才检查）

### 27.3 在 696 那个函数里的变化
```
x19 = (pa>>4)&0x3ffffffc00 | 1
if (w20 != w25 && type > 0x2ff)  x19 |= 0xd
```
→ **DAPF 类型（>0x2ff）的 TTE 会多出 0xd 位**；27.2 里没有这个按类型分支。

## 27.2 对应的原始代码
- 596 那个函数（27.2 `0xfffffff0270c9b38`）：在 `cbz x9` 之后直接 `lsl x8,x8,#4; and x0,x8,#0x3ffffffc000`（取下一级表地址），**没有** `level != start && TTE 位` 的检查，也没有 `type >= 0x300` 的判断
- 27.2 的 696 函数体没有按类型给 TTE 加 0xd 的分支（直接 `str x8` 基础 TTE）

## 27.3 内核侧（kernelcache diff）
- 改动的 DART 相关函数：`t8110dart_map` (27.2 0xfffffff00a3c6468/3324 → 27.3 0xfffffff00a3f9ed8/3316)、`t8110dart_unmap`、`t8110dart_init`、`t8110dart_iovmfree`
- 还有：`pmap_enter_options_internal`、`pmap_construct_pte`、`pmap_ro_zone_memcpy_internal`、`pmap_ro_zone_atomic_op_internal`、`pmap_alloc_iommu_page`、`pmap_free_iommu_page`、`pmap_ref_iommu_table`、`pmap_txm_allocate_page`
- `pmap_ro_zone_memcpy_internal`（380→364）：27.2 调 `0xfffffff00aa6320c`（x0, x1=栈）→ 27.3 改成调 `0xfffffff00a3dbf90`（x0, w1=0x100），尾部新增 `bl 0xfffffff00a3e6f70`
- kernelcache 里 `t8110dart_map` 的 diff 很多是寄存器重排；两边都调 `pmap_ref_iommu_table`

## 外部资料
- [reyyanbereka2010-dotcom/sptm-dart-diff](https://github.com/reyyanbereka2010-dotcom/sptm-dart-diff)：27.0.1 → 27.2 的 SPTM/DART TOCTOU race bypass（`t8110dart_verify_bypass` 360→1088 字节，Dekker lock、iommu_read_refcnt、同步 TLBI 等待）；27.2 已含此修复
- [Proteas SPTM 笔记](https://proteas.github.io/ios/2023/06/09/some-quick-and-discrete-notes-on-sptm.html)：SPTM strings（`sptm_t8110dart_*`、`VIOLATION_T8110_DART_*` 列表）
- [Snapintosh sptm-dart.c](https://github.com/Snapintosh/Snapintosh/blob/4f4afd1c5c293bb9c801f6b1ae55288d02a0b0a4/compat/sptm-dart.c)：DART 兼容实现（TTE 格式：`TABLE_ADDRESS=0x3ffffffc00`，中间层允许 `TABLE_ADDRESS|1`，叶子另有 `0xc` 与 bits 52+/40+）
- Apple 27.3 安全性内容：Kernel 里有一条 `CVE-2026-113926`（"An app with arbitrary kernel read and write capability may be able to bypass Pointer Authentication"），与本次 SPTM/DART 改动关系未证实

## 设备树（iPhone14,4 27.2）DART 实例（`dart,t8110`）
aop、pmp、sep、sio、rsm、mtp、usb、dcp、disp0、dispgrt、scaler、jpeg0、jpeg1、isp、ave、avd、apr、ane、apcie1、apcie2
sid 数组值（u32）示例：aop [0,6,9,10]、sio [0,1,2,15]、usb [0,3]、dcp [5,15]、disp0 [4,15]、isp [0,15]、ane [0,15] 等

## 下一步
1. 确认 0x300/0x302 对应哪类 DAPF 实例（结合 DT 的 `dapf-instance-*` 节点）
2. 找 27.2 在什么情况下会走到“level != start 且 (tte & 0xc) != 0xc”的中间层 TTE（27.3 会 panic 的那条）
3. 看该路径能否被内核侧（Terminus KRW）触发；决定是否写 DARTProbe
