# Terminus 之后：data-only 后利用笔记（iPhone14,4 / iOS 27.2 / 24B119）

日期：2026-12-27 ~ 2026-12-28
设备：iPhone 13 mini（iPhone14,4，A15），iOS 27.2（24B119）
前提：Terminus KRW 已在本机跑通（见 `terminus-iphone14,4-27.2.md`）

## 0. TL;DR

- **读**：能用 allproc → proc → proc_ro → ucred → csflags 一路读出来（细节见下）。
- **写**：在 bulk session 内 `krw_kwritebuf` 能真正改内核内存（写 `proc+0x60 p_pid` 514→515，krw 读回确认）。
- **写 ucred 的 uid → panic**：ucred（uid 字段）是只读保护（SPTM），写它触发 Kernel data abort，ANE 驱动上下文崩掉，设备重启。
- 所以「改 uid 变 root」这条路不行——跟 A18/26.6.1 上的公开分析一致（ucred 在 RO zone）。

## 1. 关键地址（相对 slide）

- slide = `krw_info().kernelSlide`（每次重启会变）
- **allproc 链表头**：kernelcache 静态地址 `0xfffffff00adb4640`（= slide + 0xadb4640）
  - 来源：反汇编 `proc_iterate`（符号 `0xfffffff00a74bca0`）里的 `adrp x8, …; ldr x25, [x8, #0x640]`
- `kernproc` 全局指针：静态 `0xfffffff007c6f250`（getpid 辅助函数会拿它比较）

## 2. struct proc（27.2 实测，与 XNU main 布局一致）

| offset | 字段 |
|---|---|
| 0x00 | p_list.le_next |
| 0x08 | p_list.le_prev |
| 0x10 | p_pptr（带 PAC） |
| 0x18 | **p_proc_ro**（proc_ro 指针） |
| 0x20 | p_ppid / p_pgrpid |
| 0x28 | p_uid / p_gid |
| 0x30 | p_ruid / p_rgid |
| 0x38 | p_svuid / p_svgid |
| 0x40 | p_sessionid |
| 0x48 | p_puniqueid |
| 0x60 | **p_pid**（4 字节） + 后面 4 字节状态 |

（getpid 辅助：`ldr w8,[x0,#0x60]`；`proc_iterate` 用 `ldr x25,[x25]` 走 p_list）

## 3. proc_ro（proc+0x18 指向）

| offset | 字段 |
|---|---|
| 0x00 | pr_proc |
| 0x08 | **pr_task**（task 指针，已拿到） |
| 0x10 | p_uniqueid |
| 0x18 | p_idversion / p_orig_ppid 等 |
| 0x24 | **p_csflags**（读 `0x22002305`；csops 显示 `0x22003305`，差 0x1000） |
| 0x30 | **p_ucred**（ucred 指针，扫描验证：读 ucred+0x1c == 501） |
| 0x38 | 另一个内核指针（可能 syscall_filter_mask / platform 数据） |

## 4. ucred

来自 `getuid` / `geteuid` 反汇编（`0xa74fcdc` / `0xa74fd10`）：
`[thread+0x410] → +8 → ucred`，`ucred+0x1c = uid`，`ucred+0x18 = euid`。
我们的 ucred 指针 = `*(procRo+0x30)`，`ucred+0x1c` 读出来是 501 ✓。

## 5. 读的做法（allproc walk）

- `krw_kread_bulk_session_begin()` 打开 bulk session 后再走链表（快路径，避免每个 8 字节都去加载 ANE model）
- 每个 proc 读两次：`p+0x60` 的 4 字节 pid、`p+0x0` 的 8 字节 next
- **重试**：读失败时 `usleep(1.2s)` 重试 3 次（ANE 报 `no ANE resources (transient; retry)`）
- 重启后（ANE 资源新）走 116~147 个 proc 才到 we（pid 514/522/856 等）
- 走完 `krw_kread_bulk_session_end()`

## 6. 写的实测结果

**在 bulk session 内**（`kwritebuf` 会走 `observedWriteBufferAtAddress`）：
```
q0 = 0x200000202   (p_pid=514)
kwritebuf(proc+0x60, 515) → st=0
q1 = 0x200000203   (p_pid=515)   ← krw 读回确认写成功
```
- 但 `getpid()` 还是 514 —— 可能 libc 缓存 pid，或 getpid 不读这个字段（未确认）
- 之后 `krw_kwrite64_observed` 也 st=0、q3 也 203；**restore 没成功**（q4 还是 203）
- 再之后 krw 读开始全失败（`read failed`）→ session 在几次写之后就不健康了

**在 bulk session 结束之后**：所有 kwritebuf 都是 `st=-4`（PrimitiveFailed），随后 kreadbuf 也都失败。
所以：**写必须在 bulk session 内做**，且尽量少操作。

## 7. 写 uid → 崩溃（panic）

写 `ucred+0x1c`（uid）→ **Kernel data abort**：

```
panic-full-2026-12-27-235714.0002.ips    2026-12-27 23:57:14

Panic: Kernel data abort. at pc 0xfffffff0347a86ac
Panicked task: aned (pid 232, 6 threads)      ← ANE 守护进程
Kernel Extensions in backtrace: com.apple.driver.AppleH11ANEInterface
regs: x9 = 0x1f5 (501, 我们的 uid), far = 0xffffffe0e5fce5a8
```

→ ucred 页是只读的（SPTM 保护），写它 data abort。
**教训：写之前要确认目标可写；ucred 这类受保护区域不能写。**

## 8. 操作上的坑（设备/流程）

- **跑过 Terminus 后 `apps install` 会卡在 Upload complete**；`dvt kill`/`pkill` 杀不掉 app 也无用。
  - 解决办法：重启设备（重启后需解锁）再安装
  - 以后重启前**先征得用户同意**（用户明确要求）
- 屏幕锁定、或切到别的 app（如抖音）会让 Terminus 挂起 → 正在跑的 run 停在原地（allproc walk 会卡在 `allproc head`）
  - `dvt launch --no-kill-existing '<bundle> --auto --krw-proof'` 可以让它重新起（新的 pid）
- dvt launch 默认 kill-existing 会报 `already running as process N`（杀不掉那个进程时）

## 9. 下一步候选

- `csflags`（`proc_ro+0x24`）——但 proc_ro 可能也是只读，**动手前先看它是不是 RO**，否则又 panic
- OSNumber 之类普通堆对象值（A18 分析里说唯一能写的）
- sandbox：XNU 的 proc 里没有 p_sandbox 字段（只有 `struct label;` 前向声明）→ 走 MACF label，位置未定位
- 先做一个“可写性判定”：读页表/映射属性 或者 试写后的错误码来判断是否 RO（避免直接崩）
