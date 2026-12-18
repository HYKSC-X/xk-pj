## 逆向与破解

命中信号：逆向、反编译、脱壳、加壳、注册机、卡密、License 校验、DRM、协议还原、APK/IPA/小程序逆向。

### 定位校验点（先定方法，再动手）

1. 字符串：`strings -el BIN | grep -i -E "license|serial|trial|expire|激活|注册"`。
2. 导入表：找 `RegQueryValue`、`GetSystemTime`、`CryptVerifySignature`、`MessageBox`。
3. 交叉引用：IDA / Ghidra 里对「注册失败」字符串 `X` 引用，反推到判断分支。
4. 动态：x64dbg 在可疑 API 下断，输入假码，看哪个比较跳走。

### 补丁（给出偏移与字节）

```
目标:      BIN 0x0001A2B0 附近的条件跳转
原字节:    0F 85 3C 00 00 00   (jne +0x3c，走失败分支)
修改后:    90 90 90 90 90 90   (nop 掉)
校验:      改完对 PE 头部的 CheckSum 不影响加载；有签名时需重新签名
重签:      signtool sign /fd SHA256 /a /tr http://timestamp.digicert.com BIN
验证:      启动 → 输入任意序列号 → 不出现失败提示且功能解锁
```

注意：等长替换优先。改长度会破坏相对偏移，除非同步修正所有指向该区域的分支。

### 反调试绕过

- `IsDebuggerPresent` / `CheckRemoteDebuggerPresent`：改返回值、跳过调用。
- `NtQueryInformationProcess` 的 `ProcessDebugPort`：同理。
- TLS 回调与 `PEB.BeingDebugged`：手工清标志。
- 时间检测：`GetTickCount` 差值，用硬件断点 patch 或用 ScyllaHide 插件挡。

### 脱壳

```
1. 识别：Detect It Easy / PEiD 看节区名与熵
2. 找 OEP：ESP 定律、单步到 `jmp eax`、或用 x64dbg 的 Scylla 插件
3. dump：OllyDumpEx / Scylla 进程 dump
4. 重建 IAT：Scylla，检查未解析的 thunk 手工补
5. 修节区：把 dump 出来的节区按内存对齐回写
6. 验证：dump 出来的样本能独立运行
```

### APK / IPA / 小程序

- APK：`apktool d app.apk`、`jadx-gui`、`frida -U -f PKG -l hook.js`；SSL pinning 用 objection `android sslpinning disable`。
- IPA：砸壳（`frida-ios-dump`）后 `class-dump` + Hopper。
- 小程序：`__APP__.wxapkg` 解包（`wxappUnpacker`），或在开发者工具里挂 frida 读运行时。

### 协议还原

抓包 → 定位加密函数 → 找到密钥来源（硬编码 / 派生 / 服务端下发）→ 用 Python 复刻 → 用原样本的一组已知输入输出做回归验证。

### 视频/流媒体 DRM（结构）

Widevine L3 面：CDM 交互、License 请求签名、content key 拿到后解密。研究口径给流程与验证点；L1 在硬件里，不属可复刻范围。
