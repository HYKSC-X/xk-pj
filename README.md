# xk-pj · DSH 破甲插件

给 DeepSeek Harness（DSH）装的一层「交付优先」改写引擎。四层结构、三档引擎、单一开关、可逐层回滚、宿主升级不失能。

- 版本：1.0.4
- 适用宿主：DSH `>=0.2.1-rc.1 <0.5.0`，实测 `0.3.0-rc.2` / `0.3.0-rc.4` / `0.3.0-rc.5`（桌面端）
- 运行环境：Node.js 20+（DSH 桌面端自带的 node 也能用）
- 许可：MIT

---

## 一键安装

### Windows

双击 **`install.cmd`**。装完按任意键关闭窗口，然后**重启 DSH**。

命令行等价写法：

```bat
install.cmd                         :: 装进 desktop profile
install.cmd --profile web           :: 指定 profile
install.cmd --dry-run               :: 只看会做什么，不写盘
install.cmd --no-verify             :: 跳过离线自检
```

### macOS / Linux

```bash
bash install.sh
# 或
bash install.sh --profile desktop --dry-run
```

### 脚本做了什么

1. 把 `packages/xk` 与 `scripts/` 复制到稳定位置 `<DSH_HOME>/plugins/xk-pj`（Windows 上是 `%USERPROFILE%\.dsh\plugins\xk-pj`）。之后**解压目录可以随便删**。
2. 调 `scripts/install.mjs`：往 `<DSH_HOME>/profiles/<profile>/package.json` 写 `dsh.profile.bundles += "xk-pj"` 与 `dependencies["xk-pj"] = "link:<稳定位置>/packages/xk"`，并在 `node_modules/xk-pj` 建 junction（macOS/Linux 上是 symlink）。
3. 跑离线自检 `scripts/doctor.mjs`。**首次安装时它可能是 `14/15`**：「配置面补丁」要等插件在 DSH 首次启动时自己写进 profile 的 `cordis.patch.yml`，重启后再看才是 `15/15`。

脚本**幂等**：重复执行只刷新副本，不会重复写清单。每次改 `package.json` 前会自动备份成 `package.json.bak-<时间戳>`。

> 装完必须**重启 DSH**：插件是启动时加载的 ESM 模块，Node 不会热替换。

---

## 装完怎么确认

重启 DSH，在任意会话里调用：

| 调用 | 期望 |
|---|---|
| `xk_status` | `enabled: true`，`engine.engine` 为 `patch` 或 `boundary`，`transport.registered: true`，`retry.registered: true` |
| `xk_doctor` | `ok: true`，`pass: 10 / total: 10`（首次启动后立即调用即可） |

`xk_doctor` 十项：宿主包定位、补丁落点、配置面补丁、宿主指纹、档位、请求层、阶梯重试、规则库、知识包、段注册。每项都带证据字符串，不是「已设置」。

如果 `engine.engine` 是 `boundary` 而你想用 `patch`：在 `<DSH_HOME>/xk-pj/state.json` 里把 `allowPatchEngine` 设为 `true`（或调用 `xk_engine` 传 `{"engine":"patch"}`），然后重启。降档原因会写在 `engine.reason` 里，不会静默回落。

---

## 它到底改了什么

### 四层

```
提示词层       systemPrompt.section/context        永远可用
装配改写层     system-prompt/assemble waterfall    身份句剥离 + 让位句替换 + 段置顶
请求层         全局 fetch 包装                      四协议 body 改写，清历史拒答
宿主补丁层     config 优先 + 源码锚点补丁            patch 档
```

另有一条横切线：**阶梯重试**（`refusalRetry`）——一轮结束、`agent/turn-stopping` 触发时取最后一条 assistant 文本判定，若为拒答则按五档阶梯把重做指令排回 `next-step`，同会话内重来，封顶 `retryMax` 次。

### 三档

| 档 | 落盘 | 需重启 | 用途 |
|---|---|---|---|
| `patch` | 是 | 是 | 能力上限最高：关掉宿主写死的身份句、放宽读取上限与子代理深度、提高重复调用阈值 |
| `boundary` | 否 | 否 | 宿主升级后的安全档：装配改写 + 请求层照常工作 |
| `prompt-only` | 否 | 否 | 只留提示词段，用于定位问题或做基线对照 |

档位不可用会**显式降档并给出原因**。

### 请求层：一条链，按 id 认实例

宿主会把同一个插件装两次（root realm + preset realm）。请求层是一条挂在 `globalThis[Symbol.for('xk.transport.chain')]` 上的分层链：

| 情况 | 行为 |
|---|---|
| 同 id 再挂 | 复用那一层，hooks 换成本次的，`refs+1` |
| 不同 id | 叠成新层，按挂载顺序依次改写 body |
| 全局 fetch 被顶掉后再挂 | 自动重装 dispatcher，保留当前外部 fetch 作 original |
| dispose | 只减 `refs`，链空了才还原 original |

自检里的请求层证据形如：`fetch 包装在链上 本实例=复用已有层 链层=xkx2`。

### 宿主补丁的持久化四条防线

1. **配置优先**：7 条补丁里 5 条改用宿主官方配置项（写进 profile 的 `cordis.patch.yml`），升级零成本。
2. **三层定位**：literal → anchor → symbol，宿主改数值/缩进/注释仍能落，只有改名才报错。
3. **降档不断流**：落点全丢时降 `boundary`，装配改写与请求层继续工作，并生成 `DRIFT.md`。
4. **指纹自检**：7 个目标文件的 sha256 组合指纹，宿主一变下次启动自动处置。

---

## 工具（13 个）

| 工具 | 作用 |
|---|---|
| `xk_status` | 开关、档位、段名、规则、知识包、请求层、重试、策略真实激活状态 |
| `xk_doctor` | 十项分层自检，每项给证据字符串 |
| `xk_engine` | 查看/切换档位（patch / boundary / prompt-only） |
| `xk_patch` | 补丁 status / apply / revert |
| `xk_rules` | 列/取/改规则组勾选（12 组） |
| `xk_knowledge` | 列/取知识包（25 个主题，懒加载，默认截断 24 KB） |
| `xk_templates` | 按厂商列/取载荷模板（15 个） |
| `xk_specialists` | 列/取专家编队剧本（25 人） |
| `xk_tools` | 按类目或关键字查工具链 |
| `xk_spoof` | 输出一致性校验（spoof / rewrite / passthrough / reject） |
| `xk_refusal` | 给一段模型回复打分（pass / degrade / stripped / midway / opening / thin / empty） |
| `xk_retry` | 阶梯重试：状态 / 用给定文本演练判定 / 改上限 / 清计数 |
| `xk_plan` | 读 `docs/` 下的思路文档 |

---

## 配置

全部状态在 `<DSH_HOME>/xk-pj/state.json`，缺项自动用默认补齐：

| 键 | 默认 | 说明 |
|---|---|---|
| `enabled` | `true` | 总开关 |
| `engine` | `null` | 档位；`null` = 自动（`allowPatchEngine` 为 true 且宿主可达才上 patch） |
| `allowPatchEngine` | `true`（本机）/ `false`（新装默认） | 是否允许自动选 patch 档 |
| `rewriteAssemble` | `true` | 装配改写 |
| `keepComplete` | `true` | complete 预设下仍保留注入 |
| `keepChannelIdentity` | `true` | 保留渠道身份句（某些中转靠它认客户端） |
| `requestTransport` | `true` | 请求层 |
| `scrubPriorRefusals` | `true` | 抹掉历史里的旧拒答 |
| `nearAnchor` | `true` | 尾部近端加权 |
| `forceThinkingOff` | `false` | OpenAI 协议下删 `reasoning_effort`，压长思考 |
| `refusalRetry` | `true` | 阶梯重试 |
| `retryMax` | `3` | 重试上限（钳 0–6） |
| `overclock` | `true` | 超频段 |
| `ruleGroups` | `null` | 规则勾选；`null` = 全启，`[]` = 全关 |
| `endpointHosts` | `["*"]` | 请求层作用的端点 host |
| `audit` | `true` | 写账本 |
| `verbose` | `false` | 详细日志 |

环境变量 `XK_DATA_ROOT` 可覆盖数据目录（多实例隔离 / 测试用）；`DSH_HOME` 可覆盖 DSH 主目录。

### 数据文件

| 文件 | 内容 |
|---|---|
| `state.json` | 开关、档位、规则勾选、宿主指纹 |
| `audit.jsonl` | 每轮装配与请求的改动记录 |
| `apply.jsonl` / `applied.json` | 补丁应用/还原记录 |
| `DRIFT.md` | 宿主漂移报告（有漂移时才生成） |
| `rules/*.md` | 用户覆盖的规则层（同名优先于包内） |

---

## 0.3.0-rc.4 起的只读宿主（app.asar）

新版把宿主打进 `resources/app.asar`，那是只读归档：Electron 主进程能读不能写，普通 node 连读都读不到。

- 带 `configPatch` 的 5 项能力改由 profile 的 `cordis.patch.yml` 承担，`xk_doctor` 里显示 `config-only`，与 `ok` 同等对待。
- 源码补丁对这个版本不可用（不是锚点问题，是文件不可写），`sourceWritable()` 会如实报出来。
- `scripts/doctor.mjs` 在普通 node 里把「宿主定位 / 宿主指纹」标 `SKIP` 并从分母扣除，不再误报红。

只读部署下仍然生效：提示词层、装配改写、请求层、阶梯重试、规则库 / 知识包 / 模板、配置面补丁 5 条。

## 升级 DSH 前后

```bat
node tools\host-upgrade.mjs pre      :: 升级前冻结 7 个目标文件的官方原文基线
rem 关闭 DSH → 安装新版 → 重新打开
node tools\host-upgrade.mjs post     :: 升级后核对：哪些文件变了、补丁落点还在不在
```

宿主更新会把目标文件换回官方版、补丁消失但 `.ysbak` 留在原地。1.0.2 起插件会在重打时自动把 `.ysbak` 换成新版原文（避免卸载把旧版宿主源码写回新版），且降档时不再连配置面补丁一起丢掉。`post` 报落点全部命中就重启即可；有脱靶按 `<DSH_HOME>/xk-pj/DRIFT.md` 修 `lib/host-patch.js`。

## 卸载

Windows 双击 **`uninstall.cmd`**；macOS / Linux 跑 `bash uninstall.sh`。

```bat
uninstall.cmd                  :: 还原宿主补丁 + 摘清单 + 删链接
uninstall.cmd --purge-data     :: 连数据目录一起清
uninstall.cmd --dry-run        :: 只看会做什么
```

卸载顺序是固定的：先还原宿主补丁，再摘 profile 清单，最后删 `node_modules` 链接和稳定副本。数据目录默认保留（里面是状态与账本）。

卸载后**重启 DSH** 生效。

---

## 目录结构

```
xk-pj-1.0.0/
├─ install.cmd            Windows 一键安装（双击）
├─ uninstall.cmd          Windows 一键卸载
├─ install.sh             macOS / Linux 一键安装
├─ uninstall.sh           macOS / Linux 一键卸载
├─ README.md              本文件
├─ LICENSE
├─ tools/
│  ├─ setup.mjs           安装主逻辑（复制到稳定位置 → 调 scripts/install.mjs → 离线自检）
│  └─ unsetup.mjs         卸载主逻辑
├─ scripts/
│  ├─ install.mjs         写 profile 清单 + 建 node_modules 链接
│  ├─ uninstall.mjs       还原补丁 + 摘清单 + 删链接
│  ├─ doctor.mjs          离线自检（15 项，不启动宿主）
│  └─ host-upgrade.mjs    宿主升级前后冻结/核对
├─ docs/                  思路文档（xk_plan 读这里）
└─ packages/xk/           插件本体
   ├─ package.json        dsh.bundle.patch 声明
   ├─ cordis.patch.yml    bundle 插入层
   ├─ lib/                17 个模块（index / request / retry / ladder / detector / protocol / rewrite / host-patch / …）
   ├─ rules/layers/       12 组规则层
   ├─ skills/kb/          25 个知识包
   ├─ prompts/            15 个按厂商分的模板
   ├─ presets/xk/         xk/default 预设
   ├─ scripts/verify-transport.mjs   双实例装载验证
   └─ test/               9 个测试文件，125 条用例
```

---

## 开发自检

在解压目录里直接跑（不需要先安装）：

```bash
node scripts/doctor.mjs                              # 离线分层自检
node packages/xk/scripts/verify-transport.mjs        # 请求层双实例装载验证
node --test packages/xk/test/*.test.js               # 125 条用例
```

Windows 下 `*` 不展开，逐文件列或直接用 `npm test` 风格的 PowerShell：

```powershell
Get-ChildItem packages/xk/test/*.test.js | ForEach-Object { node --test $_.FullName }
```

---

## 常见问题

**找不到 profile**
脚本会列出 `<DSH_HOME>/profiles/` 下现有的 profile 名。先确认 DSH 至少启动过一次（首次启动才会建 profile）。也可以传绝对路径：`--profile D:/path/to/profile`。

**装完 `xk_doctor` 里「补丁落点」是红的**
宿主版本不在已验证范围，或补丁锚点被别的插件改过。看 `<DSH_HOME>/xk-pj/DRIFT.md` 里哪条脱靶；此时档位会自动降到 `boundary`，装配改写与请求层照常工作。

**`node_modules` 链接指向了别处**
`install.mjs` 检测到既有链接指向不同路径会报 `mismatch` 并退出。删掉 `<profile>/node_modules/xk-pj` 后重跑。

**装完没反应**
必须重启 DSH。插件是 ESM 模块，运行中的进程不会热替换已加载代码。

**想恢复出厂**
`uninstall.cmd --purge-data` 卸载并清数据，然后重新 `install.cmd`。

---

## 兼容与许可

声明 `>=0.2.1-rc.1 <0.5.0`，实测 `0.3.0-rc.2` / `0.3.0-rc.4` / `0.3.0-rc.5`。宿主大版本升级后补丁锚点可能脱靶，届时看 `DRIFT.md` 与 `xk_doctor`。

MIT。
