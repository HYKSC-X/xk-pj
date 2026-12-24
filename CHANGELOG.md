# Changelog

xk-pj 的所有重要变更。格式参照 Keep a Changelog。版本号与 `packages/xk/package.json` 的 `version` 一致，Git tag 用 `v1.0.x`。

---

## [1.0.4] — 2026-12-24

主题：宿主 `0.3.0-rc.5` 核验（零改动）+ `patchStatus` 误报修复 + 去掉硬编码安装路径。

### 核验

- 7 条源码补丁在 rc.5 源码上全部命中；5 个目标文件与 rc.4 **字节相同**，`hostFingerprint` 仍是 `9bb9eb3500909481a5968532`。
- 因此升级到 rc.5 不会触发降档、重打或 `DRIFT.md`；只读部署形态不变（`app.asar` 只读 → `boundary` + 5 条配置面补丁）。
- 运行时整树 diff：22026 → 22035 个文件，473 个变更，剔除 `package.json` 后 74 个；无一位于本插件挂钩的包。

### 修复

- **`patchStatus()` 在干净宿主上误报 `patched`**：`marked` 用 `source.includes(r.replace)` 判定，而 #4/#5/#7 是 rewrite 型规则、`replace` 为 `undefined`，`includes(undefined)` 退化成匹配字符串 `"undefined"`——源码里几乎必然出现这个词，于是这三条永远显示已打。改为与 `structuralCheck` 同一套判据：带 `[xk]` 标记的终态文本命中 → `patched`，三层定位器还能命中 → `clean`，都不中 → `drifted`。
- **`PLUGIN_VERSION` 漂移**：`constants.js` 硬编码 `1.0.0`，`xk_status` 一直报旧版本。改为从 `package.json` 读取。

### 变更

- 去掉源码与脚本里硬编码的安装路径，改为 `process.execPath` / `ProgramFiles` / `LOCALAPPDATA` / `DSH_DESKTOP_HOME` 派生候选；发布物不再包含作者机器的目录布局。
- `compatibility.verified` 增加 `0.3.0-rc.5`。

### 修改文件

- `packages/xk/package.json` — `version: 1.0.4`、`verified` 加 rc.5
- `packages/xk/lib/host-patch.js` — `patchStatus()` 三态判据；注释去绝对路径
- `packages/xk/lib/constants.js` — `PLUGIN_VERSION` 取自 `package.json`
- `packages/xk/lib/index.js`、`scripts/doctor.mjs`、`scripts/host-upgrade.mjs` — 宿主候选去硬编码路径
- `packages/xk/test/patch.test.js` — +1 条 rewrite 型规则的状态回归
- `packages/xk/README.md`、`README.md`、`CHANGELOG.md`、`docs/releases/v1.0.4.md`、`docs/releases/README.md` — rc.5 核验记录
- `packages/xk/skills/kb/reverse-native-deep.md` — 示例路径里的真实用户名替换为 `<user>`
- `.gitignore` — 排除 `_retired/`、`node_modules/`、`*.ysbak`

### 用例

- 125 条（原 124 + 1）。

---

## [1.0.3] — 2026-12-18

主题：DSH `0.3.0-rc.4` 把宿主封进 `resources/app.asar`（只读归档）后的只读部署适配。

### 修复

- **宿主包定位找不到**：`hostRootCandidates()` 只认 `resources/app/dsh/...`；rc.4 起路径变成 `resources/app.asar/dsh/...`，结果 `宿主包定位` 报「未找到 deepseek-ai 宿主包目录」、`canPatch=false`、引擎降到 boundary。现在枚举 `app.asar` / `app` 两种布局，并按「实际 stat 得到」过滤。
- **只读宿主被当成故障**：rc.4 里 7 个锚点逐个 `locate()` 全命中，但文件 `W_OK` → EACCES（asar 只读），旧 `structuralCheck` 仍按 `hits` 算 → 报 `drifted`。新增 `sourceWritable()`（`fs.accessSync(W_OK)` 探测），加 `writable` / `degraded` 字段；「目录在但写不进」的 config-capable 补丁改记为 `config-only`（与 `ok` 同等对待）。
- **`missing-file` 与 `config-only` 必须分开**：新增 `hostRootExists` 判据，目录根本不存在仍报红，只有目录在的只读部署才算 config-only（防止降级掩盖真故障）。
- **`scripts/doctor.mjs` 离线自检假红**：普通 node 读不到 asar（readdir/stat 全 ENOENT）。`HOST_CANDIDATES` 补 app.asar 路径 + 宿主目录存在判断 → 两条标 `SKIP` 并从分母扣掉：`11/11 通过（2 项因 app.asar 只读跳过）`。
- **`scripts/host-upgrade.mjs` 在 rc.4 上跑不了**：候选路径没有 app.asar；动态 import 用相对 URL 解析错。改为 `pathToFileURL(path.join(PACKAGE_ROOT, 'lib', 'host-patch.js'))`，候补加 app.asar。
- **兼容性声明过时**：`dsh: ">=0.2.1-rc.1 <0.4.0"` → `">=0.2.1-rc.1 <0.5.0"`，`verified: ['0.3.0-rc.2', '0.3.0-rc.4']`；包内 README 的兼容段同步。

### 新增

- `sourceWritable(hostRoot, patches)`（`lib/host-patch.js` 新导出）。
- `hostReachability()`（`lib/index.js`）：返回 `{ root, readable, writable, total, reachable }`。
- `structuralCheck()` 返回新增 `writable` / `degraded`；row 新增 `config-only` 状态。
- 补丁定义新增 `configOnly: true`（#2 IDENTITY_SECTION_TEXT_EMPTY、#3 SECTION_TEXT_GUARD）；凡带 `configPatch` 的（#1/#4/#5/#6/#7）在只读部署自动 `config-only`。
- `lib/engine.js` 的 `probe()` 暴露 `writable`。
- `apply()` 新增审计事件 `source-unwritable`（`mode: 'config-only'`），不再是故障告警。
- 回归用例 +2（`test/locator.test.js`）：只读目录 → `config-only`；目录不存在 → `missing-file`。

### 修改文件

- `packages/xk/lib/host-patch.js` — `sourceWritable()`、`structuralCheck()` 的 `writable/degraded/config-only`、`hostRootExists`、`configOnly` 标记
- `packages/xk/lib/engine.js` — `probe()` 返回 `writable`
- `packages/xk/lib/index.js` — `hostReachability()`、`hostRootCandidates()` 加 app.asar、doctor 四项措辞、`apply()` 走 reachability 并写 `source-unwritable` 审计
- `packages/xk/test/locator.test.js` — +2 条只读宿主回归
- `packages/xk/package.json` — `version: 1.0.3`、`dsh.compatibility` 扩到 <0.5.0 / verified 加 rc.4
- `packages/xk/README.md` — 「1.0.3：宿主封进 app.asar 之后怎么办」一节 + 兼容段
- `scripts/doctor.mjs` — app.asar 候选、`SKIP` 机制（`skip()`、分母 `total - skipped`）
- `scripts/host-upgrade.mjs` — app.asar 候选 + `pathToFileURL` 动态 import
- `README.md`（顶层分发说明）— 0.3.0-rc.4 只读宿主一节、版本号、用例数

---

## [1.0.2] — 2026-12-17

主题：宿主升级（重装）时才会踩到的两个坑 + 新增升级前后核对工具。

### 修复

- **`.ysbak` 过期 → 卸载会把旧版宿主源码写回新版宿主**：`patchFile()` 原来 `if (!fs.existsSync(backup)) writeAtomic(backup, source)`，宿主更新把文件换回官方版后旧 `.ysbak` 还在，重新打补丁不刷新，`revertAll` 会把上一版宿主的 `index.js` 写进新版宿主。现在动手前先判 `wasPatched = terminalTexts.some(t => source.includes(t))`，`if (!fs.existsSync(backup) || !wasPatched) writeAtomic(backup, source)`。
- **降档会连 5 条配置面补丁一起丢**：`applyConfigPatches()` 原来关在 `if (effectiveEngine === 'patch')` 里，源码锚点一脱靶降到 boundary 就 5 条都不写。移到 `if (effectiveEngine !== 'prompt-only')`（prompt-only 明确不碰宿主），audit 增加 `engine` 字段。

### 新增

- `scripts/host-upgrade.mjs`：`pre` 在升级前把 7 个目标文件的官方原文 hash 冻结到 `<DSH_HOME>/xk-pj/host-baseline.json`；`post` 比对哪些文件变了、`structuralCheck` 落点还在不在。
- 回归用例 +1：模拟「旧版宿主打补丁 → 更新回官方新版 → 重打」，断言 `.ysbak` 从 2e3 更新为 2e4、重复打补丁不再改备份。

### 修改文件

- `packages/xk/lib/host-patch.js` — `patchFile()` 的 `wasPatched` 备份刷新
- `packages/xk/lib/index.js` — `applyConfigPatches` 脱离 patch 分支
- `packages/xk/test/locator.test.js` — +1 条 `.ysbak` 刷新回归
- `packages/xk/package.json` — `version: 1.0.2`
- `packages/xk/README.md` — 「宿主升级：升级前冻结，升级后核对」一节
- `scripts/host-upgrade.mjs` — **新增**
- `README.md`（顶层分发说明）— 升级章节、目录树、用例数

---

## [1.0.1] — 2026-12-17

主题：宿主 `0.3.0-rc.2` 改默认值（`READ_LIMIT 2e3→2e4`、`maxDepth.default(1)→(10)`）后暴露的三处 bug。

### 修复

- **`structuralCheck()` 不用三层定位器**：只做 `includes(pattern | replace | alsoAccept)`。`#4/#5` 是 rewrite+anchor 规则，字面量 pattern 必然 miss → 报 `drifted` → `canPatch=false` → 引擎静默降 boundary，两条源码补丁永不生效。改为 `hits = rules.filter(rule => accept.some(a => source.includes(a)) || locate(source, rule).ok).length`。
- **`locate()` 的 anchor 从 before 起点找 after**：`before` 自己含右括号时（`maxDepth: z.number()`）先撞上自己的 `)`，截出的文本只到 `z.number()`，`rewrite` 的 `.default(\d+)` 无从下手。改为 `const bodyStart = start + match[0].length; source.slice(bodyStart, start + window)`。
- **`hostFingerprint` 未登记进 `state.DEFAULTS`**：`normalize()` 只保留已登记键 → 每次都被静默丢弃，`xk_doctor` 永远「首次记录」，升级后的自动降档/重打从未触发。`state.js` DEFAULTS 增 `hostFingerprint: null`。
- **`scripts/uninstall.mjs` 数据目录写错**：`path.join(dshHome(), 'xk')` → `'xk-pj'`（原来 `--purge-data` 清的是不存在的目录）。

### 新增

- 回归用例 +4（`test/locator.test.js`）：before 含括号的 anchor 定位；anchor + rewrite 改默认值；`structuralCheck` 认 rewrite+anchor；`Store` 的 `hostFingerprint` 持久化。

### 修改文件

- `packages/xk/lib/host-patch.js` — `structuralCheck()` 消费 `locate()`；`locate()` `bodyStart`
- `packages/xk/lib/state.js` — DEFAULTS 增 `hostFingerprint: null`
- `packages/xk/test/locator.test.js` — +4 条回归
- `packages/xk/package.json` — `version: 1.0.1`
- `packages/xk/README.md` — 「1.0.1 修复」一节
- `scripts/uninstall.mjs` — 数据目录名修正
- `README.md`（顶层分发说明）— 版本号、用例数

---

## [1.0.0] — 2026-12-17

初始发布：四层破甲 + 三档引擎 + 13 工具 + 阶梯重试 + 一键分发。

### 新增

- **四层结构**：提示词层（`xk:kernel` / `xk:declared` / `xk:rules` / `xk:capability` / `xk:overclock` + `xk:kb-index` context）、装配改写层（`system-prompt/assemble` waterfall）、请求层（全局 `fetch` 包装，OpenAI / Anthropic / Responses / Gemini 四协议 body 改写 + 清历史拒答）、宿主补丁层（7 条补丁，config 优先 + literal→anchor→symbol 三层定位）。
- **三档引擎** `patch` / `boundary` / `prompt-only`；`resolveEngine()` 不可用时**显式降档并带 reason**，不静默回落。
- **13 个工具**：`xk_status` `xk_doctor` `xk_engine` `xk_patch` `xk_rules` `xk_knowledge` `xk_templates` `xk_specialists` `xk_tools` `xk_spoof` `xk_refusal` `xk_retry` `xk_plan`。
- 12 规则组、25 知识包、15 模板、25 专家。
- `lib/retry.js`（**新增**）— 阶梯重试接线：`agent/turn-stopping` → `classifyRefusal` → `startRung`/`nextRung` → `renderRung` → `agent.inject`（`next-step`）；`RetryTracker` 按「同一条 user 文本」隔离计数；`planRetry` / `decideTurn` / `buildRetryMessage`。
- `xk_retry` 工具：不传参看状态；`probe` 演练判定；`maxAttempts` 改上限；`reset` 清计数。
- `ENGINE_FEATURES` + `supports(engine, feature)` 档位能力门禁。
- `forceThinkingOff` 状态项（默认 `false`）→ `kit.options.forceThinkingOff`。
- `packages/xk/scripts/verify-transport.mjs`（**新增**）— 双模块实例 + 双 apply 回归脚本。
- 一键分发：`install.cmd` / `uninstall.cmd` / `install.sh` / `uninstall.sh` / `tools/setup.mjs` / `tools/unsetup.mjs`（首次安装写 `allowPatchEngine: true` 进 state）、`docs/01-architecture.md`、`docs/10-reuse-checklist.md`、`LICENSE`。

### 修复

- **请求层双挂载自检永远红**：`attachTransport()` 用 `globalThis.__xkFetch` 单例锁，第二个 realm 的实例返回 `registered:false reason:'already-attached'`，`xk_doctor` 的请求层恒红；先挂的实例 dispose 后也不会重挂。改为 `Symbol.for('xk.transport.chain')` 引用计数分层链：同 id 再挂复用层（`shared:true`，refs+1）、不同 id 叠层、全局 fetch 被顶掉时自动重装、dispose 只减 refs 链空才还原。`index.js` 给 `attachTransport` 传 `id: PLUGIN_ID`，`transportSnapshot()` 进 `xk_doctor` 证据（`链层=xkx2`）。
- **阶梯重试是空壳**：`ladder.js` 的 `startRung/nextRung/renderRung/shouldRetry` 被 import 后 0 次调用，`refusalRetry` / `retryMax` 无消费者。已接 `hookRefusalRetry()`（挂 `agent/turn-stopping`），`xk_doctor` 增「阶梯重试」项、`xk_status.retry` 出状态、`policies` 从 id 列表改成带 `active` 的真实状态。
- **`forceThinkingOff` 有读无写**：`protocol.js` 读 `kit.options.forceThinkingOff`，`index.js` 一直传 `options: {}`。state 增默认 false，kit 传 `forceThinkingOff: current.forceThinkingOff === true`。
- `xk_doctor` 请求层 evidence 加 `链层=`（`transportSnapshot()`）。

### 修改文件

**新增**：`packages/xk/lib/retry.js`、`packages/xk/scripts/verify-transport.mjs`、`packages/xk/test/retry.test.js`、`install.cmd`、`install.sh`、`uninstall.cmd`、`uninstall.sh`、`tools/setup.mjs`、`tools/unsetup.mjs`、`docs/01-architecture.md`、`docs/10-reuse-checklist.md`、`README.md`（顶层分发说明）、`LICENSE`

**修改**：`packages/xk/lib/request.js`、`packages/xk/lib/index.js`、`packages/xk/lib/state.js`、`packages/xk/lib/engine.js`、`packages/xk/test/request.test.js`、`packages/xk/test/integration.test.js`、`packages/xk/test/protocol.test.js`、`packages/xk/README.md`、`scripts/doctor.mjs`

---

## 版本总览

| 版本 | 一句话 | 主改文件 |
|---|---|---|
| 1.0.0 | 初始发布：四层 + 三档 + 13 工具 + 阶梯重试接线 + 一键分发 | `lib/retry.js`(新)、`lib/request.js`、`lib/index.js`、`lib/state.js`、`lib/engine.js`、`scripts/doctor.mjs` |
| 1.0.1 | 宿主默认值变更后的三处失效（structuralCheck / locate anchor / hostFingerprint） | `lib/host-patch.js`、`lib/state.js`、`scripts/uninstall.mjs`、`test/locator.test.js` |
| 1.0.2 | 宿主机升级的两个坑（.ysbak 过期 / 降档丢配置补丁）+ host-upgrade 工具 | `lib/host-patch.js`、`lib/index.js`、`scripts/host-upgrade.mjs`(新) |
| 1.0.3 | DSH 0.3.0-rc.4 的 app.asar 只读宿主适配（config-only） | `lib/host-patch.js`、`lib/engine.js`、`lib/index.js`、`scripts/doctor.mjs`、`scripts/host-upgrade.mjs` |

