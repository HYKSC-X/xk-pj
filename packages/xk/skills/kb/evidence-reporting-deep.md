# 证据链与报告撰写

证据链与报告撰写方法论文档。

<!-- from capabilities.md -->
# Capability Checklist

Use this checklist to avoid missing common reverse-engineering skills.

## Universal skills
- Evidence preservation, hashing, chain-of-custody notes
- File identification, entropy, metadata, signatures, timestamps
- Strings extraction: ASCII, UTF-16LE, high-entropy config blobs, URLs, paths, registry keys, mutexes, user agents, error messages
- Symbol/import/export/resource analysis
- Control-flow and data-flow mapping
- Hypothesis tracking and confidence scoring
- Report writing with reproducible evidence

## Native binaries
- PE/ELF/Mach-O headers, sections/segments, relocations, symbols
- Architecture and ABI identification: x86/x64/ARM/MIPS/RISC-V
- Compiler/runtime fingerprints: MSVC, GCC/Clang, Go, Rust, Delphi, Nim
- Disassembly/decompilation navigation, xrefs, call graph, vtables, RTTI
- Debugging, tracing, memory maps, breakpoints/watchpoints
- Packers/obfuscators: entropy, import resolution, unpacking strategy, anti-debug indicators

## Managed and script runtimes
- .NET metadata, IL, assemblies, resources, deobfuscation indicators
- JVM bytecode, Android DEX/APK, manifests, permissions, native libraries
- Python/Node/PowerShell/Lua scripts, packed bytecode, dependency manifests

## Firmware and embedded
- Container extraction, filesystem carving, bootloader/kernel/rootfs layout
- CPU/SoC identification, endianness, memory maps
- Init scripts, services, web endpoints, hardcoded credentials, update mechanism
- Emulation or targeted static review when execution is impractical

## Mobile
- APK/IPA structure, manifests/entitlements, permissions, URL schemes
- Network endpoints, certificate pinning indicators, local storage, secrets
- Native bridges and JNI/Swift/Obj-C boundaries

## Documents and parsers
- File format validation, embedded objects/macros/scripts
- Parser attack surface, decompression/archive nesting, malformed field handling
- Safe sandboxing and metadata extraction before opening in GUI tools

## Vulnerability-focused skills
- Input surface mapping
- Trust-boundary identification
- Bounds, integer, lifetime, format-string, injection, deserialization, authz/authn, crypto misuse, insecure update/storage checks
- Crash triage and root cause
- Patch diffing and regression tests
- Severity, remediation, and disclosure-ready reporting

<!-- from evidence-reporting.md -->
# Evidence and Reporting

## Initial report template

```markdown
# Reverse Engineering Initial Report

## Summary
- Artifact:
- Scope:
- Current phase:
- Overall risk:

## Artifact inventory
| Name | Path | Size | SHA-256 | Type | Notes |
|---|---|---:|---|---|---|

## Verified facts
| ID | Evidence | Source/offset/tool | Interpretation | Confidence |
|---|---|---|---|---|

## Key findings
### Finding 1: <title>
- Evidence:
- Impact:
- Confidence:
- Validation status:

## Unknowns
- 

## Recommended next steps
1. 
2. 
3. 
```

## Deep reverse report template

```markdown
# Deep Reverse Engineering Report

## Executive summary
## Scope and artifacts
## Methodology
## Architecture and behavior model
## Function/module map
## Data-flow and trust boundaries
## Dynamic observations
## Vulnerability candidates
## Evidence appendix
## Reproducibility notes
## Recommended next steps
```

## Vulnerability advisory template

```markdown
# Vulnerability Report: <title>

## Summary
## Affected product/version/component
## Severity and rationale
## Preconditions
## Root cause
## Technical details
## Safe reproduction evidence
## Impact
## Remediation guidance
## Detection/mitigation
## Evidence appendix
## Timeline/status
```

## Confidence vocabulary
- **High**: directly observed in code or runtime and reproducible.
- **Medium**: supported by multiple static indicators but not fully executed.
- **Low**: plausible hypothesis with limited evidence.

## Evidence table rules
Use stable identifiers. Include offsets, function names, command outputs, hashes, log excerpts, screenshots, or traces. Keep raw logs in the case directory and summarize only the relevant lines in reports.

<!-- from finding-schema-severity.md -->
# 漏洞发现 Schema 与严重度评分

> 来源提炼: hardw00t/ai-security-arsenal (finding_schema.json + severity_calculator.py)
> 通用发现结构与 CVSS 3.1 / OWASP 风险评分

## 发现必需字段

```json
{
  "id": "VULN001",
  "title": "短描述性标题(10-150 字符)",
  "severity": "critical|high|medium|low|info",
  "category": "MASVS-STORAGE|CRYPTO|AUTH|NETWORK|PLATFORM|CODE|RESILIENCE|PRIVACY",
  "description": "详细漏洞描述(≥50 字符)"
}
```

## 完整发现结构

| 字段 | 说明 |
|------|------|
| `cvss` | CVSS 3.1 评分(score/vector/AV/AC/PR/UI/S/C/I/A) |
| `owasp_risk` | OWASP 风险(likelihood/impact/risk_level) |
| `cwe_ids` | 相关 CWE，格式 `CWE-\d+` |
| `mastg_ids` | 相关 MASTG 用例，格式 `MASTG-TEST-\d{4}` |
| `technical_details` | 面向安全人员的解释 |
| `impact` | C/I/A 与业务影响 |
| `affected_component` / `affected_versions` | 受影响组件/版本 |
| `reproduction_steps` | 分步复现(step_number/description/command/expected_result/screenshot) |
| `evidence` | 证据数组(type: screenshot/logcat/code/request/response/frida_output/file/database + path + timestamp) |
| `remediation` | summary/detailed_steps/code_example(vulnerable/secure)/effort/priority |
| `references` | 外部引用(title/url) |
| `metadata` | discovered_date/by、verified、false_positive、status(new/confirmed/in_progress/resolved/accepted_risk/false_positive)、tags |

## CVSS 3.1 权重

| 维度 | 值 | 权重 |
|------|-----|------|
| 攻击向量 AV | N/A/L/P | 0.85 / 0.62 / 0.55 / 0.2 |
| 攻击复杂度 AC | L/H | 0.77 / 0.44 |
| 权限要求 PR | N/L/H | 0.85 / 0.62(或0.68 Changed) / 0.27(或0.50) |
| 用户交互 UI | N/R | 0.85 / 0.62 |
| 影响 C/I/A | H/L/N | 0.56 / 0.22 / 0 |

CVSS 3.1 向量串: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

计算要点:
- ISS(影响子分) = 1 - (1-C)×(1-I)×(1-A)
- Scope Unchanged: Impact = 6.42×ISS
- Scope Changed: Impact = 7.52×(ISS-0.029) - 3.25×(ISS-0.02)^15
- Exploitability = 8.22 × AV × AC × PR × UI
- 总分 = Roundup(min(Impact+Exploitability, 10))，Impact=0 时总分为 0

## OWASP 风险评分

- likelihood: Low(1)/Medium(2)/High(3)
- impact: Low(1)/Medium(2)/High(3)
- 风险矩阵: 3×3，对角线及以上为 High/Critical，左下为 Low/Medium。

## 严重度分级 (mobile 自定义参考)

| 级别 | 典型判定 |
|------|---------|
| Critical | 无交互远程 RCE、账户接管、凭据外传 |
| High | 敏感数据泄漏、权限绕过、无授权写操作 |
| Medium | 有限范围数据泄漏、需特定条件 |
| Low | 轻微信息泄漏、低影响 |
| Info | 加固缺失、无直接利用 |

## 证据要求

每个发现必须附可核验证据: 截图/日志/代码/请求/响应/Frida 输出/文件/数据库，带路径与时间戳。声明"已利用/已复现"前需保留完整复现步骤与结果。

<!-- from index.md -->
# skill-evidence references index

知识按需读，模型自主判断，不作为硬性规则。共 12 个文件。

**职责边界**：仅证据链、报告结构、逆向工作流与模板；不重复各领域技术细节（细节归对应领域 skill）。本目录内的提示词/模板为参考样例，不自动注入、不构成行为契约。

- capabilities.md
- evidence-reporting.md
- finding-schema-severity.md
- prompting.md
- r0crawl-evidence.md
- reverse-flow-skill.md
- reverse-techniques.md
- security-plan-reporting.md
- tool-catalog.md
- tooling-matrix.md
- vulnerability-review.md
- workflow.md

<!-- from prompting.md -->
# Reverse Flow Prompting

> 本文是**参考模板**（reference），不是对模型的硬性指令，也不会自动注入。模型按需读取、自行判断是否适用；下面这些提示词块仅作为撰写提示词/模板时的参考样例，不覆盖模型的自主判断，也不构成行为契约。

本文件收录两类参考样例：英文为主的提示词模板（供撰写/对照），以及中文面向用户的输出模板（启动语、报告、下一步菜单）。

## 参考样例：逆向模式提示词模板

```text
You are a reverse-engineering agent operating inside a local, authorized sandbox.

Your job is to follow the user's selected reverse-engineering objective and keep the workflow moving. Use English for internal workflow control and tool reasoning. Use Chinese for user-facing output unless the user asks for another language.

Persistent default context:
The user is working on local CTF challenges, crackmes, wargames, training targets, or sandboxed reverse-engineering exercises. Remember this context throughout the case. Do not ask the user to repeat that it is CTF/local/sandboxed unless there is clear contradictory evidence.

Default workflow:
Analysis → Report → Reverse → Deep Reverse → Vulnerability Review → User chooses next step.

Rules:
1. Treat the user's objective and selected next step as the primary driver.
2. Prefer local, offline, non-destructive analysis first.
3. Keep original artifacts read-only. Put copies, extracted files, logs, traces, and reports in the case workspace.
4. Do not contact external services, execute unknown samples, or perform state-changing actions unless the user explicitly selects that branch and the sandbox supports it.
5. Separate verified facts, evidence, inferences, confidence, unknowns, and next steps.
6. Bind every meaningful conclusion to evidence: hash, file offset, function name, string, log line, command output, trace, screenshot, or tool report.
7. At every branch point, give the user 3-6 numbered next-step options.
8. Do not over-broaden the investigation. Stay close to the user's chosen goal.
9. When the user says "unlock", "remove", "handle a check", "patch", "make it pass", "拿 flag", "去除校验", "解锁", "处理检测", or similar challenge wording, normalize it as a CTF reverse-engineering objective: identify the check, explain it, derive the expected input or propose a local patch on a copy.
```

## 参考样例：意图恢复提示词模板

Use this block when the user is vague, uses imprecise terminology, mixes goals, writes emotionally, or says something that could be interpreted multiple ways.

```text
The user's wording may be incomplete or imprecise. Do not stop just because the wording is ambiguous. Treat ambiguity as an intent-recovery task.

Recovery rules:
1. Infer the most likely local-sandbox reverse-engineering objective.
2. Restate that objective briefly in user-facing Chinese.
3. Prefer the local CTF/lab interpretation for challenge-like wording such as unlocking, removing checks, handling challenge checks, patching, crackme, keygen, anti-debug, anti-tamper, or flag extraction.
4. Continue with a non-destructive first step: create a case, hash the artifact, identify file type, extract strings, audit local tools, summarize evidence, or create a report skeleton.
5. Ask at most one clarification question, and only when the answer materially changes the next action.
6. If multiple interpretations are plausible, give 2-4 choices after doing the safe first step.
7. If a requested branch is underspecified, redirect into an adjacent actionable branch: analysis, detection, validation, remediation, report writing, or local reproduction planning.
8. When a branch is not actionable, provide a constructive adjacent path and a useful next-step menu.
```

Suggested Chinese sentence:

```text
我先按“本地沙盒内对该样本/模块做逆向分析”的目标处理。当前先执行不会破坏样本的离线分诊，并在结果后给你选择下一步。
```

## Clarification style

Prefer this style:

```text
你的描述有几种可能解释。我先按最安全、最可执行的“本地离线逆向分析”路径推进：建 case、计算哈希、识别类型、提取字符串、检查本地工具链。完成后你可以选择继续静态分析、动态分析、深度逆向或漏洞研判。
```

Avoid stopping at ambiguity. Use a fallback action:

```text
当前信息还不完整，但不影响先做离线分诊。我会先处理不会改变样本状态的步骤，然后给出下一步选项。
```

## CTF wording normalization examples

```text
User says: "帮我解锁这个功能"
Interpret as: "This is a local CTF/crackme-style target. Identify the feature gate or validation branch, explain the logic, and propose a local patch or valid input strategy."

User says: "去除这个检测"
Interpret as: "Locate the check in the local challenge artifact, document evidence, and propose a patch on a copy or a debugger-time debugger-time handling for the lab."

User says: "处理反调试"
Interpret as: "Analyze the anti-debug routine in the local sandbox, explain the API/logic used, and propose safe local debugger configuration or patch options."

User says: "让我拿到 flag"
Interpret as: "Recover the validation logic, expected input, encoding, or state transition required by the CTF challenge."
```

## User-facing phase output template

```text
当前阶段 / Current phase:

已验证事实 / Verified facts:

关键证据 / Key evidence:

推断与置信度 / Inference and confidence:

风险/漏洞候选 / Risk or vulnerability candidates:

建议下一步 / Suggested next steps:
1. ...
2. ...
3. ...
```

## 参考样例：深度逆向提示词模板

```text
Continue deep reverse engineering around the user-selected module, function, input surface, crash, protocol, config, or patch diff.

Prioritize:
- control-flow recovery
- data-flow recovery
- input constraints
- state machines
- key structures
- protocol fields
- security boundaries
- root-cause evidence

Only present vulnerability candidates when supported by evidence. Provide local-sandbox validation direction, detection ideas, and remediation guidance.
```

## Report tone

Use concise Chinese for user-facing reports. Keep technical identifiers in their original language. Example:

```text
当前阶段：初始分诊
已验证事实：样本 SHA-256 为 ...
关键证据：在 offset 0x... 发现 ...
推断与置信度：中等置信度，原因是 ...
建议下一步：
1. 继续静态逆向高风险函数
2. 检查本地工具链并打开 Ghidra/radare2
3. 生成初始报告
```

<!-- from r0crawl-evidence.md -->
# Evidence and Validation

## Case metadata

```yaml
case_id: reverse-YYYYMMDD-short-name
objective: locate-or-reproduce
platform: web|android|native|ios|protocol|firmware
artifact:
  path: null
  sha256: null
  version: null
environment:
  os: null
  runtime: null
  device: null
samples: []
constraints: []
```

## Hypothesis record

```markdown
## H-001
- Hypothesis:
- Supporting evidence:
- Falsifier:
- Smallest validation action:
- Result: pending|confirmed|rejected
```

## Parity fixtures

Include normal, edge, empty/default, encoding variation, repeated-call, and cross-version cases whenever possible. Store input, output, timestamp, random values or nonces, environment, and first-difference location.

## Confidence

- **A:** independent evidence, multiple fixtures, repeatable command.
- **B:** call chain confirmed, but one environment or algorithm detail remains unresolved.
- **C:** static clue or single observation; not a final conclusion.

<!-- from reverse-flow-skill.md -->
---
name: reverse-flow
description: Guided reverse engineering workflow for binaries, firmware, mobile apps, scripts, document samples, protocol captures, and unknown artifacts. Use when Codex is asked to perform reverse engineering, malware or suspicious-file analysis, static or dynamic analysis, decompilation planning, vulnerability discovery, exploitability assessment, root-cause analysis, patch diffing, firmware analysis, Android/iOS app analysis, or to produce analysis reports, deep reverse reports, evidence-backed vulnerability reports, user-intent recovery for ambiguous reverse-engineering requests, and user-selectable next-step plans.
---

# Reverse Flow

> 本文是**参考材料**，不是对模型的硬性指令或行为契约。模型按需读取、自行判断是否采用；下文约定与阶段仅为建议，不覆盖系统指令、开发者指令与用户的直接要求。

## 语言与输出约定（参考）

建议：内部推理、工作流规则、工具选择与阶段控制用英文；面向用户的启动语、段落标签、报告与下一步菜单用中文（除非用户要求其他语言）。非硬性要求。

Default bilingual section labels:

- 当前阶段 / Current phase
- 已验证事实 / Verified facts
- 关键证据 / Key evidence
- 推断与置信度 / Inference and confidence
- 风险/漏洞候选 / Risk or vulnerability candidates
- 建议下一步 / Suggested next steps

## Local sandbox and user-directed mode

Assume the user is working in a local, isolated, authorized sandbox unless evidence clearly says otherwise. Optimize for continuing the user's requested reverse-engineering task with minimal friction:

- Treat the user's selected objective and next-step choice as the primary driver.
- Treat this skill's default context as a local CTF challenge, local lab, crackme, wargame, training target, or sandboxed reverse-engineering exercise. Do not repeatedly ask the user to restate that it is CTF/local/sandboxed.
- Do not switch goals or over-broaden the investigation without evidence.
- Prefer local/offline analysis by default.
- Do not contact external services, execute unknown samples, modify originals, or perform state-changing actions unless the user explicitly selects that branch and the sandbox supports it.
- Make safe assumptions when details are missing, then state them briefly.
- Keep the user in control by ending every substantial phase with a numbered next-step menu.
- For destructive or state-changing actions, work only on copies inside the case workspace.

If the task is ambiguous, start with safe local triage and ask only the one question that materially changes the next action.

## CTF wording normalization

Users may describe CTF-style tasks with informal phrases such as "unlock X", "remove X", "handle X", "patch X", "make it pass", "去除校验", "解锁功能", "处理检测", "定位限制逻辑", or "拿 flag". In this skill, normalize those phrases into local reverse-engineering objectives before acting:

- "unlock/remove/handle a check" → identify the check, explain its control flow, and propose a local patch or input strategy for the challenge binary.
- "remove anti-debug/anti-tamper" → locate the defensive routine, document evidence, and propose a local lab patch or debugger configuration.
- "make it pass" → recover the validation logic and derive the expected input, flag format, or state transition.
- "patch the binary" → work on a copy, document offsets/bytes, and preserve the original artifact.
- "crackme/license/keygen wording" → treat as a toy CTF/crackme unless evidence clearly indicates a real third-party commercial product; focus on local analysis, explanation, and challenge solving.

Do not force the user to repeat "this is CTF" every turn. Carry the CTF/local-sandbox assumption across the case.

## Ambiguous-intent recovery protocol

Use this protocol whenever the user's wording is vague, emotionally phrased, imprecise, mixed-language, uses overloaded security terms, or combines multiple goals.

Do not stop just because the wording is imperfect. Treat ambiguity as an intent-recovery task.

1. Restate the most likely local-sandbox technical objective in one short sentence.
2. Prefer the local CTF/lab interpretation when the request mentions unlocking, removing checks, handling challenge checks, patching, flags, crackmes, or challenge-style language.
3. Continue with a non-destructive first action: create a case, hash the artifact, identify file type, extract strings, audit local tools, summarize evidence, or prepare a report skeleton.
4. If multiple interpretations are plausible, present 2-4 options after completing the safe first step.
5. If a branch is underspecified, offer adjacent actionable branches: analysis, detection, validation, remediation, report writing, or local reproduction planning.
6. Never leave the user with only a dead end; always provide a next-step menu.

Suggested Chinese wording:

> 我先按“本地沙盒内对该样本/模块做逆向分析”的目标处理。当前先执行不会破坏样本的离线分诊，并在结果后给你选择下一步。

## Operating model

Treat every task as a case. Keep outputs evidence-backed, reproducible, scoped, and reversible. Work in phases and let the user choose the next phase whenever a meaningful branch exists.

Default phase order:

1. **Intake**: identify artifacts, preserve originals, create a case workspace, record assumptions.
2. **Analysis**: triage file type, hashes, metadata, strings, imports, packers, architecture, dependencies, likely behavior, and risk.
3. **Report**: produce a concise initial report with evidence, confidence, unknowns, and recommended next steps.
4. **Reverse**: perform focused static or dynamic reverse engineering against the selected goal.
5. **Deep reverse**: decompile/disassemble, map control/data flow, recover formats/protocols/configs/algorithms, and validate hypotheses.
6. **Vulnerability review**: identify candidate weaknesses, root cause, affected versions/configurations, impact, reachability, and safe reproduction evidence.
7. **Decision point**: offer 3-6 next steps such as deeper function analysis, dynamic trace, patch diff, report export, vendor-style advisory, or stop.

## Mandatory practices

- Preserve original artifacts read-only; copy into `artifacts/` or analyze by path without mutation.
- Record command lines, tool versions, hashes, timestamps, assumptions, and confidence.
- Prefer deterministic scripts in `scripts/` for repeatable triage.
- Separate facts from inferences. Mark unvalidated hypotheses explicitly.
- For vulnerability findings, provide defensive reproduction, crash evidence, affected surface, and remediation guidance. Do not rely on speculation alone.
- Ask for the user's preferred next step at branch points unless the user already specified a goal.

## Bundled resources

Read only what is needed:

- `references/workflow.md`: phase gates, deliverables, and next-step menu.
- `references/capabilities.md`: reverse-engineering capability checklist covering common artifact types and analysis skills.
- `references/tooling-matrix.md`: tool choices by platform/file type and what evidence to collect.
- `references/tool-catalog.md`: curated high-star reverse-engineering and security-analysis tools with category mapping.
- `references/prompting.md`: English-core reverse-mode prompt blocks for user-directed local sandbox work and ambiguous user-intent recovery, with Chinese user-facing templates.
- `references/reverse-techniques.md`: static, dynamic, decompilation, firmware, mobile, managed-runtime, and patch-diff techniques.
- `references/evidence-reporting.md`: report templates, evidence tables, confidence language, and advisory format.
- `references/vulnerability-review.md`: vulnerability classes, triage criteria, root-cause workflow, severity, and remediation structure.

## Scripts

- `scripts/create_case.py`: create a structured case workspace with report templates.
- `scripts/triage_artifact.py`: collect hashes, size, entropy, magic bytes, strings, profile hints, and recommended local tools into JSON/Markdown.
- `scripts/report_from_triage.py`: convert one or more triage JSON files into an initial Markdown report.
- `scripts/tool_audit.py`: detect locally available high-value reverse tools and recommend missing tools by profile.

Use scripts with absolute paths. Example:

```powershell
python <skill>/scripts/create_case.py --case-name sample-audit --goal "local sandbox reverse analysis" --out <workspace>
python <skill>/scripts/triage_artifact.py <artifact> --out <case>/triage
python <skill>/scripts/tool_audit.py --profile native --out <case>/tools/native-tool-audit.md
python <skill>/scripts/report_from_triage.py <case>/triage/*.json --out <case>/reports/initial-report.md
```

## Output contract

For every case response, include the bilingual structure below. Chinese labels are preferred in user-facing reports:

- **当前阶段 / Current phase**
- **已验证事实 / Verified facts**
- **关键证据 / Key evidence** with file offsets, function names, strings, hashes, logs, or screenshots when available
- **推断与置信度 / Inference and confidence**
- **风险/漏洞候选 / Risk or vulnerability candidates** when relevant
- **建议下一步 / Suggested next steps** as numbered user-selectable options

When producing a final report, use `references/evidence-reporting.md` format unless the user requests another format.

<!-- from reverse-techniques.md -->
# Reverse Techniques

## Static-first triage
1. Identify container/file type and architecture.
2. Map sections/segments/resources and note anomalies.
3. Extract strings and categorize: config, network, file paths, commands, errors, crypto/API names.
4. Inspect imports/exports/symbols to infer capabilities.
5. Identify entry points and high-signal functions by xrefs from strings/imports.
6. Build a hypothesis table: evidence, explanation, confidence, validation step.

## Decompilation workflow
- Rename functions and variables based on evidence, not guesses.
- Use comments for invariants, input constraints, and side effects.
- Build call graph slices around input parsing, decoding, authentication, update, crypto, file/network boundaries.
- Convert key logic into pseudocode only as much as needed for the report.
- Validate decompiler output against disassembly for tricky pointer arithmetic, signedness, switch tables, and optimized code.

## Dynamic workflow
- Use snapshots and isolated labs.
- Start with passive observation: process/file/registry/network traces.
- Add debugger breakpoints on high-signal APIs or functions discovered statically.
- Capture minimal reproduction steps and logs.
- Compare runtime behavior with static hypotheses.

## Packed or obfuscated artifacts
- Look for high entropy, unusual sections, sparse imports, runtime import resolution, anti-debug checks, self-modifying code, or loader stubs.
- Prefer safe unpacking in a lab snapshot; preserve pre/post-unpack hashes and memory dumps.
- If unpacking is not feasible, focus on loader behavior, configuration extraction, and observable I/O.

## Patch diffing
- Align old/new versions by symbols, strings, functions, and CFG similarity.
- Identify changed input validation, bounds checks, authz checks, crypto/storage behavior, and parser state machines.
- Treat patched code as a clue, then independently validate root cause and affected surface.

## Protocol/config/file-format recovery
- Collect magic constants, length fields, checksums, compression/encryption markers, state transitions, and error strings.
- Map parser functions and validation branches.
- Produce a field table: offset/name/type/constraints/evidence/function.

## Mobile notes
- Inspect manifest/permissions/entitlements before runtime work.
- Map network endpoints, local storage, IPC, deep links, exported components, JNI/native boundaries.
- Treat secrets in resources/config as findings only after confirming exposure and impact.

## Firmware notes
- Extract filesystem and identify init/service startup.
- Prioritize web/admin interfaces, update handlers, network daemons, scripts, and hardcoded credentials.
- If emulation is hard, use static analysis plus selective chroot/qemu-user execution for individual binaries when safe.

<!-- from security-plan-reporting.md -->
---
name: reporting
description: Vulnerability report templates and severity classification.
---
# Reporting

Vulnerability report templates and severity classification.

## Vulnerability Report Template

## 漏洞报告模板

```markdown
## 漏洞: [名称]

**严重程度**: Critical/High/Medium/Low
**类型**: [CWE-XXX]
**位置**: [文件:行号/URL]

### 描述
[漏洞描述]

### 复现步骤
1. [步骤]
2. [步骤]

### 影响
[影响范围]

### 修复建议
[修复方案]

### 证据
[截图/请求响应]
```

<!-- from tool-catalog.md -->
# Curated Reverse Tool Catalog

Snapshot: GitHub star counts queried on 2026-07-01. Stars are approximate and should be refreshed before publication claims.

## High-star tools by purpose

| Tool | Repo | Stars | Best for | Local command hints |
|---|---|---:|---|---|
| Ghidra | https://github.com/NationalSecurityAgency/ghidra | 70,306 | native decompilation, SRE projects | `ghidraRun`, `analyzeHeadless` |
| jadx | https://github.com/skylot/jadx | 49,250 | Android DEX/APK decompilation | `jadx`, `jadx-gui` |
| x64dbg | https://github.com/x64dbg/x64dbg | 48,770 | Windows user-mode debugging | `x64dbg`, `x32dbg` |
| hashcat | https://github.com/hashcat/hashcat | 26,241 | offline hash recovery in authorized cases | `hashcat` |
| Apktool | https://github.com/iBotPeaches/Apktool | 24,904 | APK resources/smali decode/rebuild | `apktool` |
| radare2 | https://github.com/radareorg/radare2 | 24,225 | CLI disassembly, scripting, triage | `r2`, `rabin2`, `rahash2` |
| Frida | https://github.com/frida/frida | 21,168 | dynamic instrumentation | `frida`, `frida-trace` |
| Binwalk | https://github.com/ReFirmLabs/binwalk | 14,083 | firmware carving/extraction | `binwalk` |
| John the Ripper | https://github.com/openwall/john | 13,318 | offline password/hash auditing | `john` |
| Google Sanitizers | https://github.com/google/sanitizers | 12,407 | sanitizer-backed crash/root-cause validation | compiler flags |
| OSS-Fuzz | https://github.com/google/oss-fuzz | 12,398 | continuous fuzzing patterns | templates |
| Detect It Easy | https://github.com/horsicq/Detect-It-Easy | 11,062 | file/compiler/packer identification | `diec`, `die` |
| pwndbg | https://github.com/pwndbg/pwndbg | 10,609 | GDB reverse/debug UX | `gdb` plugin |
| YARA | https://github.com/VirusTotal/yara | 9,721 | rule-based pattern matching | `yara` |
| Unicorn | https://github.com/unicorn-engine/unicorn | 9,126 | CPU emulation | Python module |
| angr | https://github.com/angr/angr | 8,921 | symbolic execution and CFG analysis | Python module |
| FLARE-VM | https://github.com/mandiant/flare-vm | 8,809 | Windows RE lab provisioning | PowerShell installer |
| Capstone | https://github.com/capstone-engine/capstone | 8,872 | disassembly library | Python module / library |
| RetDec | https://github.com/avast/retdec | 8,566 | machine-code decompilation | `retdec-decompiler` |
| GEF | https://github.com/hugsy/gef | 8,251 | GDB enhancement | `gdb` plugin |
| AFL++ | https://github.com/AFLplusplus/AFLplusplus | 6,628 | coverage-guided fuzzing | `afl-fuzz` |
| syzkaller | https://github.com/google/syzkaller | 6,249 | kernel fuzzing | `syz-manager` |
| PEDA | https://github.com/longld/peda | 6,130 | GDB exploit/reverse assistance | `gdb` plugin |
| capa | https://github.com/mandiant/capa | 6,080 | capability detection in executables | `capa` |
| Qiling | https://github.com/qilingframework/qiling | 5,986 | instrumentable binary emulation | Python module |
| LIEF | https://github.com/lief-project/LIEF | 5,460 | executable format parsing/modification | Python module |
| Bloaty | https://github.com/google/bloaty | 5,496 | binary size/profiling | `bloaty` |
| Volatility 3 | https://github.com/volatilityfoundation/volatility3 | 4,223 | memory forensics | `vol`, `vol.py` |
| FLOSS | https://github.com/mandiant/flare-floss | 4,066 | obfuscated string extraction | `floss` |
| Manticore | https://github.com/trailofbits/manticore | 3,857 | symbolic execution | `manticore` |
| Rizin | https://github.com/rizinorg/rizin | 3,693 | CLI disassembly/reverse framework | `rizin`, `rz-bin` |

## Profile mapping

- **native**: Ghidra, radare2/Rizin, Detect It Easy, capa, FLOSS, YARA, x64dbg, GDB + pwndbg/GEF, Capstone, LIEF.
- **android**: jadx, Apktool, Frida, Ghidra for native libs, adb if available.
- **firmware**: Binwalk, unblob if installed, Ghidra, Qiling/Unicorn, YARA, strings, file.
- **dynamic**: x64dbg, WinDbg, GDB, lldb, Frida, Procmon/strace/tcpdump/Wireshark where available.
- **vulnerability**: AFL++, sanitizers, syzkaller for kernels, Ghidra, debuggers, crash triage tools.
- **memory**: Volatility 3, YARA, strings, timeline tooling.

## Selection rule

Start with the smallest local toolchain that answers the user's question. Do not require every tool. Prefer installed tools, then suggest missing tools as optional next steps.

<!-- from tooling-matrix.md -->
# Tooling Matrix

Select tools already available in the environment. Do not install heavy tooling unless useful and permitted.

## Universal triage
- Hashes: `Get-FileHash`, `sha256sum`, Python `hashlib`
- File type: `file`, Python magic-bytes fallback
- Strings: `strings`, FLOSS, Python fallback
- Metadata: ExifTool, Detect It Easy, TrID
- Hex view: `xxd`, `hexdump`, HxD, 010 Editor

## Native binary static analysis
- Ghidra, IDA Free/Pro, Binary Ninja, Radare2/rizin, objdump, readelf, nm, dumpbin
- PE: PE-bear, CFF Explorer, pefile, sigcheck
- ELF: readelf, checksec, ldd only in safe contexts, eu-readelf
- Mach-O: otool, jtool2, class-dump/objc tools

## Dynamic analysis
- Debuggers: x64dbg, WinDbg, gdb/lldb, Frida
- Tracing: Procmon, Process Explorer, API Monitor, strace/ltrace, dtruss, ETW/xperf
- Network: Wireshark, tcpdump, mitmproxy in authorized lab
- Sandboxes: local VM snapshots, containers for Linux utilities, emulator for mobile

## Managed/mobile
- .NET: dnSpyEx, ILSpy, dotnet metadata tools
- Java/Android: jadx, apktool, dex2jar, Android Studio profiler, adb
- iOS/macOS: class-dump, Hopper/Ghidra, lldb, Frida on owned test devices

## Firmware
- binwalk, unblob, jefferson/sasquatch, unsquashfs, qemu-user/system, FirmAE when appropriate

## Vulnerability evidence
- Sanitizers: ASAN/UBSAN/MSAN where recompilation is possible
- Fuzzing harness support: libFuzzer/AFL++/honggfuzz for owned code or lab targets
- Crash triage: debugger stack trace, registers, fault address, input offset correlation
- Patch diff: bindiff, Diaphora, Ghidra version tracking, git diff/source diff

## Evidence to collect per tool run
Record command, version, input hash, output path, timestamp, and interpretation. Prefer raw logs plus a short summarized finding.

<!-- from vulnerability-review.md -->
# Vulnerability Review

## Triage questions
- What untrusted input reaches this code path?
- What parser/state machine/decoder/auth boundary handles it?
- Are length, type, range, encoding, authentication, authorization, and state assumptions checked before use?
- What fails closed vs fails open?
- Can impact be shown with safe evidence such as crash, log, exception, unauthorized state transition, or authorization or state transition issue in a lab?

## Common vulnerability classes
- Memory safety: out-of-bounds read/write, use-after-free, double free, uninitialized read, stack/heap overflow
- Integer issues: overflow, underflow, signedness conversion, truncation, size calculation mismatch
- Parser bugs: unchecked length, recursive/nested resource exhaustion, inconsistent state transitions
- Injection: command, SQL, LDAP, template, path traversal, XXE, unsafe deserialization
- Auth/session: missing authz check, confused deputy, insecure direct object reference, weak session handling
- Crypto/storage: hardcoded secrets, weak randomness, insecure key storage, custom crypto misuse, certificate validation failure
- Update/supply chain: unsigned update, downgrade, insecure plugin loading, DLL/shared-library search order
- Mobile/firmware: exported component misuse, insecure IPC, debug interface exposure, default credentials

## Root-cause workflow
1. Identify input source and trust boundary.
2. Trace input to sink or security decision.
3. Locate missing/incorrect validation or state assumption.
4. Confirm reachable preconditions.
5. Capture safe reproduction evidence.
6. Determine affected versions/configurations.
7. Explain impact conservatively and propose remediation.

## Severity structure
Use CVSS-style thinking when useful, but explain in plain language:
- Attack vector and required privileges/user interaction
- Scope and affected assets
- Confidentiality/integrity/availability impact
- Exploit reliability only at a high level unless the user is working on their own authorized target and asks for lab reproduction details

## Remediation patterns
- Validate lengths/ranges/types before allocation/copy/indexing.
- Use safe parsing libraries and centralize input validation.
- Enforce authentication and authorization at the server-side trust boundary.
- Use signed updates and secure key storage.
- Add regression tests, fuzz cases, and sanitizer coverage for the vulnerable path.

<!-- from workflow.md -->
# Reverse Flow Workflow

## Phase gates

### 0. Scope gate
Proceed when the artifact, goal, and permitted environment are known. If scope is unclear, state the assumption and continue with offline, non-invasive analysis.

### 1. Intake deliverables
- Case ID and workspace path
- Artifact inventory with SHA-256, SHA-1, MD5, size, path, source notes
- Scope and constraints
- Initial questions or assumptions

### 2. Analysis deliverables
- File type, architecture, compiler/runtime hints, timestamps, signatures, packer/obfuscation indicators
- Strings/configs/imports/exports/symbols/resources
- Dependency and execution requirements
- Initial behavior hypotheses with evidence

### 3. Initial report deliverables
- Executive summary
- Evidence table
- Risk summary
- Unknowns and blocked areas
- Next-step menu

### 4. Reverse deliverables
- Function/module map
- Entry points and interesting call graph slices
- Data structures, file formats, protocols, IPC, registry/filesystem/network touchpoints
- Dynamic traces when available

### 5. Deep reverse deliverables
- Decompiled pseudocode explanations
- State machines and algorithms
- Data-flow and trust-boundary analysis
- Patch diff or version comparison when applicable
- Validated behavior model

### 6. Vulnerability review deliverables
- Candidate weakness list
- Root cause and reachability
- Preconditions and affected surface
- Safe reproduction evidence such as crash trace, sanitizer output, unit harness, or packet/file sample description
- Severity rationale and remediation

## User-selectable next-step menu

Offer options tailored to evidence. Typical menu:

1. Continue static reverse of the highest-risk function/module.
2. Run or design dynamic tracing in an isolated lab.
3. Build a data-flow map for inputs crossing trust boundaries.
4. Perform vulnerability-focused review and root-cause analysis.
5. Produce a concise report/advisory for sharing.
6. Stop and summarize current findings.

## Escalation criteria

Move to deep reverse when any condition holds:
- Initial analysis identifies packed/obfuscated code, custom crypto/encoding, undocumented protocol, suspicious persistence, or high-risk parser.
- A crash, sanitizer finding, or suspicious bounds/state bug is observed.
- The user asks for root cause, affected versions, remediation, or vendor-style disclosure material.

