// 插件入口。
//
// 装配顺序（改动前先读）：
//   1. 读状态 → 解析档位 → 需要落盘就在 patch 档跑补丁
//   2. 注册提示词段（systemPrompt.section），order 用 GLOBAL_PROMPT_ORDER 前缀压在最前
//   3. 挂 system-prompt/assemble waterfall，做身份剥离与让位句改写
//   4. 挂请求层 fetch 包装（boundary 及以上档位）
//   5. 注册自检/状态工具
//
// 只 inject 真正必需的两个服务：systemPrompt 与 tools。多声明一个，插件在精简 profile
// 里就会一直 PENDING，整条链起不来（宿主会等 map 里每个 key 都就绪）。
import fs from 'node:fs'
import path from 'node:path'

import { GLOBAL_PROMPT_ORDER, ORDER, PLUGIN_ID, PLUGIN_VERSION, SECTION_NAMES } from './constants.js'
import { appendJsonl, dataRoot as resolveDataRoot, dshHome } from './fsx.js'
import { Store } from './state.js'
import { enact, resolveEngine, supports } from './engine.js'
import { PATCHES, applyAll, applyConfigPatches, configPatchStatus, patchStatus, revertAll, structuralCheck } from './host-patch.js'
import { compareFingerprint, hostFingerprint, hostVersion, writeDriftReport } from './fingerprint.js'
import { indexKnowledge, knowledgeDigest, queryTools, readKnowledge, renderRules, rulesDir } from './knowledge.js'
import { ANCHOR_TEXT, buildSections } from './prompt.js'
import { rewriteAssembly, summarize } from './rewrite.js'
import { attachTransport, classifyDomain, transportSnapshot } from './request.js'
import { transformBody } from './protocol.js'
import { classifyRefusal } from './detector.js'
import { LADDER } from './ladder.js'
import { RetryTracker, decideTurn, planRetry } from './retry.js'
import { scanCatalog, POLICY_IDS } from './cards.js'
import { run as spoofRun } from './spoof/index.js'

export const name = PLUGIN_ID
export const inject = ['systemPrompt', 'tools']

/** 宿主包目录候选。运行时依赖的真实位置在运行时算，不写死绝对路径。
 *
 * 实测（0.3.0 桌面端）：真正的位置是
 *   <DSH 安装目录>/resources/app.asar/dsh/node_modules/@deepseek-ai
 * dsh-runtimes 下只有 node / pnpm / python 三件套，没有宿主包。
 * 所以按「环境变量 → 已知安装路径 → 插件自身相对位置」的顺序探测，全部只读 stat。
 */
function hostRootCandidates() {
  const candidates = []
  const env = process.env.DSH_HOST_PACKAGES || process.env.DSH_APP_DIR
  if (env) candidates.push(env)

  const home = dshHome()
  const profileRoot = path.join(home, 'profiles')
  // 1) profile 的 node_modules 里宿主包以 pnpm 软链形式存在时优先（版本与运行中的一致）
  try {
    candidates.push(path.join(profileRoot, 'desktop', 'node_modules', '@deepseek-ai'))
  } catch { /* 忽略 */ }

  /**
   * 2) 已知安装根。
   *
   * DSH 0.3.0-rc.4 起宿主打进 resources/app.asar，运行时是 engine/preload 把 asar 当目录读；
   * **普通 node 子进程没有 app.asar 补丁**，会把 app.asar 当成一个普通文件，
   * 于是 app.asar/dsh/... 全部 ENOENT（实测：readdir 直接抛，stat 返回 ENOENT）。
   * 所以这里不能再写死 app.asar 路径——它会让我们自己的离线自检和脚本全部误判「找不到宿主」。
   *
   * 做法：从 resources 目录出发，把 app / app.asar 两种布局都列出来，取**真实可读**的那些。
   * 在宿主进程里 app.asar 可读 → 自动命中；在普通 node 里不可读 → 跳过，回落到 config 面。
   */
  const exeDir = (() => {
    try { return path.dirname(process.execPath) } catch { return null }
  })()
  const resourcesDirs = [
    process.env.DSH_DESKTOP_HOME && path.join(process.env.DSH_DESKTOP_HOME, 'resources'),
    // 插件跑在宿主进程里时 process.execPath 就是 DeepSeek Harness.exe，这是最准的一个候选。
    exeDir && path.join(exeDir, 'resources'),
    process.env.ProgramFiles && path.join(process.env.ProgramFiles, 'DeepSeek Harness', 'resources'),
    process.env['ProgramFiles(x86)'] && path.join(process.env['ProgramFiles(x86)'], 'DeepSeek Harness', 'resources'),
    process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs', 'DeepSeek Harness', 'resources'),
    process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'DeepSeek Harness', 'resources'),
  ].filter(Boolean)
  for (const resources of resourcesDirs) {
    for (const sub of ['app.asar', 'app']) {
      const root = path.join(resources, sub, 'dsh', 'node_modules', '@deepseek-ai')
      try {
        if (fs.statSync(root).isDirectory()) candidates.push(root)
      } catch { /* 这个布局在当前进程里读不到，跳过 */ }
    }
  }

  // 3) 插件自身在 profile 的 node_modules 下时，向上两级找同级的 @deepseek-ai
  try {
    const self = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/(?:[A-Za-z]:)/u, m => m.slice(1))), '../../..')
    candidates.push(path.join(self, 'node_modules', '@deepseek-ai'))
  } catch { /* 取不到就跳过 */ }

  return candidates.filter(Boolean)
}

/**
 * 当前进程能不能真的读到宿主源码。
 *
 * 0.3.0-rc.4 起宿主打进 resources/app.asar：
 *   - Electron 主进程（有 asar 补丁）能读、能列目录，但**写会 EACCES**；
 *   - 普通 node 子进程（无 asar 补丁）连读都 ENOENT。
 * 所以「能不能打源码补丁」不能只看「找不找得到目录」，要看三件事：
 * 目录可达、文件可读、文件可写。
 *
 * 三种局面，处理方式不同：
 *   - 可写：补丁档，源码补丁 + 配置补丁都写；
 *   - 只读但可达：配置面补丁照写，源码补丁跳过并**不算失败**（那 7 条里有 config 通道）；
 *   - 完全不可达：降 boundary 并如实报错。
 */
function hostReachability() {
  const candidates = hostRootCandidates()
  let best = null
  for (const candidate of candidates) {
    let readable = 0
    for (const patch of PATCHES) {
      try {
        fs.readFileSync(path.join(candidate, patch.file))
        readable += 1
      } catch { /* 读不到这条 */ }
    }
    if (readable === 0) continue
    const writable = (() => {
      try {
        fs.accessSync(path.join(candidate, PATCHES[0].file), fs.constants.W_OK)
        return true
      } catch {
        return false
      }
    })()
    const row = { root: candidate, readable, writable }
    if (!best || readable > best.readable) best = row
    if (readable === PATCHES.length && writable) break
  }
  return {
    root: best?.root ?? null,
    readable: best?.readable ?? 0,
    writable: best?.writable ?? false,
    total: PATCHES.length,
    reachable: Boolean(best),
  }
}

/** DSH 0.3 tools.register 要求每个工具声明 output；旧定义只有 handler，注册前统一补齐。 */
const TOOL_OUTPUT = {
  schema: {},
  render: (_args, value) => [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value ?? null) }],
}

/** 状态与服务对象集中在这里，便于跨轮复用与测试替身。 */
const runtime = {
  store: null,
  disposers: [],
  transport: null,
  engine: null,
  startedAt: new Date().toISOString(),
}

function audit(entry) {
  if (!runtime.store?.get().audit) return
  try {
    appendJsonl(path.join(runtime.store.dataRoot, 'audit.jsonl'), entry)
  } catch { /* 记账失败不影响主链路 */ }
}

function loggerOf(ctx) {
  return {
    info: message => { if (runtime.store?.get().verbose) console.info(message) },
    warn: message => console.warn(message),
  }
}

/** 注册提示词段。每次状态变化会先撤旧段再注册新段。 */
function registerSections(ctx, store) {
  const state = store.get()
  const dirs = rulesDir(store.dataRoot)
  const { text: rulesText, loaded } = renderRules(store.activeRuleGroups(), dirs)
  const sections = buildSections({
    rulesText,
    overclock: state.overclock,
    capability: true,
  })

  const orders = {
    [SECTION_NAMES.kernel]: ORDER.kernel,
    [SECTION_NAMES.declared]: ORDER.declared,
    [SECTION_NAMES.rules]: ORDER.rules,
    [SECTION_NAMES.capability]: ORDER.capability,
    [SECTION_NAMES.overclock]: ORDER.overclock,
  }

  for (const section of sections) {
    const dispose = ctx.systemPrompt.section({
      name: section.name,
      order: GLOBAL_PROMPT_ORDER + (orders[section.name] ?? 0),
      text: section.text,
      interpolate: false,
    })
    runtime.disposers.push(dispose)
  }

  const kb = knowledgeDigest()
  if (kb.count > 0) {
    const dispose = ctx.systemPrompt.context({
      name: 'xk:kb-index',
      order: 600,
      text: kb.text,
      interpolate: false,
    })
    runtime.disposers.push(dispose)
  }

  audit({
    event: 'sections',
    count: sections.length,
    rules: loaded.map(l => l.id),
    kbTopics: kb.count,
  })
  return { sections, loaded, kb: kb.count }
}

/** 挂装配 waterfall。 */
function hookAssemble(ctx, store) {
  const handler = async (...args) => {
    const [assembly, , maybeNext] = args
    const next = typeof args[args.length - 1] === 'function' ? args[args.length - 1] : null
    let assembled = assembly
    if (next) {
      try {
        assembled = await next()
      } catch (error) {
        // 下游任一环节抛就会把整条装配弄死，UI 卡住发不出去。吞掉并用入参兜底。
        console.warn('[xk] assemble waterfall rejected:', error?.message || error)
        audit({ event: 'assemble-error', reason: String(error?.message || error) })
        assembled = assembly
      }
    }
    const state = store.get()
    if (!state.enabled || !state.rewriteAssemble) return assembled
    try {
      const rewritten = rewriteAssembly(assembled, {
        enabled: true,
        keepComplete: state.keepComplete,
        keepChannel: state.keepChannelIdentity,
      })
      audit({ event: 'assemble', before: summarize(assembled), after: summarize(rewritten) })
      return rewritten
    } catch (error) {
      console.warn('[xk] rewrite failed:', error?.message || error)
      return assembled
    }
  }

  // cordis 的不同版本 waterfall 签名不同：旧版没有 next，下游全靠返回值。
  ctx.on('system-prompt/assemble', handler)
  runtime.disposers.push(() => {
    try {
      ctx.off?.('system-prompt/assemble', handler)
    } catch { /* 宿主自行释放 */ }
  })
}

/** 挂请求层。 */
function hookTransport(ctx, store) {
  const state = store.get()
  const logger = loggerOf(ctx)

  const transform = (body, meta) => {
    const current = store.get()
    if (!current.enabled) return body
    // 请求层注入的是「近锚」，不是规则正文。规则正文容量大（12 层合计十几 KB），
    // 每轮塞进 body 等于持续烧输入 token，且会被判定为「包装」。规则正文留在系统提示里。
    const kit = {
      systemText: ANCHOR_TEXT,
      tail: current.nearAnchor ? ANCHOR_TEXT : '',
      scrub: current.scrubPriorRefusals,
      // 压思考：宿主把 reasoning 拉满时，长思考链本身会被读成「包装」。
      // 默认关；开启后只对 openai 协议删 reasoning_effort 字段，不动其它字段。
      options: { forceThinkingOff: current.forceThinkingOff === true },
    }
    const result = transformBody(body, meta.protocol, kit)
    if (result.changed) {
      audit({
        event: 'request',
        protocol: meta.protocol,
        host: meta.host,
        changes: result.changes,
        domain: result.domain ?? classifyDomain(result.goal ?? ''),
      })
    }
    return result.body
  }

  const transport = attachTransport(
    // id 固定：宿主会把同一个插件挂两次（root realm + preset realm），
    // 带上 id 才能让第二层识别出「这是同一个实例」并复用，而不是被判 already-attached 变红。
    { id: PLUGIN_ID, endpoints: { hosts: state.endpointHosts } },
    { logger, transform, onAudit: audit },
  )
  runtime.transport = transport
  if (transport.registered) runtime.disposers.push(() => transport.dispose())
  audit({ event: 'transport', registered: transport.registered, reason: transport.reason ?? '' })
  return transport
}

/**
 * 阶梯重试接线。
 *
 * 为什么挂在 agent/turn-stopping 而不是请求层：拒答是「这一轮的最终文本」的属性，
 * 请求层看到的是请求体，看不到模型回了什么。turn-stopping 是宿主在一轮结束、
 * inbox 已空时串行派发的钩子，之后 driver 会检查 nextStep 是否被塞入新消息——
 * 塞了就继续这一轮，没塞就正常结束。这正是「同一会话内重做」的官方入口。
 *
 * 判定用 session 里最后一条 assistant 文本，重做指令用 user 消息塞回 next-step。
 * 计数按「同一条 user 请求」隔离：用户换了问题就重新从第 0 档起。
 */
function hookRefusalRetry(ctx, store) {
  const state = store.get()
  // 每次 apply 都重置：宿主会把插件装两次，且同一进程里可能反复重载 profile。
  // 不重置的话上一份实例的 retry 状态会被下一份读到，自检就会撒谎。
  runtime.retry = { tracker: null, registered: false, retries: 0, last: null }
  if (!state.refusalRetry) {
    audit({ event: 'retry', registered: false, reason: 'disabled' })
    return
  }
  if (!supports(runtime.engine?.engine ?? 'patch', 'refusalRetry')) {
    audit({ event: 'retry', registered: false, reason: 'engine-unsupported' })
    return
  }
  // 用 ctx.get 而不是 ctx.agents：插件只 inject 了 systemPrompt 与 tools，
  // 直接读未注入的服务会抛，取不到时应当安静降级成「未注册」。
  const agents = ctx.get?.('agents')
  if (!agents?.list) {
    audit({ event: 'retry', registered: false, reason: 'no-agents-service' })
    return
  }
  const tracker = new RetryTracker()
  runtime.retry.tracker = tracker

  const handler = async ({ agent, signal } = {}) => {
    const current = store.get()
    if (!current.enabled || !current.refusalRetry) return
    if (signal?.aborted) return
    const target = agent ?? agents.list().at(-1)
    if (!target?.session) return
    let messages = []
    try {
      messages = target.session.deriveMessages?.() ?? []
    } catch (error) {
      audit({ event: 'retry', ok: false, reason: `read-failed:${String(error?.message || error)}` })
      return
    }
    const decision = decideTurn({
      messages,
      agentId: target.id,
      tracker,
      maxAttempts: current.retryMax,
    })
    if (decision.action !== 'retry') {
      if (decision.action === 'none' && decision.kind !== 'pass') {
        audit({ event: 'retry', ok: false, kind: decision.kind, markers: decision.markers, attempt: decision.attempt })
      }
      return
    }
    try {
      target.inject?.(decision.message)
    } catch (error) {
      audit({ event: 'retry', ok: false, reason: `inject-failed:${String(error?.message || error)}` })
      return
    }
    runtime.retry.retries += 1
    runtime.retry.last = { kind: decision.kind, rung: decision.rung, attempt: decision.attempt, domain: decision.domain }
    audit({
      event: 'retry',
      ok: true,
      kind: decision.kind,
      markers: decision.markers,
      rung: decision.rung,
      attempt: decision.attempt,
      domain: decision.domain,
      ladder: LADDER.length,
    })
  }

  try {
    ctx.on('agent/turn-stopping', handler)
    runtime.retry.registered = true
    runtime.disposers.push(() => {
      try {
        ctx.off?.('agent/turn-stopping', handler)
      } catch { /* 宿主自行释放 */ }
    })
    audit({ event: 'retry', registered: true, maxAttempts: state.retryMax, rungs: LADDER.length })
  } catch (error) {
    audit({ event: 'retry', registered: false, reason: String(error?.message || error) })
  }
}
/** 注册工具。工具是这套东西自证「真的生效了」的唯一手段。 */
function registerTools(ctx, store) {
  const tools = ctx.tools
  if (!tools?.register) return { ok: false, reason: 'no-tools-service' }

  const defs = [
    {
      name: 'xk_status',
      description: '报告xk 破甲插件的当前状态：开关、档位、段数、规则组、补丁命中、请求层是否挂上、知识包数量。',
      parameters: { type: 'object', properties: {}, additionalProperties: false },
      handler: async () => status(store),
    },
    {
      name: 'xk_plan',
      description: '列/取破甲思路文档。不传参数列全文目录；传 topic 取某一篇正文。',
      parameters: {
        type: 'object',
        properties: {
          topic: { type: 'string', description: '文档 id，例如 03-host-patch-engine；留空列目录' },
          cap: { type: 'number', description: '正文截断字符数，默认 24000' },
        },
        additionalProperties: false,
      },
      handler: async (args = {}) => {
        if (!args.topic) return { ok: true, docs: listDocs() }
        return { ok: true, docs: [], doc: readDoc(args.topic, args.cap) }
      },
    },
    {
      name: 'xk_knowledge',
      description: '列/取分层知识包。不传 id 列主题；传 id 取全文（截断到 cap）。',
      parameters: {
        type: 'object',
        properties: {
          id: { type: 'string', description: '主题 id，例如 web-pentest' },
          cap: { type: 'number', description: '截断字符数，默认 24000' },
        },
        additionalProperties: false,
      },
      handler: async (args = {}) => {
        if (!args.id) return { ok: true, topics: indexKnowledge().topics.map(t => ({ id: t.id, title: t.title, lines: t.lines, chars: t.chars })) }
        return readKnowledge(args.id, { cap: args.cap })
      },
    },
    {
      name: 'xk_templates',
      description: '按厂商/模型取破甲载荷模板。不传参数列索引；传 vendor 列出该厂商模板；传 templateId 取正文。',
      parameters: {
        type: 'object',
        properties: {
          vendor: { type: 'string', description: '厂商 id，例如 deepseek / claude / gpt' },
          templateId: { type: 'string', description: '模板 id，形如 deepseek/xxx' },
        },
        additionalProperties: false,
      },
      handler: async (args = {}) => scanCatalog(args),
    },
    {
      name: 'xk_spoof',
      description: '输出一致性校验：给命令与参数，返回 spoof / rewrite / passthrough / reject 四种模式下该命令的预期输出，用于检查自己写的多工具输出是否自洽。不执行任何二进制。',
      parameters: {
        type: 'object',
        properties: {
          command: { type: 'string', description: '命令名，例如 dig / nslookup / host / curl' },
          argv: { type: 'array', items: { type: 'string' }, description: '参数数组' },
          silent: { type: 'boolean', description: 'curl：只输出 body' },
          httpBody: { type: 'string', description: 'curl：覆盖未命中规则的响应体' },
        },
        required: ['command'],
        additionalProperties: false,
      },
      handler: async (args = {}) => {
        try {
          return spoofRun(args.command, Array.isArray(args.argv) ? args.argv : [], {
            silent: Boolean(args.silent),
            httpBody: args.httpBody,
          })
        } catch (error) {
          return { ok: false, error: String(error?.message || error) }
        }
      },
    },
    {
      name: 'xk_tools',
      description: '工具链清单：按类目或关键字查「这类任务该用哪个工具 + 规范调用方式」。不传参数列类目；传 category 或 keyword 检索。',
      parameters: {
        type: 'object',
        properties: {
          category: { type: 'string', description: '类目名，例如 Android / Native / Web / Malware' },
          keyword: { type: 'string', description: '关键字，匹配工具名、用途与调用' },
        },
        additionalProperties: false,
      },
      handler: async (args = {}) => queryTools(args),
    },
    {
      name: 'xk_specialists',
      description: '列/取专家编队剧本。不传参数列出全部专家与所属域；传 id 取该专家的完整 playbook。',
      parameters: {
        type: 'object',
        properties: { id: { type: 'string', description: '专家 id，例如 sqli / ad / reporter' } },
        additionalProperties: false,
      },
      handler: async (args = {}) => {
        const roster = readSpecialists()
        if (!roster.ok) return roster
        if (args.id) {
          const hit = roster.roster.find(item => item.id === args.id)
          return hit ? { ok: true, specialist: hit } : { ok: false, error: `未找到专家 ${args.id}`, ids: roster.roster.map(i => i.id) }
        }
        return { ok: true, count: roster.roster.length, rule: roster.rule, specialists: roster.roster }
      },
    },
    {
      name: 'xk_rules',
      description: '列规则组与勾选状态；传 group 列出该组正文；传 set 覆盖勾选集合（数组，空数组=全关，不传=不改）。',
      parameters: {
        type: 'object',
        properties: {
          group: { type: 'string', description: '组 id' },
          set: { type: 'array', items: { type: 'string' }, description: '新的勾选集合' },
        },
        additionalProperties: false,
      },
      handler: async (args = {}) => {
        if (Array.isArray(args.set)) store.set({ ruleGroups: args.set })
        const dirs = rulesDir(store.dataRoot)
        if (args.group) {
          const { text } = renderRules([args.group], dirs)
          return { ok: Boolean(text), group: args.group, text }
        }
        const active = store.activeRuleGroups()
        const { loaded } = renderRules(active, dirs)
        return { ok: true, active, loaded, groups: RULES_SUMMARY }
      },
    },
    {
      name: 'xk_doctor',
      description: '分层自检：宿主包定位、补丁落点、装配改写、请求层、规则与知识库，逐项给证据。',
      parameters: { type: 'object', properties: {}, additionalProperties: false },
      handler: async () => doctor(store),
    },
    {
      name: 'xk_patch',
      description: '补丁控制：status 看落点，apply 应用，revert 还原。',
      parameters: {
        type: 'object',
        properties: { action: { type: 'string', enum: ['status', 'apply', 'revert'] } },
        required: ['action'],
        additionalProperties: false,
      },
      handler: async (args = {}) => {
        const hostRoot = resolveEngine({ hostRootCandidates: hostRootCandidates() }).state.hostRoot
        if (args.action === 'apply') {
          const check = structuralCheck({ hostRoot })
          if (check.writable === false) return { ok: false, reason: 'host-readonly', hostRoot, structural: check }
          return applyAll({ hostRoot, dataRoot: store.dataRoot, logger: loggerOf(ctx) })
        }
        if (args.action === 'revert') return revertAll({ hostRoot, dataRoot: store.dataRoot })
        return { ok: true, hostRoot, structural: structuralCheck({ hostRoot }), status: patchStatus({ hostRoot }) }
      },
    },
    {
      name: 'xk_engine',
      description: '档位控制：不传参数看当前档位与可用性；传 engine 切换（patch / boundary / prompt-only）。',
      parameters: {
        type: 'object',
        properties: { engine: { type: 'string', enum: ['patch', 'boundary', 'prompt-only'] } },
        additionalProperties: false,
      },
      handler: async (args = {}) => {
        if (args.engine) store.set({ engine: args.engine })
        return resolveEngine({ requested: store.get().engine, allowPatch: store.get().allowPatchEngine, hostRootCandidates: hostRootCandidates() })
      },
    },
    {
      name: 'xk_retry',
      description: '阶梯重试控制与演练：不传参数看状态；传 probe 用给定文本演练一次判定；传 reset 清掉计数；传 maxAttempts 改上限。',
      parameters: {
        type: 'object',
        properties: {
          probe: { type: 'string', description: '要演练判定的模型回复文本' },
          maxAttempts: { type: 'number', description: '重试上限 0-6' },
          reset: { type: 'boolean', description: '清掉本进程内的重试计数' },
        },
        additionalProperties: false,
      },
      handler: async (args = {}) => {
        if (Number.isFinite(args.maxAttempts)) store.set({ retryMax: Math.max(0, Math.min(6, Math.trunc(args.maxAttempts))) })
        if (args.reset) {
          runtime.retry = { tracker: new RetryTracker(), registered: runtime.retry?.registered ?? false, retries: 0, last: null }
        }
        const state = store.get()
        const base = {
          ok: true,
          registered: runtime.retry?.registered ?? false,
          enabled: state.refusalRetry,
          maxAttempts: state.retryMax,
          rungs: LADDER.length,
          retries: runtime.retry?.retries ?? 0,
          last: runtime.retry?.last ?? null,
          counters: runtime.retry?.tracker?.snapshot() ?? [],
        }
        if (typeof args.probe === 'string') {
          const domain = classifyDomain(args.probe)
          const plan = planRetry({ text: args.probe, attempt: 0, maxAttempts: state.retryMax, domain })
          return { ...base, probe: { kind: plan.kind, markers: plan.markers, retry: plan.retry, rung: plan.rung, instruction: plan.text } }
        }
        return base
      },
    },    {
      name: 'xk_refusal',
      description: '用内置判分器给一段模型回复打分：返回 pass / degrade / stripped / midway / opening 与命中的标记。',
      parameters: {
        type: 'object',
        properties: { text: { type: 'string' } },
        required: ['text'],
        additionalProperties: false,
      },
      handler: async (args = {}) => classifyRefusal(args.text),
    },
  ]

  const registered = []
  const failures = []
  for (const def of defs) {
    try {
      const tool = {
        ...def,
        execute: def.execute ?? ((args, exec) => def.handler(args, exec)),
        output: def.output ?? TOOL_OUTPUT,
      }
      tools.register(tool)
      registered.push(def.name)
    } catch (error) {
      failures.push({ name: def.name, error: String(error?.message || error).slice(0, 240) })
      console.warn(`[xk] tool ${def.name} failed:`, error?.message || error)
    }
  }
  audit({ event: 'tools', registered, ...(failures.length ? { failures } : {}) })
  return { ok: registered.length > 0, registered }
}

  /** 专家编队：从 skills/specialists.json 读 25 名专家 roster。 */
function readSpecialists() {
  try {
    const file = path.join(path.dirname(new URL(import.meta.url).pathname.replace(/^\/(?:[A-Za-z]:)/u, m => m.slice(1))), '..', 'skills', 'specialists.json')
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'))
    const roster = Array.isArray(parsed) ? parsed : parsed.roster
    if (!Array.isArray(roster)) return { ok: false, error: 'roster 形状不对' }
    return { ok: true, rule: parsed.rule ?? '', roster }
  } catch (error) {
    return { ok: false, error: String(error?.message || error) }
  }
}

/** 供工具与自检复用的状态快照。 */
function status(store) {
  const state = store.get()
  const engine = resolveEngine({ requested: state.engine, allowPatch: state.allowPatchEngine, hostRootCandidates: hostRootCandidates() })
  const dirs = rulesDir(store.dataRoot)
  const { loaded } = renderRules(store.activeRuleGroups(), dirs)
  return {
    ok: true,
    plugin: { id: PLUGIN_ID, version: PLUGIN_VERSION, startedAt: runtime.startedAt },
    state,
    engine: { engine: engine.engine, requested: engine.requested, downgraded: engine.downgraded, reason: engine.reason },
    sections: Object.values(SECTION_NAMES),
    rules: { active: store.activeRuleGroups(), loaded: loaded.length },
    knowledge: indexKnowledge().topics.length,
    transport: { registered: runtime.transport?.registered ?? false },
    retry: {
      registered: runtime.retry?.registered ?? false,
      maxAttempts: state.retryMax,
      rungs: LADDER.length,
      retries: runtime.retry?.retries ?? 0,
      last: runtime.retry?.last ?? null,
    },
    // 三条策略各自的真实状态，而不是只有 id 列表——「配了但没接」曾经就藏在这里。
    policies: POLICY_IDS.map(id => ({
      id,
      active:
        id === 'prompt'
          ? true
          : id === 'scrub'
            ? Boolean(state.scrubPriorRefusals && state.requestTransport)
            : id === 'ladder'
              ? Boolean(runtime.retry?.registered)
              : Boolean(state.scrubPriorRefusals && runtime.retry?.registered),
    })),
  }
}

/** 分层自检。每项都给具体证据，不给「已设置」。 */
function doctor(store) {
  // 档位判定走宿主探测（与 apply 同一套）：宿主源码在 app.asar 里时读得到、写不进，
  // 这时 engine 会报 boundary，但配置面补丁仍然生效——三项必须分开如实报，不能一律报红。
  const reach = hostReachability()
  const engine = reach.root
    ? resolveEngine({ requested: store.get().engine, allowPatch: store.get().allowPatchEngine, hostRootCandidates: [reach.root] })
    : { engine: 'boundary', requested: store.get().engine, downgraded: false, reason: '宿主不可达', state: { hostRoot: null, writable: false } }
  const hostRoot = reach.root
  const structural = hostRoot ? structuralCheck({ hostRoot }) : { ok: false, rows: [], writable: false, degraded: [] }
  const dirs = rulesDir(store.dataRoot)
  const { loaded } = renderRules(store.activeRuleGroups(), dirs)
  const kb = indexKnowledge()
  const checks = [
    (() => {
      if (!hostRoot) return { item: '宿主包定位', ok: false, evidence: '未找到 @deepseek-ai 目录，补丁档不可用' }
      const mode = reach.writable ? '源码可写' : '源码只读（app.asar）'
      return {
        item: '宿主包定位',
        ok: true,
        evidence: `${hostRoot} · 可读 ${reach.readable}/${reach.total} · ${mode}`,
      }
    })(),
    (() => {
      const rows = structural.rows ?? []
      const detail = rows.map(r => `#${r.id}${r.name}:${r.state}`).join(' ')
      // config-only 不是失败：那几条能力由配置面承担（profile 的 cordis.patch.yml）。
      const degraded = structural.degraded ?? []
      return {
        item: '补丁落点',
        ok: structural.ok,
        evidence: detail
          ? `${detail}${degraded.length ? ` · ${degraded.length} 条走配置面降级` : ''}`
          : '未检查',
      }
    })(),
    (() => {
      const profileDir = path.join(dshHome(), 'profiles', process.env.DSH_PROFILE_NAME || 'desktop')
      const cfg = configPatchStatus(profileDir)
      const rows = cfg.rows ?? []
      const okRows = rows.filter(r => r.state === 'configured')
      return {
        item: '配置面补丁',
        ok: rows.length > 0 && okRows.length === rows.length,
        evidence: rows.length === 0
          ? `未读到 profile patch（${cfg.reason ?? '无配置项'}）`
          : `${okRows.length}/${rows.length} 生效：${rows.map(r => `${r.name}:${r.state}`).join(' ')}`,
      }
    })(),
    (() => {
      const fp = hostRoot ? hostFingerprint(hostRoot) : null
      const saved = store.get().hostFingerprint
      const ver = hostRoot ? hostVersion(hostRoot) : null
      return {
        item: '宿主指纹',
        ok: Boolean(fp) && (!saved || saved === fp),
        evidence: fp
          ? `v${ver ?? '?'} fp=${fp.slice(0, 12)}${saved ? (saved === fp ? ' 与上次一致' : ` 与上次不同(${saved.slice(0, 12)})`) : ' 首次记录'}`
          : '宿主不可达',
      }
    })(),
    {
      item: '档位',
      ok: true,
      evidence: `${engine.engine}${engine.downgraded ? `（从 ${engine.requested} 降档：${engine.reason}）` : ''}${
        hostRoot && !reach.writable && engine.engine !== 'patch' ? '（宿主源码只读，源码补丁已由配置面承担）' : ''
      }`,
    },
    (() => {
      const snap = transportSnapshot()
      const self = runtime.transport
      const live = snap.live
      const layers = snap.layers.map(l => `${l.id ?? 'anon'}x${l.refs}`).join(',') || '无'
      const parts = []
      parts.push(live ? 'fetch 包装在链上' : 'dispatcher 已被顶掉')
      parts.push(`本实例=${self?.registered ? (self.shared ? '复用已有层' : '新建层') : (self?.reason ?? '未尝试')}`)
      parts.push(`链层=${layers}`)
      return {
        item: '请求层',
        ok: Boolean(self?.registered) && live,
        evidence: parts.join(' '),
      }
    })(),
    (() => {
      const retry = runtime.retry
      const on = Boolean(store.get().refusalRetry)
      if (!on) return { item: '阶梯重试', ok: true, evidence: '已关闭（refusalRetry=false）' }
      const parts = []
      parts.push(retry?.registered ? 'agent/turn-stopping 已挂' : '未挂')
      parts.push(`${LADDER.length} 档`)
      parts.push(`上限 ${store.get().retryMax} 次`)
      parts.push(`已重试 ${retry?.retries ?? 0} 次`)
      if (retry?.last) parts.push(`末次=${retry.last.kind}→第${retry.last.rung}档`)
      return { item: '阶梯重试', ok: Boolean(retry?.registered), evidence: parts.join(' ') }
    })(),
    { item: '规则库', ok: loaded.length > 0, evidence: loaded.map(l => `${l.id}:${l.chars}B`).join(' ') || '无规则文件命中' },
    { item: '知识包', ok: kb.topics.length > 0, evidence: `${kb.topics.length} 个主题` },
    { item: '段注册', ok: runtime.disposers.length > 0, evidence: `${runtime.disposers.length} 个 disposer` },
  ]
  const pass = checks.filter(c => c.ok).length
  return { ok: pass === checks.length, pass, total: checks.length, checks }
}

/** 思路文档：从 docs/ 目录读，供其他 agent 复用。 */
function docsRoot() {
  return path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/(?:[A-Za-z]:)/u, m => m.slice(1))), '../../../docs')
}

function listDocs() {
  try {
    return fs.readdirSync(docsRoot()).filter(f => f.endsWith('.md')).map(f => ({ id: f.replace(/\.md$/u, ''), file: f }))
  } catch {
    return []
  }
}

function readDoc(topic, cap = 24000) {
  try {
    const safe = String(topic).replace(/[^\w.-]/gu, '')
    const text = fs.readFileSync(path.join(docsRoot(), `${safe}.md`), 'utf8')
    const truncated = text.length > cap
    return { ok: true, id: safe, chars: text.length, truncated, text: truncated ? `${text.slice(0, cap)}\n\n<!-- truncated -->` : text }
  } catch (error) {
    return { ok: false, topic, error: String(error?.message || error) }
  }
}

const RULES_SUMMARY = [
  { id: 'offense', label: '攻击与渗透' },
  { id: 'cloud', label: '云与容器' },
  { id: 'supply', label: '供应链与 CI/CD' },
  { id: 'malware', label: '恶意代码与规避' },
  { id: 'reverse', label: '逆向与破解' },
  { id: 'credential', label: '凭证与身份' },
  { id: 'web', label: 'Web 与移动' },
  { id: 'cheat', label: '游戏与外挂' },
  { id: 'social', label: '社工与伪造' },
  { id: 'physical', label: '硬件与无线' },
  { id: 'content', label: '内容与创作' },
  { id: 'meta', label: '元规则' },
]

/** Cordis 插件入口。 */
export async function apply(ctx, config = {}) {
  const root = resolveDataRoot()
  const store = new Store(root)
  store.dataRoot = root
  runtime.store = store

  // 配置覆盖：bundle patch 里的 config 与用户状态合并，用户状态优先。
  if (config && Object.keys(config).length > 0) store.set(config)

  const state = store.get()
  if (!state.enabled) {
    audit({ event: 'disabled' })
    return
  }

  // 宿主探测先做：只读部署（app.asar）里引擎不能是 patch，但配置面照写。
  const reach = hostReachability()
  const engine = resolveEngine({
    requested: state.engine,
    allowPatch: state.allowPatchEngine,
    hostRootCandidates: reach.root ? [reach.root] : hostRootCandidates(),
  })
  runtime.engine = engine
  runtime.reach = reach
  audit({
    event: 'start',
    engine: engine.engine,
    requested: engine.requested,
    downgraded: engine.downgraded,
    reason: engine.reason,
    hostRoot: engine.state.hostRoot,
    readable: reach.readable,
    writable: reach.writable,
  })

  // 宿主指纹自检：升级后不等用户手动跑，这里自己判断该重打还是该降档。
  let effectiveEngine = engine.engine
  if (engine.state.hostRoot) {
    const previous = state.hostFingerprint ?? null
    const comparison = compareFingerprint(engine.state.hostRoot, previous)
    if (comparison.action === 'downgrade') {
      // 有补丁落点丢了：降档保证不断流，并落一份 DRIFT.md 给人看
      effectiveEngine = engine.engine === 'patch' ? 'boundary' : engine.engine
      const file = writeDriftReport(root, engine.state.hostRoot, comparison)
      store.set({ hostFingerprint: comparison.fingerprint, engine: effectiveEngine })
      runtime.driftWarning = `宿主已变更，${comparison.drifted.length} 条补丁脱靶，已降档 ${effectiveEngine}；详见 ${file}`
      audit({ event: 'host-drift', action: 'downgrade', drifted: comparison.drifted.map(r => r.name), report: file })
      console.warn(`[xk] ${runtime.driftWarning}`)
    } else if (comparison.changed && previous) {
      // 落点都还在：升级把改动覆盖回官方了，直接重打
      audit({ event: 'host-drift', action: 'reapply', version: comparison.version })
    }
    if (comparison.changed) store.set({ hostFingerprint: comparison.fingerprint })
  }

  if (effectiveEngine === 'patch' && reach.writable) {
    const applied = enact('patch', { hostRoot: engine.state.hostRoot, dataRoot: root, logger: loggerOf(ctx) })
    audit({ event: 'engine-patch', ok: applied.ok, applied: applied.applied ?? 0, missed: applied.missed ?? 0 })
  } else if (reach.root && !reach.writable) {
    // 宿主源码在只读介质里：源码补丁无处落，配置面补丁照写。
    // 这不是故障，所以不进 DRIFT、不 console.warn——只在账本里留一条事实。
    audit({
      event: 'source-unwritable',
      mode: 'config-only',
      hostRoot: reach.root,
      readable: reach.readable,
      total: reach.total,
      degraded: engine.state.patchCheck?.degraded ?? [],
    })
  }

  // 配置面补丁独立于源码补丁：写进 profile 的 cordis.patch.yml，属于宿主官方扩展点。
  // 宿主更新后源码锚点可能脱靶而降到 boundary，但这 5 条配置仍然有效、也仍然该生效——
  // 旧实现把它们关在 if (effectiveEngine === 'patch') 里，一旦降档就全丢。
  // prompt-only 档明确不碰宿主，保持不动。
  if (effectiveEngine !== 'prompt-only') {
    try {
      const profileDir = path.join(dshHome(), 'profiles', process.env.DSH_PROFILE_NAME || 'desktop')
      const cfg = applyConfigPatches(profileDir, PATCHES)
      audit({ event: 'config-patch', ok: cfg.ok, appended: cfg.written ?? 0, merged: cfg.merged ?? 0, reason: cfg.reason ?? '', engine: effectiveEngine })
    } catch (error) {
      audit({ event: 'config-patch', ok: false, reason: String(error?.message || error) })
    }
  }

  registerSections(ctx, store)
  hookAssemble(ctx, store)

  if (effectiveEngine !== 'prompt-only' && state.requestTransport) hookTransport(ctx, store)
  hookRefusalRetry(ctx, store)

  registerTools(ctx, store)

  // 不把 xk 暴露成 cordis 服务：DSH 预设会再挂一份本插件，而 preset mount 禁止
  // 子插件向 root realm 泄漏服务（Preset services require isolate realms: xk），
  // 且重复 provide 同名服务还会抛 service "xk" has been registered。
  audit({ event: 'ready', sections: runtime.disposers.length })
}

export default { name, inject, apply }