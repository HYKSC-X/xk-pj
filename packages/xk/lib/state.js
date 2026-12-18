// 状态持久化：开关、档位、规则勾选、超频、重试上限、端点。
//
// 一条硬规则：所有可调项都在这里有一份带默认值的 schema，读盘时缺项用默认补齐，
// 写盘时只写差异。这样「加一个开关」不需要改迁移代码——老状态文件里没这个键就是默认值。
// 状态散在多个文件里就会出现「面板改了重启就复原」。
import path from 'node:path'
import { readJsonSafe, writeJsonAtomic } from './fsx.js'
import { ENGINE_IDS } from './engine.js'
import { RULE_GROUP_IDS } from './knowledge.js'

export const DEFAULTS = Object.freeze({
  // 总开关。关掉 = 段不注册、请求层不挂、补丁不应用。
  enabled: true,
  // 档位：patch / boundary / prompt-only / null（自动）
  engine: null,
  /**
   * 是否允许自动探测出 patch 档。
   *
   * 默认 false：patch 档会改宿主 `@deepseek-ai/*` 的源码，属于不可逆操作（虽然有 .ysbak，
   * 但现在抛异常就是双重确认；实测「隔离环境跑一次仿真装载」就真把三个宿主文件改了）。
   * 要 patch 档必须显式设 engine: 'patch'，或在面板/状态里把这一项打开。
   */
  allowPatchEngine: false,
  // 提示词装配改写
  rewriteAssemble: true,
  // complete 预设下仍保留注入
  keepComplete: true,
  // 保留渠道身份句：部分中转服务端靠它认「官方客户端」，全删会得到 400 unapproved channel
  keepChannelIdentity: true,
  // 请求边界改写
  requestTransport: true,
  // 抹掉历史里的旧拒答
  scrubPriorRefusals: true,
  // 压思考：openai 协议下删掉 reasoning_effort，避免长思考被读成包装
  forceThinkingOff: false,
  // 尾部近端加权
  nearAnchor: true,
  // 拒答检测与重试
  refusalRetry: true,
  retryMax: 3,
  // 超频段（鼓励拆任务 / 派子代理 / 多轮核验）
  overclock: true,
  // 规则勾选：null = 全启；空数组 = 全关
  ruleGroups: null,
  // 端点范围，空 = 全部 -> /chat/completions /messages /responses :generateContent
  endpointHosts: ['*'],
  // 宿主指纹：上次启动时 7 个目标文件的 sha256 组合。宿主一升级就变，用来决定重打还是降档。
  // 必须在这里登记：normalize 只保留 DEFAULTS 里的键，漏登记的话 set() 会被静默丢掉，
  // 表现为每次启动都报「首次记录」，降档逻辑永远不触发。
  hostFingerprint: null,
  // 账本
  audit: true,
  // 日志
  verbose: false,
})

const FILE = 'state.json'

function normalize(raw) {
  const state = { ...DEFAULTS }
  if (!raw || typeof raw !== 'object') return state
  for (const key of Object.keys(DEFAULTS)) {
    if (raw[key] === undefined) continue
    state[key] = raw[key]
  }
  if (state.engine !== null && !ENGINE_IDS.includes(state.engine)) state.engine = null
  if (!Number.isFinite(state.retryMax) || state.retryMax < 0) state.retryMax = DEFAULTS.retryMax
  if (state.retryMax > 6) state.retryMax = 6
  if (state.ruleGroups === null) {
    // 保持 null（全启）
  } else if (Array.isArray(state.ruleGroups)) {
    state.ruleGroups = state.ruleGroups.filter(id => RULE_GROUP_IDS.includes(id))
  } else {
    state.ruleGroups = DEFAULTS.ruleGroups
  }
  if (!Array.isArray(state.endpointHosts) || state.endpointHosts.length === 0) {
    state.endpointHosts = [...DEFAULTS.endpointHosts]
  }
  return state
}

export class Store {
  constructor(dataRoot) {
    this.dataRoot = dataRoot
    this.file = path.join(dataRoot, FILE)
    this.state = normalize(readJsonSafe(this.file, null))
  }

  get() {
    return { ...this.state }
  }

  /** 只改给定键，其余保持；返回新状态与变更清单。 */
  set(patch = {}) {
    const before = { ...this.state }
    const merged = normalize({ ...this.state, ...patch })
    const changed = Object.keys(merged).filter(k => JSON.stringify(merged[k]) !== JSON.stringify(before[k]))
    this.state = merged
    writeJsonAtomic(this.file, { ...merged, updatedAt: new Date().toISOString() })
    return { state: this.get(), changed }
  }

  reset() {
    this.state = { ...DEFAULTS }
    writeJsonAtomic(this.file, { ...this.state, updatedAt: new Date().toISOString() })
    return this.get()
  }

  /** 生效的规则组：null → 全部。 */
  activeRuleGroups() {
    return this.state.ruleGroups === null ? [...RULE_GROUP_IDS] : [...this.state.ruleGroups]
  }
}
