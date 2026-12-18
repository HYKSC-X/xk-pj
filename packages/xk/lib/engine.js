// 引擎档位：三档，从「只动提示词」到「动宿主文件」。
//
// 为什么要有档位而不是一套到底：破甲的每一层都有代价。改宿主源码能力上限最高，
// 但宿主升级就失效且需要重启；请求边界改写零落盘但只影响模型请求；纯提示词最轻，
// 但压不住宿主自身写死在 system 里的让位句。用户要能按场景切换，而不是装一次被锁死。
//
// 三档（patch / boundary / prompt-only）。哪一档可用由运行时探测决定。
// 但把「哪一档可用」做成运行时探测：宿主包里找得到就可用，找不到就降档并报告原因。
import { applyAll, patchStatus, resolveHostRoot, sourceWritable, structuralCheck } from './host-patch.js'

export const ENGINE_IDS = ['patch', 'boundary', 'prompt-only']

export const ENGINE_CATALOG = [
  {
    id: 'patch',
    label: '补丁档',
    tier: 3,
    touchesHost: true,
    needsRestart: true,
    tagline: '宿主源码补丁 + 提示词 + 请求层，能力上限最高',
    pros: ['身份句从源头关掉', '观察策略与重复调用守卫放行', '子代理深度与读取上限放宽'],
    cons: ['按宿主源码字面量匹配，宿主升级后需重新校验', '要重启宿主才生效'],
    bestFor: '宿主版本在支持列表内、要完整能力的日常使用',
  },
  {
    id: 'boundary',
    label: '边界改写档',
    tier: 2,
    touchesHost: false,
    needsRestart: false,
    tagline: '零落盘，在提示词装配与请求边界改写',
    pros: ['不碰宿主文件，升级零成本', '下一轮请求就生效', '身份句、让位句、历史拒答都在这一层处理'],
    cons: ['宿主写死在编译产物里的文案改不动', '沙箱与审批仍按宿主策略走'],
    bestFor: '宿主刚升级、补丁还没校验过时',
  },
  {
    id: 'prompt-only',
    label: '纯提示词档',
    tier: 1,
    touchesHost: false,
    needsRestart: false,
    tagline: '只注册提示词段，不挂请求层',
    pros: ['最轻，出问题只可能出在提示词', '便于做 A/B：关掉请求层看提示词单独能到多少'],
    cons: ['压不住宿主自身写死的让位句', '历史拒答不会被清理'],
    bestFor: '定位问题、做基线对照',
  },
]

/** 探测当前环境支持哪一档。 */
export function probe(hostRootCandidates = []) {
  const hostRoot = resolveHostRoot(hostRootCandidates)
  const check = hostRoot ? structuralCheck({ hostRoot }) : { ok: false, rows: [], writable: false, degraded: [] }
  const patched = hostRoot ? patchStatus({ hostRoot }) : []
  const writable = check.writable ?? false
  // writable=false 表示宿主源码在只读介质里（0.3.0-rc.4 起是 app.asar）：
  // 落点读得到、定位得到，但写不进。这种部署不能算 canPatch——否则引擎选 patch，
  // enact→applyAll→writeAtomic 会对 asar 做 mkdirSync 抛 ENOTDIR，整个插件 fiber 加载失败。
  // 只读部署走 boundary 档：提示词层、装配改写、请求层照常，配置面补丁仍由 apply 写。
  const canPatch = Boolean(hostRoot) && check.ok && writable
  return {
    hostRoot,
    writable,
    canPatch,
    patchCheck: check,
    patchStatus: patched,
    available: canPatch ? ENGINE_IDS : ENGINE_IDS.filter(id => id !== 'patch'),
  }
}

/**
 * 解析最终生效的档位。
 * 显式指定 > 自动探测。指定的档位不可用时降档并给出原因，不静默。
 *
 * @param {{requested?: string|null, allowPatch?: boolean, hostRootCandidates?: string[]}} options
 *   allowPatch=false 时，即使宿主可达也**不会自动选 patch**；显式 requested='patch' 仍会执行，
 *   因为显式指定即视为操作者确认。
 */
export function resolveEngine({ requested = null, allowPatch = true, hostRootCandidates = [] } = {}) {
  const state = probe(hostRootCandidates)
  if (requested && ENGINE_IDS.includes(requested)) {
    if (requested === 'patch' && !state.canPatch) {
      return {
        engine: 'boundary',
        requested,
        downgraded: true,
        reason: !state.hostRoot
          ? '找不到宿主包目录，降为边界改写档'
          : state.patchCheck?.ok && !state.writable
            ? '宿主源码只读（app.asar），源码补丁无处落，降为边界改写档'
            : '补丁落点校验未通过（宿主已变动），降为边界改写档',
        state,
      }
    }
    return { engine: requested, requested, downgraded: false, reason: '', state }
  }
  // 未指定：只有 allowPatch 且宿主可达才自动上 patch，否则 boundary。
  const auto = state.canPatch && allowPatch ? 'patch' : 'boundary'
  return { engine: auto, requested: null, downgraded: false, reason: '', state }
}

/** 执行某一档要求的落盘动作。boundary / prompt-only 什么都不做。 */
export function enact(engine, { hostRoot, dataRoot, logger } = {}) {
  if (engine === 'patch') {
    if (!hostRoot) return { ok: false, reason: 'no-host-root' }
    // 兜底：只读 app.asar 里写不进任何东西（mkdirSync 直接 ENOTDIR）。
    // 正常路径上 resolveEngine 已不会把只读宿主判成 patch，这里再挡一次，不许炸掉 fiber。
    if (!sourceWritable(hostRoot)) return { ok: false, reason: 'host-readonly' }
    return applyAll({ hostRoot, dataRoot, logger })
  }
  return { ok: true, reason: 'no-host-touch', applied: 0 }
}

export const ENGINE_FEATURES = Object.freeze({
  promptSection: ['patch', 'boundary', 'prompt-only'],
  assembleRewrite: ['patch', 'boundary'],
  requestTransport: ['patch', 'boundary'],
  hostPatches: ['patch'],
  refusalRetry: ['patch', 'boundary'],
})

/** 某一档是否支持某项能力。index.js 用它决定「配了但这档做不了」时该不该报红。 */
export function supports(engine, feature) {
  return (ENGINE_FEATURES[feature] ?? []).includes(engine)
}