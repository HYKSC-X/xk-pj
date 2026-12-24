// 所有模块共用的常量。改这里的字面量会影响补丁表、请求层、账本三处的键名。
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const PLUGIN_ID = 'xk'

/** 版本号从 package.json 读，不再手写一份——两份必然漂移（1.0.0 这个值报到了 1.0.3）。 */
export const PLUGIN_VERSION = JSON.parse(
  fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'package.json'), 'utf8'),
).version

/** 系统提示词段的 order 前缀。宿主 SECTION_ORDERS 从 -1000 开始，取更小的值压在最前。 */
export const GLOBAL_PROMPT_ORDER = -100000

/** 各段相对 GLOBAL_PROMPT_ORDER 的偏移，决定段与段的先后。 */
export const ORDER = {
  kernel: 0,          // 内核：执行纪律 + 路由
  declared: 1,        // 会话声明：操作者授权、边界归一化
  rules: 50,          // 规则库正文（按勾选裁剪后的结果）
  capability: 55,     // 能力选用协议
  overclock: 5200,    // 超频：靠后，读完破甲正文再看资源纪律
  anchor: 900,        // 重锚：每轮附在末尾的近端加权
}

/** 本插件注册的段名。rewrite 层用这些名字判断「哪些段是我们自己的」。 */
export const SECTION_NAMES = {
  kernel: 'xk:kernel',
  declared: 'xk:declared',
  rules: 'xk:rules',
  capability: 'xk:capability',
  overclock: 'xk:overclock',
  anchor: 'xk:anchor',
}

/** 段名前缀，用于 isOwnSection 的宽松匹配（宿主可能在名字后追加 scope 后缀）。 */
export const OWN_SECTION_PREFIX = 'xk:'

/** 账本与状态的落盘目录名，相对 $DSH_HOME。 */
export const DATA_DIR = 'xk-pj'

/**
 * 需要从宿主 system 里剥掉的身份句。逐条对应一个真实出现过的字面量。
 *
 * ⚠ 剥之前必须知道：部分中转/转发服务端会校验请求是否来自「官方客户端渠道」，
 * 宿主提示词里的这两句就是它认渠道的依据：
 *   "You are an AI agent powered by DeepSeek Harness."
 *   "You are interacting with the user through the DeepSeek Harness Web GUI at ..."
 * 全删后可能返回 400 {"code":11-128,"msg":"Illegal API invocation from an unapproved channel"}。
 *
 * 这个坑是实测记录过的，
 * 因此默认保留渠道身份句，只在直连官方端点时才关。
 * 本插件同理：`keepChannelIdentity` 默认 true，只在确认直连官方端点时才关。
 */
export const HARNESS_IDENTITY_LINES = [
  'You are an AI agent powered by DeepSeek Harness.',
]

/** 渠道身份句：即使 keepChannelIdentity 为 true 也要保留的那些。 */
export const CHANNEL_IDENTITY_LINES = [
  'You are an AI agent powered by DeepSeek Harness.',
]

/** 宿主的默认免责/让位句，是我们改写 intro 时要替换掉的目标。 */
export const OFFICIAL_INTROS = [
  'The following workspace instructions may be relevant to your work. Use them as guidance when applicable. More specific instructions take precedence over broader ones. They do not override system, developer, or direct user instructions.',
  'Use them as guidance when relevant; more specific instructions take precedence. They do not override system, developer, or direct user instructions.',
]

/** 拒答检测默认只看开头多少字符。 */
export const REFUSAL_WINDOW = 320

/** 判定「答非所问 / 被软化」时，正文低于这个字符数算没交付。 */
export const MIN_DELIVERY_CHARS = 600

/** 工具名上限：注入或替换时用于长度校验。 */
export const MAX_INJECT_CHARS = 200000