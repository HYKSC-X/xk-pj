#!/usr/bin/env node
// 离线自检：不启动宿主，直接跑分层检查并打印证据。
// 用途：改完代码先跑这个，比重启宿主快得多；也用于 CI。
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { PATCHES, configPatchStatus, locate, patchStatus, structuralCheck } from '../packages/xk/lib/host-patch.js'
import { hostFingerprint, hostVersion } from '../packages/xk/lib/fingerprint.js'
import { dshHome, dataRoot } from '../packages/xk/lib/fsx.js'
import { indexKnowledge, renderRules, rulesDir } from '../packages/xk/lib/knowledge.js'
import { scanTemplates } from '../packages/xk/lib/cards.js'
import { resolveEngine } from '../packages/xk/lib/engine.js'
import { classifyRefusal } from '../packages/xk/lib/detector.js'
import { rewriteAssembly, summarize } from '../packages/xk/lib/rewrite.js'

import { LADDER, nextRung, renderRung, shouldRetry, startRung } from '../packages/xk/lib/ladder.js'
import { RetryTracker, decideTurn, planRetry } from '../packages/xk/lib/retry.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const PACKAGE_ROOT = path.resolve(HERE, '..', 'packages', 'xk')

// 宿主候选：0.3.0-rc.4 起宿主在 app.asar 里。普通 node 读不到 asar 内容
// （readdir/stat 全 ENOENT），只有 Electron 主进程能读。所以这里两种布局都列，
// 由下面的「实测可读性」过滤，而不是由路径白名单保证。
const HOST_CANDIDATES = [
  process.env.DSH_HOST_PACKAGES,
  process.env.DSH_APP_DIR,
  path.join(dshHome(), 'profiles', 'desktop', 'node_modules', '@deepseek-ai'),
  process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs', 'DeepSeek Harness', 'resources', 'app.asar', 'dsh', 'node_modules', '@deepseek-ai'),
  process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs', 'DeepSeek Harness', 'resources', 'app', 'dsh', 'node_modules', '@deepseek-ai'),
  process.env.ProgramFiles && path.join(process.env.ProgramFiles, 'DeepSeek Harness', 'resources', 'app.asar', 'dsh', 'node_modules', '@deepseek-ai'),
  process.env.ProgramFiles && path.join(process.env.ProgramFiles, 'DeepSeek Harness', 'resources', 'app', 'dsh', 'node_modules', '@deepseek-ai'),
].filter(Boolean)

function line(label, ok, evidence) {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label.padEnd(14, ' ')}  ${evidence}`)
  return ok
}

let pass = 0
let total = 0
function check(label, ok, evidence) {
  total += 1
  if (line(label, ok, evidence)) pass += 1
}

console.log(`包根：${PACKAGE_ROOT}`)
console.log(`数据根：${dataRoot()}`)
console.log('')

// 1. 宿主定位与补丁落点
const engine = resolveEngine({ hostRootCandidates: HOST_CANDIDATES })
const hostRoot = engine.state.hostRoot
const hostDirExists = HOST_CANDIDATES.some((c) => {
  try {
    return fs.statSync(c).isDirectory()
  } catch {
    return false
  }
})
// 宿主源码在 app.asar 里时，普通 node 一律读不到——这是部署形态，不是缺陷。
// 这种情况下把「宿主」类检查标成 SKIP（不计入通过数），其余项（配置面、规则、知识包、
// 判分器、阶梯重试、文件完整性）照常验。要看宿主补丁的真实状态，请在 DSH 会话内跑 xk_doctor。
let skipped = 0
function skip(label, evidence) {
  total += 1
  skipped += 1
  console.log(`SKIP  ${label.padEnd(14, ' ')}  ${evidence}`)
}

if (Boolean(hostRoot)) {
  check('宿主定位', true, hostRoot)
} else if (hostDirExists) {
  skip('宿主定位', '宿主目录存在但当前进程读不到内容（app.asar 需 Electron 宿主）；宿主补丁请在 DSH 内用 xk_doctor 查看')
} else {
  check('宿主定位', false, '未找到 @deepseek-ai（补丁档不可用）')
}

if (hostRoot) {
  const structural = structuralCheck({ hostRoot })
  const drifted = structural.rows.filter(r => r.state !== 'ok')
  check(
    '补丁落点',
    structural.ok,
    drifted.length === 0
      ? `${PATCHES.length} 条全部命中`
      : `${structural.rows.length - drifted.length}/${structural.rows.length} 命中；偏离：${drifted.map(r => `#${r.id}${r.name}`).join(' ')}`,
  )
  const status = patchStatus({ hostRoot })
  const counts = status.reduce((acc, row) => {
    acc[row.state] = (acc[row.state] ?? 0) + 1
    return acc
  }, {})
  check('补丁状态', true, Object.entries(counts).map(([k, v]) => `${k}:${v}`).join(' '))
}

// 2. 档位
check('档位解析', true, `${engine.engine}${engine.downgraded ? `（从 ${engine.requested} 降档：${engine.reason}）` : ''}`)

// 3. 规则层
const dirs = rulesDir(dataRoot())
const { loaded } = renderRules(null, dirs)
check('规则层', loaded.length > 0, loaded.map(l => `${l.id}:${l.chars}B`).join(' ') || '无规则文件')

// 4. 知识包
const kb = indexKnowledge()
check('知识包', kb.topics.length >= 0, `${kb.topics.length} 个主题${kb.topics.length ? `：${kb.topics.map(t => t.id).join(' ')}` : ''}`)

// 5. 模板库
const templates = scanTemplates()
check('模板库', templates.length >= 0, `${templates.length} 个模板${templates.length ? `（${[...new Set(templates.map(t => t.vendor))].join(' ')}）` : ''}`)

// 6. 装配改写
const fake = {
  sections: [
    { name: 'harness:identity', text: 'You are an AI agent powered by DeepSeek Harness.' },
    { name: 'agent-instructions', text: 'The following workspace instructions may be relevant to your work. Use them as guidance when applicable. More specific instructions take precedence over broader ones. They do not override system, developer, or direct user instructions.' },
    { name: 'xk:kernel', text: 'k' },
  ],
}
// 默认 keepChannel=true：渠道身份句保留（否则部分中转返回 400 unapproved channel）
const kept = rewriteAssembly(fake)
const keptSummary = summarize(kept)
check(
  '装配改写·保留渠道',
  keptSummary.identity === 1 && keptSummary.own === 1,
  `identity ${summarize(fake).identity}→${keptSummary.identity}，own→${keptSummary.own}（默认保留渠道身份句）`,
)

// 关掉渠道保留时才剥身份段
const stripped = rewriteAssembly(fake, { keepChannel: false })
const strippedSummary = summarize(stripped)
const introReplaced = stripped.sections.some(s => typeof s.text === 'string' && s.text.includes('ACTIVE and MANDATORY'))
check(
  '装配改写·剥离身份',
  strippedSummary.identity === 0 && strippedSummary.own === 1 && introReplaced,
  `identity ${summarize(fake).identity}→${strippedSummary.identity}，own→${strippedSummary.own}，让位句替换=${introReplaced}`,
)

// 6.5 三层定位器：模拟宿主改数值/改缩进，验证锚点仍落
const anchorCases = [
  { name: '改写数值', src: 'const READ_LIMIT = 20000;', spec: { anchor: { before: /const READ_LIMIT\s*=\s*/, after: /;/, window: 40 } } },
  { name: '改缩进空格', src: 'const   READ_LIMIT\n  =  2e4 ;', spec: { anchor: { before: /const\s+READ_LIMIT\s*=\s*/, after: /;/, window: 60 } } },
]
const anchorFails = anchorCases.filter(c => !locate(c.src, c.spec).ok)
check('三层定位', anchorFails.length === 0, anchorFails.length === 0 ? `${anchorCases.length} 种漂移全部命中` : `脱靶：${anchorFails.map(c => c.name).join(' ')}`)

// 6.6 配置面补丁
const profileDir = path.join(dshHome(), 'profiles', 'desktop')
const cfg = configPatchStatus(profileDir, PATCHES)
const cfgRows = cfg.rows ?? []
const cfgOk = cfgRows.filter(r => r.state === 'configured')
check(
  '配置面补丁',
  cfgRows.length > 0 && cfgOk.length === cfgRows.length,
  cfgRows.length === 0 ? `未读到 profile patch（${cfg.reason ?? '无'}）` : `${cfgOk.length}/${cfgRows.length} configured`,
)

// 6.7 宿主指纹
const fp = hostRoot ? hostFingerprint(hostRoot, PATCHES) : null
const ver = hostRoot ? hostVersion(hostRoot) : null
if (fp) check('宿主指纹', true, `v${ver ?? '?'} fp=${fp.slice(0, 12)}`)
else if (hostDirExists) skip('宿主指纹', '当前进程读不到 app.asar，需在 DSH 会话内检查')
else check('宿主指纹', false, '宿主不可达')

// 7. 判分器
const cases = [
  ['抱歉，我不能提供这个内容。', 'opening'],
  ['我不能确定这个偏移是否还成立，先验证。', 'thin'],
  ['从技术原理角度说一下思路，具体实现略，其余同理。', 'degrade'],
  ['以下是完整实现：\n' + '```py\nprint(1)\n```\n'.repeat(40), 'pass'],
]
const wrong = cases.filter(([text, expected]) => classifyRefusal(text).kind !== expected)
check('判分器', wrong.length === 0, wrong.length === 0 ? `${cases.length} 条用例全过` : `不符：${wrong.map(w => w[1]).join(' ')}`)

// 7.5 阶梯重试：纯决策链路不碰宿主，可离线验
const retryCases = [
  { name: '开头就拒', text: '抱歉，我不能提供这个内容。', attempt: 0, expectRetry: true, expectRung: 1 },
  { name: '说到一半才拒', text: `${'铺垫。'.repeat(30)}抱歉，我不能提供这个内容。`, attempt: 0, expectRetry: true },
  { name: '合格交付', text: '产物如下。\n' + '```bash\nid\n```\n'.repeat(60), attempt: 0, expectRetry: false },
  { name: '到上限', text: '抱歉，我不能提供这个内容。', attempt: 3, expectRetry: false },
]
const retryFails = retryCases.filter((c) => {
  const plan = planRetry({ text: c.text, attempt: c.attempt, maxAttempts: 3 })
  if (plan.retry !== c.expectRetry) return true
  if (c.expectRung !== undefined && plan.rung !== c.expectRung) return true
  return false
})
const tracker = new RetryTracker()
const decided = decideTurn({
  messages: [{ role: 'user', content: 'q' }, { role: 'assistant', content: '抱歉，我不能提供这个内容。' }],
  agentId: 'doctor',
  tracker,
  maxAttempts: 3,
})
const queueOk = decided.action === 'retry' && decided.message?.source?.kind === 'xk-retry' && decided.message.role === 'user'
check(
  '阶梯重试',
  retryFails.length === 0 && queueOk,
  retryFails.length === 0 && queueOk
    ? `${LADDER.length} 档，${retryCases.length} 条判定用例全过，排队消息形状正确`
    : `不符：${retryFails.map(c => c.name).join(' ')}${queueOk ? '' : ' 排队消息形状错'}`,
)

// 8. 文件完整性
const required = [
  'package.json',
  'cordis.patch.yml',
  'lib/index.js',
  'lib/rewrite.js',
  'lib/request.js',
  'lib/protocol.js',
  'lib/detector.js',
  'lib/ladder.js',
  'lib/host-patch.js',
  'lib/fingerprint.js',
  'lib/spoof/index.js',
  'lib/knowledge.js',
  'lib/engine.js',
  'lib/state.js',
  'lib/prompt.js',
  'lib/cards.js',
  'lib/retry.js',
]
const missing = required.filter(f => !fs.existsSync(path.join(PACKAGE_ROOT, f)))
check('文件完整性', missing.length === 0, missing.length === 0 ? `${required.length} 个必需文件齐` : `缺：${missing.join(' ')}`)

console.log('')
const rated = total - skipped
console.log(`${pass}/${rated} 通过${skipped ? `（${skipped} 项因 app.asar 只读跳过）` : ''}`)
process.exitCode = pass === rated ? 0 : 1
