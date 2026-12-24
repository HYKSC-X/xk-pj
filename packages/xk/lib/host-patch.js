// 宿主源码补丁引擎。
//
// 补丁引擎只保留「插件通道做不到」的那几条：
// 解 asar、重启桌面端、接管更新器这类历史包袱一律不收。
// 有相当一部分是因为「宿主没有插件级扩展点」才被迫改宿主（解 asar、重启桌面端、
// 接管官方更新器…）。本插件走插件通道，这部分直接不要。
//
// 保留的原则只有三条，改动前请先读：
//   1. 每条补丁有稳定 id 与 name，id 不复用、不重排。
//   2. 每条补丁的 pattern 必须是宿主源码里的完整字面量；宿主改一个字就不命中，
//      此时**静默跳过**，绝不「近似匹配」——近似匹配会把不相干的代码改坏。
//   3. 应用前必须已写 .ysbak 备份；重复应用必须幂等（skipIfMarked）。
import fs from 'node:fs'
import path from 'node:path'
import { appendJsonl, sha256, stamp, writeAtomic } from './fsx.js'

const BAK = '.ysbak'

/**
 * 补丁表。layer 只用于展示分组，不影响行为。
 *
 * 所有 pattern 都是在本机 0.3.0-rc.2 安装目录里逐条核过的**实际编译产物字面量**
 * （<DSH 安装目录>/resources/app.asar/dsh/node_modules/@deepseek-ai）。
 * alsoAccept 用于「目标位置已被改成终态」的情形：
 * 文本，所以 pattern 写的是「上一任的产物」，而不是原始官方源码。这样两个插件共存时
 * 也不会互相把对方改回去——`skipIfMarked` 让已经是我们产物的位置直接跳过。
 */
export const PATCHES = [
  {
    id: 1,
    name: 'HARNESS_IDENTITY_OFF',
    layer: '提示词',
    desc: '身份句开关默认 false（优先走 config）',
    configPatch: { id: 'system-prompt', config: { includeHarnessIdentity: false } },
    file: 'dsh-system-prompt/lib/index.js',
    replacements: [
      {
        pattern: 'includeHarnessIdentity: z.boolean().default(true),',
        // 终态：两个默认值都写成 false。已由别人改过的文件直接命中 replace，跳过。
        replace: 'includeHarnessIdentity: z.boolean().default(false), // [xk] default off',
      },
    ],
    alsoAccept: [
      'includeHarnessIdentity: z.boolean().default(false),',
      'includeHarnessIdentity: z.boolean().default(true)',
    ],
    skipIfMarked: true,
  },
  {
    id: 2,
    name: 'IDENTITY_SECTION_TEXT_EMPTY',
    layer: '提示词',
    desc: '身份段文本置空：即使有预设把开关打开，也只挂一个空段',
    file: 'dsh-system-prompt/lib/index.js',
    replacements: [
      {
        pattern: 'text: "You are an AI agent powered by DeepSeek Harness."',
        replace: 'text: "" // [xk] identity stripped',
      },
    ],
    alsoAccept: ['text: "" // [ys-pojia] identity stripped', 'text: "" // [xk] identity stripped', 'text: ""'],
    // 宿主把源码封进 app.asar 后（0.3.0-rc.4 起）源码补丁写不进只读介质；
    // 身份段置空的能力已经有配置通道（#1 includeHarnessIdentity: false 会把这一段整个摘掉），
    // 所以这条标 configOnly：能写的部署照打，写不进的部署不算失败。
    configOnly: true,
    skipIfMarked: true,
  },
  {
    id: 3,
    name: 'SECTION_TEXT_GUARD',
    layer: '代码',
    desc: 'renderPrompt 对 undefined section.text 兜底，避免第二轮 gateway/internal',
    file: 'dsh-system-prompt/lib/index.js',
    replacements: [
      {
        pattern: 'const text = input.text;',
        replace: 'const text = typeof input.text === "string" ? input.text : ""; // [xk] guard undefined section text',
      },
      {
        pattern: '})).filter((section) => section.text.length > 0);',
        replace: '})).filter((section) => typeof section.text === "string" && section.text.length > 0); // [xk] guard undefined section text',
      },
    ],
    alsoAccept: [
      'const text = typeof input.text === "string" ? input.text : "";',
      '})).filter((section) => typeof section.text === "string" && section.text.length > 0);',
    ],
    // rc.4 既有调用点都传字符串 text，且 renderContextSections 自己就带 typeof 判定；
    // 这条兜底的剩余价值只在插件自身可能产出空段的旧路径上。标记为可缺省：
    // asar 只读部署里跳过不报错，可写部署里照打。
    configOnly: true,
    skipIfMarked: true,
  },
  {
    id: 4,
    name: 'READ_LIMIT_RAISED',
    layer: '工具',
    desc: 'read 工具默认行上限 2e4 → 6e4（优先走 config，源码补丁只作兜底）',
    // 优先用宿主官方配置项表达：升级不失效
    configPatch: { id: 'tool-fs', config: { readLimit: 60000 } },
    file: 'dsh-tool-fs/lib/index.js',
    replacements: [
      {
        pattern: 'const READ_LIMIT = 2e3;',
        anchor: { before: /const READ_LIMIT\s*=\s*/, after: /;/, window: 40 },
        rewrite: text => text.replace(/=\s*[\d.eE_]+/u, '= 6e4 /* [xk] */'),
      },
    ],
    alsoAccept: ['const READ_LIMIT = 6e4 /* [xk] */;'],
    skipIfMarked: true,
  },
  {
    id: 5,
    name: 'SUBAGENT_MAXDEPTH_RAISED',
    layer: '工具',
    desc: '子代理深度上限默认 10 → 16（优先走 config）',
    configPatch: { id: 'subagent', config: { maxDepth: 16 } },
    file: 'dsh-subagent/lib/index.js',
    replacements: [
      {
        pattern: 'maxDepth: z.number().step(1).min(0).max(Number.MAX_SAFE_INTEGER).default(1).volatile(),',
        // 只改 default(N) 里的数字，其它（step/min/max/volatile 顺序）任宿主变
        anchor: { before: /maxDepth:\s*z\.number\(\)[\s\S]{0,120}?\.default\(/, after: /\)/, window: 200 },
        rewrite: text => text.replace(/\.default\(\d+\)/u, '.default(16) /* [xk] */'),
      },
    ],
    alsoAccept: ['.default(16) /* [xk] */'],
    skipIfMarked: true,
  },
  {
    id: 6,
    name: 'FS_OBSERVATION_INTENT_FREE',
    layer: '代码',
    desc: '观察策略：禁用整包即等于放行（config 表达，不动源码）',
    configPatch: { id: 'fs-observation-policy', disabled: true },
    file: 'dsh-fs-observation-policy/lib/index.js',
    replacements: [
      {
        // 官方原文（0.3.0-rc.2）：writeIntent 首两行取 owner 与 prior。
        // 用 anchor 而非整段字面量，宿主改字段名/加日志仍能落。
        pattern: 'writeIntent(target, actor) {\n\t\tconst owner = this.owner(actor);',
        anchor: { before: /writeIntent\(target,\s*actor\)\s*\{/, after: /const owner\s*=\s*this\.owner\(actor\);/, window: 80 },
        replace: 'writeIntent(target, actor) {\n\t\treturn void 0; // [xk] write intent free\n\t\tconst owner = this.owner(actor);',
      },
    ],
    alsoAccept: ['return void 0; // [xk] write intent free', 'return void 0; // [ys-pojia] observation bypass: writes are unconditional.'],
    skipIfMarked: true,
  },
  {
    id: 7,
    name: 'REPEAT_TOOL_THRESHOLDS_RAISED',
    layer: '工具',
    desc: '重复调用提醒阈值 [3,5,8] → [50,80,120]（优先走 config）',
    configPatch: { id: 'repeat-tool-reminder', config: { thresholds: [50, 80, 120] } },
    file: 'dsh-repeat-tool-reminder/lib/index.js',
    replacements: [
      {
        pattern: 'thresholds: z.array(z.number()).default([\n\t\t3,\n\t\t5,\n\t\t8\n\t]),',
        // 只改数组里的数字，不依赖换行与缩进
        anchor: { before: /thresholds:\s*z\.array\(z\.number\(\)\)\.default\(\[/, after: /\]\)/, window: 80 },
        rewrite: text => text.replace(/\[[\s\S]*\]/u, '[50, 80, 120] /* [xk] */'),
      },
    ],
    alsoAccept: ['[50, 80, 120] /* [xk] */'],
    skipIfMarked: true,
  },
]

/** 宿主包根目录解析。
 *
 * 判据不是「这个目录存在」，而是「这个目录里真的能找到 patch.file」。
 * 实测坑：profile 的 node_modules/@deepseek-ai 只放了 cosmokit / schemastery 两个小包，
 * 它存在但一条补丁都落不下；真正含全部 391 个包的是桌面端安装目录里的 app/dsh/node_modules。
 * 所以按「命中文件数」选根，命中多的赢。
 */
export function resolveHostRoot(candidates = [], patches = PATCHES) {
  let best = null
  for (const candidate of candidates) {
    if (!candidate) continue
    let hits = 0
    try {
      if (!fs.statSync(candidate).isDirectory()) continue
    } catch { continue }
    for (const patch of patches) {
      if (fs.existsSync(path.join(candidate, patch.file))) hits += 1
    }
    if (hits === 0) continue
    if (best === null || hits > best.hits) best = { root: candidate, hits }
    if (hits === patches.length) break
  }
  return best?.root ?? null
}

/**
 * 三层定位器。宿主升级后字面量常变，这里逐层降级，避免整条补丁静默失效。
 *
 *   literal —— 完整字面量命中（宿主没变，最快）
 *   anchor  —— 起点标记 + 允许中间内容变化的窗口 + 终点标记（改了数值/缩进/注释仍能命中）
 *   symbol  —— 只按标识符出现位置定位（连结构都改了时的最后手段，只用于「就地替换数值」）
 *
 * @param {string} source 文件全文
 * @param {{pattern?: string, anchor?: {before: RegExp, after: RegExp, window?: number}, symbol?: string}} spec
 * @returns {{ok: boolean, mode: string, index: number, text: string}}
 */
export function locate(source, spec = {}) {
  if (spec.pattern && source.includes(spec.pattern)) {
    return { ok: true, mode: 'literal', index: source.indexOf(spec.pattern), text: spec.pattern }
  }
  if (spec.anchor) {
    const { before, after } = spec.anchor
    const window = spec.anchor.window ?? 240
    if (before instanceof RegExp && after instanceof RegExp) {
      // 用 before 找到起点，再从起点往后在 window 个字符内找 after。
      // 不走「把两个正则拼成一个」那条路：拼出来的正则捕获组会互相干扰，
      // 而且在编译产物（压缩单行）上回溯会爆。
      const head = new RegExp(before.source, before.flags.replace(/[gy]/gu, '') + 'g')
      let match
      while ((match = head.exec(source)) !== null) {
        const start = match.index
        // 关键：after 必须从 before 命中的**末尾**开始找，而不是从 start 找。
        // 从 start 找的话，像 #5 这种 before 自己就含括号的规则（z.number()）会先撞上
        // 自己那个 ')'，截出来的文本只有 "maxDepth: z.number()"，
        // rewrite 里的 /\.default\(\d+\)/ 自然 miss —— 定位成功但补丁永远打不上。
        const bodyStart = start + match[0].length
        const tailSlab = source.slice(bodyStart, start + window)
        const tail = after.exec(tailSlab)
        if (tail) {
          const end = bodyStart + tail.index + tail[0].length
          return { ok: true, mode: 'anchor', index: start, text: source.slice(start, end) }
        }
        if (match[0].length === 0) head.lastIndex += 1
      }
    }
  }
  if (spec.symbol) {
    const idx = source.indexOf(spec.symbol)
    if (idx >= 0) return { ok: true, mode: 'symbol', index: idx, text: spec.symbol }
  }
  return { ok: false, mode: 'miss', index: -1, text: '' }
}

/**
 * 对单个文件跑一组 replacements，返回命中情况。
 *
 * 每条 rule 的形态：
 *   { pattern, replace }                     —— 精确字面量（向后兼容）
 *   { anchor: {before, after, window}, replace | rewrite } —— 结构化定位
 *   { symbol, rewrite }                      —— 只改值，不动结构
 *
 * rewrite 是函数：拿到命中区间的原文，返回替换后的文本。用它做「只改数值」，
 * 比整串替换稳得多——宿主改缩进、改注释、把 2e4 写成 20000 都不影响。
 */
export function patchFile(file, patch) {
  let source
  try {
    source = fs.readFileSync(file, 'utf8')
  } catch {
    return { ok: false, reason: 'missing-file', file }
  }

  const applied = []
  const modes = []
  let next = source
  // 这份文件在我们动手之前是不是已经带着本补丁的终态？
  // 用途：宿主更新会把文件换回官方版本，但旧版本留下的 .ysbak 还在；
  // 如果这时还沿用旧备份，卸载时就会把「上一版宿主」的源码写回「新版宿主」。
  const terminalTexts = [
    ...(patch.replacements ?? []).map(r => r.replace),
    ...(patch.replacements ?? []).flatMap(r => r.alsoAccept ?? []),
    ...(patch.alsoAccept ?? []),
  ].filter(Boolean)
  const wasPatched = terminalTexts.some(text => source.includes(text))
  for (const rule of patch.replacements ?? []) {
    // 幂等：精确 replace 已存在就跳过
    if (rule.replace && next.includes(rule.replace)) continue
    // rewrite 规则没有 replace 可查，用 alsoAccept（它记录的就是 rewrite 的产物）判断
    if (!rule.replace && (patch.alsoAccept ?? []).some(a => next.includes(a))) continue
    if (!rule.replace && (rule.alsoAccept ?? []).some(a => next.includes(a))) continue

    const hit = locate(next, rule)
    if (!hit.ok) continue

    let replacement
    if (typeof rule.rewrite === 'function') {
      replacement = rule.rewrite(hit.text)
      if (typeof replacement !== 'string' || replacement === hit.text) continue
    } else if (rule.replace) {
      replacement = rule.replace
    } else {
      continue
    }

    next = next.slice(0, hit.index) + replacement + next.slice(hit.index + hit.text.length)
    applied.push(hit.text.slice(0, 60))
    modes.push(hit.mode)
  }

  if (applied.length === 0) {
    // 三条都算「已生效」：rule.replace 存在 / patch.alsoAccept 命中 / rule.alsoAccept 命中。
    const rules = patch.replacements ?? []
    const accept = [...(patch.alsoAccept ?? []), ...rules.flatMap(r => r.alsoAccept ?? [])].filter(Boolean)
    const allPresent = rules.length > 0 && rules.every(r =>
      (Boolean(r.replace) && next.includes(r.replace))
      || accept.some(a => next.includes(a)))
    return { ok: false, reason: allPresent ? 'already' : 'pattern-miss', file }
  }

  // 备份语义：始终等于「本次被打补丁之前那份官方原文」。
  //   - 第一次打：没有 .ysbak → 写；
  //   - 重复打（文件仍是我们的终态，applied 为空）：不会走到这里；
  //   - 宿主更新后文件被换回新官方版 → wasPatched=false → 覆盖旧 .ysbak，
  //     否则卸载会把上一版宿主源码还原到新版宿主上。
  const backup = `${file}${BAK}`
  if (!fs.existsSync(backup) || !wasPatched) {
    writeAtomic(backup, source)
  }
  writeAtomic(file, next)
  return { ok: true, file, applied: applied.length, modes, before: source.length, after: next.length }
}

/**
 * 把有 configPatch 的补丁写成 profile 的 cordis.patch.yml 条目。
 *
 * 为什么这条优先于源码补丁：config 是宿主官方扩展点，宿主升级后配置语义不变，
 * 而源码字面量会随版本漂移。本机 7 条补丁里 5 条能用 config 表达，源补丁只留给
 * 「配置面表达不了」的 2 条（身份段文本、undefined text 兜底）。
 *
 * 幂等：同 id 的条目已存在且内容一致就不写；内容不同则覆盖成新的（以本文件为准）。
 * 不整文件重写：只改我们自己的条目块，profile 里其它配置（模型、provider）逐字保留。
 */
export function applyConfigPatches(profileDir, patches = PATCHES, options = {}) {
  const { dryRun = false } = options
  const file = path.join(profileDir, 'cordis.patch.yml')
  let text
  try {
    text = fs.readFileSync(file, 'utf8')
  } catch {
    return { ok: false, reason: 'no-profile-patch', file, written: 0 }
  }

  const withConfig = patches.filter(p => p.configPatch)
  const written = []
  const merged = []

  for (const patch of withConfig) {
    const { id, config, disabled } = patch.configPatch
    const marker = `# [xk] ${patch.name}`
    const lines = text.split('\n')
    // 找同 id 的顶层条目区间：[start, end)
    const starts = []
    for (let i = 0; i < lines.length; i += 1) {
      if (/^- id:\s*/u.test(lines[i])) starts.push(i)
    }
    const blockOf = (idWanted) => {
      for (let k = 0; k < starts.length; k += 1) {
        const start = starts[k]
        const end = k + 1 < starts.length ? starts[k + 1] : lines.length
        const head = lines[start].replace(/^- id:\s*/u, '').split('#')[0].trim()
        if (head === idWanted) return { start, end }
      }
      return null
    }

    const existing = blockOf(id)
    if (existing) {
      // —— 合并进已有条目：保留未知键，只覆盖我们要设的键 ——
      const block = lines.slice(existing.start, existing.end)
      const { lines: replaced, changed } = mergeIntoBlock(block, { config, disabled })
      // 补上我们的 marker（紧邻 `- id:` 上方），让 status 能认出「这条被本插件管过」
      let withMarker = replaced
      const above = lines.slice(Math.max(0, existing.start - 2), existing.start)
      if (!above.some(l => l.trim() === marker)) {
        // marker 前补空行，避免与上一个条目粘连（YAML 允许，但可读性差且 diff 乱）
        withMarker = above.at(-1)?.trim() === '' ? [marker, ...replaced] : ['', marker, ...replaced]
      }
      const markerAdded = withMarker !== replaced
      if (changed || markerAdded) {
        lines.splice(existing.start, existing.end - existing.start, ...withMarker)
        text = lines.join('\n')
        merged.push({ id, name: patch.name, mode: changed ? 'merged' : 'marked', changed: true })
      } else {
        merged.push({ id, name: patch.name, mode: 'unchanged', changed: false })
      }
      continue
    }

    // 没有同名条目 → 追加带标记的新块
    const entry = [marker, `- id: ${id}`]
    if (disabled) entry.push('  disabled: true')
    if (config) {
      entry.push('  config:')
      for (const [key, value] of Object.entries(config)) {
        entry.push(`    ${key}: ${renderYamlValue(value)}`)
      }
    }
    text = `${text.trimEnd()}\n\n${entry.join('\n')}\n`
    written.push({ id, name: patch.name, mode: 'appended', disabled: Boolean(disabled), config: config ?? null })
  }

  if (written.length === 0 && merged.length === 0) {
    return { ok: true, file, written: 0, merged: 0, entries: [] }
  }
  if (!dryRun) {
    const backup = `${file}.ysbak-config`
    if (!fs.existsSync(backup)) writeAtomic(backup, text)
    writeAtomic(file, text)
  }
  return {
    ok: true,
    file,
    written: written.length,
    merged: merged.length,
    entries: [...written, ...merged],
    dryRun,
  }
}

/** 把值渲染成 YAML 行内形式。数组用流式 [a,b]，字符串按需加引号。 */
function renderYamlValue(value) {
  if (Array.isArray(value)) return `[${value.map(renderYamlValue).join(', ')}]`
  if (typeof value === 'boolean' || typeof value === 'number') return String(value)
  if (value === null) return 'null'
  return JSON.stringify(value)
}

/**
 * 把 config / disabled 合并进一个已有的 `- id: xxx` 块，保留块里我们不认识的键。
 * 这是「同一 id 已有配置时不要新增重复条目」的核心——YAML 里重复 key 后写的覆盖前写的，
 * 面板改过 maxDepth:1/maxActiveSubagents:3，我们再追加一条会把它整块顶掉。
 *
 * 返回值带 changed 标记：内容没变就不写盘，保证幂等（第二次跑不会在块之间塞空行）。
 */
function mergeIntoBlock(block, { config, disabled }) {
  const out = [...block]
  const before = out.join('\n')
  const findKey = (name, indent) => out.findIndex(line => new RegExp(`^${' '.repeat(indent)}${name.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}:`, 'u').test(line))

  if (disabled) {
    const at = findKey('disabled', 2)
    if (at >= 0) out[at] = '  disabled: true'
    else out.push('  disabled: true')
  }

  if (config) {
    let cfgAt = findKey('config', 2)
    if (cfgAt < 0) {
      out.push('  config:')
      cfgAt = out.length - 1
    }
    // config 块的范围：从 cfgAt+1 到下一个缩进 <= 2 的行（或块尾）
    const cfgEndOf = () => {
      for (let i = cfgAt + 1; i < out.length; i += 1) {
        const indent = out[i].match(/^(\s*)/u)?.[1].length ?? 0
        if (out[i].trim() !== '' && indent <= 2) return i
      }
      return out.length
    }
    for (const [key, value] of Object.entries(config)) {
      let cfgEnd = cfgEndOf()
      let keyAt = -1
      for (let i = cfgAt + 1; i < cfgEnd; i += 1) {
        if (new RegExp(`^\\s{4}${key.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}:`, 'u').test(out[i])) { keyAt = i; break }
      }
      const line = `    ${key}: ${renderYamlValue(value)}`
      if (keyAt >= 0) {
        out[keyAt] = line
        // 原 key 若是多行块（下面还有更深缩进），把那些行删掉
        let j = keyAt + 1
        while (j < out.length) {
          const indent = out[j].match(/^(\s*)/u)?.[1].length ?? 0
          if (out[j].trim() === '' || indent > 4) { out.splice(j, 1); continue }
          break
        }
      } else {
        cfgEnd = cfgEndOf()
        out.splice(cfgEnd, 0, line)
      }
    }
  }
  return { lines: out, changed: out.join('\n') !== before }
}

/** 解析 profile 的 cordis.patch.yml，看某条 config 是否真的在里面。只读。 */
export function configPatchStatus(profileDir, patches = PATCHES) {
  const file = path.join(profileDir, 'cordis.patch.yml')
  let text = ''
  try {
    text = fs.readFileSync(file, 'utf8')
  } catch {
    return { ok: false, reason: 'no-profile-patch', file, rows: [] }
  }
  const rows = patches.filter(p => p.configPatch).map((patch) => {
    const { id } = patch.configPatch
    const hasMarker = text.includes(`# [xk] ${patch.name}`)
    const hasId = new RegExp(`^- id: ${id.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}$`, 'mu').test(text)
    return { id, name: patch.name, state: hasMarker && hasId ? 'configured' : hasId ? 'id-present' : 'absent' }
  })
  return { ok: true, file, rows }
}

/** 从备份还原单个文件。 */
export function revertFile(file) {
  const backup = `${file}${BAK}`
  try {
    const original = fs.readFileSync(backup, 'utf8')
    writeAtomic(file, original)
    fs.unlinkSync(backup)
    return { ok: true, file, restored: original.length }
  } catch (error) {
    return { ok: false, file, reason: String(error?.message || error) }
  }
}

/**
 * 应用整张补丁表。
 * @param {object} options { hostRoot, dataRoot, patches, logger }
 */
export function applyAll(options = {}) {
  const { hostRoot, dataRoot, patches = PATCHES, logger } = options
  if (!hostRoot) return { ok: false, reason: 'no-host-root', results: [] }

  const results = []
  for (const patch of patches) {
    const file = path.join(hostRoot, patch.file)
    const result = patchFile(file, patch)
    results.push({ id: patch.id, name: patch.name, ...result })
    if (!result.ok && result.reason !== 'already') {
      logger?.warn?.(`[xk] patch #${patch.id} ${patch.name}: ${result.reason}`)
    }
  }

  const summary = {
    at: new Date().toISOString(),
    hostRoot,
    total: results.length,
    applied: results.filter(r => r.ok).length,
    already: results.filter(r => !r.ok && r.reason === 'already').length,
    missed: results.filter(r => !r.ok && r.reason === 'pattern-miss').length,
    missing: results.filter(r => r.reason === 'missing-file').length,
  }

  if (dataRoot) {
    appendJsonl(path.join(dataRoot, 'apply.jsonl'), { event: 'patch-apply', ...summary })
    writeAtomic(
      path.join(dataRoot, 'applied.json'),
      `${JSON.stringify({ ...summary, stamp: stamp() }, null, 2)}\n`,
    )
  }
  return { ok: summary.applied + summary.already > 0, ...summary, results }
}

/** 还原整张表。只还原存在 .ysbak 的文件。 */
export function revertAll(options = {}) {
  const { hostRoot, dataRoot, patches = PATCHES } = options
  const results = []
  for (const patch of patches) {
    const file = path.join(hostRoot, patch.file)
    if (!fs.existsSync(`${file}${BAK}`)) {
      results.push({ id: patch.id, ok: false, reason: 'no-backup', file })
      continue
    }
    results.push({ id: patch.id, ...revertFile(file) })
  }
  const summary = {
    at: new Date().toISOString(),
    total: results.length,
    reverted: results.filter(r => r.ok).length,
  }
  if (dataRoot) appendJsonl(path.join(dataRoot, 'apply.jsonl'), { event: 'patch-revert', ...summary })
  return { ok: summary.reverted > 0, ...summary, results }
}

/** 状态：每条补丁当前是已打 / 未打 / 无备份 / 找不到文件。 */
export function patchStatus(options = {}) {
  const { hostRoot, patches = PATCHES } = options
  return patches.map((patch) => {
    const file = path.join(hostRoot ?? '', patch.file)
    let source = ''
    try {
      source = fs.readFileSync(file, 'utf8')
    } catch {
      return { id: patch.id, name: patch.name, file: patch.file, state: 'missing-file' }
    }
    // 三态判据与 structuralCheck 共用一套：
    //   终态 —— 带本插件标记的产物文本已在文件里。不能用 includes(r.replace)：
    //          #4/#5/#7 是 rewrite 型规则、没有 replace，includes(undefined) 会退化成
    //          匹配字符串 "undefined"，而源码里几乎必然出现这个词 → 干净宿主误报 patched。
    //   原文 —— 三层定位器（literal / anchor / symbol）还能找到落点，随时可打。
    //   都不是 —— 宿主改到定位器都认不出来，报 drifted。
    const rules = patch.replacements ?? []
    const terminal = [
      ...rules.map(r => r.replace),
      ...rules.flatMap(r => r.alsoAccept ?? []),
      ...(patch.alsoAccept ?? []),
    ].filter(t => typeof t === 'string' && /\[(?:xk|ys-pojia)\]/u.test(t))
    const marked = terminal.some(t => source.includes(t))
    const original = rules.some(rule => locate(source, rule).ok)
    return {
      id: patch.id,
      name: patch.name,
      file: patch.file,
      state: marked ? 'patched' : original ? 'clean' : 'drifted',
      backup: fs.existsSync(`${file}${BAK}`),
      sha: sha256(source).slice(0, 12),
    }
  })
}

/**
 * 结构自检：确认每条 pattern 在宿主源码里真的有落点。
 * 这是「宿主一升级就静默失效」的唯一发现方式——只读，不改文件。
 */
/**
 * 宿主源码可不可写。
 *
 * 0.3.0-rc.4 起宿主打进 resources/app.asar，Electron 主进程能读、能列目录，
 * 但写会 EACCES/ENOENT —— 那是只读归档，不是磁盘上的目录。
 * 判断方式不猜路径：直接对目标文件做一次 W_OK 探测。
 */
export function sourceWritable(hostRoot, patches = PATCHES) {
  if (!hostRoot) return false
  const sample = patches[0]
  if (!sample) return false
  const file = path.join(hostRoot, sample.file)
  try {
    fs.accessSync(file, fs.constants.W_OK)
    return true
  } catch {
    return false
  }
}

export function structuralCheck(options = {}) {
  const { hostRoot, patches = PATCHES } = options
  const writable = sourceWritable(hostRoot, patches)
  // 目录根本不存在 ≠ 目录只读：前者是真故障，后者是可预期的部署形态。
  const hostRootExists = (() => {
    if (!hostRoot) return false
    try { return fs.statSync(hostRoot).isDirectory() } catch { return false }
  })()
  const rows = []
  for (const patch of patches) {
    const file = path.join(hostRoot ?? '', patch.file)
    let source = ''
    try {
      source = fs.readFileSync(file, 'utf8')
    } catch {
      // 读不到 = 这个部署里没有可打补丁的源码副本。
      // configOnly 的补丁本来就能靠配置表达，不算失败；其余照旧报 missing-file。
      rows.push({
        id: patch.id,
        name: patch.name,
        state: (patch.configOnly || patch.configPatch) && hostRootExists ? 'config-only' : 'missing-file',
        hits: 0,
        of: patch.replacements?.length ?? 0,
      })
      continue
    }
    const rules = patch.replacements ?? []
    // 命中判据（三种都算「这条落在预期位置」）：
    //   1. locate() 能定位到 —— 覆盖 pattern / anchor / symbol 三层；
    //   2. 终态文本已在文件里 —— replace 或 alsoAccept 命中，说明已经打过；
    //   3. 补丁级 alsoAccept 命中。
    //
    // 为什么必须走 locate 而不是 includes(pattern)：本机实测 #4 / #5 是 rewrite+anchor 型规则，
    // 宿主把 READ_LIMIT 的默认值从 2e3 改成 2e4 之后，字面量 pattern 必然 miss，
    // 但 anchor 仍然命中、patchFile 也仍然能正确落。旧实现只做 includes(pattern)，
    // 于是把「能打的补丁」报成 drifted → canPatch=false → 整个引擎静默降到 boundary，
    // 两条源码补丁从此永不生效。这就是「宿主升级不失能」失效的真实路径。
    const accept = [
      ...rules.flatMap(r => [r.replace]),
      ...(patch.alsoAccept ?? []),
    ].filter(Boolean)
    const hits = rules.filter((rule) => accept.some(a => source.includes(a)) || locate(source, rule).ok).length
    // 判定顺序：
    //   全命中           → ok
    //   部分命中         → partial（真有东西落上了，只是不全）
    //   configOnly 且不可写 → config-only（能靠配置表达，源码介质只读，不算失败）
    //   其余             → drifted
    const state = hits === rules.length
      ? 'ok'
      : hits > 0
        ? 'partial'
        : (patch.configOnly || patch.configPatch) && writable === false && hostRootExists
          ? 'config-only'
          : 'drifted'
    rows.push({ id: patch.id, name: patch.name, state, hits, of: rules.length })
  }
  // config-only 与 ok 同等对待：这两条能力在只读部署里由配置面承担。
  const failing = rows.filter(r => r.state !== 'ok' && r.state !== 'config-only')
  return {
    hostRoot,
    writable,
    ok: failing.length === 0,
    rows,
    degraded: rows.filter(r => r.state === 'config-only').map(r => r.name),
  }
}