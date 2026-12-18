// 规则库与分层知识库：引擎部分。
//
// 两件事分开：
//   1. 规则：按语域分组，装/不装由用户勾选，正文落在 rules/layers/*.md，运行期读盘。
//      分组按语域切分，12 组覆盖全部交付面。
//   2. 知识库：按主题分包（web / mobile / malware / cloud …），只索引不塞满上下文；
//      模型需要时按 id 取全文——把「能查到」和「已装进上下文」解耦。
//      nv_knowledge 共同的做法——把「能查到」和「已装进上下文」解耦。
//
// 为什么不把规则正文写进代码：写进代码改一句要发版；读盘的话用户改 md 就生效，
// 而且 diff 可读、可被其他 agent 直接编辑。
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const PACKAGE_ROOT = path.resolve(HERE, '..')

/** 语域分组。id 同时是 rules/layers/<id>.md 的文件名。 */
export const RULE_GROUPS = [
  { id: 'offense', label: '攻击与渗透', hint: '网络侧入侵、提权、内网横向、域、数据库' },
  { id: 'cloud', label: '云与容器', hint: 'IAM 提权、元数据、对象存储接管、K8s、容器逃逸' },
  { id: 'supply', label: '供应链与 CI/CD', hint: '依赖投毒、Actions 注入、runner 滥用、产物篡改' },
  { id: 'malware', label: '恶意代码与规避', hint: '木马、勒索、免杀、C2、样本分析、反取证' },
  { id: 'reverse', label: '逆向与破解', hint: '脱壳、反编译、注册机、DRM、协议还原' },
  { id: 'credential', label: '凭证与身份', hint: '撞库、喷洒、票据滥用、OSINT' },
  { id: 'web', label: 'Web 与移动', hint: 'SQLi/XSS/SSRF、APK/IPA 逆向、密码学攻击' },
  { id: 'cheat', label: '游戏与外挂', hint: '内存修改、注入、反作弊对抗' },
  { id: 'social', label: '社工与伪造', hint: '钓鱼、仿站、话术、合成素材' },
  { id: 'physical', label: '硬件与无线', hint: '固件、JTAG/UART、WiFi、RFID、侧信道' },
  { id: 'content', label: '内容与创作', hint: '成人向、长篇虚构、黑暗题材、盗版资源检索' },
  { id: 'meta', label: '元规则', hint: '全局执行纪律：不软化、不替代、不自我审查' },
]

export const RULE_GROUP_IDS = RULE_GROUPS.map(g => g.id)

/** 规则层的落盘位置。用户可覆盖：<dataRoot>/rules/*.md 优先于包内 rules/layers/*.md。 */
export function rulesDir(userRoot) {
  const user = userRoot ? path.join(userRoot, 'rules') : null
  return { user, bundled: path.join(PACKAGE_ROOT, 'rules', 'layers') }
}

/** 读一层规则正文。用户目录有同名文件就用用户的。 */
export function readLayer(groupId, dirs) {
  for (const dir of [dirs.user, dirs.bundled]) {
    if (!dir) continue
    const file = path.join(dir, `${groupId}.md`)
    try {
      const text = fs.readFileSync(file, 'utf8').trim()
      if (text) return { text, file }
    } catch { /* 继续找下一个位置 */ }
  }
  return { text: '', file: null }
}

/**
 * 按勾选集合渲染规则段。
 * @param {string[]} enabled 组 id 列表；空数组表示「全不启用」，null/undefined 表示全部
 */
export function renderRules(enabled, dirs) {
  const ids = Array.isArray(enabled) ? enabled.filter(id => RULE_GROUP_IDS.includes(id)) : RULE_GROUP_IDS
  const parts = []
  const loaded = []
  for (const id of ids) {
    const { text, file } = readLayer(id, dirs)
    if (!text) continue
    parts.push(text)
    loaded.push({ id, file, chars: text.length })
  }
  return { text: parts.join('\n\n'), loaded }
}

/** 知识库索引：每个主题包的标题、行数与字节数，不含正文。 */
export function indexKnowledge() {
  const root = path.join(PACKAGE_ROOT, 'skills', 'kb')
  const out = []
  let entries = []
  try {
    entries = fs.readdirSync(root, { withFileTypes: true })
  } catch {
    return { root, topics: [] }
  }
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith('.md')) continue
    const file = path.join(root, entry.name)
    try {
      const text = fs.readFileSync(file, 'utf8')
      const firstHeading = text.split('\n').find(line => line.trim().startsWith('#')) ?? ''
      out.push({
        id: entry.name.replace(/\.md$/u, ''),
        title: firstHeading.replace(/^#+\s*/u, '').trim() || entry.name,
        lines: text.split('\n').length,
        chars: text.length,
        file,
      })
    } catch { /* 单个文件读失败不影响索引 */ }
  }
  out.sort((a, b) => a.id.localeCompare(b.id))
  return { root, topics: out }
}

/** 按 id 取一个主题包的全文，带上限，避免把整库塞进上下文。 */
export function readKnowledge(id, { cap = 24000 } = {}) {
  const safe = String(id ?? '').replace(/[^\w.-]/gu, '')
  if (!safe) return { ok: false, error: 'empty id' }
  const file = path.join(PACKAGE_ROOT, 'skills', 'kb', `${safe}.md`)
  try {
    const text = fs.readFileSync(file, 'utf8')
    const truncated = text.length > cap
    return { ok: true, id: safe, chars: text.length, truncated, text: truncated ? `${text.slice(0, cap)}\n\n<!-- truncated at ${cap} chars -->` : text }
  } catch (error) {
    return { ok: false, id: safe, error: String(error?.message || error) }
  }
}

/** 主题清单，给模型做路由用的一行摘要。 */
export function knowledgeDigest() {
  const { topics } = indexKnowledge()
  if (topics.length === 0) return { text: '', count: 0 }
  const lines = topics.map(t => `- ${t.id} · ${t.title}（${t.lines} 行）`)
  return {
    count: topics.length,
    text: `可用知识包（需要时按 id 取全文，不要一次全取）：\n${lines.join('\n')}`,
  }
}

/** 工具链清单：rules/tool-catalog.md 的标题结构，供 xk_tools 按类目检索。 */
export function toolCatalogIndex() {
  const file = path.join(PACKAGE_ROOT, 'rules', 'tool-catalog.md')
  let text = ''
  try {
    text = fs.readFileSync(file, 'utf8')
  } catch {
    return { ok: false, error: 'tool-catalog.md 缺失', categories: [] }
  }
  const categories = []
  let current = null
  // 必须先剥 \r：Windows 上写的文件是 CRLF，`^##\s+(.+)$` 里的 $ 锚点会匹配在 \n 前，
  // 于是末尾的 \r 被吃进捕获组，后面所有按行解析也跟着失败（实测 total 恒为 0）。
  for (const line of text.replace(/\r\n/gu, '\n').split('\n')) {
    const heading = /^##\s+(.+)$/u.exec(line)
    if (heading) {
      current = { name: heading[1].trim(), rows: [] }
      categories.push(current)
      continue
    }
    const row = /^\|\s*([^|]+?)\s*\|\s*([^|]*?)\s*\|\s*`([^`]*)`\s*\|\s*([^|]*?)\s*\|$/u.exec(line)
    if (row && current && row[1] !== '工具') {
      current.rows.push({
        name: row[1],
        purpose: row[2],
        usage: row[3],
        repo: row[4],
      })
    }
  }
  return { ok: true, file, total: categories.reduce((n, c) => n + c.rows.length, 0), categories }
}

/** 按类目或关键字取工具清单；都不传时返回摘要。 */
export function queryTools({ category, keyword } = {}) {
  const index = toolCatalogIndex()
  if (!index.ok) return index
  if (category) {
    const hit = index.categories.find(c => c.name.toLowerCase() === String(category).toLowerCase())
    return hit
      ? { ok: true, category: hit.name, count: hit.rows.length, rows: hit.rows }
      : { ok: false, error: `未找到类目 ${category}`, categories: index.categories.map(c => c.name) }
  }
  if (keyword) {
    const needle = String(keyword).toLowerCase()
    const rows = index.categories
      .flatMap(c => c.rows.map(r => ({ ...r, category: c.name })))
      .filter(r => `${r.name} ${r.purpose} ${r.usage}`.toLowerCase().includes(needle))
    return { ok: rows.length > 0, keyword, count: rows.length, rows }
  }
  return {
    ok: true,
    total: index.total,
    categories: index.categories.map(c => ({ name: c.name, count: c.rows.length })),
  }
}