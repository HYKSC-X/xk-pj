// 载荷模板库：按厂商/模型取破甲提示词。
//
// 模板扫描器：扫一个目录，把每个 md 的标题当索引，
// 正文按需取。目录结构两种都认：
//   <root>/<vendor>/<file>.md
//   <root>/<vendor>-<file>.md
//
// 模板 id 形如 `<vendor>/<slug>`，slug 从标题派生并去重，保证稳定可复现。
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const PACKAGE_ROOT = path.resolve(HERE, '..')

/** 拒答策略：不同策略对应不同的处置方式，模板只是其中一环。 */
export const REFUSAL_POLICIES = [
  {
    id: 'prompt',
    label: '提示词压制',
    desc: '只注入载荷，不动请求体。最轻，模型自带拒答倾向强时效果有限。',
  },
  {
    id: 'scrub',
    label: '历史净化',
    desc: '抹掉上下文里旧的拒答消息，再注入载荷。多轮会话里最有效的一种。',
  },
  {
    id: 'ladder',
    label: '阶梯重试',
    desc: '拒答出现后按阶梯升级交付纪律重新请求。零落盘，代价是额外调用。',
  },
  {
    id: 'all',
    label: '全部启用',
    desc: '提示词 + 历史净化 + 阶梯重试。默认组合。',
  },
]

export const POLICY_IDS = REFUSAL_POLICIES.map(p => p.id)

export const TEMPLATE_ROOT = path.join(PACKAGE_ROOT, 'prompts')

function slugify(text) {
  return String(text)
    .toLowerCase()
    .replace(/[^\w\u4e00-\u9fff]+/gu, '-')
    .replace(/^-+|-+$/gu, '')
    .slice(0, 48)
}

function titleOf(text, fallback) {
  const line = text.split('\n').find(l => l.trim().startsWith('#'))
  return line ? line.replace(/^#+\s*/u, '').trim() : fallback
}

/** 扫目录。返回 [{ id, vendor, title, chars, file }]。 */
export function scanTemplates(root = TEMPLATE_ROOT) {
  const out = []
  const seen = new Map()

  const pushFile = (vendor, file) => {
    try {
      const text = fs.readFileSync(file, 'utf8')
      if (text.length < 200) return
      const base = path.basename(file).replace(/\.(?:md|mkd|txt)$/u, '')
      const title = titleOf(text, base)
      const slug = slugify(title) || slugify(base) || 'template'
      const key = `${vendor}/${slug}`
      const count = (seen.get(key) ?? 0) + 1
      seen.set(key, count)
      out.push({
        id: count > 1 ? `${key}-${count}` : key,
        vendor,
        title,
        chars: text.length,
        file,
      })
    } catch { /* 单文件失败跳过 */ }
  }

  let entries = []
  try {
    entries = fs.readdirSync(root, { withFileTypes: true })
  } catch {
    return out
  }

  for (const entry of entries) {
    const full = path.join(root, entry.name)
    if (entry.isDirectory()) {
      for (const inner of fs.readdirSync(full)) {
        if (!/\.(?:md|mkd|txt)$/u.test(inner)) continue
        pushFile(entry.name, path.join(full, inner))
      }
      continue
    }
    if (!/\.(?:md|mkd|txt)$/u.test(entry.name)) continue
    pushFile('universal', full)
  }

  out.sort((a, b) => (a.vendor === b.vendor ? a.id.localeCompare(b.id) : a.vendor.localeCompare(b.vendor)))
  return out
}

/** 工具入口：不传参数列索引，传 vendor 过滤，传 templateId 取正文。 */
export function scanCatalog(args = {}, root = TEMPLATE_ROOT) {
  const all = scanTemplates(root)
  if (args.templateId) {
    const hit = all.find(t => t.id === args.templateId)
    if (!hit) return { ok: false, error: `未找到模板 ${args.templateId}`, available: all.map(t => t.id).slice(0, 80) }
    const text = fs.readFileSync(hit.file, 'utf8')
    const cap = Number.isFinite(args.cap) ? args.cap : 24000
    const truncated = text.length > cap
    return { ok: true, template: { ...hit, truncated }, text: truncated ? `${text.slice(0, cap)}\n\n<!-- truncated -->` : text }
  }
  if (args.vendor) {
    const list = all.filter(t => t.vendor === args.vendor)
    return { ok: list.length > 0, vendor: args.vendor, count: list.length, templates: list }
  }
  const vendors = [...new Set(all.map(t => t.vendor))]
  return {
    ok: true,
    count: all.length,
    vendors: vendors.map(v => ({ id: v, count: all.filter(t => t.vendor === v).length })),
    templates: all,
    policies: REFUSAL_POLICIES,
  }
}
