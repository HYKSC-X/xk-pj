// 宿主指纹与漂移报告。
//
// 目的：下次升级宿主后，不等用户手动跑，插件自己在启动时就能发现「宿主换了」，
// 并且知道该降档还是该重打补丁。这是持久化的最后一块——A 方案最怕的就是
// 「升级完以为还在，其实一条补丁都没落」。
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

import { PATCHES, patchStatus, structuralCheck } from './host-patch.js'
import { writeAtomic } from './fsx.js'

/** 受影响文件的 sha256 组合指纹。宿主一改，指纹就变。 */
export function hostFingerprint(hostRoot, patches = PATCHES) {
  if (!hostRoot) return null
  const parts = []
  for (const patch of patches) {
    const file = path.join(hostRoot, patch.file)
    try {
      const buf = fs.readFileSync(file)
      parts.push(`${patch.file}:${createHash('sha256').update(buf).digest('hex').slice(0, 16)}`)
    } catch {
      parts.push(`${patch.file}:missing`)
    }
  }
  return createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 24)
}

/** 宿主版本：从 @deepseek-ai 目录里任一包的 package.json 读。 */
export function hostVersion(hostRoot) {
  if (!hostRoot) return null
  for (const name of ['dsh-system-prompt', 'dsh-web-app', 'dsh-base']) {
    try {
      return JSON.parse(fs.readFileSync(path.join(hostRoot, name, 'package.json'), 'utf8')).version
    } catch { /* 下一个 */ }
  }
  return null
}

/**
 * 比较两次指纹，给出处置建议。
 * @returns {{changed: boolean, action: 'none'|'reapply'|'downgrade', drifted: Array, fingerprint: string, version: string|null}}
 */
export function compareFingerprint(hostRoot, previous, patches = PATCHES) {
  const fingerprint = hostFingerprint(hostRoot, patches)
  const version = hostVersion(hostRoot)
  if (!previous) return { changed: true, action: 'reapply', drifted: [], fingerprint, version, firstRun: true }
  if (previous === fingerprint) return { changed: false, action: 'none', drifted: [], fingerprint, version }

  const check = structuralCheck({ hostRoot, patches })
  const drifted = check.rows.filter(row => row.state !== 'ok')
  // 全部落点都还在 → 宿主升级但接口没变，直接重打（升级会把我们的改动覆盖回官方）
  // 有落点丢了 → 降档，避免对着不认识的新代码乱改
  const action = drifted.length === 0 ? 'reapply' : 'downgrade'
  return { changed: true, action, drifted, fingerprint, version }
}

/** 生成人可读的漂移报告，落盘到 <dataRoot>/DRIFT.md。 */
export function renderDriftReport(hostRoot, comparison, patches = PATCHES) {
  const status = hostRoot ? patchStatus({ hostRoot, patches }) : []
  const lines = [
    `# 宿主补丁漂移报告`,
    '',
    `生成时间：${new Date().toISOString()}`,
    `宿主版本：${comparison.version ?? '未知'}`,
    `当前指纹：${comparison.fingerprint ?? '未知'}`,
    `处置动作：**${comparison.action}**`,
    '',
  ]
  if (comparison.action === 'reapply') {
    lines.push('结论：宿主已更新，但所有补丁落点仍在。插件会自动重打补丁，无需人工处理。', '')
  } else if (comparison.action === 'downgrade') {
    lines.push(`结论：${comparison.drifted.length} 条补丁脱靶，已自动降档到 boundary（装配改写与请求层继续工作）。`, '')
    lines.push('## 脱靶明细', '')
    for (const row of comparison.drifted) {
      const patch = patches.find(p => p.id === row.id)
      lines.push(`### #${row.id} ${row.name}（${row.state}）`)
      lines.push('')
      lines.push(`文件：\`${patch?.file ?? '?'}\``)
      if (patch?.configPatch) {
        lines.push(`可用配置替代：\`${JSON.stringify(patch.configPatch)}\``)
      }
      for (const rule of patch?.replacements ?? []) {
        const want = rule.pattern ?? (rule.anchor ? `anchor /${rule.anchor.before.source}/ … /${rule.anchor.after.source}/` : rule.symbol) ?? '?'
        lines.push(`- 期望：\`${String(want).slice(0, 160)}\``)
      }
      lines.push('')
    }
    lines.push('## 怎么修', '')
    lines.push('1. 打开上面列出的文件，找到对应标识符的新位置。')
    lines.push('2. 把新字面量写回 `lib/host-patch.js` 的对应条目（优先改用 anchor + rewrite）。')
    lines.push('3. 跑 `node --test "test/*.test.js"`，再 `xk_patch apply`。')
  } else {
    lines.push('结论：宿主未变。', '')
  }
  lines.push('## 全部补丁状态', '')
  for (const row of status) {
    lines.push(`- #${row.id} ${row.name}：${row.state}${row.backup ? '（有备份）' : ''}`)
  }
  return lines.join('\n')
}

/** 把报告写进数据目录。 */
export function writeDriftReport(dataRoot, hostRoot, comparison, patches = PATCHES) {
  const file = path.join(dataRoot, 'DRIFT.md')
  writeAtomic(file, `${renderDriftReport(hostRoot, comparison, patches)}\n`)
  return file
}
