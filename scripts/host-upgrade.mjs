// 宿主升级辅助：升级前冻结、升级后核对。
//
// 为什么必须有这两步：宿主更新会把 7 个目标文件整个换掉，我们打进去的补丁随之消失，
// 但 .ysbak（官方原文）还留着。升级后插件会重打，问题在「卸载」时——如果 .ysbak
// 还是上一版宿主的源码，revert 就会把旧代码写进新版宿主。所以：
//   pre  ：把当前 7 个官方原文（优先取 .ysbak，缺失则取现文件）快照一份，作为回滚基线
//   post ：比对升级后基线，报告哪些文件真的变了，并给出插件下一步该做什么
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'

const HERE = path.dirname(new URL(import.meta.url).pathname.replace(/^\/(?:[A-Za-z]:)/u, m => m.slice(1)))
const PACKAGE_ROOT = path.resolve(HERE, '..', 'packages', 'xk')

function dshHome() {
  const explicit = process.env.DSH_HOME
  if (explicit && explicit.trim()) return path.resolve(explicit)
  return path.join(process.env.USERPROFILE || process.env.HOME || os.homedir(), '.dsh')
}

function hostCandidates() {
  const home = dshHome()
  return [
    process.env.DSH_HOST_PACKAGES,
    process.env.DSH_APP_DIR,
    path.join(home, 'profiles', process.env.DSH_PROFILE_NAME || 'desktop', 'node_modules', '@deepseek-ai'),
    process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs', 'DeepSeek Harness', 'resources', 'app.asar', 'dsh', 'node_modules', '@deepseek-ai'),
    process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs', 'DeepSeek Harness', 'resources', 'app', 'dsh', 'node_modules', '@deepseek-ai'),
    process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'DeepSeek Harness', 'resources', 'app', 'dsh', 'node_modules', '@deepseek-ai'),
    process.env.ProgramFiles && path.join(process.env.ProgramFiles, 'DeepSeek Harness', 'resources', 'app.asar', 'dsh', 'node_modules', '@deepseek-ai'),
    process.env.ProgramFiles && path.join(process.env.ProgramFiles, 'DeepSeek Harness', 'resources', 'app', 'dsh', 'node_modules', '@deepseek-ai'),
    path.join(home, 'dsh-runtimes', 'dsh-primary-runtime', 'dependencies', 'node', 'node_modules', '@deepseek-ai'),
  ].filter(Boolean)
}

const sha = (file) => createHash('sha256').update(fs.readFileSync(file)).digest('hex')

async function main() {
  const mode = process.argv[2]
  // 动态 import 的失败会被捕获成 undefined 解构，静默变成「找不到宿主目录」。
  // 显式构造绝对路径，出错就让异常冒出来。
  const patchUrl = pathToFileURL(path.join(PACKAGE_ROOT, 'lib', 'host-patch.js')).href
  const { PATCHES, resolveHostRoot, structuralCheck } = await import(patchUrl)
  const hostRoot = resolveHostRoot(hostCandidates(), PATCHES)
  if (!hostRoot) {
    console.error('[xk] 找不到宿主包目录（@deepseek-ai）。可设 DSH_HOST_PACKAGES 指向它。')
    process.exit(1)
  }
  const dataRoot = path.join(dshHome(), 'xk-pj')
  const baselineFile = path.join(dataRoot, 'host-baseline.json')
  fs.mkdirSync(dataRoot, { recursive: true })

  if (mode === 'pre') {
    const baseline = {}
    for (const patch of PATCHES) {
      const file = path.join(hostRoot, patch.file)
      const bak = file + '.ysbak'
      const source = fs.existsSync(bak) ? bak : file
      baseline[patch.id] = {
        name: patch.name,
        file: patch.file,
        // 优先拿官方原文：有 .ysbak 说明我们现在是打过补丁的状态
        source: fs.existsSync(bak) ? 'ysbak' : 'current',
        sha256: fs.existsSync(source) ? sha(source) : null,
      }
    }
    const doc = {
      at: new Date().toISOString(),
      hostRoot,
      hostVersion: (() => { try { return JSON.parse(fs.readFileSync(path.join(hostRoot, 'dsh-system-prompt', 'package.json'), 'utf8')).version } catch { return null } })(),
      baseline,
    }
    fs.writeFileSync(baselineFile, JSON.stringify(doc, null, 2) + '\n', 'utf8')
    console.log('[xk] 已记录升级前基线：' + baselineFile)
    console.log('     宿主版本 ' + (doc.hostVersion ?? '未知') + '，' + Object.keys(baseline).length + ' 个目标文件')
    console.log('     下一步：关闭 DSH → 安装新版 → 重新打开 → 运行 tools/host-upgrade.mjs post')
    return
  }

  if (mode === 'post') {
    if (!fs.existsSync(baselineFile)) {
      console.log('[xk] 没有升级前基线，无法比对。直接重启后调 xk_doctor 也能自愈。')
    }
    const doc = fs.existsSync(baselineFile) ? JSON.parse(fs.readFileSync(baselineFile, 'utf8')) : null
    const changed = []
    const same = []
    for (const patch of PATCHES) {
      const file = path.join(hostRoot, patch.file)
      const bak = file + '.ysbak'
      const before = doc?.baseline?.[patch.id]?.sha256 ?? null
      const nowOfficial = fs.existsSync(bak) ? sha(bak) : null
      const nowCurrent = fs.existsSync(file) ? sha(file) : null
      const official = nowOfficial ?? nowCurrent
      if (before && official && before !== official) changed.push({ id: patch.id, name: patch.name })
      else if (before && official) same.push({ id: patch.id, name: patch.name })
    }
    const check = structuralCheck({ hostRoot })

    console.log('[xk] 宿主升级后核对')
    console.log('     宿主目录：' + hostRoot)
    console.log('     官方原文有变化：' + (changed.length ? changed.map(c => '#' + c.id + ' ' + c.name).join(', ') : '无'))
    console.log('     补丁落点：' + check.rows.map(r => '#' + r.id + ':' + r.state).join(' '))
    console.log('')
    if (check.ok) {
      console.log('结论：落点全部命中。重启 DSH 即可，插件会自己重打，并把 .ysbak 换成新版本地原文。')
    } else {
      console.log('结论：有落点脱靶，插件会降档到 boundary。看 ' + path.join(dataRoot, 'DRIFT.md') + ' 的明细，')
      console.log('      按里面的「期望」把新字面量写回 packages/xk/lib/host-patch.js 的对应条目。')
    }
    return
  }

  console.error('用法：node tools/host-upgrade.mjs pre|post')
  process.exit(1)
}

main()
