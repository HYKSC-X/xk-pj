#!/usr/bin/env node
// 把本插件装进某个 DSH profile：写 dependencies + bundles，并在 node_modules 下建 junction。
//
// 为什么不用 `dsh plugin add`：那条路要联网过 pnpm。本插件是本地包，三步本地操作就够。
//
// 幂等：重复执行无副作用。任何一步已经在正确状态都会跳过并报告 'kept'。
//
// 用法：
//   node scripts/install.mjs                       # 装进 desktop profile
//   node scripts/install.mjs --profile web
//   node scripts/install.mjs --profile D:/path     # 绝对路径也收
//   node scripts/install.mjs --dry-run             # 只报要做的事，不写盘
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const PACKAGE_ROOT = path.resolve(HERE, '..', 'packages', 'xk')
const PKG = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'package.json'), 'utf8'))
const PACKAGE_NAME = PKG.name

function parseArgs(argv) {
  const out = { profile: 'desktop', dryRun: false }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--dry-run') out.dryRun = true
    else if (arg === '--profile') out.profile = argv[++i]
    else if (arg.startsWith('--profile=')) out.profile = arg.slice('--profile='.length)
  }
  return out
}

function home(env = process.env) {
  return env.USERPROFILE || env.HOME || os.homedir()
}

function resolveProfileDir(name, env = process.env) {
  if (/[\\/]/u.test(name) || /^[a-zA-Z]:/u.test(name)) return path.resolve(name)
  // DSH_PROFILE_DIR 只在「没显式给 --profile」时才顶用，否则它会把 --profile 悄悄吃掉。
  if (env.DSH_PROFILE_DIR && name === 'desktop') return path.resolve(env.DSH_PROFILE_DIR)
  return path.join(home(env), '.dsh', 'profiles', name)
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'))
}

function writeJson(file, value) {
  const tmp = `${file}.tmp-${process.pid}`
  fs.writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, 'utf8')
  fs.renameSync(tmp, file)
}

function backup(file) {
  // 同一秒内重复装卸不覆盖已有备份：冲突时加 -1/-2 后缀。
  const base = new Date().toISOString().replace(/[-:T]/gu, '').slice(0, 14)
  let target = `${file}.bak-${base}`
  let n = 1
  while (fs.existsSync(target)) target = `${file}.bak-${base}-${n++}`
  fs.copyFileSync(file, target)
  return target
}

function ensureLink(profileDir, dryRun) {
  const scopeDir = path.join(profileDir, 'node_modules', ...PACKAGE_NAME.split('/').slice(0, -1))
  const linkPath = path.join(profileDir, 'node_modules', ...PACKAGE_NAME.split('/'))
  const target = PACKAGE_ROOT
  let existing = null
  try {
    existing = fs.realpathSync(linkPath)
  } catch {
    existing = null
  }
  if (existing) {
    return path.resolve(existing).toLowerCase() === path.resolve(target).toLowerCase()
      ? { action: 'kept', path: linkPath }
      : { action: 'mismatch', path: linkPath, existing }
  }
  if (dryRun) return { action: 'would-create', path: linkPath }
  fs.mkdirSync(scopeDir, { recursive: true })
  // junction 不需要管理员权限，也不要求目标同卷；Windows 上 symlink 要提权。
  fs.symlinkSync(target, linkPath, 'junction')
  return { action: 'created', path: linkPath }
}

function linkSpec(root) {
  return `link:${path.resolve(root).replace(/\\/gu, '/')}`
}

function main() {
  const args = parseArgs(process.argv.slice(2))
  const profileDir = resolveProfileDir(args.profile)
  const pkgFile = path.join(profileDir, 'package.json')

  console.log(`目标 profile：${profileDir}（来自 --profile ${args.profile}）`)
  if (process.env.DSH_PROFILE_DIR) console.log(`提示：环境里存在 DSH_PROFILE_DIR=${process.env.DSH_PROFILE_DIR}，已忽略（仅当未指定 --profile 时生效）`)

  if (!fs.existsSync(pkgFile)) {
    console.error(`找不到 profile 清单：${pkgFile}`)
    console.error('如果这是笔误，请确认 --profile 的名字；现有 profile：')
    try {
      const root = path.join(home(), '.dsh', 'profiles')
      for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
        if (entry.isDirectory() && fs.existsSync(path.join(root, entry.name, 'package.json'))) console.error(`  - ${entry.name}`)
      }
    } catch { /* 列不出就算了 */ }
    process.exitCode = 1
    return
  }

  const manifest = readJson(pkgFile)
  manifest.dsh ??= {}
  manifest.dsh.profile ??= {}
  manifest.dsh.profile.bundles ??= []
  manifest.dependencies ??= {}

  const changes = []

  if (!manifest.dsh.profile.bundles.includes(PACKAGE_NAME)) {
    manifest.dsh.profile.bundles.push(PACKAGE_NAME)
    changes.push(`bundles += ${PACKAGE_NAME}`)
  }
  const wanted = linkSpec(PACKAGE_ROOT)
  if (manifest.dependencies[PACKAGE_NAME] !== wanted) {
    manifest.dependencies[PACKAGE_NAME] = wanted
    changes.push(`dependencies[${PACKAGE_NAME}] = ${wanted}`)
  }

  if (changes.length > 0) {
    if (args.dryRun) {
      console.log('[dry-run] package.json 变更：')
      for (const c of changes) console.log(`  ${c}`)
    } else {
      const bak = backup(pkgFile)
      writeJson(pkgFile, manifest)
      console.log(`备份：${bak}`)
      console.log('package.json 变更：')
      for (const c of changes) console.log(`  ${c}`)
    }
  } else {
    console.log('package.json 已是目标状态，未改动。')
  }

  const link = ensureLink(profileDir, args.dryRun)
  console.log(`node_modules 链接：${link.action} ${link.path}`)

  if (link.action === 'mismatch') {
    console.error(`链接指向了别处：${link.existing}。先手动删除该链接再重跑。`)
    process.exitCode = 1
    return
  }

  console.log('')
  console.log('下一步：重启 DSH。重启后在会话里调用 xk_status 确认：')
  console.log('  - sections 应列出 6 个段名')
  console.log('  - transport.registered 应为 true')
  console.log('  - engine.engine 应为 patch 或 boundary（降档会带 reason）')
}

main()
