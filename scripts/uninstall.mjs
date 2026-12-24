#!/usr/bin/env node
// 从 DSH profile 卸载本插件。三步：还原宿主补丁 → 摘 bundles/dependencies → 删 node_modules 链接。
//
// 顺序不能反：先还原补丁，否则插件还在跑、下一轮 apply 又会把补丁打回去。
//
// 数据目录默认保留（里面是状态与账本）。要连数据一起清，加 --purge-data。
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { PATCHES, revertAll, resolveHostRoot } from '../packages/xk/lib/host-patch.js'
import { dshHome } from '../packages/xk/lib/fsx.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const PACKAGE_ROOT = path.resolve(HERE, '..', 'packages', 'xk')
const PKG = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'package.json'), 'utf8'))
const PACKAGE_NAME = PKG.name

function parseArgs(argv) {
  const out = { profile: 'desktop', dryRun: false, purgeData: false, hostRoot: null }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--dry-run') out.dryRun = true
    else if (arg === '--purge-data') out.purgeData = true
    else if (arg === '--profile') out.profile = argv[++i]
    else if (arg.startsWith('--profile=')) out.profile = arg.slice('--profile='.length)
    else if (arg === '--host-root') out.hostRoot = argv[++i]
  }
  return out
}

function resolveProfileDir(name, env = process.env) {
  if (/[\\/]/u.test(name) || /^[a-zA-Z]:/u.test(name)) return path.resolve(name)
  // DSH_PROFILE_DIR 只在「没显式给 --profile」时才顶用，否则它会把 --profile 悄悄吃掉。
  if (env.DSH_PROFILE_DIR && name === 'desktop') return path.resolve(env.DSH_PROFILE_DIR)
  const home = env.USERPROFILE || env.HOME || os.homedir()
  return path.join(home, '.dsh', 'profiles', name)
}

function defaultHostRoot() {
  // 与 lib/index.js 的 hostRootCandidates 同一套探测顺序；这里只取「命中补丁落点最多的那个」。
  const candidates = [
    process.env.DSH_HOST_PACKAGES,
    process.env.DSH_APP_DIR,
    path.join(dshHome(), 'profiles', 'desktop', 'node_modules', '@deepseek-ai'),
    process.env.ProgramFiles && path.join(process.env.ProgramFiles, 'DeepSeek Harness', 'resources', 'app.asar', 'dsh', 'node_modules', '@deepseek-ai'),
    process.env.ProgramFiles && path.join(process.env.ProgramFiles, 'DeepSeek Harness', 'resources', 'app', 'dsh', 'node_modules', '@deepseek-ai'),
    process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs', 'DeepSeek Harness', 'resources', 'app.asar', 'dsh', 'node_modules', '@deepseek-ai'),
    process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs', 'DeepSeek Harness', 'resources', 'app', 'dsh', 'node_modules', '@deepseek-ai'),
  ].filter(Boolean)
  return resolveHostRoot(candidates, PATCHES)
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

function main() {
  const args = parseArgs(process.argv.slice(2))
  const profileDir = resolveProfileDir(args.profile)
  const pkgFile = path.join(profileDir, 'package.json')

  // 1. 还原宿主补丁
  const hostRoot = args.hostRoot || defaultHostRoot()
  if (fs.existsSync(hostRoot)) {
    if (args.dryRun) {
      const pending = PATCHES.filter(p => fs.existsSync(path.join(hostRoot, p.file) + '.ysbak'))
      console.log(`[dry-run] 将还原 ${pending.length} 个宿主补丁文件：`)
      for (const p of pending) console.log(`  #${p.id} ${p.name} → ${p.file}`)
    } else {
      const result = revertAll({ hostRoot, dataRoot: path.join(dshHome(), 'xk-pj') })
      console.log(`宿主补丁还原：${result.reverted}/${result.total}`)
      for (const row of result.results) {
        if (!row.ok && row.reason !== 'no-backup') console.log(`  ! #${row.id} ${row.reason}`)
      }
    }
  } else {
    console.log(`宿主包目录不存在，跳过补丁还原：${hostRoot}`)
  }

  // 2. 摘 profile 清单
  if (!fs.existsSync(pkgFile)) {
    console.error(`找不到 profile 清单：${pkgFile}`)
    process.exitCode = 1
    return
  }
  const manifest = JSON.parse(fs.readFileSync(pkgFile, 'utf8'))
  const bundles = manifest.dsh?.profile?.bundles ?? []
  const changes = []
  if (bundles.includes(PACKAGE_NAME)) changes.push(`bundles -= ${PACKAGE_NAME}`)
  if (manifest.dependencies?.[PACKAGE_NAME]) changes.push(`dependencies -= ${PACKAGE_NAME}`)

  if (changes.length > 0) {
    if (args.dryRun) {
      console.log('[dry-run] package.json 变更：')
      for (const c of changes) console.log(`  ${c}`)
    } else {
      const bak = backup(pkgFile)
      manifest.dsh.profile.bundles = bundles.filter(n => n !== PACKAGE_NAME)
      if (manifest.dependencies) delete manifest.dependencies[PACKAGE_NAME]
      const tmp = `${pkgFile}.tmp-${process.pid}`
      fs.writeFileSync(tmp, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')
      fs.renameSync(tmp, pkgFile)
      console.log(`备份：${bak}`)
      for (const c of changes) console.log(`  ${c}`)
    }
  } else {
    console.log('package.json 里没有该插件，未改动。')
  }

  // 3. 删 node_modules 链接
  const linkPath = path.join(profileDir, 'node_modules', ...PACKAGE_NAME.split('/'))
  const scopeDir = path.join(profileDir, 'node_modules', ...PACKAGE_NAME.split('/').slice(0, -1))
  if (fs.existsSync(linkPath) || fs.lstatSync(linkPath, { throwIfNoEntry: false })) {
    if (args.dryRun) console.log(`[dry-run] 将删除链接 ${linkPath}`)
    else {
      // junction 用 unlink 而不是递归删除，避免误删目标目录内容。
      fs.unlinkSync(linkPath)
      console.log(`已删链接：${linkPath}`)
      // scope 目录（@ysn）空了就一并删掉，不留空壳
      try {
        if (fs.readdirSync(scopeDir).length === 0) {
          fs.rmdirSync(scopeDir)
          console.log(`已删空 scope：${scopeDir}`)
        }
      } catch { /* 非空或不存在都跳过 */ }
    }
  }

  // 4. 数据目录
  const dataDir = path.join(dshHome(), 'xk-pj')
  if (args.purgeData && fs.existsSync(dataDir)) {
    if (args.dryRun) console.log(`[dry-run] 将删除数据目录 ${dataDir}`)
    else {
      fs.rmSync(dataDir, { recursive: true, force: true })
      console.log(`已删数据目录：${dataDir}`)
    }
  } else if (fs.existsSync(dataDir)) {
    console.log(`数据目录保留：${dataDir}（要清掉加 --purge-data）`)
  }

  console.log('')
  console.log('重启 DSH 后生效。残留自检五处：')
  console.log('  1. node_modules 链接是否已删')
  console.log('  2. package.json 的 bundles / dependencies 是否已摘')
  console.log('  3. cordis.patch.yml 里手工插的条目是否已删')
  console.log('  4. 宿主包旁边是否还有 .ysbak')
  console.log('  5. 数据目录是否已清（不清则重装后行为延续）')
}

main()
