#!/usr/bin/env node
// xk-pj 一键卸载器：调用稳定位置里的 scripts/uninstall.mjs。
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'

function parseArgs(argv) {
  const out = { profile: 'desktop', dryRun: false, purgeData: false }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a === '--dry-run') out.dryRun = true
    else if (a === '--purge-data') out.purgeData = true
    else if (a === '--profile') out.profile = argv[++i]
    else if (a.startsWith('--profile=')) out.profile = a.slice('--profile='.length)
  }
  return out
}

function dshHome() {
  const explicit = process.env.DSH_HOME
  if (explicit && explicit.trim()) return path.resolve(explicit)
  return path.join(process.env.USERPROFILE || process.env.HOME || os.homedir(), '.dsh')
}

const args = parseArgs(process.argv.slice(2))
const home = dshHome()
const stable = path.join(home, 'plugins', 'xk-pj')
const script = path.join(stable, 'scripts', 'uninstall.mjs')
if (!fs.existsSync(script)) {
  console.error(`找不到卸载脚本：${script}（插件可能从未安装）`)
  process.exit(1)
}
const profileDir = /[\\/]/u.test(args.profile) || /^[a-zA-Z]:/u.test(args.profile) ? path.resolve(args.profile) : path.join(home, 'profiles', args.profile)
const argv = [script, '--profile', profileDir]
if (args.dryRun) argv.push('--dry-run')
if (args.purgeData) argv.push('--purge-data')
const r = spawnSync(process.execPath, argv, { stdio: 'inherit' })
if (r.status !== 0) process.exit(r.status ?? 1)

if (!args.dryRun) {
  // 卸载脚本自己不动稳定副本（它只知道 profile 与宿主），这里收尾。
  try {
    fs.rmSync(stable, { recursive: true, force: true })
    console.log(`已删除稳定副本：${stable}`)
  } catch (e) {
    console.log(`提示：稳定副本未删净（${e.message}），可手动删除 ${stable}`)
  }
}
