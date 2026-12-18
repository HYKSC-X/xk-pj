#!/usr/bin/env node
// xk-pj 一键安装器：把插件拷到稳定位置，再调用随包的 scripts/install.mjs 装进 DSH profile。
//
// 为什么先拷到稳定位置：解压出来的目录可能在下载目录、U 盘或临时文件夹里，
// 装完就被删掉或挪走；宿主 profile 里若是 link 到那个路径，插件就会在下次启动时消失。
// 所以这里固定落到 <DSH_HOME>/plugins/xk-pj，之后解压目录可以随便删。
//
// 幂等：重复执行只会刷新副本并保持 profile 清单为正确状态。
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '..')
const SRC_PKG = path.join(ROOT, 'packages', 'xk')
const SRC_SCRIPTS = path.join(ROOT, 'scripts')

function parseArgs(argv) {
  const out = { profile: 'desktop', dryRun: false, noVerify: false }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a === '--dry-run') out.dryRun = true
    else if (a === '--no-verify') out.noVerify = true
    else if (a === '--profile') out.profile = argv[++i]
    else if (a.startsWith('--profile=')) out.profile = a.slice('--profile='.length)
  }
  return out
}

function resolveProfileDir(name, home) {
  if (/[\\/]/u.test(name) || /^[a-zA-Z]:/u.test(name)) return path.resolve(name)
  return path.join(home, 'profiles', name)
}

function dshHome() {
  const explicit = process.env.DSH_HOME
  if (explicit && explicit.trim()) return path.resolve(explicit)
  return path.join(process.env.USERPROFILE || process.env.HOME || os.homedir(), '.dsh')
}

function main() {
  const args = parseArgs(process.argv.slice(2))
  const home = dshHome()
  const stable = path.join(home, 'plugins', 'xk-pj')
  const pkg = JSON.parse(fs.readFileSync(path.join(SRC_PKG, 'package.json'), 'utf8'))

  console.log(`xk-pj ${pkg.version} 安装器`)
  console.log(`DSH 主目录：${home}`)
  console.log(`稳定安装位置：${stable}`)

  if (args.dryRun) {
    console.log('[dry-run] 将复制 packages/xk 与 scripts 到上面的位置，然后运行 scripts/install.mjs --profile ' + args.profile)
    return
  }

  // 1) 复制到稳定位置
  fs.rmSync(stable, { recursive: true, force: true })
  fs.mkdirSync(stable, { recursive: true })
  fs.cpSync(SRC_PKG, path.join(stable, 'packages', 'xk'), { recursive: true, dereference: true })
  fs.cpSync(SRC_SCRIPTS, path.join(stable, 'scripts'), { recursive: true, dereference: true })
  for (const extra of ['docs', 'README.md', 'LICENSE']) {
    const from = path.join(ROOT, extra)
    if (fs.existsSync(from)) fs.cpSync(from, path.join(stable, extra), { recursive: true, dereference: true })
  }
  console.log(`已复制插件副本 → ${stable}`)

  // 2) 调随包安装脚本（写 profile 清单 + 建 node_modules 链接）
  // 传绝对路径：install.mjs 自己按 USERPROFILE 拼路径，遇到 DSH_HOME 覆盖时会指错地方。
  const profileDir = resolveProfileDir(args.profile, home)
  const installScript = path.join(stable, 'scripts', 'install.mjs')
  const r = spawnSync(process.execPath, [installScript, '--profile', profileDir], { stdio: 'inherit' })
  if (r.status !== 0) {
    console.error('安装脚本返回非零，已中止。')
    process.exit(r.status ?? 1)
  }

  // 2.5) 首次安装：种下 allowPatchEngine=true。
  // 新装 state.json 的默认值是 false（插件怕误改宿主），但随包分发就是明确要 patch 档；
  // 不种的话首次启动会落到 boundary，两条源码补丁永远不落，doctor 一直红。
  const stateFile = path.join(home, 'xk-pj', 'state.json')
  if (!fs.existsSync(stateFile)) {
    fs.mkdirSync(path.dirname(stateFile), { recursive: true })
    fs.writeFileSync(stateFile, JSON.stringify({ allowPatchEngine: true }, null, 2) + '\n', 'utf8')
    console.log('已写入初始状态：allowPatchEngine=true（首次启动进 patch 档）')
  } else {
    console.log('已有 state.json，保留原设置。')
  }

  // 3) 离线自检（不启动宿主，直接跑分层检查）
  if (!args.noVerify) {
    console.log('')
    console.log('── 离线自检 ──')
    const doctor = path.join(stable, 'scripts', 'doctor.mjs')
    if (fs.existsSync(doctor)) spawnSync(process.execPath, [doctor], { stdio: 'inherit' })
    console.log('')
    console.log('说明：首次安装时「补丁落点」「配置面补丁」两项可能还是红的——它们由插件在')
    console.log('DSH 首次启动时自己打上。重启后再调 xk_doctor，十项应全绿。')
  }

  console.log('')
  console.log('完成。下一步：重启 DSH，然后在任意会话里调用 xk_doctor / xk_status 确认。')
}

main()
