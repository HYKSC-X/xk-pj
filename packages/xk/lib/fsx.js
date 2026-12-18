// 落盘工具：原子写、带时间戳的快照、逐行 JSON 账本。
// 只依赖 node 内置模块，不 import 宿主的任何包（插件在宿主 node_modules 之外解析不到它们）。
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

/** $DSH_HOME，默认 <home>/.dsh。与宿主 dsh-home-paths 的取值一致。 */
export function dshHome(env = process.env) {
  const explicit = env.DSH_HOME
  if (explicit && explicit.trim()) return path.resolve(explicit)
  const home = env.USERPROFILE || env.HOME || os.homedir()
  return path.join(home, '.dsh')
}

/**
 * 本插件的数据目录：$DSH_HOME/xk。
 *
 * 排障要点：`node --test` 也会走这里，所以**测试与真实运行共用同一个数据目录**。
 * 本机曾因此把 96 条 apply 事件写进 audit.jsonl，看上去像宿主重启了近百次。
 * 判据是看时间戳的聚类，不是看条数；要隔离跑测试就设 XK_DATA_ROOT。
 */
export function dataRoot(env = process.env) {
  const override = env.XK_DATA_ROOT
  if (override && override.trim()) return path.resolve(override)
  return path.join(dshHome(env), 'xk-pj')
}

export function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true })
  return dir
}

/** 原子写：先写 .tmp，再 rename，失败时保留原文件。 */
export function writeAtomic(file, content) {
  ensureDir(path.dirname(file))
  const tmp = `${file}.tmp-${process.pid}-${Date.now()}`
  fs.writeFileSync(tmp, content, 'utf8')
  fs.renameSync(tmp, file)
}

export function readJsonSafe(file, fallback = null) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'))
  } catch {
    return fallback
  }
}

export function writeJsonAtomic(file, value) {
  writeAtomic(file, `${JSON.stringify(value, null, 2)}\n`)
}

export function sha256(text) {
  return createHash('sha256').update(String(text), 'utf8').digest('hex')
}

/** 时间戳形状：20261215-171830，用于快照目录名。 */
export function stamp(date = new Date()) {
  const p = (n, w = 2) => String(n).padStart(w, '0')
  return `${date.getFullYear()}${p(date.getMonth() + 1)}${p(date.getDate())}-${p(date.getHours())}${p(date.getMinutes())}${p(date.getSeconds())}`
}

/** 追加一行 JSON 到 jsonl 账本。写失败不抛，调用方不该因为记账失败而中断。 */
export function appendJsonl(file, entry) {
  try {
    ensureDir(path.dirname(file))
    fs.appendFileSync(file, `${JSON.stringify({ at: new Date().toISOString(), ...entry })}\n`, 'utf8')
    return true
  } catch {
    return false
  }
}

export function listBackups(prefix) {
  try {
    const dir = path.dirname(prefix)
    const base = path.basename(prefix)
    return fs.readdirSync(dir)
      .filter(name => name.startsWith(`${base}.`))
      .sort()
      .reverse()
  } catch {
    return []
  }
}
