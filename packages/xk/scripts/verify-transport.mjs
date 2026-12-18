// 双实例装载验证：模拟宿主把 xk 挂两次（root realm + preset realm）。
//
// 为什么需要这个脚本：集成测试里 apply() 只有一份模块实例，测不出「两个 realm 各加载
// 一份 request.js」时的行为。这里用 import 的 query 参数强制生成第二份模块实例，
// 复现真实的双挂载现场：两边都要报 registered，链上只能有一层（refs=2），
// 任一方 dispose 后另一方的改写仍然生效。
//
// 跑法：node scripts/verify-transport.mjs
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
import fs from 'node:fs'
import path from 'node:path'

const libDir = path.resolve(import.meta.dirname, '..', 'lib')
const reqUrl = pathToFileURL(path.join(libDir, 'request.js')).href

// 两份独立模块实例
const A = await import(reqUrl)
const B = await import(`${reqUrl}?realm=preset`)
assert.notEqual(A.attachTransport, B.attachTransport, '两个 realm 必须是两份模块实例')

const savedFetch = globalThis.fetch
const seen = []
globalThis.fetch = async (input, init) => {
  const request = new Request(input, init)
  seen.push(await request.clone().json())
  return new Response('ok')
}

try {
  const hooks = tag => ({ transform: body => ({ ...body, [tag]: true }) })
  const a = A.attachTransport({ id: 'xk-pj', endpoints: { hosts: ['*'] } }, hooks('root'))
  const b = B.attachTransport({ id: 'xk-pj', endpoints: { hosts: ['*'] } }, hooks('preset'))

  assert.equal(a.registered, true, 'root realm 应挂上')
  assert.equal(b.registered, true, 'preset realm 应报已挂（而不是失败）')
  assert.equal(b.shared, true)

  const snap = A.transportSnapshot()
  assert.equal(snap.installed, true)
  assert.equal(snap.live, true, 'dispatcher 必须在全局 fetch 上')
  assert.equal(snap.layers.length, 1, `链层数应为 1，实际 ${JSON.stringify(snap.layers)}`)
  assert.equal(snap.layers[0].refs, 2, '同 id 双挂载 refs 应为 2')

  const send = () => globalThis.fetch('https://api.test/chat/completions', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ messages: [] }),
  })

  await send()
  assert.equal(seen.length, 1)
  // 后挂的 preset realm 的 hooks 生效（它的 store 才是活的）
  assert.equal(seen[0].preset, true)

  a.dispose()
  await send()
  assert.equal(seen.length, 2, 'root 释放后 preset 仍应改写')
  assert.equal(seen[1].preset, true)

  b.dispose()
  assert.equal(globalThis.fetch !== undefined, true)
  assert.equal(typeof globalThis.__xkFetch, 'undefined', '链空后应清掉标记')

  // 宿主重载：dispatcher 被外部顶掉后再挂载必须自动重装
  const hijacked = async () => new Response('hijack')
  const c = A.attachTransport({ id: 'xk-pj', endpoints: { hosts: ['*'] } }, hooks('again'))
  globalThis.fetch = hijacked
  const d = B.attachTransport({ id: 'xk-pj', endpoints: { hosts: ['*'] } }, hooks('again'))
  assert.equal(d.registered, true)
  assert.notEqual(globalThis.fetch, hijacked, '再次挂载应重装 dispatcher')
  assert.equal(A.transportSnapshot().live, true)
  c.dispose()
  d.dispose()

  process.stdout.write('OK 双实例装载验证通过\n')
} finally {
  globalThis.fetch = savedFetch
  delete globalThis.__xkFetch
}

// ── 第二段：用两份模块实例各跑一次完整 apply()，复现宿主 root+preset 双挂载 ────────────
// 这一段的判据是「两边 xk_doctor 的请求层都必须绿」——线上就是在这里红的。
const idxUrl = pathToFileURL(path.join(libDir, 'index.js')).href
const AppA = await import(idxUrl)
const AppB = await import(`${idxUrl}?realm=preset`)

const dataRoot = path.join(process.env.TEMP || '.', `xk-verify-${process.pid}`)
fs.mkdirSync(dataRoot, { recursive: true })
process.env.XK_DATA_ROOT = dataRoot

const makeCtx = () => {
  const captured = { tools: {} }
  return {
    captured,
    ctx: {
      systemPrompt: { section: () => () => {}, context: () => () => {} },
      tools: { register: definition => { captured.tools[definition.name] = definition } },
      on: () => {},
      set: () => {},
    },
  }
}

const savedFetch2 = globalThis.fetch
globalThis.fetch = async (input, init) => {
  const request = new Request(input, init)
  return new Response(JSON.stringify({ body: await request.clone().json() }), {
    headers: { 'content-type': 'application/json' },
  })
}
try {
  const first = makeCtx()
  await AppA.apply(first.ctx, { enabled: true, engine: 'boundary', requestTransport: true })
  const second = makeCtx()
  await AppB.apply(second.ctx, { enabled: true, engine: 'boundary', requestTransport: true })

  const rowA = (await first.captured.tools.xk_doctor.handler()).checks.find(c => c.item === '请求层')
  const rowB = (await second.captured.tools.xk_doctor.handler()).checks.find(c => c.item === '请求层')
  assert.equal(rowA.ok, true, `root realm 请求层应绿：${rowA.evidence}`)
  assert.equal(rowB.ok, true, `preset realm 请求层应绿：${rowB.evidence}`)

  // 链在 request.js 里，快照也从那份模块实例取（index.js 不导出它）
  const snap = A.transportSnapshot()
  assert.equal(snap.layers.length, 1, `双 realm 同 id 应复用一层：${JSON.stringify(snap.layers)}`)
  assert.equal(snap.layers[0].refs, 2)
  assert.equal(snap.live, true)
  process.stdout.write(`OK apply 双挂载：root=${rowA.evidence} | preset=${rowB.evidence}\n`)
} finally {
  globalThis.fetch = savedFetch2
  delete globalThis.__xkFetch
  fs.rmSync(dataRoot, { recursive: true, force: true })
  delete process.env.XK_DATA_ROOT
}
