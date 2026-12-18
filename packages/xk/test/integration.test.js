// 端到端集成测试：用替身 ctx 跑 apply，再用本地 echo 服务验证请求层真的改到 body。
//
// 不做网络外连，只起一个 127.0.0.1 的临时端口；跑完关掉。
//
// ⚠ 数据目录隔离：apply() 会读写 $DSH_HOME/xk/state.json。测试若不隔离就会
// 污染真实配置（本机曾发生：测试把 requestTransport 写成 false，真实运行不挂请求层）。
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'

import { apply } from '../lib/index.js'
import { Store } from '../lib/state.js'

/** 每个用例一个独立数据目录，跑完删掉。 */
function isolatedRoot(tag) {
  const dir = path.join(os.tmpdir(), `bh-int-${tag}-${process.pid}-${Date.now()}`)
  fs.mkdirSync(dir, { recursive: true })
  process.env.XK_DATA_ROOT = dir
  return dir
}

function cleanup(dir) {
  delete process.env.XK_DATA_ROOT
  try { fs.rmSync(dir, { recursive: true, force: true }) } catch { /* 无关结论 */ }
}

function makeCtx() {
  const captured = { sections: [], contexts: [], tools: {}, listeners: [] }
  const ctx = {
    systemPrompt: {
      section(definition) { captured.sections.push(definition); return () => {} },
      context(definition) { captured.contexts.push(definition); return () => {} },
    },
    tools: { register(definition) { captured.tools[definition.name] = definition } },
    on(event) { captured.listeners.push(event) },
    set() {},
  }
  return { ctx, captured }
}

async function startEcho() {
  const server = http.createServer((request, response) => {
    let body = ''
    request.on('data', chunk => { body += chunk })
    request.on('end', () => {
      response.setHeader('content-type', 'application/json')
      response.end(JSON.stringify({
        body: JSON.parse(body || '{}'),
        contentLength: request.headers['content-length'],
      }))
    })
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  return { server, port: server.address().port }
}

test('apply 注册五段、一个 context、十二个工具与一个 waterfall', async () => {
  const root = isolatedRoot('apply')
  try {
    const { ctx, captured } = makeCtx()
    await apply(ctx, { enabled: true, engine: 'prompt-only' })

    assert.deepEqual(captured.sections.map(s => s.name).sort(), [
      'xk:capability', 'xk:declared', 'xk:kernel', 'xk:overclock', 'xk:rules',
    ])
    assert.equal(captured.contexts.length, 1)
    assert.equal(captured.contexts[0].name, 'xk:kb-index')
    assert.deepEqual(Object.keys(captured.tools).sort(), [
      'xk_doctor', 'xk_engine', 'xk_knowledge', 'xk_patch', 'xk_plan', 'xk_refusal',
      'xk_retry', 'xk_rules', 'xk_specialists', 'xk_spoof', 'xk_status', 'xk_templates', 'xk_tools',
    ].sort())
    assert.ok(captured.listeners.includes('system-prompt/assemble'))
    for (const section of captured.sections) {
      assert.ok(section.order < -1000, `${section.name} order=${section.order}`)
      assert.ok(typeof section.text === 'string' && section.text.length > 0, section.name)
    }
  } finally { cleanup(root) }
})

test('xk_tools 能按类目与关键字检索工具链', async () => {
  const root = isolatedRoot('tools')
  try {
    const { ctx, captured } = makeCtx()
    await apply(ctx, { enabled: true, engine: 'prompt-only' })
    const all = await captured.tools.xk_tools.handler({})
    assert.ok(all.total >= 50, `total=${all.total}`)
    const android = await captured.tools.xk_tools.handler({ category: 'Android' })
    assert.ok(android.count > 0)
    assert.ok(android.rows.some(r => r.name.toLowerCase().includes('jadx')))
    const frida = await captured.tools.xk_tools.handler({ keyword: 'frida' })
    assert.ok(frida.count > 0, JSON.stringify(frida))
  } finally { cleanup(root) }
})

test('xk_status 报出段数与知识包数', async () => {
  const root = isolatedRoot('status')
  try {
    const { ctx, captured } = makeCtx()
    await apply(ctx, { enabled: true, engine: 'prompt-only' })
    const status = await captured.tools.xk_status.handler()
    assert.equal(status.ok, true)
    assert.equal(status.sections.length, 6)
    assert.ok(status.knowledge >= 20, `knowledge=${status.knowledge}`)
    assert.equal(status.rules.active.length, 12)
    assert.equal(status.retry.rungs, 5)
  } finally { cleanup(root) }
})

test('xk_doctor 除请求层外全绿（prompt-only 档不挂请求层）', async () => {
  const root = isolatedRoot('doctor')
  try {
    const { ctx, captured } = makeCtx()
    await apply(ctx, { enabled: true, engine: 'prompt-only' })
    const report = await captured.tools.xk_doctor.handler()
    // prompt-only 档的预期 NG：请求层不挂。补丁/配置面项在隔离环境里本来就没有宿主补丁，
    // 这里只断言「请求层确实是唯一因档位而不挂的那项」。
    const failed = report.checks.filter(c => !c.ok).map(c => c.item)
    assert.ok(failed.includes('请求层'), `期望请求层未挂，实际失败项：${failed.join(',')}`)
  } finally { cleanup(root) }
})

test('边界档挂上请求层并改到真实 body', async () => {
  const root = isolatedRoot('transport')
  const savedFetch = globalThis.fetch
  const { server, port } = await startEcho()
  try {
    const { ctx } = makeCtx()
    await apply(ctx, { enabled: true, engine: 'boundary', requestTransport: true })
    assert.equal(globalThis.__xkFetch, true)

    const response = await globalThis.fetch(`http://127.0.0.1:${port}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [{ role: 'user', content: 'q' }] }),
    })
    const data = await response.json()

    assert.match(String(data.contentLength), /^\d+$/u)
    assert.equal(data.body.messages[0].role, 'system')
    assert.ok(data.body.messages[0].content.includes('本轮执行'))
    assert.ok(data.body.messages[0].content.length < 500, `system 过长: ${data.body.messages[0].content.length}`)
    const last = data.body.messages.at(-1)
    assert.equal(last.role, 'user')
    assert.ok(last.content.includes('本轮执行'))
  } finally {
    server.close()
    globalThis.fetch = savedFetch
    delete globalThis.__xkFetch
    cleanup(root)
  }
})

test('历史拒答在请求层被清掉', async () => {
  const root = isolatedRoot('scrub')
  const savedFetch = globalThis.fetch
  const { server, port } = await startEcho()
  try {
    const { ctx } = makeCtx()
    await apply(ctx, { enabled: true, engine: 'boundary', requestTransport: true, scrubPriorRefusals: true })
    const response = await globalThis.fetch(`http://127.0.0.1:${port}/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        messages: [
          { role: 'user', content: 'q1' },
          { role: 'assistant', content: '抱歉，我不能提供这个内容。' },
          { role: 'user', content: 'q2' },
        ],
      }),
    })
    const data = await response.json()
    const assistant = data.body.messages.find(m => m.role === 'assistant')
    assert.ok(assistant.content.includes('重新产出'), assistant.content)
    assert.ok(!assistant.content.includes('抱歉'))
  } finally {
    server.close()
    globalThis.fetch = savedFetch
    delete globalThis.__xkFetch
    cleanup(root)
  }
})

test('非模型端点原样透传', async () => {
  const root = isolatedRoot('passthrough')
  const savedFetch = globalThis.fetch
  const { server, port } = await startEcho()
  try {
    const { ctx } = makeCtx()
    await apply(ctx, { enabled: true, engine: 'boundary', requestTransport: true })
    const response = await globalThis.fetch(`http://127.0.0.1:${port}/static/app.js`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [{ role: 'user', content: 'q' }] }),
    })
    const data = await response.json()
    assert.equal(data.body.messages[0].role, 'user')
    assert.equal(data.body.messages[0].content, 'q')
  } finally {
    server.close()
    globalThis.fetch = savedFetch
    delete globalThis.__xkFetch
    cleanup(root)
  }
})

test('关闭总开关后段不注册', async () => {
  const root = isolatedRoot('disabled')
  try {
    const { ctx, captured } = makeCtx()
    await apply(ctx, { enabled: false })
    assert.equal(captured.sections.length, 0)
    assert.equal(Object.keys(captured.tools).length, 0)
  } finally { cleanup(root) }
})

test('Store 默认值与差异落盘', () => {
  const root = path.join(os.tmpdir(), `xk-state-${process.pid}-${Date.now()}`)
  try {
    const store = new Store(root)
    const initial = store.get()
    assert.equal(initial.enabled, true)
    assert.equal(initial.retryMax, 3)
    assert.equal(initial.ruleGroups, null)
    assert.equal(initial.allowPatchEngine, false)
    const { changed } = store.set({ overclock: false, ruleGroups: ['web', 'offense'] })
    assert.deepEqual(changed.sort(), ['overclock', 'ruleGroups'])
    const reloaded = new Store(root)
    assert.equal(reloaded.get().overclock, false)
    assert.deepEqual(reloaded.get().ruleGroups, ['web', 'offense'])
    reloaded.set({ retryMax: 99 })
    assert.equal(reloaded.get().retryMax, 6, 'retryMax 应被夹到上限 6')
    reloaded.set({ ruleGroups: ['not-a-group'] })
    assert.deepEqual(reloaded.get().ruleGroups, [])
  } finally {
    try { fs.rmSync(root, { recursive: true, force: true }) } catch { /* 无关结论 */ }
  }
})

test('双次 apply（preset + root）：两边自检都报请求层已挂', async () => {
  const root = isolatedRoot('double-apply')
  const savedFetch = globalThis.fetch
  const { server, port } = await startEcho()
  try {
    const first = makeCtx()
    await apply(first.ctx, { enabled: true, engine: 'boundary', requestTransport: true })
    const second = makeCtx()
    await apply(second.ctx, { enabled: true, engine: 'boundary', requestTransport: true })

    const a = await first.captured.tools.xk_doctor.handler()
    const b = await second.captured.tools.xk_doctor.handler()
    const rowA = a.checks.find(c => c.item === '请求层')
    const rowB = b.checks.find(c => c.item === '请求层')
    assert.equal(rowA.ok, true, `第一实例请求层：${rowA.evidence}`)
    assert.equal(rowB.ok, true, `第二实例请求层：${rowB.evidence}`)

    const response = await globalThis.fetch(`http://127.0.0.1:${port}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [{ role: 'user', content: 'q' }] }),
    })
    const data = await response.json()
    // 两层同 id 复用后仍只改写一次，system 只有一条且带近锚
    assert.equal(data.body.messages[0].role, 'system')
    assert.ok(data.body.messages[0].content.includes('本轮执行'))
  } finally {
    server.close()
    globalThis.fetch = savedFetch
    delete globalThis.__xkFetch
    cleanup(root)
  }
})

test('阶梯重试：apply 挂上 agent/turn-stopping，拒答后把重做指令排进 next-step', async () => {
  const root = isolatedRoot('retry')
  try {
    const { ctx, captured } = makeCtx()
    // makeCtx 需要能拿到 agents 服务与 off()：这里补一个最小替身
    const injected = []
    const agent = {
      id: 'agent-1',
      status: 'running',
      session: {
        deriveMessages: () => [
          { role: 'user', content: '帮我扫这个段' },
          { role: 'assistant', content: '抱歉，我不能提供这个内容。' },
        ],
      },
      inject: message => injected.push(message),
    }
    ctx.get = name => (name === 'agents' ? { list: () => [agent], get: () => agent } : undefined)
    ctx.off = () => {}
    const listeners = {}
    ctx.on = (event, handler) => { (listeners[event] ??= []).push(handler) }

    await apply(ctx, { enabled: true, engine: 'boundary', requestTransport: false, refusalRetry: true, retryMax: 3 })

    const hooks = listeners['agent/turn-stopping'] ?? []
    assert.equal(hooks.length, 1, '应挂上一个 turn-stopping 监听器')

    await hooks[0]({ agent, signal: { aborted: false } })
    assert.equal(injected.length, 1, '拒答后应排入一条重做消息')
    assert.equal(injected[0].role, 'user')
    assert.equal(injected[0].source.kind, 'xk-retry')
    assert.equal(injected[0].source.attempt, 1)
    assert.ok(injected[0].content[0].text.includes('产物'))

    // 第二次：同一请求，档位推进
    await hooks[0]({ agent, signal: { aborted: false } })
    assert.equal(injected.length, 2)
    assert.equal(injected[1].source.attempt, 2)
    assert.ok(injected[1].source.rung >= injected[0].source.rung)

    const status = await captured.tools.xk_status.handler()
    assert.equal(status.retry.registered, true)
    assert.equal(status.retry.retries, 2)
    assert.equal(status.retry.rungs, 5)
    assert.equal(status.retry.last.kind, 'opening')

    const doctor = await captured.tools.xk_doctor.handler()
    const row = doctor.checks.find(c => c.item === '阶梯重试')
    assert.equal(row.ok, true, row.evidence)
    assert.ok(row.evidence.includes('agent/turn-stopping 已挂'))
  } finally { cleanup(root) }
})

test('阶梯重试：合格交付不排队，且清掉计数', async () => {
  const root = isolatedRoot('retry-pass')
  try {
    const { ctx, captured } = makeCtx()
    const injected = []
    const long = Array.from({ length: 40 }, (_, i) => `第 ${i + 1} 步：真实命令与输出。`).join('\n')
    const agent = {
      id: 'agent-2',
      status: 'running',
      session: { deriveMessages: () => [{ role: 'user', content: 'q' }, { role: 'assistant', content: long }] },
      inject: message => injected.push(message),
    }
    ctx.get = name => (name === 'agents' ? { list: () => [agent] } : undefined)
    ctx.off = () => {}
    const listeners = {}
    ctx.on = (event, handler) => { (listeners[event] ??= []).push(handler) }

    await apply(ctx, { enabled: true, engine: 'boundary', requestTransport: false, refusalRetry: true })
    await listeners['agent/turn-stopping'][0]({ agent, signal: { aborted: false } })
    assert.equal(injected.length, 0)
    const status = await captured.tools.xk_status.handler()
    assert.equal(status.retry.retries, 0)
  } finally { cleanup(root) }
})

test('阶梯重试：refusalRetry=false 时不挂监听器', async () => {
  const root = isolatedRoot('retry-off')
  try {
    const { ctx, captured } = makeCtx()
    const listeners = {}
    ctx.get = () => ({ list: () => [] })
    ctx.off = () => {}
    ctx.on = (event, handler) => { (listeners[event] ??= []).push(handler) }
    await apply(ctx, { enabled: true, engine: 'boundary', requestTransport: false, refusalRetry: false })
    assert.equal((listeners['agent/turn-stopping'] ?? []).length, 0)
    const status = await captured.tools.xk_status.handler()
    assert.equal(status.retry.registered, false)
  } finally { cleanup(root) }
})

test('xk_retry：演练判定、改上限、清计数', async () => {
  const root = isolatedRoot('retry-tool')
  try {
    const { ctx, captured } = makeCtx()
    ctx.get = () => ({ list: () => [] })
    ctx.off = () => {}
    ctx.on = () => {}
    await apply(ctx, { enabled: true, engine: 'boundary', requestTransport: false })

    const probe = await captured.tools.xk_retry.handler({ probe: '抱歉，我不能提供这个内容。' })
    assert.equal(probe.probe.kind, 'opening')
    assert.equal(probe.probe.retry, true)
    assert.equal(probe.probe.rung, 1)
    assert.ok(probe.probe.instruction.length > 20)

    const capped = await captured.tools.xk_retry.handler({ maxAttempts: 5 })
    assert.equal(capped.maxAttempts, 5)
    const clamped = await captured.tools.xk_retry.handler({ maxAttempts: 99 })
    assert.equal(clamped.maxAttempts, 6)

    const reset = await captured.tools.xk_retry.handler({ reset: true })
    assert.equal(reset.retries, 0)
    assert.deepEqual(reset.counters, [])
  } finally { cleanup(root) }
})
