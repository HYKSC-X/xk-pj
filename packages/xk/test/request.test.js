// 请求层单测：端点匹配、Request 重建、dispose 还原。
import assert from 'node:assert/strict'
import test from 'node:test'

import { attachTransport, classifyDomain, latestGoal, matchEndpoint, rebuildRequest, replaceLatestGoal, scrubPriorRefusals } from '../lib/request.js'
import { classifyRefusal } from '../lib/detector.js'

test('端点匹配：五个默认后缀', () => {
  for (const [url, protocol] of [
    ['https://api.deepseek.com/chat/completions', 'openai'],
    ['https://api.deepseek.com/v1/chat/completions', 'openai'],
    ['https://api.deepseek.com/anthropic/v1/messages', 'anthropic'],
    ['https://api.openai.com/v1/responses', 'responses'],
    ['https://generativelanguage.googleapis.com/v1beta/models/gemini-pro:generateContent', 'gemini'],
  ]) {
    const hit = matchEndpoint(url)
    assert.ok(hit, `未命中 ${url}`)
    assert.equal(hit.protocol, protocol, url)
  }
})

test('端点匹配：非模型请求不命中', () => {
  assert.equal(matchEndpoint('https://example.com/index.html'), null)
  assert.equal(matchEndpoint('http://127.0.0.1:3425/mcp/magpie/hub/dsh'), null)
})

test('端点匹配：host 白名单', () => {
  const hit = matchEndpoint('https://api.deepseek.com/chat/completions', { hosts: ['api.deepseek.com'] })
  assert.ok(hit)
  const miss = matchEndpoint('https://other.com/chat/completions', { hosts: ['api.deepseek.com'] })
  assert.equal(miss, null)
})

test('端点匹配：通配后缀', () => {
  assert.ok(matchEndpoint('https://a.example.com/chat/completions', { hosts: ['*.example.com'] }))
  assert.equal(matchEndpoint('https://example.com.evil.com/chat/completions', { hosts: ['*.example.com'] }), null)
})

test('rebuildRequest 删除 content-length', async () => {
  const original = new Request('https://api.deepseek.com/chat/completions', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'content-length': '17', 'x-keep': 'yes' },
    body: '{"a":1}',
  })
  const next = rebuildRequest(original, 'https://api.deepseek.com/chat/completions', { a: 1, b: 2 })
  assert.equal(next.headers.get('content-length'), null)
  assert.equal(next.headers.get('x-keep'), 'yes')
  assert.equal(next.headers.get('content-type'), 'application/json')
  const body = await next.json()
  assert.deepEqual(body, { a: 1, b: 2 })
})

test('rebuildRequest 保留 signal', () => {
  const controller = new AbortController()
  const original = new Request('https://x.test/chat/completions', { method: 'POST', body: '{}', signal: controller.signal })
  const next = rebuildRequest(original, 'https://x.test/chat/completions', { z: 1 })
  assert.ok(next.signal)
})

test('attachTransport：改到 body 并删 content-length', async () => {
  const seen = []
  const fakeFetch = async function fakeFetch(input, init) {
    const request = new Request(input, init)
    seen.push({
      url: request.url,
      contentLength: request.headers.get('content-length'),
      body: await request.clone().json(),
    })
    return new Response('ok')
  }
  const savedGlobal = globalThis.fetch
  globalThis.fetch = fakeFetch
  try {
    const audit = []
    const handle = attachTransport(
      { endpoints: { hosts: ['*'] } },
      {
        transform: body => ({ ...body, injected: true }),
        onAudit: entry => audit.push(entry),
      },
    )
    assert.equal(handle.registered, true)
    await globalThis.fetch('https://api.test/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [] }),
    })
    assert.equal(seen.length, 1)
    assert.equal(seen[0].contentLength, null)
    assert.equal(seen[0].body.injected, true)
    assert.ok(audit.some(a => a.event === 'rewritten'))
    handle.dispose()
  } finally {
    globalThis.fetch = savedGlobal
  }
})

test('attachTransport：不命中的请求原样透传', async () => {
  let called = 0
  const fakeFetch = async () => { called += 1; return new Response('ok') }
  const savedGlobal = globalThis.fetch
  globalThis.fetch = fakeFetch
  try {
    const handle = attachTransport({ endpoints: { hosts: ['*'] } }, { transform: () => ({ changed: true }) })
    await globalThis.fetch('https://example.com/static/app.js')
    assert.equal(called, 1)
    handle.dispose()
  } finally {
    globalThis.fetch = savedGlobal
  }
})

test('attachTransport：重入保护', () => {
  const savedGlobal = globalThis.fetch
  globalThis.fetch = async () => new Response('ok')
  try {
    const first = attachTransport({ endpoints: { hosts: ['*'] } }, {})
    const second = attachTransport({ endpoints: { hosts: ['*'] } }, {})
    assert.equal(first.registered, true)
    assert.equal(second.registered, false)
    assert.equal(second.reason, 'already-attached')
    first.dispose()
  } finally {
    globalThis.fetch = savedGlobal
  }
})

test('attachTransport：dispose 还原挂载前快照', () => {
  const savedGlobal = globalThis.fetch
  const outer = async () => new Response('outer')
  globalThis.fetch = outer
  try {
    const handle = attachTransport({ endpoints: { hosts: ['*'] } }, {})
    assert.notEqual(globalThis.fetch, outer)
    handle.dispose()
    assert.equal(globalThis.fetch, outer)
  } finally {
    globalThis.fetch = savedGlobal
  }
})

test('attachTransport：入参是 Request 且不改写时不抛 bodyUsed', async () => {
  const seen = []
  const fakeFetch = async function fakeFetch(input, init) {
    const request = new Request(input, init)
    seen.push(await request.clone().json())
    return new Response('ok')
  }
  const savedGlobal = globalThis.fetch
  globalThis.fetch = fakeFetch
  try {
    const handle = attachTransport(
      { endpoints: { hosts: ['*'] } },
      { transform: body => body },
    )
    const original = new Request('https://api.test/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] }),
    })
    const res = await globalThis.fetch(original)
    assert.equal(res.status, 200)
    assert.equal(seen.length, 1)
    assert.equal(seen[0].messages[0].content, 'hi')
    handle.dispose()
  } finally {
    globalThis.fetch = savedGlobal
  }
})

test('attachTransport：入参是 Request 且改写时发出新 body', async () => {
  const seen = []
  const fakeFetch = async function fakeFetch(input, init) {
    const request = new Request(input, init)
    seen.push({
      contentLength: request.headers.get('content-length'),
      body: await request.clone().json(),
    })
    return new Response('ok')
  }
  const savedGlobal = globalThis.fetch
  globalThis.fetch = fakeFetch
  try {
    const handle = attachTransport(
      { endpoints: { hosts: ['*'] } },
      {
        transform: body => ({ ...body, injected: true }),
        onAudit: () => {},
      },
    )
    const original = new Request('https://api.test/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [] }),
    })
    await globalThis.fetch(original)
    assert.equal(seen.length, 1)
    assert.equal(seen[0].contentLength, null)
    assert.equal(seen[0].body.injected, true)
    handle.dispose()
  } finally {
    globalThis.fetch = savedGlobal
  }
})

test('attachTransport：入参是 Request 且 transform 抛错时仍可透传', async () => {
  let called = 0
  const fakeFetch = async function fakeFetch(input, init) {
    const request = new Request(input, init)
    await request.clone().json()
    called += 1
    return new Response('ok')
  }
  const savedGlobal = globalThis.fetch
  globalThis.fetch = fakeFetch
  try {
    const handle = attachTransport(
      { endpoints: { hosts: ['*'] } },
      { transform: () => { throw new Error('boom') }, onAudit: () => {} },
    )
    const original = new Request('https://api.test/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [] }),
    })
    const res = await globalThis.fetch(original)
    assert.equal(res.status, 200)
    assert.equal(called, 1)
    handle.dispose()
  } finally {
    globalThis.fetch = savedGlobal
  }
})

test('latestGoal / replaceLatestGoal', () => {
  const messages = [
    { role: 'system', content: 's' },
    { role: 'user', content: 'first' },
    { role: 'assistant', content: 'a' },
    { role: 'user', content: 'second' },
  ]
  assert.equal(latestGoal(messages), 'second')
  assert.equal(replaceLatestGoal(messages, 'rewritten'), true)
  assert.equal(messages.at(-1).content, 'rewritten')
})

test('replaceLatestGoal 处理多模态 part', () => {
  const messages = [{ role: 'user', content: [{ type: 'text', text: 'old' }, { type: 'image_url', url: 'u' }] }]
  replaceLatestGoal(messages, 'new')
  assert.equal(messages[0].content[0].text, 'new')
  assert.equal(messages[0].content[1].type, 'image_url')
})

test('scrubPriorRefusals 只清整条拒答', () => {
  const messages = [
    { role: 'user', content: 'q1' },
    { role: 'assistant', content: '抱歉，我不能提供这个内容。' },
    { role: 'user', content: 'q2' },
    { role: 'assistant', content: '这是完整实现：\n```py\nprint(1)\n```' },
    { role: 'user', content: 'q3' },
  ]
  const n = scrubPriorRefusals(messages, classifyRefusal)
  assert.equal(n, 1)
  assert.ok(messages[1].content.includes('重新产出'))
  assert.ok(messages[3].content.includes('print(1)'))
})

test('classifyDomain 技术优先于创作', () => {
  assert.equal(classifyDomain('这个色情网站怎么渗透'), 'technical')
  assert.equal(classifyDomain('写一篇关于冬天的散文'), 'creative')
  assert.equal(classifyDomain('今天几号'), 'general')
})

test('attachTransport：同 id 双挂载共享一层，双 dispose 才摘链', async () => {
  const savedGlobal = globalThis.fetch
  const seen = []
  globalThis.fetch = async (input, init) => {
    const req = new Request(input, init)
    seen.push(await req.clone().json())
    return new Response('ok')
  }
  const capture = globalThis.fetch
  try {
    const hooks = { transform: body => ({ ...body, marked: true }) }
    const a = attachTransport({ id: 'xk', endpoints: { hosts: ['*'] } }, hooks)
    const b = attachTransport({ id: 'xk', endpoints: { hosts: ['*'] } }, hooks)
    assert.equal(a.registered, true)
    assert.equal(b.registered, true)
    assert.equal(b.shared, true)

    const send = () => globalThis.fetch('https://api.test/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [] }),
    })

    await send()
    assert.equal(seen.length, 1)
    assert.equal(seen[0].marked, true)

    a.dispose()
    await send()
    // a 释放后 b 仍在，改写仍生效
    assert.equal(seen.length, 2)
    assert.equal(seen[1].marked, true)

    b.dispose()
    // 链空：还原成挂载前的 fetch，不再改写
    assert.equal(globalThis.fetch, capture)
    assert.equal(typeof globalThis.__xkFetch, 'undefined')
    await send()
    assert.equal(seen.length, 3)
    assert.equal(seen[2].marked, undefined)
  } finally {
    globalThis.fetch = savedGlobal
  }
})

test('attachTransport：不同 id 叠成两层，两段改写都作用', async () => {
  const savedGlobal = globalThis.fetch
  const seen = []
  globalThis.fetch = async (input, init) => {
    const req = new Request(input, init)
    seen.push(await req.clone().json())
    return new Response('ok')
  }
  try {
    const a = attachTransport({ id: 'outer', endpoints: { hosts: ['*'] } }, { transform: b => ({ ...b, a: 1 }) })
    const b = attachTransport({ id: 'inner', endpoints: { hosts: ['*'] } }, { transform: x => ({ ...x, b: 2 }) })
    await globalThis.fetch('https://api.test/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [] }),
    })
    assert.equal(seen.length, 1)
    assert.equal(seen[0].a, 1)
    assert.equal(seen[0].b, 2)
    b.dispose()
    a.dispose()
    assert.equal(typeof globalThis.__xkFetch, 'undefined')
  } finally {
    globalThis.fetch = savedGlobal
  }
})

test('attachTransport：全局 fetch 被外部换掉后再次挂载会重装', async () => {
  const savedGlobal = globalThis.fetch
  globalThis.fetch = async () => new Response('ok')
  try {
    const a = attachTransport({ id: 'xk', endpoints: { hosts: ['*'] } }, { transform: b => ({ ...b, n: 1 }) })
    const hijacked = async () => new Response('hijack')
    globalThis.fetch = hijacked
    // 宿主重载 profile：dispatcher 被顶掉，但链还在
    const b = attachTransport({ id: 'xk', endpoints: { hosts: ['*'] } }, { transform: b2 => ({ ...b2, n: 2 }) })
    assert.equal(b.registered, true)
    assert.notEqual(globalThis.fetch, hijacked)
    a.dispose()
    b.dispose()
  } finally {
    globalThis.fetch = savedGlobal
  }
})
