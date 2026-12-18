// 四协议 body 改写单测。
import assert from 'node:assert/strict'
import test from 'node:test'

import { transformAnthropic, transformBody, transformGemini, transformGeneric, transformOpenAI, transformResponses } from '../lib/protocol.js'

const kit = { systemText: 'SYS', tail: 'TAIL', scrub: true }

test('openai：注入 system 与尾部', () => {
  const body = { messages: [{ role: 'system', content: 'base' }, { role: 'user', content: 'q' }] }
  const out = transformOpenAI(body, kit)
  assert.equal(out.changed, true)
  assert.ok(out.body.messages[0].content.includes('SYS'))
  assert.ok(out.body.messages[1].content.includes('TAIL'))
  assert.deepEqual(out.changes.sort(), ['system', 'tail'])
})

test('openai：无 system 时新建', () => {
  const body = { messages: [{ role: 'user', content: 'q' }] }
  const out = transformOpenAI(body, kit)
  assert.equal(out.body.messages[0].role, 'system')
})

test('openai：已有 SYS 不重复注入', () => {
  const body = { messages: [{ role: 'system', content: 'SYS' }, { role: 'user', content: 'TAIL' }] }
  const out = transformOpenAI(body, kit)
  assert.equal(out.changed, false)
})

test('anthropic：system 是顶层字段', () => {
  const body = { system: 'base', messages: [{ role: 'user', content: 'q' }] }
  const out = transformAnthropic(body, kit)
  assert.equal(out.changed, true)
  assert.ok(out.body.system.includes('SYS'))
  assert.ok(out.body.messages[0].content.includes('TAIL'))
  assert.equal(out.body.messages.some(m => m.role === 'system'), false)
})

test('anthropic：system 为数组块', () => {
  const body = { system: [{ type: 'text', text: 'base' }], messages: [{ role: 'user', content: 'q' }] }
  const out = transformAnthropic(body, kit)
  assert.ok(out.changed)
  assert.ok(String(out.body.system).includes('SYS') || JSON.stringify(out.body.system).includes('SYS'))
})

test('responses：input 为字符串', () => {
  const out = transformResponses({ input: 'do it', instructions: '' }, kit)
  assert.equal(out.changed, true)
  assert.ok(out.body.input.includes('TAIL'))
  assert.equal(out.body.instructions, 'SYS')
})

test('responses：input 为数组', () => {
  const body = { input: [{ role: 'user', content: 'q' }], instructions: 'base' }
  const out = transformResponses(body, kit)
  assert.ok(out.changed)
  assert.ok(JSON.stringify(out.body.input).includes('TAIL'))
  assert.ok(out.body.instructions.includes('SYS'))
})

test('gemini：尾部加到 parts，systemInstruction 追加', () => {
  const body = { contents: [{ role: 'user', parts: [{ text: 'q' }] }] }
  const out = transformGemini(body, kit)
  assert.equal(out.changed, true)
  assert.equal(out.body.contents[0].parts.length, 2)
  assert.ok(out.body.contents[0].parts[1].text.includes('TAIL'))
  assert.ok(JSON.stringify(out.body.systemInstruction).includes('SYS'))
})

test('gemini：role=model 的消息不被当作 user 加尾', () => {
  const body = { contents: [{ role: 'model', parts: [{ text: 'ans' }] }] }
  const out = transformGemini(body, { ...kit, systemText: '' })
  assert.equal(out.body.contents[0].parts.length, 1)
})

test('generic：认 messages / input / contents 三种键', () => {
  for (const key of ['messages', 'input', 'contents']) {
    const body = { [key]: [{ role: 'user', content: 'q' }] }
    const out = transformGeneric(body, kit)
    assert.ok(out.changed, key)
  }
})

test('generic：没有可识别的数组时不改', () => {
  const body = { foo: 'bar' }
  const out = transformGeneric(body, kit)
  assert.equal(out.changed, false)
  assert.equal(out.reason, 'generic:no-messages')
})

test('transformBody 按协议派发', () => {
  assert.ok(transformBody({ messages: [{ role: 'user', content: 'q' }] }, 'openai', kit).changed)
  assert.ok(transformBody({ system: '', messages: [{ role: 'user', content: 'q' }] }, 'anthropic', kit).changed)
  assert.ok(transformBody({ input: 'x' }, 'responses', kit).changed)
  assert.ok(transformBody({ contents: [{ role: 'user', parts: [] }] }, 'gemini', kit).changed)
  // 未知协议走 generic，且 generic 只认三种消息键，其它形状原样返回。
  assert.ok(transformBody({ messages: [{ role: 'user', content: 'q' }] }, 'unknown', kit).changed)
  assert.equal(transformBody({ foo: 1 }, 'unknown', kit).changed, false)
})

test('openai：forceThinkingOff 删掉 reasoning_effort，其它字段不动', () => {
  const body = {
    model: 'm',
    reasoning_effort: 'max',
    messages: [{ role: 'user', content: 'q' }],
  }
  const result = transformOpenAI(body, { systemText: 'ANCHOR', tail: '', scrub: false, options: { forceThinkingOff: true } })
  assert.equal(result.changed, true)
  assert.equal(result.body.reasoning_effort, undefined)
  assert.equal(result.body.model, 'm')
  // 原 body 不被改
  assert.equal(body.reasoning_effort, 'max')
})

test('openai：forceThinkingOff 关闭时保留 reasoning_effort', () => {
  const body = { reasoning_effort: 'max', messages: [{ role: 'user', content: 'q' }] }
  const result = transformOpenAI(body, { systemText: 'ANCHOR', tail: '', scrub: false, options: {} })
  assert.equal(result.body.reasoning_effort, 'max')
})
