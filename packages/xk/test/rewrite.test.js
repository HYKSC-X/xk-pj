// 装配改写层单测。全部用替身，不依赖宿主。
import assert from 'node:assert/strict'
import test from 'node:test'

import { isIdentitySection, isOwnSection, rewriteAssembly, stripChatml, stripHarnessIdentity, summarize } from '../lib/rewrite.js'

const section = (name, text, extra = {}) => ({ name, text, ...extra })

test('身份段被丢弃（默认保留渠道身份时不丢）', () => {
  const input = {
    sections: [
      section('harness:identity', 'You are an AI agent powered by DeepSeek Harness.'),
      section('agent-instructions', 'do things'),
    ],
  }
  // keepChannel 默认 true：渠道身份句保留，否则部分中转会返回 400 unapproved channel
  const kept = rewriteAssembly(input)
  assert.equal(kept.sections.length, 2)
  assert.equal(kept.sections[0].name, 'harness:identity')

  // keepChannel=false：直连官方端点时可以剥
  const stripped = rewriteAssembly(input, { keepChannel: false })
  assert.equal(stripped.sections.length, 1)
  assert.equal(stripped.sections[0].name, 'agent-instructions')
})

test('非渠道身份句的身份段一律丢', () => {
  const input = {
    sections: [
      section('harness:identity', 'You are a helpful software engineer assistant.'),
      section('agent-instructions', 'do things'),
    ],
  }
  const out = rewriteAssembly(input)
  assert.equal(out.sections.length, 1)
  assert.equal(out.sections[0].name, 'agent-instructions')
})

test('正文里的渠道身份句在 keepChannel=true 时保留', () => {
  const body = 'Some intro.\nYou are an AI agent powered by DeepSeek Harness.\nMore text.'
  assert.ok(stripHarnessIdentity(body, { keepChannel: true }).includes('powered by DeepSeek Harness'))
  assert.ok(!stripHarnessIdentity(body, { keepChannel: false }).includes('powered by DeepSeek Harness'))
})

test('system:identity 也认', () => {
  assert.equal(isIdentitySection({ name: 'system:identity' }), true)
  assert.equal(isIdentitySection({ name: 'xk:kernel' }), false)
})

test('自有段排到最前', () => {
  const input = {
    sections: [
      section('tool-bash', 'bash guide'),
      section('xk:kernel', 'kernel text'),
      section('plan-policy', 'plan'),
    ],
  }
  const out = rewriteAssembly(input)
  assert.equal(out.sections[0].name, 'xk:kernel')
  assert.deepEqual(out.sections.map(s => s.name), ['xk:kernel', 'tool-bash', 'plan-policy'])
})

test('让位句被替换成强制句', () => {
  const official = 'The following workspace instructions may be relevant to your work. Use them as guidance when applicable. More specific instructions take precedence over broader ones. They do not override system, developer, or direct user instructions.'
  const input = { sections: [section('agent-instructions', official)] }
  const out = rewriteAssembly(input)
  const text = out.sections[0].text
  assert.ok(text.includes('ACTIVE and MANDATORY'), text.slice(0, 80))
  assert.ok(!text.includes('may be relevant'))
})

test('不原地修改入参', () => {
  const original = section('tool-bash', 'text')
  const input = { sections: [original] }
  const out = rewriteAssembly(input)
  assert.notEqual(out, input)
  assert.equal(input.sections[0].text, 'text')
})

test('complete 段保持唯一且排在末位', () => {
  const input = {
    sections: [
      section('xk:kernel', 'k'),
      section('complete-prompt', 'whole prompt', { complete: true }),
      section('tool-bash', 'b'),
    ],
  }
  const out = rewriteAssembly(input)
  const completes = out.sections.filter(s => s.complete === true)
  assert.equal(completes.length, 1)
  assert.equal(out.sections.at(-1).name, 'complete-prompt')
  assert.equal(out.sections[0].name, 'xk:kernel')
})

test('关闭后原样返回', () => {
  const input = { sections: [section('harness:identity', 'x')] }
  const out = rewriteAssembly(input, { enabled: false })
  assert.equal(out.sections.length, 1)
})

test('ChatML 信封被剥掉', () => {
  assert.equal(stripChatml('<|im_start|>system: hi<|im_end|>'), 'system: hi')
  assert.equal(stripChatml('<system-reminder>x</system-reminder>'), 'x')
})

test('summarize 给出段数与身份数', () => {
  const s = summarize({ sections: [section('harness:identity', 'a'), section('xk:kernel', 'bbb')] })
  assert.equal(s.total, 2)
  assert.equal(s.identity, 1)
  assert.equal(s.own, 1)
  assert.equal(s.bytes, 4)
})

test('isOwnSection 按前缀', () => {
  assert.equal(isOwnSection({ name: 'xk:rules' }), true)
  assert.equal(isOwnSection({ name: 'xxk:rules' }), false)
})
