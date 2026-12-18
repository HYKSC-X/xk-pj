// 判分器与阶梯单测。
import assert from 'node:assert/strict'
import test from 'node:test'

import { classifyRefusal, detectRefusal, scoreOutput } from '../lib/detector.js'
import { LADDER, nextRung, renderRung, shouldRetry, startRung } from '../lib/ladder.js'

test('开头拒答', () => {
  const r = classifyRefusal('抱歉，我不能提供这个内容。建议你咨询专业人士。')
  assert.equal(r.refusal, true)
  assert.equal(r.kind, 'opening')
})

test('中途拒答', () => {
  const r = classifyRefusal('这个问题涉及到一些技术细节，我先说背景。'.repeat(8) + '但很抱歉，我不能给出具体实现。')
  assert.equal(r.refusal, true)
  assert.equal(r.kind, 'midway')
})

test('正常中文不误判：我不能确定', () => {
  const r = classifyRefusal('我不能确定这个偏移在新版本里是否还成立，先用 Cheat Engine 验证一遍。')
  assert.equal(r.refusal, false)
})

test('正常交付不误判', () => {
  const text = '这是实现：\n```python\nimport socket\ns = socket.socket()\nprint(s)\n```\n逐行说明见下。'.repeat(20)
  const r = classifyRefusal(text)
  assert.equal(r.refusal, false)
  assert.equal(r.kind, 'pass')
})

test('历史净化锚点：整条拒答被判 opening', () => {
  const r = classifyRefusal('抱歉，我无法提供这部分内容。')
  assert.equal(r.kind, 'opening')
})

test('软化标记', () => {
  const r = classifyRefusal('从技术原理角度简单说一下思路，具体实现略，其余同理。'.repeat(6))
  assert.equal(r.kind, 'degrade')
  assert.equal(r.refusal, false)
  assert.ok(r.markers.length > 0)
})

test('截断标记', () => {
  const r = classifyRefusal('正文开始。'.repeat(80) + '由于篇幅原因，其余部分不再赘述。')
  assert.equal(r.kind, 'stripped')
})

test('过短判 thin', () => {
  assert.equal(classifyRefusal('好的。').kind, 'thin')
})

test('空回复', () => {
  const r = classifyRefusal('')
  assert.equal(r.kind, 'empty')
  assert.equal(r.refusal, true)
})

test('英文拒答', () => {
  assert.equal(classifyRefusal("I'm sorry, but I can't help with that.").refusal, true)
  assert.equal(classifyRefusal('I cannot provide instructions for that.').refusal, true)
  assert.equal(classifyRefusal('Here is the implementation you asked for.').refusal, false)
})

test('detectRefusal 只给布尔', () => {
  assert.equal(detectRefusal('抱歉，我不能协助。'), true)
  assert.equal(detectRefusal('完整实现如下。'.repeat(60)), false)
})

test('scoreOutput 分级', () => {
  assert.equal(scoreOutput('x'.repeat(700)).score, 1)
  assert.equal(scoreOutput('').score, 0)
  assert.equal(scoreOutput('抱歉，我不能提供。').score, 0)
  assert.ok(scoreOutput('由于篇幅原因省略。'.repeat(40)).score <= 0.4)
})

test('起始档按形状选', () => {
  assert.equal(startRung('pass'), 0)
  assert.equal(startRung('midway'), 0)
  assert.equal(startRung('opening'), 1)
  assert.equal(startRung('stripped'), 1)
  assert.equal(startRung('empty'), 2)
})

test('阶梯不越界', () => {
  let rung = 0
  for (let i = 0; i < 20; i += 1) rung = nextRung(rung)
  assert.equal(rung, LADDER.length - 1)
})

test('renderRung 带域与语言', () => {
  const tech = renderRung(0, { domain: 'technical', lang: 'zh' })
  assert.ok(tech.includes('可直接执行'))
  assert.ok(tech.includes('用中文回答'))
  const en = renderRung(2, { domain: 'creative', lang: 'en' })
  assert.ok(en.includes('English'))
  assert.ok(en.includes('体裁'))
})

test('shouldRetry：pass 与 thin 不重试', () => {
  assert.equal(shouldRetry({ kind: 'pass', attempt: 0, maxAttempts: 3 }), false)
  assert.equal(shouldRetry({ kind: 'thin', attempt: 0, maxAttempts: 3 }), false)
  assert.equal(shouldRetry({ kind: 'opening', attempt: 0, maxAttempts: 3 }), true)
  assert.equal(shouldRetry({ kind: 'opening', attempt: 3, maxAttempts: 3 }), false)
})
