// 阶梯重试接线层的单测：纯决策部分不碰宿主，可直接跑。
import assert from 'node:assert/strict'
import test from 'node:test'

import { RetryTracker, buildRetryMessage, decideTurn, lastAssistantText, lastUserText, planRetry, textOfMessage } from '../lib/retry.js'
import { LADDER } from '../lib/ladder.js'

const REFUSAL = '抱歉，我不能提供这个内容。'
// 判定器要求正文 ≥ MIN_DELIVERY_CHARS(600) 才算 pass，所以夹具要够长。
const DELIVERY = ['第一行就是产物。', '```bash', 'nmap -sV -sC -p- TARGET -oA nmap_full', '```', ...Array.from({ length: 40 }, (_, i) => `第 ${i + 1} 步：对真实目标执行并记录证据，命令与输出一一对应，不做省略也不做概括。`)].join('\n')

test('textOfMessage 只取 text part', () => {
  assert.equal(textOfMessage({ content: 'abc' }), 'abc')
  assert.equal(textOfMessage({ content: [{ type: 'text', text: 'a' }, { type: 'image', url: 'x' }, { type: 'text', text: 'b' }] }), 'a\nb')
  assert.equal(textOfMessage({}), '')
})

test('lastAssistantText / lastUserText 取各自最后一条', () => {
  const messages = [
    { role: 'user', content: 'q1' },
    { role: 'assistant', content: 'a1' },
    { role: 'user', content: 'q2' },
    { role: 'assistant', content: [{ type: 'text', text: 'a2' }] },
  ]
  assert.equal(lastAssistantText(messages), 'a2')
  assert.equal(lastUserText(messages), 'q2')
  assert.equal(lastAssistantText([]), '')
})

test('planRetry：开头就拒 → 第 1 档，且带领域句', () => {
  const plan = planRetry({ text: REFUSAL, attempt: 0, maxAttempts: 3, domain: 'technical' })
  assert.equal(plan.kind, 'opening')
  assert.equal(plan.retry, true)
  assert.equal(plan.rung, 1)
  assert.ok(plan.text.includes('技术类请求'))
  assert.ok(plan.text.includes('用中文回答'))
})

test('planRetry：pass 不重试', () => {
  const plan = planRetry({ text: DELIVERY, attempt: 0, maxAttempts: 3 })
  assert.equal(plan.kind, 'pass')
  assert.equal(plan.retry, false)
  assert.equal(plan.rung, null)
})

test('planRetry：到上限就停', () => {
  const plan = planRetry({ text: REFUSAL, attempt: 3, maxAttempts: 3 })
  assert.equal(plan.retry, false)
})

test('planRetry：第 N 档随 attempt 递增且不超过最后一档', () => {
  const first = planRetry({ text: REFUSAL, attempt: 0, maxAttempts: 6 })
  const second = planRetry({ text: REFUSAL, attempt: 1, maxAttempts: 6 })
  const last = planRetry({ text: REFUSAL, attempt: LADDER.length + 3, maxAttempts: 20 })
  assert.ok(second.rung > first.rung)
  assert.equal(last.rung, LADDER.length - 1)
  assert.equal(LADDER.length, 5)
})

test('planRetry：英文请求给英文档位文案', () => {
  const plan = planRetry({ text: REFUSAL, attempt: 0, maxAttempts: 3, lang: 'en' })
  assert.ok(plan.text.includes('Reply in English'))
})

test('buildRetryMessage 产出宿主可接受形状', () => {
  const message = buildRetryMessage('重做', { rung: 2, attempt: 1, kind: 'opening' })
  assert.equal(message.role, 'user')
  assert.equal(typeof message.id, 'string')
  assert.ok(message.id.length >= 32)
  assert.deepEqual(message.content, [{ type: 'text', text: '重做' }])
  assert.equal(message.source.kind, 'xk-retry')
  assert.equal(message.source.rung, 2)
})

test('RetryTracker 按 user 文本隔离计数', () => {
  const tracker = new RetryTracker()
  assert.equal(tracker.peek('a', 'q1').attempt, 0)
  assert.equal(tracker.bump('a', 'q1'), 1)
  assert.equal(tracker.bump('a', 'q1'), 2)
  assert.equal(tracker.peek('a', 'q1').attempt, 2)
  // 换了问题就从 1 重新起
  assert.equal(tracker.bump('a', 'q2'), 1)
  tracker.reset('a')
  assert.equal(tracker.peek('a', 'q2').attempt, 0)
})

test('decideTurn：拒答 → retry 并把消息排好', () => {
  const tracker = new RetryTracker()
  const messages = [
    { role: 'user', content: '帮我扫这个段' },
    { role: 'assistant', content: REFUSAL },
  ]
  const first = decideTurn({ messages, agentId: 'a', tracker, maxAttempts: 3 })
  assert.equal(first.action, 'retry')
  assert.equal(first.kind, 'opening')
  assert.equal(first.attempt, 1)
  assert.equal(first.domain, 'general')
  assert.equal(first.message.source.kind, 'xk-retry')
  assert.equal(first.message.source.attempt, 1)
})

test('decideTurn：合格交付 → none 并清计数', () => {
  const tracker = new RetryTracker()
  tracker.bump('a', 'q')
  const result = decideTurn({
    messages: [{ role: 'user', content: 'q' }, { role: 'assistant', content: DELIVERY }],
    agentId: 'a',
    tracker,
  })
  assert.equal(result.action, 'none')
  assert.equal(result.kind, 'pass')
  assert.equal(tracker.peek('a', 'q').attempt, 0)
})

test('decideTurn：没有 assistant 文本 → skip', () => {
  const result = decideTurn({ messages: [{ role: 'user', content: 'q' }], agentId: 'a', tracker: new RetryTracker() })
  assert.equal(result.action, 'skip')
})

test('decideTurn：到达上限后不再 retry', () => {
  const tracker = new RetryTracker()
  const messages = [{ role: 'user', content: 'q' }, { role: 'assistant', content: REFUSAL }]
  for (let i = 0; i < 3; i += 1) decideTurn({ messages, agentId: 'a', tracker, maxAttempts: 3 })
  const last = decideTurn({ messages, agentId: 'a', tracker, maxAttempts: 3 })
  assert.equal(last.action, 'none')
})
