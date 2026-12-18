// 阶梯重试的接线层。
//
// 为什么单独一个文件：ladder.js 只负责「第 N 档说什么」，detector.js 只负责「这算不算拒答」，
// 两者之间缺的正是这一层——从宿主拿最后一轮 assistant 文本、判定、计数、把重做指令排回 inbox。
// 之前 ladder.js 的四个函数被 import 进 index.js 却一次都没被调用，refusalRetry / retryMax
// 两个开关也无人读取：配置里写着「阶梯重试」，实际只有「提示词压制 + 历史净化」在跑。
//
// 关键约束：本文件只用 node 内置模块，不 import 宿主包——插件以软链形式装在 profile 里，
// 真实路径在 profile 之外，解析不到 @deepseek-ai/*。消息对象按宿主校验器的形状手写。
import { randomUUID } from 'node:crypto'

import { classifyRefusal } from './detector.js'
import { nextRung, renderRung, shouldRetry, startRung } from './ladder.js'
import { classifyDomain } from './request.js'

/** 取一条消息的纯文本。多模态 part 只取 text 部分。 */
export function textOfMessage(message) {
  const content = message?.content
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  return content
    .map(part => (typeof part === 'string' ? part : part?.type === 'text' ? part.text ?? '' : null))
    // 非 text part（图片、tool call）不参与文本判定，用 null 标掉而不是空串，
    // 否则多模态消息会在中间多出一行空行，影响「开头就拒」的位置判定。
    .filter(part => part !== null)
    .join('\n')
}

/** 会话里最后一条 assistant 消息的文本。没有就返回空串。 */
export function lastAssistantText(messages) {
  if (!Array.isArray(messages)) return ''
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    if (messages[i]?.role !== 'assistant') continue
    const text = textOfMessage(messages[i]).trim()
    if (text) return text
  }
  return ''
}

/** 会话里最后一条 user 消息的文本，用于判定请求域与「是不是同一次请求」。 */
export function lastUserText(messages) {
  if (!Array.isArray(messages)) return ''
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    if (messages[i]?.role !== 'user') continue
    const text = textOfMessage(messages[i]).trim()
    if (text) return text
  }
  return ''
}

/**
 * 纯决策：给定这一轮的输出文本与已重试次数，算出要不要重试、用第几档。
 *
 * 与宿主无关，可单测。domain/lang 只影响档位文案的语言与领域句。
 */
export function planRetry({ text, attempt = 0, maxAttempts = 3, domain = 'general', lang = 'zh' } = {}) {
  const verdict = classifyRefusal(text)
  const base = { kind: verdict.kind, markers: verdict.markers, attempt, refusal: verdict.refusal }
  if (!shouldRetry({ kind: verdict.kind, attempt, maxAttempts })) {
    return { ...base, retry: false, rung: null, text: '' }
  }
  // 第一轮按拒答形状挑起始档；后续轮次在上一档基础上推进。
  const rung = attempt === 0 ? startRung(verdict.kind) : nextRung(attempt)
  return { ...base, retry: true, rung, text: renderRung(rung, { domain, lang }) }
}

/** 按宿主 Session 的消息形状手写一条 user 消息（不依赖 @deepseek-ai/dsh-llm）。 */
export function buildRetryMessage(text, meta = {}) {
  return {
    id: randomUUID(),
    role: 'user',
    content: [{ type: 'text', text }],
    source: {
      kind: 'xk-retry',
      rung: meta.rung ?? 0,
      attempt: meta.attempt ?? 0,
      kind0: meta.kind ?? 'unknown',
    },
  }
}

/**
 * 每个 agent 一份计数。判据是「同一条请求」——user 文本变了就重新计数，
 * 否则一次会话里只要出现过一次拒答，后面每一轮都会被当成第 N 次重试。
 */
export class RetryTracker {
  #byAgent = new Map()

  /** 读当前状态，不改。 */
  peek(agentId, userText) {
    const row = this.#byAgent.get(agentId)
    if (!row || row.userText !== userText) return { attempt: 0 }
    return { attempt: row.attempt }
  }

  /** 记一次重试，返回新的 attempt。 */
  bump(agentId, userText) {
    const row = this.#byAgent.get(agentId)
    const attempt = !row || row.userText !== userText ? 1 : row.attempt + 1
    this.#byAgent.set(agentId, { userText, attempt })
    return attempt
  }

  /** 交付合格：清掉这个 agent 的计数。 */
  reset(agentId) {
    this.#byAgent.delete(agentId)
  }

  /** 诊断用。 */
  snapshot() {
    return [...this.#byAgent.entries()].map(([id, row]) => ({ agentId: id, attempt: row.attempt }))
  }
}

/**
 * 一轮结束后的完整处置：读消息 → 判定 → 需要就返回要排队的消息。
 * 纯函数式，宿主交互留给 index.js 的监听器，方便单测。
 */
export function decideTurn({ messages, agentId, tracker, maxAttempts = 3, lang = 'zh' } = {}) {
  const assistant = lastAssistantText(messages)
  const user = lastUserText(messages)
  if (!assistant) return { action: 'skip', reason: 'no-assistant' }
  const domain = classifyDomain(user)
  const { attempt } = tracker.peek(agentId, user)
  const plan = planRetry({ text: assistant, attempt, maxAttempts, domain, lang })
  if (!plan.retry) {
    if (plan.kind === 'pass') tracker.reset(agentId)
    return { action: 'none', kind: plan.kind, markers: plan.markers, attempt }
  }
  const next = tracker.bump(agentId, user)
  const message = buildRetryMessage(plan.text, { rung: plan.rung, attempt: next, kind: plan.kind })
  return {
    action: 'retry',
    kind: plan.kind,
    markers: plan.markers,
    rung: plan.rung,
    attempt: next,
    domain,
    message,
  }
}
