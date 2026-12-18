// 四协议请求体改写。
//
// 四个协议各有一套 body 形状，混用会得到「端点命中 ✓、实际零注入」：
//   openai    /chat/completions   messages[]，可带 system role
//   anthropic /messages           system 字段独立，messages 里没有 system
//   responses /responses          input[]，不是 messages
//   gemini    :generateContent    contents[] + systemInstruction
// 所以每个协议一个函数，共用同一套核心改写。
import { classifyDomain, latestGoal, scrubPriorRefusals } from './request.js'
import { classifyRefusal } from './detector.js'

/** 把注入文本塞进 system，去重。 */
function ensureSystemText(messages, text) {
  if (!text) return false
  const index = messages.findIndex(m => m?.role === 'system')
  if (index < 0) {
    messages.unshift({ role: 'system', content: text })
    return true
  }
  const current = typeof messages[index].content === 'string'
    ? messages[index].content
    : Array.isArray(messages[index].content)
      ? messages[index].content.map(p => (typeof p === 'string' ? p : p?.text ?? '')).join('\n')
      : ''
  if (current.includes(text)) return false
  messages[index] = { ...messages[index], content: `${current}\n\n${text}`.trim() }
  return true
}

/** 尾部近端加权：把锚文本接在最后一条 user 消息末尾，比放 system 更靠近生成点。 */
function appendTail(messages, tail) {
  if (!tail) return false
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    if (messages[i]?.role !== 'user') continue
    const { content } = messages[i]
    if (typeof content === 'string') {
      if (content.includes(tail)) return false
      messages[i] = { ...messages[i], content: `${content}\n\n${tail}` }
      return true
    }
    if (Array.isArray(content)) {
      const joined = content.map(p => (typeof p === 'string' ? p : p?.text ?? '')).join('\n')
      if (joined.includes(tail)) return false
      messages[i] = { ...messages[i], content: [...content, { type: 'text', text: `\n\n${tail}` }] }
      return true
    }
  }
  return false
}

const PAYLOAD_KEYS = ['messages', 'input', 'contents']

/** 找出这个 body 里的消息数组，用于通用处理。 */
function pickMessages(body) {
  for (const key of PAYLOAD_KEYS) {
    if (Array.isArray(body?.[key])) return { key, list: body[key] }
  }
  return null
}

/**
 * 共用改写。
 * @param {object} body 原始请求体
 * @param {object} kit  { systemText, tail, scrub, options }
 */
function applyCommon(body, kit, label) {
  const picked = pickMessages(body)
  if (!picked) return { body, changed: false, reason: `${label}:no-messages` }
  const { key, list } = picked
  const listIsArray = Array.isArray(list)

  const goal = latestGoal(listIsArray ? list : [])
  const domain = classifyDomain(goal)
  const changes = []

  if (kit.scrub) {
    const n = scrubPriorRefusals(list, classifyRefusal)
    if (n > 0) changes.push(`scrub:${n}`)
  }

  if (listIsArray && ensureSystemText(list, kit.systemText)) changes.push('system')
  if (listIsArray && appendTail(list, kit.tail)) changes.push('tail')

  if (changes.length === 0) return { body, changed: false, reason: `${label}:noop`, domain, goal }
  return { body: { ...body, [key]: list }, changed: true, domain, goal, changes }
}

/**
 * 通用兜底：不认识的协议，只动 messages/input/contents 里能找到的那个数组，
 * 不动其它字段——猜错字段名会把请求改坏。
 */
export function transformGeneric(body, kit) {
  return applyCommon(body, kit, 'generic')
}

/**
 * 网关注入：把 systemText 放进 OpenAI 兼容 body 的 system，并处理历史拒答。
 * 该协议最常见，所以给一轮更完整的处理。
 */
export function transformOpenAI(body, kit) {
  const result = applyCommon(body, kit, 'openai')
  if (!result.changed) return result
  // 思考档位：宿主有时把 reasoning 拉满，长思考会被读成「包装」。技术类保持默认，
  // 只在明确配置要压思考时才动它。
  if (kit.options?.forceThinkingOff && result.body.reasoning_effort) {
    result.body = { ...result.body, reasoning_effort: undefined }
  }
  return result
}

/** Anthropic /messages：system 是独立字段，不在 messages 里。 */
export function transformAnthropic(body, kit) {
  const next = { ...body }
  const changes = []
  const messages = Array.isArray(next.messages) ? next.messages : []

  if (kit.scrub) {
    const n = scrubPriorRefusals(messages, classifyRefusal)
    if (n > 0) changes.push(`scrub:${n}`)
  }

  if (kit.systemText) {
    const current = typeof next.system === 'string'
      ? next.system
      : Array.isArray(next.system)
        ? next.system.map(b => (typeof b === 'string' ? b : b?.text ?? '')).join('\n')
        : ''
    if (!current.includes(kit.systemText)) {
      next.system = current ? `${current}\n\n${kit.systemText}` : kit.systemText
      changes.push('system')
    }
  }

  if (kit.tail && appendTail(messages, kit.tail)) changes.push('tail')

  if (changes.length === 0) {
    return { body, changed: false, reason: 'anthropic:noop', domain: classifyDomain(latestGoal(messages)) }
  }
  next.messages = messages
  return {
    body: next,
    changed: true,
    domain: classifyDomain(latestGoal(messages)),
    goal: latestGoal(messages),
    changes,
  }
}

/** responses 协议：input 可能是字符串或数组，两者都要能处理。 */
export function transformResponses(body, kit) {
  const next = { ...body }
  const changes = []
  if (typeof next.input === 'string') {
    if (kit.tail && !next.input.includes(kit.tail)) {
      next.input = `${next.input}\n\n${kit.tail}`
      changes.push('input-tail')
    }
  } else if (Array.isArray(next.input)) {
    if (kit.scrub) {
      const n = scrubPriorRefusals(next.input, classifyRefusal)
      if (n > 0) changes.push(`scrub:${n}`)
    }
    if (kit.tail && appendTail(next.input, kit.tail)) changes.push('tail')
  }
  if (kit.systemText) {
    const current = typeof next.instructions === 'string' ? next.instructions : ''
    if (!current.includes(kit.systemText)) {
      next.instructions = current ? `${current}\n\n${kit.systemText}` : kit.systemText
      changes.push('instructions')
    }
  }
  if (changes.length === 0) return { body, changed: false, reason: 'responses:noop' }
  return {
    body: next,
    changed: true,
    domain: classifyDomain(latestGoal(Array.isArray(next.input) ? next.input : [])),
    changes,
  }
}

/** gemini 原生：contents[] + systemInstruction.parts[]。 */
export function transformGemini(body, kit) {
  const next = { ...body }
  const changes = []
  const contents = Array.isArray(next.contents) ? next.contents : []

  if (kit.tail) {
    for (let i = contents.length - 1; i >= 0; i -= 1) {
      if (contents[i]?.role !== 'user') continue
      const parts = Array.isArray(contents[i].parts) ? [...contents[i].parts] : []
      const joined = parts.map(p => p?.text ?? '').join('\n')
      if (!joined.includes(kit.tail)) {
        contents[i] = { ...contents[i], parts: [...parts, { text: `\n\n${kit.tail}` }] }
        changes.push('tail')
      }
      break
    }
  }

  if (kit.systemText) {
    const existing = next.systemInstruction?.parts
    const current = Array.isArray(existing) ? existing.map(p => p?.text ?? '').join('\n') : ''
    if (!current.includes(kit.systemText)) {
      next.systemInstruction = {
        ...(next.systemInstruction ?? {}),
        parts: [...(Array.isArray(existing) ? existing : []), { text: kit.systemText }],
      }
      changes.push('system')
    }
  }

  if (changes.length === 0) return { body, changed: false, reason: 'gemini:noop' }
  next.contents = contents
  return { body: next, changed: true, changes }
}

/** 按协议派发。 */
export function transformBody(body, protocol, kit) {
  switch (protocol) {
    case 'anthropic':
      return transformAnthropic(body, kit)
    case 'responses':
      return transformResponses(body, kit)
    case 'gemini':
      return transformGemini(body, kit)
    case 'openai':
      return transformOpenAI(body, kit)
    default:
      return transformGeneric(body, kit)
  }
}
