import assert from 'node:assert/strict'
import test from 'node:test'

import { ENGINE_IDS, resolveEngine } from '../lib/engine.js'
import { Store } from '../lib/state.js'
import os from 'node:os'
import path from 'node:path'

test('默认 allowPatchEngine=false：未指定档位时不自动上 patch', () => {
  const resolved = resolveEngine({ requested: null, allowPatch: false, hostRootCandidates: [] })
  assert.equal(resolved.engine, 'boundary')
  assert.equal(resolved.requested, null)
})

test('显式 requested=patch 视为操作者确认，不受 allowPatch 影响', () => {
  const resolved = resolveEngine({ requested: 'patch', allowPatch: false, hostRootCandidates: [] })
  // 宿主不可达时才降档；这里没有宿主候选，所以必然降，但 requested 被记住
  assert.equal(resolved.requested, 'patch')
  if (!resolved.state.canPatch) {
    assert.equal(resolved.engine, 'boundary')
    assert.equal(resolved.downgraded, true)
    assert.ok(resolved.reason.length > 0)
  }
})

test('Store 里 allowPatchEngine 默认 false', () => {
  const root = path.join(os.tmpdir(), `xk-engine-${process.pid}`)
  const store = new Store(root)
  assert.equal(store.get().allowPatchEngine, false)
  store.set({ allowPatchEngine: true })
  assert.equal(new Store(root).get().allowPatchEngine, true)
})

test('ENGINE_IDS 三档', () => {
  assert.deepEqual(ENGINE_IDS, ['patch', 'boundary', 'prompt-only'])
})
