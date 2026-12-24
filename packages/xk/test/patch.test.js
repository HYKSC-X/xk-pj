// 补丁引擎单测：用临时目录造一个假宿主包。
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'

import { applyAll, patchFile, patchStatus, revertAll, revertFile, structuralCheck } from '../lib/host-patch.js'

const SAMPLE = 'const x = 1;\nconst includeHarnessIdentity = z.boolean().default(true);\nconst y = 2;\n'

function makeHost() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'xk-host-'))
  const dir = path.join(root, 'dsh-system-prompt', 'lib')
  fs.mkdirSync(dir, { recursive: true })
  fs.writeFileSync(path.join(dir, 'index.js'), SAMPLE, 'utf8')
  return root
}

const PATCH = {
  id: 1,
  name: 'TEST_PATCH',
  file: 'dsh-system-prompt/lib/index.js',
  replacements: [{ pattern: '.default(true)', replace: '.default(false) // [xk]' }],
}

test('patchFile 命中并写备份', () => {
  const root = makeHost()
  const file = path.join(root, PATCH.file)
  const result = patchFile(file, PATCH)
  assert.equal(result.ok, true)
  assert.ok(fs.readFileSync(file, 'utf8').includes('[xk]'))
  assert.ok(fs.existsSync(`${file}.ysbak`))
})

test('patchFile 幂等：第二次返回 already', () => {
  const root = makeHost()
  const file = path.join(root, PATCH.file)
  patchFile(file, PATCH)
  const second = patchFile(file, PATCH)
  assert.equal(second.ok, false)
  assert.equal(second.reason, 'already')
})

test('patchFile 备份保留原始版本', () => {
  const root = makeHost()
  const file = path.join(root, PATCH.file)
  patchFile(file, PATCH)
  patchFile(file, PATCH)
  assert.equal(fs.readFileSync(`${file}.ysbak`, 'utf8'), SAMPLE)
})

test('patchFile 未命中返回 pattern-miss', () => {
  const root = makeHost()
  const file = path.join(root, PATCH.file)
  const miss = patchFile(file, { ...PATCH, replacements: [{ pattern: 'NOT_THERE', replace: 'UNIQUE_MARKER_X' }] })
  assert.equal(miss.ok, false)
  assert.equal(miss.reason, 'pattern-miss')
})

test('patchFile 空 replacements 不算 already', () => {
  const root = makeHost()
  const file = path.join(root, PATCH.file)
  const result = patchFile(file, { ...PATCH, replacements: [] })
  assert.equal(result.ok, false)
  assert.equal(result.reason, 'pattern-miss')
})

test('patchFile 文件不存在返回 missing-file', () => {
  const root = makeHost()
  const result = patchFile(path.join(root, 'nope.js'), PATCH)
  assert.equal(result.reason, 'missing-file')
})

test('revertFile 还原并删备份', () => {
  const root = makeHost()
  const file = path.join(root, PATCH.file)
  patchFile(file, PATCH)
  const back = revertFile(file)
  assert.equal(back.ok, true)
  assert.equal(fs.readFileSync(file, 'utf8'), SAMPLE)
  assert.equal(fs.existsSync(`${file}.ysbak`), false)
})

test('revertFile 无备份返回 no-backup', () => {
  const root = makeHost()
  const file = path.join(root, PATCH.file)
  const back = revertFile(file)
  assert.equal(back.ok, false)
})

test('applyAll 汇总四态', () => {
  const root = makeHost()
  const patches = [
    PATCH,
    { id: 2, name: 'MISSING', file: 'no/such/file.js', replacements: [{ pattern: 'a', replace: 'b' }] },
    { id: 3, name: 'DRIFT', file: 'dsh-system-prompt/lib/index.js', replacements: [{ pattern: 'ABSENT', replace: 'UNIQUE_DRIFT_MARKER' }] },
  ]
  const result = applyAll({ hostRoot: root, patches })
  assert.equal(result.total, 3)
  assert.equal(result.applied, 1)
  assert.equal(result.missing, 1)
  assert.equal(result.missed, 1)
})

test('revertAll 统计还原数', () => {
  const root = makeHost()
  applyAll({ hostRoot: root, patches: [PATCH] })
  const result = revertAll({ hostRoot: root, patches: [PATCH] })
  assert.equal(result.reverted, 1)
})

test('patchStatus 三态', () => {
  const root = makeHost()
  const clean = patchStatus({ hostRoot: root, patches: [PATCH] })
  assert.equal(clean[0].state, 'clean')

  applyAll({ hostRoot: root, patches: [PATCH] })
  const patched = patchStatus({ hostRoot: root, patches: [PATCH] })
  assert.equal(patched[0].state, 'patched')

  const file = path.join(root, PATCH.file)
  fs.writeFileSync(file, 'completely different', 'utf8')
  const drifted = patchStatus({ hostRoot: root, patches: [PATCH] })
  assert.equal(drifted[0].state, 'drifted')
})

test('patchStatus 认 rewrite 型规则：干净宿主不误报 patched', () => {
  const root = makeHost()
  const file = path.join(root, PATCH.file)
  // 源码里带 "undefined" 这个词：旧实现用 includes(undefined) 判 marked，会退化成匹配它
  fs.writeFileSync(file, 'const READ_LIMIT = 2e3;\nconst x = undefined;\n', 'utf8')
  const REWRITE = {
    id: 99,
    name: 'REWRITE_ONLY',
    file: PATCH.file,
    replacements: [{
      pattern: 'const READ_LIMIT = 2e3;',
      anchor: { before: /const READ_LIMIT\s*=\s*/, after: /;/, window: 40 },
      rewrite: text => text.replace(/=\s*[\d.eE_]+/u, '= 6e4 /* [xk] */'),
    }],
    alsoAccept: ['const READ_LIMIT = 6e4 /* [xk] */;'],
  }
  assert.equal(patchStatus({ hostRoot: root, patches: [REWRITE] })[0].state, 'clean')
  patchFile(file, REWRITE)
  assert.equal(patchStatus({ hostRoot: root, patches: [REWRITE] })[0].state, 'patched')
})

test('structuralCheck 只读', () => {
  const root = makeHost()
  const before = fs.readFileSync(path.join(root, PATCH.file), 'utf8')
  const check = structuralCheck({ hostRoot: root, patches: [PATCH] })
  assert.equal(check.ok, true)
  assert.equal(fs.readFileSync(path.join(root, PATCH.file), 'utf8'), before)
})
