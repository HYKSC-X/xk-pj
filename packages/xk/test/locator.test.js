// 三层定位器与宿主指纹单测：验证「宿主改数值 / 改缩进 / 改名」三种漂移下补丁仍能落。
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'

import { locate, patchFile } from '../lib/host-patch.js'
import { compareFingerprint, hostFingerprint } from '../lib/fingerprint.js'

test('locate：字面量直接命中', () => {
  const src = 'const READ_LIMIT = 2e4;'
  const hit = locate(src, { pattern: 'const READ_LIMIT = 2e4;' })
  assert.equal(hit.ok, true)
  assert.equal(hit.mode, 'literal')
})

test('locate：宿主把 2e4 写成 20000，锚点仍命中', () => {
  const src = 'const READ_LIMIT = 20000;'
  const hit = locate(src, { anchor: { before: /const READ_LIMIT\s*=\s*/, after: /;/, window: 40 } })
  assert.equal(hit.ok, true)
  assert.equal(hit.mode, 'anchor')
  assert.ok(hit.text.includes('20000'))
})

test('locate：改了缩进与空格仍命中', () => {
  const src = 'const   READ_LIMIT\n  =  2e4 ;'
  const hit = locate(src, { anchor: { before: /const\s+READ_LIMIT\s*=\s*/, after: /;/, window: 60 } })
  assert.equal(hit.ok, true)
})

test('locate：标识符改名则脱靶（这是应该报错的）', () => {
  const src = 'const MAX_READ = 2e4;'
  const hit = locate(src, { anchor: { before: /const READ_LIMIT\s*=\s*/, after: /;/, window: 40 } })
  assert.equal(hit.ok, false)
  assert.equal(hit.mode, 'miss')
})

test('locate：symbol 兜底', () => {
  const src = 'x.maxDepth: z.number().default(10)'
  const hit = locate(src, { symbol: 'maxDepth:' })
  assert.equal(hit.ok, true)
  assert.equal(hit.mode, 'symbol')
})

test('patchFile：rewrite 只改数值，宿主写法变化也能打上', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xk-anchor-'))
  const file = path.join(dir, 'index.js')
  fs.writeFileSync(file, 'const READ_LIMIT = 20000;\n', 'utf8')
  const patch = {
    id: 4,
    name: 'READ_LIMIT_RAISED',
    file: 'index.js',
    replacements: [
      {
        pattern: 'const READ_LIMIT = 2e4;',
        anchor: { before: /const READ_LIMIT\s*=\s*/, after: /;/, window: 40 },
        rewrite: text => text.replace(/=\s*[\d.eE_]+/u, '= 6e4 /* [xk] */'),
      },
    ],
  }
  const result = patchFile(file, patch)
  assert.equal(result.ok, true)
  assert.deepEqual(result.modes, ['anchor'])
  const after = fs.readFileSync(file, 'utf8')
  assert.ok(after.includes('6e4'), after)
  assert.ok(after.includes('[xk]'))
})

test('patchFile：宿主改名时报 pattern-miss，不静默', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xk-anchor-'))
  const file = path.join(dir, 'index.js')
  fs.writeFileSync(file, 'const MAX_READ = 20000;\n', 'utf8')
  const patch = {
    id: 4,
    name: 'READ_LIMIT_RAISED',
    file: 'index.js',
    replacements: [
      {
        anchor: { before: /const READ_LIMIT\s*=\s*/, after: /;/, window: 40 },
        rewrite: text => text.replace(/=\s*[\d.eE_]+/u, '= 6e4'),
      },
    ],
  }
  const result = patchFile(file, patch)
  assert.equal(result.ok, false)
  assert.equal(result.reason, 'pattern-miss')
})

test('hostFingerprint：同内容同指纹，改一字节就变', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xk-fp-'))
  fs.mkdirSync(path.join(dir, 'dsh-system-prompt', 'lib'), { recursive: true })
  const file = path.join(dir, 'dsh-system-prompt', 'lib', 'index.js')
  fs.writeFileSync(file, 'aaa', 'utf8')
  const patches = [{ id: 1, name: 'X', file: 'dsh-system-prompt/lib/index.js', replacements: [] }]
  const fp1 = hostFingerprint(dir, patches)
  const fp2 = hostFingerprint(dir, patches)
  assert.equal(fp1, fp2)
  fs.writeFileSync(file, 'aab', 'utf8')
  assert.notEqual(hostFingerprint(dir, patches), fp1)
})

test('compareFingerprint：首次运行 action=reapply', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xk-fp-'))
  fs.mkdirSync(path.join(dir, 'dsh-system-prompt', 'lib'), { recursive: true })
  fs.writeFileSync(path.join(dir, 'dsh-system-prompt', 'lib', 'index.js'), 'const x = 1;', 'utf8')
  const patches = [{ id: 1, name: 'X', file: 'dsh-system-prompt/lib/index.js', replacements: [{ pattern: 'const x = 1;', replace: 'const x = 2;' }] }]
  const first = compareFingerprint(dir, null, patches)
  assert.equal(first.firstRun, true)
  assert.equal(first.action, 'reapply')
})

test('compareFingerprint：指纹一致 action=none', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xk-fp-'))
  fs.mkdirSync(path.join(dir, 'dsh-system-prompt', 'lib'), { recursive: true })
  fs.writeFileSync(path.join(dir, 'dsh-system-prompt', 'lib', 'index.js'), 'const x = 1;', 'utf8')
  const patches = [{ id: 1, name: 'X', file: 'dsh-system-prompt/lib/index.js', replacements: [{ pattern: 'const x = 1;', replace: 'const x = 2;' }] }]
  const fp = hostFingerprint(dir, patches)
  const cmp = compareFingerprint(dir, fp, patches)
  assert.equal(cmp.changed, false)
  assert.equal(cmp.action, 'none')
})

test('compareFingerprint：落点还在 → reapply；落点丢了 → downgrade', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xk-fp-'))
  fs.mkdirSync(path.join(dir, 'dsh-system-prompt', 'lib'), { recursive: true })
  const file = path.join(dir, 'dsh-system-prompt', 'lib', 'index.js')
  const patches = [{ id: 1, name: 'X', file: 'dsh-system-prompt/lib/index.js', replacements: [{ pattern: 'const x = 1;', replace: 'const x = 2;' }] }]

  fs.writeFileSync(file, 'const x = 1;', 'utf8')
  const fp = hostFingerprint(dir, patches)

  // 改了旁边的代码，落点还在 → reapply
  fs.writeFileSync(file, 'const y = 0;\nconst x = 1;', 'utf8')
  const keep = compareFingerprint(dir, fp, patches)
  assert.equal(keep.action, 'reapply')

  // 落点被改名 → downgrade
  fs.writeFileSync(file, 'const z = 1;', 'utf8')
  const drop = compareFingerprint(dir, fp, patches)
  assert.equal(drop.action, 'downgrade')
  assert.equal(drop.drifted.length, 1)
})
