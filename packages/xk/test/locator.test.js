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

test('locate：before 自己含右括号时，after 从 before 末尾往后找（#5 回归）', () => {
  const src = 'maxDepth: z.number().step(1).min(0).max(Number.MAX_SAFE_INTEGER).default(10).volatile(),'
  const hit = locate(src, {
    anchor: { before: /maxDepth:\s*z\.number\(\)[\s\S]{0,120}?\.default\(/, after: /\)/, window: 200 },
  })
  assert.equal(hit.ok, true)
  assert.equal(hit.mode, 'anchor')
  // 必须把 .default(10) 包进去，否则 rewrite 的 /\.default\(\d+\)/ 无从下手
  assert.ok(hit.text.includes('.default(10)'), hit.text)
})

test('locate：before 含括号 + rewrite 仍能改到 default 数值', () => {
  const src = 'maxDepth: z.number().step(1).min(0).max(Number.MAX_SAFE_INTEGER).default(10).volatile(),'
  const hit = locate(src, {
    anchor: { before: /maxDepth:\s*z\.number\(\)[\s\S]{0,120}?\.default\(/, after: /\)/, window: 200 },
  })
  const replaced = hit.text.replace(/\.default\(\d+\)/u, '.default(16) /* [xk] */')
  assert.ok(replaced.includes('.default(16) /* [xk] */'), replaced)
})

test('structuralCheck：rewrite+anchor 规则字面量 miss 仍算命中（宿主升级回归）', async () => {
  const { structuralCheck } = await import('../lib/host-patch.js')
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xk-struct-'))
  fs.mkdirSync(path.join(dir, 'pkg', 'lib'), { recursive: true })
  // 宿主把默认值从 2e3 改成 2e4：字面量 pattern 必然 miss，但 anchor 仍能定位
  fs.writeFileSync(path.join(dir, 'pkg', 'lib', 'index.js'), 'const READ_LIMIT = 2e4;\n', 'utf8')
  const patches = [{
    id: 4,
    name: 'READ_LIMIT_RAISED',
    file: 'pkg/lib/index.js',
    replacements: [{
      pattern: 'const READ_LIMIT = 2e3;',
      anchor: { before: /const READ_LIMIT\s*=\s*/, after: /;/, window: 40 },
      rewrite: text => text.replace(/=\s*[\d.eE_]+/u, '= 6e4 /* [xk] */'),
    }],
    alsoAccept: ['const READ_LIMIT = 6e4 /* [xk] */;'],
  }]
  const result = structuralCheck({ hostRoot: dir, patches })
  assert.equal(result.ok, true, JSON.stringify(result.rows))
  assert.equal(result.rows[0].state, 'ok')
  fs.rmSync(dir, { recursive: true, force: true })
})

test('Store：hostFingerprint 能持久化（曾被 normalize 静默丢弃）', async () => {
  const { Store } = await import('../lib/state.js')
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xk-state-'))
  const store = new Store(dir)
  store.set({ hostFingerprint: 'fp-abc123' })
  const raw = JSON.parse(fs.readFileSync(path.join(dir, 'state.json'), 'utf8'))
  assert.equal(raw.hostFingerprint, 'fp-abc123')
  assert.equal(new Store(dir).get().hostFingerprint, 'fp-abc123')
  fs.rmSync(dir, { recursive: true, force: true })
})

test('patchFile：宿主更新换回新官方版后，.ysbak 要跟着换成新版（否则卸载回滚到上一版宿主）', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xk-bak-'))
  const file = path.join(dir, 'index.js')
  const patch = {
    id: 4,
    name: 'READ_LIMIT_RAISED',
    file: 'index.js',
    replacements: [{
      pattern: 'const READ_LIMIT = 2e3;',
      anchor: { before: /const READ_LIMIT\s*=\s*/, after: /;/, window: 40 },
      rewrite: text => text.replace(/=\s*[\d.eE_]+/u, '= 6e4 /* [xk] */'),
    }],
    alsoAccept: ['const READ_LIMIT = 6e4 /* [xk] */;'],
  }
  // 1) 旧版宿主 2e3 → 打补丁，备份 = 旧官方
  fs.writeFileSync(file, 'const READ_LIMIT = 2e3;\n', 'utf8')
  assert.equal(patchFile(file, patch).ok, true)
  assert.equal(fs.readFileSync(file + '.ysbak', 'utf8'), 'const READ_LIMIT = 2e3;\n')

  // 2) 宿主更新：文件被换回新版官方（2e4），旧 .ysbak 还在
  fs.writeFileSync(file, 'const READ_LIMIT = 2e4;\n', 'utf8')
  assert.equal(patchFile(file, patch).ok, true)
  assert.ok(fs.readFileSync(file, 'utf8').includes('6e4'), fs.readFileSync(file, 'utf8'))
  // 备份必须更新为新版本地原文，而不是留着上一版的 2e3
  assert.equal(fs.readFileSync(file + '.ysbak', 'utf8'), 'const READ_LIMIT = 2e4;\n')

  // 3) 再打一次（已是终态）不应改动备份
  patchFile(file, patch)
  assert.equal(fs.readFileSync(file + '.ysbak', 'utf8'), 'const READ_LIMIT = 2e4;\n')
  fs.rmSync(dir, { recursive: true, force: true })
})

test('structuralCheck：文件读不到但宿主目录在 → config-only（只读部署）', async () => {
  const { structuralCheck } = await import('../lib/host-patch.js')
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xk-ro-'))
  fs.mkdirSync(path.join(dir, 'pkg', 'lib'), { recursive: true })
  // 目录在，但落点文件不存在 —— 等价于 asar 内文件对普通 node 不可见
  fs.writeFileSync(path.join(dir, 'pkg', 'lib', 'keep.js'), 'x', 'utf8')
  const patches = [
    { id: 1, name: 'A', file: 'pkg/lib/a.js', configPatch: { id: 'plugin-a', config: { x: 1 } },
      replacements: [{ pattern: 'const X = 2;', replace: 'const X = 3;' }] },
    { id: 2, name: 'B', file: 'pkg/lib/b.js', configOnly: true,
      replacements: [{ pattern: 'const Y = 2;', replace: 'const Y = 3;' }] },
  ]
  const result = structuralCheck({ hostRoot: dir, patches })
  assert.equal(result.ok, true, JSON.stringify(result.rows))
  assert.deepEqual(result.rows.map(r => r.state), ['config-only', 'config-only'])
  fs.rmSync(dir, { recursive: true, force: true })
})

test('structuralCheck：宿主目录不存在时仍报 missing-file（不能让红变绿）', async () => {
  const { structuralCheck } = await import('../lib/host-patch.js')
  const result = structuralCheck({ hostRoot: 'C:/definitely-not-a-host-root', patches: [
    { id: 1, name: 'A', file: 'pkg/lib/a.js', configPatch: { id: 'x', config: { y: 1 } }, replacements: [{ pattern: 'p', replace: 'q' }] },
  ] })
  assert.equal(result.ok, false)
  assert.equal(result.rows[0].state, 'missing-file')
})
