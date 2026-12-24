# xk-pj GitHub 发布顺序

从 1.0.0 开始，按下面顺序逐版发；每版先打 tag，再建 Release，附对应 zip。

| 顺序 | tag | Release note | 资产 |
|---|---|---|---|
| 1 | `v1.0.0` | `docs/releases/v1.0.0.md` | `xk-pj-1.0.0.zip` |
| 2 | `v1.0.1` | `docs/releases/v1.0.1.md` | `xk-pj-1.0.1.zip` |
| 3 | `v1.0.2` | `docs/releases/v1.0.2.md` | `xk-pj-1.0.2.zip` |
| 4 | `v1.0.3` | `docs/releases/v1.0.3.md` | `xk-pj-1.0.3.zip` |
| 5 | `v1.0.4` | `docs/releases/v1.0.4.md` | `xk-pj-1.0.4.zip` |

## 一、本地仓库初始化（只做一次）

```powershell
cd <repo>
git init -b main
git add .
git commit -m "release: xk-pj 1.0.0 — 初始发布"
git tag -a v1.0.0 -m "xk-pj 1.0.0"
gh repo create xk-pj --public --source=. --remote=origin --push
git push origin v1.0.0
gh release create v1.0.0 .\xk-pj-1.0.0.zip --title "v1.0.0 — 初始发布" --notes-file docs/releases/v1.0.0.md
```

## 二、逐版迭代（1.0.1 → 1.0.4）

每次把上一版的改动提交、打 tag、建 Release：

```powershell
# v1.0.1
git add -A
git commit -m "fix: 宿主默认值变更后的三处失效 (structuralCheck / locate anchor / hostFingerprint)"
git tag -a v1.0.1 -m "xk-pj 1.0.1"
git push origin main v1.0.1
gh release create v1.0.1 .\xk-pj-1.0.1.zip --title "v1.0.1 — 宿主默认值变更后的三处失效修复" --notes-file docs/releases/v1.0.1.md

# v1.0.2
git add -A
git commit -m "fix: 宿主升级后 .ysbak 过期 / 降档丢配置补丁; add host-upgrade"
git tag -a v1.0.2 -m "xk-pj 1.0.2"
git push origin main v1.0.2
gh release create v1.0.2 .\xk-pj-1.0.2.zip --title "v1.0.2 — 宿主升级的两个坑 + host-upgrade 工具" --notes-file docs/releases/v1.0.2.md

# v1.0.3
git add -A
git commit -m "feat: DSH 0.3.0-rc.4 app.asar 只读宿主适配 (config-only)"
git tag -a v1.0.3 -m "xk-pj 1.0.3"
git push origin main v1.0.3
gh release create v1.0.3 .\xk-pj-1.0.3.zip --title "v1.0.3 — DSH 0.3.0-rc.4 app.asar 只读宿主适配" --notes-file docs/releases/v1.0.3.md
```

## 三、每个版本的改动摘要（提交信息用）

| 版本 | 提交信息 |
|---|---|
| v1.0.0 | `release: xk-pj 1.0.0 — 初始发布：四层破甲 + 三档引擎 + 阶梯重试 + 一键分发` |
| v1.0.1 | `fix: 宿主默认值变更后的三处失效 (structuralCheck / locate anchor / hostFingerprint)` |
| v1.0.2 | `fix: 宿主升级后 .ysbak 过期 + 降档丢配置补丁; add host-upgrade` |
| v1.0.3 | `feat: DSH 0.3.0-rc.4 app.asar 只读宿主适配 (config-only)` |
| v1.0.4 | `chore: DSH 0.3.0-rc.5 核验（零改动）+ patchStatus 误报修复` |

> 注：这五版的 zip 都放在工作区根目录；1.0.0–1.0.2 的 zip 前几轮已清理，可按各版 Release note 的「修改文件」在源码上回退重建。
