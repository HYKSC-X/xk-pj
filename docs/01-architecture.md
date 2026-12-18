# 01 · 架构

## 四层

| 层 | 挂点 | 依赖宿主内部结构 | 可单独关 |
|---|---|---|---|
| 提示词层 | `systemPrompt.section/context` | 否（公开服务） | 是 |
| 装配改写层 | `system-prompt/assemble` waterfall | 是（事件名） | 是（`rewriteAssemble`） |
| 请求层 | 全局 `fetch` 包装 | 否（标准 fetch） | 是（`requestTransport`） |
| 宿主补丁层 | `@deepseek-ai/*` 源码/config | 是（字面量+锚点） | 是（降档到 boundary） |

另有横切的 **阶梯重试**：`agent/turn-stopping` → 判定最后一条 assistant → 拒答则把重做指令塞回 `next-step`。

## 数据流（一次模型请求）

1. 宿主装配 system prompt → `system-prompt/assemble` → 我们的段置顶、身份句剥离。
2. 宿主用 `fetch` 发请求 → 请求层 dispatcher → 四协议 body 改写（system 注入 + 尾部近锚 + 清历史拒答）。
3. 模型回完 → `agent/turn-stopping` → `classifyRefusal` → 拒答则按档位排重做消息。

## 状态

全部落在 `<DSH_HOME>/xk-pj/`：`state.json`（配置）、`audit.jsonl`（账本）、`apply.jsonl`（补丁记录）、`DRIFT.md`（宿主漂移报告）。
