# Concurrency limit v0.1.0

CLIProxyAPI v8 原生插件首版：按凭据（auth）限制在途并发。凭据满了时只拒绝这一个凭据，由 CPA 按自己的路由策略换下一个候选；所有候选都满时返回标准 429。不接管调度、不读取请求体、不修改 CPA 核心。

## 功能

- 每个凭据两个名额池：准入池（首次来的请求）+ 粘性池（同一会话或其父会话 `warm_window` 内在该凭据成功执行过的请求，优先占粘性池，不足再占准入池）。
- 三级配置：单凭据 > provider > `default`；`0` 或未配置表示不限，完全不受影响；允许超卖。
- 拒绝使用 `TerminateScope: "credential"`：不冷却、不计失败、不记用量；全满时 429 + `Retry-After`，响应体按客户端协议使用 OpenAI / Claude / Gemini 格式。
- 支持所有凭据来源：OAuth/文件、`config.yaml` API key（含 openai-compatibility）、插件提供的凭据。
- count_tokens 不计数；超过 `max_lease_age` 的租约自动回收；请求路径无全表扫描。
- 中文管理页面：按 provider 分组查看在跑数并编辑上限，保存走 CPA 自带的插件配置接口，热加载不清空计数。

## 验证

- Go vet/test/race、gofmt、UI 20 项测试、交付与发布资产校验。
- 真实宿主 CPA v8.1.36 + 本地合成上游：两凭据分流与恢复、OpenAI/Claude 429 响应体、会话粘性占粘性池、未配置凭据不受影响、拒绝不冷却、流式在流结束时释放、管理接口与配置热更新、Responses WebSocket 多轮平衡。

## 使用与限制

- 最低 CPA v8.0.80（实测 v8.1.36）；更老的宿主上拒绝会变成整个请求直接 429。
- 被拒绝的凭据计入 CPA `max-retry-credentials`。
- 计数只在单个 CPA 进程内有效；插件出错时 CPA 会跳过插件（不限流）。
- 超卖导致的上游 429 会让凭据进入 CPA 冷却。
- Codex duplex WebSocket 同一请求的后续轮次不受本插件限制，仅受上游限流。
