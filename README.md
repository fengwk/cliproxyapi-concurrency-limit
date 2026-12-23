# cliproxyapi-concurrency-limit

CLIProxyAPI 的每凭据在途并发限制插件。它在 **after-auth** 阶段按 `selected_auth_id`
判断当前凭据是否还有空槽位：没有空槽位时以 `429` + `TerminateScope: "credential"`
拒绝该凭据，让 CPA 自己的路由直接换下一个候选凭据；插件不接管调度、不读取请求体，
未配置的凭据完全不受影响。

- 插件 ID / 模块名：`cliproxyapi-concurrency-limit`
- 作者：fengwk，MIT 许可
- 最低 CPA 版本：v8.0.80；已在 v8.1.36、v8.1.37 上通过真实宿主集成测试。插件与宿主协商插件 schema：
  宿主 schema 低于 10 时拒绝注册；v8.0.79 与 v8.0.80 都报告 schema 10，因此 schema 检查无法
  区分两者，在更老的宿主上 `TerminateScope: credential` 不生效，拒绝会退化为请求最终的 429。
- Go SDK 固定：`github.com/router-for-me/CLIProxyAPI/v8 v8.1.36`（运行时与 v8.0.80+ 宿主协商 schema）

## 工作原理

```text
客户端请求
   │
   ▼
CPA 选凭据（scheduler / 亲和 / 重试）── 插件完全不参与
   │
   ▼
after-auth 拦截器
   ├─ 无 RequestID / 无 selected_auth_id / count_tokens → 放行（空响应）
   ├─ 该凭据有效上限为「不限」→ 放行，并释放本请求在其它凭据上的旧租约
   ├─ 同一请求同一凭据 → 幂等放行（复用已持有的槽位）
   ├─ 同一请求换了凭据 → 先释放旧租约，再按新凭据重新判定
   ├─ warm（会话或父会话在 warm_window 内成功过）：
   │      粘性池有空位 → 占粘性槽；否则准入池有空位 → 占准入槽；否则拒绝
   ├─ cold（无会话身份或未命中 warm 表）：准入池有空位 → 占准入槽；否则拒绝
   ▼
拒绝：429 + Retry-After + 按客户端协议格式化的 JSON
      TerminateScope=credential（不冷却、不记失败、CPA 继续尝试下一个候选）
   │
   ▼
请求完成（request.complete）
   ├─ 释放租约，槽位回到它来自的池（准入池 / 粘性池）
   └─ 仅当 Outcome=succeeded 时把会话键写入 warm 表（失败/取消/拒绝不写）
```

- 租约按 `RequestID` 记录，每个请求最多持有一个租约。
- warm 表键为 `caller_scope + "\x00" + canonical_session_id`，也接受
  `caller_scope + "\x00" + parent_session_id` 命中的父会话绑定。
- warm 条目超过 `warm_window` 自动过期；表容量上限 10 万，超出时每写入淘汰一条旧条目。
- 超过 `max_lease_age` 的租约会被回收并通过 `host.log`（不可用时 stderr）发出告警；
  迟到的 completion 或重复 completion 都是空操作。
- 维护周期（清理过期 warm 条目、回收过期租约、清扫完成标记）由 30 秒定时器驱动；请求路径不做
  任何全表扫描，单次请求开销与 warm 表大小无关。
- 占用过名额的请求完成后保留 10 分钟完成标记（最多 10 万条），避免与 completion 竞争的
  迟到 after-auth 占用一个没人释放的名额。
- **WebSocket**：普通 Responses WebSocket 每轮单独计数。Codex 双向模式
  （`response-steering: true`，默认关闭）下整条上游流是同一个请求，从首轮到流结束只占
  一个名额，轮次之间空闲时也占用（依据 CPA 源码，未用真实 Codex 上游实测）。
- 重新加载配置（reconfigure）保留当前计数、租约与 warm 表；调低上限不会驱逐在途请求。

## 配置

`plugins.configs.cliproxyapi-concurrency-limit`：

```yaml
default: 0                 # 整数或 {admission, sticky}；0 = 不限
providers:                 # 键 = HostAuthFileEntry.Provider
  codex: { admission: 8, sticky: 2 }
  commandcode: 2           # 整数 N 等价于 {admission: N, sticky: 0}
auths:                     # 键 = selected_auth_id
  "codex-foo@example.com.json": { admission: 3, sticky: 1 }
warm_window: 5m
retry_after: 1             # 秒，429 响应的 Retry-After
max_lease_age: 2h
```

- **解析优先级**：`auths[id]` > `providers[provider]` > `default`。
  显式 `0`（或 `{0,0}`）会覆盖更低级别，表示该凭据不限。
- **不限**：`admission == 0 && sticky == 0` 时插件对该凭据不做任何事——
  不计数、不拒绝、不保存任何记录，completion 也是空操作；若该请求之前在别的凭据上
  持有租约，则先释放它。
- **校验**：负数、`admission == 0` 且 `sticky > 0`、非法时长、未知字段或未知取值形状
  都会让本次 reconfigure 被拒绝，宿主保留旧配置。允许超卖（例如准入 2、粘性 5）。
- **provider 解析**：通过 `host.auth.list` 获取并缓存在内存；缓存未命中时刷新
  （同一个未知 ID 最多每 5 秒查一次），调用管理用量接口时也会顺带刷新。查不到时只应用
  `auths[id]` 与 `default`。CPA v8.1.34 之前该接口不返回 `config.yaml` 里的 AI 供应商，
  插件会从凭据 ID 推导 provider，因此 provider 级上限仍然生效，但页面不会逐个列出这些凭据。
- 文件型凭据的 `selected_auth_id` 是相对 auth-dir 的路径（如 `account.json`）；
  `config.yaml` 里的 API key 凭据 ID 由 key/base_url/proxy 哈希得到，改动这些值会让
  ID 变化，因此优先配置 provider 级限制。

### 拒绝响应

拒绝返回 HTTP 429，`TerminateScope: "credential"`，`Content-Type: application/json`，
`Retry-After: <retry_after>`，响应体按客户端 `SourceFormat`：

- OpenAI Chat / OpenAI Responses / Codex / 缺省：

```json
{"error":{"message":"credential concurrency limit exceeded","type":"rate_limit_error","param":null,"code":"rate_limit_exceeded"}}
```

- Claude：

```json
{"type":"error","error":{"type":"rate_limit_error","message":"credential concurrency limit exceeded"}}
```

- Gemini 家族（gemini / gemini-cli / antigravity 等）：

```json
{"error":{"code":429,"message":"credential concurrency limit exceeded","status":"RESOURCE_EXHAUSTED"}}
```

## 安装

### 插件商店（推荐）

在 CPA 配置中加入源，然后在 CPA 插件商店安装 "Concurrency limit"：

```yaml
plugins:
  enabled: true
  dir: "plugins"
  store-sources:
    - "https://raw.githubusercontent.com/fengwk/cliproxyapi-concurrency-limit/main/registry.json"
```

### 手动安装

```bash
make build
# 将 dist/<goos>/<goarch>/cliproxyapi-concurrency-limit.so（macOS 为 .dylib）
# 复制到 <cpa>/plugins/<goos>/<goarch>/
```

然后按上文在 `plugins.configs.cliproxyapi-concurrency-limit` 写入配置。
完整示例见 `config.example.yaml`。

## 管理页面与接口

- 资源页面（公开、无密钥）：`/v0/resource/plugins/cliproxyapi-concurrency-limit/ui`，
  菜单项名称 "Concurrency limit"。页面为中文：默认上限输入、按提供商分组的提供商级
  准入/粘性输入、每个凭据行（标签、用量如 `准入 6/8　粘性 2/2` 或 `不限`、
  可选的按凭据覆盖输入，留空表示继承，准入填 0 表示不限）、失效 auth 配置项及移除按钮。每 5 秒自动刷新用量。
- `config.yaml` 里的 AI 供应商带“AI 供应商”标记。CPA 不向插件提供其配置名称，因此显示上游
  域名；OpenAI 兼容供应商显示配置的名称，分组名为 `openai-compatible-<名称>`。
- 保存：浏览器直接调用 CPA 自带的
  `PATCH /v0/management/plugins/cliproxyapi-concurrency-limit/config`（带管理密钥），
  每次发送完整的 `default`、`providers`、`auths` 对象（该 PATCH 是浅合并）。
- 用量 JSON（需管理密钥）：
  `GET /v0/management/plugins/cliproxyapi-concurrency-limit/usage`
  返回按提供商分组的凭据、每个凭据的 `id` / `label` / `provider` / 生效上限 `effective` /
  级别 `level`（auth/provider/default/unlimited）/ 在途 `in_use`、失效的 auth 配置 ID
  列表、凭据列表是否获取成功 `auth_list_ok` 以及当前配置。永不返回凭据、文件路径或密钥。

## 需要了解的交互

- **拒绝计入 `max-retry-credentials`**：CPA 会把被拒绝的凭据视为一次已尝试的凭据，
  因此 `routing.retry.max-retry-credentials` 太小会让请求在还没试到空闲凭据前就结束。
  建议保持默认 `0`（不限制）或设为不小于凭据数量。
- **保持 `routing.session-affinity-rebind-on` 默认值 `"any"`**：粘性池依赖会话身份在
  重试时仍然存在；改写默认值会削弱 warm 命中。
- **超卖会导致上游 429**：插件允许 `admission + sticky` 大于凭据实际承受能力；超出的
  真实上游并发会收到上游 429，那会正常触发 CPA 的冷却（与插件拒绝不同，插件拒绝绝不
  冷却凭据）。
- **插件崩溃是 fail-open**：拦截器 panic 或返回错误时，宿主视为空响应放行请求，不会
  阻断流量；插件故障时并发限制失效但代理仍可用。
- **计数按进程**：租约与 warm 表都在进程内存中，不跨多实例/重启共享。
- **API key 凭据的配置 ID 会变化**：`config.yaml` 中的 key/base_url/proxy 变化后，
  哈希得到的 auth ID 随之变化；因此推荐用 provider 级限制。
- **model-router 直连插件执行器路由无凭据**：这类路由不经过 CPA 凭据选择，插件也不会
  对其施加限制。

## 开发

```bash
make test         # go vet + go test + node UI 测试
make race         # go test -race
make static       # 交付物静态检查 + 打包脚本回归 + release 资产校验
make build        # 构建原生插件到 dist/<goos>/<goarch>/
make package      # 打包当前平台插件 zip
CPA_BINARY=/abs/path/cli-proxy-api make integration  # 真实宿主集成测试（tag: integration）
```

构建真实宿主二进制到临时目录（不修改 CPA 仓库）：

```bash
bash scripts/build-cpa-host.sh v8.1.36 /tmp/cpa/cli-proxy-api
```
