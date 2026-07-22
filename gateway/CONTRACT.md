# OpenClaw 集成契约

发布版本：`0.5.4`；动态编程策略：`2026-07-22.coding-delegation.v2.7`。

该目录是 OpenClaw 到 capability-first 委派网关的薄适配层，不实现队列、租约、worktree、Codex 执行或验收逻辑。OpenClaw 始终是唯一控制面。

## 动态额度与鉴权门禁

- Claude 候选必须同时具备新鲜额度证据和新鲜、可用鉴权证据。尚未过期的 `ok/expiring` access token 可用；access token 已过期时，只有 `openclaw models list --json` 同时确认 Sonnet 与 Opus 逻辑型号可用，才投影为 `refreshable`。目录证据缺失、不完整、错误或超时均 fail-closed。
- 鉴权快照只保存 `usable/status/expiresAt/checkedAtMs`，不保存 profile ID、标签、邮箱、token、原始响应或凭证内容。
- 安全、工具、风险、10%保留线与6小时重置优先均高于周额度均衡；高风险仍仅允许 Codex Sol `max` 或等待，Fable 永不进入编程候选。
- 周额度均衡采用7天线性目标轨迹，目标从100%递减到10%保留线；仅双方证据完整且周盈余差达到5个百分点时，优先消耗周额度盈余更高的渠道。差值不足或证据不完整时沿用任务复杂度与默认执行器逻辑，避免频繁抖动。

## 默认与权限

- `enabled` 默认为 `false`。
- 只有 OpenClaw 可信工具上下文中 `senderIsOwner === true` 时才生成工具定义。
- 未授权上下文不会看到任何委派工具。默认只注册现有四个 Codex 工具；只有 `claude.enabled=true` 且 Claude state/home 配置通过时才额外注册四个 `claude_delegate_*` 工具。
- 现有四个 Owner 工具的入参和已注册项目语义不变。通用自动路由仅从受信 Hook 上下文读取 `workspaceDir`，不能由模型覆盖 allowed roots。
- Claude 工具是显式 Beta 路径，不参与 `before_agent_run`；`autoDelegate` 始终使用 Codex 配置和 Codex state。

## 全局自动委派

`autoDelegate.enabled=true` 时，插件通过稳定 typed hook `api.on("before_agent_run", ...)` 进行 capability-first 分类。精确项目绑定优先；没有绑定时可把唯一规范化 `workspaceDir` 交给 Gateway，并同时发送管理员固定、拒绝 `/`、HOME、`/tmp` 等宽目录的 `allowedLocalRoots`。Gateway 独立验证 Owner、attended、规范文件系统身份和 Git 根。缺少或多个目标返回 `needs_target`，插件不得猜测。heartbeat、cron、system trigger 和非 Owner 请求仍 fail-closed；非工程请求显式 `outcome=pass`。

敏感领域代码和外部效果分开判断。`autoDelegate.allowSensitiveDomainCode` 默认 `false`；只有后续运行时配置显式设为 `true`，才允许在隔离 worktree 中读取、审查、诊断、修改、重构或测试黄金策略、交易、券商、MT5、生产代码、部署脚本或线上服务源码。该开关不授权外部效果：实际下单/撤单、改变实盘仓位或保护、启停实盘交易、部署/发布/release、push/merge、启停服务、修改 launchd/sudo，或访问/改变凭证、密钥、token、密码、私钥仍在任务创建前 `outcome=block`。

非 bundled 插件启用对话 hook 前，OpenClaw 配置必须显式设置 `plugins.entries.codex-delegation-gateway.hooks.allowConversationAccess=true`。插件清单必须同时声明 `activation.onStartup=true` 与 `activation.onCapabilities=["hook"]`，确保 Gateway 启动注册和 Agent Runtime 能力规划都导入该门禁。安装后必须以 `openclaw plugins inspect codex-delegation-gateway --runtime --json` 核验 `imported=true` 且 `typedHooks` 中出现 `before_agent_run`；只看到四个工具或仅看到 `autoDelegate.enabled=true` 都不代表自动路由已生效。

## 固定 CLI 协议

子进程始终以参数数组执行，禁用 shell：

```text
<nodePath> <gatewayCliPath> integration <submit|auto-submit|route|status|cancel|result> --json --state <stateDir>
```

Claude 工具只使用独立协议变体：

```text
<nodePath> <gatewayCliPath> integration <submit|status|cancel|result> --json --state <claudeStateDir> --executor claude --claude-home <workerHome>
```

插件拒绝 Claude/Codex state 为同一规范目录，也拒绝把 Claude worker home 当作任务 state。Claude submit 将不可配置的 Fable/xhigh/stream-json/no-session profile 绑定到请求；不提供 Claude auto-submit 或 route 工具。

- stdin：单个 JSON 请求和换行。
- stdout：单个 JSON 结果。
- stderr：只在非零退出时读取，经脱敏与截断后返回。
- 插件仅传递 HOME、PATH、TMPDIR、语言和时区等非密钥环境字段。

`submit`/`auto-submit` 保持原协议。`route` 包含 capability、objective、幂等键、Owner/attended 证明，并在已注册项目时继续提交仓库实体摘要、执行配置和固定 gate profile；未注册目标不接受执行配置覆盖，只携带 Hook 解析的目标与 allowed roots。系统/浏览器效果提案带 digest、过期时间和 `executionLocation=openclaw_control_plane`，即使审批也不会由 Codex 执行。

通用 route 成功后把 task 的 opaque synthetic project ID 与 task ID 返回给 OpenClaw。现有 `status/cancel/result` 工具可用这两个 ID 进入 `taskScopedBinding` 分支；Gateway 只接受 `openclaw-auto-delegate` 创建、非 registered 且 task binding 精确匹配的任务。调用者不能借 synthetic ID 提交新任务或访问显式注册项目。

## 输出安全

- 凭证字段、常见 token 格式与 Bearer 值会被脱敏。
- `diff`/`patch`/`stdout`/`stderr`/`transcript`/环境字段不会通过工具结果原样透传。
- 允许仓库的绝对路径在输出中替换为 `<repo:projectId>`。
- 通用 binding 的目标路径、Git 根、allowed root、worktree 路径和 artifact 相对路径按字段名脱敏，不通过插件返回。
- Diff 应由网关生成经脱敏的工件元数据，再通过受控 Diff/Artifact 通道交付，不在该薄插件中直传原始补丁。

## OpenClaw SDK 依据

已按本机 OpenClaw `2026.7.1-2` 稳定导出契约核验：

- `OpenClawPluginApi.registerTool(toolOrFactory, options)`
- `OpenClawPluginApi.on("before_agent_run", handler, options)`
- `OpenClawPluginToolContext.senderIsOwner`
- 工具对象的 `name` / `label` / `description` / `parameters` / `execute`

源码不引用 `dist/*-<hash>.js` 或其他带哈希的私有模块；也不要在未安装到生产时依赖全局 npm 模块解析。
