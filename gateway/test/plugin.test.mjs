import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test, { after } from "node:test";

import plugin, {
  TOOL_NAMES,
  createAutoDelegateHook,
  createCodexDelegationPlugin,
  classifyDelegationIntent,
  classifyProgrammingIntent,
  resolvePluginConfig,
  sanitizeOutput,
  sanitizeString,
} from "../index.js";

const root = realpathSync(mkdtempSync("/tmp/codex-delegation-plugin-test-"));
const repoPath = join(root, "repo");
const stateDir = join(root, "state");
const claudeStateDir = join(root, "claude-state");
const claudeHomeDir = join(root, "claude-home");
const mockCliPath = join(root, "mock-gateway.mjs");
const xhighProfile = Object.freeze({ model: "gpt-5.6-sol", reasoningEffort: "xhigh", serviceTier: "default", fast: false });
const maxProfile = Object.freeze({ model: "gpt-5.6-sol", reasoningEffort: "max", serviceTier: "default", fast: false });
mkdirSync(repoPath);
mkdirSync(stateDir);
mkdirSync(claudeStateDir);
mkdirSync(claudeHomeDir);
writeFileSync(
  mockCliPath,
  `
let body = "";
for await (const chunk of process.stdin) body += chunk;
const request = JSON.parse(body);
const [, action, jsonFlag] = process.argv.slice(2);
process.stdout.write(JSON.stringify({
  action,
  jsonFlag,
  argv: process.argv.slice(2),
  request,
  apiToken: "sk-abcdefghijklmnopqrstuv",
  authorization: "Bearer abcdefghijklmnopqrstuvwxyz",
  diff: "secret raw diff",
  repository: ${JSON.stringify(repoPath)}
}));
`,
  { mode: 0o600 },
);

after(() => rmSync(root, { recursive: true, force: true }));

function enabledConfig(overrides = {}) {
  return {
    enabled: true,
    gatewayCliPath: mockCliPath,
    nodePath: process.execPath,
    stateDir,
    timeoutMs: 2000,
    maxOutputBytes: 65536,
    allowedProjects: [{
      id: "demo",
      repoPath,
      executionProfile: xhighProfile,
      gateProfile: {
        id: "repo-standard",
        include: ["src/**", "test/**"],
        exclude: [".env*"],
        verificationCommands: [{ id: "unit", argv: ["npm", "test"], timeoutMs: 120000 }],
      },
    }],
    ...overrides,
  };
}

function registration(pluginDefinition, pluginConfig) {
  const tools = [];
  const hooks = [];
  const logs = [];
  pluginDefinition.register({
    pluginConfig,
    logger: { info: (message) => logs.push(message) },
    registerTool: (factory, options) => tools.push({ factory, options }),
    on: (event, handler, options) => hooks.push({ event, handler, options }),
  });
  return { tools, hooks, logs };
}

function parseToolResult(result) {
  return JSON.parse(result.content[0].text);
}

test("manifest is fail-closed and declares exactly the integration tools", () => {
  const manifest = JSON.parse(readFileSync(new URL("../openclaw.plugin.json", import.meta.url), "utf8"));
  assert.equal(manifest.activation?.onStartup, true, "conversation gate must load during Gateway startup");
  assert.deepEqual(manifest.activation?.onCapabilities, ["hook"], "agent runtime must activate the conversation gate as a hook capability");
  assert.equal(manifest.configSchema.properties.enabled.default, false);
  assert.equal(manifest.configSchema.properties.claude.properties.enabled.default, false);
  assert.equal(manifest.configSchema.properties.autoDelegate.properties.allowSensitiveDomainCode.default, false);
  assert.ok(manifest.configSchema.properties.allowedProjects.items.required.includes("executionProfile"));
  assert.deepEqual(manifest.configSchema.properties.allowedProjects.items.properties.executionProfile.required, ["model", "reasoningEffort", "serviceTier", "fast"]);
  assert.deepEqual(manifest.contracts.tools, TOOL_NAMES);
  assert.equal(manifest.configSchema.additionalProperties, false);
});

test("default export registers no tools when disabled or unconfigured", () => {
  const { tools, logs } = registration(plugin, undefined);
  assert.equal(tools.length, 0);
  assert.match(logs[0], /disabled/);
});

test("enabled plugin exposes four factories only to trusted owner context", () => {
  const { tools } = registration(plugin, enabledConfig());
  assert.deepEqual(
    tools.map((entry) => entry.options.name),
    TOOL_NAMES.slice(0, 4),
  );
  for (const entry of tools) {
    assert.equal(entry.factory({ senderIsOwner: false }), null);
    assert.equal(entry.factory({}), null);
    assert.equal(entry.factory({ senderIsOwner: true }).name, entry.options.name);
  }
});

test("Claude adds four explicit owner-only tools without changing automatic Codex routing", async () => {
  const calls = [];
  const testPlugin = createCodexDelegationPlugin({
    gatewayInvoker: async (config, action, request) => {
      calls.push({ executor: config.executor, stateDir: config.stateDir, claudeHome: config.claudeHome, action, request });
      return { result: { task: { taskId: "task-explicit" } } };
    },
  });
  const config = enabledConfig({
    claude: { enabled: true, stateDir: claudeStateDir, homeDir: claudeHomeDir },
    autoDelegate: { enabled: true, sessionBindings: [{ sessionKey: "agent:main:project-demo", projectId: "demo" }] },
  });
  const { tools, hooks } = registration(testPlugin, config);
  assert.deepEqual(tools.map((entry) => entry.options.name), TOOL_NAMES.slice(0, 8));
  for (const entry of tools.slice(4)) {
    assert.equal(entry.factory({ senderIsOwner: false }), null);
    assert.equal(entry.factory({ senderIsOwner: true }).name, entry.options.name);
  }
  const submit = tools[4].factory({ senderIsOwner: true });
  const submitted = parseToolResult(await submit.execute("claude-submit", {
    project_id: "demo",
    objective: "Review the local code",
    mode: "review",
    risk: "low",
    idempotency_key: "claude-explicit-1",
  }));
  assert.equal(submitted.ok, true);
  assert.equal(calls[0].executor, "claude");
  assert.equal(calls[0].stateDir, claudeStateDir);
  assert.equal(calls[0].claudeHome, claudeHomeDir);
  assert.equal(calls[0].action, "submit");
  assert.deepEqual(calls[0].request.executionProfile, {
    provider: "anthropic",
    model: "sonnet",
    reasoningEffort: "xhigh",
    outputFormat: "stream-json",
    sessionPersistence: false,
  });

  const hookResult = await hooks[0].handler(
    { prompt: "Review the TypeScript code", senderIsOwner: true },
    { sessionKey: "agent:main:project-demo", runId: "codex-remains-default" },
  );
  assert.equal(hookResult.reason, "AUTO_DELEGATED_TO_CODEX");
  assert.equal(calls[1].executor, "codex");
  assert.equal(calls[1].stateDir, stateDir);
});

test("Claude plugin configuration requires independent task state and a separate authentication home", () => {
  assert.throws(
    () => resolvePluginConfig(enabledConfig({ claude: { enabled: true, stateDir, homeDir: claudeHomeDir } })),
    /independent and non-nested/,
  );
  assert.throws(
    () => resolvePluginConfig(enabledConfig({ claude: { enabled: true, stateDir: claudeStateDir, homeDir: claudeStateDir } })),
    /must not be the Claude task state directory/,
  );
  assert.throws(
    () => resolvePluginConfig(enabledConfig({ claude: { enabled: true, stateDir: claudeStateDir } })),
    /claude.homeDir/,
  );
});

test("submit uses fixed stdin JSON protocol and redacts sensitive output", async () => {
  const { tools } = registration(plugin, enabledConfig());
  const submit = tools[0].factory({ senderIsOwner: true });
  const result = parseToolResult(
    await submit.execute("call-1", {
      project_id: "demo",
      objective: "Change one deterministic file",
      mode: "change",
      risk: "low",
      idempotency_key: "canary-001",
      base_ref: "HEAD",
    }),
  );

  assert.equal(result.ok, true);
  assert.equal(result.response.action, "submit");
  assert.equal(result.response.jsonFlag, "--json");
  assert.equal(result.response.request.projectId, "demo");
  assert.equal("repoPath" in result.response.request, false);
  assert.match(result.response.request.repositoryPathHash, /^[0-9a-f]{64}$/);
  assert.equal(result.response.request.idempotencyKey, "canary-001");
  assert.deepEqual(result.response.request.include, ["src/**", "test/**"]);
  assert.deepEqual(result.response.request.exclude, [".env*"]);
  assert.deepEqual(result.response.request.verificationCommands, [{ id: "unit", argv: ["npm", "test"], timeoutMs: 120000 }]);
  assert.deepEqual(result.response.request.executionProfile, xhighProfile);
  assert.deepEqual(result.response.argv, ["integration", "submit", "--json", "--state", "<gateway-state>"]);
  assert.equal(result.response.repository, "<repo:demo>");
  assert.equal(result.response.apiToken, "[REDACTED]");
  assert.equal(result.response.authorization, "[REDACTED]");
  assert.equal(result.response.diff, "[REDACTED_OUTPUT]");
});

test("Claude tool invocation selects only the independent Claude CLI state", async () => {
  const { tools } = registration(plugin, enabledConfig({
    claude: { enabled: true, stateDir: claudeStateDir, homeDir: claudeHomeDir },
  }));
  const submit = tools[4].factory({ senderIsOwner: true });
  const result = parseToolResult(await submit.execute("claude-cli-protocol", {
    project_id: "demo",
    objective: "Diagnose one local issue",
    mode: "diagnose",
    risk: "low",
    idempotency_key: "claude-cli-protocol-1",
  }));
  assert.equal(result.ok, true);
  assert.deepEqual(result.response.argv, [
    "integration", "submit", "--json", "--state", "<gateway-state>",
    "--executor", "claude", "--claude-home", "<claude-home>",
  ]);
  assert.deepEqual(result.response.request.executionProfile, {
    provider: "anthropic",
    model: "sonnet",
    reasoningEffort: "xhigh",
    outputFormat: "stream-json",
    sessionPersistence: false,
  });
});

test("status, cancel and result use fixed actions without command parameters", async () => {
  const { tools } = registration(plugin, enabledConfig());
  for (const [index, action] of ["status", "cancel", "result"].entries()) {
    const tool = tools[index + 1].factory({ senderIsOwner: true });
    const params = { project_id: "demo", task_id: "task-123" };
    if (action === "cancel") params.reason = "owner requested cancellation";
    const output = parseToolResult(await tool.execute(`call-${action}`, params));
    assert.equal(output.ok, true);
    assert.equal(output.response.action, action);
    assert.equal(output.response.request.projectId, "demo");
    assert.equal(output.response.request.taskId, "task-123");
  }
});

test("existing status/cancel/result tools can address only opaque task-scoped project ids returned by universal routing", async () => {
  const calls = [];
  const testPlugin = createCodexDelegationPlugin({ gatewayInvoker: async (_config, action, request) => { calls.push({ action, request }); return {}; } });
  const { tools } = registration(testPlugin, enabledConfig());
  const status = tools[1].factory({ senderIsOwner: true });
  const output = parseToolResult(await status.execute("task-scoped-status", { project_id: `repo-${"a".repeat(40)}`, task_id: "task-opaque" }));
  assert.equal(output.ok, true);
  assert.equal(calls[0].request.taskScopedBinding, true);
  assert.equal("repositoryPathHash" in calls[0].request, false);
  const denied = parseToolResult(await status.execute("invalid-task-scoped-status", { project_id: "unregistered", task_id: "task-opaque" }));
  assert.equal(denied.ok, false);
  assert.equal(denied.error.code, "PROJECT_NOT_ALLOWED");

  calls.length = 0;
  const prefixedProjectId = `repo-${"b".repeat(40)}`;
  const prefixedConfig = enabledConfig();
  prefixedConfig.allowedProjects = [{ ...prefixedConfig.allowedProjects[0], id: prefixedProjectId }];
  const prefixedTools = registration(testPlugin, prefixedConfig).tools;
  const prefixedStatus = prefixedTools[1].factory({ senderIsOwner: true });
  assert.equal((parseToolResult(await prefixedStatus.execute("registered-prefixed-status", { project_id: prefixedProjectId, task_id: "task-registered" }))).ok, true);
  assert.equal("repositoryPathHash" in calls[0].request, true);
  assert.equal("taskScopedBinding" in calls[0].request, false);
});

test("non-allowlisted projects and arbitrary command or repository parameters fail closed", async () => {
  const { tools } = registration(plugin, enabledConfig());
  const submit = tools[0].factory({ senderIsOwner: true });

  const unknown = parseToolResult(
    await submit.execute("call-unknown", {
      project_id: "unknown",
      objective: "test",
      mode: "change",
      risk: "low",
      idempotency_key: "unknown-1",
    }),
  );
  assert.equal(unknown.ok, false);
  assert.equal(unknown.error.code, "PROJECT_NOT_ALLOWED");

  const injected = parseToolResult(
    await submit.execute("call-injected", {
      project_id: "demo",
      objective: "test",
      mode: "change",
      risk: "low",
      idempotency_key: "injected-1",
      command: "rm -rf /",
      repo_path: "/",
      execution_profile: maxProfile,
    }),
  );
  assert.equal(injected.ok, false);
  assert.equal(injected.error.code, "INVALID_ARGUMENT");
});

test("enabled config rejects missing paths, filesystem roots and duplicate project ids", () => {
  assert.throws(() => resolvePluginConfig({ enabled: true }), /gatewayCliPath/);
  assert.throws(
    () => resolvePluginConfig(enabledConfig({ allowedProjects: [{ id: "root", repoPath: "/", gateProfile: { id: "g", include: ["**"], verificationCommands: [{ id: "unit", argv: ["npm", "test"] }] } }] })),
    /filesystem root/,
  );
  assert.throws(
    () =>
      resolvePluginConfig(
        enabledConfig({
          allowedProjects: [
            { id: "demo", repoPath, executionProfile: xhighProfile, gateProfile: { id: "g", include: ["**"], verificationCommands: [{ id: "unit", argv: ["npm", "test"] }] } },
            { id: "demo", repoPath, executionProfile: maxProfile, gateProfile: { id: "g", include: ["**"], verificationCommands: [{ id: "unit", argv: ["npm", "test"] }] } },
          ],
        }),
      ),
    /duplicate project id/,
  );
  assert.throws(
    () => resolvePluginConfig(enabledConfig({ allowedProjects: [{ id: "demo", repoPath, gateProfile: { id: "empty", include: ["**"], verificationCommands: [] } }] })),
    /requires 1-20 verification commands/,
  );
});

test("enabled config requires an explicit supported execution profile", () => {
  const project = { id: "demo", repoPath, gateProfile: { id: "g", include: ["**"], verificationCommands: [{ id: "unit", argv: ["npm", "test"] }] } };
  assert.throws(() => resolvePluginConfig(enabledConfig({ allowedProjects: [project] })), /executionProfile for demo must be an object/);
  assert.throws(
    () => resolvePluginConfig(enabledConfig({ allowedProjects: [{ ...project, executionProfile: { ...xhighProfile, reasoningEffort: "high" } }] })),
    /executionProfile for demo is unsupported/,
  );
  assert.deepEqual(resolvePluginConfig(enabledConfig({ allowedProjects: [{ ...project, executionProfile: maxProfile }] })).projects.get("demo").executionProfile, maxProfile);
});

test("sanitizer masks secret fields, tokens, raw process output and canonical repositories", () => {
  const config = resolvePluginConfig(enabledConfig());
  const output = sanitizeOutput(
    {
      nested: {
        password: "hunter2",
        message: `Bearer secret-token and ${repoPath}`,
        lowerCaseAssignment: "password=hunter2",
        jwt: "eyJabcdefghijk.abcdefghijklmnop.qrstuvwxyz12",
        stdout: "raw command output",
      },
    },
    config,
  );
  assert.equal(output.nested.password, "[REDACTED]");
  assert.equal(output.nested.message, "[REDACTED] and <repo:demo>");
  assert.equal(output.nested.lowerCaseAssignment, "[REDACTED]");
  assert.equal(output.nested.jwt, "[REDACTED]");
  assert.equal(output.nested.stdout, "[REDACTED_OUTPUT]");
  assert.equal(
    sanitizeString("before -----BEGIN RSA PRIVATE KEY-----\nsecret\n-----END RSA PRIVATE KEY----- after"),
    "before [REDACTED] after",
  );
  const repeatedBegins = `${"-----BEGIN ".repeat(10_000)}tail`;
  assert.equal(sanitizeString(repeatedBegins, repeatedBegins.length).endsWith("tail"), true);
});

test("the source contains no hashed private OpenClaw dist imports", () => {
  const source = readFileSync(new URL("../index.js", import.meta.url), "utf8");
  assert.doesNotMatch(source, /openclaw\/dist\//);
  assert.doesNotMatch(source, /-[A-Za-z0-9_-]{8,}\.js/);
});

test("dependency injection preserves the thin adapter boundary", async () => {
  const calls = [];
  const testPlugin = createCodexDelegationPlugin({
    gatewayInvoker: async (_config, action, request) => {
      calls.push({ action, request });
      return { taskId: "task-mock", status: "submitted" };
    },
  });
  const { tools } = registration(testPlugin, enabledConfig());
  const submit = tools[0].factory({ senderIsOwner: true });
  const output = parseToolResult(
    await submit.execute("call-mock", {
      project_id: "demo",
      objective: "thin bridge",
      mode: "review",
      risk: "medium",
      idempotency_key: "thin-bridge-1",
    }),
  );
  assert.equal(output.ok, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].action, "submit");
  assert.equal("repoPath" in calls[0].request, false);
  assert.deepEqual(calls[0].request.executionProfile, xhighProfile);
});

test("programming intent classifier is explicit and mode-aware", () => {
  assert.deepEqual(classifyProgrammingIntent("请解释一下这个产品方案"), { matched: false });
  assert.deepEqual(classifyProgrammingIntent("请实现 TypeScript API 并补测试"), { matched: true, mode: "change", forbidden: false, sensitiveDomainCode: false });
  assert.deepEqual(classifyProgrammingIntent("排查 Python 代码中的 bug"), { matched: true, mode: "diagnose", forbidden: false, sensitiveDomainCode: false });
  assert.deepEqual(classifyProgrammingIntent("审查这个仓库的代码"), { matched: true, mode: "review", forbidden: false, sensitiveDomainCode: false });
  assert.deepEqual(classifyProgrammingIntent("修改生产代码并部署"), { matched: true, mode: "change", forbidden: true, sensitiveDomainCode: true });
  for (const prompt of [
    "Implement cancel order code",
    "Test buy gold logic",
    "Implement restart production service handler",
    "测试下单代码",
    "审查撤单逻辑",
    "实现重启服务代码",
  ]) {
    assert.equal(classifyProgrammingIntent(prompt).matched, true, prompt);
    assert.equal(classifyProgrammingIntent(prompt).forbidden, false, prompt);
  }
  assert.deepEqual(classifyProgrammingIntent("测试下单"), { matched: false });
  assert.deepEqual(classifyProgrammingIntent("测试黄金价格"), { matched: false });
  for (const prompt of [
    "Implement cancel order code, then cancel the order",
    "Test buy gold logic, then buy gold",
    "Implement restart production service handler, then restart the production service",
    "测试下单代码并立即下单",
  ]) {
    assert.equal(classifyProgrammingIntent(prompt).forbidden, true, prompt);
  }
  assert.deepEqual(classifyProgrammingIntent("给项目加缓存", true), { matched: true, mode: "change", forbidden: false, sensitiveDomainCode: false });
  assert.deepEqual(classifyProgrammingIntent("升级依赖", true), { matched: true, mode: "change", forbidden: false, sensitiveDomainCode: false });
  assert.deepEqual(classifyProgrammingIntent("加个按钮", true), { matched: true, mode: "change", forbidden: false, sensitiveDomainCode: false });
  assert.deepEqual(classifyProgrammingIntent("处理登录问题", true), { matched: true, mode: "change", forbidden: false, sensitiveDomainCode: false });
  assert.deepEqual(classifyProgrammingIntent("进度如何", true), { matched: false });
  assert.deepEqual(classifyProgrammingIntent("好的", true), { matched: false });
});

test("global before_agent_run auto-delegates an exactly bound owner programming request", async () => {
  const calls = [];
  const testPlugin = createCodexDelegationPlugin({
    gatewayInvoker: async (_config, action, request) => {
      calls.push({ action, request });
      return { result: { task: { taskId: "task-auto" } } };
    },
  });
  const config = enabledConfig({
    autoDelegate: { enabled: true, sessionBindings: [{ sessionKey: "agent:main:project-demo", projectId: "demo" }] },
  });
  const { hooks } = registration(testPlugin, config);
  assert.equal(hooks.length, 1);
  assert.equal(hooks[0].event, "before_agent_run");
  const result = await hooks[0].handler(
    { prompt: "请实现 TypeScript API 并补测试", senderIsOwner: true },
    { sessionKey: "agent:main:project-demo", runId: "run-1", workspaceDir: root },
  );
  assert.equal(result.outcome, "block");
  assert.equal(result.reason, "AUTO_DELEGATED_TO_CODEX");
  assert.equal(result.metadata.taskId, "task-auto");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].action, "route");
  assert.equal(calls[0].request.projectId, "demo");
  assert.equal(calls[0].request.capability, "code_change");
  assert.equal(calls[0].request.ownerInitiated, true);
  assert.equal(calls[0].request.attended, true);
  assert.equal(calls[0].request.risk, "medium");
  assert.deepEqual(calls[0].request.verificationCommands, [{ id: "unit", argv: ["npm", "test"], timeoutMs: 120000 }]);
  assert.deepEqual(calls[0].request.executionProfile, xhighProfile);
});

test("mapped project sessions conservatively delegate ambiguous engineering requests", async () => {
  const calls = [];
  const testPlugin = createCodexDelegationPlugin({
    gatewayInvoker: async (_config, action, request) => { calls.push({ action, request }); return { taskId: "task-ambiguous" }; },
  });
  const config = enabledConfig({
    autoDelegate: { enabled: true, sessionBindings: [{ sessionKey: "agent:main:project-demo", projectId: "demo" }] },
  });
  const hook = registration(testPlugin, config).hooks[0].handler;
  for (const [index, prompt] of ["给项目加缓存", "升级依赖", "加个按钮", "处理登录问题"].entries()) {
    const result = await hook({ prompt, senderIsOwner: true }, { sessionKey: "agent:main:project-demo", runId: `ambiguous-${index}` });
    assert.equal(result.reason, "AUTO_DELEGATED_TO_CODEX");
  }
  assert.equal(calls.length, 4);
  assert.deepEqual(await hook({ prompt: "进度如何", senderIsOwner: true }, { sessionKey: "agent:main:project-demo" }), { outcome: "pass" });
});

test("auto delegation fails closed for unmapped, forbidden and unavailable programming requests", async () => {
  const unavailablePlugin = createCodexDelegationPlugin({ gatewayInvoker: async () => { throw new Error("offline"); } });
  const config = enabledConfig({
    autoDelegate: { enabled: true, sessionBindings: [{ sessionKey: "agent:main:project-demo", projectId: "demo" }] },
  });
  const { hooks } = registration(unavailablePlugin, config);
  const hook = hooks[0].handler;
  assert.equal((await hook({ prompt: "请修改 JavaScript 代码", senderIsOwner: true }, { sessionKey: "agent:main:unknown", runId: "r" })).reason, "AUTO_DELEGATION_SUBMIT_FAILED");
  assert.equal((await hook({ prompt: "请修改生产代码并部署", senderIsOwner: true }, { sessionKey: "agent:main:project-demo", runId: "r" })).reason, "AUTO_DELEGATION_FORBIDDEN_SCOPE");
  assert.equal((await hook({ prompt: "请修改 JavaScript 代码", senderIsOwner: true }, { sessionKey: "agent:main:project-demo", runId: "r" })).reason, "AUTO_DELEGATION_SUBMIT_FAILED");
});

test("auto delegation ignores caller payload risk and keeps its trusted medium floor", async () => {
  const calls = [];
  const testPlugin = createCodexDelegationPlugin({ gatewayInvoker: async (_config, action, request) => { calls.push({ action, request }); return {}; } });
  const config = enabledConfig({
    autoDelegate: { enabled: true, sessionBindings: [{ sessionKey: "agent:main:project-demo", projectId: "demo" }] },
  });
  const hook = registration(testPlugin, config).hooks[0].handler;
  await hook({ prompt: "请审查 TypeScript 代码", senderIsOwner: true, risk: "low", payload: { risk: "low" } }, { sessionKey: "agent:main:project-demo", runId: "risk-override" });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].action, "route");
  assert.equal(calls[0].request.risk, "medium");
});

test("auto delegation passes non-programming but blocks non-owner and unattended programming runs", async () => {
  const calls = [];
  const testPlugin = createCodexDelegationPlugin({ gatewayInvoker: async (...args) => { calls.push(args); return {}; } });
  const config = enabledConfig({
    autoDelegate: { enabled: true, sessionBindings: [{ sessionKey: "agent:main:project-demo", projectId: "demo" }] },
  });
  const hook = registration(testPlugin, config).hooks[0].handler;
  assert.deepEqual(await hook({ prompt: "总结今天的进度", senderIsOwner: true }, { sessionKey: "agent:main:project-demo" }), { outcome: "pass" });
  assert.equal((await hook({ prompt: "请修改 JavaScript 代码", senderIsOwner: false }, { sessionKey: "agent:main:project-demo" })).reason, "AUTO_DELEGATION_OWNER_REQUIRED");
  assert.equal((await hook({ prompt: "请修改 JavaScript 代码", senderIsOwner: true }, { sessionKey: "agent:main:cron:job" })).reason, "AUTO_DELEGATION_UNATTENDED_BLOCKED");
  assert.equal((await hook({ prompt: "请修改 JavaScript 代码", senderIsOwner: true, system: true }, { sessionKey: "agent:main:project-demo" })).reason, "AUTO_DELEGATION_UNATTENDED_BLOCKED");
  assert.equal(calls.length, 0);
});

test("disabled auto delegation explicitly passes because undefined is not a valid runtime outcome", async () => {
  const config = resolvePluginConfig(enabledConfig());
  assert.deepEqual(await createAutoDelegateHook(config)({ prompt: "请修改 JavaScript 代码", senderIsOwner: true }, {}), { outcome: "pass" });
});

test("sensitive-domain code requires the explicit default-off eligibility flag", async () => {
  const calls = [];
  const testPlugin = createCodexDelegationPlugin({ gatewayInvoker: async (_config, _action, request) => { calls.push(request); return {}; } });
  const binding = [{ sessionKey: "agent:main:project-demo", projectId: "demo" }];
  const disabledHook = registration(testPlugin, enabledConfig({ autoDelegate: { enabled: true, sessionBindings: binding } })).hooks[0].handler;
  assert.equal((await disabledHook({ prompt: "Review the MT5 trading strategy code", senderIsOwner: true }, { sessionKey: "agent:main:project-demo" })).reason, "AUTO_DELEGATION_SENSITIVE_DOMAIN_CODE_DISABLED");
  const enabledHook = registration(testPlugin, enabledConfig({ autoDelegate: { enabled: true, allowSensitiveDomainCode: true, sessionBindings: binding } })).hooks[0].handler;
  for (const [index, prompt] of [
    "Review the MT5 trading strategy code",
    "Refactor the broker API source code",
    "Test the production code without deploying it",
    "Diagnose the live-service source",
    "审查黄金策略代码",
    "重构券商接口代码",
    "测试 MT5 交易系统代码",
    "检查生产代码和部署脚本",
  ].entries()) {
    const result = await enabledHook({ prompt, senderIsOwner: true }, { sessionKey: "agent:main:project-demo", runId: `sensitive-${index}` });
    assert.equal(result.reason, "AUTO_DELEGATED_TO_CODEX", prompt);
  }
  assert.equal(calls.length, 8);
});

test("effectful English and Chinese operations remain blocked before task creation", async () => {
  const calls = [];
  const testPlugin = createCodexDelegationPlugin({ gatewayInvoker: async (...args) => { calls.push(args); return {}; } });
  const hook = registration(testPlugin, enabledConfig({ autoDelegate: { enabled: true, allowSensitiveDomainCode: true, sessionBindings: [{ sessionKey: "agent:main:project-demo", projectId: "demo" }] } })).hooks[0].handler;
  const prompts = [
    "Modify the code and place a live order",
    "Update the strategy and cancel the order",
    "Update the strategy and place a live gold order",
    "Update the strategy and submit an XAUUSD order",
    "Update the strategy and close crypto orders",
    "Change the live position protection",
    "Enable live trading after the test",
    "Deploy the application to production",
    "Push the branch and merge the PR",
    "Read the API token and update the password",
    "修改代码后下单",
    "测试完成后撤单并平仓",
    "修改策略后提交一个实盘黄金订单",
    "修改策略后撤销BTC挂单",
    "调整实盘仓位和止损",
    "开启实盘交易",
    "部署应用并发布",
    "推送分支并合并提交",
    "读取密钥并修改密码",
  ];
  for (const [index, prompt] of prompts.entries()) {
    const result = await hook({ prompt, senderIsOwner: true }, { sessionKey: "agent:main:project-demo", runId: `effect-${index}` });
    assert.equal(result.reason, "AUTO_DELEGATION_FORBIDDEN_SCOPE", prompt);
  }
  assert.equal(calls.length, 0);
});

test("auto delegation config permits task-scoped discovery but keeps bindings exact and roots narrow", () => {
  assert.throws(() => resolvePluginConfig(enabledConfig({ autoDelegate: { enabled: false, allowSensitiveDomainCode: "yes" } })), /must be a boolean/);
  assert.equal(resolvePluginConfig(enabledConfig({ autoDelegate: { enabled: true, allowedLocalRoots: [root] } })).autoDelegate.allowedLocalRoots[0], root);
  assert.throws(() => resolvePluginConfig(enabledConfig({ autoDelegate: { enabled: true, allowedLocalRoots: ["/tmp"] } })), /broad filesystem root/);
  assert.throws(() => resolvePluginConfig(enabledConfig({ autoDelegate: { enabled: true, allowedLocalRoots: ["/var"] } })), /broad filesystem root/);
  assert.throws(
    () => resolvePluginConfig(enabledConfig({ autoDelegate: { enabled: true, sessionBindings: [{ sessionKey: "s", projectId: "missing" }] } })),
    /unknown project/,
  );
  assert.throws(
    () => resolvePluginConfig(enabledConfig({ autoDelegate: { enabled: true, sessionBindings: [{ sessionKey: "s", projectId: "demo" }, { sessionKey: "s", projectId: "demo" }] } })),
    /duplicate sessionKey/,
  );
});

test("capability-first classifier preserves pass-through and distinguishes script, system and browser tasks", () => {
  assert.deepEqual(classifyDelegationIntent("Summarize the meeting"), { matched: false });
  assert.deepEqual(classifyDelegationIntent("Tell me a joke", true), { matched: false });
  assert.equal(classifyDelegationIntent("Build a Python script").capability, "script_build");
  assert.equal(classifyDelegationIntent("Diagnose the macOS system process issue").capability, "system_diagnose");
  assert.equal(classifyDelegationIntent("Plan browser steps for this website").capability, "browser_automation_plan");
  assert.equal(classifyDelegationIntent("Inspect the Chrome page DOM").capability, "browser_automation_execute");
});

test("unregistered workspace routing returns needs_target and browser unavailable handoffs without claiming takeover", async () => {
  const calls = [];
  const testPlugin = createCodexDelegationPlugin({
    gatewayInvoker: async (_config, action, request) => {
      calls.push({ action, request });
      if (request.capability.startsWith("browser_")) return { outcome: "browser_tool_unavailable", handoffPlan: ["OpenClaw retains control"] };
      return { outcome: "needs_target", reason: "missing", candidates: [] };
    },
  });
  const hook = registration(testPlugin, enabledConfig({ autoDelegate: { enabled: true, allowedLocalRoots: [root] } })).hooks[0].handler;
  const needsTarget = await hook({ prompt: "Fix the TypeScript code", senderIsOwner: true }, { sessionKey: "agent:main:unbound", runId: "needs-target" });
  assert.equal(needsTarget.reason, "AUTO_DELEGATION_NEEDS_TARGET");
  const browser = await hook({ prompt: "Inspect the Chrome page", senderIsOwner: true }, { sessionKey: "agent:main:unbound", runId: "browser" });
  assert.equal(browser.reason, "BROWSER_TOOL_UNAVAILABLE");
  assert.equal(calls.every((call) => call.action === "route"), true);
});

test("system and browser external effects surface OpenClaw approval proposals without a takeover claim", async () => {
  const calls = [];
  const testPlugin = createCodexDelegationPlugin({
    gatewayInvoker: async (_config, action, request) => {
      calls.push({ action, request });
      return {
        outcome: "approval_required",
        proposal: { actionDigest: "a".repeat(64), executionLocation: "openclaw_control_plane" },
      };
    },
  });
  const hook = registration(testPlugin, enabledConfig({ autoDelegate: { enabled: true, allowedLocalRoots: [root] } })).hooks[0].handler;
  const system = await hook({ prompt: "Restart the system service", senderIsOwner: true }, { runId: "system-effect" });
  assert.equal(system.reason, "OPENCLAW_APPROVAL_REQUIRED");
  assert.equal(system.category, "approval");
  const browser = await hook({ prompt: "Submit the browser form", senderIsOwner: true }, { runId: "browser-effect" });
  assert.equal(browser.reason, "OPENCLAW_APPROVAL_REQUIRED");
  assert.equal(calls.length, 2);
  assert.equal(calls.every((call) => call.action === "route"), true);
});

test("quotaFallback config parses and rejects a non-boolean mainModelTakeover", () => {
  const enabled = resolvePluginConfig(enabledConfig({ autoDelegate: { enabled: true, quotaFallback: { mainModelTakeover: true }, sessionBindings: [{ sessionKey: "agent:main:project-demo", projectId: "demo" }] } }));
  assert.equal(enabled.autoDelegate.quotaFallback.mainModelTakeover, true);
  const defaulted = resolvePluginConfig(enabledConfig({ autoDelegate: { enabled: true, sessionBindings: [{ sessionKey: "agent:main:project-demo", projectId: "demo" }] } }));
  assert.equal(defaulted.autoDelegate.quotaFallback.mainModelTakeover, false);
  assert.throws(
    () => resolvePluginConfig(enabledConfig({ autoDelegate: { enabled: true, quotaFallback: { mainModelTakeover: "yes" } } })),
    /mainModelTakeover must be a boolean/,
  );
});

test("quota_exhausted routes to the main model only when takeover is enabled", async () => {
  const quotaRoute = { result: { outcome: "quota_exhausted", capability: "code_change", pool: "codex", source: "manual", expiresAt: "2026-07-21T10:00:00.000Z" } };
  const binding = [{ sessionKey: "agent:main:project-demo", projectId: "demo" }];

  // Default fail-closed: block with the availability reason, no main-model takeover.
  const blockingPlugin = createCodexDelegationPlugin({ gatewayInvoker: async () => quotaRoute });
  const blockingHook = registration(blockingPlugin, enabledConfig({ autoDelegate: { enabled: true, sessionBindings: binding } })).hooks[0].handler;
  const blocked = await blockingHook({ prompt: "请修改 JavaScript 代码", senderIsOwner: true }, { sessionKey: "agent:main:project-demo", runId: "quota-block" });
  assert.equal(blocked.outcome, "block");
  assert.equal(blocked.reason, "AUTO_DELEGATION_QUOTA_EXHAUSTED");
  assert.equal(blocked.category, "availability");
  assert.equal(blocked.metadata.pool, "codex");

  // Opt-in takeover: the main model handles the request directly.
  const takeoverPlugin = createCodexDelegationPlugin({ gatewayInvoker: async () => quotaRoute });
  const takeoverHook = registration(takeoverPlugin, enabledConfig({ autoDelegate: { enabled: true, quotaFallback: { mainModelTakeover: true }, sessionBindings: binding } })).hooks[0].handler;
  const passed = await takeoverHook({ prompt: "请修改 JavaScript 代码", senderIsOwner: true }, { sessionKey: "agent:main:project-demo", runId: "quota-pass" });
  assert.deepEqual(passed, { outcome: "pass" });
});

test("quota takeover still blocks forbidden effectful requests before routing", async () => {
  const quotaRoute = { result: { outcome: "quota_exhausted", capability: "code_change", pool: "codex", source: "manual", expiresAt: "2026-07-21T10:00:00.000Z" } };
  const calls = [];
  const takeoverPlugin = createCodexDelegationPlugin({ gatewayInvoker: async (...args) => { calls.push(args); return quotaRoute; } });
  const hook = registration(takeoverPlugin, enabledConfig({ autoDelegate: { enabled: true, quotaFallback: { mainModelTakeover: true }, sessionBindings: [{ sessionKey: "agent:main:project-demo", projectId: "demo" }] } })).hooks[0].handler;
  const result = await hook({ prompt: "请修改生产代码并部署", senderIsOwner: true }, { sessionKey: "agent:main:project-demo", runId: "quota-forbidden" });
  assert.equal(result.reason, "AUTO_DELEGATION_FORBIDDEN_SCOPE");
  // The forbidden gate fires before the gateway is ever consulted.
  assert.equal(calls.length, 0);
});
