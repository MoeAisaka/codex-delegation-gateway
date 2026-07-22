import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test, { after } from "node:test";

import { createCodexDelegationPlugin, TOOL_NAMES } from "../index.js";
import {
  decideDynamicProgramming,
  DYNAMIC_POLICY_VERSION,
  readQuotaSnapshot,
  RESET_PRIORITY_LOOKAHEAD_SECONDS,
  RESET_PRIORITY_RESERVE_FLOOR_PCT,
  WEEKLY_BALANCE_HYSTERESIS_PCT,
} from "../dynamic-policy.js";

const root = realpathSync(mkdtempSync("/tmp/openclaw-dynamic-policy-test-"));
const repoPath = join(root, "repo");
const codexStateDir = join(root, "codex-state");
const claudeStateDir = join(root, "claude-state");
const claudeHomeDir = join(root, "claude-home");
const outputDir = join(root, "output");
const gatewayCliPath = join(root, "gateway.mjs");
const codexQuotaPath = join(root, "codex-quota.json");
const claudeQuotaPath = join(root, "claude-quota.json");
for (const path of [repoPath, codexStateDir, claudeStateDir, claudeHomeDir, outputDir]) mkdirSync(path);
writeFileSync(gatewayCliPath, "// test gateway\n", { mode: 0o600 });
writeQuotaFiles(80, 60);

after(() => rmSync(root, { recursive: true, force: true }));

function writeQuotaFiles(codexRemaining, claudeRemaining) {
  const now = Date.now();
  writeFileSync(codexQuotaPath, JSON.stringify({
    checkedAtMs: now,
    healthy: true,
    source: "test",
    codex: { exhausted: false, remaining5hPercent: codexRemaining, remainingWeeklyPercent: codexRemaining + 5 },
    providerAuth: { "claude-cli": { usable: true, status: "ok", expiresAt: now + 86_400_000, checkedAtMs: now } },
  }));
  writeFileSync(claudeQuotaPath, JSON.stringify({
    ok: true,
    fetched_at_epoch: Math.floor(now / 1000),
    session_used_pct: 100 - claudeRemaining,
    weekly_all_used_pct: 100 - Math.min(100, claudeRemaining + 5),
  }));
}

function config() {
  return {
    enabled: true,
    gatewayCliPath,
    nodePath: process.execPath,
    stateDir: codexStateDir,
    allowedProjects: [],
    autoDelegate: { enabled: false },
    dynamicDelegate: {
      enabled: true,
      allowedLocalRoots: [root],
      claudeStateDir,
      claudeHomeDir,
      codexQuotaStatePath: codexQuotaPath,
      claudeUsageProbePath: claudeQuotaPath,
      registryPath: join(outputDir, "registry.sqlite"),
      decisionLogPath: join(outputDir, "decisions.jsonl"),
      codexQuotaMaxAgeSeconds: 3600,
      claudeQuotaMaxAgeSeconds: 3600,
    },
  };
}

function register(plugin) {
  const tools = [];
  plugin.register({
    pluginConfig: config(),
    logger: { info: () => {} },
    registerTool: (factory, options) => tools.push({ factory, options }),
    on: () => { throw new Error("auto hook must remain disabled"); },
  });
  return tools;
}

function parse(result) {
  return JSON.parse(result.content[0].text);
}

function contract(overrides = {}) {
  return {
    objective: "Implement a bounded TypeScript helper and update its unit test",
    idempotency_key: "dynamic-canary-1",
    target_path: repoPath,
    mode: "change",
    risk: "medium",
    required_tools: ["Read", "Edit", "Write", "Test"],
    complexity: [],
    context_bytes: 1000,
    write_scope: ["src/**", "test/**"],
    verification_commands: [{ id: "unit", argv: ["npm", "test"], timeout_ms: 120000 }],
    ...overrides,
  };
}

test("dynamic policy keeps Fable out and enforces Codex max-or-wait for high risk", () => {
  const quotas = { codex: { healthy: true, fresh: true, remainingPct: 80 }, claude: { healthy: true, fresh: true, remainingPct: 80 } };
  const high = decideDynamicProgramming({
    objective: "Review production code",
    mode: "review",
    risk: "high",
    requiredTools: ["Read"],
    complexity: ["architecture_required"],
    contextBytes: 0,
    writeScope: [],
    verificationCommands: [],
  }, quotas);
  assert.equal(high.policyVersion, DYNAMIC_POLICY_VERSION);
  assert.deepEqual(high.selected, {
    executor: "codex",
    model: "gpt-5.6-sol:max",
    executionProfile: { model: "gpt-5.6-sol", reasoningEffort: "max", serviceTier: "default", fast: false },
  });
  assert.equal(high.candidates.some((candidate) => /fable/i.test(candidate.model)), false);
  const wait = decideDynamicProgramming({
    objective: "Review production code",
    mode: "review",
    risk: "high",
    requiredTools: ["Read"],
    complexity: [],
    contextBytes: 0,
    writeScope: [],
    verificationCommands: [],
  }, { ...quotas, codex: { healthy: true, fresh: true, remainingPct: 9 } });
  assert.equal(wait.selected, null);
  assert.equal(wait.reason, "high_risk_wait_for_codex_max");
});

test("dynamic policy uses Opus for complex review and Codex for normal change", () => {
  const quotas = { codex: { healthy: true, fresh: true, remainingPct: 80 }, claude: { healthy: true, fresh: true, remainingPct: 60 } };
  const complexReview = decideDynamicProgramming({
    objective: "Review a cross-module architecture",
    mode: "review",
    risk: "medium",
    requiredTools: ["Read", "Glob", "Grep"],
    complexity: ["architecture_required"],
    contextBytes: 0,
    writeScope: [],
    verificationCommands: [],
  }, quotas);
  assert.deepEqual(complexReview.selected, {
    executor: "claude",
    model: "opus",
    executionProfile: { provider: "anthropic", model: "opus", reasoningEffort: "xhigh", outputFormat: "stream-json", sessionPersistence: false },
  });
  const normalChange = decideDynamicProgramming({
    objective: "Implement a bounded helper",
    mode: "change",
    risk: "medium",
    requiredTools: ["Read", "Edit", "Write", "Test"],
    complexity: [],
    contextBytes: 0,
    writeScope: ["src/**"],
    verificationCommands: [{ id: "unit", argv: ["npm", "test"], timeoutMs: 120000 }],
  }, quotas);
  assert.deepEqual(normalChange.selected, {
    executor: "codex",
    model: "gpt-5.6-sol:xhigh",
    executionProfile: { model: "gpt-5.6-sol", reasoningEffort: "xhigh", serviceTier: "default", fast: false },
  });
});

test("near reset quota wins across eligible channels without crossing the 10 percent reserve", () => {
  const now = Date.parse("2026-07-22T08:00:00Z");
  const base = {
    objective: "Implement a bounded helper",
    mode: "change",
    risk: "medium",
    requiredTools: ["Read", "Edit", "Write", "Test"],
    complexity: [],
    contextBytes: 0,
    writeScope: ["src/**"],
    verificationCommands: [{ id: "unit", argv: ["npm", "test"], timeoutMs: 120000 }],
  };
  const claudeUrgent = decideDynamicProgramming(base, {
    observedAtMs: now,
    codex: { healthy: true, fresh: true, remainingPct: 80, nextResetAtMs: now + 24 * 60 * 60 * 1000, nextResetHorizon: "weekly" },
    claude: { healthy: true, fresh: true, remainingPct: 40, nextResetAtMs: now + 30 * 60 * 1000, nextResetHorizon: "h5" },
  });
  assert.equal(claudeUrgent.selected.executor, "claude");
  assert.equal(claudeUrgent.reason, "quota_reset_urgency_claude");
  assert.equal(claudeUrgent.resetPriority.applied, true);
  assert.equal(claudeUrgent.resetPriority.reserveFloorPct, RESET_PRIORITY_RESERVE_FLOOR_PCT);
  assert.equal(claudeUrgent.resetPriority.lookaheadSeconds, RESET_PRIORITY_LOOKAHEAD_SECONDS);

  const codexUrgentReview = decideDynamicProgramming({
    ...base,
    mode: "review",
    requiredTools: ["Read", "Glob", "Grep"],
    writeScope: [],
    verificationCommands: [],
  }, {
    observedAtMs: now,
    codex: { healthy: true, fresh: true, remainingPct: 55, nextResetAtMs: now + 20 * 60 * 1000, nextResetHorizon: "h5" },
    claude: { healthy: true, fresh: true, remainingPct: 70, nextResetAtMs: now + 2 * 60 * 60 * 1000, nextResetHorizon: "h5" },
  });
  assert.equal(codexUrgentReview.selected.executor, "codex");
  assert.equal(codexUrgentReview.reason, "quota_reset_urgency_codex");

  const belowFloorUsesNormalLogic = decideDynamicProgramming(base, {
    observedAtMs: now,
    codex: { healthy: true, fresh: true, remainingPct: 80, nextResetAtMs: now + 24 * 60 * 60 * 1000, nextResetHorizon: "weekly" },
    claude: { healthy: true, fresh: true, remainingPct: 9, nextResetAtMs: now + 10 * 60 * 1000, nextResetHorizon: "h5" },
  });
  assert.equal(belowFloorUsesNormalLogic.selected.executor, "codex");
  assert.equal(belowFloorUsesNormalLogic.reason, "codex_primary_normal_headroom");
  assert.equal(belowFloorUsesNormalLogic.resetPriority.applied, false);
});

test("quota snapshot reads provider reset timestamps without inventing missing windows", () => {
  const now = Date.parse("2026-07-22T08:00:00Z");
  writeFileSync(codexQuotaPath, JSON.stringify({
    checkedAtMs: now,
    healthy: true,
    source: "test",
    codex: {
      exhausted: false,
      remaining5hPercent: 30,
      remainingWeeklyPercent: 80,
      resets5hAt: Math.floor((now + 45 * 60 * 1000) / 1000),
      resetsWeeklyAt: Math.floor((now + 5 * 24 * 60 * 60 * 1000) / 1000),
    },
    providerAuth: { "claude-cli": { usable: true, status: "ok", expiresAt: now + 86_400_000, checkedAtMs: now } },
  }));
  writeFileSync(claudeQuotaPath, JSON.stringify({
    ok: true,
    fetched_at_epoch: Math.floor(now / 1000),
    session_used_pct: 50,
    weekly_all_used_pct: 20,
    session_resets_at: new Date(now + 60 * 60 * 1000).toISOString(),
    weekly_all_resets_at: new Date(now + 6 * 24 * 60 * 60 * 1000).toISOString(),
  }));
  const snapshot = readQuotaSnapshot(config().dynamicDelegate, now);
  assert.equal(snapshot.codex.nextResetHorizon, "h5");
  assert.equal(snapshot.codex.nextResetAtMs, now + 45 * 60 * 1000);
  assert.equal(snapshot.claude.nextResetHorizon, "h5");
  assert.equal(snapshot.claude.nextResetAtMs, now + 60 * 60 * 1000);
  writeQuotaFiles(80, 60);
});

test("Claude quota is ineligible unless fresh explicit auth evidence is usable", () => {
  const now = Date.parse("2026-07-22T08:00:00Z");
  writeFileSync(codexQuotaPath, JSON.stringify({
    schemaVersion: 2,
    checkedAtMs: now,
    healthy: true,
    codex: { exhausted: false, remaining5hPercent: 80, remainingWeeklyPercent: 80 },
    providerAuth: { "claude-cli": { usable: false, status: "expired", expiresAt: now - 1, checkedAtMs: now } },
  }));
  writeFileSync(claudeQuotaPath, JSON.stringify({
    ok: true,
    fetched_at_epoch: Math.floor(now / 1000),
    session_used_pct: 20,
    weekly_all_used_pct: 20,
  }));
  const snapshot = readQuotaSnapshot(config().dynamicDelegate, now);
  assert.equal(snapshot.claude.quotaHealthy, true);
  assert.equal(snapshot.claude.healthy, false);
  assert.equal(snapshot.claude.auth.status, "expired");
  assert.equal(snapshot.claude.auth.usable, false);
  writeQuotaFiles(80, 60);
});

test("Claude quota accepts bounded expiring and refreshable auth evidence", () => {
  const now = Date.parse("2026-07-22T08:00:00Z");
  const writeAuth = (status, expiresAt) => {
    writeFileSync(codexQuotaPath, JSON.stringify({
      schemaVersion: 2,
      checkedAtMs: now,
      healthy: true,
      codex: { exhausted: false, remaining5hPercent: 80, remainingWeeklyPercent: 80 },
      providerAuth: { "claude-cli": { usable: true, status, expiresAt, checkedAtMs: now } },
    }));
    writeFileSync(claudeQuotaPath, JSON.stringify({
      ok: true,
      fetched_at_epoch: Math.floor(now / 1000),
      session_used_pct: 20,
      weekly_all_used_pct: 20,
    }));
  };

  writeAuth("expiring", now + 60_000);
  assert.equal(readQuotaSnapshot(config().dynamicDelegate, now).claude.healthy, true);

  writeAuth("refreshable", now - 1);
  const refreshable = readQuotaSnapshot(config().dynamicDelegate, now);
  assert.equal(refreshable.claude.healthy, true);
  assert.equal(refreshable.claude.auth.status, "refreshable");

  writeQuotaFiles(80, 60);
});

test("weekly trajectory balance spends surplus from either eligible channel", () => {
  const now = Date.parse("2026-07-22T08:00:00Z");
  const base = {
    objective: "Implement a bounded helper",
    mode: "change",
    risk: "medium",
    requiredTools: ["Read", "Edit", "Write", "Test"],
    complexity: [],
    contextBytes: 0,
    writeScope: ["src/**"],
    verificationCommands: [{ id: "unit", argv: ["npm", "test"], timeoutMs: 120000 }],
  };
  const quota = (remainingPct, weeklyRemainingPct, weeklyResetAtMs) => ({
    healthy: true,
    fresh: true,
    remainingPct,
    quotaWindows: [{ horizon: "weekly", remainingPct: weeklyRemainingPct, resetAtMs: weeklyResetAtMs }],
  });
  const claudeSurplus = decideDynamicProgramming(base, {
    observedAtMs: now,
    codex: quota(80, 80, now + 6 * 24 * 60 * 60 * 1000),
    claude: quota(70, 70, now + 2 * 24 * 60 * 60 * 1000),
  });
  assert.equal(claudeSurplus.selected.executor, "claude");
  assert.equal(claudeSurplus.reason, "weekly_quota_balance_claude");
  assert.equal(claudeSurplus.weeklyBalance.applied, true);

  const codexSurplus = decideDynamicProgramming(base, {
    observedAtMs: now,
    codex: quota(90, 90, now + 2 * 24 * 60 * 60 * 1000),
    claude: quota(60, 60, now + 6 * 24 * 60 * 60 * 1000),
  });
  assert.equal(codexSurplus.selected.executor, "codex");
  assert.equal(codexSurplus.reason, "weekly_quota_balance_codex");
});

test("weekly balance respects hysteresis and incomplete evidence", () => {
  const now = Date.parse("2026-07-22T08:00:00Z");
  const base = {
    objective: "Implement a bounded helper",
    mode: "change",
    risk: "medium",
    requiredTools: ["Read", "Edit", "Write", "Test"],
    complexity: [],
    contextBytes: 0,
    writeScope: ["src/**"],
    verificationCommands: [{ id: "unit", argv: ["npm", "test"], timeoutMs: 120000 }],
  };
  const reset = now + 4 * 24 * 60 * 60 * 1000;
  const close = decideDynamicProgramming(base, {
    observedAtMs: now,
    codex: { healthy: true, fresh: true, remainingPct: 70, quotaWindows: [{ horizon: "weekly", remainingPct: 70, resetAtMs: reset }] },
    claude: { healthy: true, fresh: true, remainingPct: 67, quotaWindows: [{ horizon: "weekly", remainingPct: 67, resetAtMs: reset }] },
  });
  assert.equal(close.weeklyBalance.hysteresisPct, WEEKLY_BALANCE_HYSTERESIS_PCT);
  assert.equal(close.weeklyBalance.applied, false);
  assert.equal(close.reason, "codex_primary_normal_headroom");

  const incomplete = decideDynamicProgramming(base, {
    observedAtMs: now,
    codex: { healthy: true, fresh: true, remainingPct: 80 },
    claude: { healthy: true, fresh: true, remainingPct: 90, quotaWindows: [{ horizon: "weekly", remainingPct: 90, resetAtMs: reset }] },
  });
  assert.equal(incomplete.weeklyBalance.applied, false);
  assert.equal(incomplete.reason, "codex_primary_normal_headroom");
});

test("central dynamic tools queue exactly one idempotent Codex task and never install an auto hook", async () => {
  const calls = [];
  const plugin = createCodexDelegationPlugin({
    gatewayInvoker: async (runtime, action, request) => {
      calls.push({ runtime, action, request });
      return { result: { outcome: "delegated", task: { projectId: "repo-dynamic", taskId: "task-dynamic" } } };
    },
  });
  const tools = register(plugin);
  assert.deepEqual(tools.map((entry) => entry.options.name), [
    ...TOOL_NAMES.slice(0, 4),
    ...TOOL_NAMES.slice(8),
  ]);
  for (const entry of tools.slice(4)) assert.equal(entry.factory({ senderIsOwner: false }), null);
  const submit = tools.find((entry) => entry.options.name === "programming_delegate_submit").factory({ senderIsOwner: true });
  const first = parse(await submit.execute("dynamic-submit-1", contract()));
  assert.equal(first.ok, true);
  assert.equal(first.replayed, false);
  assert.equal(first.delegation.executor, "codex");
  assert.equal(first.delegation.model, "gpt-5.6-sol:xhigh");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].action, "route");
  assert.equal(calls[0].request.actorId, "openclaw-dynamic-delegate");
  assert.equal(calls[0].request.metadata.fableGeneralCandidate, false);
  assert.deepEqual(calls[0].request.executionProfile, { model: "gpt-5.6-sol", reasoningEffort: "xhigh", serviceTier: "default", fast: false });

  const replay = parse(await submit.execute("dynamic-submit-2", contract()));
  assert.equal(replay.ok, true);
  assert.equal(replay.replayed, true);
  assert.equal(calls.length, 1, "idempotent replay must not create a second task");

  const conflict = parse(await submit.execute("dynamic-submit-3", contract({ objective: "Implement a different bounded TypeScript helper" })));
  assert.equal(conflict.ok, false);
  assert.equal(conflict.error.code, "IDEMPOTENCY_CONFLICT");
});

test("complex review is queued to isolated Opus state and stale evidence waits", async () => {
  const calls = [];
  const plugin = createCodexDelegationPlugin({
    gatewayInvoker: async (runtime, action, request) => {
      calls.push({ runtime, action, request });
      return { result: { outcome: "delegated", task: { projectId: "repo-review", taskId: "task-review" } } };
    },
  });
  const tools = register(plugin);
  const submit = tools.find((entry) => entry.options.name === "programming_delegate_submit").factory({ senderIsOwner: true });
  const review = parse(await submit.execute("dynamic-review", contract({
    objective: "Review the TypeScript architecture across modules",
    idempotency_key: "dynamic-review-1",
    mode: "review",
    required_tools: ["Read", "Glob", "Grep"],
    complexity: ["architecture_required"],
    write_scope: [],
    verification_commands: [],
  })));
  assert.equal(review.ok, true);
  assert.equal(review.delegation.executor, "claude");
  assert.equal(review.delegation.model, "opus");
  assert.equal(calls[0].runtime.stateDir, claudeStateDir);
  assert.equal(calls[0].runtime.claudeHome, claudeHomeDir);
  assert.deepEqual(calls[0].request.executionProfile, { provider: "anthropic", model: "opus", reasoningEffort: "xhigh", outputFormat: "stream-json", sessionPersistence: false });

  writeFileSync(codexQuotaPath, JSON.stringify({ checkedAtMs: 1, healthy: true, codex: { exhausted: false, remainingWeeklyPercent: 80 } }));
  writeFileSync(claudeQuotaPath, JSON.stringify({ ok: true, fetched_at_epoch: 1, session_used_pct: 20, weekly_all_used_pct: 20 }));
  const stale = parse(await submit.execute("dynamic-stale", contract({ idempotency_key: "dynamic-stale-1" })));
  assert.equal(stale.ok, false);
  assert.equal(stale.outcome, "wait");
  assert.equal(calls.length, 1);
});
