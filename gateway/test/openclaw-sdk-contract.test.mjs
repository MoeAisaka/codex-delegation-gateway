import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";

import plugin from "../index.js";

const configuredPackageRoot = process.env.OPENCLAW_PACKAGE_ROOT;
const packageRoot = configuredPackageRoot ?? "/opt/homebrew/lib/node_modules/openclaw";
const skipWithoutSdk = !configuredPackageRoot && !existsSync(join(packageRoot, "package.json"));

test("OpenClaw 2026.7.1-2 exposes the stable plugin entry contract", { skip: skipWithoutSdk }, async () => {
  const packageJson = JSON.parse(readFileSync(join(packageRoot, "package.json"), "utf8"));
  assert.equal(packageJson.version, "2026.7.1-2");

  const pluginEntry = packageJson.exports["./plugin-sdk/plugin-entry"];
  assert.equal(pluginEntry.types, "./dist/plugin-sdk/plugin-entry.d.ts");
  assert.equal(pluginEntry.default, "./dist/plugin-sdk/plugin-entry.js");

  const publicModule = await import(pathToFileURL(join(packageRoot, pluginEntry.default)).href);
  assert.equal(typeof publicModule.definePluginEntry, "function");
  assert.equal(typeof publicModule.buildJsonPluginConfigSchema, "function");
  const defined = publicModule.definePluginEntry(plugin);
  assert.equal(defined.id, "codex-delegation-gateway");
  assert.equal(typeof defined.register, "function");

  const declaration = readFileSync(join(packageRoot, pluginEntry.types), "utf8");
  assert.match(declaration, /OpenClawPluginApi/);
  assert.match(declaration, /OpenClawPluginToolContext/);
  assert.match(declaration, /OpenClawPluginToolFactory/);
});

test("tool results have a stable public SDK export if later adopted", { skip: skipWithoutSdk }, () => {
  const packageJson = JSON.parse(readFileSync(join(packageRoot, "package.json"), "utf8"));
  const toolResults = packageJson.exports["./plugin-sdk/tool-results"];
  assert.equal(toolResults.types, "./dist/plugin-sdk/tool-results.d.ts");
  assert.equal(toolResults.default, "./dist/plugin-sdk/tool-results.js");
});
