import assert from "node:assert/strict";
import test from "node:test";
import fsp, { mkdtemp, readFile, realpath, rm, writeFile, mkdir, readdir, chmod, symlink } from "node:fs/promises";
import { execFile } from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { encodeFunctionData, toFunctionSelector } from "viem";
import { MAINNET, configurationId, withoutAgentRegistry } from "../src/config.ts";
import { approveCapabilities, reviewCapabilities } from "../src/wallet/capabilities.ts";
import { erc20Abi, swapRouterAbi, wcentAbi } from "../src/abi.ts";
import { allowance, answer, linkGasWarning, MAX_POLICY_LIST, policySummary, promptAgentRegistry, promptPolicy, promptX402, setupTargets, technicalLimits, X402_MIN_USDC_GAS } from "../src/setup-policy.ts";
import { connectionFor, clientConfigPath, mergeConnection, saveClientConfig, connectClient } from "../src/setup-client.ts";
import { confirmSingleInstance } from "../src/wallet/cli.ts";
import { setupWallet, setupNextSteps, checkRuntime } from "../src/setup.ts";
import { parseWalletProfileArgs } from "../src/wallet-profile.ts";
import { backupWallet, restoreWallet } from "../src/wallet/backup.ts";
import { WalletStore } from "../src/wallet/store.ts";
import { WalletError } from "../src/wallet/errors.ts";
import { digest } from "../src/wallet/journal.ts";
import { fixture, limits, password, recipient, args } from "../scripts/wallet-pipeline-fixture.mjs";

const native = { address: "native", symbol: "CENT", name: "CENT", decimals: 18 };
const usdc = { address: MAINNET.manifest.canonicalTokens.USDC.address.toLowerCase(), symbol: "USDC", name: "USDC", decimals: 6 };
const recoveryPassword = "PUBLIC_SEPARATE_RECOVERY_2026";

function interaction(responses, out) {
  const output = [], secrets = [], questions = [];
  const io = {
    tell: message => output.push(message),
    ask: async label => {
      questions.push(label);
      if (label.startsWith("Encrypted backup path")) return out;
      assert.ok(responses.length, `Unexpected prompt: ${label}`);
      return responses.shift();
    },
    secret: async () => { const value = Buffer.from(password); secrets.push(value); return value; },
    newSecret: async label => { const value = Buffer.from(label.includes("backup recovery") ? recoveryPassword : password); secrets.push(value); return value; },
  };
  return { io, output, secrets, questions };
}
const freshAnswers = () => ["CENT", recipient, "n", "0.01", "100", "1000", "20", "20", "n", "n", "y", "y", "ENABLE"];

test("setup amounts are exact, support zero allowances and reject lossy or ambiguous input", () => {
  assert.equal(allowance("0", 6), "0");
  assert.equal(allowance("10.123456", 6), "10123456");
  assert.equal(allowance("0.000000000000000001", 18), "1");
  for (const value of ["1.1234567", "01", "-1", "1e3", "1,000", "NaN", "", (2n ** 256n).toString()]) assert.throws(() => allowance(value, 6));
  assert.throws(() => checkRuntime("22.17.0"));
  checkRuntime("22.18.0");
  assert.deepEqual(parseWalletProfileArgs(["--wallet-profile", "fresh", "setup"]).args, ["setup"]);
  assert.deepEqual(parseWalletProfileArgs(["--help"]).args, ["--help"]);
});

test("generated permissions match real transfer, paymaster, wrap and swap selectors", () => {
  const targets = setupTargets(MAINNET, [native, usdc], true);
  const allowed = (address, abi, functionName, args) => assert.ok(targets[address.toLowerCase()].includes(encodeFunctionData({ abi, functionName, args }).slice(0, 10)), functionName);
  allowed(usdc.address, erc20Abi, "transfer", [recipient, 1n]);
  allowed(usdc.address, erc20Abi, "approve", [MAINNET.manifest.contracts.swapRouter.address, 1n]);
  allowed(MAINNET.manifest.contracts.wcent.address, wcentAbi, "deposit", []);
  allowed(MAINNET.manifest.contracts.wcent.address, wcentAbi, "withdraw", [1n]);
  allowed(MAINNET.manifest.contracts.swapRouter.address, swapRouterAbi, "exactInputSingle", [{ tokenIn: usdc.address, tokenOut: MAINNET.manifest.contracts.wcent.address, fee: 3000, recipient, deadline: 100n, amountIn: 1n, amountOutMinimum: 1n, sqrtPriceLimitX96: 0n }]);
  allowed(MAINNET.manifest.contracts.swapRouter.address, swapRouterAbi, "exactInput", [{ path: "0x1234", recipient, deadline: 100n, amountIn: 1n, amountOutMinimum: 1n }]);
  allowed(MAINNET.manifest.contracts.swapRouter.address, swapRouterAbi, "unwrapWETH9", [1n, recipient]);
  assert.deepEqual(Object.keys(setupTargets(MAINNET, [native, usdc], false)), [usdc.address]);
});

test("guided policy requires RPC trust, corrects invalid input and includes gas in user-entered daily budgets", async () => {
  const replies = ["", "bad-address", "0x" + "0".repeat(40), recipient, "y", "y", "1", "0.5", "100", "1000", "20", "10.1234567", "10", "11", "100", "1", "20", "n", "n", "n"];
  const messages = [];
  const { limits: policy } = await promptPolicy(MAINNET, async ref => ref === "CENT" ? native : usdc, async () => { assert.ok(replies.length); return replies.shift(); }, message => messages.push(message));
  assert.equal(policy.tokens[usdc.address].daily, "11000000");
  assert.equal(policy.tokens[usdc.address].perTransaction, "10000000");
  assert.equal(policy.tokens[usdc.address].gasPayment, "1000000");
  assert.deepEqual(policy.trustedRpcOrigins, ["https://rpc.incentiv.io"]);
  assert.deepEqual(policy.recipients, { mode: "allowlist", addresses: [recipient] });
  assert.ok(messages.some(message => message.includes("Daily budget must cover")));
  const rejected = ["", "", "y", "n"];
  await assert.rejects(promptPolicy(MAINNET, async ref => ref === "CENT" ? native : usdc, async () => rejected.shift(), () => {}), { code: "policy_denied" });
  await assert.rejects(answer(async () => "cancel", () => {}, "test", value => value), { code: "policy_denied" });
});

test("client settings retain unrelated data, require explicit conflict handling and preserve profiles", async t => {
  const root = await mkdtemp(join(await realpath(tmpdir()), "incentiv-connect-")); t.after(() => rm(root, { recursive: true, force: true }));
  const path = join(root, "settings with spaces.json");
  const connection = connectionFor("fresh", {}, join(root, "node path"), join(root, "package path", "index.js"));
  assert.ok(connection.args.includes("--wallet-profile"));
  const original = JSON.stringify({ theme: "dark", mcpServers: { other: { command: "keep-me" }, "incentiv-wallet-fresh": { command: "old" } } });
  const merged = mergeConnection(original, "incentiv-wallet-fresh", connection, "cursor");
  assert.equal(merged.conflict, true);
  const saved = JSON.parse(merged.content);
  assert.equal(saved.theme, "dark"); assert.equal(saved.mcpServers.other.command, "keep-me");
  assert.equal(mergeConnection(merged.content, "incentiv-wallet-fresh", connection, "cursor").same, true);
  const aliased = mergeConnection(JSON.stringify({ mcpServers: { "my-old-wallet-name": { type: "stdio", ...connection } } }), "incentiv-wallet-fresh", connection, "cursor");
  assert.equal(aliased.name, "my-old-wallet-name"); assert.equal(aliased.same, true);
  assert.deepEqual(Object.keys(JSON.parse(aliased.content).mcpServers), ["my-old-wallet-name"]);
  assert.throws(() => mergeConnection("invalid", "server", connection, "claude"));
  assert.throws(() => mergeConnection('{"mcpServers":[]}', "server", connection, "claude"));
  await writeFile(path, original);
  const backup = await saveClientConfig(path, original, merged.content);
  assert.equal(await readFile(backup, "utf8"), original);
  assert.equal(await readFile(path, "utf8"), merged.content);
  await assert.rejects(saveClientConfig(path, original, "{}"), { code: "validation_failed" });
  assert.equal(clientConfigPath("claude", "linux", root, {}), undefined);
  assert.ok(clientConfigPath("claude", "darwin", root, {}).endsWith("claude_desktop_config.json"));
  assert.ok(clientConfigPath("claude", "win32", root, { APPDATA: root }).endsWith("claude_desktop_config.json"));
});

test("app connection cancellation, repeat runs, malformed files and missing Codex preserve settings and hide unrelated secrets", async t => {
  const root = await mkdtemp(join(await realpath(tmpdir()), "incentiv-client-flow-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const keys = ["HOME", "USERPROFILE", "CODEX_HOME", "PATH"], previous = Object.fromEntries(keys.map(key => [key, process.env[key]]));
  try {
    process.env.HOME = root; process.env.USERPROFILE = root; process.env.CODEX_HOME = join(root, ".codex");
    const path = clientConfigPath("cursor"); assert.equal(path, join(root, ".cursor", "mcp.json"));
    await mkdir(join(root, ".cursor"));
    const original = JSON.stringify({ mcpServers: { other: { command: "keep", env: { TOKEN: "UNRELATED_SECRET_CANARY" } }, "incentiv-wallet": { command: "old" } } });
    await writeFile(path, original);
    const connection = connectionFor("default", {}, join(root, "node path"), join(root, "index.js"));
    const messages = [];
    assert.equal(await connectClient("cursor", "default", connection, async () => "n", value => messages.push(value)), false);
    const manualCursor = JSON.parse(messages.find(message => message.startsWith("{")));
    assert.deepEqual(manualCursor.mcpServers["incentiv-wallet"], { ...connection, type: "stdio" });
    assert.equal(await readFile(path, "utf8"), original);
    assert.equal(await connectClient("cursor", "default", connection, async () => "y", value => messages.push(value)), true);
    assert.equal(JSON.parse(await readFile(path, "utf8")).mcpServers.other.env.TOKEN, "UNRELATED_SECRET_CANARY");
    assert.equal((await readdir(join(root, ".cursor"))).filter(name => name.endsWith(".bak")).length, 1);
    assert.equal(await connectClient("cursor", "default", connection, async () => { assert.fail("Repeat setup must not prompt to replace an identical connection"); }, value => messages.push(value)), true);
    await writeFile(path, "malformed JSON");
    assert.equal(await connectClient("cursor", "default", connection, async () => { assert.fail("Do not overwrite malformed configuration"); }, value => messages.push(value)), false);
    assert.equal(await readFile(path, "utf8"), "malformed JSON");
    process.env.PATH = root;
    assert.equal(await connectClient("codex", "default", connection, async () => { assert.fail("Missing Codex must produce manual configuration"); }, value => messages.push(value)), false);
    assert.ok(messages.some(value => value.includes("[mcp_servers.incentiv-wallet]")));
    assert.ok(!messages.join("\n").includes("UNRELATED_SECRET_CANARY"));
  } finally { for (const key of keys) { if (previous[key] === undefined) delete process.env[key]; else process.env[key] = previous[key]; } }
});

const endpointCanaries = {
  INCENTIV_RPC_URL: "https://rpc.example.test/?key=rpc-canary",
  INCENTIV_BUNDLER_URL: "https://bundler.example.test/?key=bundler-canary",
  INCENTIV_EXPLORER_API_URL: "https://explorer-api.example.test/?key=api-canary",
  INCENTIV_EXPLORER_URL: "https://explorer.example.test/?key=explorer-canary",
  INCENTIV_PORTAL_URL: "https://portal.example.test/?key=portal-canary",
  INCENTIV_X402_FACILITATOR_URL: "https://facilitator.example.test",
};

test("manual JSON and Codex TOML replace every endpoint with a placeholder", async t => {
  const root = await mkdtemp(join(await realpath(tmpdir()), "incentiv-manual-endpoints-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const { PATH: path, CODEX_HOME: codexHome } = process.env;
  t.after(() => {
    if (path === undefined) delete process.env.PATH; else process.env.PATH = path;
    if (codexHome === undefined) delete process.env.CODEX_HOME; else process.env.CODEX_HOME = codexHome;
  });
  process.env.PATH = root;
  process.env.CODEX_HOME = root;
  const connection = connectionFor("default", endpointCanaries);
  const env = Object.fromEntries(Object.keys(endpointCanaries).map(key => [key, `<YOUR_${key}>`]));

  for (const client of ["manual", "codex"]) {
    const messages = [];
    assert.equal(await connectClient(client, "default", connection, async () => assert.fail("Unexpected prompt"), message => messages.push(message)), false);
    const output = messages.join("\n");
    assert.match(output, /Replace each endpoint placeholder with your URL/);
    for (const value of Object.values(endpointCanaries)) assert.ok(!output.includes(value));
    if (client === "manual") {
      const config = JSON.parse(messages.find(message => message.startsWith("{")));
      assert.deepEqual(config.mcpServers["incentiv-wallet"], { ...connection, env });
    } else {
      const toml = messages.find(message => message.startsWith("[mcp_servers.incentiv-wallet]"));
      assert.equal(toml, [
        "[mcp_servers.incentiv-wallet]",
        `command = ${JSON.stringify(connection.command)}`,
        `args = ${JSON.stringify(connection.args)}`,
        "",
        '[mcp_servers."incentiv-wallet".env]',
        ...Object.entries(env).map(([key, value]) => `${JSON.stringify(key)} = ${JSON.stringify(value)}`),
        "",
      ].join("\n"));
    }
  }
});

test("automatic Codex setup verifies its staged launch and always removes the private copy", { skip: process.platform === "win32" }, async t => {
  const root = await mkdtemp(join(await realpath(tmpdir()), "incentiv-codex-config-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const inputEnv = {
    ...endpointCanaries, incentiv_rpc_url: endpointCanaries.INCENTIV_RPC_URL, codex_home: root,
    INCENTIV_NETWORK_CONFIG: join(root, "unforwarded-network.json"),
  };
  const keys = ["CODEX_HOME", "HOME", "PATH", "TMPDIR", "INCENTIV_TEST_CODEX_CASE", ...Object.keys(inputEnv)];
  const previous = Object.fromEntries(keys.map(key => [key, process.env[key]]));
  t.after(() => {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
  });
  Object.assign(process.env, inputEnv, { CODEX_HOME: root, PATH: root, TMPDIR: root });
  const argv = join(root, "argv.jsonl"), config = join(root, "config.toml"), executable = join(root, "codex");
  const linkedHome = join(root, "linked-home"), movingHome = join(root, "moving-home"), otherHome = join(root, "other-home");
  await symlink(root, linkedHome);
  const other = '[mcp_servers.other]\ncommand = "other"\n';
  await mkdir(otherHome);
  await writeFile(join(otherHome, "config.toml"), other);
  const original = '[mcp_servers.unrelated]\ncommand = "keep-me"\n[mcp_servers.unrelated.env]\nTOKEN = "UNRELATED_SECRET_CANARY"\n';
  const connection = connectionFor("fresh", endpointCanaries, join(root, "node path"), join(root, "package path", "index.js"));
  const name = "incentiv-wallet-fresh";
  const entry = `\n[mcp_servers.${name}]\ncommand = ${JSON.stringify(connection.command)}\nargs = ${JSON.stringify(connection.args)}\n`;
  const envTable = `\n[mcp_servers."${name}".env]\n${Object.entries(endpointCanaries).map(([key, value]) => `${JSON.stringify(key)} = ${JSON.stringify(value)}`).join("\n")}\n`;
  const expected = original + entry + envTable, freshExpected = entry + envTable;
  const list = ["mcp", "list", "--json"], add = ["mcp", "add", name, "--", connection.command, ...connection.args];
  await writeFile(executable, `#!${process.execPath}
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const root = ${JSON.stringify(root)};
const home = process.env.CODEX_HOME || path.join(require("node:os").homedir(), ".codex");
const scenario = process.env.INCENTIV_TEST_CODEX_CASE;
const excluded = new Set(${JSON.stringify([...Object.keys(endpointCanaries), "INCENTIV_NETWORK_CONFIG"])});
if (Object.keys(process.env).some(key => excluded.has(key.toUpperCase()))) process.exit(2);
fs.appendFileSync(${JSON.stringify(argv)}, JSON.stringify(args) + "\\n");
if (!home.startsWith(path.join(root, "incentiv-codex-"))) {
  if (args[1] !== "list") process.exit(3);
  console.log("[]");
} else {
  if (process.env.codex_home || (fs.statSync(home).mode & 0o777) !== 0o700) process.exit(4);
  const file = path.join(home, "config.toml");
  if (args[1] === "add") {
    if (JSON.stringify(args) !== ${JSON.stringify(JSON.stringify(add))}) process.exit(5);
    if (!scenario.endsWith("no-write")) fs.appendFileSync(file, ${JSON.stringify(entry)});
    if (scenario === "duplicate") fs.appendFileSync(file, ${JSON.stringify(envTable)});
    if (scenario === "kept-copy") {
      fs.mkdirSync(path.join(home, "held"));
      fs.writeFileSync(path.join(home, "held", "file"), "");
      fs.chmodSync(path.join(home, "held"), 0o500);
    }
    if (fs.existsSync(file)) fs.chmodSync(file, 0o644);
  } else if (args[1] === "list") {
    if ((fs.statSync(file).mode & 0o777) !== 0o600) process.exit(8);
    if (fs.readFileSync(file, "utf8") !== (scenario.startsWith("fresh") ? ${JSON.stringify(freshExpected)} : ${JSON.stringify(expected)})) {
      console.error("UNRELATED_SECRET_CANARY");
      process.exit(6);
    }
    const transport = { type: "stdio", ...${JSON.stringify(connection)} };
    if (scenario === "wrong-env") delete transport.env.INCENTIV_RPC_URL;
    if (scenario === "wrong-launch") transport.args = [];
    console.log(JSON.stringify([{ name: ${JSON.stringify(name)}, enabled: true, transport }]));
  } else process.exit(7);
}
`);
  await chmod(executable, 0o700);

  // Count removals of the staged copy. In "busy-copy" a scanner holds it during the first two attempts.
  const removeFiles = fsp.rm, openFile = fsp.open, removals = [];
  t.mock.method(fsp, "rm", async (file, options) => {
    if (String(file).startsWith(join(root, "incentiv-codex-"))) {
      removals.push(file);
      if (process.env.INCENTIV_TEST_CODEX_CASE === "busy-copy" && removals.length < 3) throw Object.assign(new Error("resource busy"), { code: "EBUSY" });
    }
    return removeFiles(file, options);
  });
  // In "moved-late", the link changes target while setup writes the backup.
  t.mock.method(fsp, "open", async (file, ...rest) => {
    if (process.env.INCENTIV_TEST_CODEX_CASE === "moved-late" && String(file).endsWith(".bak")) { await rm(movingHome); await symlink(otherHome, movingHome); }
    return openFile(file, ...rest);
  });
  syncBuiltinESMExports();
  t.after(() => { fsp.rm.mock.restore(); fsp.open.mock.restore(); syncBuiltinESMExports(); });

  const scenarios = ["duplicate", "no-write", "wrong-env", "wrong-launch", "success", "busy-copy", "linked", "moved", "moved-late", "fresh", "fresh-no-write", "fresh-linked"];
  // Root ignores directory permissions, so only another user can keep a staged copy this way.
  if (process.getuid?.() !== 0) scenarios.push("kept-copy");
  for (const scenario of scenarios) {
    process.env.INCENTIV_TEST_CODEX_CASE = scenario;
    // HOME stays inside root. Without CODEX_HOME, Codex uses .codex in HOME, which a first run may not have yet.
    process.env.HOME = scenario === "fresh-linked" ? linkedHome : root;
    if (scenario === "fresh-linked") delete process.env.CODEX_HOME;
    else process.env.CODEX_HOME = scenario === "linked" ? linkedHome : scenario.startsWith("moved") ? movingHome : root;
    if (scenario.startsWith("moved")) await symlink(root, movingHome);
    const target = scenario === "fresh-linked" ? join(root, ".codex", "config.toml") : config;
    // A first-time setup starts without config.toml.
    const fresh = scenario.startsWith("fresh");
    if (fresh) await rm(config, { force: true }); else await writeFile(config, original);
    await writeFile(argv, "");
    removals.length = 0;
    const messages = [], success = ["success", "busy-copy", "linked", "kept-copy", "fresh", "fresh-linked"].includes(scenario);
    // In "moved", the link changes target while setup waits for the answer.
    const ask = async () => {
      if (scenario === "moved") { await rm(movingHome); await symlink(otherHome, movingHome); }
      return "y";
    };
    assert.equal(await connectClient("codex", "fresh", connection, ask, message => messages.push(message)), success, scenario);
    // Only a held file is retried; the read-only directory in "kept-copy" is not.
    assert.equal(removals.length, scenario === "busy-copy" ? 3 : 1, scenario);
    assert.deepEqual((await readFile(argv, "utf8")).trim().split("\n").map(line => JSON.parse(line)), scenario === "fresh-no-write" ? [list, add] : [list, add, list], scenario);
    const saved = await readFile(target, "utf8").catch(() => undefined);
    assert.equal(saved, success ? (fresh ? freshExpected : expected) : (fresh ? undefined : original), scenario);
    if (scenario === "kept-copy") {
      const kept = (await readdir(root)).filter(file => file.startsWith("incentiv-codex-"));
      assert.equal(kept.length, 1, scenario);
      assert.ok(messages.some(message => message.includes(`Delete ${join(root, kept[0])}.`)), scenario);
      await chmod(join(root, kept[0], "home", "held"), 0o700);
      await rm(join(root, kept[0]), { recursive: true });
    }
    const files = await readdir(root);
    assert.ok(!files.some(file => file.startsWith("incentiv-codex-")), scenario);
    const backups = files.filter(file => file.endsWith(".bak"));
    // "moved-late" stops after writing the backup.
    const backedUp = (success && !fresh) || scenario === "moved-late";
    assert.equal(backups.length, backedUp ? 1 : 0, scenario);
    if (backedUp) assert.equal(await readFile(join(root, backups[0]), "utf8"), original);
    for (const backup of backups) await rm(join(root, backup));
    await rm(join(root, ".codex"), { recursive: true, force: true });
    const output = messages.join("\n");
    for (const value of [...Object.values(endpointCanaries), "UNRELATED_SECRET_CANARY"]) assert.ok(!output.includes(value), scenario);
    if (!success) assert.match(output, /Manual connection/, scenario);
    if (scenario !== "kept-copy") assert.ok(!output.includes("could not remove its temporary copy"), scenario);
    if (scenario === "fresh-no-write") assert.match(output, /Codex did not write the staged app configuration/, scenario);
    if (scenario.startsWith("moved")) {
      assert.match(output, /App configuration changed during setup/, scenario);
      assert.deepEqual(await readdir(otherHome), ["config.toml"], scenario);
      assert.equal(await readFile(join(otherHome, "config.toml"), "utf8"), other, scenario);
      await rm(movingHome);
    }
  }
});

test("an expired policy directs setup to renewal and cannot be reactivated unchanged", async t => {
  const f = await fixture(t);
  const expired = { ...limits, expiresAt: 1 };
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: expired }));
  const keep = interaction(["", "y"], "unused");
  await assert.rejects(setupWallet(f.service, f.root, keep.io), { code: "policy_expired" });
  assert.match(keep.questions[0], /\[2\]/);
  assert.match(keep.output.join(" "), /has expired/);
  assert.equal(keep.secrets.length, 0);
  const refusal = await f.service.configure(expired, password, false, digest([])).catch(error => error);
  assert.equal(refusal.code, "policy_expired");
  assert.match(refusal.message, /new policy's expiresAt.*wallet policy configure.*milliseconds/);
  // A test-transfer request can no longer set a policy, so the remedy does not name it.
  assert.doesNotMatch(refusal.message, /test-transfer/);
  // A deadline written in seconds instead of milliseconds is in 1970, and the refusal says so.
  await assert.rejects(f.service.configure({ ...limits, expiresAt: Math.floor(Date.now() / 1000) + 3600 }, password, false, digest([])),
    { code: "policy_expired", message: /new policy's expiresAt.*milliseconds/ });
  const renew = interaction(["", "", ...freshAnswers()], join(f.parent, "renew.json"));
  assert.equal((await setupWallet(f.service, f.root, renew.io)).activated, true);
  const renewed = (await f.service.review()).wallet;
  assert.equal(renewed.policy.limits.expiresAt, undefined);
  const restored = new WalletStore(MAINNET, { ...f.deps, root: join(f.parent, "restored-renewal") });
  const backup = await restoreWallet(MAINNET, restored, join(f.parent, "renew.json"), Buffer.from(recoveryPassword));
  assert.equal(backup.account, renewed.account);
  assert.equal(backup.policy.enabled, false);
  assert.deepEqual(backup.policy.limits, renewed.policy.limits);
  assert.equal((await f.service.get()).reason, "operation_required_for_gas_estimate");
});

test("kept permissions that expire before ENABLE point setup at rebuilding them, not at editing a timestamp", async t => {
  const f = await fixture(t);
  let now = Date.now();
  const expiresAt = now + 600_000;
  t.mock.method(Date, "now", () => now);
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt } }));
  const kept = interaction(["2", "y", "n", "y", "y", "ENABLE"], join(f.parent, "kept-expiring.json"));
  const ask = kept.io.ask;
  kept.io.ask = async label => {
    if (label.startsWith("Type ENABLE")) now = expiresAt;
    return ask(label);
  };
  await assert.rejects(setupWallet(f.service, f.root, kept.io), { code: "policy_expired", message: /not saved.*setup, rebuild permissions/ });
  assert.equal((await f.service.review()).wallet.policy.limits.expiresAt, expiresAt);
  assert.equal(f.submissions.length, 0);
  // The backup survives, and rerunning setup with its defaults rebuilds permissions without the deadline.
  await readFile(join(f.parent, "kept-expiring.json"));
  const renew = interaction(["", "", ...freshAnswers()], join(f.parent, "kept-renew.json"));
  assert.equal((await setupWallet(f.service, f.root, renew.io)).activated, true);
  assert.equal((await f.service.review()).wallet.policy.limits.expiresAt, undefined);
  assert.equal((await f.service.get()).reason, "operation_required_for_gas_estimate");
});

test("activation reports expiry during the final policy write instead of reporting success", async t => {
  const f = await fixture(t);
  let now = Date.now();
  const expiresAt = now + 60_000;
  t.mock.method(Date, "now", () => now);
  const session = f.store.session.bind(f.store);
  f.store.session = work => session(s => {
    const save = s.savePolicy;
    s.savePolicy = async policy => {
      await save(policy);
      now = expiresAt;
    };
    return work(s);
  });
  await assert.rejects(f.service.configure({ ...limits, expiresAt }, password, false, digest([])),
    { code: "policy_expired", message: /saved.*expired/i });
  assert.equal(f.submissions.length, 0);
});

test("fresh setup verifies a backup before activation, does not send, and repeat setup preserves the account", async t => {
  const f = await fixture(t, { existing: true }), out = join(f.parent, "setup-backup.json");
  const interaction1 = interaction(freshAnswers(), out);
  const created = await setupWallet(f.service, f.root, interaction1.io);
  assert.equal(created.activated, true); assert.equal(f.submissions.length, 0);
  assert.equal((await f.service.review()).wallet.policy.enabled, true);
  const restored = new WalletStore(MAINNET, { ...f.deps, root: join(f.parent, "restored") });
  const backup = await restoreWallet(MAINNET, restored, out, Buffer.from(recoveryPassword));
  assert.equal(backup.account, created.account); assert.equal(backup.policy.enabled, false);
  assert.ok(interaction1.secrets.every(secret => secret.every(byte => byte === 0)));
  assert.ok(!interaction1.output.join("\n").includes(password.toString()));
  assert.ok(!interaction1.output.join("\n").includes(recoveryPassword));
  const again = interaction(["1"], "unused");
  assert.equal((await setupWallet(f.service, f.root, again.io)).account, created.account);
  assert.equal(again.secrets.length, 0); assert.equal(f.submissions.length, 0);
});

test("setup cannot re-enable after a repeated disable during backup even if the marker disappears", async t => {
  for (const createdByMcp of [false, true]) {
    const f = await fixture(t, { existing: true });
    if (createdByMcp) await f.store.createOrLoad();
    const { io } = interaction(freshAnswers(), join(f.parent, "backup.json"));
    const ask = io.ask;
    io.ask = async label => {
      if (label.startsWith("Encrypted backup path")) {
        await f.store.disable();
        await f.service.latchDisable();
        for (const name of ["disabled", "disabled.pending"]) await rm(join(f.root, "wallet", name));
      }
      return ask(label);
    };
    await assert.rejects(setupWallet(f.service, f.root, io), { code: "approval_required" });
    assert.equal((await f.service.review()).wallet.policy.enabled, false);
  }
});

test("failed backup and interrupted activation leave new wallets disabled; resume keeps the same key", async t => {
  const f = await fixture(t, { existing: true });
  const broken = interaction(freshAnswers(), join(f.parent, "missing-parent", "backup.json"));
  await assert.rejects(setupWallet(f.service, f.root, broken.io));
  const before = (await f.service.review()).wallet;
  assert.equal(before.policy.enabled, false);
  const resumed = interaction(["", "y", "", "y", "y", ""], join(f.parent, "resumed.json"));
  const result = await setupWallet(f.service, f.root, resumed.io);
  assert.equal(result.account, before.account); assert.equal(result.activated, false);
  const steps = setupNextSteps(result, "Incentiv", "work");
  assert.doesNotMatch(steps, /fund this address|Send AMOUNT/);
  assert.match(steps, /incentiv-mcp --wallet-profile work setup/);
  assert.match(steps, /incentiv-mcp --wallet-profile work wallet disable/);
  assert.equal((await f.service.review()).wallet.policy.enabled, false);
  assert.equal(f.submissions.length, 0);
  const finish = interaction(["", "y", "", "y", "y", "ENABLE"], join(f.parent, "finished.json"));
  const enabled = await setupWallet(f.service, f.root, finish.io);
  assert.equal(enabled.account, before.account);
  assert.match(setupNextSteps(enabled, "Incentiv", "default"), /fund this address on Incentiv/);
  assert.equal((await f.service.review()).wallet.policy.enabled, true);
});

test("keeping current permissions still offers the registry once approved, and only points to approval before that", async t => {
  const base = withoutAgentRegistry(MAINNET), old = await fixture(t, { config: base }), f = await fixture(t, { root: old.root, existing: true }), portal = "0x0000000000000000000000000000000000000002";
  await f.store.session(async s => s.savePolicy({ ...s.envelope.policy, enabled: false }));
  const pending = interaction(["", "y", "y", "y", ""], join(old.parent, "unapproved.json"));
  await setupWallet(f.service, f.root, pending.io);
  assert.ok(!pending.questions.some(q => q.startsWith("Allow this agent")));
  assert.ok(pending.output.some(line => line.includes("wallet capabilities approve")));
  assert.equal((await f.service.review()).wallet.manifest_id, base.manifest.manifestId);

  await approveCapabilities(f.store, base, MAINNET, password, digest(await reviewCapabilities(f.store, base, MAINNET)));
  const approved = interaction(["", "y", "y", portal, "y", "y", "ENABLE"], join(old.parent, "approved.json"));
  await setupWallet(f.service, f.root, approved.io);
  const { limits: saved, enabled } = (await f.service.review()).wallet.policy;
  assert.equal(enabled, true);
  assert.deepEqual(saved.agentRegistry, { parents: [portal], allowUnlink: false });
  assert.equal(saved.targets[MAINNET.manifest.agentRegistry.proxy.address.toLowerCase()].length, 1, "link only: connections are permanent");
  assert.deepEqual(saved.tokens, limits.tokens);
});

test("replacing permissions on a wallet that has not approved the registry does not ask for Portal accounts", async t => {
  const base = withoutAgentRegistry(MAINNET), old = await fixture(t, { config: base }), f = await fixture(t, { root: old.root, existing: true });
  await f.store.session(async s => s.savePolicy({ ...s.envelope.policy, enabled: false }));
  const replaced = interaction(["", "n", "CENT", recipient, "n", "0.01", "100", "1000", "20", "20", "n", "y", "y", ""], join(old.parent, "replaced.json"));
  await setupWallet(f.service, f.root, replaced.io);
  assert.ok(!replaced.questions.some(q => /Portal accounts/.test(q)), "setup passes the wallet's approval state to promptPolicy");
  assert.ok(replaced.output.some(line => line.includes("run wallet capabilities approve, then rerun setup")));
  assert.equal((await f.service.review()).wallet.policy.limits.agentRegistry, undefined);
});

test("keeping a policy from an earlier build drops its unlink permission before the review", async t => {
  const old = await fixture(t), f = await fixture(t, { root: old.root, existing: true }), portal = "0x0000000000000000000000000000000000000002";
  const registry = MAINNET.manifest.agentRegistry.proxy.address.toLowerCase(), link = toFunctionSelector("link(address,address,uint256,bytes,uint256,bytes)"), unlink = toFunctionSelector("unlink()");
  await f.store.session(async s => s.savePolicy({ ...s.envelope.policy, enabled: false, limits: { ...s.envelope.policy.limits, agentRegistry: { parents: [portal], allowUnlink: true }, targets: { ...s.envelope.policy.limits.targets, [registry]: [link, unlink] } } }));
  const kept = interaction(["", "y", "y", "y", "ENABLE"], join(old.parent, "kept.json"));
  await setupWallet(f.service, f.root, kept.io);
  assert.ok(kept.output.some(line => line.includes("unlink permission an earlier version saved is left out below")));
  const summary = kept.output.find(line => line.includes("Contract permissions"));
  assert.ok(summary && !summary.includes(unlink), "the reviewed summary no longer lists unlink()");
  const { limits: saved } = (await f.service.review()).wallet.policy;
  assert.deepEqual(saved.agentRegistry, { parents: [portal], allowUnlink: false });
  assert.deepEqual(saved.targets[registry], [link]);
});

test("keeping permissions after the registry moves offers its link permission, keeping parents and limits", async t => {
  const registry = MAINNET.manifest.agentRegistry.proxy.address.toLowerCase(), link = toFunctionSelector("link(address,address,uint256,bytes,uint256,bytes)");
  const earlier = "0x00000000000000000000000000000000000000aa", portal = "0x0000000000000000000000000000000000000002";
  for (const accept of [true, false]) {
    const old = await fixture(t), f = await fixture(t, { root: old.root, existing: true });
    // The policy was saved when the approved registry lived at an earlier proxy.
    await f.store.session(async s => s.savePolicy({ ...s.envelope.policy, enabled: false, limits: { ...s.envelope.policy.limits, agentRegistry: { parents: [portal], allowUnlink: false }, targets: { ...s.envelope.policy.limits.targets, [earlier]: [link] } } }));
    const kept = interaction(["", "y", accept ? "y" : "n", "y", "y", "ENABLE"], join(old.parent, `moved-${accept}.json`));
    await setupWallet(f.service, f.root, kept.io);
    assert.ok(kept.questions.some(q => q.includes(`Agent Registry is now at ${registry}`) && q.includes(portal)));
    assert.ok(!kept.questions.some(q => q.startsWith("Allow this agent")), "the parent list is kept, not asked again");
    const { limits: saved } = (await f.service.review()).wallet.policy;
    assert.deepEqual(saved.agentRegistry, { parents: [portal], allowUnlink: false });
    assert.deepEqual(saved.tokens, limits.tokens);
    assert.deepEqual(saved.targets[earlier], [link]);
    if (accept) assert.deepEqual(saved.targets[registry], [link]);
    else { assert.equal(saved.targets[registry], undefined); assert.ok(kept.output.some(line => line.includes("terminal approval"))); }
  }
});

test("registry permission merges with a differently cased target, and unlink is dropped from a moved registry", async t => {
  const { withLinkPermission, withoutUnlink } = await import("../src/setup-policy.ts");
  const registry = MAINNET.manifest.agentRegistry.proxy.address, link = toFunctionSelector("link(address,address,uint256,bytes,uint256,bytes)"), unlink = toFunctionSelector("unlink()");
  const merged = withLinkPermission(MAINNET, { ...limits, targets: { ...limits.targets, [registry]: [] } });
  assert.deepEqual(Object.keys(merged.targets).filter(key => key.toLowerCase() === registry.toLowerCase()), [registry]);
  assert.deepEqual(merged.targets[registry], [link]);
  assert.equal(withLinkPermission(MAINNET, merged), merged);
  const earlier = "0x00000000000000000000000000000000000000aa";
  const cleaned = withoutUnlink(MAINNET, { ...limits, agentRegistry: { parents: [], allowUnlink: true }, targets: { ...limits.targets, [earlier]: [link, unlink] } });
  assert.deepEqual(cleaned.targets[earlier], [link]); assert.equal(cleaned.agentRegistry.allowUnlink, false);
});

test("MCP-created wallet can establish disabled administration before backup, and cancellation never enables it", async t => {
  const f = await fixture(t, { existing: true });
  const before = await f.store.createOrLoad();
  const cancelled = interaction([...freshAnswers().slice(0, -1), "cancel"], join(f.parent, "mcp-backup.json"));
  const result = await setupWallet(f.service, f.root, cancelled.io);
  assert.equal(result.account, before.account);
  const policy = (await f.service.review()).wallet.policy;
  assert.equal(policy.configured, true); assert.equal(policy.enabled, false);
  await assert.rejects(f.service.send("transfer", args("11111111-1111-4111-8111-111111111111")), { code: "wallet_locked" });
});

test("saving disabled policy preserves restored-copy acknowledgement and existing activation behavior", async t => {
  const f = await fixture(t), out = join(f.parent, "restored.json");
  await backupWallet(MAINNET, f.store, out, password, Buffer.from(recoveryPassword));
  const restored = new WalletStore(MAINNET, { ...f.deps, root: join(f.parent, "restored-copy") });
  await restoreWallet(MAINNET, restored, out, Buffer.from(recoveryPassword));
  const { WalletService } = await import("../src/wallet/service.ts");
  const service = new WalletService(f.service.ctx, restored, f.chain);
  let review = await service.review();
  await service.configure(limits, password, false, digest(review.records), false);
  review = await service.review();
  await assert.rejects(service.configure(limits, password, false, digest(review.records)), { code: "policy_denied" });
  await service.configure(limits, password, true, digest(review.records), true, [], review.activationDigest);
  assert.equal((await service.review()).wallet.policy.enabled, true);
});


test("wallet status directs expired policies to renewal and preserves emergency stop priority", async t => {
  const f = await fixture(t);
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt: 1 } }));
  const expired = await f.service.get();
  assert.equal(expired.reason, "policy_expired");
  assert.match(expired.next_action, /wallet policy configure/);
  await f.store.disable();
  const disabled = await f.service.get();
  assert.equal(disabled.reason, "wallet_disabled");
  assert.match(disabled.next_action, /Renew/);
});

test("registry setup deduplicates parent addresses after case normalization", async () => {
  const parent = "0x16e43840d8D79896A389a3De85aB0B0210C05685";
  const replies = ["", recipient, "y", "y", "1", "100", "1000", "20", "10", "100", "1000", "20", "20", "n", "y", `${parent.toLowerCase()},${parent}`, "n"];
  const { limits: policy } = await promptPolicy(MAINNET, async ref => ref === "CENT" ? native : usdc, async () => { assert.ok(replies.length); return replies.shift(); }, () => {});
  assert.deepEqual(policy.agentRegistry.parents, [parent]);
});

test("guided policy offers x402 only with USDC, and records its cap, sites and sellers", async () => {
  const seller = "0x16e43840d8D79896A389a3De85aB0B0210C05685";
  const replies = ["", recipient, "y", "y", "1", "100", "1000", "20", "10", "100", "1000", "20", "20", "n", "n", "y", "0", "20", "0.05", "http://api.example.com", "https://api.example.com/path", "https://API.Example.com:443, https://data.example.org/", "0x" + "0".repeat(40), seller.toLowerCase()];
  const messages = [];
  const { limits: policy } = await promptPolicy(MAINNET, async ref => ref === "CENT" ? native : usdc, async () => { assert.ok(replies.length); return replies.shift(); }, message => messages.push(message));
  assert.deepEqual(policy.x402, { origins: { mode: "allowlist", origins: ["https://api.example.com", "https://data.example.org"] }, payTo: { mode: "allowlist", addresses: [seller] }, maxPerPayment: "50000" });
  assert.equal(replies.length, 0);
  assert.match(policySummary(policy, [native, usdc]), /x402 payments: up to 0\.05 USDC each/);
  // A maximum above the USDC input limit per operation is refused: that limit would refuse every such payment.
  assert.ok(messages.some(m => /USDC input limit per operation \(10 USDC\) refuses larger payments/.test(m)));
  // The summary shows the lower of the two caps.
  const usdcKey = Object.keys(policy.tokens).find(k => k.toLowerCase() === usdc.address.toLowerCase());
  const tighter = { ...policy, tokens: { ...policy.tokens, [usdcKey]: { ...policy.tokens[usdcKey], perTransaction: "10000" } } };
  assert.match(policySummary(tighter, [native, usdc]), /x402 payments: up to 0\.01 USDC each/);
  // Without USDC in the policy the question is never asked.
  const nativeOnly = ["CENT", recipient, "n", "1", "100", "1000", "20", "20", "n", "n"];
  const { limits: plain } = await promptPolicy(MAINNET, async () => native, async () => { assert.ok(nativeOnly.length); return nativeOnly.shift(); }, () => {});
  assert.equal(plain.x402, undefined);
  assert.match(policySummary(plain, [native]), /x402 payments: disabled/);
});

test("setup's default gas-unit limit admits a token-paid first operation that deploys and links an agent", async () => {
  // Declared on mainnet by a USDC-paid deploy + link (2026-11-10, tx 0x3a6e14f9…): 382,120 verification, 327,100 call,
  // 55,717 pre-verification, and the paymaster's 300,000 verification and 50,000 post-operation limits.
  const firstLink = 382_120n + 327_100n + 55_717n + 300_000n + 50_000n;
  assert.ok(BigInt(technicalLimits.maxGasUnits) >= firstLink * 13n / 10n, "the default keeps at least 30% headroom over a measured first link");
  const told = [];
  const asked = [];
  const answers = ["", "", "n", "1", "1", "1", "1", "1", "1", "1", "1", "1", "n", "n"];
  await promptPolicy(MAINNET, async ref => ({ address: ref === "CENT" ? "native" : MAINNET.manifest.canonicalTokens.USDC.address, symbol: ref, name: ref, decimals: ref === "CENT" ? 18 : 6 }), async q => { asked.push(q); return answers.shift() ?? "n"; }, m => told.push(m)).catch(() => {});
  assert.ok(told.some(m => m.includes("1,500,000 gas units") && m.includes("100,000 gwei fee ceiling")), "setup states the defaults it applies");
});

test("keeping current permissions lets the user keep, change or turn off x402 payments", async t => {
  const old = await fixture(t), f = await fixture(t, { root: old.root, existing: true }), portal = "0x0000000000000000000000000000000000000002";
  const registry = MAINNET.manifest.agentRegistry.proxy.address.toLowerCase(), link = toFunctionSelector("link(address,address,uint256,bytes,uint256,bytes)");
  const usdcLimits = { perTransaction: "1000000", daily: "2000000", exposure: "100000000", gasPayment: "100000" };
  await f.store.session(async s => s.savePolicy({ ...s.envelope.policy, enabled: false, limits: { ...s.envelope.policy.limits, tokens: { ...s.envelope.policy.limits.tokens, [usdc.address]: usdcLimits }, agentRegistry: { parents: [portal], allowUnlink: false }, targets: { ...s.envelope.policy.limits.targets, [registry]: [link] }, x402: { origins: { mode: "any" }, payTo: { mode: "any" }, maxPerPayment: "100000" } } }));
  f.chain.token = async ref => ref.toLowerCase() === usdc.address ? usdc : native;
  // Change: from any site to one site, at a lower maximum.
  const changed = interaction(["", "y", "n", "y", "0.05", "https://api.example.com", "", "y", "y", "ENABLE"], join(old.parent, "changed.json"));
  await setupWallet(f.service, f.root, changed.io);
  assert.deepEqual((await f.service.review()).wallet.policy.limits.x402, { origins: { mode: "allowlist", origins: ["https://api.example.com"] }, payTo: { mode: "any" }, maxPerPayment: "50000" });
  // Off: answering no to allowing x402 removes it.
  await f.store.session(async s => s.savePolicy({ ...s.envelope.policy, enabled: false }));
  const off = interaction(["", "y", "n", "n", "y", "y", "ENABLE"], join(old.parent, "off.json"));
  await setupWallet(f.service, f.root, off.io);
  assert.equal((await f.service.review()).wallet.policy.limits.x402, undefined);
});

test("setup does not ask for Portal accounts on a wallet that has not approved the registry yet", async () => {
  // The same answers as the registry case above (declining x402), without the registry prompt: nothing is left unanswered or saved.
  const replies = ["", recipient, "y", "y", "1", "100", "1000", "20", "10", "100", "1000", "20", "20", "n", "n"], asked = [], told = [];
  const { limits: policy } = await promptPolicy(MAINNET, async ref => ref === "CENT" ? native : usdc, async q => { asked.push(q); assert.ok(replies.length); return replies.shift(); }, m => told.push(m), false);
  assert.equal(policy.agentRegistry, undefined); assert.equal(replies.length, 0);
  assert.ok(!asked.some(q => /Portal accounts/.test(q)));
  assert.ok(told.some(m => /run wallet capabilities approve, then rerun setup/.test(m)));
});

test("setup says why x402 stays off instead of skipping it silently", async () => {
  const told = [], tell = text => told.push(text), ask = async () => { throw new Error("must not ask"); };
  const usdc = MAINNET.manifest.canonicalTokens.USDC.address;
  assert.equal(await promptX402({ ...MAINNET, identity: { ...MAINNET.identity, chainId: 1 } }, { tokens: { [usdc]: { perTransaction: "1" } } }, ask, tell), undefined);
  assert.match(told.pop(), /only on Incentiv Mainnet/);
  assert.equal(await promptX402(MAINNET, { tokens: {} }, ask, tell), undefined);
  assert.match(told.pop(), /need a USDC limit/);
});

test("setup keeps x402 off when its limits would refuse every payment, and warns when only native gas can pay", async () => {
  const told = [], tell = text => told.push(text), refuse = async () => { throw new Error("must not ask"); };
  const usdc = MAINNET.manifest.canonicalTokens.USDC.address;
  const limits = (u, native) => ({ maxBatchCalls: 2, tokens: { [usdc]: { perTransaction: "50000", daily: "1000000", exposure: "1000000", gasPayment: String(X402_MIN_USDC_GAS), ...u }, ...(native ? { native: { perTransaction: "0", daily: native, exposure: native, gasPayment: native } } : {}) } });
  for (const u of [{ gasPayment: "20000" }, { perTransaction: "10000", daily: "20000" }]) {
    assert.equal(await promptX402(MAINNET, limits(u, "0"), refuse, tell), undefined, JSON.stringify(u));
    assert.match(told.pop(), /Every x402 payment would be refused/);
  }
  for (const field of ["daily", "exposure"]) {
    const blocked = limits({ gasPayment: "0" }, "1000000000000000000");
    blocked.tokens.native[field] = "0";
    assert.equal(await promptX402(MAINNET, blocked, refuse, tell), undefined);
    assert.match(told.pop(), /Every x402 payment would be refused/);
  }
  await promptX402(MAINNET, { ...limits({}, "0"), maxBatchCalls: 1 }, refuse, tell);
  await promptX402(MAINNET, limits({ exposure: String(X402_MIN_USDC_GAS) }, "0"), refuse, tell);
  await promptX402(MAINNET, limits({ exposure: "0" }, "100"), refuse, tell);
  // With a native gas allowance, x402 is still offered, with a warning that USDC can't pay its gas.
  const answers = ["n"], ask = async () => answers.shift();
  assert.equal(await promptX402(MAINNET, limits({ gasPayment: "20000" }, "1000000000000000000"), ask, tell), undefined);
  assert.ok(told.some(text => /must pay gas in native/.test(text)));
});

test("setup asks again when a list is longer than the policy allows, instead of failing after every answer", async () => {
  const many = n => Array.from({ length: n }, (_, i) => `0x${(i + 1).toString(16).padStart(40, "0")}`);
  const sites = n => Array.from({ length: n }, (_, i) => `https://s${i}.example.com`);
  const usdc = MAINNET.manifest.canonicalTokens.USDC.address;
  const limits = { maxBatchCalls: 2, tokens: { [usdc]: { perTransaction: "1000000", daily: "10000000", exposure: "10000000", gasPayment: "1000000" } } };
  const told = [], tell = text => told.push(text);
  const replies = ["y", "", sites(MAX_POLICY_LIST + 1).join(","), sites(2).join(","), many(MAX_POLICY_LIST + 1).join(","), many(MAX_POLICY_LIST).join(",")];
  const x402 = await promptX402(MAINNET, limits, async () => { assert.ok(replies.length); return replies.shift(); }, tell);
  assert.equal(replies.length, 0);
  assert.equal(x402.origins.origins.length, 2); assert.equal(x402.payTo.addresses.length, MAX_POLICY_LIST);
  assert.equal(told.filter(m => /at most 100 origins/.test(m)).length, 1);
  assert.equal(told.filter(m => /at most 100 seller payment addresses/.test(m)).length, 1);
  const parents = ["y", many(MAX_POLICY_LIST + 1).join(","), many(3).join(",")];
  const registry = await promptAgentRegistry(MAINNET, async () => { assert.ok(parents.length); return parents.shift(); }, tell);
  assert.equal(parents.length, 0); assert.equal(registry.agentRegistry.parents.length, 3);
  assert.ok(told.some(m => /at most 100 Portal smart-account addresses/.test(m)));
});

test("kept permissions below the default gas unit cap are flagged when a link is added", () => {
  assert.match(linkGasWarning({ maxGasUnits: "1000000" }), /1,000,000 is below the 1,500,000.*terminal approval/);
  assert.equal(linkGasWarning({ maxGasUnits: technicalLimits.maxGasUnits }), undefined);
  // A fresh setup that lowered the cap is told how to raise it there.
  const fresh = linkGasWarning({ maxGasUnits: "1000000" }, false);
  assert.match(fresh, /^The gas unit cap of 1,000,000.*edit the advanced limits/); assert.doesNotMatch(fresh, /kept|without keeping/);
});

test("setup refuses the agent's own account as its Portal parent", async () => {
  const agent = "0x00000000000000000000000000000000000000a1", other = "0x00000000000000000000000000000000000000b2", told = [];
  const replies = ["y", `${other},${agent}`, other];
  const registry = await promptAgentRegistry(MAINNET, async () => replies.shift(), m => told.push(m), agent);
  assert.equal(replies.length, 0);
  assert.deepEqual(registry.agentRegistry.parents.map(p => p.toLowerCase()), [other]);
  assert.ok(told.some(m => /own account, which cannot be its own parent/.test(m)));
});

test("setup asks again for an origin longer than the policy allows, instead of failing after every answer", async () => {
  const told = [], tell = text => told.push(text);
  const usdc = MAINNET.manifest.canonicalTokens.USDC.address;
  const limits = { maxBatchCalls: 2, tokens: { [usdc]: { perTransaction: "50000", daily: "1000000", exposure: "1000000", gasPayment: String(X402_MIN_USDC_GAS) } } };
  const long = `https://${`${"a".repeat(60)}.`.repeat(5)}com`;
  const answers = ["y", "0.05", long, "https://api.example.com", ""], ask = async () => answers.shift();
  const x402 = await promptX402(MAINNET, limits, ask, tell);
  assert.deepEqual(x402.origins, { mode: "allowlist", origins: ["https://api.example.com"] });
  assert.ok(told.some(text => /longer than the 256 characters/.test(text)));
  assert.equal(answers.length, 0);
});

test("the setup command prints why it refuses a configuration the server would not start with, before any prompt or wallet change", async t => {
  const reserved = structuredClone(MAINNET), { bridge } = reserved.manifest;
  bridge.remoteChains.incentiv = bridge.remoteChains.base; delete bridge.remoteChains.base;
  reserved.endpoints.remoteChains.incentiv = reserved.endpoints.remoteChains.base; delete reserved.endpoints.remoteChains.base;
  for (const route of bridge.routes) if (route.remoteChain === "base") route.remoteChain = "incentiv";
  reserved.manifest.manifestId = configurationId(reserved.manifest, "manifestId");
  const directory = await mkdtemp(join(tmpdir(), "incentiv-setup-test-")), file = join(directory, "network.json"), home = join(directory, "home");
  t.after(() => rm(directory, { recursive: true, force: true }));
  await writeFile(file, JSON.stringify(reserved));
  await mkdir(home);
  // The command prints only typed errors, and this run has no terminal, so a refusal after the terminal check would
  // report the terminal instead.
  const command = promisify(execFile)(process.execPath, ["--import", "tsx", fileURLToPath(new URL("../src/index.ts", import.meta.url)), "setup"],
    { env: { ...process.env, INCENTIV_NETWORK_CONFIG: file, HOME: home, USERPROFILE: home }, timeout: 30_000, windowsHide: true });
  await assert.rejects(command, error => {
    assert.equal(error.code, 1);
    assert.match(error.stderr, /validation_failed: A remote bridge chain cannot be named incentiv/);
    return true;
  });
  assert.deepEqual(await readdir(home), []);
});

test("reconnect persists a stop that arrives after setup's initial review", async t => {
  const f = await fixture(t);
  const review = f.service.review.bind(f.service);
  f.service.review = async () => {
    const snapshot = await review();
    await f.store.disable();
    return snapshot;
  };
  const { io, output } = interaction(["1"], "unused");
  const reconnect = await setupWallet(f.service, f.root, io);
  assert.equal(reconnect.activated, false);
  const steps = setupNextSteps(reconnect, "Incentiv", "default");
  assert.match(steps, /get_agent_wallet/);
  assert.doesNotMatch(steps, /fund this address|Send AMOUNT/);
  assert.match(output.join("\n"), /Signing is disabled/);
  for (const name of ["disabled", "disabled.pending"]) await rm(join(f.root, "wallet", name));
  assert.equal((await review()).wallet.policy.enabled, false);
});

test("setup carries a reviewed offline stop through first policy creation and backup", async t => {
  const f = await fixture(t, { existing: true });
  await f.store.createOrLoad();
  await f.store.disable();
  const { io } = interaction(freshAnswers(), join(f.parent, "first-backup.json"));
  assert.equal((await setupWallet(f.service, f.root, io)).activated, true);
  assert.equal(await f.store.session(s => s.disabled()), false);
});

test("an expired, emergency-disabled wallet reports the stop and requires reviewed renewal", async t => {
  const f = await fixture(t);
  await f.store.session(s => s.savePolicy({ ...s.envelope.policy, limits: { ...limits, expiresAt: 1 } }));
  const stale = await f.service.review();
  await f.store.disable();
  const status = await f.service.get();
  assert.equal(status.reason, "wallet_disabled");
  // Renewal clears the stop, so the guidance must say so rather than read like plain expiry.
  assert.match(status.next_action, /Signing is stopped/);
  assert.match(status.next_action, /wallet policy configure.*incentiv-mcp setup re-enables signing.*only if you mean to resume/);
  assert.doesNotMatch(status.next_action, /Saving the renewed policy enables signing/);
  const reconnect = interaction(["1"], "unused");
  await setupWallet(f.service, f.root, reconnect.io);
  assert.match(reconnect.output.join(" "), /Signing is disabled/);
  assert.match(reconnect.output.join(" "), /has expired/);
  await assert.rejects(f.service.configure(limits, password, false, digest(stale.records), true, [], stale.activationDigest),
    { code: "approval_required" });
  const renew = interaction(["", "", ...freshAnswers()], join(f.parent, "renew-disabled.json"));
  assert.equal((await setupWallet(f.service, f.root, renew.io)).activated, true);
  assert.equal(await f.store.session(s => s.disabled()), false);
  assert.equal((await f.service.get()).reason, "operation_required_for_gas_estimate");
});

for (const phase of ["reconciliation", "final write"]) {
  test(`a stop takes precedence over expiry during ${phase} and survives marker loss`, async t => {
    const f = await fixture(t);
    const review = await f.service.review();
    let now = Date.now();
    const expiresAt = now + 60_000;
    t.mock.method(Date, "now", () => now);
    const stop = async () => {
      await f.store.disable();
      now = expiresAt;
    };
    if (phase === "reconciliation") {
      const state = f.chain.state;
      f.chain.state = async () => { await stop(); return state(); };
    } else {
      const session = f.store.session.bind(f.store);
      f.store.session = work => session(s => {
        const save = s.savePolicy;
        s.savePolicy = async policy => {
          await save(policy);
          if (policy.enabled) await stop();
        };
        return work(s);
      });
    }
    await assert.rejects(f.service.configure({ ...limits, expiresAt }, password, false, digest(review.records), true, [], review.activationDigest),
      { code: phase === "reconciliation" ? "approval_required" : "wallet_locked" });
    for (const name of ["disabled", "disabled.pending"]) await rm(join(f.root, "wallet", name));
    const reopened = await fixture(t, { root: f.root, existing: true });
    assert.equal((await reopened.service.get()).reason, "wallet_disabled");
  });
}

test("a deadline reached while clearing reviewed stops leaves the saved policy disabled", async t => {
  const f = await fixture(t);
  await f.store.disable();
  const review = await f.service.review();
  let now = Date.now();
  const expiresAt = now + 60_000;
  t.mock.method(Date, "now", () => now);
  const session = f.store.session.bind(f.store);
  f.store.session = work => session(s => {
    const clear = s.clearDisabled;
    s.clearDisabled = async marker => { await clear(marker); now = expiresAt; };
    return work(s);
  });
  await assert.rejects(f.service.configure({ ...limits, expiresAt }, password, false, digest(review.records), true, [], review.activationDigest),
    { code: "policy_expired" });
  const { service } = await fixture(t, { root: f.root, existing: true });
  assert.equal((await service.get()).reason, "wallet_disabled");
  assert.equal((await service.review()).wallet.policy.limits.expiresAt, undefined);
});

test("encrypted backups cannot use the wallet's emergency stop filenames", async t => {
  const f = await fixture(t);
  for (const name of ["disabled", "disabled.pending", "disabled.observed", "disabled.claimed"]) {
    const path = join(f.root, "wallet", name);
    await assert.rejects(backupWallet(MAINNET, f.store, path, password, Buffer.from(recoveryPassword)),
      { code: "validation_failed" });
    await assert.rejects(fsp.stat(path), { code: "ENOENT" });
  }
  const outside = join(f.parent, "disabled.claimed");
  await backupWallet(MAINNET, f.store, outside, password, Buffer.from(recoveryPassword));
  assert.ok((await readFile(outside)).length > 0);
});

test("oversized policies leave no creation evidence and preserve existing wallets and stops", async t => {
  const addresses = Array.from({ length: 1500 }, (_, i) => "0x" + (i + 1).toString(16).padStart(40, "0"));
  const oversized = { ...limits, recipients: { mode: "allowlist", addresses } };
  const empty = await fixture(t, { existing: true });
  const refusal = { code: "validation_failed", message: /64 KiB/ };
  await assert.rejects(empty.store.initialize(oversized, password), refusal);
  assert.deepEqual(await readdir(empty.root), []);
  const f = await fixture(t);
  for (const stopped of [false, true]) {
    if (stopped) await f.store.disable();
    const review = await f.service.review();
    const file = join(f.root, "wallet", "wallet.json");
    const before = await readFile(file);
    await assert.rejects(f.service.configure(oversized, password, true, digest(review.records), true, [], review.activationDigest), refusal);
    assert.deepEqual(await readFile(file), before);
    assert.deepEqual(await f.service.review(), review);
    assert.equal(await f.service.signingDisabled(), stopped);
  }
});

test("policy configure requires explicit single-instance confirmation", async () => {
  for (const reply of ["", "no", "cancel", "APPROVE"]) {
    await assert.rejects(confirmSingleInstance(async () => reply), { code: "policy_denied" });
  }
  assert.equal(await confirmSingleInstance(async () => "SINGLE ACTIVE INSTANCE"), true);
});
