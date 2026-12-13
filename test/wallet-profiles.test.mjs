import assert from "node:assert/strict";
import test from "node:test";
import { homedir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { WalletError } from "../src/wallet/errors.ts";
import { registerWalletTools } from "../src/wallet/tools.ts";
import { registerX402Tools } from "../src/x402/tools.ts";
import { MAINNET } from "../src/config.ts";
import { REGISTRY_APPROVAL_HINT } from "../src/setup-policy.ts";
import { Ctx } from "../src/context.ts";
import { createLocalStdioMcpServer } from "../src/server.ts";
import { walletDirectory } from "../src/network.ts";
import { localWalletStore } from "../src/wallet/store.ts";
import { parseWalletProfileArgs, profileGuidance, walletProfile } from "../src/wallet-profile.ts";

test("default wallet profile preserves the existing directory and credential namespace", () => {
  assert.deepEqual(walletProfile(), { name: "default", root: join(homedir(), ".incentiv-mcp"), credentialService: "io.incentiv.mcp.wallet.v1" });
  assert.equal(join(walletProfile().root, "wallet"), walletDirectory());
  assert.deepEqual(parseWalletProfileArgs([]), { profile: "default", args: [] });
  assert.deepEqual(parseWalletProfileArgs(["wallet", "backup", "--out", "backup.json"]), { profile: "default", args: ["wallet", "backup", "--out", "backup.json"] });
});

test("named profiles isolate both paths and native credentials without path or case aliases", () => {
  const names = ["default", "fresh", "fresh-2", "backups", "con"];
  const locations = names.map(walletProfile);
  assert.equal(new Set(locations.map(p => p.root.toLowerCase())).size, names.length);
  assert.equal(new Set(locations.map(p => p.credentialService.toLowerCase())).size, names.length);
  assert.ok(locations.every(p => p.root !== join(homedir(), ".incentiv-mcp-backups")));
  for (const name of ["", "../default", "a/b", "a\\b", "Default", "FRESH", "fresh.", "fresh ", "-fresh", "fresh-", "a:b", "é", "x".repeat(33)]) {
    assert.throws(() => walletProfile(name));
    assert.throws(() => localWalletStore(MAINNET, name));
  }
});

test("profiles require an explicit startup argument and reject misplaced, duplicate or HTTP selection", () => {
  assert.deepEqual(parseWalletProfileArgs(["--wallet-profile", "fresh", "wallet", "init"]), { profile: "fresh", args: ["wallet", "init"] });
  assert.deepEqual(parseWalletProfileArgs(["--wallet-profile", "fresh"]), { profile: "fresh", args: [] });
  for (const args of [
    ["--wallet-profile"], ["--wallet-profile=fresh"], ["wallet", "init", "--wallet-profile", "fresh"],
    ["--wallet-profile", "fresh", "--wallet-profile", "other"], ["--wallet-profile", "fresh", "--http", "3012"],
    ["--wallet-profiel", "fresh"], ["--wallet-profile", "fresh", "unknown"],
  ]) assert.throws(() => parseWalletProfileArgs(args));
});

test("named-profile MCP retains all 36 tools without creating or loading a wallet", async () => {
  const bundle = await createLocalStdioMcpServer(new Ctx(MAINNET), "profile-catalog-test");
  try {
    assert.equal(bundle.catalog.length, 36);
    assert.deepEqual(bundle.catalog.filter(t => ["create_agent_wallet", "get_agent_wallet", "send_transfer", "send_swap", "get_agent_operation"].includes(t.name)).map(t => t.name), ["create_agent_wallet", "get_agent_wallet", "send_transfer", "send_swap", "get_agent_operation"]);
  } finally { await bundle.server.close(); }
});

test("named-profile docs and consent instructions keep the selected wallet", async () => {
  const { server } = await createLocalStdioMcpServer(new Ctx(MAINNET), "fresh");
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "profile-test", version: "0.0.0" });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  try {
    const docs = (await client.readResource({ uri: "incentiv://docs" })).contents[0].text;
    for (const action of ["setup", "wallet disable", "wallet agent-consent revoke"]) {
      assert.ok(docs.includes(`incentiv-mcp --wallet-profile fresh ${action}`));
    }
    assert.doesNotMatch(docs, /--wallet-profile fresh incentiv-mcp/);
    const sign = (await client.listTools()).tools.find(tool => tool.name === "sign_agent_link");
    assert.match(sign.description, /incentiv-mcp --wallet-profile fresh wallet agent-consent revoke/);
  } finally { await client.close(); await server.close(); }
});

test("wallet and x402 recovery commands preserve startup profile without rewriting seller content", async () => {
  const text = "incentiv-mcp setup";
  const wallet = {
    get: async () => ({
      next_action: "Use incentiv-mcp wallet policy configure or incentiv-mcp setup.",
      pending_operations: [{ next_action: "Run wallet operation resolve abc --replace" }],
    }),
    create: async () => { throw new WalletError("policy_denied", "Run wallet capabilities approve"); },
    x402Requirements: async () => ({ next_action: text, content: { content_withheld: text } }),
    payX402: async () => ({ next_action: text, content: { text }, seller_error: text }),
  };
  for (const profile of ["fresh", "default"]) {
    const handlers = {}, server = { registerTool(name, _, handler) { handlers[name] = handler; } };
    registerWalletTools(server, wallet, undefined, profile);
    registerX402Tools(server, wallet, undefined, profile);
    const run = async name => JSON.parse((await handlers[name]({})).content[0].text);
    const prefix = profile === "fresh" ? "incentiv-mcp --wallet-profile fresh " : "";
    const command = prefix || "incentiv-mcp ";
    const status = await run("get_agent_wallet");
    assert.equal(status.next_action, `Use ${command}wallet policy configure or ${command}setup.`);
    assert.equal(status.pending_operations[0].next_action, `Run ${prefix}wallet operation resolve abc --replace`);
    assert.equal((await run("create_agent_wallet")).message, `policy_denied: Run ${prefix}wallet capabilities approve`);
    assert.equal((await run("get_x402_payment_requirements")).content.content_withheld, `${command}setup`);
    const paid = await run("pay_x402_resource");
    assert.equal(paid.next_action, `${command}setup`);
    assert.equal(paid.content.text, text);
    assert.equal(paid.seller_error, text);
  }
});

test("bare setup instructions name the selected profile and qualification is idempotent", () => {
  const cases = [
    [REGISTRY_APPROVAL_HINT, "run incentiv-mcp --wallet-profile fresh wallet capabilities approve, then rerun incentiv-mcp --wallet-profile fresh setup."],
    ["Setup cancelled. Rerun setup to continue with the same wallet.", "Rerun incentiv-mcp --wallet-profile fresh setup to continue"],
    ["Renew it with wallet policy configure or rebuild permissions with incentiv-mcp setup.", "rebuild permissions with incentiv-mcp --wallet-profile fresh setup."],
    ["Choose 2 to finish setup.", "Choose 2 to finish setup."],
  ];
  for (const [text, expected] of cases) {
    const once = profileGuidance(text, "fresh");
    assert.ok(once.includes(expected), once);
    assert.equal(profileGuidance(once, "fresh"), once);
    assert.equal(profileGuidance(text, "default"), text);
  }
  // A profile named like a verb must not let the bare-setup rule match inside an already qualified command.
  for (const profile of ["dry-run", "rerun", "with"]) {
    const once = profileGuidance("Rerun setup, run incentiv-mcp setup, or run incentiv-mcp wallet disable.", profile);
    assert.equal(once, `Rerun incentiv-mcp --wallet-profile ${profile} setup, run incentiv-mcp --wallet-profile ${profile} setup, or run incentiv-mcp --wallet-profile ${profile} wallet disable.`);
    assert.equal(profileGuidance(once, profile), once);
  }
});
