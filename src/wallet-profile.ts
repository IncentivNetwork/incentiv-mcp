import { homedir } from "node:os";
import { join } from "node:path";

/** A local startup choice, never a network configuration or MCP tool argument. */
export function walletProfile(profile = "default") {
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(profile) || profile.endsWith("-")) {
    throw new Error("Wallet profile must be 1-32 lowercase letters, digits or hyphens, starting with a letter and ending with a letter or digit");
  }
  return {
    name: profile,
    root: join(homedir(), profile === "default" ? ".incentiv-mcp" : `.incentiv-mcp-profile-${profile}`),
    credentialService: profile === "default" ? "io.incentiv.mcp.wallet.v1" : `io.incentiv.mcp.wallet.v1.profile.${profile}`,
  };
}

export function parseWalletProfileArgs(input: string[]) {
  const explicit = input[0] === "--wallet-profile";
  if (explicit && !input[1]) throw new Error("Use --wallet-profile <name> before the wallet command");
  const profile = walletProfile(explicit ? input[1] : "default").name;
  const args = input.slice(explicit ? 2 : 0);
  if (args.some(arg => arg === "--wallet-profile" || arg.startsWith("--wallet-profile="))) {
    throw new Error("Specify --wallet-profile <name> once, before the wallet command");
  }
  if (args.length && !["wallet", "setup", "--help", "-h", "--version", "-v"].includes(args[0])) throw new Error("Unknown command; run incentiv-mcp --help");
  return { profile, args };
}

/** Qualify local instructions at the UI boundary. Preserve already qualified commands, so applying it twice is harmless. */
export function profileGuidance(text: string, profile: string): string {
  if (profile === "default") return text;
  const command = `incentiv-mcp --wallet-profile ${walletProfile(profile).name}`;
  return text.replace(
    /\b(incentiv-mcp --wallet-profile [a-z0-9-]+ setup)\b|\b(incentiv-mcp --wallet-profile [a-z0-9-]+ )?(?:incentiv-mcp )?(wallet (?:agent-consent revoke|operation resolve|policy configure|approve|x402 clear-(?:archive|bindings)|capabilities approve|upgrade-implementation|disable|test-transfer|doctor|recover|backup|restore|init))\b|\bincentiv-mcp (setup)\b|\b([Rr]erun|[Rr]un|with) setup\b/g,
    (match, qualifiedSetup, qualified, wallet, setup, verb) => qualifiedSetup || qualified ? match : verb ? `${verb} ${command} setup` : `${command} ${wallet ?? setup}`,
  );
}

/** Only format wallet-authored instructions, including those on individual pending operations. */
export function walletResultJson(result: unknown, profile: string, space?: number) {
  return JSON.stringify(result, (key, value) =>
    (key === "next_action" || key === "content_withheld") && typeof value === "string"
      ? profileGuidance(value, profile) : value, space);
}
