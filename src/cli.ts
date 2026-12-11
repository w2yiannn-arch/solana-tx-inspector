#!/usr/bin/env node
import {
  createRpcRedactor,
  formatDelta,
  formatLamports,
  redactRpcUrl,
  redactRpcUrlInText,
  sanitizeTerminalText,
  truncateLogs,
  validateAddress,
  validateSignature,
} from "./format";
import { describeProgram } from "./programs";
import {
  DEFAULT_RPC_URL,
  MalformedRpcResponseError,
  createConnection,
  fetchAccountSummary,
  fetchTransactionSummary,
  type AccountSummary,
  type TxSummary,
} from "./rpc";

const HELP = `solana-tx-inspector — inspect Solana transactions and accounts via JSON-RPC

Usage:
  solana-tx-inspector tx <signature> [options]
  solana-tx-inspector account <address> [options]
  solana-tx-inspector --help

Commands:
  tx <signature>       Summarize a transaction: status, slot, block time,
                       fee, compute units, programs called (unique per
                       outer/inner kind, outer first), SOL and token
                       balance changes, and program logs.
  account <address>    Show an account's owner, balance, executable flag,
                       data length, and rent epoch.

Options (may appear before or after the command):
  --rpc <url>          JSON-RPC endpoint (default: ${DEFAULT_RPC_URL})
                       Userinfo (https://user:pass@host) is sent as an
                       Authorization: Basic header.
  --rpc=<url>          Same, in --option=value form.
  --json               Print machine-readable JSON instead of text.
                       Program logs are not truncated in JSON output.
                       --help always prints plain text, even with --json.
  -h, --help           Show this help.
  --                   Treat everything after this as positional
                       arguments, even if it starts with "-".

Exit codes:
  0  Inspection succeeded — including a transaction whose own status is
     "failed" or "unknown" (the summary was produced either way).
  1  Usage error, transaction/account not found, or RPC failure.
     Errors go to stderr; with --json they are a {"error": "..."} object.
     Exception: a not-found account prints its summary (exists: false)
     to stdout — as JSON with --json — and still exits 1.

Examples:
  solana-tx-inspector tx <signature>
  solana-tx-inspector account <address> --json
  solana-tx-inspector --json tx <signature>
  solana-tx-inspector tx <signature> --rpc https://api.devnet.solana.com
`;

interface Options {
  command: "tx" | "account";
  target: string;
  rpcUrl: string;
  json: boolean;
}

function fail(message: string, json = false): never {
  // Error text can carry RPC-echoed material; never let it inject
  // terminal escape sequences or forge extra lines, in either mode.
  // Length is capped too: an error that embeds a huge payload (or a
  // regex source, which encodes the credential it was built from)
  // must not dump kilobytes to stderr.
  const sanitized = sanitizeTerminalText(message);
  const clean =
    sanitized.length > 2000
      ? `${sanitized.slice(0, 2000)}… (truncated)`
      : sanitized;
  if (json) console.error(JSON.stringify({ error: clean }));
  else console.error(`Error: ${clean}`);
  process.exit(1);
}

// User-supplied arguments are never echoed in error messages: a
// mistyped command, option, or extra argument may be a credential
// pasted in the wrong place, and even a short token can be one.
// The user can see what they typed; the CLI does not repeat it into
// terminal scrollback, logs, or bug reports.

function parseArgs(argv: string[]): Options {
  // Errors are reported as JSON when --json appears as an option
  // (a "--json" after "--" is a positional argument, not the option).
  const separator = argv.indexOf("--");
  const jsonRequested = argv
    .slice(0, separator === -1 ? argv.length : separator)
    .includes("--json");

  if (argv.length === 0) {
    // No command is a usage error: help goes to stderr, exit code 1.
    console.error(HELP);
    process.exit(1);
  }

  const positionals: string[] = [];
  let rpcUrl = DEFAULT_RPC_URL;
  let json = false;
  let help = false;
  let endOfOptions = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!endOfOptions && arg === "--") {
      endOfOptions = true;
    } else if (!endOfOptions && arg === "--json") {
      json = true;
    } else if (!endOfOptions && (arg === "-h" || arg === "--help")) {
      help = true;
    } else if (!endOfOptions && arg === "--rpc") {
      const value = argv[i + 1];
      // Never swallow the next option as the URL (`--rpc --json` is a
      // missing URL, not an endpoint named "--json").
      if (!value || value.startsWith("-")) {
        fail("--rpc requires a URL, e.g. --rpc https://api.devnet.solana.com", jsonRequested);
      }
      i++;
      rpcUrl = value;
    } else if (!endOfOptions && arg.startsWith("--rpc=")) {
      rpcUrl = arg.slice("--rpc=".length);
      if (!rpcUrl) {
        fail("--rpc requires a URL, e.g. --rpc=https://api.devnet.solana.com", jsonRequested);
      }
    } else if (!endOfOptions && arg.startsWith("-") && arg !== "-") {
      // Never echo the option token: `--api-key=<secret>`, `-x<secret>`,
      // and even a bare short flag may carry credential material.
      fail("unknown option. Run with --help for usage.", jsonRequested);
    } else {
      positionals.push(arg);
    }
  }

  const [command, target, ...extra] = positionals;

  if (help) {
    // --help is only valid alone or after a real command; `bogus --help`
    // is an unknown-command error, not a successful help print.
    if (positionals.length === 0 || (positionals.length === 1 && (command === "tx" || command === "account"))) {
      console.log(HELP);
      process.exit(0);
    }
    if (command !== "tx" && command !== "account") {
      fail('unknown command. Expected "tx" or "account". Run with --help for usage.', jsonRequested);
    }
    fail("unexpected argument alongside --help. Run with --help for usage.", jsonRequested);
  }

  if (command === undefined) {
    fail('missing command. Expected "tx" or "account". Run with --help for usage.', jsonRequested);
  }
  if (command !== "tx" && command !== "account") {
    fail('unknown command. Expected "tx" or "account". Run with --help for usage.', jsonRequested);
  }
  if (extra.length > 0) {
    fail("unexpected extra argument.", jsonRequested);
  }
  if (!target) {
    fail(
      command === "tx"
        ? "missing transaction signature. Usage: solana-tx-inspector tx <signature>"
        : "missing account address. Usage: solana-tx-inspector account <address>",
      jsonRequested,
    );
  }

  let parsedRpc: URL;
  try {
    parsedRpc = new URL(rpcUrl);
  } catch {
    fail(`--rpc value "${redactRpcUrl(rpcUrl)}" is not a valid URL.`, jsonRequested);
  }
  if (parsedRpc.protocol !== "http:" && parsedRpc.protocol !== "https:") {
    fail(`--rpc value "${redactRpcUrl(rpcUrl)}" must be an http(s) URL.`, jsonRequested);
  }

  return { command, target, rpcUrl, json };
}

function printTx(summary: TxSummary): void {
  console.log(`Transaction: ${summary.signature}`);
  console.log(
    `Status:      ${summary.status}${summary.error ? ` — ${sanitizeTerminalText(JSON.stringify(summary.error))}` : ""}`,
  );
  console.log(`Slot:        ${summary.slot.toLocaleString("en-US")}`);
  console.log(`Block time:  ${summary.blockTimeUtc}`);
  console.log(
    `Fee:         ${summary.feeLamports === null ? "unavailable (no transaction metadata)" : formatLamports(summary.feeLamports)}`,
  );
  console.log(
    `Compute:     ${summary.computeUnitsConsumed === null ? "unavailable" : `${summary.computeUnitsConsumed.toLocaleString("en-US")} units`}`,
  );

  console.log("\nPrograms called:");
  if (summary.programs.length === 0) {
    console.log("  (none)");
  }
  for (const program of summary.programs) {
    console.log(`  [${program.kind}] ${describeProgram(program.programId)}`);
  }

  console.log("\nSOL balance changes:");
  if (summary.solBalanceChanges.length === 0) {
    console.log("  (no SOL balance changes)");
  }
  for (const change of summary.solBalanceChanges) {
    console.log(`  ${change.account}`);
    console.log(
      `    ${change.preSol} SOL -> ${change.postSol} SOL  (${formatDelta(change.deltaLamports)})`,
    );
  }

  if (summary.tokenBalanceChanges.length > 0) {
    console.log("\nToken balance changes:");
    for (const change of summary.tokenBalanceChanges) {
      console.log(`  ${change.account} (mint ${change.mint})`);
      console.log(
        `    ${change.preUiAmount ?? "—"} -> ${change.postUiAmount ?? "—"} (raw ${change.preAmount ?? "—"} -> ${change.postAmount ?? "—"}, ${change.decimals} decimals)`,
      );
      if (
        change.preOwner &&
        change.postOwner &&
        change.preOwner !== change.postOwner
      ) {
        console.log(`    owner: ${change.preOwner} -> ${change.postOwner}`);
      } else if (change.owner) {
        console.log(`    owner: ${change.owner}`);
      }
    }
  }

  console.log("\nProgram logs:");
  if (summary.logMessages.length === 0) {
    console.log("  (no logs)");
    return;
  }
  const { lines, omitted } = truncateLogs(summary.logMessages);
  const headCount = Math.ceil(lines.length / 2);
  lines.forEach((line, i) => {
    if (omitted > 0 && i === headCount) {
      console.log(`  ... (${omitted} log lines omitted) ...`);
    }
    console.log(`  ${sanitizeTerminalText(line)}`);
  });
}

function printAccount(summary: AccountSummary): void {
  console.log(`Account:     ${summary.address}`);
  if (!summary.exists) {
    console.log("Status:      not found (account does not exist on this cluster)");
    return;
  }
  console.log(`Owner:       ${summary.owner ? describeProgram(summary.owner) : "unknown"}`);
  console.log(`Balance:     ${formatLamports(summary.lamports)}`);
  console.log(`Executable:  ${summary.executable ? "yes" : "no"}`);
  console.log(`Data length: ${summary.dataLength.toLocaleString("en-US")} bytes`);
  console.log(
    `Rent epoch:  ${summary.rentEpoch === null ? "unavailable" : summary.rentEpoch}${summary.rentEpoch === "18446744073709551615" ? " (rent-exempt)" : ""}`,
  );
}

/**
 * Scrub the free-text parts of a successful summary with the same
 * sweeper used for errors: program logs and the meta.err object are
 * RPC/program-controlled text and can echo the endpoint's API key (or
 * carry terminal escape sequences) just as an error message can.
 * Validated fields (signatures, account keys, mints, amounts) are
 * left untouched. Applied before both text and --json printing, so
 * the JSON stays valid and credential-free.
 */
function scrubTxSummary(summary: TxSummary, rpcUrl: string): TxSummary {
  const redact = createRpcRedactor(rpcUrl);
  // The redactor's pipeline is redact → sanitize → redact (see
  // format.ts): sanitizing again afterwards would add nothing, and
  // the second redaction inside is what scrubs secrets that
  // sanitizing reassembled from escape-interleaved characters.
  const scrubText = (text: string) => redact(text);
  const scrubValue = (value: unknown): unknown => {
    if (typeof value === "string") return scrubText(value);
    if (Array.isArray(value)) return value.map(scrubValue);
    if (value !== null && typeof value === "object") {
      const entries = Object.entries(value).map(
        ([key, entry]) => [scrubText(key), scrubValue(entry)] as const,
      );
      return Object.fromEntries(entries);
    }
    return value;
  };
  return {
    ...summary,
    error: scrubValue(summary.error),
    logMessages: summary.logMessages.map(scrubText),
  };
}

async function main(): Promise<void> {
  const options = parseArgs(process.argv.slice(2));
  const validationError =
    options.command === "tx"
      ? validateSignature(options.target)
      : validateAddress(options.target);
  if (validationError) fail(validationError, options.json);

  try {
    const connection = createConnection(options.rpcUrl);
    if (options.command === "tx") {
      const summary = await fetchTransactionSummary(connection, options.target);
      if (!summary) {
        // The supplied signature is not echoed, here or in any
        // other error message; the user can see what they typed.
        fail(
          `transaction was not found via ${redactRpcUrl(options.rpcUrl)}. ` +
            "It may not exist, may be too old for this RPC's history, or may belong to a different cluster (check --rpc).",
          options.json,
        );
      }
      const scrubbed = scrubTxSummary(summary, options.rpcUrl);
      if (options.json) console.log(JSON.stringify(scrubbed, null, 2));
      else printTx(scrubbed);
      // A "failed"/"unknown" transaction status is a successful
      // inspection: exit code stays 0.
    } else {
      const summary = await fetchAccountSummary(connection, options.target);
      if (options.json) console.log(JSON.stringify(summary, null, 2));
      else printAccount(summary);
      if (!summary.exists) process.exitCode = 1;
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const scrubbed = redactRpcUrlInText(message, options.rpcUrl);
    if (error instanceof MalformedRpcResponseError) {
      // The RPC answered; its payload was malformed. Say so, instead of
      // claiming the request failed.
      fail(
        `malformed RPC response from ${redactRpcUrl(options.rpcUrl)}: ${scrubbed}`,
        options.json,
      );
    }
    fail(
      `RPC request via ${redactRpcUrl(options.rpcUrl)} failed: ${scrubbed}`,
      options.json,
    );
  }
}

main().catch((error: unknown) => {
  // Last-resort handler for failures outside main's own try/catch
  // (argument parsing, redactor construction, printing). The message
  // is scrubbed with the RPC URL's redactor — recovered best-effort
  // from argv, since options may not have parsed — and capped, so an
  // unexpected error can never dump credential material or a regex
  // source that encodes it. The stack is never printed.
  const message = error instanceof Error ? error.message : String(error);
  const argv = process.argv.slice(2);
  let rpcUrl = "";
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--rpc" && argv[i + 1]) rpcUrl = argv[i + 1];
    else if (argv[i].startsWith("--rpc=")) rpcUrl = argv[i].slice(6);
  }
  let scrubbed: string;
  try {
    scrubbed = redactRpcUrlInText(message, rpcUrl);
  } catch {
    scrubbed = "unexpected internal error";
  }
  const clean =
    scrubbed.length > 2000 ? `${scrubbed.slice(0, 2000)}… (truncated)` : scrubbed;
  console.error(`Error: ${clean}`);
  process.exit(1);
});
