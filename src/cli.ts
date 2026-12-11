#!/usr/bin/env node
import { formatDelta, formatLamports, truncateLogs, validateAddress, validateSignature } from "./format";
import { describeProgram } from "./programs";
import {
  DEFAULT_RPC_URL,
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
                       fee, compute units, programs called, SOL and token
                       balance changes, and program logs.
  account <address>    Show an account's owner, balance, executable flag,
                       data length, and rent epoch.

Options:
  --rpc <url>          JSON-RPC endpoint (default: ${DEFAULT_RPC_URL})
  --json               Print machine-readable JSON instead of text.
  -h, --help           Show this help.

Examples:
  solana-tx-inspector tx <signature>
  solana-tx-inspector account <address> --json
  solana-tx-inspector tx <signature> --rpc https://api.devnet.solana.com
`;

interface Options {
  command: "tx" | "account";
  target: string;
  rpcUrl: string;
  json: boolean;
}

function fail(message: string): never {
  console.error(`Error: ${message}`);
  process.exit(1);
}

function parseArgs(argv: string[]): Options {
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    console.log(HELP);
    process.exit(argv.length === 0 ? 1 : 0);
  }

  const [command, ...rest] = argv;
  if (command !== "tx" && command !== "account") {
    fail(`unknown command "${command}". Expected "tx" or "account". Run with --help for usage.`);
  }

  let target: string | undefined;
  let rpcUrl = DEFAULT_RPC_URL;
  let json = false;

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--json") {
      json = true;
    } else if (arg === "--rpc") {
      const value = rest[++i];
      if (!value) fail("--rpc requires a URL, e.g. --rpc https://api.devnet.solana.com");
      rpcUrl = value;
    } else if (arg.startsWith("--rpc=")) {
      rpcUrl = arg.slice("--rpc=".length);
      if (!rpcUrl) fail("--rpc requires a URL, e.g. --rpc=https://api.devnet.solana.com");
    } else if (arg.startsWith("-")) {
      fail(`unknown option "${arg}". Run with --help for usage.`);
    } else if (target === undefined) {
      target = arg;
    } else {
      fail(`unexpected extra argument "${arg}".`);
    }
  }

  if (!target) {
    fail(
      command === "tx"
        ? "missing transaction signature. Usage: solana-tx-inspector tx <signature>"
        : "missing account address. Usage: solana-tx-inspector account <address>",
    );
  }

  try {
    new URL(rpcUrl);
  } catch {
    fail(`--rpc value "${rpcUrl}" is not a valid URL.`);
  }

  return { command, target, rpcUrl, json };
}

function printTx(summary: TxSummary): void {
  console.log(`Transaction: ${summary.signature}`);
  console.log(`Status:      ${summary.status}${summary.error ? ` — ${JSON.stringify(summary.error)}` : ""}`);
  console.log(`Slot:        ${summary.slot.toLocaleString("en-US")}`);
  console.log(`Block time:  ${summary.blockTimeUtc}`);
  console.log(`Fee:         ${formatLamports(summary.feeLamports)}`);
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
      if (change.owner) console.log(`    owner: ${change.owner}`);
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
    console.log(`  ${line}`);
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

async function main(): Promise<void> {
  const options = parseArgs(process.argv.slice(2));
  const validationError =
    options.command === "tx"
      ? validateSignature(options.target)
      : validateAddress(options.target);
  if (validationError) fail(validationError);

  const connection = createConnection(options.rpcUrl);

  try {
    if (options.command === "tx") {
      const summary = await fetchTransactionSummary(connection, options.target);
      if (!summary) {
        fail(
          `transaction ${options.target} was not found via ${options.rpcUrl}. ` +
            "It may not exist, may be too old for this RPC's history, or may belong to a different cluster (check --rpc).",
        );
      }
      if (options.json) console.log(JSON.stringify(summary, null, 2));
      else printTx(summary);
    } else {
      const summary = await fetchAccountSummary(connection, options.target);
      if (options.json) console.log(JSON.stringify(summary, null, 2));
      else printAccount(summary);
      if (!summary.exists) process.exitCode = 1;
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    fail(`RPC request to ${options.rpcUrl} failed: ${message}`);
  }
}

main().catch((error: unknown) => {
  console.error(`Error: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
