import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import {
  formatBlockTime,
  lamportsToSol,
  redactRpcUrl,
  redactRpcUrlInText,
} from "../dist/format.js";
import { knownProgramName } from "../dist/programs.js";
import { fetchWithTimeout, summarizeTransaction } from "../dist/rpc.js";

test("redactRpcUrl keeps only scheme and host", () => {
  assert.equal(
    redactRpcUrl("https://api.mainnet-beta.solana.com"),
    "https://api.mainnet-beta.solana.com/",
  );
  // API key in the query string.
  assert.equal(
    redactRpcUrl("https://mainnet.example.com/?api-key=SECRET"),
    "https://mainnet.example.com/",
  );
  // API key in the path.
  assert.equal(
    redactRpcUrl("https://solana-mainnet.example.com/v2/SECRET"),
    "https://solana-mainnet.example.com/",
  );
  // Credentials in the userinfo, plus a port.
  assert.equal(
    redactRpcUrl("https://user:SECRET@rpc.example.com:8443/path?k=v"),
    "https://rpc.example.com:8443/",
  );
  // Malformed values cannot leak a path or query either.
  assert.equal(redactRpcUrl("example.com/v2/SECRET?api-key=SECRET"), "example.com");
  assert.ok(!redactRpcUrl("ht!tp://user:SECRET@host.example/v2/SECRET").includes("SECRET"));
});

test("redactRpcUrlInText scrubs embedded URLs, paths, and queries", () => {
  const url = "https://rpc.example.com/v2/SECRET?api-key=SECRET";
  const scrubbed = redactRpcUrlInText(`fetch failed for ${url} (retrying)`, url);
  assert.ok(!scrubbed.includes("SECRET"));
  assert.ok(scrubbed.includes("https://rpc.example.com/"));
  assert.ok(!redactRpcUrlInText("error at /v2/SECRET?api-key=SECRET", url).includes("SECRET"));
});

test("known programs: legacy loader, sysvar/native owners, no fictional rent program", () => {
  assert.equal(
    knownProgramName("BPFLoader2111111111111111111111111111111111"),
    "BPF Loader v2 (legacy)",
  );
  assert.equal(
    knownProgramName("BPFLoaderUpgradeab1e11111111111111111111111"),
    "BPF Loader (Upgradeable)",
  );
  assert.equal(
    knownProgramName("Sysvar1111111111111111111111111111111111111"),
    "Sysvar Program",
  );
  assert.equal(
    knownProgramName("NativeLoader1111111111111111111111111111111"),
    "Native Loader",
  );
  assert.equal(
    knownProgramName("Rent111111111111111111111111111111111111111"),
    undefined,
  );
});

test("formatBlockTime keeps fractional seconds without a stray dot", () => {
  assert.equal(formatBlockTime(1.5), "1970-01-01 00:00:01.5 UTC");
  assert.equal(formatBlockTime(1.25), "1970-01-01 00:00:01.25 UTC");
  assert.equal(formatBlockTime(2), "1970-01-01 00:00:02 UTC");
});

test("lamportsToSol stays exact for large safe-integer amounts", () => {
  assert.equal(lamportsToSol(564_001_705_209), "564.001705209");
  assert.equal(lamportsToSol(4_443_974_726_197), "4443.974726197");
  assert.equal(lamportsToSol(-767_839), "-0.000767839");
});

function fakeTx(meta) {
  return {
    slot: 123,
    blockTime: 1_700_000_000,
    meta,
    transaction: {
      message: {
        accountKeys: [
          { pubkey: { toBase58: () => "AccountA111111111111111111111111111111111" } },
          { pubkey: { toBase58: () => "AccountB111111111111111111111111111111111" } },
        ],
        instructions: [],
      },
    },
  };
}

test("summarizeTransaction reports meta:null as unknown, never success", () => {
  const summary = summarizeTransaction("sig", fakeTx(null));
  assert.equal(summary.status, "unknown");
  assert.equal(summary.feeLamports, null);
  assert.equal(summary.feeSol, null);
  assert.equal(summary.error, null);
  assert.deepEqual(summary.solBalanceChanges, []);
  assert.deepEqual(summary.tokenBalanceChanges, []);
});

test("summarizeTransaction uses exact uiAmountString and skips zero token changes", () => {
  const tokenBalance = (accountIndex, amount, uiAmountString) => ({
    accountIndex,
    mint: "Mint111111111111111111111111111111111111111",
    owner: "Owner11111111111111111111111111111111111111",
    uiTokenAmount: { amount, decimals: 9, uiAmount: 1e-9, uiAmountString },
  });
  const summary = summarizeTransaction(
    "sig",
    fakeTx({
      err: null,
      fee: 5_000,
      computeUnitsConsumed: 200,
      preBalances: [1_000_000, 0],
      postBalances: [995_000, 0],
      // Account 0: 0 -> 1 raw unit (float uiAmount would render as 1e-9).
      // Account 1: appears holding exactly zero, so it is not a change.
      preTokenBalances: [tokenBalance(0, "0", "0")],
      postTokenBalances: [
        tokenBalance(0, "1", "0.000000001"),
        tokenBalance(1, "0", "0"),
      ],
      innerInstructions: [],
      logMessages: [],
    }),
  );
  assert.equal(summary.status, "success");
  assert.equal(summary.feeLamports, 5_000);
  assert.equal(summary.tokenBalanceChanges.length, 1);
  assert.equal(summary.tokenBalanceChanges[0].preUiAmount, "0");
  assert.equal(summary.tokenBalanceChanges[0].postUiAmount, "0.000000001");
});

test("fetchWithTimeout rejects a hung endpoint with a plain timeout error", async () => {
  const server = createServer(() => {
    // Never respond.
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const { port } = server.address();
    await assert.rejects(
      fetchWithTimeout(`http://127.0.0.1:${port}/`, undefined, 50),
      /timed out after 0\.05s/,
    );
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const runCli = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });

test("CLI parser: help, unknown command, and option placement", () => {
  const help = runCli("--help");
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage:/);

  // `bogus --help` is an unknown-command error, not a successful help print.
  const bogus = runCli("bogus", "--help");
  assert.equal(bogus.status, 1);
  assert.match(bogus.stderr, /unknown command "bogus"/);

  // No arguments: usage error, help on stderr.
  const bare = runCli();
  assert.equal(bare.status, 1);
  assert.match(bare.stderr, /Usage:/);

  // Options may precede the command; errors honor --json wherever it appears.
  const jsonError = runCli("--json", "tx", "not-a-signature!");
  assert.equal(jsonError.status, 1);
  assert.match(JSON.parse(jsonError.stderr).error, /not valid base58/);

  const extra = runCli("tx", "a", "b");
  assert.equal(extra.status, 1);
  assert.match(extra.stderr, /unexpected extra argument "b"/);
});

test("CLI errors never echo RPC credentials", () => {
  const result = runCli(
    "tx",
    "1".repeat(64),
    "--rpc",
    "ftp://user:SECRET@rpc.example.com/v2/SECRET?api-key=SECRET",
  );
  assert.equal(result.status, 1);
  assert.ok(!result.stderr.includes("SECRET"));
  assert.match(result.stderr, /must be an http\(s\) URL/);
});
