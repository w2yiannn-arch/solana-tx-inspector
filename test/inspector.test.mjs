import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import {
  formatBlockTime,
  lamportsToSol,
  redactRpcUrl,
  redactRpcUrlInText,
} from "../dist/format.js";
import { knownProgramName } from "../dist/programs.js";
import {
  MalformedRpcResponseError,
  createConnection,
  fetchAccountSummary,
  fetchWithTimeout,
  formatRentEpoch,
  summarizeTransaction,
} from "../dist/rpc.js";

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
    knownProgramName("BPFLoader1111111111111111111111111111111111"),
    "BPF Loader v1 (legacy)",
  );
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

test("redaction scrubs bare credential components echoed on their own", () => {
  // (a) RPC error echoes only the path key, not the URL.
  assert.equal(
    redactRpcUrlInText(
      "invalid api key SECRETKEY123",
      "https://rpc.example.com/v2/SECRETKEY123",
    ),
    "invalid api key <redacted>",
  );
  // (b) Bare userinfo in an error message.
  const userinfo = redactRpcUrlInText(
    "auth failed for user:SECRETKEY123",
    "https://user:SECRETKEY123@rpc.example.com/",
  );
  assert.ok(!userinfo.includes("SECRETKEY123"));
  assert.ok(!userinfo.includes("user"));
  // Query-string key echoed bare.
  assert.equal(
    redactRpcUrlInText(
      "invalid api key SECRETKEY123",
      "https://rpc.example.com/?api-key=SECRETKEY123",
    ),
    "invalid api key <redacted>",
  );
  // (c) A bare token passed as --rpc is never echoed back.
  assert.equal(redactRpcUrl("SECRETKEY123"), "<redacted>");
  assert.equal(
    redactRpcUrlInText("bad value SECRETKEY123", "SECRETKEY123"),
    "bad value <redacted>",
  );
  const cli = runCli("tx", "1".repeat(64), "--rpc", "SECRETKEY123");
  assert.equal(cli.status, 1);
  assert.ok(!cli.stderr.includes("SECRETKEY123"));
  assert.match(cli.stderr, /is not a valid URL/);
});

test("summarizeTransaction reports a mint change as two token entries", () => {
  const tb = (mint, amount, decimals) => ({
    accountIndex: 0,
    mint,
    owner: "Owner11111111111111111111111111111111111111",
    uiTokenAmount: { amount, decimals, uiAmountString: amount },
  });
  const meta = (pre, post) => ({
    err: null,
    fee: 5_000,
    preBalances: [10_000, 0],
    postBalances: [5_000, 0],
    preTokenBalances: [pre],
    postTokenBalances: [post],
    innerInstructions: [],
    logMessages: [],
  });
  // Same raw amount, different mint/decimals: must not vanish or merge.
  const sameRaw = summarizeTransaction(
    "sig",
    fakeTx(meta(tb("MintA", "100", 6), tb("MintB", "100", 9))),
  );
  assert.equal(sameRaw.tokenBalanceChanges.length, 2);
  assert.deepEqual(
    sameRaw.tokenBalanceChanges.map((c) => [c.mint, c.preAmount, c.postAmount, c.decimals]),
    [
      ["MintA", "100", null, 6],
      ["MintB", null, "100", 9],
    ],
  );
  assert.equal(sameRaw.tokenBalanceChanges[0].postUiAmount, null);
  assert.equal(sameRaw.tokenBalanceChanges[1].preUiAmount, null);
});

test("malformed RPC data is guarded, not fabricated or mislabeled", () => {
  const tb = (amount) => ({
    accountIndex: 0,
    mint: "Mint111111111111111111111111111111111111111",
    owner: "Owner11111111111111111111111111111111111111",
    uiTokenAmount: { amount, decimals: 6, uiAmountString: amount },
  });
  const baseMeta = {
    err: null,
    fee: 5_000,
    preBalances: [10_000, 0],
    postBalances: [5_000, 0],
    preTokenBalances: [],
    postTokenBalances: [],
    innerInstructions: [],
    logMessages: [],
  };
  // Non-integer token amount: a malformed-response error, not a BigInt
  // SyntaxError.
  assert.throws(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx({ ...baseMeta, preTokenBalances: [tb("abc")] }),
      ),
    (error) =>
      error instanceof MalformedRpcResponseError &&
      /token amount "abc" is not a non-negative integer string/.test(error.message),
  );
  // Balances shorter than accountKeys: skip, never fabricate a zero.
  const short = summarizeTransaction(
    "sig",
    fakeTx({ ...baseMeta, preBalances: [100], postBalances: [90, 50] }),
  );
  assert.deepEqual(
    short.solBalanceChanges.map((c) => c.account),
    ["AccountA111111111111111111111111111111111"],
  );
  // Out-of-range / NaN block time: unavailable, not a RangeError.
  assert.equal(formatBlockTime(Number.NaN), "unavailable");
  assert.equal(formatBlockTime(1e15), "unavailable");
  assert.equal(formatBlockTime(-1e15), "unavailable");
  // rentEpoch: only the u64::MAX representation is the sentinel.
  assert.equal(formatRentEpoch(2 ** 64), "18446744073709551615");
  assert.equal(formatRentEpoch(1e16), "10000000000000000");
  assert.equal(formatRentEpoch(42), 42);
  assert.equal(formatRentEpoch(null), null);
  assert.equal(formatRentEpoch(Number.NaN), null);
});

/** Start a one-shot JSON-RPC stub; `respond(body)` returns {result} or {error}. */
async function startRpcStub(respond) {
  const requests = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      const parsed = JSON.parse(body);
      requests.push({ url: req.url, headers: req.headers, body: parsed });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, ...respond(parsed) }));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    requests,
    port: server.address().port,
    close: async () => {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

const runCliAsync = (...args) =>
  new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], { encoding: "utf8" });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });

test("RPC URL userinfo is sent as Authorization: Basic, not in the URL", async () => {
  const stub = await startRpcStub(() => ({
    result: { context: { slot: 1 }, value: null },
  }));
  try {
    const connection = createConnection(
      `http://user:SECRET@127.0.0.1:${stub.port}/rpc-path`,
    );
    const summary = await fetchAccountSummary(
      connection,
      "11111111111111111111111111111111",
    );
    assert.equal(summary.exists, false);
    assert.equal(stub.requests.length, 1);
    assert.equal(stub.requests[0].url, "/rpc-path");
    assert.equal(
      stub.requests[0].headers.authorization,
      `Basic ${Buffer.from("user:SECRET").toString("base64")}`,
    );
  } finally {
    await stub.close();
  }
});

test("CLI not-found: account summary on stdout, tx error on stderr", async () => {
  const stub = await startRpcStub((body) =>
    body.method === "getAccountInfo"
      ? { result: { context: { slot: 1 }, value: null } }
      : { result: null },
  );
  try {
    const rpc = `http://127.0.0.1:${stub.port}/`;
    // Documented exception: exists:false summary to stdout, exit 1.
    const account = await runCliAsync(
      "account",
      "11111111111111111111111111111111",
      "--json",
      "--rpc",
      rpc,
    );
    assert.equal(account.status, 1);
    assert.equal(JSON.parse(account.stdout).exists, false);
    assert.equal(account.stderr, "");
    // A not-found transaction is an {"error": ...} object on stderr.
    const tx = await runCliAsync("tx", "1".repeat(64), "--json", "--rpc", rpc);
    assert.equal(tx.status, 1);
    assert.match(JSON.parse(tx.stderr).error, /was not found/);
    assert.equal(tx.stdout, "");
  } finally {
    await stub.close();
  }
});

test("CLI scrubs a bare key echoed by an RPC error; malformed payload labeled as such", async () => {
  const errorStub = await startRpcStub(() => ({
    error: { code: -32602, message: "invalid api key SECRETKEY123" },
  }));
  try {
    const result = await runCliAsync(
      "account",
      "11111111111111111111111111111111",
      "--rpc",
      `http://127.0.0.1:${errorStub.port}/v2/SECRETKEY123`,
    );
    assert.equal(result.status, 1);
    assert.ok(!result.stderr.includes("SECRETKEY123"));
    assert.match(result.stderr, /RPC request via http:\/\/127\.0\.0\.1:\d+\/ failed/);
  } finally {
    await errorStub.close();
  }

  const malformedStub = await startRpcStub(() => ({
    result: {
      slot: 1,
      blockTime: 1_700_000_000,
      meta: {
        err: null,
        fee: 5_000,
        preBalances: [10_000],
        postBalances: [5_000],
        preTokenBalances: [
          {
            accountIndex: 0,
            mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            owner: "11111111111111111111111111111111",
            uiTokenAmount: {
              amount: "abc",
              decimals: 6,
              uiAmount: 0,
              uiAmountString: "abc",
            },
          },
        ],
        postTokenBalances: [],
        innerInstructions: [],
        logMessages: [],
      },
      transaction: {
        signatures: ["1".repeat(64)],
        message: {
          accountKeys: [
            {
              pubkey: "11111111111111111111111111111111",
              signer: true,
              writable: true,
            },
          ],
          instructions: [],
          recentBlockhash: "11111111111111111111111111111111",
        },
      },
    },
  }));
  try {
    const result = await runCliAsync(
      "tx",
      "1".repeat(64),
      "--rpc",
      `http://127.0.0.1:${malformedStub.port}/`,
    );
    assert.equal(result.status, 1);
    assert.match(result.stderr, /malformed RPC response from/);
    assert.match(result.stderr, /token amount "abc"/);
    assert.ok(!/RPC request .* failed/.test(result.stderr));
  } finally {
    await malformedStub.close();
  }
});
