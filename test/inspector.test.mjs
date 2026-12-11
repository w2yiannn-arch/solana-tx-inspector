import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import {
  createRpcRedactor,
  formatBlockTime,
  lamportsToSol,
  redactRpcUrl,
  redactRpcUrlInText,
  sanitizeTerminalText,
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
    owner: "11111111111111111111111111111111",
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

  // `bogus --help` is an unknown-command error, not a successful help
  // print. The supplied token is not echoed back.
  const bogus = runCli("bogus", "--help");
  assert.equal(bogus.status, 1);
  assert.match(bogus.stderr, /unknown command\./);
  assert.ok(!bogus.stderr.includes("bogus"));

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
  assert.match(extra.stderr, /unexpected extra argument\./);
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
    owner: "11111111111111111111111111111111",
    // amount "100": 0.0001 at 6 decimals, 0.0000001 at 9.
    uiTokenAmount: {
      amount,
      decimals,
      uiAmountString: decimals === 6 ? "0.0001" : "0.0000001",
    },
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
    fakeTx(meta(tb("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "100", 6), tb("Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", "100", 9))),
  );
  assert.equal(sameRaw.tokenBalanceChanges.length, 2);
  assert.deepEqual(
    sameRaw.tokenBalanceChanges.map((c) => [c.mint, c.preAmount, c.postAmount, c.decimals]),
    [
      ["EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "100", null, 6],
      ["Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", null, "100", 9],
    ],
  );
  assert.equal(sameRaw.tokenBalanceChanges[0].postUiAmount, null);
  assert.equal(sameRaw.tokenBalanceChanges[1].preUiAmount, null);
});

test("malformed RPC data is guarded, not fabricated or mislabeled", () => {
  const tb = (amount) => ({
    accountIndex: 0,
    mint: "Mint111111111111111111111111111111111111111",
    owner: "11111111111111111111111111111111",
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
  // Balances not parallel to accountKeys are malformed, never
  // silently skipped into an incomplete-but-successful summary.
  assert.throws(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx({ ...baseMeta, preBalances: [100], postBalances: [90, 50] }),
      ),
    (error) =>
      error instanceof MalformedRpcResponseError &&
      /preBalances\/postBalances lengths 1\/2 do not match 2 account keys/.test(
        error.message,
      ),
  );
  // Out-of-range / NaN block time: unavailable, not a RangeError.
  assert.equal(formatBlockTime(Number.NaN), "unavailable");
  assert.equal(formatBlockTime(1e15), "unavailable");
  assert.equal(formatBlockTime(-1e15), "unavailable");
  // rentEpoch: only the u64::MAX representation is the sentinel; any
  // other value beyond MAX_SAFE_INTEGER is inexact and malformed,
  // never printed as a decimal string.
  assert.equal(formatRentEpoch(2 ** 64), "18446744073709551615");
  assert.throws(
    () => formatRentEpoch(1e16),
    (error) => error instanceof MalformedRpcResponseError,
  );
  assert.throws(
    () => formatRentEpoch(9007199254740993),
    (error) => error instanceof MalformedRpcResponseError,
  );
  assert.equal(formatRentEpoch(42), 42);
  assert.equal(formatRentEpoch(null), null);
  assert.equal(formatRentEpoch(Number.NaN), null);
  // The exported formatter validates like the RPC path: negative or
  // fractional numbers and out-of-u64 bigints throw instead of
  // passing through as if they were real epochs.
  for (const bad of [-1, 1.5, -5n, 2n ** 64n, 2n ** 100n]) {
    assert.throws(
      () => formatRentEpoch(bad),
      (error) => error instanceof MalformedRpcResponseError,
      String(bad),
    );
  }
  assert.equal(formatRentEpoch(0), 0);
  assert.equal(formatRentEpoch(-0), 0);
  assert.equal(formatRentEpoch(42n), 42);
  assert.equal(formatRentEpoch(2n ** 64n - 1n), "18446744073709551615");
  assert.equal(
    formatRentEpoch(9007199254740993n),
    "9007199254740993",
  );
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

test("redaction scrubs percent-encoded, base64, and matrix-param credential forms", () => {
  // Raw percent-encoded query value echoed back (searchParams would
  // only register the decoded "abc+def123456").
  assert.equal(
    redactRpcUrlInText(
      "invalid api key abc%2Bdef123456",
      "https://rpc.example.com/?api-key=abc%2Bdef123456",
    ),
    "invalid api key <redacted>",
  );
  // Space encoded as %20 in the URL, echoed in form encoding (+), and
  // vice versa.
  assert.ok(
    !redactRpcUrlInText(
      "invalid api key abc+def123456",
      "https://rpc.example.com/?api-key=abc%20def123456",
    ).includes("abc+def123456"),
  );
  assert.ok(
    !redactRpcUrlInText(
      "invalid api key abc def123456",
      "https://rpc.example.com/?api-key=abc+def123456",
    ).includes("abc def123456"),
  );
  // Percent-hex case flipped in a path segment echo.
  assert.ok(
    !redactRpcUrlInText(
      "invalid api key abc%2Fdef123456",
      "https://rpc.example.com/v2/abc%2fdef123456",
    ).includes("abc%2Fdef123456"),
  );
  // Base64 Basic-auth form, with and without padding.
  const basic = Buffer.from("user:SECRET123").toString("base64");
  for (const echoed of [basic, basic.replace(/=+$/, "")]) {
    assert.ok(
      !redactRpcUrlInText(
        `auth rejected: Basic ${echoed}`,
        "https://user:SECRET123@rpc.example.com/",
      ).includes(echoed),
    );
  }
  // Matrix parameter in a path segment: bare secret echoed.
  assert.equal(
    redactRpcUrlInText(
      "invalid api key SECRET123",
      "https://rpc.example.com/v2;key=SECRET123/rpc",
    ),
    "invalid api key <redacted>",
  );
});

test("CLI scrubs a percent-encoded key echoed by an RPC error (stub)", async () => {
  const stub = await startRpcStub(() => ({
    error: { code: -32602, message: "invalid api key abc%2Bdef123456" },
  }));
  try {
    const result = await runCliAsync(
      "account",
      "11111111111111111111111111111111",
      "--rpc",
      `http://127.0.0.1:${stub.port}/?api-key=abc%2Bdef123456`,
    );
    assert.equal(result.status, 1);
    assert.ok(!result.stderr.includes("abc%2Bdef123456"));
    assert.ok(!result.stderr.includes("abc+def123456"));
  } finally {
    await stub.close();
  }
});

test("429 fails once with clean --json stderr, no web3.js retry chatter", async () => {
  let count = 0;
  const server = createServer((req, res) => {
    count++;
    req.resume();
    req.on("end", () => {
      res.writeHead(429, { "content-type": "text/plain" });
      res.end("Too Many Requests");
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const result = await runCliAsync(
      "account",
      "11111111111111111111111111111111",
      "--json",
      "--rpc",
      `http://127.0.0.1:${server.address().port}/`,
    );
    assert.equal(result.status, 1);
    assert.equal(count, 1); // disableRetryOnRateLimit: a single attempt
    assert.ok(!result.stderr.includes("Retrying"));
    assert.match(JSON.parse(result.stderr).error, /429/);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("wrapped StructError and non-JSON bodies are labeled malformed (stub)", async () => {
  // getAccountInfo wraps validation failures: "failed to get info...:
  // StructError: At path: value.lamports ...".
  const badAccount = await startRpcStub(() => ({
    result: {
      context: { slot: 1 },
      value: {
        lamports: "abc",
        owner: "11111111111111111111111111111111",
        executable: false,
        rentEpoch: 1,
        data: ["", "base64"],
      },
    },
  }));
  try {
    const result = await runCliAsync(
      "account",
      "11111111111111111111111111111111",
      "--rpc",
      `http://127.0.0.1:${badAccount.port}/`,
    );
    assert.equal(result.status, 1);
    assert.match(result.stderr, /malformed RPC response from/);
    assert.ok(!/RPC request .* failed/.test(result.stderr));
  } finally {
    await badAccount.close();
  }

  // A 200 response with a non-JSON body: JSON-parse SyntaxError, bare
  // for tx and wrapped for account. Both are malformed, not failures.
  for (const [command, target] of [
    ["tx", "1".repeat(64)],
    ["account", "11111111111111111111111111111111"],
  ]) {
    const server = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "content-type": "text/html" });
        res.end("<html>not json</html>");
      });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const result = await runCliAsync(
        command,
        target,
        "--rpc",
        `http://127.0.0.1:${server.address().port}/`,
      );
      assert.equal(result.status, 1);
      assert.match(result.stderr, /malformed RPC response from/);
      assert.ok(!/RPC request .* failed/.test(result.stderr));
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  }
});

test("malformed numeric/UI fields are rejected; missing uiAmountString computed exactly", async () => {
  const mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const owner = "11111111111111111111111111111111";
  const tb = (overrides = {}) => ({
    accountIndex: 0,
    mint,
    owner,
    uiTokenAmount: { amount: "1500000", decimals: 6, uiAmountString: "1.5" },
    ...overrides,
  });
  const meta = (overrides = {}) => ({
    err: null,
    fee: 5_000,
    preBalances: [10_000, 0],
    postBalances: [5_000, 0],
    preTokenBalances: [tb()],
    postTokenBalances: [
      tb({
        uiTokenAmount: { amount: "2500000", decimals: 6, uiAmountString: "2.5" },
      }),
    ],
    innerInstructions: [],
    logMessages: [],
    ...overrides,
  });
  const malformed = (fn, pattern) =>
    assert.throws(
      fn,
      (error) =>
        error instanceof MalformedRpcResponseError && pattern.test(error.message),
    );

  // Float / negative fee and balances.
  malformed(() => summarizeTransaction("sig", fakeTx(meta({ fee: 1.5 }))), /fee 1\.5/);
  malformed(() => summarizeTransaction("sig", fakeTx(meta({ fee: -5 }))), /fee -5/);
  malformed(
    () => summarizeTransaction("sig", fakeTx(meta({ preBalances: [-1, 0] }))),
    /preBalances\[0\] -1/,
  );
  malformed(
    () => summarizeTransaction("sig", fakeTx(meta({ postBalances: [5_000.5, 0] }))),
    /postBalances\[0\] 5000\.5/,
  );
  // Float decimals, fractional accountIndex, out-of-range accountIndex.
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(
          meta({
            preTokenBalances: [
              tb({
                uiTokenAmount: { amount: "1", decimals: -1.5, uiAmountString: "1" },
              }),
            ],
          }),
        ),
      ),
    /decimals -1\.5/,
  );
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(meta({ preTokenBalances: [tb({ accountIndex: 0.5 })] })),
      ),
    /accountIndex 0\.5/,
  );
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(meta({ preTokenBalances: [tb({ accountIndex: 7 })] })),
      ),
    /accountIndex 7/,
  );
  // Non-base58 mint / owner.
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(meta({ preTokenBalances: [tb({ mint: "not-a-mint!" })] })),
      ),
    /mint "not-a-mint!" is not a base58 public key/,
  );
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(meta({ postTokenBalances: [tb({ owner: "0OIl" })] })),
      ),
    /owner "0OIl" is not a base58 public key/,
  );
  // Garbage uiAmountString is never printed.
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(
          meta({
            postTokenBalances: [
              tb({
                uiTokenAmount: {
                  amount: "2500000",
                  decimals: 6,
                  uiAmountString: "GARBAGE",
                },
              }),
            ],
          }),
        ),
      ),
    /uiAmountString "GARBAGE" is not a decimal string/,
  );
  // Absent uiAmountString: exact value computed from amount + decimals.
  const computed = summarizeTransaction(
    "sig",
    fakeTx(
      meta({
        preTokenBalances: [tb({ uiTokenAmount: { amount: "1500000", decimals: 6 } })],
        postTokenBalances: [tb({ uiTokenAmount: { amount: "1", decimals: 6 } })],
      }),
    ),
  );
  assert.equal(computed.tokenBalanceChanges[0].preUiAmount, "1.5");
  assert.equal(computed.tokenBalanceChanges[0].postUiAmount, "0.000001");

  // Account lamports / rentEpoch float or negative (fake connection).
  const fakeConnection = (info) => ({ getAccountInfo: async () => info });
  const accountInfo = {
    lamports: 1_000,
    owner: { toBase58: () => owner },
    executable: false,
    data: Buffer.alloc(0),
    rentEpoch: 42,
  };
  await assert.rejects(
    fetchAccountSummary(
      fakeConnection({ ...accountInfo, lamports: 1.5 }),
      owner,
    ),
    (error) =>
      error instanceof MalformedRpcResponseError && /lamports 1\.5/.test(error.message),
  );
  await assert.rejects(
    fetchAccountSummary(
      fakeConnection({ ...accountInfo, rentEpoch: -1 }),
      owner,
    ),
    (error) =>
      error instanceof MalformedRpcResponseError && /rentEpoch -1/.test(error.message),
  );
  const ok = await fetchAccountSummary(fakeConnection(accountInfo), owner);
  assert.equal(ok.lamports, 1_000);
  assert.equal(ok.rentEpoch, 42);
});

test("redaction scrubs bare query tokens and token parameter names", () => {
  // Bare token, no "=" at all: the whole pair is the credential.
  assert.equal(
    redactRpcUrlInText(
      "invalid api key SECRETKEY123",
      "https://rpc.example.com/?SECRETKEY123",
    ),
    "invalid api key <redacted>",
  );
  // Token riding as the parameter name, with an empty or dummy value.
  for (const url of [
    "https://rpc.example.com/?SECRETKEY123=",
    "https://rpc.example.com/?SECRETKEY123=dummyvalue",
    "https://rpc.example.com/#SECRETKEY123",
  ]) {
    assert.equal(
      redactRpcUrlInText("invalid api key SECRETKEY123", url),
      "invalid api key <redacted>",
      url,
    );
  }
  // The >=4 threshold still applies: a short bare pair is not scrubbed.
  assert.equal(
    redactRpcUrlInText("flag abc is set", "https://rpc.example.com/?abc"),
    "flag abc is set",
  );
});

test("redaction scrubs re-encoded unreserved punctuation (- _ . ~)", () => {
  const cases = [
    ["abc-def123456", "abc%2Ddef123456"],
    ["abc-def123456", "abc%2ddef123456"], // percent-hex case flipped
    ["abc_def123456", "abc%5Fdef123456"],
    ["abc.def123456", "abc%2Edef123456"],
    ["abc~def123456", "abc%7Edef123456"],
  ];
  for (const [key, echoed] of cases) {
    assert.equal(
      redactRpcUrlInText(
        `invalid api key ${echoed}`,
        `https://rpc.example.com/?api-key=${key}`,
      ),
      "invalid api key <redacted>",
      echoed,
    );
  }
});

test("duplicate token-balance entries on one side are malformed", () => {
  const mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const owner = "11111111111111111111111111111111";
  const tb = (amount, accountIndex = 0) => ({
    accountIndex,
    mint,
    owner,
    uiTokenAmount: { amount, decimals: 6, uiAmountString: "1" },
  });
  const meta = (overrides = {}) => ({
    err: null,
    fee: 5_000,
    preBalances: [10_000, 0],
    postBalances: [5_000, 0],
    preTokenBalances: [],
    postTokenBalances: [],
    innerInstructions: [],
    logMessages: [],
    ...overrides,
  });
  const malformed = (fn, pattern) =>
    assert.throws(
      fn,
      (error) =>
        error instanceof MalformedRpcResponseError && pattern.test(error.message),
    );

  // A malformed first entry is validated, not overwritten by a valid
  // second entry for the same accountIndex.
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(
          meta({
            preTokenBalances: [tb("abc"), tb("100")],
            postTokenBalances: [tb("200")],
          }),
        ),
      ),
    /token amount "abc" is not a non-negative integer string/,
  );
  // Two valid entries for the same accountIndex on one side: duplicate.
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(
          meta({
            preTokenBalances: [tb("100"), tb("150")],
            postTokenBalances: [tb("200")],
          }),
        ),
      ),
    /preTokenBalances has duplicate entries for accountIndex 0/,
  );
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(
          meta({
            preTokenBalances: [tb("100")],
            postTokenBalances: [tb("200"), tb("250")],
          }),
        ),
      ),
    /postTokenBalances has duplicate entries for accountIndex 0/,
  );
  // Same accountIndex across sides, and distinct indexes on one side,
  // remain valid.
  const ok = summarizeTransaction(
    "sig",
    fakeTx(
      meta({
        preTokenBalances: [tb("100", 0), tb("100", 1)],
        postTokenBalances: [tb("200", 0), tb("300", 1)],
      }),
    ),
  );
  assert.equal(ok.tokenBalanceChanges.length, 2);
});

test("decimals changing for the same mint are malformed", () => {
  const mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const owner = "11111111111111111111111111111111";
  const tb = (amount, decimals) => ({
    accountIndex: 0,
    mint,
    owner,
    uiTokenAmount: { amount, decimals, uiAmountString: "1" },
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
  const malformed = (fn) =>
    assert.throws(
      fn,
      (error) =>
        error instanceof MalformedRpcResponseError &&
        /token decimals for mint .* changed from 6 \(pre\) to 9 \(post\)/.test(
          error.message,
        ),
    );
  // Same raw amount: must not vanish as a zero change.
  malformed(() =>
    summarizeTransaction("sig", fakeTx(meta(tb("100", 6), tb("100", 9)))),
  );
  // Different raw amounts: must not merge under one decimals label.
  malformed(() =>
    summarizeTransaction("sig", fakeTx(meta(tb("100", 6), tb("200", 9)))),
  );
});

test("redaction scrubs mixed-case percent-hex escapes, per escape", () => {
  // Two escapes, hex case flipped independently: neither the
  // all-lowercase nor the all-uppercase spelling matches this echo.
  for (const echoed of ["abc%2bdef%2F123456", "abc%2Bdef%2f123456"]) {
    assert.equal(
      redactRpcUrlInText(
        `invalid api key ${echoed}`,
        "https://rpc.example.com/?api-key=abc%2Bdef%2F123456",
      ),
      "invalid api key <redacted>",
      echoed,
    );
  }
  // Unicode credential: é is two UTF-8 bytes, so its percent form has
  // two escapes whose hex case can mix; the literal form scrubs too.
  for (const echoed of ["caf%C3%a9SECRET123", "caf%c3%A9SECRET123", "caféSECRET123"]) {
    assert.equal(
      redactRpcUrlInText(
        `invalid api key ${echoed}`,
        "https://rpc.example.com/?api-key=caf%C3%A9SECRET123",
      ),
      "invalid api key <redacted>",
      echoed,
    );
  }
  // A long secret with many encodable characters: re-encoding the
  // tail (mixed hex case, or literal) must still scrub — coverage
  // does not stop at an enumerated-variant cap.
  const longSecret = `${"a+".repeat(20)}SECRET123456`;
  const encoded = encodeURIComponent(longSecret);
  let flip = 0;
  const mixedCase = encoded.replace(/%2B/g, () =>
    ++flip % 2 ? "%2b" : "%2B",
  );
  for (const echoed of [mixedCase, longSecret]) {
    assert.equal(
      redactRpcUrlInText(
        `invalid api key ${echoed}`,
        `https://rpc.example.com/?api-key=${encoded}`,
      ),
      "invalid api key <redacted>",
    );
  }
});

test("redaction scrubs base64 username and password separately", () => {
  // Chosen so each base64 form contains `+` or `/` and padding,
  // exercising the URL-safe and unpadded variants as well.
  const username = "user>>??123";
  const password = "SECRET123>>??";
  const url =
    `https://${encodeURIComponent(username)}:` +
    `${encodeURIComponent(password)}@rpc.example.com/`;
  for (const part of [username, password]) {
    const base64 = Buffer.from(part).toString("base64");
    const urlSafe = base64.replace(/\+/g, "-").replace(/\//g, "_");
    assert.notEqual(urlSafe, base64);
    assert.ok(base64.endsWith("="));
    for (const echoed of [
      base64,
      base64.replace(/=+$/, ""),
      urlSafe,
      urlSafe.replace(/=+$/, ""),
    ]) {
      assert.equal(
        redactRpcUrlInText(`auth rejected: ${echoed}`, url),
        "auth rejected: <redacted>",
        echoed,
      );
    }
  }
  // The plain password-only form from a simple userinfo URL.
  assert.equal(
    redactRpcUrlInText(
      `echo ${Buffer.from("SECRET123").toString("base64")}`,
      "https://user:SECRET123@rpc.example.com/",
    ),
    "echo <redacted>",
  );
});

test("decimals changing across account indexes or on one side are malformed", () => {
  const mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const owner = "11111111111111111111111111111111";
  const tb = (accountIndex, amount, decimals) => ({
    accountIndex,
    mint,
    owner,
    uiTokenAmount: { amount, decimals, uiAmountString: "1" },
  });
  const meta = (preTokenBalances, postTokenBalances) => ({
    err: null,
    fee: 5_000,
    preBalances: [10_000, 0],
    postBalances: [5_000, 0],
    preTokenBalances,
    postTokenBalances,
    innerInstructions: [],
    logMessages: [],
  });
  const malformed = (fn, pattern) =>
    assert.throws(
      fn,
      (error) =>
        error instanceof MalformedRpcResponseError && pattern.test(error.message),
    );

  // Same mint, different accountIndex per side: the pre/post check at
  // a single index never sees this pair.
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(meta([tb(0, "100", 6)], [tb(1, "200", 9)])),
      ),
    /token decimals for mint .* changed from 6 \(pre\) to 9 \(post\) \(accountIndex 0 vs 1\)/,
  );
  // Conflicting entries on a single side, either side.
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(meta([tb(0, "100", 6), tb(1, "100", 9)], [])),
      ),
    /changed from 6 \(pre\) to 9 \(pre\) \(accountIndex 0 vs 1\)/,
  );
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(meta([], [tb(0, "100", 6), tb(1, "100", 9)])),
      ),
    /changed from 6 \(post\) to 9 \(post\) \(accountIndex 0 vs 1\)/,
  );
  // Consistent decimals across indexes and sides remain valid.
  const ok = summarizeTransaction(
    "sig",
    fakeTx(
      meta(
        [tb(0, "100", 6), tb(1, "100", 6)],
        [tb(0, "200", 6), tb(1, "300", 6)],
      ),
    ),
  );
  assert.equal(ok.tokenBalanceChanges.length, 2);
});

test("token balance with empty accountKeys is malformed, not a TypeError (stub)", async () => {
  const mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const owner = "11111111111111111111111111111111";
  const balance = {
    accountIndex: 0,
    mint,
    owner,
    uiTokenAmount: {
      amount: "100",
      decimals: 6,
      uiAmount: 0.0001,
      uiAmountString: "0.0001",
    },
  };
  // Unit level: a MalformedRpcResponseError, never a bare TypeError
  // from dereferencing keys[0].
  const tx = fakeTx({
    err: null,
    fee: 5_000,
    preBalances: [],
    postBalances: [],
    preTokenBalances: [balance],
    postTokenBalances: [],
    innerInstructions: [],
    logMessages: [],
  });
  tx.transaction.message.accountKeys = [];
  assert.throws(
    () => summarizeTransaction("sig", tx),
    (error) =>
      error instanceof MalformedRpcResponseError &&
      /no account keys/.test(error.message),
  );

  // CLI level via stub: labeled malformed, not "RPC request failed".
  const stub = await startRpcStub(() => ({
    result: {
      slot: 1,
      blockTime: 1_700_000_000,
      meta: {
        err: null,
        fee: 5_000,
        preBalances: [],
        postBalances: [],
        preTokenBalances: [balance],
        postTokenBalances: [],
        innerInstructions: [],
        logMessages: [],
      },
      transaction: {
        signatures: ["1".repeat(64)],
        message: {
          accountKeys: [],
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
      `http://127.0.0.1:${stub.port}/`,
    );
    assert.equal(result.status, 1);
    assert.match(result.stderr, /malformed RPC response from/);
    assert.match(result.stderr, /no account keys/);
    assert.ok(!/RPC request .* failed/.test(result.stderr));
  } finally {
    await stub.close();
  }
});

test("redaction: literal + echoed as %2B scrubs in query, password, and path", () => {
  for (const url of [
    "https://rpc.example.com/?api-key=abc+def123456",
    "https://user:abc+def123456@rpc.example.com/",
    "https://rpc.example.com/v2/abc+def123456",
  ]) {
    assert.equal(
      redactRpcUrlInText("invalid api key abc%2Bdef123456", url),
      "invalid api key <redacted>",
      url,
    );
    // The form-decoded (space) reading scrubs too.
    assert.equal(
      redactRpcUrlInText("invalid api key abc def123456", url),
      "invalid api key <redacted>",
      url,
    );
  }
});

test("redaction: re-encoded base64 userinfo scrubs (percent, form, MIME)", () => {
  const username = "user>>??123";
  const password = "SECRET123>>??longpasswordvalue1234567890>>??extra";
  const url =
    `https://${encodeURIComponent(username)}:` +
    `${encodeURIComponent(password)}@rpc.example.com/`;
  const basic = Buffer.from(`${username}:${password}`).toString("base64");
  const passwordOnly = Buffer.from(password).toString("base64");
  assert.ok(basic.includes("+") && basic.includes("/"));
  assert.ok(basic.length > 76);
  const mime = basic.replace(/(.{76})/g, "$1\r\n");
  for (const echoed of [
    encodeURIComponent(basic),
    basic.replace(/\+/g, " "),
    encodeURIComponent(passwordOnly),
    passwordOnly.replace(/\+/g, " "),
    mime,
    basic.replace(/(.{20})/g, "$1\n"),
  ]) {
    assert.equal(
      redactRpcUrlInText(`auth rejected: ${echoed}`, url),
      "auth rejected: <redacted>",
    );
  }
});

test("redaction: sub-components after internal delimiters scrub bare", () => {
  const secret = "SECRET123456";
  const urls = [
    `https://rpc.example.com/api_key=${secret}`,
    `https://rpc.example.com/api_key:${secret}/rpc`,
    `https://rpc.example.com/#/key/${secret}`,
    `https://rpc.example.com/?k=user:${secret}`,
    `https://rpc.example.com/?k=prefix/${secret}`,
    `https://rpc.example.com/?a=1?key=${secret}`,
    `https://rpc.example.com/?api_key%3D${secret}`,
    `https://rpc.example.com/v2/.${secret}`,
    `https://rpc.example.com/v2/${secret}.json`,
    `https://rpc.example.com/?k=prefix_${secret}`,
    `https://rpc.example.com/?k=prefix-${secret}`,
  ];
  for (const url of urls) {
    assert.equal(
      redactRpcUrlInText(`invalid api key ${secret}`, url),
      "invalid api key <redacted>",
      url,
    );
  }
  // Both sides of a comma pair are credentials.
  assert.equal(
    redactRpcUrlInText(
      `echo ${secret} and OTHER123456`,
      `https://rpc.example.com/?k=${secret},OTHER123456`,
    ),
    "echo <redacted> and <redacted>",
  );
  // Label words arising as sub-components do not mangle ordinary text.
  assert.equal(
    redactRpcUrlInText(
      "invalid json from solana rpc",
      `https://rpc.example.com/solana/${secret}.json`,
    ),
    "invalid json from solana rpc",
  );
  // `-`/`_` only split for credential-like pieces, so vocabulary in
  // ordinary values is not registered.
  assert.equal(
    redactRpcUrlInText(
      "the name and beta are fine",
      "https://rpc.example.com/?k=user-name&x=mainnet-beta",
    ),
    "the name and beta are fine",
  );
});

test("redaction: credential-like host labels are redacted and scrubbed", () => {
  const url = "https://SECRETKEY123456.rpc.example.com/";
  assert.equal(redactRpcUrl(url), "https://<redacted>.rpc.example.com/");
  assert.equal(
    redactRpcUrlInText("invalid api key SECRETKEY123456", url),
    "invalid api key <redacted>",
  );
  // Unparseable / opaque authority that is a bare credential.
  assert.equal(redactRpcUrl("apikey://SECRET123456"), "apikey://<redacted>/");
  assert.equal(
    redactRpcUrlInText("echo SECRET123456", "apikey://SECRET123456"),
    "echo <redacted>",
  );
  // Ordinary hostnames stay identifiable.
  assert.equal(
    redactRpcUrl("https://api.mainnet-beta.solana.com"),
    "https://api.mainnet-beta.solana.com/",
  );
  assert.equal(
    redactRpcUrl("https://mainnet.helius-rpc.com/?api-key=SECRET123456"),
    "https://mainnet.helius-rpc.com/",
  );
});

test("redaction: exotic encodings scrub (base64/hex, double, entities, unicode)", () => {
  const secret = "SECRET123456";
  const query = `https://rpc.example.com/?api-key=${secret}`;
  const path = `https://rpc.example.com/v2/${secret}`;
  const cases = [
    // Base64 / hex of a query or path key.
    [Buffer.from(secret).toString("base64"), query],
    [Buffer.from(secret).toString("base64"), path],
    [Buffer.from(secret).toString("hex"), query],
    [Buffer.from(secret).toString("hex").toUpperCase(), path],
    // Double percent-encoding.
    ["abc%252Bdef123456", "https://rpc.example.com/?api-key=abc%2Bdef123456"],
    // Case-flipped echo.
    ["sEcReT123456", query],
    // HTML entities, numeric and named.
    ["abc&#43;def123456", "https://rpc.example.com/?api-key=abc+def123456"],
    ["abc&#x2b;def123456", "https://rpc.example.com/?api-key=abc+def123456"],
    ["abc&plus;def123456", "https://rpc.example.com/?api-key=abc+def123456"],
    // JSON escape.
    ["abc\\u002bdef123456", "https://rpc.example.com/?api-key=abc+def123456"],
    // NFD decomposition of a composed character.
    ["cafe\u0301SECRET123", "https://rpc.example.com/?api-key=caf%C3%A9SECRET123"],
    // Fullwidth form.
    ["ａｂｃ＋ｄｅｆ123456", "https://rpc.example.com/?api-key=abc+def123456"],
    // Legacy %uXXXX.
    ["caf%u00e9SECRET123", "https://rpc.example.com/?api-key=caf%C3%A9SECRET123"],
    // Overlong UTF-8 percent-encoding of "/".
    ["abc%C0%AFdef123456", "https://rpc.example.com/?api-key=abc%2Fdef123456"],
    ["abc%E0%80%AFdef123456", "https://rpc.example.com/?api-key=abc%2Fdef123456"],
    // Base64 of ":pass".
    [
      Buffer.from(`:${secret}`).toString("base64"),
      `https://user:${secret}@rpc.example.com/`,
    ],
    // Non-final path segment under the old 16-character threshold.
    ["AbC123xYz", "https://rpc.example.com/AbC123xYz/rpc"],
  ];
  for (const [echoed, url] of cases) {
    assert.equal(
      redactRpcUrlInText(`echo ${echoed}`, url),
      "echo <redacted>",
      `${echoed} via ${url}`,
    );
  }
});

/** A stub getTransaction result whose logs/error echo the RPC key. */
function txResultWithEcho(overrides = {}) {
  return {
    result: {
      slot: 1,
      blockTime: 1_700_000_000,
      meta: {
        err: null,
        fee: 5_000,
        preBalances: [10_000],
        postBalances: [5_000],
        preTokenBalances: [],
        postTokenBalances: [],
        innerInstructions: [],
        logMessages: ["Program log: key is SECRETKEY123"],
        ...overrides,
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
  };
}

test("CLI scrubs successful output: logs and meta.err, text and --json", async () => {
  const stub = await startRpcStub(() =>
    txResultWithEcho({
      err: { InstructionError: [0, { Custom: "key SECRETKEY123" }] },
      logMessages: [
        "Program log: key is SECRETKEY123",
        "\u001b[31mred\u001b[0m \u001b]8;;https://evil.example\u0007click\u001b]8;;\u0007",
      ],
    }),
  );
  try {
    const rpc = `http://127.0.0.1:${stub.port}/v2/SECRETKEY123`;
    for (const extra of [[], ["--json"]]) {
      const result = await runCliAsync("tx", "1".repeat(64), ...extra, "--rpc", rpc);
      assert.equal(result.status, 0);
      assert.ok(!result.stdout.includes("SECRETKEY123"), result.stdout);
      assert.ok(!result.stdout.includes("\u001b"), "no ANSI escapes survive");
      assert.ok(!result.stdout.includes("evil.example"), "no OSC-8 target");
      assert.ok(result.stdout.includes("<redacted>"));
      if (extra.length) {
        const parsed = JSON.parse(result.stdout); // JSON stays valid
        assert.equal(parsed.status, "failed");
        assert.ok(parsed.logMessages[0].includes("<redacted>"));
      } else {
        assert.match(result.stdout, /Status:\s+failed/);
      }
    }
  } finally {
    await stub.close();
  }
});

test("malformed: balance alignment, u64 amount, blockTime, err, inner index", () => {
  const mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const owner = "11111111111111111111111111111111";
  const tb = (amount) => ({
    accountIndex: 0,
    mint,
    owner,
    uiTokenAmount: { amount, decimals: 6, uiAmountString: "1" },
  });
  const meta = (overrides = {}) => ({
    err: null,
    fee: 5_000,
    preBalances: [10_000, 0],
    postBalances: [5_000, 0],
    preTokenBalances: [],
    postTokenBalances: [],
    innerInstructions: [],
    logMessages: [],
    ...overrides,
  });
  const malformed = (fn, pattern) =>
    assert.throws(
      fn,
      (error) =>
        error instanceof MalformedRpcResponseError && pattern.test(error.message),
    );

  // Balances shorter / longer / empty against accountKeys, and filled
  // balances with no account keys at all.
  for (const [pre, post] of [
    [[100], [90, 50]],
    [[100, 0, 0], [90, 50, 0]],
    [[], []],
    [[100, 0], []],
  ]) {
    malformed(
      () => summarizeTransaction("sig", fakeTx(meta({ preBalances: pre, postBalances: post }))),
      /preBalances\/postBalances lengths .* do not match 2 account keys/,
    );
  }
  const noKeys = fakeTx(meta({ preBalances: [100], postBalances: [90] }));
  noKeys.transaction.message.accountKeys = [];
  malformed(
    () => summarizeTransaction("sig", noKeys),
    /no account keys/,
  );

  // Token amount above u64::MAX; exactly u64::MAX stays valid.
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(meta({ postTokenBalances: [tb("18446744073709551616")] })),
      ),
    /exceeds the u64 maximum/,
  );
  const maxOk = summarizeTransaction(
    "sig",
    fakeTx(
      meta({
        preTokenBalances: [tb("0")],
        postTokenBalances: [tb("18446744073709551615")],
      }),
    ),
  );
  assert.equal(maxOk.tokenBalanceChanges[0].postAmount, "18446744073709551615");

  // Negative / fractional blockTime.
  for (const blockTime of [-1, 1.5]) {
    const tx = fakeTx(meta());
    tx.blockTime = blockTime;
    malformed(() => summarizeTransaction("sig", tx), /blockTime .* is not an integer/);
  }

  // meta.err present but falsy is still a failed transaction.
  for (const err of ["", 0, false]) {
    assert.equal(summarizeTransaction("sig", fakeTx(meta({ err }))).status, "failed");
  }
  assert.equal(summarizeTransaction("sig", fakeTx(meta({ err: null }))).status, "success");

  // Inner-instruction index outside the outer instructions.
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(meta({ innerInstructions: [{ index: 999, instructions: [] }] })),
      ),
    /innerInstructions index 999 is out of range for 0 outer instructions/,
  );

  // Response signature different from the requested one.
  const mismatched = fakeTx(meta());
  mismatched.transaction.signatures = ["2".repeat(64)];
  malformed(
    () => summarizeTransaction("sig", mismatched),
    /does not match the requested signature/,
  );

  // Inexact magnitudes (2^64) are malformed, not printed as exact.
  const bigSlot = fakeTx(meta());
  bigSlot.slot = 2 ** 64;
  malformed(() => summarizeTransaction("sig", bigSlot), /slot .* is not an integer/);
  malformed(
    () => summarizeTransaction("sig", fakeTx(meta({ fee: 2 ** 64 }))),
    /fee .* is not an integer/,
  );
  malformed(
    () =>
      summarizeTransaction(
        "sig",
        fakeTx(meta({ preBalances: [2 ** 64, 0] })),
      ),
    /preBalances\[0\] .* is not an integer/,
  );
});

test("malformed: account lamports at 2^64 are not printed inexactly", async () => {
  const owner = "11111111111111111111111111111111";
  const fakeConnection = (info) => ({ getAccountInfo: async () => info });
  await assert.rejects(
    fetchAccountSummary(
      fakeConnection({
        lamports: 2 ** 64,
        owner: { toBase58: () => owner },
        executable: false,
        data: Buffer.alloc(0),
        rentEpoch: 42,
      }),
      owner,
    ),
    (error) =>
      error instanceof MalformedRpcResponseError && /lamports/.test(error.message),
  );
});

test("token owner change (SetAuthority) is reported, even at equal amount", () => {
  const mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const oldOwner = "11111111111111111111111111111111";
  const newOwner = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
  const tb = (owner, amount) => ({
    accountIndex: 0,
    mint,
    owner,
    uiTokenAmount: { amount, decimals: 6, uiAmountString: "1" },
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
  const changed = summarizeTransaction(
    "sig",
    fakeTx(meta(tb(oldOwner, "100"), tb(newOwner, "100"))),
  );
  assert.equal(changed.tokenBalanceChanges.length, 1);
  assert.equal(changed.tokenBalanceChanges[0].preOwner, oldOwner);
  assert.equal(changed.tokenBalanceChanges[0].postOwner, newOwner);
  assert.equal(changed.tokenBalanceChanges[0].owner, newOwner);
  // Same owner and amount remains a zero change.
  const unchanged = summarizeTransaction(
    "sig",
    fakeTx(meta(tb(oldOwner, "100"), tb(oldOwner, "100"))),
  );
  assert.equal(unchanged.tokenBalanceChanges.length, 0);
});

test("CLI parser: unknown options, --rpc swallowing, --, help offender", () => {
  // An unknown option is never echoed, with or without a value.
  const unknown = runCli("tx", "1".repeat(64), "--api-key=SECRETVALUE123");
  assert.equal(unknown.status, 1);
  assert.ok(!unknown.stderr.includes("SECRETVALUE123"));
  assert.ok(!unknown.stderr.includes("api-key"));
  assert.match(unknown.stderr, /unknown option\./);

  // --rpc must not swallow the next option as its URL.
  const swallowed = runCli("tx", "1".repeat(64), "--rpc", "--json");
  assert.equal(swallowed.status, 1);
  assert.match(JSON.parse(swallowed.stderr).error, /--rpc requires a URL/);

  // `--` ends option parsing: --json after it is a positional.
  const dashed = runCli("--", "tx", "--json");
  assert.equal(dashed.status, 1);
  assert.match(dashed.stderr, /not valid base58/);
  const dashedHelp = runCli("tx", "--", "--help");
  assert.equal(dashedHelp.status, 1);
  assert.match(dashedHelp.stderr, /not valid base58/);

  // Short options with attached values and long extra arguments are
  // not echoed either.
  const short = runCli("tx", "abc", "-xSECRETVALUE123");
  assert.equal(short.status, 1);
  assert.ok(!short.stderr.includes("SECRETVALUE123"));
  const longExtra = runCli("tx", "abc", "SECRETVALUE123456789");
  assert.equal(longExtra.status, 1);
  assert.ok(!longExtra.stderr.includes("SECRETVALUE123456789"));

  // `tx abc extra --help` is an error, and neither token is echoed.
  const helpExtra = runCli("tx", "abc", "extra", "--help");
  assert.equal(helpExtra.status, 1);
  assert.match(helpExtra.stderr, /unexpected argument alongside --help/);
  assert.ok(!helpExtra.stderr.includes("extra"));
});

test("package main is the library entry, importing it does not run the CLI", async () => {
  const { readFileSync } = await import("node:fs");
  const pkg = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  );
  assert.equal(pkg.main, "dist/index.js");
  assert.equal(pkg.bin["solana-tx-inspector"], "dist/cli.js");
  const entry = fileURLToPath(new URL("../dist/index.js", import.meta.url));
  const result = spawnSync(
    process.execPath,
    [
      "-e",
      `const m = require(${JSON.stringify(entry)});` +
        `if (typeof m.summarizeTransaction !== "function") process.exit(2);` +
        `if (typeof m.redactRpcUrlInText !== "function") process.exit(3);`,
    ],
    { encoding: "utf8" },
  );
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "");
  assert.equal(result.stderr, "");
});

test("CLI prints a token owner change as old -> new (stub)", async () => {
  const mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const oldOwner = "11111111111111111111111111111111";
  const newOwner = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
  const tb = (owner) => ({
    accountIndex: 0,
    mint,
    owner,
    uiTokenAmount: { amount: "100", decimals: 6, uiAmount: 0.0001, uiAmountString: "0.0001" },
  });
  const stub = await startRpcStub(() =>
    txResultWithEcho({
      logMessages: [],
      preTokenBalances: [tb(oldOwner)],
      postTokenBalances: [tb(newOwner)],
    }),
  );
  try {
    const result = await runCliAsync(
      "tx",
      "1".repeat(64),
      "--rpc",
      `http://127.0.0.1:${stub.port}/`,
    );
    assert.equal(result.status, 0, result.stderr);
    assert.ok(result.stdout.includes(`owner: ${oldOwner} -> ${newOwner}`));
  } finally {
    await stub.close();
  }
});

test("redaction: escape/format interleaved secrets scrub after sanitizing", () => {
  const url = "https://rpc.example.com/v2/SECRETKEY123";
  const interleave = (sep) => [..."SECRETKEY123"].join(sep);
  // ANSI CSI between every character: sanitizing reassembles the
  // secret, so redaction must run after sanitizing (pipeline is
  // redact -> sanitize -> redact), not only before it.
  assert.equal(
    redactRpcUrlInText(`key ${interleave("\u001b[31m")}`, url),
    "key <redacted>",
  );
  assert.equal(
    redactRpcUrlInText(
      `key ${interleave("\u001b]8;;https://evil.example\u0007")}`,
      url,
    ),
    "key <redacted>",
  );
  // Invisible/format characters between characters: word joiner,
  // Arabic letter mark, Mongolian vowel separator, soft hyphen,
  // variation selectors, tag characters, zero-width space, BOM,
  // combining grapheme joiner.
  for (const cp of [
    0x2060, 0x2064, 0x061c, 0x180e, 0x00ad, 0xfe0f, 0xe0100, 0xe0061,
    0x200b, 0xfeff, 0x034f, 0x202e, 0x2066,
  ]) {
    const ch = String.fromCodePoint(cp);
    assert.equal(
      redactRpcUrlInText(`key ${interleave(ch)}`, url),
      "key <redacted>",
      `U+${cp.toString(16)} interleaved`,
    );
    assert.equal(sanitizeTerminalText(`a${ch}b`), "ab", `U+${cp.toString(16)} stripped`);
  }
});

test("CLI scrubs escape-interleaved secrets in logs, meta.err, and RPC errors", async () => {
  const interleave = (sep) => [..."SECRETKEY123"].join(sep);
  const stub = await startRpcStub(() =>
    txResultWithEcho({
      err: { InstructionError: [0, { Custom: `key ${interleave("\u2060")}` }] },
      logMessages: [
        `Program log: key is ${interleave("\u001b[31m")}`,
        `Program log: key is ${interleave("\u00ad")}`,
      ],
    }),
  );
  try {
    const rpc = `http://127.0.0.1:${stub.port}/v2/SECRETKEY123`;
    for (const extra of [[], ["--json"]]) {
      const result = await runCliAsync("tx", "1".repeat(64), ...extra, "--rpc", rpc);
      assert.equal(result.status, 0, result.stderr);
      assert.ok(!result.stdout.includes("SECRETKEY123"), result.stdout);
      assert.ok(!result.stdout.includes("\u001b"), "no ANSI escapes survive");
      assert.ok(result.stdout.includes("<redacted>"));
      if (extra.length) JSON.parse(result.stdout); // JSON stays valid
    }
  } finally {
    await stub.close();
  }

  const errorStub = await startRpcStub(() => ({
    error: { code: -32602, message: `invalid api key ${interleave("\u001b[31m")}` },
  }));
  try {
    const result = await runCliAsync(
      "account",
      "11111111111111111111111111111111",
      "--rpc",
      `http://127.0.0.1:${errorStub.port}/v2/SECRETKEY123`,
    );
    assert.equal(result.status, 1);
    assert.ok(!result.stderr.includes("SECRETKEY123"), result.stderr);
    assert.ok(!result.stderr.includes("\u001b"));
  } finally {
    await errorStub.close();
  }
});

test("redaction: very long components and aggregate queries do not crash or leak", () => {
  // A ~4,500-character key used to build one regex per component and
  // throw SyntaxError, dumping the regex source (which encodes the
  // key) to stderr. Chunked patterns scrub it piecewise instead.
  const long = "AbC123xYz9".repeat(450);
  const url = `https://rpc.example.com/?api-key=${long}`;
  assert.equal(redactRpcUrlInText(`key ${long} end`, url), "key <redacted> end");
  const percentEncoded = [...long]
    .map((c) => `%${c.charCodeAt(0).toString(16)}`)
    .join("");
  assert.equal(redactRpcUrlInText(`key ${percentEncoded}`, url), "key <redacted>");
  assert.equal(
    redactRpcUrlInText(`key ${Buffer.from(long).toString("base64")}`, url),
    "key <redacted>",
  );

  // Aggregate query string: many long parameters.
  const params = Array.from(
    { length: 60 },
    (_, i) => `k${i}=${"QwErTy123456".repeat(17)}${i}`,
  ).join("&");
  const redact = createRpcRedactor(`https://rpc.example.com/?${params}`);
  assert.equal(
    redact(`echo ${"QwErTy123456".repeat(17)}42 done`),
    "echo <redacted> done",
  );
});

test("redaction: periodic long component tail does not leak", () => {
  // Chunk patterns of a periodic secret first match at a
  // phase-shifted offset; a non-overlapping search jumps over the
  // true occurrence and strands the tail. The search must overlap.
  const key = "Ab1".repeat(34).slice(0, 100);
  const url = `https://rpc.example.com/v2/${key}`;
  assert.equal(redactRpcUrlInText(`key ${key} end`, url), "key <redacted> end");
  const percentEncoded = [...key]
    .map((c) => `%${c.charCodeAt(0).toString(16)}`)
    .join("");
  assert.equal(
    redactRpcUrlInText(`key ${percentEncoded} end`, url),
    "key <redacted> end",
  );
  for (const periodic of [
    "A".repeat(100),
    "Ab".repeat(51).slice(0, 101),
    "Ab1".repeat(334).slice(0, 1000),
  ]) {
    assert.equal(
      redactRpcUrlInText(
        `key ${periodic} end`,
        `https://rpc.example.com/v2/${periodic}`,
      ),
      "key <redacted> end",
    );
  }
});

test("redaction: lone ESC, bare CSI, and nF interleaved secrets scrub", () => {
  const url = "https://rpc.example.com/v2/SECRETKEY123";
  const interleave = (sep) => [..."SECRETKEY123"].join(sep);
  // A lone ESC or bare ESC[ before a secret character is
  // byte-identical to a single-character escape whose final byte
  // is that character; eating it would strand readable fragments.
  // nF sequences (ESC(B, ESC#8, ESC%G, ESC SP F) are removed whole.
  for (const sep of [
    "\u001b",
    "\u001b[",
    "\u001b(B",
    "\u001b#8",
    "\u001b%G",
    "\u001b F",
  ]) {
    assert.equal(
      redactRpcUrlInText(`key ${interleave(sep)}`, url),
      "key <redacted>",
      JSON.stringify(sep),
    );
  }
  // Sanitizer fidelity: parameterized CSI and nF sequences vanish
  // whole; a bare CSI / single-character escape keeps its final
  // byte as plain text (terminal-safe once the ESC is gone).
  assert.equal(sanitizeTerminalText("\u001b[31mred\u001b[0m"), "red");
  assert.equal(sanitizeTerminalText("\u001b(Babc"), "abc");
  assert.equal(sanitizeTerminalText("\u001b[mred"), "mred");
  assert.equal(sanitizeTerminalText("a\u001bEb"), "aEb");
  assert.ok(!sanitizeTerminalText("a\u001b(Bb\u001b[31mc").includes("\u001b"));
});

test("redaction: separator-interleaved secrets scrub by skeleton", () => {
  const url = "https://rpc.example.com/?api-key=SECRETKEY123";
  const interleave = (sep) => [..."SECRETKEY123"].join(sep);
  // Any non-alphanumeric separator between characters: tab, the
  // Unicode spaces, combining marks, private-use and noncharacter
  // code points, punctuation, symbols.
  for (const sep of [
    "\t",
    " ",
    "\u00a0",
    "\u2009",
    "\u3000",
    "\u0301",
    "\ue123",
    "\ufdd0",
    "-",
    ".",
    "_",
    "/",
    "|",
    " - ",
    "\u{1F600}",
  ]) {
    assert.equal(
      redactRpcUrlInText(`key ${interleave(sep)}`, url),
      "key <redacted>",
      JSON.stringify(sep),
    );
  }
  // Ordinary phrases whose skeleton is a label word are not mangled:
  // the query name api-key must not match the words "api key".
  assert.equal(
    redactRpcUrlInText("invalid api key SECRETKEY123", url),
    "invalid api key <redacted>",
  );
  assert.equal(
    redactRpcUrlInText("Bearer token rejected", url),
    "Bearer token rejected",
  );
});

test("redaction: BOM base64, context base64, grouped encodings, 0x lists", () => {
  const secret = "SECRET123456";
  const url = `https://rpc.example.com/?api-key=${secret}`;
  const utf16be = Buffer.from(secret, "utf16le");
  for (let i = 0; i + 1 < utf16be.length; i += 2) {
    [utf16be[i], utf16be[i + 1]] = [utf16be[i + 1], utf16be[i]];
  }
  const bomForms = [
    Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(secret)]),
    Buffer.concat([
      Buffer.from([0xff, 0xfe]),
      Buffer.from(secret, "utf16le"),
    ]),
    Buffer.concat([Buffer.from([0xfe, 0xff]), utf16be]),
  ];
  for (const bytes of bomForms) {
    assert.equal(
      redactRpcUrlInText(`echo ${bytes.toString("base64")}`, url),
      "echo <redacted>",
    );
    assert.equal(
      redactRpcUrlInText(`echo ${bytes.toString("base64url")}`, url),
      "echo <redacted>",
    );
  }
  // Base64 with surrounding context at every prefix alignment: a
  // contiguous token is decoded and scrubbed whole, context
  // included; grouped/wrapped spellings scrub the secret-bearing
  // groups (a group encoding only the context itself may remain).
  for (const echoed of [
    Buffer.from(`x${secret}`).toString("base64"),
    Buffer.from(`xx${secret}`).toString("base64"),
    Buffer.from(`xx${secret}`).toString("base64url"),
  ]) {
    assert.equal(
      redactRpcUrlInText(`echo ${echoed} end`, url),
      "echo <redacted> end",
      echoed,
    );
  }
  // Trailing context after a multiple-of-3 secret encodes in its
  // own group; the contiguous token still scrubs whole.
  for (const echoed of [
    Buffer.from(`${secret}x`).toString("base64"),
    Buffer.from(`${secret}xx`).toString("base64"),
  ]) {
    const out = redactRpcUrlInText(`echo ${echoed} end`, url);
    assert.ok(out.startsWith("echo <redacted>"), out);
    assert.ok(!out.includes("U0VDUkVUMTIzNDU2"), out);
  }
  const bearer = redactRpcUrlInText(
    `echo ${Buffer.from(`Bearer ${secret}`).toString("base64")} end`,
    url,
  );
  // A contiguous context token is decoded by the decoded-echo
  // pass and scrubbed whole, context group included.
  assert.equal(bearer, "echo <redacted> end");
  const json = redactRpcUrlInText(
    `echo ${Buffer.from(JSON.stringify({ apiKey: secret })).toString("base64")} end`,
    url,
  );
  assert.ok(!json.includes("U0VDUkVUMTIzNDU2"), json);
  assert.ok(json.includes("<redacted>"), json);
  // A secret whose length is not a multiple of 3, with context on
  // both sides (the final group mixes secret and context bytes).
  const oddSecret = "SECRET12345";
  const oddUrl = `https://rpc.example.com/?api-key=${oddSecret}`;
  for (const echoed of [
    Buffer.from(`x${oddSecret}yz`).toString("base64"),
    Buffer.from(`xx${oddSecret}yz`).toString("base64"),
    Buffer.from(JSON.stringify({ k: oddSecret })).toString("base64"),
  ]) {
    const out = redactRpcUrlInText(`echo ${echoed} end`, oddUrl);
    assert.ok(out.includes("<redacted>"), out);
    assert.ok(!out.includes(echoed.slice(4, 12)), out);
  }
  // Grouped encodings and byte lists.
  const base64 = Buffer.from(secret).toString("base64");
  const hex = Buffer.from(secret).toString("hex");
  for (const echoed of [
    base64.match(/.{1,4}/g).join("-"),
    base64.match(/.{1,4}/g).join("."),
    base64.match(/.{1,4}/g).join("_"),
    hex.match(/../g).join("/"),
    hex.match(/../g).join("|"),
    hex.match(/../g).join(";"),
    [...Buffer.from(secret)]
      .map((b) => `0x${b.toString(16).padStart(2, "0")}`)
      .join(" "),
    `[${[...Buffer.from(secret)]
      .map((b) => `0x${b.toString(16).padStart(2, "0")}`)
      .join(", ")}]`,
  ]) {
    const out = redactRpcUrlInText(`echo ${echoed}`, url);
    assert.ok(
      out === "echo <redacted>" || out === "echo [<redacted>]",
      `${echoed} -> ${out}`,
    );
  }
});

test("redaction: NFKC compatibility variants scrub", () => {
  const url = "https://rpc.example.com/v2/SECRETKEY123";
  // Mathematical bold, circled, squared: NFKC is exactly the secret.
  assert.equal(
    redactRpcUrlInText("key 𝐒𝐄𝐂𝐑𝐄𝐓𝐊𝐄𝐘𝟏𝟐𝟑", url),
    "key <redacted>",
  );
  assert.equal(
    redactRpcUrlInText("key ⓈⒺⒸⓇⒺⓉⓀⒺⓎ①②③", url),
    "key <redacted>",
  );
  // Kelvin sign for K and long s for s.
  assert.equal(
    redactRpcUrlInText(
      "key Kelvinſecret9",
      "https://rpc.example.com/?k=KelvinSecret9",
    ),
    "key <redacted>",
  );
});

test("redaction: hyphen/underscore credential host labels", () => {
  assert.equal(
    redactRpcUrl("https://abcd1234-efgh5678.example.com/"),
    "https://<redacted>.example.com/",
  );
  assert.equal(
    redactRpcUrl("https://key-abcdefgh12345678.example.com/"),
    "https://<redacted>.example.com/",
  );
  assert.equal(
    redactRpcUrl("https://abcd1234_efgh5678.example.com/"),
    "https://<redacted>.example.com/",
  );
  // Ordinary hyphenated names stay visible.
  assert.equal(
    redactRpcUrl("https://api.mainnet-beta.solana.com/"),
    "https://api.mainnet-beta.solana.com/",
  );
  // The label and its separator-stripped core scrub bare too.
  const url = "https://abcd1234-efgh5678.example.com/";
  assert.equal(
    redactRpcUrlInText("bad abcd1234-efgh5678 host", url),
    "bad <redacted> host",
  );
  assert.equal(
    redactRpcUrlInText("bad abcd1234efgh5678 host", url),
    "bad <redacted> host",
  );
});

test("redaction: numeric and hyphen sub-components scrub bare", () => {
  assert.equal(
    redactRpcUrlInText(
      "echo 1234567",
      "https://rpc.example.com/?k=user:1234567",
    ),
    "echo <redacted>",
  );
  assert.equal(
    redactRpcUrlInText(
      "echo Abcdefg",
      "https://rpc.example.com/?k=prefix-Abcdefg",
    ),
    "echo <redacted>",
  );
  assert.equal(
    redactRpcUrlInText(
      "echo Abcdefg",
      "https://rpc.example.com/?k=prefix_Abcdefg",
    ),
    "echo <redacted>",
  );
});

test("redaction: base32, grouped hex, byte escapes, QP, entity, UTF-16 base64", () => {
  const secret = "SECRET123456";
  const url = `https://rpc.example.com/?api-key=${secret}`;
  const base32 = (bytes, alphabet) => {
    let bits = 0;
    let value = 0;
    let out = "";
    for (const byte of bytes) {
      value = (value << 8) | byte;
      bits += 8;
      while (bits >= 5) {
        out += alphabet[(value >>> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
    while (out.length % 8 !== 0) out += "=";
    return out;
  };
  const hex = Buffer.from(secret).toString("hex");
  const cases = [
    base32(Buffer.from(secret), "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
    base32(Buffer.from(secret), "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
      .toLowerCase()
      .replace(/=+$/, ""),
    base32(Buffer.from(secret), "0123456789ABCDEFGHIJKLMNOPQRSTUV"),
    hex.match(/../g).join(" "),
    hex.match(/../g).join(":"),
    [...secret].map((c) => `\\x${c.charCodeAt(0).toString(16)}`).join(""),
    [...secret].map((c) => `\\${c.charCodeAt(0).toString(8).padStart(3, "0")}`).join(""),
    [...secret].map((c) => `=${c.charCodeAt(0).toString(16).toUpperCase()}`).join(""),
    [...secret].map((c) => `&#${c.charCodeAt(0)}`).join(""),
    [...secret].map((c) => `&#x${c.charCodeAt(0).toString(16)}`).join(""),
    Buffer.from(secret, "utf16le").toString("base64"),
    Buffer.from(secret).toString("hex").toUpperCase().match(/../g).join("-"),
  ];
  for (const echoed of cases) {
    assert.equal(
      redactRpcUrlInText(`echo ${echoed}`, url),
      "echo <redacted>",
      echoed,
    );
  }
});

test("malformed: rentEpoch inexact, empty accountKeys, giant blockTime", async () => {
  const owner = "11111111111111111111111111111111";
  const fakeConnection = (info) => ({ getAccountInfo: async () => info });
  const accountInfo = {
    lamports: 1_000,
    owner: { toBase58: () => owner },
    executable: false,
    data: Buffer.alloc(0),
    rentEpoch: 42,
  };
  // Beyond MAX_SAFE_INTEGER and not the sentinel: malformed, never
  // printed inexactly (9007199254740993 parses to ...992).
  for (const rentEpoch of [9007199254740993, 1e16, 2 ** 64 - 2048]) {
    await assert.rejects(
      fetchAccountSummary(fakeConnection({ ...accountInfo, rentEpoch }), owner),
      (error) =>
        error instanceof MalformedRpcResponseError && /rentEpoch/.test(error.message),
      `rentEpoch ${rentEpoch}`,
    );
  }
  // The sentinel itself still reports exactly.
  const sentinel = await fetchAccountSummary(
    fakeConnection({ ...accountInfo, rentEpoch: 2 ** 64 }),
    owner,
  );
  assert.equal(sentinel.rentEpoch, "18446744073709551615");

  // Empty accountKeys with parallel empty balances is malformed, not
  // a successful summary with no accounts.
  const noKeys = fakeTx({
    err: null,
    fee: 5_000,
    preBalances: [],
    postBalances: [],
    preTokenBalances: [],
    postTokenBalances: [],
    innerInstructions: [],
    logMessages: [],
  });
  noKeys.transaction.message.accountKeys = [];
  assert.throws(
    () => summarizeTransaction("sig", noKeys),
    (error) =>
      error instanceof MalformedRpcResponseError && /no account keys/.test(error.message),
  );

  // A blockTime beyond year 9999 is malformed, not rendered in
  // expanded ISO form (+010000-...).
  const giant = fakeTx(null);
  giant.blockTime = 253_402_300_800; // 10000-01-01T00:00:00Z
  assert.throws(
    () => summarizeTransaction("sig", giant),
    (error) =>
      error instanceof MalformedRpcResponseError && /blockTime/.test(error.message),
  );
  assert.equal(formatBlockTime(253_402_300_800), "unavailable");
  assert.equal(formatBlockTime(253_402_300_799), "9999-12-31 23:59:59 UTC");
});

test("meta.err falsy values via RPC: empty string failed, 0/false malformed", async () => {
  // summarizeTransaction treats any present err as failed, but the
  // web3.js response schema only accepts string/object/null err, so
  // a 0/false payload is rejected as malformed before summarizing.
  for (const [err, status, pattern] of [
    ["", 0, /Status:\s+failed/],
    [0, 1, /malformed RPC response/],
    [false, 1, /malformed RPC response/],
  ]) {
    const stub = await startRpcStub(() => txResultWithEcho({ err, logMessages: [] }));
    try {
      const result = await runCliAsync(
        "tx",
        "1".repeat(64),
        "--rpc",
        `http://127.0.0.1:${stub.port}/`,
      );
      assert.equal(result.status, status, JSON.stringify(err));
      assert.match(result.stdout + result.stderr, pattern);
    } finally {
      await stub.close();
    }
  }
});

test("CLI never echoes supplied signature, address, command, or option", () => {
  const cases = [
    ["tx", "SECRETVALUE123!"],
    ["account", "SECRETVALUE123!"],
    ["SECRETVALUE123"],
    ["tx", "1".repeat(64), "--SECRETVALUE123"],
    ["tx", "1".repeat(64), "SECRETVALUE123"],
  ];
  for (const args of cases) {
    const result = runCli(...args);
    assert.equal(result.status, 1, args.join(" "));
    assert.ok(
      !result.stderr.includes("SECRETVALUE123"),
      `${args.join(" ")} -> ${result.stderr}`,
    );
  }
});

test("redaction: 0x byte lists with any separator, and character-encoded 0x lists", () => {
  const secret = "SECRET123456";
  const url = `https://rpc.example.com/?api-key=${secret}`;
  const list = (sep) =>
    [...Buffer.from(secret)]
      .map((b) => `0x${b.toString(16).padStart(2, "0")}`)
      .join(sep);
  // Every non-alphanumeric separator between bytes, not only
  // whitespace/comma/semicolon/brackets.
  for (const sep of [" ", ", ", "|", "/", "-", "_", ".", "@", "#", ":", ";", "~", "+", "=", "!", "?", "&", "*", "'", '"', "<>", "\\", "^", "`", "$", "%", "()"]) {
    assert.equal(
      redactRpcUrlInText(`echo ${list(sep)} end`, url),
      "echo <redacted> end",
      JSON.stringify(sep),
    );
  }
  // The whole list spelled in a character encoding: prefixes and
  // separators encoded too, so no hex digit is adjacent to the
  // next in the raw text. Mixed spellings decode in one round.
  const plain = list(", ");
  const encoded = [
    [...plain].map((c) => `%${c.charCodeAt(0).toString(16).padStart(2, "0")}`).join(""),
    [...plain].map((c) => `%${c.charCodeAt(0).toString(16).padStart(2, "0").toUpperCase()}`).join(""),
    [...plain].map((c) => `%25${c.charCodeAt(0).toString(16).padStart(2, "0")}`).join(""),
    [...plain].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`).join(""),
    [...plain].map((c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`).join(""),
    [...plain].map((c) => `\\${c.charCodeAt(0).toString(8).padStart(3, "0")}`).join(""),
    [...plain].map((c) => `\\u{${c.charCodeAt(0).toString(16)}}`).join(""),
    [...plain].map((c) => `&#${c.charCodeAt(0)};`).join(""),
    [...plain].map((c) => `&#${c.charCodeAt(0)}`).join(""),
    [...plain].map((c) => `&#x${c.charCodeAt(0).toString(16)};`).join(""),
    [...plain].map((c) => `=${c.charCodeAt(0).toString(16).padStart(2, "0").toUpperCase()}`).join(""),
    [...plain].map((c) => (c === " " ? "\u3000" : String.fromCodePoint(c.charCodeAt(0) + 0xfee0))).join(""),
    [...plain].map((c) => `%u${c.charCodeAt(0).toString(16).padStart(4, "0")}`).join(""),
    // Mixed: percent for some characters, JSON escape for others.
    [...plain]
      .map((c, i) =>
        i % 2 === 0
          ? `%${c.charCodeAt(0).toString(16).padStart(2, "0")}`
          : `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
      )
      .join(""),
    // Character-encoded separator-grouped hex (no 0x prefixes).
    [...Buffer.from(secret).toString("hex").match(/../g).join("/")]
      .map((c) => `%${c.charCodeAt(0).toString(16).padStart(2, "0")}`)
      .join(""),
  ];
  for (const echoed of encoded) {
    assert.equal(
      redactRpcUrlInText(`echo ${echoed} end`, url),
      "echo <redacted> end",
      echoed.slice(0, 60),
    );
  }
});

test("redaction: skeleton separator gap is counted in characters, not code units", () => {
  const url = "https://rpc.example.com/?api-key=SECRET123456";
  // 5 and 8 emoji between characters are runs of 5 and 8
  // characters (within the documented limit of 8), even though
  // they are 10 and 16 UTF-16 code units.
  for (const count of [5, 8]) {
    const echoed = [..."SECRET123456"].join("\u{1F600}".repeat(count));
    assert.equal(
      redactRpcUrlInText(`echo ${echoed} end`, url),
      "echo <redacted> end",
      `${count} emoji`,
    );
  }
  // 9 separator characters is past the documented limit.
  const tooWide = [..."SECRET123456"].join("\u{1F600}".repeat(9));
  assert.ok(redactRpcUrlInText(`echo ${tooWide} end`, url).includes("S"));
});

test("redaction: double re-encoding scrubs (base64/hex/base32/base58 combinations)", () => {
  const secret = "SECRET123456";
  const url = `https://rpc.example.com/?api-key=${secret}`;
  const b64 = (s) => Buffer.from(s).toString("base64");
  const hex = (s) => Buffer.from(s).toString("hex");
  const base32 = (bytes, alphabet) => {
    let bits = 0;
    let value = 0;
    let out = "";
    for (const byte of bytes) {
      value = (value << 8) | byte;
      bits += 8;
      while (bits >= 5) {
        out += alphabet[(value >>> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
    while (out.length % 8 !== 0) out += "=";
    return out;
  };
  const base58 = (bytes) => {
    const alphabet =
      "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const digits = [0];
    for (const byte of bytes) {
      let carry = byte;
      for (let j = 0; j < digits.length; j++) {
        carry += digits[j] * 256;
        digits[j] = carry % 58;
        carry = Math.floor(carry / 58);
      }
      while (carry > 0) {
        digits.push(carry % 58);
        carry = Math.floor(carry / 58);
      }
    }
    return digits.reverse().map((d) => alphabet[d]).join("");
  };
  for (const echoed of [
    b64(b64(secret)),
    hex(hex(secret)),
    b64(hex(secret)),
    hex(b64(secret)),
    b64(base32(Buffer.from(secret), "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")),
    base58(Buffer.from(b64(secret))),
    // Surrounding context in the outer layer.
    b64(`xx${b64(secret)}`),
    // Outer encoding of a 0x byte list.
    b64(
      [...Buffer.from(secret)]
        .map((b) => `0x${b.toString(16).padStart(2, "0")}`)
        .join(", "),
    ),
    // Offset/context forms of base32 and base58.
    base32(Buffer.from(`x${secret}`), "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
    base58(Buffer.from(`x${secret}`)),
    // Base64 with surrounding context in the UTF-16 form.
    Buffer.from(`Bearer ${secret}`, "utf16le").toString("base64"),
    // Percent-encoded context base64, head/tail groups included.
    [...b64(`Bearer ${secret}`)]
      .map((c) => `%${c.charCodeAt(0).toString(16).padStart(2, "0")}`)
      .join(""),
  ]) {
    assert.equal(
      redactRpcUrlInText(`echo ${echoed} end`, url),
      "echo <redacted> end",
      echoed.slice(0, 60),
    );
  }
  // Legitimate output is not mangled by token decoding: program
  // IDs, ordinary log text, and base64 data that does not decode
  // to credential material survive unchanged.
  for (const legit of [
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
    "Program log: transfer 1000 lamports success",
    Buffer.from(
      JSON.stringify({
        amount: 1000,
        mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
      }),
    ).toString("base64"),
  ]) {
    assert.equal(redactRpcUrlInText(`echo ${legit} end`, url), `echo ${legit} end`);
  }
});

test("CLI scrubs encoded 0x lists and double encodings in logs, meta.err, and RPC errors", async () => {
  const secret = "SECRET123456";
  const list = [...Buffer.from(secret)]
    .map((b) => `0x${b.toString(16).padStart(2, "0")}`)
    .join("|");
  const percentList = [...list]
    .map((c) => `%${c.charCodeAt(0).toString(16).padStart(2, "0")}`)
    .join("");
  const doubleB64 = Buffer.from(Buffer.from(secret).toString("base64")).toString("base64");
  const stub = await startRpcStub(() =>
    txResultWithEcho({
      err: { InstructionError: [0, { Custom: `key ${percentList}` }] },
      logMessages: [`Program log: ${list}`, `Program log: ${doubleB64}`],
    }),
  );
  try {
    const rpc = `http://127.0.0.1:${stub.port}/v2/${secret}`;
    for (const extra of [[], ["--json"]]) {
      const result = await runCliAsync("tx", "1".repeat(64), ...extra, "--rpc", rpc);
      assert.equal(result.status, 0, result.stderr);
      assert.ok(!result.stdout.includes(list), result.stdout);
      assert.ok(!result.stdout.includes(percentList), result.stdout);
      assert.ok(!result.stdout.includes(doubleB64), result.stdout);
      assert.ok(result.stdout.includes("<redacted>"), result.stdout);
      if (extra.length) JSON.parse(result.stdout);
    }
  } finally {
    await stub.close();
  }
  const errorStub = await startRpcStub(() => ({
    error: { code: -32602, message: `invalid key ${percentList} ${doubleB64}` },
  }));
  try {
    const result = await runCliAsync(
      "account",
      "11111111111111111111111111111111",
      "--rpc",
      `http://127.0.0.1:${errorStub.port}/v2/${secret}`,
    );
    assert.equal(result.status, 1);
    assert.ok(!result.stderr.includes(percentList), result.stderr);
    assert.ok(!result.stderr.includes(doubleB64), result.stderr);
  } finally {
    await errorStub.close();
  }
});

test("malformed: deeply nested meta.err is malformed, not a stack-overflow request failure", async () => {
  // Unit level: summarizeTransaction rejects it as malformed.
  let deep = "x";
  for (let i = 0; i < 20000; i++) deep = { a: deep };
  const meta = {
    err: deep,
    fee: 5_000,
    preBalances: [10_000, 0],
    postBalances: [5_000, 0],
    preTokenBalances: [],
    postTokenBalances: [],
    innerInstructions: [],
    logMessages: [],
  };
  assert.throws(
    () => summarizeTransaction("sig", fakeTx(meta)),
    (error) =>
      error instanceof MalformedRpcResponseError &&
      /meta\.err is nested too deeply/.test(error.message),
  );
  // A normal shallow err still summarizes as failed.
  const shallow = summarizeTransaction(
    "sig",
    fakeTx({ ...meta, err: { InstructionError: [0, { Custom: 1 }] } }),
  );
  assert.equal(shallow.status, "failed");

  // CLI level via stub: the payload is labeled malformed in both
  // text and --json modes, with no stack-overflow message.
  let nested = '"x"';
  for (let i = 0; i < 20000; i++) nested = `{"a":${nested}}`;
  const metaJson = JSON.stringify({
    fee: 5_000,
    preBalances: [10_000],
    postBalances: [5_000],
    preTokenBalances: [],
    postTokenBalances: [],
    innerInstructions: [],
    logMessages: [],
  });
  const txJson = JSON.stringify({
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
  });
  const resultJson =
    `{"slot":1,"blockTime":1700000000,` +
    `"meta":{"err":${nested},${metaJson.slice(1, -1)}},` +
    `"transaction":${txJson}}`;
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      const parsed = JSON.parse(body);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        `{"jsonrpc":"2.0","id":${JSON.stringify(parsed.id)},"result":${resultJson}}`,
      );
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const rpc = `http://127.0.0.1:${server.address().port}/`;
    for (const extra of [[], ["--json"]]) {
      const result = await runCliAsync("tx", "1".repeat(64), ...extra, "--rpc", rpc);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /malformed RPC response/);
      assert.match(result.stderr, /meta\.err is nested too deeply/);
      assert.ok(!/Maximum call stack/.test(result.stderr), result.stderr);
      assert.ok(!/RPC request .* failed/.test(result.stderr), result.stderr);
    }
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("CLI not-found and signature-mismatch errors never echo the signature", async () => {
  const signature =
    "5jNxGpBWKumaA4da83dHUs6eYnNgtDwxcQyVH7BV1cFkGW16dadmxka6v9uRis2FZPm6hhVhXsxub3t8nEBUGkJK";
  const stub = await startRpcStub(() => ({ result: null }));
  try {
    const rpc = `http://127.0.0.1:${stub.port}/`;
    for (const extra of [[], ["--json"]]) {
      const result = await runCliAsync("tx", signature, ...extra, "--rpc", rpc);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /transaction was not found/);
      assert.ok(!result.stderr.includes(signature), result.stderr);
      assert.ok(!result.stdout.includes(signature), result.stdout);
    }
  } finally {
    await stub.close();
  }
  // Response-signature mismatch: neither signature is echoed.
  const mismatched = fakeTx(null);
  mismatched.transaction.signatures = ["2".repeat(64)];
  assert.throws(
    () => summarizeTransaction(signature, mismatched),
    (error) =>
      error instanceof MalformedRpcResponseError &&
      /does not match the requested signature/.test(error.message) &&
      !error.message.includes(signature) &&
      !error.message.includes("2".repeat(64)),
  );
});

test("redaction: grouped/separator inner forms, minimal octal, separator-run DoS bound", () => {
  const secret = "S3cr3tK3yXYZ9";
  const redact = createRpcRedactor(`https://rpc.example.com/v2/${secret}`);
  const b64 = (text) => Buffer.from(text, "utf8").toString("base64");
  const hex = (text) => Buffer.from(text, "utf8").toString("hex");
  const group = (text, size, separator) =>
    text.match(new RegExp(`.{1,${size}}`, "g")).join(separator);
  const base32 = (text) => {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits = 0;
    let value = 0;
    let output = "";
    for (const byte of Buffer.from(text, "utf8")) {
      value = (value << 8) | byte;
      bits += 8;
      while (bits >= 5) {
        output += alphabet[(value >>> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) output += alphabet[(value << (5 - bits)) & 31];
    while (output.length % 8 !== 0) output += "=";
    return output;
  };
  const echoes = [
    // Re-encoded forms whose inner layer is grouped, wrapped,
    // separator-spelled, or escape/invisible-interleaved: no
    // contiguous needle exists in the decoding, only its skeleton.
    b64(group(b64(secret).replace(/=+$/, ""), 4, "-")),
    b64(group(b64(secret).replace(/=+$/, ""), 4, ".")),
    b64(group(b64(secret), 8, "\n")),
    b64(group(base32(secret).replace(/=+$/, ""), 4, "-")),
    hex(group(b64(secret).replace(/=+$/, ""), 4, "-")),
    b64([...secret].join("-")),
    b64([...secret].join(" ")),
    b64([...secret].join("\u001b[31m")),
    b64([...secret].join("\u200b")),
    // Character-encoded grouped / separator-spelled forms.
    [...group(b64(secret).replace(/=+$/, ""), 4, "-")]
      .map((char) => `%${char.charCodeAt(0).toString(16)}`)
      .join(""),
    [...[...secret].join("-")]
      .map((char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`)
      .join(""),
    [...[...secret].join("\u001b[31m")]
      .map(
        (char) =>
          `%${char.charCodeAt(0).toString(16).padStart(2, "0")}`,
      )
      .join(""),
    // Minimal (unpadded) octal byte escapes and Python \U escapes.
    [...secret].map((char) => `\\${char.charCodeAt(0).toString(8)}`).join(""),
    [...secret]
      .map((char) => `\\U${char.charCodeAt(0).toString(16).padStart(8, "0")}`)
      .join(""),
    // Double percent-encoded overlong UTF-8.
    [...secret]
      .map((char) => {
        const code = char.charCodeAt(0);
        const first = (0xc0 | (code >> 6)).toString(16);
        const second = (0x80 | (code & 0x3f)).toString(16);
        return `%25${first}%25${second}`;
      })
      .join(""),
    // &Tab;-separated 0x byte list.
    [...Buffer.from(secret, "utf8")]
      .map((byte) => `0x${byte.toString(16)}`)
      .join("&Tab;"),
  ];
  for (const echo of echoes) {
    const scrubbed = redact(`prefix ${echo} suffix`);
    assert.ok(!scrubbed.includes(echo), `leaked echo: ${echo}`);
  }
  // Uppercase legacy named entities for punctuation in the secret.
  const punctRedact = createRpcRedactor(
    `https://rpc.example.com/?k=${encodeURIComponent('A&B<C>D"E9x')}`,
  );
  assert.ok(
    !punctRedact("x A&AMP;B&LT;C&GT;D&QUOT;E9x y").includes("&AMP;"),
  );
  // A long separator run must not stall the redactor: separator
  // groups in the grouped-encoding patterns are bounded and atomic,
  // so a dash-filled log line cannot be partitioned combinatorially
  // among them (this hung for minutes before the bound).
  const started = Date.now();
  const dashRun = redact(`5${"-".repeat(50_000)}`);
  assert.equal(dashRun.length, 50_001);
  assert.ok(Date.now() - started < 5_000, "separator run stalled redactor");
  // Ordinary program data still survives the skeleton-in-decoding
  // search: a base64 token that decodes to unrelated text is kept.
  const ordinary = b64("hello world program data");
  assert.ok(redact(`data ${ordinary} end`).includes(ordinary));
  // A minimal-octal spelling of a non-ASCII secret's UTF-8 bytes
  // reassembles in the character decoder, not as latin1 fragments.
  const unicodeSecret = "café\u{1f511}Secret99";
  const unicodeRedact = createRpcRedactor(
    `https://rpc.example.com/?k=${encodeURIComponent(unicodeSecret)}`,
  );
  const minimalOctal = [...Buffer.from(unicodeSecret, "utf8")]
    .map((byte) => `\\${byte.toString(8)}`)
    .join("");
  assert.ok(!unicodeRedact(`echo ${minimalOctal}`).includes(minimalOctal));
  // Label words arising as sub-components (`prefix` in
  // `prefix_<secret>`) are vocabulary, in plain text and inside a
  // decoded ordinary token alike.
  const prefixRedact = createRpcRedactor(
    `https://rpc.example.com/?k=prefix_${secret}`,
  );
  assert.equal(prefixRedact("the prefix is fine"), "the prefix is fine");
  const prefixToken = b64("the prefix is fine");
  assert.ok(prefixRedact(`data ${prefixToken} end`).includes(prefixToken));
});

test("malformed: summarizeTransaction rejects a null response signature", () => {
  const signature =
    "5jNxGpBWKumaA4da83dHUs6eYnNgtDwxcQyVH7BV1cFkGW16dadmxka6v9uRis2FZPm6hhVhXsxub3t8nEBUGkJK";
  const nullSignature = fakeTx(null);
  nullSignature.transaction.signatures = [null];
  assert.throws(
    () => summarizeTransaction(signature, nullSignature),
    (error) =>
      error instanceof MalformedRpcResponseError &&
      /does not match the requested signature/.test(error.message),
  );
});
