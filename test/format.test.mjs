import { test } from "node:test";
import assert from "node:assert/strict";
import {
  decodeBase58,
  formatBlockTime,
  formatDelta,
  formatLamports,
  lamportsToSol,
  truncateLogs,
  validateAddress,
  validateSignature,
} from "../dist/format.js";
import { describeProgram, knownProgramName } from "../dist/programs.js";

test("lamportsToSol converts without floating-point artifacts", () => {
  assert.equal(lamportsToSol(0), "0");
  assert.equal(lamportsToSol(1_000_000_000), "1");
  assert.equal(lamportsToSol(1_500_000_000), "1.5");
  assert.equal(lamportsToSol(5_000), "0.000005");
  assert.equal(lamportsToSol(1), "0.000000001");
  assert.equal(lamportsToSol(-2_500_000), "-0.0025");
});

test("formatLamports and formatDelta include grouping and sign", () => {
  assert.equal(formatLamports(5_000), "5,000 lamports (0.000005 SOL)");
  assert.equal(formatDelta(5_000), "+5,000 lamports (+0.000005 SOL)");
  assert.equal(formatDelta(-5_000), "-5,000 lamports (-0.000005 SOL)");
  assert.equal(formatDelta(0), "0 lamports (0 SOL)");
});

test("formatBlockTime renders UTC and handles missing values", () => {
  assert.equal(formatBlockTime(0), "1970-01-01 00:00:00 UTC");
  assert.equal(formatBlockTime(null), "unavailable");
  assert.equal(formatBlockTime(undefined), "unavailable");
});

test("decodeBase58 decodes and rejects invalid characters", () => {
  assert.deepEqual([...decodeBase58("11111111111111111111111111111111")], new Array(32).fill(0));
  assert.equal(decodeBase58("0OIl"), null); // characters excluded from base58
  assert.equal(decodeBase58(""), null);
});

test("validateAddress accepts real addresses and rejects bad input", () => {
  assert.equal(validateAddress("11111111111111111111111111111111"), null);
  assert.equal(
    validateAddress("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
    null,
  );
  assert.match(validateAddress("not-an-address!"), /not valid base58/);
  assert.match(validateAddress("1111"), /must decode to 32 bytes/);
});

test("validateSignature requires 64 decoded bytes", () => {
  // 64 zero bytes encode as 64 '1' characters.
  assert.equal(validateSignature("1".repeat(64)), null);
  assert.match(validateSignature("11111111111111111111111111111111"), /64 bytes/);
  assert.match(validateSignature("0OIl"), /not valid base58/);
});

test("truncateLogs keeps head and tail and reports omissions", () => {
  const logs = Array.from({ length: 100 }, (_, i) => `line ${i}`);
  const { lines, omitted } = truncateLogs(logs, 40);
  assert.equal(lines.length, 40);
  assert.equal(omitted, 60);
  assert.equal(lines[0], "line 0");
  assert.equal(lines[39], "line 99");

  const small = truncateLogs(["a", "b"], 40);
  assert.deepEqual(small, { lines: ["a", "b"], omitted: 0 });
});

test("known programs resolve to names", () => {
  assert.equal(
    knownProgramName("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
    "SPL Token Program",
  );
  assert.equal(knownProgramName("11111111111111111111111111111111"), "System Program");
  assert.equal(knownProgramName("SomeUnknownProgramId1111111111111111111"), undefined);
  assert.equal(
    describeProgram("ComputeBudget111111111111111111111111111111"),
    "Compute Budget Program (ComputeBudget111111111111111111111111111111)",
  );
});

test("truncateLogs clamps nonsensical limits", () => {
  const logs = ["a", "b", "c"];
  assert.deepEqual(truncateLogs(logs, -1), { lines: [], omitted: 3 });
  assert.deepEqual(truncateLogs(logs, 0), { lines: [], omitted: 3 });
  assert.deepEqual(truncateLogs(logs, 1), { lines: ["a"], omitted: 2 });
  assert.deepEqual(truncateLogs(logs, Number.NaN), {
    lines: ["a", "b", "c"],
    omitted: 0,
  });
});

test("validateSignature/validateAddress bound length and never echo input", () => {
  const huge = "1".repeat(60_000);
  const started = Date.now();
  const error = validateSignature(huge);
  assert.ok(Date.now() - started < 1_000, "no quadratic decode of huge input");
  assert.match(error, /too long/);
  assert.ok(error.length < 200, "error does not echo the whole input");
  assert.match(validateAddress("1".repeat(500)), /too long/);
  // The supplied value is never echoed, control characters or not.
  assert.ok(!validateSignature("\u001b[31mred").includes("\u001b"));
  assert.ok(!validateSignature("SECRETVALUE123!").includes("SECRETVALUE123"));
  assert.ok(!validateAddress("SECRETVALUE123!").includes("SECRETVALUE123"));
});
