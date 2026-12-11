import {
  Connection,
  PublicKey,
  type FetchFn,
  type ParsedTransactionWithMeta,
  type TokenBalance,
} from "@solana/web3.js";
import {
  decodeBase58,
  formatBlockTime,
  lamportsToSol,
  truncateForDisplay,
} from "./format";
import { knownProgramName } from "./programs";

export const DEFAULT_RPC_URL = "https://api.mainnet-beta.solana.com";

export interface ProgramCall {
  programId: string;
  name: string | null;
  /** "outer" for top-level instructions, "inner" for CPI. */
  kind: "outer" | "inner";
}

export interface SolBalanceChange {
  account: string;
  preLamports: number;
  postLamports: number;
  deltaLamports: number;
  preSol: string;
  postSol: string;
  deltaSol: string;
}

export interface TokenBalanceChange {
  account: string;
  mint: string;
  /** Post-transaction owner (or pre, when the account closed). */
  owner: string | null;
  /** Owner before the transaction, when reported. */
  preOwner: string | null;
  /** Owner after the transaction, when reported. */
  postOwner: string | null;
  preAmount: string | null;
  postAmount: string | null;
  /**
   * Exact UI amounts as decimal strings, computed from the raw amount
   * and decimals — never the float `uiAmount`: 1 raw unit at 9 decimals
   * is "0.000000001", not 1e-9, and large balances keep every digit.
   */
  preUiAmount: string | null;
  postUiAmount: string | null;
  decimals: number;
}

export interface TxSummary {
  signature: string;
  /**
   * "unknown" when the RPC returns no transaction metadata (`meta: null`),
   * so success/failure and the fee cannot be determined — never reported
   * as a successful, zero-fee transaction.
   */
  status: "success" | "failed" | "unknown";
  error: unknown;
  slot: number;
  blockTime: number | null;
  blockTimeUtc: string;
  /** Null when metadata is unavailable (status "unknown"). */
  feeLamports: number | null;
  feeSol: string | null;
  computeUnitsConsumed: number | null;
  programs: ProgramCall[];
  solBalanceChanges: SolBalanceChange[];
  tokenBalanceChanges: TokenBalanceChange[];
  logMessages: string[];
}

export interface AccountSummary {
  address: string;
  exists: boolean;
  owner: string | null;
  ownerName: string | null;
  lamports: number;
  sol: string;
  executable: boolean;
  dataLength: number;
  /** Number, or the u64::MAX rent-exempt sentinel as an exact string. */
  rentEpoch: number | string | null;
}

/** Hard cap on a single RPC HTTP request, so a hung endpoint cannot hang the CLI. */
export const RPC_TIMEOUT_MS = 30_000;

/**
 * Global fetch with an AbortSignal.timeout deadline. On expiry the error
 * says so plainly instead of surfacing a bare abort. Any caller-supplied
 * signal is combined with the deadline, not replaced by it.
 */
export async function fetchWithTimeout(
  input: string | URL | Request,
  init?: RequestInit,
  timeoutMs: number = RPC_TIMEOUT_MS,
): Promise<Response> {
  const deadline = AbortSignal.timeout(timeoutMs);
  const signal = init?.signal
    ? AbortSignal.any([init.signal, deadline])
    : deadline;
  try {
    return await fetch(input, { ...init, signal });
  } catch (error) {
    if (deadline.aborted) {
      throw new Error(
        `RPC request timed out after ${timeoutMs / 1000}s ` +
          "(endpoint did not respond; check --rpc or try another provider)",
      );
    }
    throw error;
  }
}

/**
 * The RPC answered, but its payload could not be interpreted (e.g. a
 * token amount that is not an integer string). Kept distinct from a
 * request failure so the CLI does not label a successful RPC call as
 * "RPC request failed".
 */
export class MalformedRpcResponseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MalformedRpcResponseError";
  }
}

export function createConnection(rpcUrl: string): Connection {
  let endpoint = rpcUrl;
  let httpHeaders: Record<string, string> | undefined;
  try {
    const parsed = new URL(rpcUrl);
    if (parsed.username || parsed.password) {
      // Node's fetch refuses URLs that embed credentials, so move the
      // userinfo into an Authorization: Basic header (the standard
      // equivalent) and hand web3.js the credential-free endpoint.
      const decode = (value: string) => {
        try {
          return decodeURIComponent(value);
        } catch {
          return value;
        }
      };
      const credentials = `${decode(parsed.username)}:${decode(parsed.password)}`;
      httpHeaders = {
        Authorization: `Basic ${Buffer.from(credentials, "utf8").toString("base64")}`,
      };
      parsed.username = "";
      parsed.password = "";
      endpoint = parsed.toString();
    }
  } catch {
    // Unparseable endpoint: leave it for Connection / CLI validation to
    // report (the CLI redacts it before printing).
  }
  return new Connection(endpoint, {
    commitment: "confirmed",
    // No hidden retries: web3.js otherwise retries a 429 up to 5 times,
    // printing "Server responded with 429... Retrying" to stderr (which
    // corrupts the --json {"error": ...} contract) and stretching one
    // call to minutes, past the documented 30s timeout. A rate-limited
    // endpoint fails once, promptly, and the caller decides.
    disableRetryOnRateLimit: true,
    // web3.js types `fetch` after node-fetch; the runtime global fetch
    // accepts the same (url, init) JSON-RPC POSTs web3.js issues.
    fetch: fetchWithTimeout as unknown as FetchFn,
    ...(httpHeaders ? { httpHeaders } : {}),
  });
}

/**
 * Validate a numeric RPC field that must be a non-negative integer
 * (lamports, fee, balances, rentEpoch, decimals, accountIndex, ...).
 * web3.js's response validation only checks `number`, so a float or
 * negative value would otherwise be printed as-is with exit 0.
 *
 * The default ceiling is Number.MAX_SAFE_INTEGER: u64 fields arrive as
 * JSON numbers, so a value beyond 2^53 - 1 has already lost precision
 * when parsed (u64::MAX itself parses to exactly 2^64) and printing it
 * would present an inexact number as exact. Such a payload is reported
 * as malformed instead. The one exception is rentEpoch, whose
 * u64::MAX rent-exempt sentinel is recognized and reported exactly as
 * a string (see formatRentEpoch), so it passes an explicit 2^64 cap.
 */
function assertNonNegativeInteger(
  value: unknown,
  label: string,
  max: number = Number.MAX_SAFE_INTEGER,
): number {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 0 ||
    value > max
  ) {
    const shown = truncateForDisplay(
      JSON.stringify(value) ?? String(value),
    );
    throw new MalformedRpcResponseError(
      `${label} ${shown} is not an integer in the range 0..${max}`,
    );
  }
  return value;
}

/** Validate a mint/owner field: base58 decoding to exactly 32 bytes. */
function assertPublicKeyString(value: unknown, label: string): string {
  const decoded = typeof value === "string" ? decodeBase58(value) : null;
  if (!decoded || decoded.length !== 32) {
    const shown = truncateForDisplay(String(value));
    throw new MalformedRpcResponseError(
      `${label} "${shown}" is not a base58 public key (32 bytes)`,
    );
  }
  return value as string;
}

function collectPrograms(tx: ParsedTransactionWithMeta): ProgramCall[] {
  const calls: ProgramCall[] = [];
  const seen = new Set<string>();
  const add = (programId: string, kind: "outer" | "inner") => {
    const key = `${kind}:${programId}`;
    if (seen.has(key)) return;
    seen.add(key);
    calls.push({ programId, name: knownProgramName(programId) ?? null, kind });
  };

  for (const ix of tx.transaction.message.instructions) {
    add(ix.programId.toBase58(), "outer");
  }
  const outerCount = tx.transaction.message.instructions.length;
  const seenInnerIndexes = new Set<number>();
  for (const inner of tx.meta?.innerInstructions ?? []) {
    // The index names the outer instruction these CPI calls belong to;
    // an out-of-range or repeated index is malformed data, not a call
    // list to print as if it were real.
    const index = assertNonNegativeInteger(
      inner.index,
      "innerInstructions index",
    );
    if (index >= outerCount) {
      throw new MalformedRpcResponseError(
        `innerInstructions index ${index} is out of range for ` +
          `${outerCount} outer instruction${outerCount === 1 ? "" : "s"}`,
      );
    }
    if (seenInnerIndexes.has(index)) {
      throw new MalformedRpcResponseError(
        `innerInstructions has duplicate entries for index ${index}`,
      );
    }
    seenInnerIndexes.add(index);
    for (const ix of inner.instructions) {
      add(ix.programId.toBase58(), "inner");
    }
  }
  return calls;
}

function solChanges(tx: ParsedTransactionWithMeta): SolBalanceChange[] {
  const keys = tx.transaction.message.accountKeys;
  if (!tx.meta) return [];
  const pre = tx.meta.preBalances ?? [];
  const post = tx.meta.postBalances ?? [];
  // Balances are parallel to accountKeys by definition. A shorter,
  // longer, or empty array (or filled balances with no account keys)
  // is malformed RPC data: silently skipping the unmatched accounts
  // would present an incomplete summary as a successful inspection.
  if (pre.length !== keys.length || post.length !== keys.length) {
    throw new MalformedRpcResponseError(
      `preBalances/postBalances lengths ${pre.length}/${post.length} do not ` +
        `match ${keys.length} account key${keys.length === 1 ? "" : "s"}`,
    );
  }
  pre.forEach((value, i) =>
    assertNonNegativeInteger(value, `preBalances[${i}]`),
  );
  post.forEach((value, i) =>
    assertNonNegativeInteger(value, `postBalances[${i}]`),
  );
  const changes: SolBalanceChange[] = [];
  for (let i = 0; i < keys.length; i++) {
    const preLamports = pre[i];
    const postLamports = post[i];
    const delta = postLamports - preLamports;
    if (delta === 0) continue;
    changes.push({
      account: keys[i].pubkey.toBase58(),
      preLamports,
      postLamports,
      deltaLamports: delta,
      preSol: lamportsToSol(preLamports),
      postSol: lamportsToSol(postLamports),
      deltaSol: lamportsToSol(delta),
    });
  }
  return changes;
}

/** Parse a raw token amount, or fail as a malformed RPC response. */
const U64_MAX_BIGINT = 2n ** 64n - 1n;

function parseRawAmount(amount: string): bigint {
  if (typeof amount !== "string" || !/^\d+$/.test(amount)) {
    throw new MalformedRpcResponseError(
      `token amount "${truncateForDisplay(String(amount))}" is not a non-negative integer string`,
    );
  }
  const value = BigInt(amount);
  // Token amounts are u64 on chain; anything larger is malformed data,
  // not a balance to print.
  if (value > U64_MAX_BIGINT) {
    throw new MalformedRpcResponseError(
      `token amount "${truncateForDisplay(amount)}" exceeds the u64 maximum ${U64_MAX_BIGINT}`,
    );
  }
  return value;
}

/**
 * Exact UI amount from a raw amount and decimals, as a decimal string:
 * ("1", 9) -> "0.000000001", ("100", 6) -> "0.0001", ("0", 9) -> "0".
 * Computed locally so a missing `uiAmountString` still displays the
 * exact value instead of a placeholder.
 */
function computeUiAmount(amount: string, decimals: number): string {
  const digits = amount.replace(/^0+(?=\d)/, "");
  if (decimals === 0) return digits;
  const padded = digits.padStart(decimals + 1, "0");
  const whole = padded.slice(0, -decimals);
  const fraction = padded.slice(-decimals).replace(/0+$/, "");
  return fraction ? `${whole}.${fraction}` : whole;
}

/**
 * Validate one token-balance entry: accountIndex within the account
 * keys, mint/owner base58 public keys, decimals a u8, amount an integer
 * string, and `uiAmountString` (when present) a plain decimal string —
 * never echoed to the terminal unchecked.
 */
function validateTokenBalance(
  balance: TokenBalance,
  accountKeyCount: number,
  side: "pre" | "post",
): void {
  const accountIndex = assertNonNegativeInteger(
    balance.accountIndex,
    `${side}TokenBalances accountIndex`,
  );
  // Strictly within the account keys: with zero keys, even index 0 is
  // out of range. Clamping the ceiling to 0 let it through, and the
  // later keys[index].pubkey dereference threw a TypeError that the
  // CLI mislabeled as an RPC request failure.
  if (accountIndex >= accountKeyCount) {
    throw new MalformedRpcResponseError(
      `${side}TokenBalances accountIndex ${accountIndex} is out of range ` +
        `for ${accountKeyCount} account key${accountKeyCount === 1 ? "" : "s"}`,
    );
  }
  assertPublicKeyString(balance.mint, `${side}TokenBalances mint`);
  if (balance.owner !== undefined && balance.owner !== null) {
    assertPublicKeyString(balance.owner, `${side}TokenBalances owner`);
  }
  assertNonNegativeInteger(
    balance.uiTokenAmount.decimals,
    `${side}TokenBalances decimals`,
    255,
  );
  parseRawAmount(balance.uiTokenAmount.amount);
  const uiAmountString = balance.uiTokenAmount.uiAmountString;
  if (
    uiAmountString !== undefined &&
    uiAmountString !== null &&
    (typeof uiAmountString !== "string" ||
      !/^\d+(\.\d+)?$/.test(uiAmountString))
  ) {
    const shown = truncateForDisplay(String(uiAmountString));
    throw new MalformedRpcResponseError(
      `${side}TokenBalances uiAmountString "${shown}" is not a decimal string`,
    );
  }
}

function tokenChanges(tx: ParsedTransactionWithMeta): TokenBalanceChange[] {
  const keys = tx.transaction.message.accountKeys;
  const byIndex = new Map<number, { pre?: TokenBalance; post?: TokenBalance }>();
  // Validate every entry as it arrives and reject a repeated
  // accountIndex on the same side: keying straight into the map let a
  // later entry silently overwrite an earlier one, so a malformed
  // first entry (or a conflicting second one) vanished without error.
  //
  // A mint's decimals are fixed at creation, so every entry for the
  // same mint — across both sides and across account indexes — must
  // agree. Checking only pre/post at the same index let a change
  // slip through when the two sides sat at different indexes (or
  // when both conflicting entries were on the same side), merging
  // amounts under inconsistent decimals labels.
  const decimalsByMint = new Map<
    string,
    { decimals: number; side: "pre" | "post"; accountIndex: number }
  >();
  const collect = (balances: TokenBalance[], side: "pre" | "post") => {
    const seen = new Set<number>();
    for (const b of balances) {
      validateTokenBalance(b, keys.length, side);
      if (seen.has(b.accountIndex)) {
        throw new MalformedRpcResponseError(
          `${side}TokenBalances has duplicate entries for accountIndex ${b.accountIndex}`,
        );
      }
      seen.add(b.accountIndex);
      const known = decimalsByMint.get(b.mint);
      if (known && known.decimals !== b.uiTokenAmount.decimals) {
        throw new MalformedRpcResponseError(
          `token decimals for mint ${b.mint} changed from ` +
            `${known.decimals} (${known.side}) to ` +
            `${b.uiTokenAmount.decimals} (${side}) ` +
            `(accountIndex ${known.accountIndex} vs ${b.accountIndex})`,
        );
      }
      if (!known) {
        decimalsByMint.set(b.mint, {
          decimals: b.uiTokenAmount.decimals,
          side,
          accountIndex: b.accountIndex,
        });
      }
      byIndex.set(b.accountIndex, { ...byIndex.get(b.accountIndex), [side]: b });
    }
  };
  collect(tx.meta?.preTokenBalances ?? [], "pre");
  collect(tx.meta?.postTokenBalances ?? [], "post");

  const changes: TokenBalanceChange[] = [];
  for (const [index, { pre, post }] of [...byIndex.entries()].sort(
    (a, b) => a[0] - b[0],
  )) {
    const ref = post ?? pre;
    if (!ref) continue;
    // Decimals consistency for the mint was enforced while collecting
    // (see decimalsByMint above), so pre/post here always agree.
    const account = keys[index].pubkey.toBase58();
    const entry = (
      side: TokenBalance,
      amounts: { preAmount: string | null; postAmount: string | null },
      owners: { preOwner: string | null; postOwner: string | null } = {
        preOwner: pre?.owner ?? null,
        postOwner: post?.owner ?? null,
      },
    ): TokenBalanceChange => ({
      account,
      mint: side.mint,
      owner: owners.postOwner ?? owners.preOwner,
      preOwner: owners.preOwner,
      postOwner: owners.postOwner,
      preAmount: amounts.preAmount,
      postAmount: amounts.postAmount,
      // UI amounts are computed exactly from amount + decimals, so a
      // missing uiAmountString still shows the value and a present but
      // inconsistent one cannot misstate it (its format is validated
      // in validateTokenBalance).
      preUiAmount:
        amounts.preAmount === null || !pre
          ? null
          : computeUiAmount(amounts.preAmount, pre.uiTokenAmount.decimals),
      postUiAmount:
        amounts.postAmount === null || !post
          ? null
          : computeUiAmount(amounts.postAmount, post.uiTokenAmount.decimals),
      decimals: side.uiTokenAmount.decimals,
    });

    if (pre && post && pre.mint !== post.mint) {
      // The token account was closed and reinitialized for a different
      // mint within the same transaction. Report the old mint draining
      // and the new mint appearing as two entries — merging them would
      // lose the change entirely when the raw amounts happen to match,
      // or mislabel the mint/decimals when they do not. Both entries
      // are kept even at zero: the mint itself changed.
      parseRawAmount(pre.uiTokenAmount.amount);
      parseRawAmount(post.uiTokenAmount.amount);
      changes.push(
        entry(
          pre,
          { preAmount: pre.uiTokenAmount.amount, postAmount: null },
          { preOwner: pre.owner ?? null, postOwner: null },
        ),
        entry(
          post,
          { preAmount: null, postAmount: post.uiTokenAmount.amount },
          { preOwner: null, postOwner: post.owner ?? null },
        ),
      );
      continue;
    }

    const preAmount = pre?.uiTokenAmount.amount ?? null;
    const postAmount = post?.uiTokenAmount.amount ?? null;
    // An owner change (SetAuthority) is a change even when the amount
    // does not move; showing only the post owner would hide it. A
    // missing owner on one side is unreported data, not a change.
    const ownerChanged = Boolean(
      pre?.owner && post?.owner && pre.owner !== post.owner,
    );
    // Skip zero changes, as with SOL: equal amounts, and an account that
    // appears/disappears holding exactly zero (missing side counts as 0).
    if (
      !ownerChanged &&
      parseRawAmount(preAmount ?? "0") === parseRawAmount(postAmount ?? "0")
    ) {
      continue;
    }
    changes.push(entry(ref, { preAmount, postAmount }));
  }
  return changes;
}

/**
 * Reject a `meta.err` nested absurdly deep (or with an absurd node
 * count) as malformed data. Real error objects are a few levels
 * deep (`{InstructionError: [0, {Custom: 1}]}`); a value nested
 * tens of thousands of levels — which JSON.parse accepts — would
 * otherwise overflow the stack in the CLI's scrubbing/printing
 * recursion and surface as a mislabeled request failure. The walk
 * is iterative and counts nodes, so cyclic structures constructed
 * by a library caller are rejected by the same limits instead of
 * looping. The error message never echoes err content.
 */
const MAX_META_ERR_DEPTH = 100;
const MAX_META_ERR_NODES = 10_000;

function assertMetaErrShape(err: unknown): void {
  if (err === null || typeof err !== "object") return;
  let nodes = 0;
  const stack: Array<[unknown, number]> = [[err, 1]];
  while (stack.length > 0) {
    const [value, depth] = stack.pop() as [unknown, number];
    nodes++;
    if (depth > MAX_META_ERR_DEPTH || nodes > MAX_META_ERR_NODES) {
      throw new MalformedRpcResponseError(
        `meta.err is nested too deeply or too large ` +
          `(limit ${MAX_META_ERR_DEPTH} levels / ${MAX_META_ERR_NODES} nodes)`,
      );
    }
    if (value !== null && typeof value === "object") {
      const children = Array.isArray(value)
        ? value
        : Object.values(value);
      for (const child of children) {
        if (child !== null && typeof child === "object") {
          stack.push([child, depth + 1]);
        } else {
          nodes++;
          if (nodes > MAX_META_ERR_NODES) {
            throw new MalformedRpcResponseError(
              `meta.err is nested too deeply or too large ` +
                `(limit ${MAX_META_ERR_DEPTH} levels / ${MAX_META_ERR_NODES} nodes)`,
            );
          }
        }
      }
    }
  }
}

/** Build a plain-object summary from a parsed transaction response. */
export function summarizeTransaction(
  signature: string,
  tx: ParsedTransactionWithMeta,
): TxSummary {
  const meta = tx.meta;
  assertNonNegativeInteger(tx.slot, "slot");
  // The response must be the transaction that was asked for. (When a
  // caller constructs a summary without signatures, there is nothing
  // to check against; a present-but-different first signature is
  // malformed data, not a summary to print under the requested name.)
  if (
    tx.transaction.signatures !== undefined &&
    (!Array.isArray(tx.transaction.signatures) ||
      tx.transaction.signatures.length === 0)
  ) {
    throw new MalformedRpcResponseError(
      "response transaction has no signatures",
    );
  }
  const responseSignature = tx.transaction.signatures?.[0];
  if (
    responseSignature !== undefined &&
    responseSignature !== null &&
    responseSignature !== signature
  ) {
    // Neither signature is echoed: error messages never repeat the
    // supplied signature back (see format.ts validateSignature).
    throw new MalformedRpcResponseError(
      "response signature does not match the requested signature",
    );
  }
  // A transaction always has at least the fee payer in its account
  // keys; an empty (or missing) list is malformed data, not a
  // transaction with no accounts to summarize. (Balances parallel to
  // an empty key list used to slip through as a successful summary.)
  const accountKeys = tx.transaction.message.accountKeys;
  if (!Array.isArray(accountKeys) || accountKeys.length === 0) {
    throw new MalformedRpcResponseError(
      "response transaction has no account keys",
    );
  }
  // Block time is whole Unix seconds; a negative or fractional value
  // is malformed data, not a date to render. The ceiling is the last
  // second of year 9999: beyond it the UTC rendering would leave the
  // documented YYYY-MM-DD shape (+010000-01-01...), and a block time
  // millennia out is malformed data, not a date to print.
  if (tx.blockTime !== undefined && tx.blockTime !== null) {
    assertNonNegativeInteger(tx.blockTime, "blockTime", 253_402_300_799);
  }
  if (
    meta?.logMessages !== undefined &&
    meta?.logMessages !== null &&
    (!Array.isArray(meta.logMessages) ||
      meta.logMessages.some((line) => typeof line !== "string"))
  ) {
    throw new MalformedRpcResponseError(
      "logMessages is not an array of strings",
    );
  }
  assertMetaErrShape(meta?.err);
  const fee =
    meta?.fee === undefined || meta?.fee === null
      ? null
      : assertNonNegativeInteger(meta.fee, "fee");
  const computeUnitsConsumed =
    meta?.computeUnitsConsumed === undefined ||
    meta?.computeUnitsConsumed === null
      ? null
      : assertNonNegativeInteger(
          meta.computeUnitsConsumed,
          "computeUnitsConsumed",
        );
  return {
    signature,
    // Any present err value — including "", 0, or false — means the
    // transaction failed; only null/undefined is success. Truthiness
    // reported meta.err = "" as a successful transaction.
    status: !meta
      ? "unknown"
      : meta.err !== null && meta.err !== undefined
        ? "failed"
        : "success",
    error: meta?.err ?? null,
    slot: tx.slot,
    blockTime: tx.blockTime ?? null,
    blockTimeUtc: formatBlockTime(tx.blockTime),
    feeLamports: fee,
    feeSol: fee === null ? null : lamportsToSol(fee),
    computeUnitsConsumed,
    programs: collectPrograms(tx),
    solBalanceChanges: solChanges(tx),
    tokenBalanceChanges: tokenChanges(tx),
    logMessages: meta?.logMessages ?? [],
  };
}

/**
 * Run an RPC call, re-labeling response-validation failures as malformed
 * responses: the RPC answered, its payload just did not match the
 * expected shape (or was not JSON at all). web3.js surfaces these three
 * ways: a bare superstruct `StructError` (getParsedTransaction), the
 * same error wrapped in a plain Error with "StructError:" in the
 * message (getAccountInfo), and a JSON-parse `SyntaxError`, bare or
 * likewise wrapped, for a 200 response with a non-JSON body.
 */
async function rpcCall<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (error) {
    if (error instanceof Error) {
      const malformed =
        error.name === "StructError" ||
        /\bStructError:/.test(error.message) ||
        (error.name === "SyntaxError" && /JSON/.test(error.message)) ||
        /\bSyntaxError:.*is not valid JSON/.test(error.message);
      if (malformed) {
        throw new MalformedRpcResponseError(error.message);
      }
    }
    throw error;
  }
}

export async function fetchTransactionSummary(
  connection: Connection,
  signature: string,
): Promise<TxSummary | null> {
  const tx = await rpcCall(() =>
    connection.getParsedTransaction(signature, {
      // Version 1 transactions are live on mainnet; older clients that only
      // request version 0 get an RPC error for them.
      maxSupportedTransactionVersion: 1,
      commitment: "confirmed",
    }),
  );
  if (!tx) return null;
  return summarizeTransaction(signature, tx);
}

const U64_MAX = "18446744073709551615";

/**
 * Normalize a rentEpoch for display. Rent-exempt accounts report
 * u64::MAX; as a JSON number that parses to exactly 2^64 (the nearest
 * double), and that one value is reported as the exact sentinel
 * string. Any other number beyond Number.MAX_SAFE_INTEGER has
 * already lost precision when parsed (9007199254740993 arrives as
 * ...992), so printing it — as a number or dressed up as a decimal
 * string — would present an inexact value as exact; it is malformed
 * data instead, like every other out-of-range numeric field. A
 * bigint input is exact by construction and is reported exactly.
 *
 * The exported function validates its input the same way the RPC
 * path does (assertNonNegativeInteger with the 2^64 ceiling): a
 * negative or fractional number, a negative bigint, or a bigint
 * above u64::MAX is malformed data and throws, rather than being
 * passed through as if it were a real epoch. null/undefined and a
 * non-finite number mean "unavailable" and return null.
 */
export function formatRentEpoch(
  rentEpoch: number | bigint | null | undefined,
): number | string | null {
  if (rentEpoch === null || rentEpoch === undefined) return null;
  if (typeof rentEpoch === "bigint") {
    if (rentEpoch < 0n || rentEpoch > 2n ** 64n - 1n) {
      throw new MalformedRpcResponseError(
        `rentEpoch ${truncateForDisplay(rentEpoch.toString())} is not ` +
          "an integer in the range 0..18446744073709551615",
      );
    }
    if (rentEpoch === 2n ** 64n - 1n) return U64_MAX;
    return rentEpoch > BigInt(Number.MAX_SAFE_INTEGER)
      ? rentEpoch.toString()
      : Number(rentEpoch);
  }
  if (typeof rentEpoch !== "number") {
    throw new MalformedRpcResponseError(
      `rentEpoch ${truncateForDisplay(JSON.stringify(rentEpoch) ?? String(rentEpoch))} is not a number`,
    );
  }
  if (!Number.isFinite(rentEpoch)) return null;
  if (!Number.isInteger(rentEpoch) || rentEpoch < 0) {
    throw new MalformedRpcResponseError(
      `rentEpoch ${truncateForDisplay(String(rentEpoch))} is not a ` +
        "non-negative integer",
    );
  }
  if (rentEpoch === 2 ** 64) return U64_MAX;
  if (rentEpoch > Number.MAX_SAFE_INTEGER) {
    throw new MalformedRpcResponseError(
      `rentEpoch ${truncateForDisplay(String(rentEpoch))} exceeds ` +
        "Number.MAX_SAFE_INTEGER and is not the u64::MAX rent-exempt " +
        "sentinel; the exact value cannot be recovered from a JSON number",
    );
  }
  // Normalize -0, which the integer/sign checks above admit.
  return rentEpoch === 0 ? 0 : rentEpoch;
}

export async function fetchAccountSummary(
  connection: Connection,
  address: string,
): Promise<AccountSummary> {
  const info = await rpcCall(() =>
    connection.getAccountInfo(new PublicKey(address), "confirmed"),
  );
  if (!info) {
    return {
      address,
      exists: false,
      owner: null,
      ownerName: null,
      lamports: 0,
      sol: "0",
      executable: false,
      dataLength: 0,
      rentEpoch: null,
    };
  }
  // web3.js only checks these are numbers; a float/negative lamports or
  // rentEpoch is malformed data, not a balance to print.
  assertNonNegativeInteger(info.lamports, "lamports");
  if (info.rentEpoch !== undefined && info.rentEpoch !== null) {
    // Ceiling 2^64 admits the parsed u64::MAX sentinel; formatRentEpoch
    // below rejects every other value beyond MAX_SAFE_INTEGER as
    // inexact rather than printing it.
    assertNonNegativeInteger(info.rentEpoch, "rentEpoch", 2 ** 64);
  }
  if (typeof info.executable !== "boolean") {
    throw new MalformedRpcResponseError(
      `executable ${truncateForDisplay(JSON.stringify(info.executable) ?? String(info.executable))} is not a boolean`,
    );
  }
  const owner = info.owner.toBase58();
  return {
    address,
    exists: true,
    owner,
    ownerName: knownProgramName(owner) ?? null,
    lamports: info.lamports,
    sol: lamportsToSol(info.lamports),
    executable: info.executable,
    dataLength: info.data.length,
    rentEpoch: formatRentEpoch(info.rentEpoch),
  };
}
