import {
  Connection,
  PublicKey,
  type FetchFn,
  type ParsedTransactionWithMeta,
  type TokenBalance,
} from "@solana/web3.js";
import { formatBlockTime, lamportsToSol } from "./format";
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
  owner: string | null;
  preAmount: string | null;
  postAmount: string | null;
  /**
   * Exact UI amounts as decimal strings (the RPC `uiAmountString`), never
   * the float `uiAmount`: 1 raw unit at 9 decimals is "0.000000001", not
   * 1e-9, and large balances keep every digit.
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
    // web3.js types `fetch` after node-fetch; the runtime global fetch
    // accepts the same (url, init) JSON-RPC POSTs web3.js issues.
    fetch: fetchWithTimeout as unknown as FetchFn,
    ...(httpHeaders ? { httpHeaders } : {}),
  });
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
  for (const inner of tx.meta?.innerInstructions ?? []) {
    for (const ix of inner.instructions) {
      add(ix.programId.toBase58(), "inner");
    }
  }
  return calls;
}

function solChanges(tx: ParsedTransactionWithMeta): SolBalanceChange[] {
  const keys = tx.transaction.message.accountKeys;
  const pre = tx.meta?.preBalances ?? [];
  const post = tx.meta?.postBalances ?? [];
  const changes: SolBalanceChange[] = [];
  for (let i = 0; i < keys.length; i++) {
    // A balances array shorter than accountKeys is malformed RPC data;
    // skip the account instead of fabricating a zero balance for it.
    if (pre[i] === undefined || post[i] === undefined) continue;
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
function parseRawAmount(amount: string): bigint {
  if (!/^\d+$/.test(amount)) {
    const shown = amount.length > 64 ? `${amount.slice(0, 64)}…` : amount;
    throw new MalformedRpcResponseError(
      `token amount "${shown}" is not a non-negative integer string`,
    );
  }
  return BigInt(amount);
}

function tokenChanges(tx: ParsedTransactionWithMeta): TokenBalanceChange[] {
  const keys = tx.transaction.message.accountKeys;
  const byIndex = new Map<number, { pre?: TokenBalance; post?: TokenBalance }>();
  for (const b of tx.meta?.preTokenBalances ?? []) {
    byIndex.set(b.accountIndex, { ...byIndex.get(b.accountIndex), pre: b });
  }
  for (const b of tx.meta?.postTokenBalances ?? []) {
    byIndex.set(b.accountIndex, { ...byIndex.get(b.accountIndex), post: b });
  }

  const changes: TokenBalanceChange[] = [];
  for (const [index, { pre, post }] of [...byIndex.entries()].sort(
    (a, b) => a[0] - b[0],
  )) {
    const ref = post ?? pre;
    if (!ref) continue;
    const account = keys[index]?.pubkey.toBase58() ?? `account #${index}`;
    const entry = (
      side: TokenBalance,
      amounts: { preAmount: string | null; postAmount: string | null },
    ): TokenBalanceChange => ({
      account,
      mint: side.mint,
      owner: side.owner ?? null,
      preAmount: amounts.preAmount,
      postAmount: amounts.postAmount,
      preUiAmount:
        amounts.preAmount === null
          ? null
          : (pre?.uiTokenAmount.uiAmountString ?? null),
      postUiAmount:
        amounts.postAmount === null
          ? null
          : (post?.uiTokenAmount.uiAmountString ?? null),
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
        entry(pre, { preAmount: pre.uiTokenAmount.amount, postAmount: null }),
        entry(post, { preAmount: null, postAmount: post.uiTokenAmount.amount }),
      );
      continue;
    }

    const preAmount = pre?.uiTokenAmount.amount ?? null;
    const postAmount = post?.uiTokenAmount.amount ?? null;
    // Skip zero changes, as with SOL: equal amounts, and an account that
    // appears/disappears holding exactly zero (missing side counts as 0).
    if (parseRawAmount(preAmount ?? "0") === parseRawAmount(postAmount ?? "0")) {
      continue;
    }
    changes.push(entry(ref, { preAmount, postAmount }));
  }
  return changes;
}

/** Build a plain-object summary from a parsed transaction response. */
export function summarizeTransaction(
  signature: string,
  tx: ParsedTransactionWithMeta,
): TxSummary {
  const meta = tx.meta;
  const fee = meta?.fee ?? null;
  return {
    signature,
    status: !meta ? "unknown" : meta.err ? "failed" : "success",
    error: meta?.err ?? null,
    slot: tx.slot,
    blockTime: tx.blockTime ?? null,
    blockTimeUtc: formatBlockTime(tx.blockTime),
    feeLamports: fee,
    feeSol: fee === null ? null : lamportsToSol(fee),
    computeUnitsConsumed: meta?.computeUnitsConsumed ?? null,
    programs: collectPrograms(tx),
    solBalanceChanges: solChanges(tx),
    tokenBalanceChanges: tokenChanges(tx),
    logMessages: meta?.logMessages ?? [],
  };
}

/**
 * Run an RPC call, re-labeling web3.js response-validation failures
 * (superstruct `StructError`) as malformed responses: the RPC answered,
 * its payload just did not match the expected shape.
 */
async function rpcCall<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (error) {
    if (error instanceof Error && error.name === "StructError") {
      throw new MalformedRpcResponseError(error.message);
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
 * double), and any true value within 1024 of 2^64 rounds to the same
 * double, so that range is reported as the exact sentinel string. Other
 * values beyond Number.MAX_SAFE_INTEGER are reported as decimal strings
 * of the number received — never dressed up as the sentinel.
 */
export function formatRentEpoch(
  rentEpoch: number | bigint | null | undefined,
): number | string | null {
  if (rentEpoch === null || rentEpoch === undefined) return null;
  if (typeof rentEpoch === "bigint") {
    if (rentEpoch === 2n ** 64n - 1n) return U64_MAX;
    return rentEpoch > BigInt(Number.MAX_SAFE_INTEGER)
      ? rentEpoch.toString()
      : Number(rentEpoch);
  }
  if (!Number.isFinite(rentEpoch)) return null;
  if (rentEpoch >= 2 ** 64 - 1024) return U64_MAX;
  if (rentEpoch > Number.MAX_SAFE_INTEGER) {
    return String(Math.trunc(rentEpoch));
  }
  return rentEpoch;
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
