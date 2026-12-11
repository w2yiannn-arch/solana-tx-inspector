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

export function createConnection(rpcUrl: string): Connection {
  return new Connection(rpcUrl, {
    commitment: "confirmed",
    // web3.js types `fetch` after node-fetch; the runtime global fetch
    // accepts the same (url, init) JSON-RPC POSTs web3.js issues.
    fetch: fetchWithTimeout as unknown as FetchFn,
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
    const preLamports = pre[i] ?? 0;
    const postLamports = post[i] ?? 0;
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
    const preAmount = pre?.uiTokenAmount.amount ?? null;
    const postAmount = post?.uiTokenAmount.amount ?? null;
    // Skip zero changes, as with SOL: equal amounts, and an account that
    // appears/disappears holding exactly zero (missing side counts as 0).
    if (BigInt(preAmount ?? "0") === BigInt(postAmount ?? "0")) continue;
    changes.push({
      account: keys[index]?.pubkey.toBase58() ?? `account #${index}`,
      mint: ref.mint,
      owner: ref.owner ?? null,
      preAmount,
      postAmount,
      preUiAmount: pre?.uiTokenAmount.uiAmountString ?? null,
      postUiAmount: post?.uiTokenAmount.uiAmountString ?? null,
      decimals: ref.uiTokenAmount.decimals,
    });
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

export async function fetchTransactionSummary(
  connection: Connection,
  signature: string,
): Promise<TxSummary | null> {
  const tx = await connection.getParsedTransaction(signature, {
    // Version 1 transactions are live on mainnet; older clients that only
    // request version 0 get an RPC error for them.
    maxSupportedTransactionVersion: 1,
    commitment: "confirmed",
  });
  if (!tx) return null;
  return summarizeTransaction(signature, tx);
}

export async function fetchAccountSummary(
  connection: Connection,
  address: string,
): Promise<AccountSummary> {
  const info = await connection.getAccountInfo(new PublicKey(address), "confirmed");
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
    // Rent-exempt accounts report rentEpoch = u64::MAX, which exceeds
    // Number.MAX_SAFE_INTEGER; surface the exact sentinel instead of the
    // imprecise float web3.js hands back.
    rentEpoch:
      info.rentEpoch === undefined || info.rentEpoch === null
        ? null
        : info.rentEpoch > Number.MAX_SAFE_INTEGER
          ? "18446744073709551615"
          : info.rentEpoch,
  };
}
