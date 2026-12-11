import {
  Connection,
  PublicKey,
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
  preUiAmount: number | null;
  postUiAmount: number | null;
  decimals: number;
}

export interface TxSummary {
  signature: string;
  status: "success" | "failed";
  error: unknown;
  slot: number;
  blockTime: number | null;
  blockTimeUtc: string;
  feeLamports: number;
  feeSol: string;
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

export function createConnection(rpcUrl: string): Connection {
  return new Connection(rpcUrl, "confirmed");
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
    if (preAmount === postAmount) continue;
    changes.push({
      account: keys[index]?.pubkey.toBase58() ?? `account #${index}`,
      mint: ref.mint,
      owner: ref.owner ?? null,
      preAmount,
      postAmount,
      preUiAmount: pre?.uiTokenAmount.uiAmount ?? null,
      postUiAmount: post?.uiTokenAmount.uiAmount ?? null,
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
  const fee = meta?.fee ?? 0;
  return {
    signature,
    status: meta?.err ? "failed" : "success",
    error: meta?.err ?? null,
    slot: tx.slot,
    blockTime: tx.blockTime ?? null,
    blockTimeUtc: formatBlockTime(tx.blockTime),
    feeLamports: fee,
    feeSol: lamportsToSol(fee),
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
