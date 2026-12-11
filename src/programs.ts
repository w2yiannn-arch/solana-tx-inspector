/**
 * Well-known Solana program IDs mapped to human-readable names.
 * IDs are the canonical mainnet addresses published by Solana / SPL.
 */
export const KNOWN_PROGRAMS: Readonly<Record<string, string>> = {
  "11111111111111111111111111111111": "System Program",
  TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA: "SPL Token Program",
  TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb: "Token-2022 Program",
  ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL:
    "Associated Token Account Program",
  ComputeBudget111111111111111111111111111111: "Compute Budget Program",
  MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr: "Memo Program",
  Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo: "Memo Program (v1)",
  Stake11111111111111111111111111111111111111: "Stake Program",
  Vote111111111111111111111111111111111111111: "Vote Program",
  Config1111111111111111111111111111111111111: "Config Program",
  // The BPF loaders: v1 and v2 are legacy, non-upgradeable loaders; only
  // BPFLoaderUpgradeab1e supports upgrading deployed programs.
  BPFLoader1111111111111111111111111111111111: "BPF Loader v1 (legacy)",
  BPFLoader2111111111111111111111111111111111: "BPF Loader v2 (legacy)",
  BPFLoaderUpgradeab1e11111111111111111111111: "BPF Loader (Upgradeable)",
  // Owner of the sysvar accounts (e.g. SysvarRent111..., SysvarC1ock111...),
  // verified on mainnet; the sysvar accounts themselves are not programs.
  Sysvar1111111111111111111111111111111111111: "Sysvar Program",
  // Owner of the native programs (loaders, System, Stake, ...), verified
  // on mainnet as the owner of both BPF loader accounts.
  NativeLoader1111111111111111111111111111111: "Native Loader",
  AddressLookupTab1e1111111111111111111111111: "Address Lookup Table Program",
  Ed25519SigVerify111111111111111111111111111: "Ed25519 Signature Verification",
  KeccakSecp256k11111111111111111111111111111: "Secp256k1 Signature Verification",
  JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4: "Jupiter Aggregator v6",
  whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc: "Orca Whirlpools",
  CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK: "Raydium CLMM",
  "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8": "Raydium AMM v4",
  LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo: "Meteora DLMM",
};

/** Return the known name for a program ID, or undefined if unknown. */
export function knownProgramName(programId: string): string | undefined {
  return KNOWN_PROGRAMS[programId];
}

/** Format a program ID as `Name (id)` when known, otherwise just the ID. */
export function describeProgram(programId: string): string {
  const name = knownProgramName(programId);
  return name ? `${name} (${programId})` : programId;
}
