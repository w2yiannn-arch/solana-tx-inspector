import { PublicKey } from "@solana/web3.js";

export const LAMPORTS_PER_SOL = 1_000_000_000;

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** Decode a base58 string to bytes, or return null if it is not valid base58. */
export function decodeBase58(value: string): Uint8Array | null {
  if (value.length === 0) return null;
  const bytes: number[] = [0];
  for (const char of value) {
    const index = BASE58_ALPHABET.indexOf(char);
    if (index === -1) return null;
    let carry = index;
    for (let i = 0; i < bytes.length; i++) {
      carry += bytes[i] * 58;
      bytes[i] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  // Leading '1' characters encode leading zero bytes.
  let leadingZeros = 0;
  while (leadingZeros < value.length && value[leadingZeros] === "1") {
    leadingZeros++;
  }
  const body =
    bytes.length === 1 && bytes[0] === 0 ? [] : bytes.reverse();
  return new Uint8Array([...new Array(leadingZeros).fill(0), ...body]);
}

/**
 * Validate a transaction signature: base58 that decodes to exactly 64 bytes.
 * Returns an error message, or null when valid.
 */
export function validateSignature(signature: string): string | null {
  const decoded = decodeBase58(signature);
  if (!decoded) {
    return `"${signature}" is not valid base58. A transaction signature is a base58 string (typically 87-88 characters).`;
  }
  if (decoded.length !== 64) {
    return `"${signature}" decodes to ${decoded.length} bytes; a transaction signature must decode to 64 bytes.`;
  }
  return null;
}

/**
 * Validate an account address: base58 that decodes to a 32-byte public key.
 * Returns an error message, or null when valid.
 */
export function validateAddress(address: string): string | null {
  const decoded = decodeBase58(address);
  if (!decoded) {
    return `"${address}" is not valid base58. An account address is a base58 public key (typically 32-44 characters).`;
  }
  if (decoded.length !== 32) {
    return `"${address}" decodes to ${decoded.length} bytes; an account address must decode to 32 bytes.`;
  }
  try {
    // Extra guard: web3.js must accept it as a public key.
    new PublicKey(address);
  } catch {
    return `"${address}" is not a valid Solana public key.`;
  }
  return null;
}

/** Convert lamports to a SOL amount string without losing precision. */
export function lamportsToSol(lamports: number): string {
  const sign = lamports < 0 ? "-" : "";
  const abs = Math.abs(Math.trunc(lamports));
  const whole = Math.floor(abs / LAMPORTS_PER_SOL);
  const fraction = abs % LAMPORTS_PER_SOL;
  if (fraction === 0) return `${sign}${whole}`;
  const fractionStr = fraction
    .toString()
    .padStart(9, "0")
    .replace(/0+$/, "");
  return `${sign}${whole}.${fractionStr}`;
}

/** Format lamports as `1,234 lamports (0.000001234 SOL)`. */
export function formatLamports(lamports: number): string {
  return `${lamports.toLocaleString("en-US")} lamports (${lamportsToSol(lamports)} SOL)`;
}

/** Format a signed lamport delta, e.g. `+5,000 lamports (+0.000005 SOL)`. */
export function formatDelta(lamports: number): string {
  if (lamports === 0) return "0 lamports (0 SOL)";
  const sign = lamports > 0 ? "+" : "-";
  const abs = Math.abs(lamports);
  return `${sign}${abs.toLocaleString("en-US")} lamports (${sign}${lamportsToSol(abs)} SOL)`;
}

/** Format a Unix block time (seconds) as an ISO-8601 UTC string. */
export function formatBlockTime(blockTime: number | null | undefined): string {
  if (blockTime === null || blockTime === undefined) return "unavailable";
  return new Date(blockTime * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC");
}

/**
 * Truncate program log lines for display, keeping the head and tail so both
 * the entry point and the final result stay visible.
 */
export function truncateLogs(
  logs: readonly string[],
  maxLines = 40,
): { lines: string[]; omitted: number } {
  if (logs.length <= maxLines) return { lines: [...logs], omitted: 0 };
  const head = Math.ceil(maxLines / 2);
  const tail = Math.floor(maxLines / 2);
  return {
    lines: [...logs.slice(0, head), ...logs.slice(logs.length - tail)],
    omitted: logs.length - maxLines,
  };
}
