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

/**
 * Convert lamports to a SOL amount string using integer arithmetic, so no
 * floating-point artifacts appear (e.g. 0.000005, never 5.0000000001e-6).
 * Exact for safe-integer inputs; a lamport value beyond
 * Number.MAX_SAFE_INTEGER (2^53 - 1) has already lost precision by the time
 * it exists as a JavaScript number, and this conversion cannot recover it.
 */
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

/**
 * Format a Unix block time (seconds) as `YYYY-MM-DD HH:mm:ss UTC`.
 * Fractional seconds, when present, are kept (trailing zeros trimmed)
 * before the UTC suffix: `1970-01-01 00:00:01.5 UTC`.
 */
export function formatBlockTime(blockTime: number | null | undefined): string {
  if (blockTime === null || blockTime === undefined) return "unavailable";
  // A malformed RPC value (NaN, or beyond the representable Date range)
  // is reported as unavailable instead of throwing a RangeError.
  if (!Number.isFinite(blockTime)) return "unavailable";
  const parsedDate = new Date(blockTime * 1000);
  if (Number.isNaN(parsedDate.getTime())) return "unavailable";
  const iso = parsedDate.toISOString(); // ...T...(.sss)Z
  const [date, time] = iso.replace("Z", "").split("T");
  const [clock, fraction = ""] = time.split(".");
  const trimmed = fraction.replace(/0+$/, "");
  return `${date} ${clock}${trimmed ? `.${trimmed}` : ""} UTC`;
}

/**
 * Redact an RPC URL for display in errors: provider API keys commonly ride
 * in the query string, the userinfo, or the path itself (e.g.
 * `https://host/v2/<key>`), and none of those belong in terminal output,
 * logs, or bug reports. Only scheme, host, and port are kept, so the
 * endpoint stays identifiable without exposing any credential material.
 * Unparseable values are reduced the same way (scheme + host when they can
 * be recognized); a value with no recognizable host at all — which may be
 * a bare API key pasted by mistake — is never echoed back.
 */
export function redactRpcUrl(url: string): string {
  try {
    const parsed = new URL(url);
    return `${parsed.protocol}//${parsed.host}/`;
  } catch {
    const schemeAndAuthority = url.match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]+)/i);
    if (schemeAndAuthority) {
      // Drop any userinfo (everything up to the last "@") as well.
      const host = schemeAndAuthority[2].split("@").pop();
      return `${schemeAndAuthority[1]}://${host}/`;
    }
    // No scheme: only echo the first segment when it actually looks like
    // a host (dotted name or localhost, optional port). Anything else
    // could be a bare credential token and must not be printed.
    const firstSegment = url.split(/[/?#]/, 1)[0];
    if (/^(localhost|[a-z0-9-]+(\.[a-z0-9-]+)+)(:\d+)?$/i.test(firstSegment)) {
      return firstSegment;
    }
    return "<redacted>";
  }
}

/**
 * Credential-bearing components of an RPC URL: userinfo username and
 * password (plus their base64 forms — `user:pass` together and each
 * part on its own), the last non-empty path segment (where provider
 * keys ride, e.g. `/v2/<key>`), any other key-length path segment,
 * matrix-parameter names and values (`;key=<secret>`), query/fragment
 * parameter names and values — including a bare token with no `=` at
 * all (`?<secret>`) or a token riding as the parameter name
 * (`?<secret>=`) — and the fragment itself. Components shorter than 4
 * characters are skipped so scrubbing them cannot mangle ordinary
 * words in an error message; real provider keys are far longer.
 *
 * Each component becomes a regex pattern rather than a list of
 * enumerated re-encodings. `URLSearchParams` alone is not enough here:
 * it decodes `abc%2Bdef` to `abc+def`, so the raw form an RPC echoes
 * back would never be registered. The pattern therefore covers the
 * raw percent-encoded text as it appears in the URL and, per decoded
 * character, every form an error might echo it in: literal, or
 * percent-encoded UTF-8 bytes (space also as `+`). Percent-hex case
 * is insignificant and may flip per escape independently — an echo of
 * `abc%2bdef%2F123456` mixes cases within one credential — so each
 * hex digit matches either case. Building the pattern character by
 * character also means a long secret's tail is covered however it is
 * re-encoded; enumerating whole-string variants would need a cap,
 * and everything past the cap would leak in re-encoded form.
 */
const MIN_CREDENTIAL_COMPONENT = 4;

interface CredentialPattern {
  regex: RegExp;
  /** Approximate matched length, longest first when scrubbing. */
  length: number;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Regex fragment for one percent-escape, hex digits in either case. */
function percentEscapePattern(byte: number): string {
  const hex = byte.toString(16).padStart(2, "0");
  const digit = (d: string) =>
    /[a-f]/.test(d) ? `[${d}${d.toUpperCase()}]` : d;
  return `%${digit(hex[0])}${digit(hex[1])}`;
}

/**
 * Regex fragment matching `char` percent-encoded as UTF-8 bytes
 * (`é` -> `%[cC]3%[aA]9`), or null for a lone surrogate, which has no
 * UTF-8 encoding.
 */
function percentEncodedPattern(char: string): string | null {
  const code = char.codePointAt(0) ?? 0;
  if (code >= 0xd800 && code <= 0xdfff) return null;
  return [...Buffer.from(char, "utf8")]
    .map((byte) => percentEscapePattern(byte))
    .join("");
}

/** Regex fragment matching one decoded character in any echoed form. */
function decodedCharPattern(char: string): string {
  const alternatives: string[] = [];
  const percentEncoded = percentEncodedPattern(char);
  // Longest first, so `%25` is consumed whole instead of as a literal
  // `%` followed by `25`.
  if (percentEncoded) alternatives.push(percentEncoded);
  if (char === " ") alternatives.push("\\+");
  alternatives.push(escapeRegExp(char));
  const unique = [...new Set(alternatives)];
  return unique.length === 1 ? unique[0] : `(?:${unique.join("|")})`;
}

function credentialPatterns(url: string): CredentialPattern[] {
  const patterns = new Map<string, CredentialPattern>();
  const addPattern = (source: string, length: number) => {
    if (!patterns.has(source)) {
      patterns.set(source, { regex: new RegExp(source, "g"), length });
    }
  };
  const registerLiteral = (candidate: string) => {
    if (candidate.length >= MIN_CREDENTIAL_COMPONENT) {
      addPattern(escapeRegExp(candidate), candidate.length);
    }
  };
  // Base64 forms: standard and URL-safe alphabets, with or without
  // padding. An RPC echoing an Authorization header — or just the
  // encoded username or password on its own — must not leak either.
  const registerBase64 = (text: string) => {
    if (!text) return;
    const base64 = Buffer.from(text, "utf8").toString("base64");
    const urlSafe = base64.replace(/\+/g, "-").replace(/\//g, "_");
    for (const variant of [
      base64,
      base64.replace(/=+$/, ""),
      urlSafe,
      urlSafe.replace(/=+$/, ""),
    ]) {
      registerLiteral(variant);
    }
  };
  const add = (value: string | null | undefined) => {
    if (!value) return;
    if (value.length >= MIN_CREDENTIAL_COMPONENT) {
      // Raw form as written, with percent-hex case free per escape.
      let raw = "";
      for (let i = 0; i < value.length; ) {
        const escape = value.slice(i, i + 3);
        if (/^%[0-9A-Fa-f]{2}$/.test(escape)) {
          raw += percentEscapePattern(parseInt(escape.slice(1), 16));
          i += 3;
        } else {
          raw += escapeRegExp(value[i]);
          i += 1;
        }
      }
      addPattern(raw, value.length);
    }
    // Canonical decoded form: `+` is a space in form encoding, and
    // percent-escapes decode. Either step may fail on malformed
    // input; the raw form above is still registered.
    let decoded: string;
    try {
      decoded = decodeURIComponent(value.replace(/\+/g, " "));
    } catch {
      return;
    }
    if (decoded.length >= MIN_CREDENTIAL_COMPONENT) {
      addPattern(
        [...decoded].map(decodedCharPattern).join(""),
        decoded.length,
      );
    } else {
      // Too short to scrub literally without mangling ordinary text,
      // but its percent-encoded form is specific enough to scrub.
      const parts = [...decoded].map((char) =>
        char === " "
          ? "(?:%20|\\+)"
          : percentEncodedPattern(char),
      );
      if (parts.every((part) => part !== null)) {
        const percentLength = [...decoded].reduce(
          (total, char) => total + Buffer.byteLength(char, "utf8") * 3,
          0,
        );
        if (percentLength >= MIN_CREDENTIAL_COMPONENT) {
          addPattern(parts.join(""), percentLength);
        }
      }
    }
  };
  const addKeyValues = (text: string) => {
    // `k=v&k2=v2` (query/fragment): register each raw name and value as
    // written, not the searchParams-decoded form. The name matters
    // because a key can ride there (`?<secret>=`), and a pair with no
    // `=` at all is a bare token (`?<secret>`) — registering only
    // values let both echo back unscrubbed.
    for (const pair of text.split(/[&;]/)) {
      const eq = pair.indexOf("=");
      if (eq !== -1) {
        add(pair.slice(0, eq));
        add(pair.slice(eq + 1));
      } else {
        add(pair);
      }
    }
  };

  try {
    const parsed = new URL(url);
    add(parsed.username);
    add(parsed.password);
    if (parsed.username || parsed.password) {
      const decode = (value: string) => {
        try {
          return decodeURIComponent(value);
        } catch {
          return value;
        }
      };
      const username = decode(parsed.username);
      const password = decode(parsed.password);
      const credentials = `${username}:${password}`;
      add(credentials);
      // The Authorization: Basic form, and the username and password
      // base64-encoded separately: an echo of either part alone
      // (a proxy error quoting just the encoded password) leaks it.
      registerBase64(credentials);
      registerBase64(username);
      registerBase64(password);
      // The percent-encoded spellings, when they differ, are what a
      // caller that base64-encodes the URL text verbatim would send.
      if (parsed.username !== username) registerBase64(parsed.username);
      if (parsed.password !== password) registerBase64(parsed.password);
      const rawCredentials = `${parsed.username}:${parsed.password}`;
      if (rawCredentials !== credentials) registerBase64(rawCredentials);
    }
    const segments = parsed.pathname.split("/").filter((s) => s.length > 0);
    segments.forEach((segment, i) => {
      // Matrix parameters (`/v2;key=<secret>/...`): the value after `=`
      // is a credential wherever the segment sits.
      const [head, ...matrix] = segment.split(";");
      for (const param of matrix) {
        const eq = param.indexOf("=");
        if (eq !== -1) {
          add(param.slice(0, eq));
          add(param.slice(eq + 1));
        } else add(param);
      }
      // Last segment always; earlier segments only when key-length, so
      // generic prefixes like "v2" or "solana" are not scrubbed.
      if (i === segments.length - 1 || segment.length >= 16) {
        add(segment);
        if (head !== segment) add(head);
      }
    });
    if (parsed.search.length > 1) addKeyValues(parsed.search.slice(1));
    if (parsed.hash.length > 1) {
      add(parsed.hash.slice(1));
      addKeyValues(parsed.hash.slice(1));
    }
  } catch {
    // Unparseable value: scrub every delimiter-separated segment except a
    // leading host-like segment or scheme word. A bare token is its own
    // component, so it is scrubbed wherever it appears.
    const segments = url.split(/[/?#&=:@;]+/).filter((s) => s.length > 0);
    segments.forEach((segment, i) => {
      const isScheme = /^[a-z][a-z0-9+.-]*$/i.test(segment) && url.includes("://");
      const isHost =
        i === 0 && /^(localhost|[a-z0-9-]+(\.[a-z0-9-]+)+)$/i.test(segment);
      if (!isScheme && !isHost) add(segment);
    });
  }
  // Longest first, so a component that contains another is replaced whole.
  return [...patterns.values()].sort(
    (a, b) => b.length - a.length || b.regex.source.length - a.regex.source.length,
  );
}

/**
 * Replace every occurrence of `url` inside `text` with the redacted form,
 * and scrub its credential components as bare substrings too: an RPC or
 * fetch error may echo just the API key or userinfo ("invalid api key
 * <key>") without the rest of the URL.
 */
export function redactRpcUrlInText(text: string, url: string): string {
  let result = text.split(url).join(redactRpcUrl(url));
  try {
    const parsed = new URL(url);
    if (parsed.pathname.length > 1) {
      result = result.split(parsed.pathname).join("/");
    }
    if (parsed.search.length > 1) result = result.split(parsed.search).join("");
  } catch {
    // url itself was unparseable; the component scrub below still applies.
  }
  for (const pattern of credentialPatterns(url)) {
    result = result.replace(pattern.regex, "<redacted>");
  }
  return result;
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
