import { PublicKey } from "@solana/web3.js";

export const LAMPORTS_PER_SOL = 1_000_000_000;

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/**
 * Truncate a value for display in an error message, replacing control
 * characters so a hostile or pasted value cannot inject terminal escape
 * sequences or forge extra output lines. The full value is never echoed
 * when it is long: an error message is not a place to dump input back.
 */
export function truncateForDisplay(value: string, maxLength = 48): string {
  const cleaned = value.replace(/[\u0000-\u001f\u007f-\u009f]/g, "�");
  if (cleaned.length <= maxLength) return cleaned;
  return `${cleaned.slice(0, maxLength)}… (${cleaned.length} characters)`;
}

/**
 * Strip terminal escape sequences (ANSI CSI colors/cursor movement,
 * OSC hyperlinks and window titles, DCS/APC/PM/SOS strings) and other
 * control characters from text that came from an RPC response before
 * printing it. Program logs and error objects are attacker-influenced
 * (anyone can deploy a program that logs escape sequences), so they
 * must not be able to repaint the terminal, hide output, or turn text
 * into a clickable hyperlink. Tab is kept as a single space; newlines
 * inside a single log line are replaced so a log cannot forge extra
 * output lines.
 */
export function sanitizeTerminalText(text: string): string {
  return text
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, "")
    .replace(/\u001b\][^\u0007\u001b]*$/g, "")
    .replace(/\u001b[P^_X][\s\S]*?(?:\u001b\\|\u0007|$)/g, "")
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\u009b[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\u001b[@-Z\\-_]/g, "")
    .replace(/\u001b/g, "")
    .replace(/\t/g, " ")
    .replace(
      /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g,
      "�",
    );
}

/** Decode a base58 string to bytes, or return null if it is not valid base58. */
export function decodeBase58(value: string): Uint8Array | null {
  if (value.length === 0) return null;
  // The decode below is quadratic in the input length; cap it so a huge
  // pasted value cannot stall the CLI. Real signatures/addresses are
  // at most 88 characters.
  if (value.length > 4096) return null;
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
 * Returns an error message, or null when valid. Length is bounded before
 * decoding (64 bytes encode to at most 88 base58 characters), and the
 * echoed value is truncated.
 */
export function validateSignature(signature: string): string | null {
  if (signature.length > 88) {
    return `"${truncateForDisplay(signature, 12)}" is too long for a transaction signature (base58, typically 87-88 characters).`;
  }
  const decoded = decodeBase58(signature);
  if (!decoded) {
    return `"${truncateForDisplay(signature, 12)}" is not valid base58. A transaction signature is a base58 string (typically 87-88 characters).`;
  }
  if (decoded.length !== 64) {
    return `"${truncateForDisplay(signature, 12)}" decodes to ${decoded.length} bytes; a transaction signature must decode to 64 bytes.`;
  }
  return null;
}

/**
 * Validate an account address: base58 that decodes to a 32-byte public key.
 * Returns an error message, or null when valid. Length is bounded before
 * decoding (32 bytes encode to at most 44 base58 characters), and the
 * echoed value is truncated.
 */
export function validateAddress(address: string): string | null {
  if (address.length > 44) {
    return `"${truncateForDisplay(address, 12)}" is too long for an account address (base58 public key, typically 32-44 characters).`;
  }
  const decoded = decodeBase58(address);
  if (!decoded) {
    return `"${truncateForDisplay(address, 12)}" is not valid base58. An account address is a base58 public key (typically 32-44 characters).`;
  }
  if (decoded.length !== 32) {
    return `"${truncateForDisplay(address, 12)}" decodes to ${decoded.length} bytes; an account address must decode to 32 bytes.`;
  }
  try {
    // Extra guard: web3.js must accept it as a public key.
    new PublicKey(address);
  } catch {
    return `"${truncateForDisplay(address, 12)}" is not a valid Solana public key.`;
  }
  return null;
}

/**
 * Convert lamports to a SOL amount string using integer arithmetic, so no
 * floating-point artifacts appear (e.g. 0.000005, never 5.0000000001e-6).
 * Exact for safe-integer inputs; a lamport value beyond
 * Number.MAX_SAFE_INTEGER (2^53 - 1) has already lost precision by the time
 * it exists as a JavaScript number, and this conversion cannot recover it.
 * RPC summaries reject such values as malformed instead of printing them
 * as if they were exact (see rpc.ts).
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
 * Does a hostname label look like credential material rather than a
 * name? Some providers put a project/API key in the subdomain
 * (`https://<key>.rpc.example.com/`), so a long alphanumeric label
 * mixing letters and digits (or a UUID, or a very long label) is
 * treated as a credential: it is redacted from the displayed host and
 * registered with the sweeper below. Ordinary labels — `api`,
 * `mainnet-beta`, `solana`, `helius-rpc` — do not match and stay
 * visible so the endpoint remains identifiable. A short key-like
 * label below these thresholds cannot be told apart from a name and
 * is kept; that is a documented limitation.
 */
function looksLikeCredentialHostLabel(label: string): boolean {
  const lower = label.toLowerCase();
  if (lower.startsWith("xn--")) return false; // punycode name, not a key
  if (/^\d+$/.test(lower)) return false; // IP address part
  if (
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(lower)
  ) {
    return true; // UUID subdomain: a project id, i.e. credential material
  }
  const hasLetter = /[a-z]/.test(lower);
  const hasDigit = /\d/.test(lower);
  if (lower.length >= 12 && /^[a-z0-9]+$/.test(lower) && hasLetter && hasDigit) {
    return true;
  }
  if (lower.length >= 24 && /^[a-z0-9]+$/.test(lower) && hasLetter) {
    return true;
  }
  return false;
}

/** Replace credential-like labels in a dotted hostname with `<redacted>`. */
function redactHostname(hostname: string): string {
  return hostname
    .split(".")
    .map((label) =>
      looksLikeCredentialHostLabel(label) ? "<redacted>" : label,
    )
    .join(".");
}

/**
 * Redact an RPC URL for display in errors: provider API keys commonly ride
 * in the query string, the userinfo, the path itself (e.g.
 * `https://host/v2/<key>`), or a credential-like subdomain label, and
 * none of those belong in terminal output, logs, or bug reports. Only
 * scheme, host, and port are kept — with credential-like host labels
 * redacted — so the endpoint stays identifiable without exposing
 * credential material. Unparseable values are reduced the same way; an
 * authority that is a single non-host label (`apikey://SECRET`) or a
 * value with no recognizable host at all — which may be a bare API key
 * pasted by mistake — is never echoed back.
 */
export function redactRpcUrl(url: string): string {
  try {
    const parsed = new URL(url);
    if (!parsed.hostname) return `${parsed.protocol}//<redacted>/`;
    const host = parsed.hostname.includes(":")
      ? parsed.host // IPv6 literal: no labels to redact
      : redactHostname(parsed.hostname) +
        (parsed.port ? `:${parsed.port}` : "");
    return `${parsed.protocol}//${host}/`;
  } catch {
    const schemeAndAuthority = url.match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]+)/i);
    if (schemeAndAuthority) {
      // Drop any userinfo (everything up to the last "@") as well.
      const authority = schemeAndAuthority[2].split("@").pop() ?? "";
      const hostPort = authority.match(/^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/);
      if (!hostPort) return `${schemeAndAuthority[1]}://<redacted>/`;
      const [, host, port] = hostPort;
      const portSuffix = port ? `:${port}` : "";
      if (host.startsWith("[")) {
        return `${schemeAndAuthority[1]}://${host}${portSuffix}/`;
      }
      // A single label that is not localhost is not a host anyone can
      // resolve; it is far more likely a credential (`apikey://SECRET`).
      // Characters outside the hostname alphabet mean the same.
      if (
        !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(host) &&
        host.toLowerCase() !== "localhost"
      ) {
        return `${schemeAndAuthority[1]}://<redacted>${portSuffix}/`;
      }
      return `${schemeAndAuthority[1]}://${redactHostname(host)}${portSuffix}/`;
    }
    // No scheme: only echo the first segment when it actually looks like
    // a host (dotted name or localhost, optional port). Anything else
    // could be a bare credential token and must not be printed.
    const firstSegment = url.split(/[/?#]/, 1)[0];
    const hostPort = firstSegment.match(/^(.+?)(?::(\d+))?$/);
    if (
      hostPort &&
      /^(localhost|[a-z0-9-]+(\.[a-z0-9-]+)+)$/i.test(hostPort[1])
    ) {
      return (
        redactHostname(hostPort[1]) + (hostPort[2] ? `:${hostPort[2]}` : "")
      );
    }
    return "<redacted>";
  }
}

/**
 * Credential-bearing components of an RPC URL: userinfo username and
 * password (plus `user:pass`, `:pass`, and `user:`), every path segment
 * (provider keys ride in the last one, e.g. `/v2/<key>`, but a key in a
 * non-final segment is just as secret), matrix-parameter names and
 * values (`;key=<secret>`), query/fragment names and values — including
 * a bare token with no `=` (`?<secret>`) or a token riding as the
 * parameter name (`?<secret>=`) — credential-like host labels, and the
 * fragment itself. Components shorter than 4 characters are skipped so
 * scrubbing them cannot mangle ordinary words; real provider keys are
 * far longer.
 *
 * Registration is generic rather than a list of enumerated spellings:
 *
 * 1. Sub-components. Every component is split on structural delimiters
 *    (`= : / \ ? & ; , # . @ |` brackets, quotes, whitespace, `+`, and
 *    percent-encoded forms of those) in both its raw and decoded forms,
 *    and each piece is registered recursively. A secret hiding after an
 *    internal delimiter — path `api_key=SECRET`, fragment `#/key/SECRET`,
 *    query `?k=user:SECRET`, `?k=prefix/SECRET`, `?k=SECRET,OTHER`,
 *    `?a=1?key=SECRET`, `?api_key%3DSECRET`, `.SECRET`, `SECRET.json` —
 *    is therefore scrubbed bare, not only as part of the whole value.
 *    Well-known label words (`json`, `api_key`, `solana`, ...) arising
 *    as sub-components are not registered, so scrubbing cannot mangle
 *    ordinary vocabulary; the whole component still is.
 *
 * 2. Encodings through the same pipeline. The base64 forms (standard
 *    and URL-safe alphabets, padded and unpadded) and the hex form of
 *    every credential component — raw and decoded spellings — are
 *    registered as components themselves, so they inherit everything
 *    below: a percent-encoded base64 password, a form-decoded base64
 *    (`+` turned into a space), or a MIME-wrapped base64 with newlines
 *    every 76 characters is scrubbed just like the plain base64. This
 *    covers the `Authorization: Basic` form, username/password encoded
 *    separately, `:pass`, and a base64/hex key riding in the query or
 *    path.
 *
 * 3. Per-character echo forms. Each component becomes a regex built
 *    character by character, where every character matches in any form
 *    an error or log might echo it: literal (letters in either case, so
 *    a case-flipped echo is caught), percent-encoded UTF-8 bytes
 *    (percent-hex case free per escape), double percent-encoded,
 *    overlong UTF-8 percent-encoding, the legacy `%uXXXX` form, HTML
 *    numeric entities and common named entities, JSON `\uXXXX` and
 *    short escapes, fullwidth forms, and NFD decomposition; whole
 *    NFC/NFD/NFKC/NFKD normalizations of the component are registered
 *    too. A literal `+` and a space match each other and `%20`/`%2B`,
 *    because form encoding makes the two readings of a query value
 *    ambiguous and both must scrub. Building the pattern per character
 *    means a long secret's tail is covered however it is re-encoded;
 *    enumerating whole-string variants would need a cap, and everything
 *    past the cap would leak.
 *
 * Known limits (documented in the README): components under 4
 * characters, label-word sub-components, host labels below the
 * credential-like thresholds, triple-or-deeper re-encoding, and
 * transformations that are not encodings at all (reversal, ROT13,
 * encryption, a secret split across separate echoes).
 */
const MIN_CREDENTIAL_COMPONENT = 4;

/** Label words that must not be scrubbed when they arise as sub-components. */
const SUBCOMPONENT_STOPWORDS = new Set([
  "api", "apikey", "api_key", "api-key", "auth", "bearer", "com", "devnet",
  "example", "host", "htm", "html", "http", "https", "json", "key", "local",
  "localhost", "mainnet", "mainnet-beta", "net", "org", "password", "rpc",
  "solana", "testnet", "token", "txt", "user", "username", "www", "xml",
]);

/**
 * Structural delimiters a secret can hide behind inside a component,
 * including percent-encoded spellings (`%3D` for `=`, `%2F` for `/`,
 * `%2B` for `+`, ... — any `%XX` splits, since the piece after an
 * encoded character is a sub-component either way).
 */
const SUBCOMPONENT_DELIMITER =
  /(?:%[0-9A-Fa-f]{2}|[\s=:\/\\?&;,#\.@|<>[\]{}"`^()+*!~$'%])+/;

interface CredentialPattern {
  regex: RegExp;
  /** Approximate matched length, longest first when scrubbing. */
  length: number;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Regex fragment for one hex digit, matching either case for letters. */
function hexDigitPattern(digit: string): string {
  return /[a-f]/.test(digit) ? `[${digit}${digit.toUpperCase()}]` : digit;
}

/** Regex fragment for one percent-escape, hex digits in either case. */
function percentEscapePattern(byte: number): string {
  const hex = byte.toString(16).padStart(2, "0");
  return `%${hexDigitPattern(hex[0])}${hexDigitPattern(hex[1])}`;
}

/** Regex fragment for a fixed hex string, digits in either case. */
function hexStringPattern(hex: string): string {
  return [...hex].map(hexDigitPattern).join("");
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

/**
 * Regex fragment matching `char` double percent-encoded: the percent
 * sign of each escape is itself encoded (`+` -> `%252B`).
 */
function doublePercentEncodedPattern(char: string): string | null {
  const code = char.codePointAt(0) ?? 0;
  if (code >= 0xd800 && code <= 0xdfff) return null;
  return [...Buffer.from(char, "utf8")]
    .map((byte) => {
      const hex = byte.toString(16).padStart(2, "0");
      return `%25${hexDigitPattern(hex[0])}${hexDigitPattern(hex[1])}`;
    })
    .join("");
}

/**
 * Regex fragments matching `char` percent-encoded with overlong UTF-8
 * sequences (`/` as `%C0%AF` or `%E0%80%AF`), which lenient decoders
 * still turn back into the character.
 */
function overlongPercentPatterns(char: string): string[] {
  const code = char.codePointAt(0) ?? 0;
  if (code >= 0xd800 && code <= 0xdfff) return [];
  const properLength = Buffer.from(char, "utf8").length;
  const patterns: string[] = [];
  for (let length = properLength + 1; length <= 4; length++) {
    if (code >= 2 ** (length === 2 ? 11 : length === 3 ? 16 : 21)) continue;
    const bytes: number[] = [];
    let rest = code;
    for (let i = length - 1; i > 0; i--) {
      bytes[i] = 0x80 | (rest & 0x3f);
      rest >>= 6;
    }
    bytes[0] = (length === 2 ? 0xc0 : length === 3 ? 0xe0 : 0xf0) | rest;
    patterns.push(bytes.map(percentEscapePattern).join(""));
  }
  return patterns;
}

/** Common named HTML entities for ASCII punctuation. */
const HTML_NAMED_ENTITIES: Record<string, string> = {
  " ": "&nbsp;", "!": "&excl;", '"': "&quot;", "#": "&num;", "$": "&dollar;",
  "%": "&percnt;", "&": "&amp;", "'": "&apos;", "(": "&lpar;", ")": "&rpar;",
  "*": "&ast;", "+": "&plus;", ",": "&comma;", "-": "&hyphen;", ".": "&period;",
  "/": "&sol;", ":": "&colon;", ";": "&semi;", "<": "&lt;", "=": "&equals;",
  ">": "&gt;", "?": "&quest;", "@": "&commat;", "[": "&lsqb;", "\\": "&bsol;",
  "]": "&rsqb;", "^": "&Hat;", "_": "&lowbar;", "`": "&grave;", "{": "&lbrace;",
  "|": "&verbar;", "}": "&rbrace;", "~": "&tilde;",
};

/** JSON short escapes, as the literal two-character texts. */
const JSON_SHORT_ESCAPES: Record<string, string> = {
  '"': '\\"', "\\": "\\\\", "/": "\\/", "\b": "\\b", "\f": "\\f",
  "\n": "\\n", "\r": "\\r", "\t": "\\t",
};

/** Literal form of one character, letters matching either case. */
function literalCharPattern(char: string): string {
  const lower = char.toLowerCase();
  const upper = char.toUpperCase();
  if (
    [...char].length === 1 &&
    lower !== upper &&
    [...lower].length === 1 &&
    [...upper].length === 1
  ) {
    return `[${escapeRegExp(lower)}${escapeRegExp(upper)}]`;
  }
  return escapeRegExp(char);
}

/**
 * Regex fragment matching one character in any echoed form: literal
 * (either case), percent-encoded, double percent-encoded, overlong
 * UTF-8, `%uXXXX`, HTML entity, JSON escape, fullwidth, NFD
 * decomposition, and the `+`/space form-encoding pair.
 */
function decodedCharPattern(char: string): string {
  const alternatives: string[] = [];
  const code = char.codePointAt(0) ?? 0;
  const percentEncoded = percentEncodedPattern(char);
  // Longest/most specific first, so `%25` is consumed whole instead of
  // as a literal `%` followed by `25`.
  const doubleEncoded = doublePercentEncodedPattern(char);
  if (doubleEncoded) alternatives.push(doubleEncoded);
  alternatives.push(...overlongPercentPatterns(char));
  if (percentEncoded) alternatives.push(percentEncoded);
  // Legacy %uXXXX, per UTF-16 code unit.
  alternatives.push(
    [...char]
      .flatMap((part) => {
        const units: string[] = [];
        for (let i = 0; i < part.length; i++) {
          units.push(
            `%[uU]${hexStringPattern(part.charCodeAt(i).toString(16).padStart(4, "0"))}`,
          );
        }
        return units;
      })
      .join(""),
  );
  // HTML numeric entities (decimal and hex, leading zeros allowed)
  // and the common named entity when one exists.
  alternatives.push(`&#0*${code};`);
  alternatives.push(`&#[xX]0*${hexStringPattern(code.toString(16))};`);
  const named = HTML_NAMED_ENTITIES[char];
  if (named) alternatives.push(escapeRegExp(named));
  // JSON \uXXXX per UTF-16 code unit, plus short escapes.
  {
    const units: string[] = [];
    for (let i = 0; i < char.length; i++) {
      units.push(
        `\\\\[uU]${hexStringPattern(char.charCodeAt(i).toString(16).padStart(4, "0"))}`,
      );
    }
    alternatives.push(units.join(""));
  }
  const shortEscape = JSON_SHORT_ESCAPES[char];
  if (shortEscape) alternatives.push(escapeRegExp(shortEscape));
  // NFD decomposition, each part literal or percent-encoded.
  const decomposed = char.normalize("NFD");
  if (decomposed !== char) {
    alternatives.push(
      [...decomposed]
        .map((part) => {
          const percent = percentEncodedPattern(part);
          const literal = literalCharPattern(part);
          return percent ? `(?:${percent}|${literal})` : literal;
        })
        .join(""),
    );
  }
  // Fullwidth form of ASCII printables and space.
  if (code >= 0x21 && code <= 0x7e) {
    alternatives.push(escapeRegExp(String.fromCodePoint(code + 0xfee0)));
  } else if (char === " ") {
    alternatives.push("\u3000");
  }
  // Form encoding: a space echoes as `+`, and a literal `+` may be
  // form-decoded to a space by whoever echoes it.
  if (char === " ") alternatives.push("\\+");
  if (char === "+") alternatives.push(" ");
  alternatives.push(literalCharPattern(char));
  const unique = [...new Set(alternatives)];
  return unique.length === 1 ? unique[0] : `(?:${unique.join("|")})`;
}

/**
 * Regex source matching a whole component string character by
 * character. With `whitespaceBetween` (base64 forms), optional
 * whitespace may appear between characters, covering MIME line
 * wrapping at 76 characters and other re-wrapping.
 */
function componentPatternSource(
  value: string,
  whitespaceBetween = false,
): string {
  const parts = [...value].map(decodedCharPattern);
  return whitespaceBetween ? parts.join("(?:\\s*)") : parts.join("");
}

interface AddOptions {
  /** A piece split out of a larger component: label words are skipped. */
  subcomponent?: boolean;
  /** A non-final path segment: label words are skipped, as above. */
  genericSegment?: boolean;
  /** 0 for URL components (register base64/hex), 1 for encoded forms. */
  encodeDepth?: number;
  /** Allow whitespace between characters (base64 MIME wrapping). */
  whitespaceBetween?: boolean;
}

function credentialPatterns(url: string): CredentialPattern[] {
  const patterns = new Map<string, CredentialPattern>();
  const visited = new Set<string>();
  const addPattern = (source: string, length: number) => {
    if (!patterns.has(source)) {
      patterns.set(source, { regex: new RegExp(source, "g"), length });
    }
  };

  const add = (value: string | null | undefined, options: AddOptions = {}) => {
    if (!value) return;
    const encodeDepth = options.encodeDepth ?? 0;
    const visitKey = [
      encodeDepth,
      options.subcomponent ? "sub" : "whole",
      options.genericSegment ? "generic" : "specific",
      options.whitespaceBetween ? "ws" : "tight",
      value,
    ].join("\u0000");
    if (visited.has(visitKey)) return;
    visited.add(visitKey);

    // Label words arising as sub-components or generic path segments
    // (`json` in `SECRET.json`, `solana` in `/solana/<key>`) are
    // vocabulary, not credentials; registering them would mangle
    // ordinary error text. The whole component is still registered
    // when it arrives as a value in its own right.
    if (
      (options.subcomponent || options.genericSegment) &&
      SUBCOMPONENT_STOPWORDS.has(value)
    ) {
      return;
    }
    // A short purely numeric or repeated-character piece (`123` in
    // `user:123`, `1111`) is not specific enough to scrub bare.
    if (
      options.subcomponent &&
      value.length < 8 &&
      (/^\d+$/.test(value) || /^(.)\1+$/.test(value))
    ) {
      return;
    }

    // Both readings of the value: `+` as a literal plus and `+` as a
    // form-encoded space, each percent-decoded. Either step may fail
    // on malformed input; the raw form is still registered.
    const decode = (text: string): string | null => {
      try {
        return decodeURIComponent(text);
      } catch {
        return null;
      }
    };
    const decodedPlus = decode(value);
    const decodedSpace = decode(value.replace(/\+/g, " "));
    const candidates = new Set<string>([value]);
    for (const decoded of [decodedPlus, decodedSpace]) {
      if (decoded === null) continue;
      candidates.add(decoded);
      for (const form of ["NFC", "NFD", "NFKC", "NFKD"] as const) {
        candidates.add(decoded.normalize(form));
      }
    }
    if (decodedPlus === null && value.includes("+")) {
      candidates.add(value.replace(/\+/g, " "));
    }

    for (const candidate of candidates) {
      if (candidate.length >= MIN_CREDENTIAL_COMPONENT) {
        addPattern(
          componentPatternSource(candidate, options.whitespaceBetween),
          candidate.length,
        );
      } else if (candidate !== value && candidate.length > 0) {
        // Too short to scrub literally without mangling ordinary text,
        // but its percent-encoded form is specific enough to scrub.
        const parts = [...candidate].map((char) =>
          char === " " ? "(?:%20|\\+)" : percentEncodedPattern(char),
        );
        if (parts.every((part) => part !== null)) {
          const percentLength = [...candidate].reduce(
            (total, char) => total + Buffer.byteLength(char, "utf8") * 3,
            0,
          );
          if (percentLength >= MIN_CREDENTIAL_COMPONENT) {
            addPattern(parts.join(""), percentLength);
          }
        }
      }
    }

    // Sub-components: register every piece after an internal
    // delimiter, from the raw and both decoded spellings, recursively
    // (a piece can itself contain delimiters). Pieces are strictly
    // shorter than the whole, so this terminates.
    const splitSources = new Set<string>([
      value,
      ...(decodedPlus !== null ? [decodedPlus] : []),
      ...(decodedSpace !== null ? [decodedSpace] : []),
    ]);
    for (const source of splitSources) {
      for (const piece of source.split(SUBCOMPONENT_DELIMITER)) {
        if (piece.length >= MIN_CREDENTIAL_COMPONENT && piece !== value) {
          add(piece, { subcomponent: true, encodeDepth });
        }
      }
      // `-` and `_` are ordinary key characters, so they only split
      // when the piece after them looks like credential material
      // (`prefix_SECRET123456`): splitting unconditionally would
      // register vocabulary (`name` in `user-name`, `beta` in
      // `mainnet-beta`) and mangle ordinary text.
      for (const piece of source.split(/[-_]+/)) {
        const credentialLike =
          piece.length >= 8 ||
          (piece.length >= 6 && /[A-Za-z]/.test(piece) && /\d/.test(piece));
        if (
          credentialLike &&
          piece !== value &&
          !SUBCOMPONENT_DELIMITER.test(piece)
        ) {
          add(piece, { subcomponent: true, encodeDepth });
        }
      }
    }

    // Encoded forms through the same pipeline: base64 (standard and
    // URL-safe, padded and unpadded, whitespace-tolerant for MIME
    // wrapping) and hex, of the raw and decoded spellings. An RPC
    // echoing an Authorization header, just the encoded password, a
    // percent-encoded base64, or a base64/hex query key must not leak.
    if (encodeDepth === 0) {
      const sources = new Set<string>();
      for (const source of [value, decodedPlus, decodedSpace]) {
        if (source !== null && source.length >= MIN_CREDENTIAL_COMPONENT) {
          sources.add(source);
        }
      }
      for (const source of sources) {
        const base64 = Buffer.from(source, "utf8").toString("base64");
        const urlSafe = base64.replace(/\+/g, "-").replace(/\//g, "_");
        for (const variant of [
          base64,
          base64.replace(/=+$/, ""),
          urlSafe,
          urlSafe.replace(/=+$/, ""),
        ]) {
          add(variant, { encodeDepth: 1, whitespaceBetween: true });
        }
        add(Buffer.from(source, "utf8").toString("hex"), {
          encodeDepth: 1,
        });
      }
    }
  };

  const addKeyValues = (text: string) => {
    // `k=v&k2=v2` (query/fragment): register each raw name and value as
    // written. The name matters because a key can ride there
    // (`?<secret>=`), and a pair with no `=` at all is a bare token
    // (`?<secret>`).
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
      // `user:pass` (the Basic-auth payload), and the half-empty forms
      // `:pass` / `user:` whose base64 an echo might carry.
      add(`${username}:${password}`);
      add(`:${password}`);
      add(`${username}:`);
      const rawCredentials = `${parsed.username}:${parsed.password}`;
      if (rawCredentials !== `${username}:${password}`) {
        add(rawCredentials);
      }
    }
    // Credential-like host labels (key-in-subdomain providers).
    for (const label of parsed.hostname.split(".")) {
      if (looksLikeCredentialHostLabel(label)) add(label);
    }
    const segments = parsed.pathname.split("/").filter((s) => s.length > 0);
    segments.forEach((segment, i) => {
      const isLast = i === segments.length - 1;
      // Every segment at the same threshold: a key in a non-final
      // segment is just as secret as one in the last. Generic label
      // segments (`solana`, `rpc`) are skipped via the stopword rule.
      add(segment, { genericSegment: !isLast });
      // Matrix parameters (`/v2;key=<secret>/...`): names and values
      // are credentials wherever the segment sits. (The segment's own
      // sub-component split already registers the pieces; registering
      // the value whole also covers values containing delimiters.)
      const [head, ...matrix] = segment.split(";");
      if (head !== segment) add(head, { genericSegment: !isLast });
      for (const param of matrix) {
        const eq = param.indexOf("=");
        if (eq !== -1) {
          add(param.slice(0, eq));
          add(param.slice(eq + 1));
        } else add(param);
      }
    });
    if (parsed.search.length > 1) {
      add(parsed.search.slice(1));
      addKeyValues(parsed.search.slice(1));
    }
    if (parsed.hash.length > 1) {
      add(parsed.hash.slice(1));
      addKeyValues(parsed.hash.slice(1));
    }
  } catch {
    // Unparseable value: scrub every delimiter-separated piece. Label
    // words are skipped via the sub-component rule, so an ordinary
    // host (`example.com`) survives while `apikey://SECRET` and a bare
    // token are scrubbed wherever they appear.
    for (const piece of url.split(SUBCOMPONENT_DELIMITER)) {
      if (piece.length >= MIN_CREDENTIAL_COMPONENT) {
        add(piece, { subcomponent: true });
      }
    }
  }
  // Longest first, so a component that contains another is replaced whole.
  return [...patterns.values()].sort(
    (a, b) => b.length - a.length || b.regex.source.length - a.regex.source.length,
  );
}

const REDACTED_PLACEHOLDER = "\ue000redacted\ue001";
const REDACTED_URL_PLACEHOLDER = "\ue000redacted-url\ue001";

/**
 * Build a reusable scrubber for one RPC URL: replaces the URL itself
 * with its redacted form and scrubs its credential components (see
 * `credentialPatterns`) as bare substrings too, since an RPC or fetch
 * error — or a program log on a successful call — may echo just the
 * API key or userinfo without the rest of the URL. Building the
 * patterns once matters when scrubbing many log lines.
 */
export function createRpcRedactor(url: string): (text: string) => string {
  const patterns = url ? credentialPatterns(url) : [];
  const redactedUrl = redactRpcUrl(url);
  let pathname = "";
  let search = "";
  try {
    const parsed = new URL(url);
    pathname = parsed.pathname;
    search = parsed.search;
  } catch {
    // url itself was unparseable; the component scrub still applies.
  }
  return (text: string): string => {
    // Placeholders keep the inserted `<redacted>` markers and the
    // redacted URL's host from being re-scrubbed by later patterns
    // (a credential component equal to a host label must not mangle
    // the very host we chose to keep). Any placeholder characters
    // already in the input are neutralized first.
    let result = text.replace(/[\ue000\ue001]/g, "�");
    if (url) result = result.split(url).join(REDACTED_URL_PLACEHOLDER);
    if (pathname.length > 1) result = result.split(pathname).join("/");
    if (search.length > 1) result = result.split(search).join("");
    for (const pattern of patterns) {
      result = result.replace(pattern.regex, REDACTED_PLACEHOLDER);
    }
    return result
      .split(REDACTED_URL_PLACEHOLDER)
      .join(redactedUrl)
      .split(REDACTED_PLACEHOLDER)
      .join("<redacted>");
  };
}

/**
 * Replace every occurrence of `url` inside `text` with the redacted form,
 * and scrub its credential components as bare substrings too.
 */
export function redactRpcUrlInText(text: string, url: string): string {
  return createRpcRedactor(url)(text);
}

/**
 * Truncate program log lines for display, keeping the head and tail so both
 * the entry point and the final result stay visible. A nonsensical
 * `maxLines` (negative, fractional, NaN) is clamped instead of producing
 * a negative omission count or duplicated lines.
 */
export function truncateLogs(
  logs: readonly string[],
  maxLines = 40,
): { lines: string[]; omitted: number } {
  const limit = Number.isFinite(maxLines)
    ? Math.max(0, Math.floor(maxLines))
    : 40;
  if (logs.length <= limit) return { lines: [...logs], omitted: 0 };
  const head = Math.ceil(limit / 2);
  const tail = Math.floor(limit / 2);
  return {
    lines: [
      ...logs.slice(0, head),
      ...(tail > 0 ? logs.slice(logs.length - tail) : []),
    ],
    omitted: logs.length - limit,
  };
}
