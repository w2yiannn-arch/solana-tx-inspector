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
  const cleaned = sanitizeTerminalText(value);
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
 * into a clickable hyperlink. Tab is kept as a single space.
 *
 * Invisible and format characters are removed outright, not replaced
 * with a placeholder: every Unicode format character (`\p{Cf}` —
 * zero-width and bidi controls, U+2060–U+2064, U+061C, U+180E,
 * U+00AD soft hyphen, tag characters, interlinear annotations, ...),
 * every default-ignorable code point (variation selectors, combining
 * grapheme joiner, Hangul fillers, ...), line/paragraph separators,
 * and the remaining C0/C1 controls. Removal (rather than substitution)
 * matters for the redaction pipeline: text with escapes or invisible
 * characters interleaved between the characters of a secret is
 * reassembled by sanitizing, so the redactor must run *after*
 * sanitizing to scrub the reassembled secret (see createRpcRedactor,
 * which runs redact → sanitize → redact). Substituting a visible
 * placeholder instead would leave the secret readable with separators.
 * The cost is fidelity: ZWJ emoji sequences and soft hyphens lose
 * their joiners in displayed logs, which is the right trade for
 * attacker-influenced text.
 *
 * Escape sequences with parameters/intermediates (CSI `ESC[31m`,
 * nF `ESC(B` / `ESC#8` / `ESC%G` / `ESC SP F`, OSC, DCS/APC/PM/SOS)
 * are removed whole. A bare `ESC[` or a lone ESC before a printable
 * character keeps that character (only the ESC/`[` is stripped):
 * it is byte-identical to an escape interleaved before a secret
 * character, and eating the character would strand the rest of the
 * secret as readable fragments instead of reassembling it for the
 * redactor.
 */
export function sanitizeTerminalText(text: string): string {
  return text
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, "")
    .replace(/\u001b\][^\u0007\u001b]*$/g, "")
    .replace(/\u001b[P^_X][\s\S]*?(?:\u001b\\|\u0007|$)/g, "")
    // CSI with parameters and/or intermediates (`ESC[31m`, `ESC[?25l`,
    // `ESC[ q`) is a real sequence: remove it whole, final byte and
    // all, so an escape interleaved between a secret's characters
    // reassembles the secret for the redactor's second pass.
    .replace(/\u001b\[(?:[0-?]+[ -/]*|[ -/]+)[@-~]/g, "")
    .replace(/\u009b(?:[0-?]+[ -/]*|[ -/]+)[@-~]/g, "")
    // nF sequences (`ESC(B` charset designation, `ESC#8`, `ESC%G`,
    // `ESC SP F`): ESC, intermediate bytes 0x20-0x2F, and a final
    // byte 0x30-0x7E. Removed whole for the same reassembly reason.
    .replace(/\u001b[ -/]+[0-~]/g, "")
    // A bare CSI (`ESC[` + final byte, no parameters) and a
    // single-character escape (`ESC` + one byte 0x30-0x7E: Fe/Fp/Fs,
    // e.g. `ESC c`, `ESC E`, `ESC 7`) are ambiguous with a lone ESC
    // or `ESC[` interleaved before a secret character: `ESC S` is
    // byte-identical whether S is the escape's final byte or the
    // secret's first letter. Removing the final byte would eat
    // secret characters and strand the rest as readable fragments,
    // so only the ESC (and `[`) is removed and the final byte is
    // kept as plain text. That is terminal-safe — with the ESC gone
    // nothing can execute — at the cost of a stray letter where a
    // genuine `ESC c` / `ESC[m` appeared in a log.
    .replace(/\u001b\[([@-~])/g, "$1")
    .replace(/\u009b([@-~])/g, "$1")
    .replace(/\u001b(?=[0-~])/g, "")
    .replace(/\u001b/g, "")
    // Quoted-printable soft line breaks: removing the break (and its
    // `=`) reassembles a QP-encoded secret for the redactor's second
    // pass instead of stranding a stray `=` mid-secret.
    .replace(/=\r?\n/g, "")
    .replace(/\t/g, " ")
    .replace(
      /[\u0000-\u001f\u007f-\u009f\p{Cf}\p{Default_Ignorable_Code_Point}\p{Zl}\p{Zp}\u2800\ufffc]/gu,
      "",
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
 * decoding (64 bytes encode to at most 88 base58 characters). The
 * supplied value is never echoed back: a mistyped argument may be a
 * credential pasted in the wrong place, and the user can see what
 * they typed without the CLI repeating it into logs.
 */
export function validateSignature(signature: string): string | null {
  if (signature.length > 88) {
    return "The supplied signature is too long for a transaction signature (base58, typically 87-88 characters).";
  }
  const decoded = decodeBase58(signature);
  if (!decoded) {
    return "The supplied signature is not valid base58. A transaction signature is a base58 string (typically 87-88 characters).";
  }
  if (decoded.length !== 64) {
    return `The supplied signature decodes to ${decoded.length} bytes; a transaction signature must decode to 64 bytes.`;
  }
  return null;
}

/**
 * Validate an account address: base58 that decodes to a 32-byte public key.
 * Returns an error message, or null when valid. Length is bounded before
 * decoding (32 bytes encode to at most 44 base58 characters). The
 * supplied value is never echoed back (see validateSignature).
 */
export function validateAddress(address: string): string | null {
  if (address.length > 44) {
    return "The supplied address is too long for an account address (base58 public key, typically 32-44 characters).";
  }
  const decoded = decodeBase58(address);
  if (!decoded) {
    return "The supplied address is not valid base58. An account address is a base58 public key (typically 32-44 characters).";
  }
  if (decoded.length !== 32) {
    return `The supplied address decodes to ${decoded.length} bytes; an account address must decode to 32 bytes.`;
  }
  try {
    // Extra guard: web3.js must accept it as a public key.
    new PublicKey(address);
  } catch {
    return "The supplied address is not a valid Solana public key.";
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
  // Years outside 0000-9999 render in expanded ISO form (+010000-...),
  // which would break the documented YYYY-MM-DD shape; report those
  // as unavailable here (summarizeTransaction rejects them as
  // malformed RPC data before formatting).
  if (!/^\d{4}-/.test(iso)) return "unavailable";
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
 * is kept; that is a documented limitation. `xn--` punycode labels
 * and purely numeric labels are always kept as names/IP parts,
 * however long they are, so a credential encoded as a punycode
 * subdomain or a long numeric label is not redacted either.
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
  // Hyphens and underscores do not make a key a name:
  // `abcd1234-efgh5678.example.com` and
  // `key-abcdefgh12345678.example.com` are credential labels with a
  // separator in them. Judge the label by its alphanumeric core, so
  // the thresholds below apply with separators stripped
  // (`mainnet-beta`, core 11 letters and no digit, stays a name).
  if (!/^[a-z0-9]+(?:[-_][a-z0-9]+)*$/.test(lower)) return false;
  const core = lower.replace(/[-_]/g, "");
  const hasLetter = /[a-z]/.test(core);
  const hasDigit = /\d/.test(core);
  if (core.length >= 12 && hasLetter && hasDigit) {
    return true;
  }
  if (core.length >= 24 && hasLetter) {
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
        !/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/i.test(host) &&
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
      /^(localhost|[a-z0-9_-]+(\.[a-z0-9_-]+)+)$/i.test(hostPort[1])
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
 *    and URL-safe alphabets, padded and unpadded, of the UTF-8 and the
 *    UTF-16LE/BE bytes, with and without a byte-order mark), the hex
 *    forms (UTF-8 and UTF-16, with any non-alphanumeric separator
 *    between hex digits, as in `53 45 43`, `53/45/43`, or
 *    `53|45|43`, and `0x53 0x45` byte lists with any
 *    non-alphanumeric separator between bytes), the base32 and
 *    base32hex forms, and the
 *    base58 form of every credential component — raw and decoded
 *    spellings — are registered as components themselves, so they
 *    inherit everything below: a percent-encoded base64 password, a
 *    form-decoded base64 (`+` turned into a space), or a MIME-wrapped
 *    base64 with newlines every 76 characters is scrubbed just like
 *    the plain base64. Base64 of the UTF-8 bytes with surrounding
 *    context (`base64("xx" + secret)`, `base64("Bearer " + secret)`,
 *    a JSON wrapper) is covered for every prefix alignment: the
 *    shifted suffix encoding, its complete-group core, and head/tail
 *    patterns for the groups that mix secret bytes with context.
 *    This covers the `Authorization: Basic` form, username/password
 *    encoded separately, `:pass`, and an encoded key riding in the
 *    query or path.
 *
 * 3. Per-character echo forms. Each component becomes a regex built
 *    character by character, where every character matches in any form
 *    an error or log might echo it: literal (letters in either case, so
 *    a case-flipped echo is caught), percent-encoded UTF-8 bytes
 *    (percent-hex case free per escape), double percent-encoded,
 *    overlong UTF-8 percent-encoding, the legacy `%uXXXX` form, HTML
 *    numeric entities and common named entities (semicolon optional,
 *    as HTML parsers accept), JSON `\uXXXX` and short escapes,
 *    `\xXX` and octal byte escapes, `\u{XXXX}` code-point escapes,
 *    quoted-printable `=XX`, fullwidth forms, and NFD decomposition;
 *    whole NFC/NFD/NFKC/NFKD normalizations of the component are
 *    registered too. A literal `+` and a space match each other and `%20`/`%2B`,
 *    because form encoding makes the two readings of a query value
 *    ambiguous and both must scrub. Building the pattern per character
 *    means a long secret's tail is covered however it is re-encoded;
 *    enumerating whole-string variants would need a cap, and everything
 *    past the cap would leak.
 *
 * 4. Compatibility (NFKC) matching. A secret echoed in mathematical
 *    bold, circled, superscript, Roman-numeral, Kelvin-sign, long-s,
 *    or any other form whose NFKC normalization is the secret itself
 *    cannot be caught by enumerating preimages per character (there
 *    are thousands). Instead every registered component string is
 *    also kept as a needle, and the redactor searches an
 *    NFKC-normalized, case-folded copy of the text — with an index
 *    map back to the original — for those needles, replacing the
 *    original span.
 *
 * 5. Separator-interleaved matching. The needles' skeletons
 *    (letters/digits only, NFKC-folded) are searched in the text's
 *    skeleton, so a secret spelled out with a non-alphanumeric
 *    separator between its characters — tab, NBSP or another
 *    Unicode space, a combining mark, a private-use or noncharacter
 *    code point, punctuation, a symbol — is scrubbed, as are grouped
 *    encodings (base64 grouped with hyphens or dots, hex grouped
 *    with `/` or `|`). Escape sequences interleaved between
 *    characters are the sanitizer's half of this: parameterized CSI
 *    and nF sequences are removed whole and the second redaction
 *    pass scrubs the reassembled secret, while a lone ESC or bare
 *    `ESC[` keeps the following character for the same reason.
 *
 * 6. Decoded echoes. Character-encoded spellings of an encoded
 *    form (the whole `0x` byte list percent-encoded, spelled with
 *    `\uXXXX`/`\xXX`/HTML entities/quoted-printable/fullwidth) and
 *    re-encoded forms (`base64(base64(secret))`, `hex(hex(...))`,
 *    `base64(hex(...))`, `hex(base64(...))`, base32/base58
 *    combinations) are caught by decoding the text/tokens and
 *    searching the decoding for needles, instead of registering
 *    every second-level spelling as a pattern (see
 *    decodedEchoSpans). Character decoding is followed for up to
 *    four rounds and token re-encoding for up to three nested
 *    decoding layers; a contiguous token whose decoding contains
 *    credential material is scrubbed whole, context included.
 *
 * 7. Long components are chunked. A component of several thousand
 *    characters becomes balanced chunks of at most 64 characters,
 *    each its own pattern, so no single regex approaches the engine's
 *    size limit (an unchunked pattern for a ~4,000-character key
 *    throws SyntaxError, and the error text encodes the key). An
 *    echoed long secret is scrubbed chunk by chunk, with an
 *    overlapping search so a periodic secret's phase-shifted chunk
 *    matches cannot jump over the true occurrence and strand its
 *    tail. Pattern construction never throws: a pattern the engine
 *    rejects falls back to a literal chunk pattern, and a total
 *    pattern-source budget falls back to literal-only chunk patterns
 *    for later components rather than exhausting memory on an
 *    aggregate query string with hundreds of long parameters.
 *
 * Known limits (documented in the README; these are outside the
 * covered set and may not be scrubbed): components under 4
 * characters, label-word sub-components, sub-components under 6
 * characters after `-`/`_`, purely numeric sub-components under 6
 * digits, repeated-character sub-components under 8 characters,
 * host labels below the credential-like thresholds (including
 * `xn--` punycode labels and purely numeric labels, which are kept
 * as names/IP parts however long they are), separator-interleaved
 * echoes whose alphanumeric skeleton is under 6 characters, whose
 * separator is itself a letter or digit, or with a separator run
 * longer than 8 characters between characters, re-encoding deeper
 * than the decoded-echo bounds above or in a grouped
 * (hyphen/dot) outer spelling, encoding families not registered
 * above (base85/ascii85, uuencode, punycode, CSS escapes,
 * decimal/binary byte lists, Morse), named HTML entities beyond
 * common punctuation, and transformations that are not encodings
 * at all (reversal, ROT13, encryption, a secret split across
 * separate log lines/fields).
 */
const MIN_CREDENTIAL_COMPONENT = 4;

/** Label words that must not be scrubbed when they arise as sub-components. */
const SUBCOMPONENT_STOPWORDS = new Set([
  "access", "account", "api", "apikey", "api_key", "api-key", "application",
  "auth", "bearer", "client", "cluster", "com", "config", "credential",
  "credentials", "custom", "default", "development", "devnet", "endpoint",
  "example", "external", "gateway", "host", "htm", "html", "http", "https",
  "internal", "json", "key", "local", "localhost", "mainnet", "mainnet-beta",
  "net", "network", "org", "password", "prefix", "primary", "private",
  "production", "program", "project", "provider", "public", "refresh", "rpc",
  "secondary", "server", "service", "session", "settings", "staging",
  "suffix", "system", "wallet",
  "solana", "testnet", "token", "txt", "user", "username", "www", "xml",
]);

/** Skeletons of the label words, excluded from the skeleton search. */
const SKELETON_STOPWORDS = new Set(
  [...SUBCOMPONENT_STOPWORDS].map(skeletonizeNeedle),
);

/**
 * Long label-word skeletons: a skeleton needle starting with one of
 * these is a label-plus-value component, not a bare credential, and
 * is excluded from the skeleton search (see credentialPatterns).
 */
const SKELETON_LABEL_PREFIXES = [
  "APIKEY",
  "BEARER",
  "PASSWORD",
  "USERNAME",
  "MAINNETBETA",
  "LOCALHOST",
  "EXAMPLE",
];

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
function overlongByteSequences(char: string): number[][] {
  const code = char.codePointAt(0) ?? 0;
  if (code >= 0xd800 && code <= 0xdfff) return [];
  const properLength = Buffer.from(char, "utf8").length;
  const sequences: number[][] = [];
  for (let length = properLength + 1; length <= 4; length++) {
    if (code >= 2 ** (length === 2 ? 11 : length === 3 ? 16 : 21)) continue;
    const bytes: number[] = [];
    let rest = code;
    for (let i = length - 1; i > 0; i--) {
      bytes[i] = 0x80 | (rest & 0x3f);
      rest >>= 6;
    }
    bytes[0] = (length === 2 ? 0xc0 : length === 3 ? 0xe0 : 0xf0) | rest;
    sequences.push(bytes);
  }
  return sequences;
}

function overlongPercentPatterns(char: string): string[] {
  return overlongByteSequences(char).map((bytes) =>
    bytes.map(percentEscapePattern).join(""),
  );
}

/**
 * Double percent-encoded overlong forms (`/` as `%25C0%25AF`): the
 * percent signs of the overlong escapes are themselves encoded.
 */
function doubleOverlongPercentPatterns(char: string): string[] {
  return overlongByteSequences(char).map((bytes) =>
    bytes
      .map((byte) => {
        const hex = byte.toString(16).padStart(2, "0");
        return `%25${hexDigitPattern(hex[0])}${hexDigitPattern(hex[1])}`;
      })
      .join(""),
  );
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
  "\t": "&Tab;", "\n": "&NewLine;",
};

/** Uppercase legacy named entities HTML parsers also accept. */
const HTML_NAMED_ENTITY_ALIASES: Record<string, string> = {
  "&": "&AMP;", "<": "&LT;", ">": "&GT;", '"': "&QUOT;",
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
 * UTF-8, `%uXXXX`, HTML entity (semicolon optional), JSON escape,
 * `\xXX`/octal byte escapes, `\u{XXXX}`, quoted-printable `=XX`,
 * fullwidth, NFD decomposition, and the `+`/space form-encoding
 * pair. Cached per character: a long component repeats characters,
 * and rebuilding the fragment for each occurrence is wasted work.
 */
const decodedCharPatternCache = new Map<string, string>();

function decodedCharPattern(char: string): string {
  const cached = decodedCharPatternCache.get(char);
  if (cached !== undefined) return cached;
  const pattern = buildDecodedCharPattern(char);
  decodedCharPatternCache.set(char, pattern);
  return pattern;
}

function buildDecodedCharPattern(char: string): string {
  const alternatives: string[] = [];
  const code = char.codePointAt(0) ?? 0;
  const percentEncoded = percentEncodedPattern(char);
  // Longest/most specific first, so `%25` is consumed whole instead of
  // as a literal `%` followed by `25`.
  const doubleEncoded = doublePercentEncodedPattern(char);
  if (doubleEncoded) alternatives.push(doubleEncoded);
  alternatives.push(...doubleOverlongPercentPatterns(char));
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
  // and the common named entity when one exists. The semicolon is
  // optional: HTML parsers accept `&#83` and `&#x53` without it, so
  // an echo in that form must scrub too.
  alternatives.push(`&#0*${code};?`);
  alternatives.push(`&#[xX]0*${hexStringPattern(code.toString(16))};?`);
  const named = HTML_NAMED_ENTITIES[char];
  if (named) alternatives.push(`${escapeRegExp(named.slice(0, -1))};?`);
  const namedAlias = HTML_NAMED_ENTITY_ALIASES[char];
  if (namedAlias) {
    alternatives.push(`${escapeRegExp(namedAlias.slice(0, -1))};?`);
  }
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
  // Byte escapes and quoted-printable, per UTF-8 byte: `\x53`,
  // octal `\123`, and `=53` are how logs, MIME bodies, and string
  // literals in other languages echo a character. Plus the ES6 /
  // Python code-point escape `\u{53}` (leading zeros allowed).
  if (code < 0xd800 || code > 0xdfff) {
    const bytes = [...Buffer.from(char, "utf8")];
    alternatives.push(
      bytes
        .map((byte) => `\\\\[xX]${hexStringPattern(byte.toString(16).padStart(2, "0"))}`)
        .join(""),
    );
    // Octal byte escapes, padded (`\061`). The minimal form (`\61`)
    // is decoded by the decoded-echo pass instead of matched here:
    // a per-character alternative for it would inflate every
    // pattern source for a spelling the decoder already resolves.
    alternatives.push(
      bytes.map((byte) => `\\\\${byte.toString(8).padStart(3, "0")}`).join(""),
    );
    alternatives.push(
      bytes
        .map((byte) => `=${hexStringPattern(byte.toString(16).padStart(2, "0"))}`)
        .join(""),
    );
    alternatives.push(
      `\\\\[uU]\\{0*${hexStringPattern(code.toString(16))}\\}`,
    );
    // Python-style `\U00000053` is likewise left to the character
    // decoder in the decoded-echo pass, for the same budget reason.
  }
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
 * character. With `separator` (a regex fragment for characters that
 * may optionally appear between component characters), re-wrapped
 * and grouped spellings match too: whitespace for MIME-wrapped
 * base64, space/colon/etc. for grouped hex (`53 45 43`, `53:45:43`),
 * space/hyphen for grouped base32.
 */
/**
 * Join pattern fragments with a separator that may appear between
 * them, bounded and atomic. Unbounded `separator*` groups are a
 * backtracking hazard: when a fragment can itself match a separator
 * character (a URL-safe base64 wildcard matching `-`, a `+` matching
 * a form-decoded space), a long separator run in a log line can be
 * partitioned among the groups combinatorially and stall the CLI
 * (a 5,000-dash log line hung the redactor). The lookahead +
 * backreference emulation of an atomic group makes the separator
 * match greedily exactly once, and the bound (the same 8-character
 * gap the skeleton search allows) keeps each match attempt O(1) in
 * the run length. Fragments must contain no capturing groups, so
 * the separator captures are numbered by join position.
 */
function joinWithAtomicSeparator(
  fragments: readonly string[],
  separator: string,
  maxRun = 8,
): string {
  let source = fragments[0] ?? "";
  for (let i = 1; i < fragments.length; i++) {
    // The fragment is wrapped so a leading digit cannot merge with
    // the backreference number (`\1` + `3` would parse as `\13`).
    source += `(?=((?:${separator}){0,${maxRun}}))\\${i}(?:${fragments[i]})`;
  }
  return source;
}

function componentPatternSource(
  value: string,
  separator?: string,
): string {
  const parts = [...value].map(decodedCharPattern);
  // Bounded separator run (the skeleton search's 8-character gap):
  // an unbounded `separator*` between every character lets a long
  // separator run in a log line stall the matcher. The separator
  // classes used here cannot match the start of a character's
  // encoded alternatives in a way that partitions combinatorially
  // (base64's class excludes the space a form-decoded `+` becomes;
  // space-grouped base64 is covered by the skeleton search).
  return separator ? parts.join(`(?:${separator}{0,8})`) : parts.join("");
}

/**
 * Split a long component into balanced chunks of at most `maxChunk`
 * code points. Balanced, so no chunk is a short tail (a 1-character
 * pattern would mangle ordinary text); each chunk becomes its own
 * pattern, keeping every regex far below the engine's size limit
 * however long the component is.
 */
function chunkComponent(value: string, maxChunk = 64): string[] {
  if (value.length <= maxChunk) return [value];
  // Fast path: with no surrogate code units, code-unit slices are
  // code-point slices. Spreading a huge ASCII candidate (the
  // base64/hex form of a 100k component) into a character array
  // just to re-join it in chunks is the build's hot spot otherwise.
  if (!/[\ud800-\udfff]/.test(value)) {
    const chunkCount = Math.ceil(value.length / maxChunk);
    const chunkSize = Math.ceil(value.length / chunkCount);
    const chunks: string[] = [];
    for (let i = 0; i < value.length; i += chunkSize) {
      chunks.push(value.slice(i, i + chunkSize));
    }
    return chunks;
  }
  const chars = [...value];
  if (chars.length <= maxChunk) return [value];
  const chunkCount = Math.ceil(chars.length / maxChunk);
  const chunkSize = Math.ceil(chars.length / chunkCount);
  const chunks: string[] = [];
  for (let i = 0; i < chars.length; i += chunkSize) {
    chunks.push(chars.slice(i, i + chunkSize).join(""));
  }
  return chunks;
}

/** RFC 4648 base32 (or base32hex) encoding of raw bytes, padded. */
function encodeBase32(bytes: Buffer, alphabet: string): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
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
}

/** Base58 encoding of raw bytes (Bitcoin/Solana alphabet). */
function encodeBase58(bytes: Buffer): string {
  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros++;
  }
  // Base-x conversion on a digit array; quadratic in the byte length
  // like decodeBase58, and components are chunked for patterns but
  // encoded whole, so cap the work the same way.
  if (bytes.length > 8192) return "";
  const digits: number[] = [0];
  for (let i = leadingZeros; i < bytes.length; i++) {
    let carry = bytes[i];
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
  const body =
    digits.length === 1 && digits[0] === 0
      ? ""
      : digits
          .reverse()
          .map((digit) => BASE58_ALPHABET[digit])
          .join("");
  return "1".repeat(leadingZeros) + body;
}

/** UTF-16BE bytes of a string (Buffer only writes little-endian). */
function utf16beBytes(value: string): Buffer {
  const le = Buffer.from(value, "utf16le");
  const be = Buffer.alloc(le.length);
  for (let i = 0; i + 1 < le.length; i += 2) {
    be[i] = le[i + 1];
    be[i + 1] = le[i];
  }
  return be;
}

interface AddOptions {
  /** A piece split out of a larger component: label words are skipped. */
  subcomponent?: boolean;
  /** A non-final path segment: label words are skipped, as above. */
  genericSegment?: boolean;
  /** 0 for URL components (register encoded forms), 1 for encoded forms. */
  encodeDepth?: number;
  /** Regex fragment for characters allowed between component chars. */
  separator?: string;
  /**
   * The whole query/fragment string: an aggregate of components that
   * are each registered separately. A long aggregate is not itself
   * registered (its pieces scrub an echoed aggregate piecewise, and
   * the redactor replaces the exact search string), which keeps an
   * aggregate query with hundreds of long parameters from generating
   * patterns for every chunk of the whole string and its encodings.
   */
  aggregate?: boolean;
  /** Allow trailing `=` padding after the final chunk (base64/32). */
  optionalPadding?: boolean;
}

interface CredentialScrubber {
  patterns: CredentialPattern[];
  /** Component strings (chunked) for the NFKC-normalized search. */
  needles: string[];
  /**
   * Skeleton forms of the needles (letters/digits only, NFKC-folded)
   * for the separator-interleaved search: a secret spelled out with
   * a tab, NBSP, combining mark, private-use or noncharacter code
   * point, punctuation, or other non-alphanumeric separator between
   * its characters has the same skeleton as the secret itself.
   */
  skeletonNeedles: string[];
  /**
   * Chunk strings registered past the pattern-source budget: searched
   * literally (case-insensitively) instead of by regex, so the plain
   * echo still scrubs without compiling more patterns.
   */
  literalNeedles: string[];
  /**
   * Hex chunk patterns for the decoded-echo pass: the `0x`
   * byte-list patterns (also in `patterns`) plus the same chunks
   * without the `0x` requirement, so text that was
   * character-decoded first (a percent-encoded `0x` list or
   * separator-grouped hex, say) can be searched for them.
   */
  decodedHexPatterns: RegExp[];
  /**
   * Needles for the decoded-echo pass: component/encoded-form
   * chunks of at least 6 characters, ASCII-uppercased, with label
   * words and other low-specificity pieces filtered out. A token
   * in the text whose base64/hex/base32/base58 decoding contains
   * one of these is a re-encoded echo and is scrubbed whole.
   */
  tokenNeedles: string[];
}

/**
 * Total regex-source budget across all patterns. Past it, later
 * components register literal-only chunk patterns (cheap, and the
 * plain echo still scrubs) instead of per-character patterns, so a
 * pathological aggregate URL cannot exhaust memory or stall the CLI.
 */
const MAX_PATTERN_SOURCE = 1024 * 1024;

function credentialPatterns(url: string): CredentialScrubber {
  const patterns = new Map<string, CredentialPattern>();
  const needles = new Set<string>();
  // Chunks eligible for the skeleton search. Aggregate candidates
  // (the whole query/fragment string) are excluded: their skeleton
  // concatenates label and value (`APIKEYSECRET...`), which would
  // match the ordinary phrase "api key <secret>" and mangle the
  // label words. Their pieces are registered separately anyway.
  const skeletonSources = new Set<string>();
  const literalNeedles = new Set<string>();
  const decodedHexPatterns = new Map<string, RegExp>();
  const visited = new Set<string>();
  // Chunk pattern sources by separator + chunk: the same chunk
  // recurs across candidates (raw, decoded, encoded forms of a
  // periodic component), and rebuilding its large source each time
  // is wasted work. Only chunks processed before the source budget
  // runs out are cached, so the cache stays bounded by the budget.
  const patternSourceCache = new Map<string, string>();
  let patternSourceTotal = 0;
  const addPattern = (source: string, length: number): RegExp | null => {
    const existing = patterns.get(source);
    if (existing) return existing.regex;
    patternSourceTotal += source.length;
    try {
      const regex = new RegExp(source, "g");
      patterns.set(source, { regex, length });
      return regex;
    } catch {
      // Never let pattern construction throw — the SyntaxError text
      // embeds the regex source, which encodes the credential, and
      // printing it would leak the very secret being scrubbed.
      // Chunking keeps sources small; this is belt and braces.
      return null;
    }
  };
  /**
   * Register one candidate string: chunked per-character patterns
   * (or literal-only chunks past the source budget), plus chunked
   * needles for the NFKC search.
   */
  const addCandidate = (
    candidate: string,
    separator?: string,
    optionalPadding = false,
    skeletonEligible = true,
  ) => {
    const chunks = chunkComponent(candidate);
    // A periodic long component repeats the same chunk thousands of
    // times; building its (large) pattern source for every repeat is
    // wasted work, so each distinct chunk is processed once. The
    // final chunk is processed separately when it needs the optional
    // padding suffix, even if it duplicates an earlier chunk.
    const seenChunks = new Set<string>();
    chunks.forEach((chunk, i) => {
      const isFinal = i === chunks.length - 1;
      if (seenChunks.has(chunk) && !(optionalPadding && isFinal)) return;
      seenChunks.add(chunk);
      needles.add(chunk);
      if (skeletonEligible) skeletonSources.add(chunk);
      if (patternSourceTotal > MAX_PATTERN_SOURCE) {
        literalNeedles.add(chunk);
      } else {
        // Base64/base32 are registered unpadded with optional padding
        // on the final chunk, instead of registering padded and
        // unpadded variants as separate pattern sets.
        const padding =
          optionalPadding && isFinal ? "(?:(?:=|%3[dD]){0,6})" : "";
        const cacheKey = `${separator ?? ""}\u0000${chunk}`;
        let source = patternSourceCache.get(cacheKey);
        if (source === undefined) {
          source = componentPatternSource(chunk, separator);
          patternSourceCache.set(cacheKey, source);
        }
        addPattern(source + padding, chunk.length);
      }
    });
  };

  const add = (value: string | null | undefined, options: AddOptions = {}) => {
    if (!value) return;
    const encodeDepth = options.encodeDepth ?? 0;
    const visitKey = [
      encodeDepth,
      options.subcomponent ? "sub" : "whole",
      options.genericSegment ? "generic" : "specific",
      options.separator ?? "tight",
      options.aggregate ? "aggregate" : "single",
      options.optionalPadding ? "pad" : "nopad",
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
    // `user:123`, `1111`) is not specific enough to scrub bare. The
    // numeric threshold is 6 digits: `user:1234567` is credential
    // material and its numeric half must not echo bare, while a
    // 4-5 digit piece collides with ordinary numbers in logs.
    if (
      options.subcomponent &&
      ((value.length < 6 && /^\d+$/.test(value)) ||
        (value.length < 8 && /^(.)\1+$/.test(value)))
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
      // Normalization is the identity on pure ASCII; skipping it
      // keeps registering a very long encoded form (base64/hex of a
      // huge component) from normalizing hundreds of kilobytes
      // four times over for no change.
      if (/[^\x00-\x7f]/.test(decoded)) {
        for (const form of ["NFC", "NFD", "NFKC", "NFKD"] as const) {
          candidates.add(decoded.normalize(form));
        }
      }
    }
    if (decodedPlus === null && value.includes("+")) {
      candidates.add(value.replace(/\+/g, " "));
    }

    // A long aggregate (whole query/fragment) is covered piecewise
    // by its registered components; registering the whole string and
    // its encodings would multiply patterns for no extra coverage.
    const registerWhole = !(options.aggregate && value.length > 512);
    for (const candidate of candidates) {
      if (!registerWhole) break;
      if (candidate.length >= MIN_CREDENTIAL_COMPONENT) {
        // A label-plus-value candidate (`/key/SECRET`,
        // `api_key=SECRET`, `user:SECRET`) is skeleton-ineligible
        // for the same reason as an aggregate: its skeleton would
        // match the label word in ordinary prose ("key <secret>").
        // The value piece is registered on its own below.
        const pieces = candidate
          .split(SUBCOMPONENT_DELIMITER)
          .filter((piece) => piece.length > 0);
        const labelPlusValue =
          pieces.length > 1 &&
          SUBCOMPONENT_STOPWORDS.has(pieces[0].toLowerCase());
        addCandidate(
          candidate,
          options.separator,
          options.optionalPadding,
          !options.aggregate && !labelPlusValue,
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
    // Long encoded forms are not split into sub-components: their
    // chunk patterns already cover the echo piecewise, and splitting
    // a multi-kilobyte base64 on every `+`/`/`/`=` multiplies
    // patterns quadratically for no extra coverage.
    const splitSources =
      encodeDepth === 1 && value.length > 256
        ? new Set<string>()
        : new Set<string>([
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
        // 6+ characters is credential-like on its own (`prefix-Abcdefg`
        // must not echo its tail bare); shorter pieces are vocabulary
        // too often (`beta` in `mainnet-beta`, `name` in `user-name`).
        const credentialLike = piece.length >= 6;
        if (
          credentialLike &&
          piece !== value &&
          !SUBCOMPONENT_DELIMITER.test(piece)
        ) {
          add(piece, { subcomponent: true, encodeDepth });
        }
      }
    }

    // Encoded forms through the same pipeline, of the raw and decoded
    // spellings: base64 (standard and URL-safe, padded and unpadded,
    // whitespace-tolerant for MIME wrapping) of the UTF-8 and
    // UTF-16LE/BE bytes — the UTF-16 form is what some stacks emit
    // for `Authorization: Basic` — hex of the same byte strings
    // (separator-tolerant: `53 45 43`, `53:45:43`), base32/base32hex
    // (grouping-tolerant), and base58. An RPC echoing an
    // Authorization header, just the encoded password, a
    // percent-encoded base64, or an encoded query key must not leak.
    if (encodeDepth === 0 && registerWhole) {
      const sources = new Set<string>();
      for (const source of [value, decodedPlus, decodedSpace]) {
        if (source !== null && source.length >= MIN_CREDENTIAL_COMPONENT) {
          sources.add(source);
        }
      }
      for (const source of sources) {
        const byteForms = [
          Buffer.from(source, "utf8"),
          Buffer.from(source, "utf16le"),
          utf16beBytes(source),
        ];
        for (const bytes of byteForms) {
          const base64 = bytes.toString("base64");
          const urlSafe = base64.replace(/\+/g, "-").replace(/\//g, "_");
          for (const variant of [
            base64.replace(/=+$/, ""),
            urlSafe.replace(/=+$/, ""),
          ]) {
            add(variant, {
              encodeDepth: 1,
              // Whitespace for MIME wrapping, dot for grouped
              // spellings; hyphen grouping is covered by the
              // separator-skeleton search (a hyphen is also a
              // URL-safe alphabet character, so it cannot be a
              // regex separator without ambiguity).
              separator: "[\\t\\r\\n.]",
              optionalPadding: true,
            });
          }
          add(bytes.toString("hex"), {
            encodeDepth: 1,
            // Any non-alphanumeric separator between hex digits
            // (`53 45`, `53/45`, `53|45`, `53@45`, ...), matching
            // what the skeleton search already allows for grouped
            // encodings.
            separator: "[^A-Za-z0-9]",
          });
          // `0x53 0x45, 0x43` byte lists: the hex pattern with an
          // optional `0x` before each byte and any
          // non-alphanumeric separator between digits (`0x53|0x45`,
          // `0x53/0x45`, `0x53-0x45`, `0x53@0x45`, ...). Registered
          // directly as chunk patterns (not via add()) so a huge
          // component does not pay for sub-component splitting of
          // its hex form. Hex digits match literally (either case)
          // here; a character-encoded spelling of the whole list
          // (percent-encoded, `\uXXXX`, HTML entities,
          // quoted-printable, fullwidth, ...) is caught by the
          // decoded-echo pass, which character-decodes the text
          // and searches it with these same patterns. Keeping this
          // source small keeps these patterns from eating the
          // pattern budget that the plain encoded forms need.
          if (patternSourceTotal <= MAX_PATTERN_SOURCE) {
            const hex = bytes.toString("hex");
            chunkComponent(hex).forEach((chunk, i) => {
              if (chunk.length < 8) return;
              const joined = [...chunk]
                .map(hexDigitPattern)
                .join("(?:(?:[^A-Za-z0-9]|0[xX]){0,12})");
              const source = (i === 0 ? "(?:0[xX])" : "") + joined;
              const regex = addPattern(source, chunk.length);
              if (regex) decodedHexPatterns.set(source, regex);
              // The same chunk without the `0x` requirement, for
              // the decoded-echo pass only: a character-encoded
              // separator-grouped hex echo (`%35%33%2f%34%35...`)
              // decodes to grouped hex with no `0x` in it. Not
              // added to the main patterns — the hex candidate's
              // per-character pattern already covers the plain
              // spelling — but its source counts toward the budget.
              if (!decodedHexPatterns.has(joined)) {
                patternSourceTotal += joined.length;
                try {
                  decodedHexPatterns.set(joined, new RegExp(joined, "g"));
                } catch {
                  // See addPattern: never throw while building.
                }
              }
            });
          }
        }
        // Base64 with a byte-order mark: UTF-8 BOM, UTF-16LE BOM
        // (FF FE), UTF-16BE BOM (FE FF). The BOM shifts the UTF-16
        // encoding out of alignment with the plain form, so without
        // these candidates the BOM spelling leaks almost whole.
        const bomByteForms = [
          Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), byteForms[0]]),
          Buffer.concat([Buffer.from([0xff, 0xfe]), byteForms[1]]),
          Buffer.concat([Buffer.from([0xfe, 0xff]), byteForms[2]]),
        ];
        for (const bytes of bomByteForms) {
          const base64 = bytes.toString("base64");
          const urlSafe = base64.replace(/\+/g, "-").replace(/\//g, "_");
          for (const variant of [
            base64.replace(/=+$/, ""),
            urlSafe.replace(/=+$/, ""),
          ]) {
            addCandidate(variant, "[\\t\\r\\n.]", true);
          }
        }
        // Base64 with surrounding context: `base64("xx" + secret)`,
        // `base64("Bearer " + secret)`, a JSON wrapper, or trailing
        // context after the secret. A prefix whose length is not a
        // multiple of 3 shifts the encoding alignment, so the plain
        // base64 is not a substring. For each prefix offset (1 or 2
        // bytes; 0 is the plain form), the groups after the first
        // are exactly the base64 of a suffix of the secret
        // (offset 1: secret bytes from 2; offset 2: from 1), so
        // registering that suffix encoding — plus its truncated
        // complete-group core, which still matches when trailing
        // context changes the final group — scrubs the bulk. A head
        // pattern (wildcard prefix characters, the known characters
        // of the first mixed group, and the first core characters)
        // and a tail pattern (last core characters plus a wildcard
        // final group) scrub the mixed groups at both ends, which
        // encode the first/last secret bytes together with context.
        const utf8Bytes = byteForms[0];
        if (utf8Bytes.length >= 6) {
          const alphabets = [
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
          ];
          const wildcardClass = ["[A-Za-z0-9+/]", "[A-Za-z0-9_\\-]"];
          const charClass = (chars: string) =>
            `[${chars.replace(/[-\\\]]/g, "\\$&")}]`;
          for (const offset of [0, 1, 2]) {
            const suffixBytes =
              offset === 0
                ? utf8Bytes
                : utf8Bytes.subarray(offset === 1 ? 2 : 1);
            const coreBytes = suffixBytes.subarray(
              0,
              Math.floor(suffixBytes.length / 3) * 3,
            );
            alphabets.forEach((alphabet, alphabetIndex) => {
              const encode = (bytes: Buffer) => {
                const standard = bytes.toString("base64");
                return (
                  alphabetIndex === 0
                    ? standard
                    : standard.replace(/\+/g, "-").replace(/\//g, "_")
                ).replace(/=+$/, "");
              };
              const fullSuffix = encode(suffixBytes);
              const core = encode(coreBytes);
              if (offset > 0 && fullSuffix.length >= 8) {
                addCandidate(fullSuffix, "[\\t\\r\\n.]", true);
              }
              if (core.length >= 8 && core !== fullSuffix) {
                addCandidate(core, "[\\t\\r\\n.]", false);
              }
              if (patternSourceTotal > MAX_PATTERN_SOURCE) return;
              // Atomic bounded separator, as in
              // joinWithAtomicSeparator: the wildcard fragments can
              // match `-` themselves, so plain `separator*` groups
              // partition a dash run combinatorially.
              const joinFragments = (fragments: string[]) =>
                joinWithAtomicSeparator(fragments, "[\\s.\\-]");
              // Head/tail characters match literally (either case),
              // not in every per-character echo form, for the same
              // pattern-budget reason as the `0x` patterns above.
              // A contiguous context token is scrubbed whole by
              // the decoded-echo pass anyway; these patterns cover
              // grouped/wrapped spellings, where a group encoding
              // only the context itself may remain.
              if (offset > 0 && core.length >= 4) {
                const s0 = utf8Bytes[0];
                const headFragments =
                  offset === 1
                    ? [
                        wildcardClass[alphabetIndex],
                        charClass(
                          [0, 16, 32, 48]
                            .map((high) => alphabet[high | (s0 >> 4)])
                            .join(""),
                        ),
                        literalCharPattern(
                          alphabet[((s0 & 15) << 2) | (utf8Bytes[1] >> 6)],
                        ),
                        literalCharPattern(alphabet[utf8Bytes[1] & 63]),
                      ]
                    : [
                        wildcardClass[alphabetIndex],
                        wildcardClass[alphabetIndex],
                        charClass(
                          Array.from({ length: 16 }, (_, high) =>
                            alphabet[(high << 2) | (s0 >> 6)],
                          ).join(""),
                        ),
                        literalCharPattern(alphabet[s0 & 63]),
                      ];
                const headCore = [...core.slice(0, 8)].map(
                  literalCharPattern,
                );
                const fragments = [...headFragments, ...headCore];
                // A short core needs the wildcard final group too,
                // so the pattern covers the whole mixed token. No
                // separator is allowed before the wildcard group:
                // with one, it would eat the first letters of the
                // following word.
                const tailWildcard =
                  core.length < 8
                    ? `(?:${wildcardClass[alphabetIndex]}){0,4}(?:(?:=|%3[dD]){0,2})`
                    : "";
                addPattern(
                  joinFragments(fragments) + tailWildcard,
                  fragments.length,
                );
              }
              if (suffixBytes.length % 3 !== 0 && core.length >= 8) {
                const tailCore = [...core.slice(-8)].map(
                  literalCharPattern,
                );
                addPattern(
                  joinFragments(tailCore) +
                    `(?:${wildcardClass[alphabetIndex]}){0,4}(?:(?:=|%3[dD]){0,2})`,
                  tailCore.length + 4,
                );
              }
            });
          }
        }
        const utf8 = byteForms[0];
        for (const alphabet of [
          "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
          "0123456789ABCDEFGHIJKLMNOPQRSTUV",
        ]) {
          const base32 = encodeBase32(utf8, alphabet);
          add(base32.replace(/=+$/, ""), {
            encodeDepth: 1,
            separator: "[\\s.-]",
            optionalPadding: true,
          });
        }
        add(encodeBase58(utf8), { encodeDepth: 1 });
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
    // Credential-like host labels (key-in-subdomain providers),
    // including hyphen/underscore forms; the separator-stripped core
    // is registered too, since an echo may drop the separator.
    for (const label of parsed.hostname.split(".")) {
      if (looksLikeCredentialHostLabel(label)) {
        add(label);
        const core = label.replace(/[-_]/g, "");
        if (core !== label) add(core);
      }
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
      add(parsed.search.slice(1), { aggregate: true });
      addKeyValues(parsed.search.slice(1));
    }
    if (parsed.hash.length > 1) {
      add(parsed.hash.slice(1), { aggregate: true });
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
  return {
    // Longest first, so a component that contains another is
    // replaced whole.
    patterns: [...patterns.values()].sort(
      (a, b) =>
        b.length - a.length || b.regex.source.length - a.regex.source.length,
    ),
    needles: [...needles].sort((a, b) => b.length - a.length),
    // Label words are excluded by skeleton too: the query name
    // `api-key` is registered whole, but its skeleton `APIKEY`
    // would otherwise match the ordinary phrase "api key" in an
    // error message (likewise `BEARER`, `MAINNETBETA`, `PASSWORD`).
    // A skeleton that merely starts with a long label word is a
    // label-plus-value component (`api_key=SECRET` as a path
    // segment) whose skeleton would match that same phrase plus
    // the secret; its value piece is registered on its own.
    skeletonNeedles: [
      ...new Set(
        [...skeletonSources]
          .map(skeletonizeNeedle)
          .filter(
            (needle) =>
              needle.length >= MIN_SKELETON_NEEDLE &&
              !SKELETON_STOPWORDS.has(needle) &&
              !SKELETON_LABEL_PREFIXES.some((prefix) =>
                needle.startsWith(prefix),
              ),
          ),
      ),
    ].sort((a, b) => b.length - a.length),
    literalNeedles: [...literalNeedles].sort((a, b) => b.length - a.length),
    decodedHexPatterns: [...decodedHexPatterns.values()],
    // Decoded-echo needles: specific enough that finding one inside
    // a decoded token (or character-decoded text) means the token
    // carries credential material. Label words, label-plus-value
    // chunks, purely numeric pieces, and repeated-character pieces
    // are excluded — a legitimately decoded token may contain
    // those by chance; the secret piece itself is registered
    // separately and still matches.
    tokenNeedles: [
      ...new Set(
        [...needles]
          .filter(
            (needle) =>
              needle.length >= MIN_SKELETON_NEEDLE &&
              !/^\d+$/.test(needle) &&
              !/^(.)\1+$/.test(needle) &&
              !SUBCOMPONENT_STOPWORDS.has(needle.toLowerCase()) &&
              !SKELETON_LABEL_PREFIXES.some((prefix) =>
                skeletonizeNeedle(needle).startsWith(prefix),
              ),
          )
          .map(asciiUpper),
      ),
    ],
  };
}

/** Uppercase ASCII letters only, preserving length and other characters. */
function asciiUpper(text: string): string {
  return text.replace(/[a-z]/g, (char) => char.toUpperCase());
}

/**
 * Spans of the placeholders already present in `text`. A pattern or
 * needle match inside a placeholder (a credential component equal to
 * the word "redacted", say) must not break the placeholder apart.
 */
function placeholderRanges(text: string): Array<[number, number]> {
  const ranges: Array<[number, number]> = [];
  for (const placeholder of [REDACTED_PLACEHOLDER, REDACTED_URL_PLACEHOLDER]) {
    let from = 0;
    for (;;) {
      const at = text.indexOf(placeholder, from);
      if (at === -1) break;
      ranges.push([at, at + placeholder.length]);
      from = at + placeholder.length;
    }
  }
  return ranges.sort((a, b) => a[0] - b[0]);
}

/** Subtract protected ranges from spans, splitting spans as needed. */
function subtractRanges(
  spans: Array<[number, number]>,
  protectedRanges: Array<[number, number]>,
): Array<[number, number]> {
  if (protectedRanges.length === 0) return spans;
  const result: Array<[number, number]> = [];
  for (const [start, end] of spans) {
    let pieces: Array<[number, number]> = [[start, end]];
    for (const [pStart, pEnd] of protectedRanges) {
      const next: Array<[number, number]> = [];
      for (const [a, b] of pieces) {
        if (pEnd <= a || pStart >= b) {
          next.push([a, b]);
          continue;
        }
        if (a < pStart) next.push([a, pStart]);
        if (pEnd < b) next.push([pEnd, b]);
      }
      pieces = next;
    }
    result.push(...pieces.filter(([a, b]) => b > a));
  }
  return result;
}

/**
 * Replace the union of `spans` in `text` with `placeholder`.
 * Overlapping and adjacent spans merge, so chunk patterns that match
 * at overlapping offsets (a periodic long secret, say) cover the
 * whole echo instead of leaving the gaps a sequential
 * replace-one-pattern-at-a-time pass would strand between
 * placeholders.
 */
function replaceSpans(
  text: string,
  spans: Array<[number, number]>,
  placeholder: string,
): string {
  const usable = subtractRanges(spans, placeholderRanges(text));
  if (usable.length === 0) return text;
  usable.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  let result = "";
  let cursor = 0;
  let mergeStart = -1;
  let mergeEnd = -1;
  const flush = () => {
    if (mergeStart === -1) return;
    result += text.slice(cursor, mergeStart) + placeholder;
    cursor = mergeEnd;
    mergeStart = -1;
    mergeEnd = -1;
  };
  for (const [start, end] of usable) {
    if (mergeStart !== -1 && start <= mergeEnd) {
      mergeEnd = Math.max(mergeEnd, end);
    } else {
      flush();
      mergeStart = start;
      mergeEnd = end;
    }
  }
  flush();
  return result + text.slice(cursor);
}

/**
 * Find spans of `text` whose folded form contains a folded needle.
 * Folding is per code point with a map from each folded code unit
 * back to the original span, so a match replaces exactly the
 * original characters (a ligature expanding to two letters, a
 * circled digit, ...). With `nfkc`, folding is NFKC normalization
 * plus case-folding — the mathematical-bold / circled / Kelvin-sign
 * / long-s echo forms — and pure-ASCII text is skipped, where NFKC
 * changes nothing and the regex patterns already cover case-flipped
 * echoes. Without it, folding is case only: the literal search for
 * chunks registered past the pattern-source budget.
 */
function foldedNeedleSpans(
  text: string,
  foldedNeedles: readonly string[],
  nfkc: boolean,
): Array<[number, number]> {
  if (foldedNeedles.length === 0) return [];
  if (nfkc && !/[^\x00-\x7f]/.test(text)) return [];
  // Work budget, as for the skeleton search: past it (a huge text
  // against the many needles of an aggregate URL) the folded search
  // is skipped for this pass; the regex patterns still scrub the
  // plain echo.
  if (foldedNeedles.length * text.length > 512 * 1024 * 1024) return [];
  let folded = "";
  const spanStart: number[] = [];
  const spanEnd: number[] = [];
  let index = 0;
  for (const char of text) {
    const piece = (nfkc ? char.normalize("NFKC") : char).toUpperCase();
    for (let i = 0; i < piece.length; i++) {
      spanStart.push(index);
      spanEnd.push(index + char.length);
    }
    folded += piece;
    index += char.length;
  }
  const spans: Array<[number, number]> = [];
  for (const needle of foldedNeedles) {
    if (needle.length < MIN_CREDENTIAL_COMPONENT) continue;
    let from = 0;
    for (;;) {
      const at = folded.indexOf(needle, from);
      if (at === -1) break;
      spans.push([spanStart[at], spanEnd[at + needle.length - 1]]);
      from = at + 1;
    }
  }
  return spans;
}

/** Fold a needle the same way foldedNeedleSpans folds the text. */
function foldNeedle(needle: string, nfkc: boolean): string {
  // NFKC is the identity on pure ASCII, and ASCII upper-casing is
  // per-character; the fast path keeps folding the tens of
  // thousands of chunk needles of a huge component cheap.
  if (!/[^\x00-\x7f]/.test(needle)) return needle.toUpperCase();
  return [...needle]
    .map((char) => (nfkc ? char.normalize("NFKC") : char).toUpperCase())
    .join("");
}

/**
 * Shortest skeleton (letters/digits only) searched for
 * separator-interleaved echoes. Below 6 alphanumeric characters a
 * spelled-out match (`a b c d`) is too likely to be ordinary text;
 * shorter components still scrub in their plain and encoded forms.
 */
const MIN_SKELETON_NEEDLE = 6;

/**
 * Widest separator run allowed between two characters of a
 * skeleton match, counted in characters (code points), not UTF-16
 * code units: five emoji between two secret characters are a run
 * of 5, not 10. One separator character is the interleaved form;
 * a few allow `S - E - C` or a stacked combining sequence, while
 * the cap keeps a match from spanning unrelated text that merely
 * contains the secret's characters far apart.
 */
const MAX_SEPARATOR_GAP = 8;

/**
 * Work budget for one skeleton search (needles × text length).
 * Past it — a huge component echoed in a huge text — the search is
 * skipped for that pass rather than stalling the CLI; the regex
 * patterns and literal needles still scrub the plain echo. This
 * mirrors the pattern-source budget's literal-only fallback.
 */
const MAX_SKELETON_SEARCH = 32 * 1024 * 1024;

/** Skeleton form of one character: NFKC-folded letters/digits only. */
function skeletonFoldChar(char: string): string {
  const folded = char.normalize("NFKC").toUpperCase();
  let kept = "";
  for (const part of folded) {
    if (/[\p{L}\p{N}]/u.test(part)) kept += part;
  }
  return kept;
}

/** Skeleton form of a needle, as skeletonNeedleSpans folds text. */
function skeletonizeNeedle(needle: string): string {
  // Pure-ASCII needles (the overwhelming majority: base64, hex,
  // ordinary keys) skeletonize with one regex pass instead of
  // per-character normalization.
  if (!/[^\x00-\x7f]/.test(needle)) {
    return needle.replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  }
  return [...needle].map(skeletonFoldChar).join("");
}

/**
 * Find spans of `text` whose skeleton — letters and digits only,
 * NFKC-folded and case-folded, with an index map back to the
 * original — contains a skeleton needle, with at most
 * MAX_SEPARATOR_GAP separator characters between consecutive
 * matched characters. This catches a secret (or its base64/hex/
 * base32 form, whose needles are registered too) spelled out with
 * a separator between its characters: tab, NBSP and the other
 * Unicode spaces, combining marks, private-use and noncharacter
 * code points, punctuation (`S-E-C-R-E-T`, grouped base64 with
 * hyphens or dots, hex grouped with `/` or `|`), symbols, format
 * and control characters — anything that is not a letter or digit.
 * A letter or digit used as the separator is not caught here
 * (escape-sequence final bytes are the sanitizer's job, and the
 * second pipeline pass then sees the reassembled secret).
 */
function skeletonNeedleSpans(
  text: string,
  skeletonNeedles: readonly string[],
): Array<[number, number]> {
  if (skeletonNeedles.length === 0) return [];
  if (skeletonNeedles.length * text.length > MAX_SKELETON_SEARCH) {
    return [];
  }
  let skeleton = "";
  const spanStart: number[] = [];
  const spanEnd: number[] = [];
  // Code-point ordinal of the source character behind each skeleton
  // character, so the separator gap below is measured in characters
  // (an emoji separator counts once), not UTF-16 code units.
  const spanOrdinal: number[] = [];
  let index = 0;
  let ordinal = 0;
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    const piece =
      code < 128
        ? /[A-Za-z0-9]/.test(char)
          ? char.toUpperCase()
          : ""
        : skeletonFoldChar(char);
    for (let i = 0; i < piece.length; i++) {
      spanStart.push(index);
      spanEnd.push(index + char.length);
      spanOrdinal.push(ordinal);
    }
    skeleton += piece;
    index += char.length;
    ordinal++;
  }
  if (skeleton.length < MIN_SKELETON_NEEDLE) return [];
  const present = new Set(skeleton);
  const spans: Array<[number, number]> = [];
  for (const needle of skeletonNeedles) {
    if (!present.has(needle[0])) continue;
    let from = 0;
    for (;;) {
      const at = skeleton.indexOf(needle, from);
      if (at === -1) break;
      from = at + 1;
      let withinGap = true;
      for (let i = 0; i + 1 < needle.length; i++) {
        // Separator characters between the two matched characters:
        // ordinal distance minus the matched character itself. Two
        // skeleton characters folded from one source character
        // (a ligature) have distance 0 and no separator between.
        if (spanOrdinal[at + i + 1] - spanOrdinal[at + i] - 1 > MAX_SEPARATOR_GAP) {
          withinGap = false;
          break;
        }
      }
      if (withinGap) {
        spans.push([spanStart[at], spanEnd[at + needle.length - 1]]);
      }
    }
  }
  return spans;
}

/**
 * Decoded-echo pass. Two echo families cannot be caught by the
 * per-character patterns without exploding the pattern budget:
 *
 * 1. A character-encoded spelling of an encoded form — the whole
 *    `0x53, 0x45, ...` byte list percent-encoded, spelled with
 *    JSON `\uXXXX` / `\xXX` / octal escapes, HTML entities,
 *    quoted-printable `=XX`, or fullwidth characters. The
 *    per-character pattern for the hex form requires the hex
 *    digits (in some echoed form) to be adjacent modulo
 *    separators, but here the `0x` prefixes and separators are
 *    encoded too, so nothing matches and the list leaks whole.
 * 2. A re-encoded encoded form — `base64(base64(secret))`,
 *    `hex(hex(secret))`, `base64(hex(secret))`,
 *    `hex(base64(secret))`, and the base32/base58 combinations.
 *    Registering every second-level encoding as a pattern would
 *    multiply the pattern set; decoding candidate tokens in the
 *    text and checking whether the decoding contains a registered
 *    needle (the secret or one of its single-encoded forms) is
 *    cheaper and covers surrounding context for free
 *    (`base64("xx" + base64(secret))` decodes to text containing
 *    the inner encoding).
 *
 * The pass therefore character-decodes the text (percent, `%u`,
 * `\u`/`\x`/octal/short escapes, HTML entities, quoted-printable,
 * NFKC/fullwidth — repeatedly, so double percent-encoding also
 * resolves), searches each decoded level for needles and hex
 * chunk patterns with spans mapped back to the original text,
 * and token-decodes base64/hex/base32/base58 tokens (contiguous
 * spellings, plus separator-grouped and `0x` hex) recursively up
 * to a bounded number of layers. Decoded content is also searched
 * by skeleton (and after sanitizing), so a grouped,
 * separator-spelled, or escape-interleaved inner form is caught
 * even though it contains no contiguous needle. A token is
 * replaced whole only
 * when a decoding actually contains credential material, so
 * ordinary base64 program data and program IDs in logs survive.
 * Work is budgeted (text size, token count, decoded bytes,
 * needle-automaton size); past a budget the pass stops and the
 * pattern/skeleton/literal searches still scrub the plain echo.
 */

const MAX_DECODED_ECHO_TEXT = 1024 * 1024;
const MAX_CHAR_DECODE_ROUNDS = 4;
const MAX_TOKEN_DECODE_LAYERS = 3;
const MAX_DECODED_TOKENS = 8192;
const MAX_DECODED_BYTES = 2 * 1024 * 1024;
const MAX_NEEDLE_AUTOMATON_CHARS = 4 * 1024 * 1024;

/** Named HTML entities by name, for the character decoder. */
const HTML_ENTITY_BY_NAME = new Map(
  Object.entries(HTML_NAMED_ENTITIES).map(([char, entity]) => [
    entity.slice(1, -1),
    char,
  ]),
);
for (const [char, entity] of Object.entries(HTML_NAMED_ENTITY_ALIASES)) {
  HTML_ENTITY_BY_NAME.set(entity.slice(1, -1), char);
}
const HTML_ENTITY_NAMES = [...HTML_ENTITY_BY_NAME.keys()].sort(
  (a, b) => b.length - a.length,
);

interface CharDecodedText {
  text: string;
  /** Original span behind each output code unit. */
  start: number[];
  end: number[];
  changed: boolean;
}

/**
 * Decode character-level encodings in `input` one round:
 * percent-escapes (byte-wise, so ASCII spellings resolve exactly),
 * `%uXXXX`, JSON `\uXXXX`/`\u{XXXX}` and short escapes, `\xXX`,
 * octal byte escapes, HTML numeric and common named entities
 * (semicolon optional), quoted-printable `=XX` and soft breaks,
 * and NFKC normalization (fullwidth and other compatibility
 * forms). Mixed spellings decode in the same round. The index
 * map lets a match in the decoded text replace exactly the
 * encoded span in the original.
 */
function decodeCharEncodings(input: string): CharDecodedText {
  let text = "";
  const start: number[] = [];
  const end: number[] = [];
  let changed = false;
  const emit = (piece: string, from: number, to: number) => {
    text += piece;
    for (let i = 0; i < piece.length; i++) {
      start.push(from);
      end.push(to);
    }
  };
  const shortEscapes: Record<string, string> = {
    n: "\n", r: "\r", t: "\t", b: "\b", f: "\f",
    "/": "/", '"': '"', "\\": "\\",
  };
  // Consecutive byte escapes (percent, \x, octal, quoted-printable)
  // spell bytes, and a non-ASCII secret's bytes are UTF-8: buffer
  // them and decode as UTF-8 when the run ends, so a minimal-octal
  // spelling of `café` reassembles instead of leaving latin1
  // fragments (`Ã©`) that no needle matches. A run that is not
  // valid UTF-8 falls back to one latin1 character per byte.
  const pendingBytes: Array<{ byte: number; from: number; to: number }> = [];
  const flushBytes = () => {
    if (pendingBytes.length === 0) return;
    const bytes = Buffer.from(pendingBytes.map((entry) => entry.byte));
    let decoded: string | null = null;
    try {
      decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      decoded = null;
    }
    if (decoded !== null) {
      emit(
        decoded,
        pendingBytes[0].from,
        pendingBytes[pendingBytes.length - 1].to,
      );
    } else {
      for (const entry of pendingBytes) {
        emit(String.fromCharCode(entry.byte), entry.from, entry.to);
      }
    }
    pendingBytes.length = 0;
  };
  let i = 0;
  while (i < input.length) {
    const char = input[i];
    // Quoted-printable soft line break.
    if (char === "=" && (input.startsWith("=\r\n", i) || input.startsWith("=\n", i))) {
      changed = true;
      i += input[i + 1] === "\r" ? 3 : 2;
      continue;
    }
    let piece: string | null = null;
    let consumed = 0;
    let byteEscape = false;
    let match: RegExpExecArray | null;
    if (char === "%") {
      if ((match = /^%[uU]([0-9A-Fa-f]{4})/.exec(input.slice(i, i + 6)))) {
        piece = String.fromCharCode(parseInt(match[1], 16));
        consumed = 6;
      } else if ((match = /^%([0-9A-Fa-f]{2})/.exec(input.slice(i, i + 3)))) {
        piece = String.fromCharCode(parseInt(match[1], 16));
        consumed = 3;
        byteEscape = true;
      }
    } else if (char === "\\") {
      const rest = input.slice(i, i + 10);
      if ((match = /^\\U([0-9A-Fa-f]{8})/.exec(rest))) {
        const code = parseInt(match[1], 16);
        if (code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff)) {
          piece = String.fromCodePoint(code);
          consumed = 10;
        }
      } else if ((match = /^\\[uU]\{([0-9A-Fa-f]{1,6})\}/.exec(rest))) {
        const code = parseInt(match[1], 16);
        if (code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff)) {
          piece = String.fromCodePoint(code);
          consumed = match[0].length;
        }
      } else if ((match = /^\\[uU]([0-9A-Fa-f]{4})/.exec(rest))) {
        piece = String.fromCharCode(parseInt(match[1], 16));
        consumed = 6;
      } else if ((match = /^\\[xX]([0-9A-Fa-f]{2})/.exec(rest))) {
        piece = String.fromCharCode(parseInt(match[1], 16));
        consumed = 4;
        byteEscape = true;
      } else if ((match = /^\\([0-7]{1,3})/.exec(rest))) {
        piece = String.fromCharCode(parseInt(match[1], 8) & 0xff);
        consumed = 1 + match[1].length;
        byteEscape = true;
      } else if (i + 1 < input.length && input[i + 1] in shortEscapes) {
        piece = shortEscapes[input[i + 1]];
        consumed = 2;
      }
    } else if (char === "&") {
      const rest = input.slice(i, i + 12);
      if ((match = /^&#([0-9]+);?/.exec(rest))) {
        const code = parseInt(match[1], 10);
        if (code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff)) {
          piece = String.fromCodePoint(code);
          consumed = match[0].length;
        }
      } else if ((match = /^&#[xX]([0-9A-Fa-f]+);?/.exec(rest))) {
        const code = parseInt(match[1], 16);
        if (code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff)) {
          piece = String.fromCodePoint(code);
          consumed = match[0].length;
        }
      } else {
        // Named entity, semicolon optional when the next character
        // cannot extend the name (`&comma0x45`).
        for (const name of HTML_ENTITY_NAMES) {
          if (!input.startsWith(`&${name}`, i)) continue;
          const after = input[i + 1 + name.length];
          if (after === ";") {
            piece = HTML_ENTITY_BY_NAME.get(name) ?? null;
            consumed = name.length + 2;
          } else if (after === undefined || !/[A-Za-z]/.test(after)) {
            piece = HTML_ENTITY_BY_NAME.get(name) ?? null;
            consumed = name.length + 1;
          }
          if (piece !== null) break;
        }
      }
    } else if (char === "=") {
      if ((match = /^=([0-9A-Fa-f]{2})/.exec(input.slice(i, i + 3)))) {
        piece = String.fromCharCode(parseInt(match[1], 16));
        consumed = 3;
        byteEscape = true;
      }
    }
    if (piece !== null) {
      if (byteEscape) {
        pendingBytes.push({
          byte: piece.charCodeAt(0),
          from: i,
          to: i + consumed,
        });
      } else {
        flushBytes();
        emit(piece, i, i + consumed);
      }
      changed = true;
      i += consumed;
      continue;
    }
    flushBytes();
    const code = input.codePointAt(i) ?? 0;
    const raw = String.fromCodePoint(code);
    const normalized = code < 128 ? raw : raw.normalize("NFKC");
    if (normalized !== raw) changed = true;
    emit(normalized, i, i + raw.length);
    i += raw.length;
  }
  flushBytes();
  return { text, start, end, changed };
}

/** Aho-Corasick automaton over the decoded-echo needles. */
interface NeedleAutomaton {
  next: Array<Map<string, number>>;
  fail: number[];
  /** Longest needle ending at this state (via failure links too). */
  out: number[];
}

function buildNeedleAutomaton(needles: readonly string[]): NeedleAutomaton | null {
  if (needles.length === 0) return null;
  let total = 0;
  for (const needle of needles) total += needle.length;
  if (total > MAX_NEEDLE_AUTOMATON_CHARS) return null;
  const next: Array<Map<string, number>> = [new Map()];
  const fail: number[] = [0];
  const out: number[] = [0];
  for (const needle of needles) {
    let state = 0;
    for (let i = 0; i < needle.length; i++) {
      const char = needle[i];
      let target = next[state].get(char);
      if (target === undefined) {
        target = next.length;
        next[state].set(char, target);
        next.push(new Map());
        fail.push(0);
        out.push(0);
      }
      state = target;
    }
    out[state] = Math.max(out[state], needle.length);
  }
  const queue: number[] = [];
  for (const target of next[0].values()) queue.push(target);
  for (let head = 0; head < queue.length; head++) {
    const state = queue[head];
    out[state] = Math.max(out[state], out[fail[state]]);
    for (const [char, target] of next[state]) {
      let fallback = fail[state];
      while (fallback !== 0 && !next[fallback].has(char)) {
        fallback = fail[fallback];
      }
      fail[target] = next[fallback].get(char) ?? 0;
      queue.push(target);
    }
  }
  return { next, fail, out };
}

/** Spans of needle matches in `text` (ASCII case-insensitive). */
function automatonSpans(
  automaton: NeedleAutomaton,
  text: string,
): Array<[number, number]> {
  const upper = asciiUpper(text);
  const spans: Array<[number, number]> = [];
  let state = 0;
  for (let i = 0; i < upper.length; i++) {
    const char = upper[i];
    while (state !== 0 && !automaton.next[state].has(char)) {
      state = automaton.fail[state];
    }
    state = automaton.next[state].get(char) ?? 0;
    const length = automaton.out[state];
    if (length > 0) spans.push([i - length + 1, i + 1]);
  }
  return spans;
}

function automatonContains(automaton: NeedleAutomaton, text: string): boolean {
  const upper = asciiUpper(text);
  let state = 0;
  for (let i = 0; i < upper.length; i++) {
    const char = upper[i];
    while (state !== 0 && !automaton.next[state].has(char)) {
      state = automaton.fail[state];
    }
    state = automaton.next[state].get(char) ?? 0;
    if (automaton.out[state] > 0) return true;
  }
  return false;
}

/** Decode a base32/base32hex token core, or return null. */
function decodeBase32Token(core: string, alphabet: string): Buffer | null {
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of core) {
    const index = alphabet.indexOf(char);
    if (index === -1) return null;
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
      value &= (1 << bits) - 1;
    }
  }
  return Buffer.from(bytes);
}

/**
 * Text interpretations of decoded bytes: latin1 (ASCII bytes
 * preserved exactly, which is what needle search needs) plus
 * UTF-16LE/BE. The UTF-16 forms matter for
 * `base64(utf16("Bearer " + secret))`, whose latin1 form
 * interleaves NULs between the secret's characters, so the needle
 * only appears when the bytes are read as UTF-16 text.
 */
function byteDecodings(bytes: Buffer): string[] {
  // UTF-8 as well as latin1: an inner form spelled with Unicode
  // separators (zero-width, NBSP, fullwidth) only reassembles when
  // its bytes are read as UTF-8 text; latin1 leaves the separator
  // bytes as stray letters that pollute the skeleton search.
  const decodings = [bytes.toString("latin1"), bytes.toString("utf8")];
  if (bytes.length >= 8 && bytes.length % 2 === 0) {
    decodings.push(bytes.toString("utf16le"));
    const swapped = Buffer.alloc(bytes.length);
    for (let i = 0; i + 1 < bytes.length; i += 2) {
      swapped[i] = bytes[i + 1];
      swapped[i + 1] = bytes[i];
    }
    decodings.push(swapped.toString("utf16le"));
  }
  return [...new Set(decodings)];
}

/**
 * Plausible decodings of one contiguous token. A decoding is only
 * offered when re-encoding it reproduces the token, so ordinary
 * words and program IDs rarely produce candidate content at all.
 */
function tokenDecodings(token: string): string[] {
  const decodings: string[] = [];
  const seen = new Set<string>();
  const push = (bytes: Buffer | null) => {
    if (!bytes || bytes.length < 4) return;
    for (const text of byteDecodings(bytes)) {
      if (!seen.has(text)) {
        seen.add(text);
        decodings.push(text);
      }
    }
  };
  if (/^[0-9A-Fa-f]+$/.test(token) && token.length % 2 === 0) {
    push(Buffer.from(token, "hex"));
  }
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(token)) {
    const core = token.replace(/=+$/, "");
    if (core.length % 4 !== 1) {
      const standard = core.replace(/-/g, "+").replace(/_/g, "/");
      const bytes = Buffer.from(standard, "base64");
      if (bytes.toString("base64").replace(/=+$/, "") === standard) {
        push(bytes);
      }
    }
  }
  const base32Core = token.replace(/=+$/, "").toUpperCase();
  for (const alphabet of [
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
    "0123456789ABCDEFGHIJKLMNOPQRSTUV",
  ]) {
    if (![...base32Core].every((char) => alphabet.includes(char))) continue;
    const bytes = decodeBase32Token(base32Core, alphabet);
    if (
      bytes &&
      encodeBase32(bytes, alphabet).replace(/=+$/, "") === base32Core
    ) {
      push(bytes);
    }
  }
  if (/^[1-9A-HJ-NP-Za-km-z]+$/.test(token) && token.length <= 4096) {
    const bytes = decodeBase58(token);
    if (bytes && encodeBase58(Buffer.from(bytes)) === token) {
      push(Buffer.from(bytes));
    }
  }
  return decodings;
}

/** Mostly printable ASCII: an inner encoding layer looks like this. */
function isMostlyPrintableAscii(text: string): boolean {
  if (text.length === 0) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code >= 0x20 && code <= 0x7e) || code === 0x09 || code === 0x0a || code === 0x0d) {
      printable++;
    }
  }
  return printable / text.length >= 0.9;
}

/**
 * Spans of `text` that are decoded echoes of credential material:
 * character-encoded spellings of the secret/its encoded forms
 * (found by searching character-decoded levels) and tokens whose
 * base64/hex/base32/base58 decoding — recursively, up to
 * MAX_TOKEN_DECODE_LAYERS layers — contains a needle or a hex
 * byte list. See the decoded-echo pass comment above.
 */
function decodedEchoSpans(
  text: string,
  automaton: NeedleAutomaton | null,
  decodedHexPatterns: readonly RegExp[],
  skeletonNeedles: readonly string[],
): Array<[number, number]> {
  if ((!automaton && decodedHexPatterns.length === 0) || text.length === 0) {
    return [];
  }
  if (text.length > MAX_DECODED_ECHO_TEXT) return [];
  const spans: Array<[number, number]> = [];
  const budget = { tokens: 0, decodedChars: 0 };
  const budgetLeft = () =>
    budget.tokens <= MAX_DECODED_TOKENS &&
    budget.decodedChars <= MAX_DECODED_BYTES;

  const hexPatternSpans = (content: string): Array<[number, number]> => {
    const found: Array<[number, number]> = [];
    for (const pattern of decodedHexPatterns) {
      pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(content)) !== null) {
        if (match[0].length === 0) {
          pattern.lastIndex++;
          continue;
        }
        found.push([match.index, match.index + match[0].length]);
        pattern.lastIndex = match.index + 1;
      }
    }
    return found;
  };
  const hexPatternContains = (content: string): boolean => {
    // The plain contiguous hex form is a needle and is caught by
    // the automaton; the patterns are needed for `0x` lists and
    // separator-grouped hex, both of which contain a separator.
    if (!/0[xX]|[0-9A-Fa-f]{2}[^A-Za-z0-9]/.test(content)) return false;
    for (const pattern of decodedHexPatterns) {
      pattern.lastIndex = 0;
      if (pattern.test(content)) return true;
    }
    return false;
  };
  // A grouped or separator-spelled inner form (`base64("UzNj-...")`,
  // `base64("S-E-C-R-E-T")`) contains no contiguous needle, but its
  // skeleton is the secret's (or the inner encoding's) skeleton.
  // The same holds after sanitizing an escape-interleaved inner
  // form (`base64("ESC[31mS ESC[31mE ...")`), whose CSI parameter
  // bytes pollute the skeleton until the sequences are stripped.
  const skeletonCache = new Map<string, boolean>();
  const skeletonContains = (content: string): boolean => {
    if (skeletonNeedles.length === 0 || content.length < MIN_SKELETON_NEEDLE) {
      return false;
    }
    // Contiguous alphanumeric content is the automaton's job; the
    // skeleton search is for spellings with separators in them.
    if (!/[^A-Za-z0-9]/.test(content)) return false;
    const cached =
      content.length <= 4096 ? skeletonCache.get(content) : undefined;
    if (cached !== undefined) return cached;
    const found = skeletonNeedleSpans(content, skeletonNeedles).length > 0;
    if (content.length <= 4096 && skeletonCache.size < 1024) {
      skeletonCache.set(content, found);
    }
    return found;
  };
  const spelledContainsSecret = (content: string): boolean => {
    if (skeletonContains(content)) return true;
    const sanitized = sanitizeTerminalText(content);
    return (
      sanitized !== content &&
      ((automaton !== null && automatonContains(automaton, sanitized)) ||
        skeletonContains(sanitized))
    );
  };
  const contentContainsSecret = (content: string, tokenLayer: number): boolean => {
    if (automaton && automatonContains(automaton, content)) return true;
    if (hexPatternContains(content)) return true;
    if (spelledContainsSecret(content)) return true;
    // Deeper decoding only makes sense for printable inner layers;
    // binary program data that happens to decode from a token is
    // not an encoding of an encoding.
    if (!isMostlyPrintableAscii(content)) return false;
    let current = content;
    for (let round = 0; round < MAX_CHAR_DECODE_ROUNDS; round++) {
      const decoded = decodeCharEncodings(current);
      if (!decoded.changed) break;
      current = decoded.text;
      if (automaton && automatonContains(automaton, current)) return true;
      if (hexPatternContains(current)) return true;
      if (spelledContainsSecret(current)) return true;
      if (
        tokenLayer < MAX_TOKEN_DECODE_LAYERS &&
        tokenScanContains(current, tokenLayer)
      ) {
        return true;
      }
    }
    return (
      tokenLayer < MAX_TOKEN_DECODE_LAYERS &&
      tokenScanContains(content, tokenLayer)
    );
  };
  const scanTokens = (
    content: string,
    visit: (start: number, end: number, decodings: string[]) => boolean,
  ): boolean => {
    const visited = new Set<string>();
    const consider = (start: number, end: number, decodings: string[]) => {
      const key = `${start}:${end}`;
      if (visited.has(key) || decodings.length === 0) return false;
      visited.add(key);
      budget.tokens++;
      for (const decoding of decodings) budget.decodedChars += decoding.length;
      if (!budgetLeft()) return false;
      return visit(start, end, decodings);
    };
    // Contiguous tokens: base64/base32/base58/hex spellings.
    // Padding: up to 2 for base64, up to 6 for base32.
    const tokenPattern = /[A-Za-z0-9+/_-]{8,}={0,6}/g;
    let match: RegExpExecArray | null;
    while ((match = tokenPattern.exec(content)) !== null) {
      if (!budgetLeft()) return false;
      if (match[0].length > 65536) continue;
      if (
        consider(match.index, match.index + match[0].length, tokenDecodings(match[0]))
      ) {
        return true;
      }
    }
    // Separator-grouped and `0x` hex byte lists as an outer layer
    // (`0x35, 0x33, ...` encoding an inner encoding's text).
    const hexListPattern =
      /(?:0[xX][0-9A-Fa-f]{2}(?:[^A-Za-z0-9]+0[xX][0-9A-Fa-f]{2})+)|(?:[0-9A-Fa-f]{2}(?:[^A-Za-z0-9]+[0-9A-Fa-f]{2}){3,})/g;
    while ((match = hexListPattern.exec(content)) !== null) {
      if (!budgetLeft()) return false;
      if (match[0].length > 65536) continue;
      const pairs = match[0].match(/[0-9A-Fa-f]{2}/g) ?? [];
      if (pairs.length < 4) continue;
      const decodings = byteDecodings(Buffer.from(pairs.join(""), "hex"));
      if (consider(match.index, match.index + match[0].length, decodings)) {
        return true;
      }
    }
    return false;
  };
  const tokenScanContains = (content: string, tokenLayer: number): boolean =>
    scanTokens(content, (_start, _end, decodings) =>
      decodings.some((decoding) =>
        contentContainsSecret(decoding, tokenLayer + 1),
      ),
    );

  type IndexMap = { start: number[]; end: number[] } | null;
  const mapSpan = (map: IndexMap, a: number, b: number): [number, number] =>
    map ? [map.start[a], map.end[b - 1]] : [a, b];
  const searchLevel = (content: string, map: IndexMap, hexPatterns: boolean) => {
    if (automaton) {
      for (const [a, b] of automatonSpans(automaton, content)) {
        spans.push(mapSpan(map, a, b));
      }
    }
    if (hexPatterns) {
      for (const [a, b] of hexPatternSpans(content)) {
        spans.push(mapSpan(map, a, b));
      }
    }
    if (map) {
      // Character-encoded grouped/separator-spelled forms: the
      // decoded level's skeleton contains the needle skeleton even
      // though no contiguous needle appears. (The original level
      // needs no skeleton search here; the main pipeline already
      // skeleton-searches it.)
      for (const [a, b] of skeletonNeedleSpans(content, skeletonNeedles)) {
        spans.push(mapSpan(map, a, b));
      }
      // Character-encoded escape-interleaved forms reassemble only
      // after sanitizing the decoded level. Sanitizing has no index
      // map, so locate the sanitized match's characters as a
      // subsequence of the decoded content (the secret's characters
      // in order, escapes between them) and scrub that span; if the
      // subsequence cannot be found (folding differences), scrub
      // the whole encoded span rather than leave it readable.
      const sanitized = sanitizeTerminalText(content);
      if (sanitized !== content) {
        const sanitizedSpans = [
          ...(automaton ? automatonSpans(automaton, sanitized) : []),
          ...skeletonNeedleSpans(sanitized, skeletonNeedles),
        ];
        const seenNeedleTexts = new Set<string>();
        for (const [a, b] of sanitizedSpans.slice(0, 128)) {
          const needleText = sanitized.slice(a, b);
          if (seenNeedleTexts.has(needleText)) continue;
          seenNeedleTexts.add(needleText);
          let first = -1;
          let last = -1;
          let j = 0;
          for (let i = 0; i < content.length && j < needleText.length; i++) {
            const char = content[i];
            const wanted = needleText[j];
            if (
              char === wanted ||
              (char.length === 1 &&
                wanted.length === 1 &&
                char.toLowerCase() === wanted.toLowerCase())
            ) {
              if (first === -1) first = i;
              last = i;
              j++;
            }
          }
          if (j === needleText.length && first !== -1) {
            spans.push(mapSpan(map, first, last + 1));
          } else {
            spans.push(mapSpan(map, 0, content.length));
          }
        }
      }
    }
    scanTokens(content, (start, end, decodings) => {
      if (
        decodings.some((decoding) => contentContainsSecret(decoding, 1))
      ) {
        spans.push(mapSpan(map, start, end));
      }
      return false;
    });
  };

  // Original level: needle and token search (the main patterns
  // already cover plain hex/`0x` spellings here).
  searchLevel(text, null, false);
  // Character-decoded levels, spans mapped back to the original.
  let current = text;
  let map: IndexMap = null;
  for (let round = 0; round < MAX_CHAR_DECODE_ROUNDS; round++) {
    const decoded = decodeCharEncodings(current);
    if (!decoded.changed) break;
    const composed: IndexMap = map
      ? {
          start: decoded.start.map((at) => (map as { start: number[] }).start[at]),
          end: decoded.end.map((at) => (map as { end: number[] }).end[at - 1]),
        }
      : { start: decoded.start, end: decoded.end };
    searchLevel(decoded.text, composed, true);
    current = decoded.text;
    map = composed;
    if (!budgetLeft()) break;
  }
  return spans;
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
 *
 * The pipeline is redact → sanitize → redact, and the order is the
 * security property: sanitizing removes escape sequences and
 * invisible/format characters, so a secret with escapes or
 * zero-width characters interleaved between its characters is only
 * recognizable *after* sanitizing reassembles it. Redacting first
 * catches the plain and encoded forms before sanitizing can disturb
 * them (an OSC hyperlink wrapping a key, say); sanitizing then
 * strips the terminal attacks; the second redaction scrubs whatever
 * the stripping reassembled. The output is therefore both
 * terminal-safe and credential-free, and callers must not sanitize
 * again afterwards expecting more safety — there is nothing left
 * for a later sanitize to remove, and redaction has already run on
 * the sanitized text.
 */
export function createRpcRedactor(url: string): (text: string) => string {
  const {
    patterns,
    needles,
    skeletonNeedles,
    literalNeedles,
    decodedHexPatterns,
    tokenNeedles,
  } = url
    ? credentialPatterns(url)
    : {
        patterns: [],
        needles: [],
        skeletonNeedles: [],
        literalNeedles: [],
        decodedHexPatterns: [],
        tokenNeedles: [],
      };
  const needleAutomaton = buildNeedleAutomaton(tokenNeedles);
  const foldedNeedles = [...new Set(needles.map((n) => foldNeedle(n, true)))];
  const foldedLiteralNeedles = [
    ...new Set(literalNeedles.map((n) => foldNeedle(n, false))),
  ];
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
  const applyPatterns = (input: string, neutralizePlaceholders: boolean) => {
    // Placeholders keep the inserted `<redacted>` markers and the
    // redacted URL's host from being re-scrubbed by later patterns
    // (a credential component equal to a host label must not mangle
    // the very host we chose to keep). Placeholder characters
    // already in the original input are neutralized first; the
    // second pipeline pass must preserve our own placeholders.
    let result = neutralizePlaceholders
      ? input.replace(/[\ue000\ue001]/g, "�")
      : input;
    if (url) result = result.split(url).join(REDACTED_URL_PLACEHOLDER);
    if (pathname.length > 1) result = result.split(pathname).join("/");
    if (search.length > 1) result = result.split(search).join("");
    // NFKC-variant spans first, then every regex pattern and literal
    // needle matched against the same snapshot and merged (see
    // replaceSpans): sequential replacement strands fragments of a
    // long periodic secret between placeholders.
    result = replaceSpans(
      result,
      foldedNeedleSpans(result, foldedNeedles, true),
      REDACTED_PLACEHOLDER,
    );
    const spans: Array<[number, number]> = [
      ...foldedNeedleSpans(result, foldedLiteralNeedles, false),
      // Separator-interleaved echoes (`S E C R E T`, tab/NBSP/
      // combining-mark/private-use separators, grouped encodings)
      // share the secret's skeleton; see skeletonNeedleSpans.
      ...skeletonNeedleSpans(result, skeletonNeedles),
      // Character-encoded spellings of encoded forms (a
      // percent-encoded `0x` byte list) and re-encoded forms
      // (`base64(base64(secret))` and friends); see
      // decodedEchoSpans.
      ...decodedEchoSpans(
        result,
        needleAutomaton,
        decodedHexPatterns,
        skeletonNeedles,
      ),
    ];
    for (const pattern of patterns) {
      pattern.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      // Overlapping search: after a match, resume one character
      // past its start, not past its end. A chunk pattern of a
      // periodic long secret first matches at a phase-shifted
      // offset (`Ab1Ab1...`: the second chunk matches at offset 2,
      // not at its true offset), and a non-overlapping search then
      // jumps over the true occurrence and strands the secret's
      // tail. Matches arrive in start order, so overlapping or
      // adjacent matches merge into one span as they are found,
      // keeping the span list small however dense the matches are.
      let mergedStart = -1;
      let mergedEnd = -1;
      while ((match = pattern.regex.exec(result)) !== null) {
        if (match[0].length === 0) {
          pattern.regex.lastIndex++;
          continue;
        }
        const start = match.index;
        const end = start + match[0].length;
        if (mergedStart !== -1 && start <= mergedEnd) {
          mergedEnd = Math.max(mergedEnd, end);
        } else {
          if (mergedStart !== -1) spans.push([mergedStart, mergedEnd]);
          mergedStart = start;
          mergedEnd = end;
        }
        pattern.regex.lastIndex = start + 1;
      }
      if (mergedStart !== -1) spans.push([mergedStart, mergedEnd]);
    }
    // A skeleton span ends at the last letter/digit, so grouped or
    // space-separated base64 scrubbed by skeleton would strand its
    // `==` padding. Extend spans over trailing padding (plain or
    // percent-encoded) that is not followed by more token text.
    for (const span of spans) {
      let end = span[1];
      for (let count = 0; count < 6; count++) {
        if (result[end] === "=") end++;
        else if (/^%3[dD]/.test(result.slice(end, end + 3))) end += 3;
        else break;
      }
      if (end > span[1] && !/[A-Za-z0-9]/.test(result[end] ?? "")) {
        span[1] = end;
      }
    }
    return replaceSpans(result, spans, REDACTED_PLACEHOLDER);
  };
  return (text: string): string => {
    const firstPass = applyPatterns(text, true);
    const sanitized = sanitizeTerminalText(firstPass);
    const secondPass = applyPatterns(sanitized, false);
    return secondPass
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
