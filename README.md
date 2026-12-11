# solana-tx-inspector

A TypeScript command-line tool to inspect and summarize Solana transactions
and accounts through any Solana JSON-RPC endpoint. It turns the raw RPC response
into a readable summary: status, slot, block time, fee, compute units,
programs called (with names for well-known programs), SOL and token balance
changes, and program logs.

Built with [`@solana/web3.js`](https://www.npmjs.com/package/@solana/web3.js)
(1.x) and strict TypeScript. No API key is required — it defaults to the
public mainnet RPC endpoint.

## Features

- **`tx <signature>`** — summarize a transaction:
  - status (`success` / `failed`, with the RPC error object when failed;
    `unknown` when the RPC returns no transaction metadata, in which case
    the fee is reported as unavailable rather than zero)
  - slot, block time (UTC), fee in lamports and SOL, compute units consumed
  - programs called, split into outer instructions and inner (CPI) calls
    and deduplicated per kind (each program appears at most once as outer
    and once as inner, outer first), with human-readable names for
    well-known programs (System, SPL Token, Token-2022, Associated Token
    Account, Compute Budget, Memo, the BPF loaders, Jupiter v6, Orca
    Whirlpools, Raydium, and more)
  - per-account SOL balance changes (pre / post / delta; unchanged
    accounts are omitted)
  - per-account token balance changes (mint, owner, raw amounts, and exact
    UI amounts as decimal strings — never floats, so 1 raw unit at 9
    decimals prints as `0.000000001`; zero changes are omitted, and a token
    account closed and reinitialized for a different mint within the same
    transaction is reported as two entries, one per mint)
  - program logs, neatly truncated in the middle when long (never truncated
    in `--json` output)
  - supports legacy, v0, and v1 transactions
- **`account <address>`** — show an account's owner program, balance in
  lamports and SOL, executable flag, data length, and rent epoch
  (the u64::MAX rent-exempt sentinel is reported exactly).
- **`--json`** output for scripting, **`--rpc <url>`** to target any cluster
  or provider (including endpoints with userinfo,
  `https://user:pass@host`, which is sent as an `Authorization: Basic`
  header), and friendly validation errors with non-zero exit codes for
  malformed signatures/addresses. Options may appear before or after the
  command, and `--rpc=<url>` is accepted too.
- **30-second timeout** on each RPC request, so a hung endpoint cannot hang
  the CLI, and no automatic retry on HTTP 429 — a rate-limited endpoint
  fails once, promptly. Error messages redact the RPC URL to its scheme
  and host, and credential components (userinfo and its base64 forms —
  `user:pass` together and the username and password separately, in
  standard and URL-safe alphabets, with or without padding — the last
  path segment, matrix-parameter and query/fragment names
  and values, including a bare query token with no `=`) are
  scrubbed as substrings from embedded error text too — in raw
  percent-encoded, decoded, and re-encoded forms, with percent-hex
  case free to mix per escape — so a provider API
  key echoed bare by an RPC error is redacted as well. Redaction covers
  components of at least 4 characters; it is a safety net for terminal
  output and logs, not a substitute for keeping keys secret.
- **Malformed RPC payloads are reported as such**, not printed or
  mislabeled as request failures: non-JSON bodies, schema mismatches,
  and out-of-range numeric fields (float/negative lamports, fee,
  balances, rent epoch, decimals, account index), non-base58
  mint/owner, non-decimal `uiAmountString`, duplicate token-balance
  entries for one account, token balances pointing outside the
  transaction's account keys, and decimals that change for the same
  mint (across sides or account indexes) all fail with a
  `malformed RPC response` error. Token UI amounts are computed exactly
  from the raw amount and decimals, so a missing `uiAmountString` still
  displays the exact value.

## Prerequisites

- Node.js >= 20.18.0
- npm

## Install and build

```bash
git clone https://github.com/w2yiannn-arch/solana-tx-inspector.git
cd solana-tx-inspector
npm install
npm run build
```

## Usage

```bash
# Inspect a transaction (defaults to mainnet-beta public RPC)
node dist/cli.js tx <signature>

# Inspect an account
node dist/cli.js account <address>

# Machine-readable output
node dist/cli.js account <address> --json

# Use a different cluster / RPC provider
node dist/cli.js tx <signature> --rpc https://api.devnet.solana.com

# Help
node dist/cli.js --help
```

After `npm link` (or a global install), the same commands are available as
`solana-tx-inspector tx ...` via the package `bin` entry.

### Options

| Option          | Description                                                     |
| --------------- | --------------------------------------------------------------- |
| `--rpc <url>`   | JSON-RPC endpoint (default: `https://api.mainnet-beta.solana.com`); userinfo is sent as an `Authorization: Basic` header |
| `--rpc=<url>`   | Same, in `--option=value` form                                  |
| `--json`        | Print machine-readable JSON instead of text (program logs are not truncated; errors are a `{"error": "..."}` object on stderr — except a not-found account, see below; `--help` always prints plain text) |
| `-h, --help`    | Show help                                                       |

Options may appear before or after the command (e.g.
`solana-tx-inspector --json tx <signature>`).

Exit codes: `0` when the inspection succeeded — including a transaction
whose own status is `failed` or `unknown` — and `1` for usage errors, a
transaction/account that was not found, or an RPC failure. One exception
to the `--json` error shape: a not-found **account** prints its summary
(`"exists": false`) to stdout — as JSON with `--json` — and still exits
`1`, rather than printing an `{"error": ...}` object to stderr. (A
not-found transaction does use the stderr error object.)

## Example: transaction

Real output from mainnet-beta (a swap transaction that invokes Jupiter
Aggregator v6, Orca Whirlpools, and Raydium CLMM via CPI; token changes and logs
trimmed for brevity — the full run also prints every token balance change and
the program logs, truncating long log output in the middle):

```bash
node dist/cli.js tx 5jNxGpBWKumaA4da83dHUs6eYnNgtDwxcQyVH7BV1cFkGW16dadmxka6v9uRis2FZPm6hhVhXsxub3t8nEBUGkJK
```

```text
Transaction: 5jNxGpBWKumaA4da83dHUs6eYnNgtDwxcQyVH7BV1cFkGW16dadmxka6v9uRis2FZPm6hhVhXsxub3t8nEBUGkJK
Status:      success
Slot:        480,161,256
Block time:  2026-12-11 10:01:28 UTC
Fee:         13,364 lamports (0.000013364 SOL)
Compute:     248,067 units

Programs called:
  [outer] SPL Token Program (TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA)
  [outer] Associated Token Account Program (ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL)
  [outer] 6Vo3245eszAb5wuqEMw8mGdbfRUdKbHhDHP5LcaGuTAB
  [inner] SPL Token Program (TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA)
  [inner] System Program (11111111111111111111111111111111)
  [inner] Jupiter Aggregator v6 (JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4)
  [inner] DRVSpZ2YUYYKgZP8XtLhAGtT1zYSCKzeHfb4DgRnrgqD
  [inner] Orca Whirlpools (whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc)
  [inner] Raydium CLMM (CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK)
  [inner] 6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P
  [inner] Token-2022 Program (TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb)

SOL balance changes:
  FHpcNSe6tb2n15bAdq4BkeYWGyZKFD7yLYrH92ng7wCT
    45.082875069 SOL -> 45.08210723 SOL  (-767,839 lamports (-0.000767839 SOL))
  G2oZrd1kAUrWE1E4YPZoMi9euBeGgvtKVj5CHSdwazx
    11.183288959 SOL -> 11.184043434 SOL  (+754,475 lamports (+0.000754475 SOL))
  5YxQFdt3Tr9zJLvkFccqXVUwhdTWJQc1fFg2YPbxvxeD
    1.887523639 SOL -> 1.887931283 SOL  (+407,644 lamports (+0.000407644 SOL))
  7CoLodcm9h4EAFKpcPbT34yk3MkpeWjsBqXVidfbrfQ7
    372.412522989 SOL -> 372.371376223 SOL  (-41,146,766 lamports (-0.041146766 SOL))
  9zuk9gdP3YBWD1H18ZjgEhrQD6p8E48oHVShK947W93f
    29.990022878 SOL -> 30.076507722 SOL  (+86,484,844 lamports (+0.086484844 SOL))
  BFAWVmF5aoALggQ9Y2RpTijpYKRESxcdNe6JDNZEpoxC
    4443.974726197 SOL -> 4443.928980475 SOL  (-45,745,722 lamports (-0.045745722 SOL))

Token balance changes:
  UUUXQdoC85FmgUgDMfYj3UsBWMLSjU7gVj4QmYGdMRx (mint Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB)
    75419.591288 -> 75414.608089 (raw 75419591288 -> 75414608089, 6 decimals)
    owner: UUUXQdoC85FmgUgDMfYj3UsBWMLSjU7gVj4QmYGdMRx
  2w6WUGXVeUPeGpJTUSNu4btbpMkFtmjrQgpKi149it7K (mint Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB)
    5898.518605 -> 5900.87815 (raw 5898518605 -> 5900878150, 6 decimals)
    owner: ExcBWu8fGPdJiaF1b1z3iEef38sjQJks8xvj6M85pPY6
  3F72P7DKhYUZtTtz7WcgTcqcTe8trr2z8TBRw2mVXtnr (mint EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v)
    319.027832 -> 319.040332 (raw 319027832 -> 319040332, 6 decimals)
    owner: KfHbT5Jrr5SV3CDkQVCLiSNWyVv5DmuVaCzbAHrzMFQ
  ... (further token balance changes trimmed) ...

Program logs:
  Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA invoke [1]
  Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA consumed 105 of 297869 compute units
  Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA success
  Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA invoke [1]
  Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA consumed 105 of 297764 compute units
  Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA success
  ... (remaining log lines trimmed) ...
```

## Example: account

Real output from mainnet-beta (the USDC mint account):

```bash
node dist/cli.js account EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v
```

```text
Account:     EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v
Owner:       SPL Token Program (TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA)
Balance:     564,001,705,209 lamports (564.001705209 SOL)
Executable:  no
Data length: 82 bytes
Rent epoch:  18446744073709551615 (rent-exempt)
```

The same account with `--json`:

```bash
node dist/cli.js account EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v --json
```

```json
{
  "address": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  "exists": true,
  "owner": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
  "ownerName": "SPL Token Program",
  "lamports": 564001705209,
  "sol": "564.001705209",
  "executable": false,
  "dataLength": 82,
  "rentEpoch": "18446744073709551615"
}
```

Note: account balances change over time, so re-running the account example
will show the current balance rather than the snapshot above. Transaction
output is immutable for a given signature.

## Tests

```bash
npm test
```

This builds the project and runs the unit tests (`node:test`, no extra test
framework) covering lamport/SOL formatting, base58 validation, log
truncation, known-program lookup, RPC-URL redaction (including bare
credential components echoed by RPC errors), `meta: null` handling, exact
token UI amounts, mint changes, malformed RPC payloads, userinfo/Basic-auth
endpoints, not-found behavior, the RPC timeout, and CLI argument parsing.
Several tests run against a local stub JSON-RPC server; no network or API
key is needed.

## Project structure

```text
src/
  cli.ts       Argument parsing, help text, and human-readable printing
  rpc.ts       RPC calls (@solana/web3.js, 30s timeout) and tx/account summaries
  format.ts    Lamport/SOL formatting, base58 validation, log truncation,
               RPC-URL redaction
  programs.ts  Well-known program ID -> name mapping
test/
  format.test.mjs     Unit tests for formatting and validation helpers
  inspector.test.mjs  Redaction, summary, timeout, and CLI parser tests
```

## Notes

- The public mainnet RPC is rate-limited and only keeps recent transaction
  history; for heavy use or old transactions, pass a provider endpoint with
  `--rpc`.
- Transactions are fetched with `maxSupportedTransactionVersion: 1`, so v1
  transactions (now live on mainnet) are summarized instead of erroring.
  This requires `@solana/web3.js` ^1.99.0 or later in the 1.x line, which is
  the floor declared in `package.json`.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Andriansyah.
