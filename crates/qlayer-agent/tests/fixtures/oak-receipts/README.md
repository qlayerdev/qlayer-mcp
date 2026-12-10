# Oak approval-receipt fixtures

Generated 2026-12-09 by running Oak 0.5.2's own `ReceiptLog` (npm `@oakagentkit/addon@0.5.2`,
installed with `--ignore-scripts`) through `receipts.mjs`. No Oak code is in this directory;
only the log it wrote, and tampered copies of that log.

- **Not a user's genuine receipt.** The three records are a `declined`, a `refused` and a
  `declined` decision on chain 46630, with the made-up tool name `qlayer_fixture`. Nothing was
  approved, signed or sent. A user's genuine receipt has not been tested yet (O01 in
  `docs/TEST_MATRIX.md`).
- `variants.mjs` builds the tampered copies and asks Oak's own loader to judge each one;
  the results are in `oak-loader-verdicts.txt`. QLAYER's verifier (`src/oak.rs`) is written
  independently from the log format and reaches the same verdict on every file.

| File | Change | Oak 0.5.2 loader | QLAYER |
|---|---|---|---|
| `valid.jsonl` | none | accepted | chain intact |
| `single-receipt.json` | line 1 alone, no newline | n/a | self-hash matches |
| `edited-field.jsonl` | line 2 `refused` → `approved`, hash kept | rejected | line 2: hash mismatch |
| `rehashed-middle.jsonl` | line 2 edited and re-hashed | rejected | line 3: previousHash |
| `dropped-line.jsonl` | line 2 removed | rejected | line 2: sequence |
| `reordered.jsonl` | lines 2 and 3 swapped | rejected | line 2: sequence |
| `truncated.jsonl` | last 40 bytes cut | rejected | incomplete last line |
| `forged-full-rewrite.jsonl` | line 1 → `approved`, whole chain re-linked | **accepted** | **chain intact** |

The last row is the point: the chain carries no issuer signature, so anyone who can write the
file can rewrite all of it. An intact chain is consistency, not provenance.
