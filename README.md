# qlayer-mcp

A read-only MCP server for post-quantum signature verification. It checks QLP-001 proofs signed with Dilithium or Falcon, reads the QLAYER identity and proof registries on Robinhood Chain testnet, and reports whether an address has exposed its public key (testnet and mainnet). It can run next to [Oak Agent Kit](https://oakagentkit.org)'s MCP server and cross-check Oak's quantum-exposure report (see [Use with Oak's MCP server](#use-with-oaks-mcp-server)).

It cannot trade, transfer assets, sign on its own, read arbitrary files or URLs, or run other tools. Every check is reported separately. A missing check is reported as indeterminate, never as a pass.

> **Experimental, not audited.** Registries and signing are testnet only; on mainnet it only reads (key-exposure observation). Dilithium here is Cellframe DAP MODE_1 (pre-FIPS 204, not ML-DSA), and the Falcon implementation is not certified. Do not rely on it for anything of value.

## Use it in an MCP host

Prebuilt for Linux x86_64 (glibc 2.35+) and macOS on Apple silicon (13+). Needs Node 18+.

Claude Code:

```sh
claude mcp add qlayer -- npx -y qlayer-mcp
```

Hosts that read a JSON config (Claude Desktop, Cursor and others):

```json
{
  "mcpServers": {
    "qlayer": { "command": "npx", "args": ["-y", "qlayer-mcp"] }
  }
}
```

With no configuration, the server uses a built-in read-only policy:

- the read tools only;
- Robinhood Chain testnet (46630) through its public RPC, with the QLAYER registry addresses built in;
- Robinhood Chain mainnet (4663) through its public RPC, for reads only (`qlayer_quantum_assess`, cross-checks and Raeto's records); there is no QLAYER registry on mainnet;
- Raeto's public trust answers from `https://api.raeto.cc`, for `qlayer_raeto_trust_verify` only;
- no import folder, so artifacts are passed inline (base64 or text);
- no signing and no writes.

Give the server its own host profile. If the same host also runs a wallet or trading server, the model gets those tools too, and qlayer-mcp cannot restrict another server.

## Tools

| Tool | What it does |
|---|---|
| `qlayer_status` | Provider health, networks, policy revision, what is switched on |
| `qlayer_algorithms` | The signature algorithms the provider offers, with their caveats |
| `qlayer_verify_proof` | Verifies a QLP-001 bundle. Reports format, payload integrity and signature; with `chain: true`, also identity binding, key status and anchoring |
| `qlayer_verify_receipt` | Verifies a QLP-001 attestation over a receipt. For an Oak Agent Kit approval receipt, it also checks the receipt's hash chain |
| `qlayer_inspect_quantum_report` | Checks an Oak `oak_quantum_check` output against its documented fields; optionally compares it with qlayer's own observation |
| `qlayer_identity_get` | A QID's controller, key count and active key version |
| `qlayer_key_history` | Every key version of a QID, with registration and revocation blocks |
| `qlayer_proof_status` | Whether a commitment is anchored, and by which identity and key |
| `qlayer_quantum_assess` | Whether an address's secp256k1 public key is visible on chain (`key_visible`, `no_signature_seen`, `unknown`). Not a safety rating |
| `qlayer_crypto_benchmark` | Fixed sign/verify and tamper suites on throw-away keys |
| `qlayer_attestation_status` | Where a staged attestation request stands |
| `qlayer_raeto_record_verify` | RecordGuard: checks an agent's Raeto account record on Robinhood Chain mainnet (see below) |
| `qlayer_raeto_trust_verify` | RecordGuard: checks a Raeto Trust answer's EIP-712 signatures against Raeto's pinned attester |

Pass an artifact as `{"base64": "..."}`, or as `{"text": "..."}` for text exactly as another tool returned it (the result then says `inline-text`, because a model may have retyped it). If a policy file names an import folder, you can also pass `{"importId": "<file name>"}` for a file placed in that folder.

### Oak Agent Kit artifacts

qlayer-mcp can check artifacts that you export from [Oak Agent Kit](https://oakagentkit.org) yourself. It never connects to Oak, and it is not affiliated with or endorsed by Oak.

- **Approval receipts.** Oak keeps receipts in `approval-receipts.jsonl` as a hash chain: each line carries a hash of its own content and of the line before it. qlayer-mcp recomputes the chain independently. A changed, removed, reordered or truncated line marks provenance `invalid`. An intact chain is **not** proof that Oak wrote the log, because the receipts carry no signature: anyone who can write the file could rewrite all of it and re-link it. Provenance therefore stays `unavailable`, and the result stays `indeterminate`.
- **`oak_quantum_check` output.** It is checked against Oak's documented fields and kept as reported. With `crossCheck`, qlayer-mcp compares it with its own reading of the same address. Oak's output does not name the address it describes, so the result says that the address is the caller's statement (`crossCheck.addressBinding`).

### RecordGuard: Raeto records

qlayer-mcp checks [Raeto](https://raeto.cc)'s public records itself. It is not affiliated with or endorsed by Raeto, and it uses no Raeto API key.

- **Account records (`raeto-account/v1`).** `qlayer_raeto_record_verify` reads every statement Raeto's writers posted for an agent on the ERC-8004 reputation registry, at the chain's finalized block. It runs the five checks of Raeto's [reference verifier](https://raeto.cc/verify-account-statement.mjs) (found, files, chain, anchors, corrections), plus the profile's own rules and a reorganization check. Each check is `PASS`, `FAIL`, `UNAVAILABLE` or `NOT_CHECKED`, and the overall result is `VERIFIED_FOR_SCOPE`, `INVALID`, `INCOMPLETE` or `NO_RECORD`. What a pass means, in Raeto's words: the record is complete, unaltered and anchored hour by hour. The figures are Raeto's statement and are not checked. The genesis totals are an unanchored claim, and receipts are not checked.
- **Trust answers.** `qlayer_raeto_trust_verify` fetches `GET /v1/trust/{agentId}` and checks both EIP-712 payloads (`AgentTrust`, `AgentLimit`): pinned domain and types, signer, agent and 24-hour validity. It compares the readable fields with the signed values and lists every field no signature covers. It never repeats Raeto's verdict as its own. With `crossCheckRecord`, it also checks that the signed `latestStatement` is a statement of the record it verified.
- **Attestation.** With signing on, `qlayer_raeto_record_attest` checks the record again and stages QLAYER's exact report bytes for a local attestation. The model never supplies the report. The signed result is QLAYER's statement about what it checked. It is not Raeto's issuer signature.

The trust roots (writers, anchor wallet, attester) are pinned in the program from Raeto's documentation and API, read on 2026-12-12. A rotation needs a release.

For the same checks without an MCP host:

```sh
npx -p qlayer-mcp qlayer-agent raeto record 20515 --out report.json --snapshot snapshot.json
npx -p qlayer-mcp qlayer-agent raeto replay snapshot.json      # offline, from the saved RPC answers
npx -p qlayer-mcp qlayer-agent raeto trust 20515
```

## Use with Oak's MCP server

You can run Oak Agent Kit's own MCP server (`oak mcp`) and qlayer-mcp side by side in Claude Code. Oak checks whether your wallet's public key is already visible on Robinhood Chain (`oak_quantum_check`); qlayer-mcp checks that report and compares it with its own reading of the chain. The two servers never talk to each other: the host passes Oak's output to qlayer-mcp. qlayer-mcp is not affiliated with or endorsed by Oak.

`qlayer-agent oak-host` writes a separate Claude Code profile for this. In that profile, only one Oak tool can run: the read-only `oak_quantum_check`. Nothing can sign, send, swap, bridge or change Oak's settings. Your normal Claude Code setup and your Oak configuration are not changed.

1. Install Oak and set up your wallet **yourself, in your own terminal**, as Oak's documentation describes (for example `npm install -g @oakagentkit/addon`, then `oak address`). Never let an agent run `oak init` or `oak export`.
2. Install qlayer-mcp, write a policy, and write the profile:

   ```sh
   npm install -g qlayer-mcp
   qlayer-agent init
   qlayer-agent oak-host        # writes ~/.qlayer-agent/oak-host/{mcp.json,settings.json,start}
   ```

3. Start Claude Code with the profile, and ask for the check:

   ```sh
   ~/.qlayer-agent/oak-host/start
   ```

   > Run oak_quantum_check on my Oak wallet and cross-check it with QLAYER. My wallet address is 0x….

What the profile does:

- Only the `oak` and `qlayer` servers are loaded (`--strict-mcp-config`), and Claude Code's built-in tools (shell, files, web) are off.
- Every Oak tool except `run_read_tool` is hidden. Oak lists `oak_quantum_check` behind its generic `run_read_tool`, so a hook (`qlayer-agent hook guard`) checks every call: `run_read_tool` runs only with `name: oak_quantum_check` and at most a wallet address. Anything else is blocked before it runs, even if you approve it.
- A second hook (`qlayer-agent hook import`) copies Oak's exact output into qlayer-mcp's import folder and tells the model its import id, so the report reaches qlayer-mcp unchanged.

Notes:

- Oak's output names no address. When you check Oak's own wallet, give the model the address so it can cross-check it.
- `no_signature_seen` is not proof that a key was never exposed, and no result means "quantum-safe". Every account on Robinhood Chain signs with secp256k1 today.
- Hosts without hooks (Claude Desktop, Cursor and others) cannot enforce the guard. If you use one, allow only Oak's `run_read_tool` and approve every call yourself; the model can pass the report as `{"text": ...}`.
- Install qlayer-mcp globally: a profile made from `npx` points into npm's cache, which npm may clean.

## Policy

The policy is a JSON file owned by you, the operator. The server looks for it in this order:

1. `--policy <file>`;
2. `$QLAYER_AGENT_POLICY`;
3. `~/.qlayer-agent/policy.json`, if it exists;
4. the built-in default (`config/policy.default.json`).

If a policy file is named or found but fails its checks, the server refuses to start. It never falls back to the built-in default.

To write a policy file with an import folder and an audit log:

```sh
npx -p qlayer-mcp qlayer-agent init
npx -p qlayer-mcp qlayer-agent policy-check
```

A policy file must not be group- or world-writable, and every path in it must be absolute.

No policy can turn on default allow, self-modification, generic or financial execution, native value, mainnet writes, or signing without local approval. The loader refuses any file that asks for one. See `config/policy.example.json`.

## Attestations (optional, off by default)

To sign with your own post-quantum key, add the key id to `signing.allowedKeys` and set `signing.enabled` to `true`. Then the agent can **stage** a request with `qlayer_prepare_attestation`, but it cannot sign.

A person approves at a terminal:

```sh
npx -p qlayer-mcp qlayer-agent pending
npx -p qlayer-mcp qlayer-agent approve <id> --out attested.proof.json
```

The program refuses to run without a terminal. It shows the request and asks you to type the first 8 hex digits of the artifact's SHA-256. The `qlayer` worker then asks for the key passphrase. An approval can be used once. The resulting bundle is checked against the approved request and verified before it is recorded.

Keys are created with the [`qlayer` CLI](https://github.com/qlayerdev/qlayer-cli) (`npx qlayer key new`).

## How it is built

| Component | Source |
|---|---|
| `qlayer-mcp` (MCP server, stdio) and `qlayer-agent` (operator program) | This repository |
| QLP-001, the worker client and the read-only chain reader | The [qlayer-cli](https://github.com/qlayerdev/qlayer-cli) crates, pinned to the commit of its v0.1.1 release |
| Post-quantum signatures | `qlayer-crypto-worker` from the `qlayer` npm package: a separate process around the Cellframe DAP SDK |

The npm package runs the prebuilt binaries for your platform. It points them at the worker of the `qlayer` package it depends on.

## Build from source

```sh
git clone https://github.com/qlayerdev/qlayer-mcp && cd qlayer-mcp
cargo build --release          # target/release/qlayer-mcp, target/release/qlayer-agent
```

The binaries also need `qlayer-crypto-worker`. Either install `qlayer` from npm, or build [qlayer-cli](https://github.com/qlayerdev/qlayer-cli#build-from-source). Then put the worker next to the binaries, or set `QLAYER_CRYPTO_WORKER` to its absolute path.

## Tests

```sh
./scripts/fetch-qlayer.sh                 # Linux x86_64: the published qlayer 0.1.1 worker and CLI
cargo test --workspace                    # policy, MCP protocol, native crypto, local approval
QLAYER_LIVE=1 cargo test --workspace      # also read-only checks against testnet 46630, and Raeto's
                                          # records on mainnet 4663
```

On other platforms, set `QLAYER_WORKER` and `QLAYER_CLI` to the absolute paths of a qlayer-cli v0.1.1 build. If they are missing, the tests fail rather than being skipped.

## License

GPL-3.0-or-later. See `LICENSE` and `THIRD_PARTY_NOTICES.md`.
