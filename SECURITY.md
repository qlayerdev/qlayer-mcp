# Security model and residual risks

qlayer-mcp is experimental and has not been audited. An independent review is recommended before anyone relies on it.

## Trust boundaries (as built)

| Boundary | Enforcement in code |
|---|---|
| Model and host → tools | `qlayer-mcp` resolves exact tool names against a closed enum. `authorize()` decides from the loaded policy and the fixed caller `Agent` only. Arguments are parsed with `additionalProperties: false` semantics. No handler exists for financial, generic, shell, RPC, file or URL operations. |
| Policy | Operator-owned JSON, loaded once and refused if group- or world-writable; without a file, a built-in read-only policy compiled into the program. Its hard invariants (deny by default, read-only Oak, no self-modification, no native value, no mainnet writes, local approval required) cannot be switched off. The revision (SHA-256 of the file) is bound into every approval. |
| Files | Only plain file names inside the import root. Symlinks, directories and traversal are refused. The inode is re-checked after open, and reads are bounded. |
| Network | Only networks listed in the policy, each with a pinned `https` endpoint. The built-in policy lists testnet 46630, and mainnet 4663 for reads; writes are refused on mainnet whatever the policy says. `qlayer-chain` re-checks the chain id, the deployed code and the registry wiring on each connection. Reads are pinned to a block. |
| Native crypto | Runs in `qlayer-crypto-worker` (a fixed path in the policy, else `$QLAYER_CRYPTO_WORKER` as the npm launcher sets it, else the file next to the program; never a `PATH` lookup), a separate process with a cleared environment, core dumps disabled and a timeout. The read path has no keystore operation. |
| Signing | The agent can only stage a request. The person runs `qlayer-agent approve` at a terminal; the program refuses without a TTY. The approver must type the artifact hash prefix. The approval is consumed once, by an atomic rename. The digest, bytes, expiry and policy revision are re-checked. `qlayer sign` signs a private copy, and the resulting bundle is checked against the approved fields and verified natively before it is recorded. |
| Registry writes | No wallet is connected and submission is unavailable. A guard for operator-prepared transactions is tested: allowlisted chain, contract and function, exact ABI length, zero value, gas and fee caps. |
| Audit | JSON lines holding the action id, the requested name (cut to 64 characters), the decision, the code, the policy revision and the SHA-256 of the arguments. Payloads and argument values are never stored. |

## Residual risks

1. **Same OS user.** The MCP server, the approval program and the worker run as the user. A compromised process with that user's rights could edit staged files or the policy. Every approval re-checks the digest the person saw, and the bundle is checked after signing, so an edit causes a refusal, not a wrong signature. But this is not OS-level isolation. Running the MCP server as a separate user with read-only access to the import folder would close most of this gap. That is not done here.
2. **The person must read the screen.** The approval binds to what was shown, but a person who approves without comparing the hash gets what was staged. The preview is sanitized and labelled as data.
3. **Host profile.** If the same MCP host also runs Oak's own server, the model has Oak's tools as well, including `run_tool` and financial tools. QLAYER cannot restrict another server. The scope holds only in two kinds of host profile: one with `qlayer-mcp` alone, or the Claude Code profile that `qlayer-agent oak-host` writes. That profile hides every Oak tool except `run_read_tool`, turns off the built-in tools, and blocks each call with a PreToolUse hook unless it is `oak_quantum_check` with at most a wallet address. The hook runs before the permission prompt, so approving a call does not get past it. Its limits: it relies on Claude Code honouring `--strict-mcp-config`, `--tools`, `--disallowedTools` and the hook, and on the server names `oak` and `qlayer`. Hosts without hooks cannot enforce it. Oak itself still runs with your wallet. Its read can reach your RPC and, on mainnet, Oak's hosted service, as Oak's own documentation describes.
4. **Concurrency.** Requests are handled one at a time per server. A slow RPC blocks the next call for up to the configured timeout of 30 s. Cancellation notifications are ignored.
5. **Exposure observation.** It is based on nonce and code at one block on one chain. It does not see other chains or off-chain signatures (permits, messages), and it says so in every result.
6. **Algorithms.** Dilithium MODE_1 is not ML-DSA, and Falcon here is not certified. SPHINCS+ is not offered because of an upstream out-of-bounds read. See the qlayer-cli repository for the pinned Cellframe DAP SDK commit and its known issues.
7. **Environment.** Whoever controls the MCP host's configuration controls `QLAYER_CRYPTO_WORKER` and `QLAYER_AGENT_POLICY`. That is the same person who controls the policy file; the host configuration must be protected like the policy.
8. **Oak receipts are unsigned.** An intact receipt hash chain shows the log is self-consistent, not who wrote it. qlayer-mcp therefore never reports Oak receipt provenance as valid.
9. **Dependencies.** `cargo audit` and `cargo deny` run in CI on every change and weekly. Third-party crate versions match the qlayer-cli v0.1.1 lockfile.

## Reporting

Please report security issues privately through GitHub's "Report a vulnerability" (Security Advisories) on this repository, not in public issues.
