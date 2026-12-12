# Changelog

## 0.3.0

- **RecordGuard: Raeto records.** A new crate, `qlayer-raeto`, holds pure checks with no network and no keys. Three tools use it:
  - `qlayer_raeto_record_verify` checks an agent's Raeto account record (`raeto-account/v1`) on Robinhood Chain mainnet. It runs the five checks of Raeto's reference verifier, the profile's own rules, and a source finality check.
  - `qlayer_raeto_trust_verify` checks a Raeto Trust answer's EIP-712 signatures against Raeto's pinned attester. It lists which fields the signatures do not cover, and can cross-check the signed latest statement against the record.
  - `qlayer_raeto_record_attest` (L2, signing on only) stages QLAYER's exact report for local approval.
- `qlayer-agent raeto record | replay | trust`: the same checks for an operator, with no MCP host. `replay` checks a saved snapshot offline.
- The built-in policy enables the two Raeto read tools and adds the purpose `raeto.record.attested`.

## 0.2.1

- On a platform whose package of this version is not published yet, `qlayer-mcp` says so and points to the releases. Before, it only suggested reinstalling with optional dependencies.
- Releases publish to npm through trusted publishing only (no token).

## 0.2.0

The first version for npm. Version 0.1.0 exists only as a GitHub release.

- **Use with Oak's MCP server.**
  - `qlayer-agent oak-host` writes a Claude Code profile that runs `oak mcp` next to qlayer-mcp. In it, only Oak's read-only `oak_quantum_check` can run.
  - `qlayer-agent hook guard` and `qlayer-agent hook import` are the profile's hooks. They check every call, and pass Oak's exact output to qlayer-mcp through the import folder.
- **Mainnet reads.** The built-in policy adds Robinhood Chain mainnet 4663 for reads only: `qlayer_quantum_assess` and cross-checks. There is no QLAYER registry on mainnet, and mainnet writes stay impossible.
- **`{"text": ...}` artifacts.** For hosts that cannot hand over files. The result names the source `inline-text`.
- **`crossCheck.addressBinding`.** Oak's quantum-check output does not name an address, so the cross-check says the address is the caller's statement.

## 0.1.0

The first release on GitHub: a read-only MCP server, a built-in policy, and local approval for attestations.
