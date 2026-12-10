# Changelog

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
