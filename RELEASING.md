# Releasing

Releases go to npm (`qlayer-mcp`, `qlayer-mcp-linux-x64`, `qlayer-mcp-darwin-arm64`), to GitHub releases, and to the [MCP Registry](https://registry.modelcontextprotocol.io) as `io.github.qlayerlab/qlayer-mcp`.

## Once

1. Create the public repository `qlayerlab/qlayer-mcp` and push `main`.
2. Create a GitHub environment named `release`, with the secret `NPM_TOKEN`: an npm granular token that may publish `qlayer-mcp`, `qlayer-mcp-linux-x64` and `qlayer-mcp-darwin-arm64`.
3. Publish `qlayer-darwin-arm64@0.1.1` from qlayer-cli (`npm/scripts/publish-darwin.sh` there). On a Mac, qlayer-mcp takes its worker from that package.
4. Install the registry publisher: `brew install mcp-publisher`.

## Each release

1. Set the same version in `Cargo.toml` (`[workspace.package]`) and in `server.json` (`version`, and `packages[0].version`). `npm/scripts/package.mjs` refuses to build the package if they differ.
2. Commit, then tag `v<version>` and push the tag. `release.yml` builds, tests and audits the release. It then publishes the GitHub release and the npm packages.
3. If no macOS runner picked up the job, check out the tag on a Mac and run `npm/scripts/publish-darwin.sh`. Set `QLAYER_WORKER` and `QLAYER_CLI` to a qlayer-cli v0.1.1 build first.
4. Publish the registry entry, after the npm package exists:

   ```sh
   mcp-publisher validate
   mcp-publisher login github --token "$GITHUB_PAT"
   mcp-publisher publish
   ```

   - The `io.github.qlayerlab/*` namespace belongs to the GitHub account or organization `qlayerlab`. For a personal account, `mcp-publisher login github` (browser device flow) is enough. For an organization, you must be an **owner**.
   - For an organization, the browser device flow cannot publish: use a token instead, a classic personal access token with `read:org` only, or a fine-grained token with "Organization permissions → Members: read". Pass it through the environment, not on a shared screen.
   - The registry checks that `mcpName` in the npm package equals `name` in `server.json`.
   - A version can be published only once. To fix only the metadata, publish a pre-release such as `0.1.0-1` with the npm package still at `0.1.0`.

5. Check the listing at `https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.qlayerlab/qlayer-mcp`.

The registry is in preview. Confirm the `$schema` URL in `server.json` with `mcp-publisher validate` before each release.
