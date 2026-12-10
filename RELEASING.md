# Releasing

Releases go to npm (`qlayer-mcp`, `qlayer-mcp-linux-x64`, `qlayer-mcp-darwin-arm64`), to GitHub releases, and to the [MCP Registry](https://registry.modelcontextprotocol.io) as `io.github.qlayerdev/qlayer-mcp`.

## Once

1. Create the public repository `qlayerdev/qlayer-mcp` and push `main`.
2. Create a GitHub environment named `release`. For each npm package (`qlayer-mcp`, `qlayer-mcp-linux-x64`, `qlayer-mcp-darwin-arm64`), add a trusted publisher on npmjs.com (package Settings → Trusted Publisher → GitHub Actions: `qlayerdev`, `qlayer-mcp`, `release.yml`, environment `release`). A package can only be configured after its first version exists, so the first npm version (0.2.0; 0.1.0 exists only as a GitHub release) is published by hand from the CI-built tarballs, with 2FA in the browser (`npm publish ./x.tgz --access public`). npm then shows the trusted publisher as *pending validation* until the workflow publishes once through it, within about two days; 0.2.1 was released for that. The workflow passes no token: a 2FA-bypass token was refused for these packages on 2026-12-10 (EOTP), so delete any `NPM_TOKEN` secret.
3. Publish `qlayer-darwin-arm64@0.1.1` from qlayer-cli (`npm/scripts/publish-darwin.sh` there). On a Mac, qlayer-mcp takes its worker from that package.
4. Install the registry publisher: `brew install mcp-publisher`.

## Each release

1. Set the same version in `Cargo.toml` (`[workspace.package]`) and in `server.json` (`version`, and `packages[0].version`). `npm/scripts/package.mjs` refuses to build the package if they differ.
2. Commit, then tag `v<version>` and push the tag. `release.yml` builds, tests and audits the release. It then publishes the GitHub release and the npm packages.
3. CI builds macOS only when the repository variable `MACOS_CI` is `true` (this account usually has no macOS runner, and a queued job would hold the release). Otherwise, check out the tag on a Mac and run `npm/scripts/publish-darwin.sh`. Set `QLAYER_WORKER` and `QLAYER_CLI` to a qlayer-cli v0.1.1 build first.
4. Publish the registry entry, after the npm package exists:

   ```sh
   mcp-publisher validate
   mcp-publisher login github
   mcp-publisher publish
   ```

   - The `io.github.qlayerdev/*` namespace belongs to the personal GitHub account `qlayerdev`, so `mcp-publisher login github` (browser device flow, signed in as qlayerdev) is enough. A token (`--token`) also works.
   - The registry checks that `mcpName` in the npm package equals `name` in `server.json`.
   - A version can be published only once. To fix only the metadata, publish a pre-release such as `0.2.0-1` with the npm package still at `0.2.0`.

5. Check the listing at `https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.qlayerdev/qlayer-mcp`.

The registry is in preview. Confirm the `$schema` URL in `server.json` with `mcp-publisher validate` before each release.
