#!/usr/bin/env bash
# Builds, tests and publishes the macOS (Apple silicon) package of a release from a Mac, for a
# release whose workflow found no macOS runner. Run it after the release workflow has published
# the Linux packages, from a clean checkout of the release tag:
#
#   git checkout v0.2.1
#   QLAYER_WORKER=/abs/qlayer-cli/target/release/qlayer-crypto-worker \
#   QLAYER_CLI=/abs/qlayer-cli/target/release/qlayer npm/scripts/publish-darwin.sh
#
# QLAYER_WORKER and QLAYER_CLI are the binaries of qlayer-cli v0.1.1 (commit 8661b4b), built on
# this Mac; the tests sign and verify with them. qlayer-darwin-arm64@0.1.1 must already be on npm
# (qlayer-cli's own publish-darwin.sh), because qlayer-mcp takes its worker from there.
# Needs: rustup, cargo-about 0.8.4, Node, `gh` logged in with write access, `npm login`.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

die() { echo "publish-darwin: $*" >&2; exit 1; }

[ "$(uname -s)-$(uname -m)" = Darwin-arm64 ] || die "run this on a Mac with Apple silicon"
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)
tag="v$version"
pkg="qlayer-mcp-darwin-arm64"
archive="qlayer-mcp-v$version-darwin-arm64.tar.gz"

for v in QLAYER_WORKER QLAYER_CLI; do
  p="${!v:-}"
  [ -n "$p" ] && [ "${p#/}" != "$p" ] && [ -x "$p" ] || die "set $v to the absolute path of the qlayer-cli v0.1.1 binary"
done
[ "$(git rev-parse HEAD)" = "$(git rev-parse "$tag^{commit}" 2>/dev/null)" ] || die "check out $tag first"
[ -z "$(git status --porcelain)" ] || die "the checkout has local changes"
gh release view "$tag" >/dev/null 2>&1 || die "release $tag does not exist; let the release workflow create it first"
npm view "qlayer-mcp@$version" version >/dev/null 2>&1 || die "qlayer-mcp@$version is not on npm yet; let the release workflow publish it first"
npm view "qlayer-darwin-arm64@0.1.1" version >/dev/null 2>&1 || die "qlayer-darwin-arm64@0.1.1 is not on npm: publish it from qlayer-cli first"
if npm view "$pkg@$version" version >/dev/null 2>&1; then die "$pkg@$version is already published"; fi
npm whoami >/dev/null 2>&1 || die "not logged in to npm: run npm login"

export MACOSX_DEPLOYMENT_TARGET=13.0
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
for f in target/release/qlayer-mcp target/release/qlayer-agent; do
  otool -l "$f" | grep -A4 LC_BUILD_VERSION | grep -q 'minos 13.0' || die "$f does not target macOS 13.0"
done

cargo about generate --locked about.hbs -o THIRD_PARTY_LICENSES.txt
node npm/scripts/package.mjs platform darwin-arm64
rm -f "dist/$pkg-"*.tgz
(cd dist && npm pack "./npm/$pkg")

# Install it next to the published qlayer-mcp package and run it, as ci.yml does.
try="$(mktemp -d)"
(
  cd "$try"
  npm init -y >/dev/null
  npm install --no-audit --no-fund "$ROOT/dist/$pkg-$version.tgz" "qlayer-mcp@$version"
  npx qlayer-mcp --version
  env -u QLAYER_CRYPTO_WORKER HOME="$try/empty-home" node "$ROOT/npm/scripts/smoke.mjs" npx qlayer-mcp
)

npm publish "$ROOT/dist/$pkg-$version.tgz" --access public

sums="$(mktemp -d)"
gh release download "$tag" --pattern SHA256SUMS --dir "$sums"
grep -v " $archive\$" "$sums/SHA256SUMS" > "$sums/SHA256SUMS.new" || true
(cd dist && shasum -a 256 "$archive") >> "$sums/SHA256SUMS.new"
mv "$sums/SHA256SUMS.new" "$sums/SHA256SUMS"
cat "$sums/SHA256SUMS"
gh release upload "$tag" "dist/$archive" "$sums/SHA256SUMS" --clobber

echo "published $pkg@$version and added $archive to the $tag release"
