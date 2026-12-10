#!/usr/bin/env bash
# Puts the prebuilt `qlayer` CLI and `qlayer-crypto-worker` of the published npm release into
# .qlayer-bin/, for the tests. The tarball's integrity is checked against the value pinned
# here, so a changed registry entry fails instead of being used.
#
# Prebuilt: linux-x64. On other platforms build qlayer-cli v0.1.1 from source
# (https://github.com/qlayerdev/qlayer-cli#build-from-source) and set QLAYER_WORKER and
# QLAYER_CLI to the absolute paths of the two binaries instead.
set -euo pipefail

VERSION=0.1.1

root="$(cd "$(dirname "$0")/.." && pwd)"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    platform=linux-x64
    integrity="sha512-Xemp+v8wMLJA1DHLAj8NpZLwt+K7V00H0gJoS+c3n8iwGbGx3tCTz48cXLrRMNNpc3fVzwy+THngeOFna1K2zQ=="
    ;;
  *)
    echo "no pinned prebuilt qlayer $VERSION for $(uname -s)-$(uname -m); set QLAYER_WORKER and QLAYER_CLI (see this script's header)" >&2
    exit 1
    ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
(cd "$work" && npm pack --silent "qlayer-$platform@$VERSION" >/dev/null)
tarball="$work/qlayer-$platform-$VERSION.tgz"
got="sha512-$(openssl dgst -sha512 -binary "$tarball" | openssl base64 -A)"
if [[ "$got" != "$integrity" ]]; then
  echo "integrity mismatch for qlayer-$platform@$VERSION: $got" >&2
  exit 1
fi
mkdir -p "$work/x" "$root/.qlayer-bin"
tar -xzf "$tarball" -C "$work/x"
install -m 0755 "$work/x/package/bin/qlayer" "$work/x/package/bin/qlayer-crypto-worker" "$root/.qlayer-bin/"
echo "qlayer $VERSION ($platform) in $root/.qlayer-bin"
