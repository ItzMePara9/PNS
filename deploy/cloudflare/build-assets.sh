#!/usr/bin/env bash
# Build candidate PNS release assets locally; never deploy or enable paid services.
set -euo pipefail
cd "$(dirname "$0")/../.."
VERSION=1.0.0
OUT="${PNS_ASSET_DIR:-$PWD/worker-assets}"
if [[ "$OUT" != /* ]]; then OUT="$PWD/$OUT"; fi
if [[ -e "$OUT" ]]; then echo "Output already exists: $OUT (choose another PNS_ASSET_DIR)" >&2; exit 1; fi
for cmd in go bun tar sha256sum; do command -v "$cmd" >/dev/null || { echo "Missing build tool: $cmd" >&2; exit 1; }; done
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
go test -mod=mod ./...
bun install --frozen-lockfile
bun run lint
bun run test
bun run build
mkdir -p "$tmp/assets/releases/$VERSION" "$tmp/assets/installers"
cp install.sh "$tmp/assets/install.sh"
for mode in controller relay agent update uninstall; do
  sed "2a PNS_DEFAULT_ROLE=$mode" install.sh > "$tmp/assets/installers/$mode.sh"
done
for arch in amd64 arm64; do
  stage="$tmp/package-$arch"
  mkdir -p "$stage/dist/bin"
  cp -a installers migrations deploy "$stage/"
  # Ship compiled frontend assets, not the repository source or credentials.
  cp -a dist/. "$stage/dist/"
  # Do not include stale cross-architecture binaries from previous builds.
  find "$stage/dist/bin" -mindepth 1 -maxdepth 1 -type f -delete
  for role in controller relay agent; do
    case "$role" in agent) bin=pns;; *) bin=pns-$role;; esac
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -mod=mod -trimpath -ldflags="-s -w -X main.Version=$VERSION" -o "$stage/dist/bin/$bin-linux-$arch" "./cmd/$role"
    # Existing split installers require these direct binary paths for updates.
    cp "$stage/dist/bin/$bin-linux-$arch" "$tmp/assets/releases/$VERSION/"
  done
  archive="$tmp/assets/releases/$VERSION/pns-$VERSION-linux-$arch.tar.gz"
  tar -C "$stage" -czf "$archive" .
  (cd "$(dirname "$archive")"; sha256sum "$(basename "$archive")" > "$(basename "$archive").sha256")
done
(cd "$tmp/assets/releases/$VERSION"; sha256sum pns-controller-linux-* pns-relay-linux-* pns-linux-* > SHA256SUMS)
# Free Worker static assets are limited to 25 MiB per individual file.
while IFS= read -r -d '' item; do
  [[ "$(wc -c < "$item")" -le 26214400 ]] || { echo "Asset too large for Workers: $item" >&2; exit 1; }
done < <(find "$tmp/assets" -type f -print0)
mv "$tmp/assets" "$OUT"
printf 'Candidate assets prepared at %s\nReview installer and networking tests before publishing.\n' "$OUT"
