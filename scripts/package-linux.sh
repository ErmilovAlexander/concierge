#!/usr/bin/env bash
set -euo pipefail

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
mkdir -p dist "$stage/bin"

for arch in "$@"; do
  case "$arch" in
    amd64|arm64) ;;
    *) printf 'Unsupported Linux architecture %s\n' "$arch" >&2; exit 1 ;;
  esac

  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -mod=readonly -trimpath \
    -ldflags="-s -w" -o "$stage/bin/" ./cmd/secret-manager ./cmd/conciergectl
  tar -czf "dist/concierge-linux-$arch.tar.gz" \
    -C "$stage" bin/secret-manager bin/conciergectl \
    -C "$PWD" deploy/linux deploy/ansible docs/linux-install.md docs/ansible.md LICENSE
done
