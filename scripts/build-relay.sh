#!/usr/bin/env bash
set -eu
build() {
  rustc --edition 2021 -C opt-level=z -C lto -C panic=abort -C strip=symbols --target "$1" native/relay.rs -o "native/relay-$2" "${@:3}"
}
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) build aarch64-apple-darwin darwin-arm64 ;;
  Darwin-x86_64) build x86_64-apple-darwin darwin-x64 ;;
  Linux-x86_64) build x86_64-unknown-linux-gnu linux-x64 ;;
  Linux-aarch64) build aarch64-unknown-linux-gnu linux-arm64 ;;
  *) echo "Unsupported platform" >&2; exit 1 ;;
esac
if [ "${1:-}" = --linux ]; then
  linker="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld"
  build x86_64-unknown-linux-musl linux-x64 -C "linker=$linker"
  build aarch64-unknown-linux-musl linux-arm64 -C "linker=$linker"
fi
