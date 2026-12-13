#!/usr/bin/env bash
# Builds the static site into dist/: the page from web/ plus the wasm module.
# Needs the wasm32-unknown-unknown target and a wasm-bindgen CLI whose version
# matches the wasm-bindgen crate in Cargo.lock.
set -euo pipefail
cd "$(dirname "$0")/.."

want=$(awk '/^name = "wasm-bindgen"$/{getline; gsub(/version = |"/, ""); print; exit}' Cargo.lock)
have=$(wasm-bindgen --version 2>/dev/null | awk '{print $2}' || true)
if [ "$want" != "$have" ]; then
  echo "wasm-bindgen CLI ${have:-not found}, but Cargo.lock wants $want." >&2
  echo "Install it with: cargo install wasm-bindgen-cli --version $want --locked" >&2
  exit 1
fi

cargo build --release --target wasm32-unknown-unknown --lib
rm -rf dist
mkdir -p dist/pkg
wasm-bindgen --target web --no-typescript --out-dir dist/pkg \
  target/wasm32-unknown-unknown/release/wiredig.wasm
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -Os --enable-bulk-memory --enable-nontrapping-float-to-int \
    -o dist/pkg/wiredig_bg.wasm dist/pkg/wiredig_bg.wasm
fi
cp web/* dist/
echo "Built dist/ ($(du -sh dist | cut -f1)). Serve it with: python3 -m http.server -d dist 8080"
