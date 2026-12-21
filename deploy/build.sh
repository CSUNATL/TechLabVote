#!/bin/bash
# Builds the complete program at the path given as the only argument.
#
# The result depends only on the commit, the branch name, and the Go version, so
# anyone can build it again and compare.
set -euo pipefail
output=$(realpath -m "$1")
cd "$(dirname "$0")/.."

# The blind-signature library for browsers, and the Go toolchain's loader for it.
GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -ldflags "-s -w" -o web/static/blind.wasm ./cmd/blindwasm
install -m 0644 "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/static/wasm_exec.js

CGO_ENABLED=0 go build -trimpath -buildvcs=true \
    -ldflags "-X vote.techlab.csun.edu/votingapp/internal/version.branch=$(git branch --show-current)" \
    -o "$output" ./cmd/votingapp
