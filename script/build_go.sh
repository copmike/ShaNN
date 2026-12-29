#!/bin/bash
set -euo pipefail

source "$(dirname "$0")/go_core.sh"

GOOS="${GOOS:-linux}"
GOARCH="${GOARCH:-$(go env GOARCH)}"
DEST="${DEST:-$PWD/build/core}"

rm -rf "$DEST"
mkdir -p "$DEST"

export GOOS GOARCH CGO_ENABLED=0

#### Go: core ####
pushd core >/dev/null
pushd gen >/dev/null
if [[ ! -f libcore.pb.go || ! -f libcore_grpc.pb.go || libcore.proto -nt libcore.pb.go || libcore.proto -nt libcore_grpc.pb.go ]]; then
    protoc -I . --go_out=. --go-grpc_out=. libcore.proto
fi
popd >/dev/null
go build -v -o "$DEST" -trimpath -ldflags "$CORE_LDFLAGS"
popd >/dev/null
