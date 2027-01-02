#!/usr/bin/env bash
# Build and test pnet against an adjacent, locally modified libp2p checkout.
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
fork_arg="${1:-"$root/../go-libp2p"}"
output_arg="${2:-}"
if (($# > 2)); then
  echo "Usage: $0 [libp2p checkout] [output binary]" >&2
  exit 2
fi
fork="$(cd -- "$fork_arg" && pwd -P)"
if ! grep -Fxq 'module github.com/libp2p/go-libp2p' "$fork/go.mod"; then
  echo "Expected a github.com/libp2p/go-libp2p module checkout" >&2
  exit 2
fi

scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
export GOWORK="$scratch/go.work"
go work init "$root"
go work edit -replace "github.com/libp2p/go-libp2p=$fork"
if [[ -z "$output_arg" ]]; then
  output="$scratch/pnet"
elif [[ "$output_arg" == /* ]]; then
  output="$output_arg"
else
  output="$PWD/$output_arg"
fi

cd -- "$root"
go build -mod=readonly -o "$output" .
# The fork integration tests are loopback/simulated and run against this checkout.
(
  cd -- "$fork"
  GOWORK=off go test -mod=readonly -race ./p2p/net/swarm ./p2p/net/upgrader ./p2p/transport/quic ./p2p/transport/quicreuse ./p2p/test/quic ./p2p/protocol/holepunch
)
go test -mod=readonly ./...
go test -mod=readonly -race -tags e2e ./service
if [[ -n "$output_arg" ]]; then
  printf 'Built %s\n' "$output"
fi
