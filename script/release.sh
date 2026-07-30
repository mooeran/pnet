#!/usr/bin/env bash
set -euo pipefail

basedir="$(readlink -m "$(dirname "${BASH_SOURCE[0]}")/..")"
cd "$basedir"

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "ERROR: $basedir is not a git repository" >&2
  exit 1
fi

if [[ "${ALLOW_DIRTY:-0}" != "1" ]] && [[ -n "$(git status --porcelain)" ]]; then
  echo "ERROR: working tree is not clean; commit/stash changes or set ALLOW_DIRTY=1" >&2
  exit 1
fi

version="${VERSION:-}"
if [[ -z "$version" ]]; then
  if ! version="$(git describe --tags --exact-match 2>/dev/null)"; then
    echo "ERROR: no exact git tag at HEAD; create a tag or pass VERSION=vX.Y.Z" >&2
    exit 1
  fi
fi

case "$version" in
  v*) ;;
  *) version="v$version" ;;
esac

export VERSION="$version"

echo "==> running unit tests"
go test ./...

echo "==> running e2e tests"
go test -tags e2e ./service

echo "==> building release archives for $VERSION"
make dist VERSION="$VERSION"

if [[ "${BUILD_DOCKER:-0}" == "1" ]]; then
  echo "==> building docker image for $VERSION"
  BUILD_DOCKER=1 make docker-pnet VERSION="$VERSION"
fi

echo "Release artifacts are in $basedir/dist"
