#!/bin/bash
# build.docker.sh — 构建本地 pnet Docker 镜像
#
# 用法：
#   CLOUDFLARED_IMAGE=<image> \
#   RUNTIME_IMAGE=<image> \
#   ./build.docker.sh
#
# 镜像 tag 取自显式 VERSION 或最近 git tag，格式 x.y.z

set -e

: "${CLOUDFLARED_IMAGE:?set CLOUDFLARED_IMAGE to an image available to Docker}"
: "${RUNTIME_IMAGE:?set RUNTIME_IMAGE to an image available to Docker}"

basedir="$( readlink -m "$( dirname "${BASH_SOURCE[0]}" )/../.." )"
cd "$basedir"

# 编译（静态链接，linux/amd64）
make pnet

# 取版本号：优先使用显式 VERSION，否则使用最近的 git tag。
version="${VERSION:-}"
if [ -z "$version" ]; then
  version="$(git -C "$basedir" describe --tags --abbrev=0 --first-parent 2>/dev/null || true)"
fi
if [ -z "$version" ]; then
  echo "ERROR: cannot determine version from VERSION or git tag" >&2
  exit 1
fi
ver="${version#v}"
echo "Building local pnet image: pnet:$ver"

# 复制二进制到构建上下文
cd "$basedir/docker/pnet"
cp "$basedir/bin/pnet" ./pnet

docker build --rm --no-cache --network host \
  --build-arg "CLOUDFLARED_IMAGE=$CLOUDFLARED_IMAGE" \
  --build-arg "RUNTIME_IMAGE=$RUNTIME_IMAGE" \
  -t "pnet:$ver" \
  -t "pnet:latest" \
  -f ./Dockerfile .

rm -f ./pnet
echo "Build OK: pnet:$ver"
