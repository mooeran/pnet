#!/usr/bin/env bash
# Docker integration test for pnet VPN (TUN client ↔ gateway over libp2p).
set -euo pipefail

ROOT="$(readlink -m "$(dirname "${BASH_SOURCE[0]}")/../..")"
TESTDIR="$(readlink -m "$(dirname "${BASH_SOURCE[0]}")")"
COMPOSE="docker compose -f ${TESTDIR}/docker-compose.yml"
PROJECT="pnet-vpn-test"
PNET="${ROOT}/bin/pnet"
GROUP="vpn-test"
CENTER_IP="172.28.10.2"
: "${TEST_IMAGE:?set TEST_IMAGE to an image available to Docker}"

cleanup() {
  $COMPOSE -p "$PROJECT" down -v --remove-orphans 2>/dev/null || true
}
trap cleanup EXIT

echo "==> build pnet binary"
make -C "$ROOT" pnet

echo "==> generate test certs (shared group: ${GROUP})"
rm -rf "${TESTDIR}/runtime"
mkdir -p "${TESTDIR}/runtime"
"$PNET" cert gen-ca \
  --peername center \
  --group "$GROUP" \
  --out-cert "${TESTDIR}/runtime/ca.crt" \
  --out-key "${TESTDIR}/runtime/ca.key" >/dev/null
"$PNET" cert issue \
  --peername node1 \
  --group "$GROUP" \
  --ca-cert "${TESTDIR}/runtime/ca.crt" \
  --ca-key "${TESTDIR}/runtime/ca.key" \
  --out-cert "${TESTDIR}/runtime/node1.crt" \
  --out-key "${TESTDIR}/runtime/node1.key" >/dev/null
"$PNET" cert issue \
  --peername node2 \
  --group "$GROUP" \
  --ca-cert "${TESTDIR}/runtime/ca.crt" \
  --ca-key "${TESTDIR}/runtime/ca.key" \
  --out-cert "${TESTDIR}/runtime/node2.crt" \
  --out-key "${TESTDIR}/runtime/node2.key" >/dev/null

CENTER_PEERID="$("$PNET" cert peerid --key "${TESTDIR}/runtime/ca.key")"
BOOT_ADDR="/ip4/${CENTER_IP}/tcp/46101/p2p/${CENTER_PEERID}"
echo "    center peerid=${CENTER_PEERID}"

sed "s|__BOOT_ADDR__|${BOOT_ADDR}|g" "${TESTDIR}/center.yml" > "${TESTDIR}/runtime/center.yml"
sed "s|__BOOT_ADDR__|${BOOT_ADDR}|g" "${TESTDIR}/gateway.yml" > "${TESTDIR}/runtime/gateway.yml"
sed "s|__BOOT_ADDR__|${BOOT_ADDR}|g" "${TESTDIR}/client.yml" > "${TESTDIR}/runtime/client.yml"

echo "==> build docker test image"
cp "${ROOT}/bin/pnet" "${TESTDIR}/pnet"
docker build --build-arg "TEST_IMAGE=$TEST_IMAGE" -t pnet-vpn-test:local -f "${TESTDIR}/Dockerfile" "${TESTDIR}"
rm -f "${TESTDIR}/pnet"

cleanup
echo "==> start center"
$COMPOSE -p "$PROJECT" up -d center

wait_log() {
  local svc=$1 pattern=$2 tries=${3:-45}
  local i=0
  while [ "$i" -lt "$tries" ]; do
    if $COMPOSE -p "$PROJECT" logs "$svc" 2>/dev/null | grep -q "$pattern"; then
      return 0
    fi
    sleep 2
    i=$((i + 1))
  done
  echo "ERROR: timeout waiting for '$pattern' in $svc logs" >&2
  $COMPOSE -p "$PROJECT" logs
  return 1
}

echo "==> wait for center"
wait_log center "pnet host started"
sleep 2

echo "==> start gateway"
$COMPOSE -p "$PROJECT" up -d --no-deps gateway
wait_log gateway "vpn gateway started"

echo "==> start client"
$COMPOSE -p "$PROJECT" up -d --no-deps client
wait_log client "vpn client started"

echo "==> verify TUN on client"
$COMPOSE -p "$PROJECT" exec -T client ip -4 addr show dev pnet0 | grep -q '10.88.0.2'

echo "==> verify split route"
$COMPOSE -p "$PROJECT" exec -T client ip route | grep -q '10.88.0.0/24.*pnet0'

echo "==> ping VPN gateway (10.88.0.1) from client"
$COMPOSE -p "$PROJECT" exec -T client ping -c 4 -W 3 10.88.0.1

echo "==> ping VPN client address from gateway (hairpin via TUN)"
$COMPOSE -p "$PROJECT" exec -T gateway ping -c 2 -W 3 10.88.0.2 || true

echo ""
echo "PASS: pnet VPN docker integration test succeeded"
