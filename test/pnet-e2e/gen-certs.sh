#!/usr/bin/env bash
# Regenerate local test certificates with a shared member-sync group.
# Generated private keys remain local and are never part of the source tree.
set -euo pipefail

ROOT="$(readlink -m "$(dirname "${BASH_SOURCE[0]}")/../..")"
DIR="$(readlink -m "$(dirname "${BASH_SOURCE[0]}")")"
PNET="${ROOT}/bin/pnet"
GROUP="${E2E_GROUP:-pnet-e2e}"

make -C "$ROOT" pnet

echo "==> regen CA (group=${GROUP})"
"$PNET" cert regen-ca \
  --peername center \
  --group "$GROUP" \
  --cert "${DIR}/ca.crt" \
  --key "${DIR}/ca.key" >/dev/null

for node in node1 node2; do
  echo "==> reissue ${node}"
  "$PNET" cert issue \
    --peername "$node" \
    --group "$GROUP" \
    --ca-cert "${DIR}/ca.crt" \
    --ca-key "${DIR}/ca.key" \
    --out-cert "${DIR}/${node}.crt" \
    --out-key "${DIR}/${node}.key" >/dev/null
done

echo "==> verify"
"$PNET" cert verify --cert "${DIR}/node1.crt" --ca "${DIR}/ca.crt" --key "${DIR}/node1.key" --peername node1 >/dev/null
center_peerid="$("$PNET" cert peerid --key "${DIR}/ca.key")"
echo "OK: center peerid=${center_peerid} group=${GROUP}"
