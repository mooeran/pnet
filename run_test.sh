#!/bin/bash
set -euo pipefail

go clean -cache && go build -o ./pnet . && echo "BUILD OK"

CERT_DIR="$(mktemp -d)"
CENTER_PID=""

cleanup() {
  if [[ -n "$CENTER_PID" ]]; then
    kill "$CENTER_PID" 2>/dev/null || true
  fi
  rm -rf "$CERT_DIR"
}
trap cleanup EXIT

./pnet cert gen-ca \
  --peername center \
  --group pnet-e2e \
  --out-cert "$CERT_DIR/ca.crt" \
  --out-key "$CERT_DIR/ca.key" >/dev/null
for node in center node1 node2; do
  ./pnet cert issue \
    --peername "$node" \
    --group pnet-e2e \
    --ca-cert "$CERT_DIR/ca.crt" \
    --ca-key "$CERT_DIR/ca.key" \
    --out-cert "$CERT_DIR/$node.crt" \
    --out-key "$CERT_DIR/$node.key" >/dev/null
done

CENTER_PEERID="$(./pnet cert peerid --key "$CERT_DIR/center.key")"
sed \
  -e "s|test/pnet-e2e/ca.crt|$CERT_DIR/ca.crt|g" \
  -e "s|test/pnet-e2e/ca.key|$CERT_DIR/ca.key|g" \
  -e "s|test/pnet-e2e/node1.crt|$CERT_DIR/node1.crt|g" \
  -e "s|test/pnet-e2e/node1.key|$CERT_DIR/node1.key|g" \
  -e "s|node_cert_file: $CERT_DIR/ca.crt|node_cert_file: $CERT_DIR/center.crt|g" \
  -e "s|node_key_file: $CERT_DIR/ca.key|node_key_file: $CERT_DIR/center.key|g" \
  -e "s|/p2p/[A-Za-z0-9]*|/p2p/$CENTER_PEERID|g" \
  test/pnet-e2e/center-connect-cert-quic.yml > "$CERT_DIR/center.yml"
sed \
  -e "s|test/pnet-e2e/ca.crt|$CERT_DIR/ca.crt|g" \
  -e "s|test/pnet-e2e/ca.key|$CERT_DIR/ca.key|g" \
  -e "s|test/pnet-e2e/node1.crt|$CERT_DIR/node1.crt|g" \
  -e "s|test/pnet-e2e/node1.key|$CERT_DIR/node1.key|g" \
  -e "s|/p2p/[A-Za-z0-9]*|/p2p/$CENTER_PEERID|g" \
  test/pnet-e2e/node1-connect-cert-quic.yml > "$CERT_DIR/node1.yml"

pkill -f pnet 2>/dev/null || true; sleep 1
./pnet -c "$CERT_DIR/center.yml" > "$CERT_DIR/center.log" 2>&1 &
CENTER_PID=$!
sleep 2
timeout 8s ./pnet -c "$CERT_DIR/node1.yml" > "$CERT_DIR/node1.log" 2>&1 || true
kill $CENTER_PID 2>/dev/null || true
echo "=== CENTER ==="
cat "$CERT_DIR/center.log"
echo "=== NODE1 ==="
cat "$CERT_DIR/node1.log"
