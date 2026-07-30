#!/bin/bash
set -eu

CLOUDFLARED_PID=""
PNET_PID=""
TOKEN_FILE=""

cleanup() {
    echo "Received signal, shutting down..."
    trap - TERM INT
    for pid in "$CLOUDFLARED_PID" "$PNET_PID"; do
        [ -n "$pid" ] && kill -TERM "$pid" 2>/dev/null || true
    done
    wait || true
    [ -n "$TOKEN_FILE" ] && rm -f "$TOKEN_FILE"
    exit 0
}

trap cleanup TERM INT

# 优先从只读 secret 文件读取；兼容环境变量时先转存到 0600 临时文件，
# 避免 token 出现在 cloudflared 的进程参数和继承环境中。
TOKEN_SOURCE="${PNET_TUNNEL_TOKEN_FILE:-}"
if [ -z "$TOKEN_SOURCE" ] && [ -n "${PNET_TUNNEL_TOKEN:-}" ]; then
    TOKEN_FILE="$(mktemp)"
    chmod 600 "$TOKEN_FILE"
    printf '%s' "$PNET_TUNNEL_TOKEN" > "$TOKEN_FILE"
    TOKEN_SOURCE="$TOKEN_FILE"
fi
unset PNET_TUNNEL_TOKEN

if [ -n "$TOKEN_SOURCE" ]; then
    if [ ! -r "$TOKEN_SOURCE" ]; then
        echo "PNET_TUNNEL_TOKEN_FILE is not readable" >&2
        exit 1
    fi
    /usr/local/bin/cloudflared tunnel --no-autoupdate run --token-file "$TOKEN_SOURCE" &
    CLOUDFLARED_PID=$!
fi

# 启动 pnet
if [ -n "$CLOUDFLARED_PID" ]; then
    /usr/local/bin/pnet "$@" &
    PNET_PID=$!

    set +e
    if ! wait -n 2>/dev/null; then
        while true; do
            for pid_var in CLOUDFLARED_PID PNET_PID; do
                pid=${!pid_var}
                if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
                    wait "$pid" 2>/dev/null
                    EXIT_CODE=$?
                    break 2
                fi
            done
            sleep 1
        done
    else
        EXIT_CODE=$?
    fi
    set -e

    cleanup
    exit "$EXIT_CODE"
else
    [ -n "$TOKEN_FILE" ] && rm -f "$TOKEN_FILE"
    exec /usr/local/bin/pnet "$@"
fi
