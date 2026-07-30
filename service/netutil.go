package service

// netutil provides shared TCP/Unix socket listen and dial helpers.
//
// Address format:
//
//	"/path/to.sock"           — Unix domain socket (absolute path)
//	"unix:///path/to.sock"    — Unix domain socket (explicit scheme)
//	"unix://path/to.sock"     — Unix domain socket (relative, less common)
//	"host:port"               — TCP

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// streamListen creates a net.Listener on addr.
// If addr looks like a Unix socket path the socket file is removed first
// so the listener starts clean.
func streamListen(addr string) (net.Listener, error) {
	network, path, err := parseStreamAddr(addr)
	if err != nil {
		return nil, err
	}
	if network == "unix" {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("mkdir %s: %w", dir, err)
		}
		// Remove stale socket file — same pattern as xmgr.
		_ = os.Remove(path)
	}
	return net.Listen(network, path)
}

// streamDial dials addr synchronously via TCP or Unix socket.
func streamDial(ctx context.Context, addr string) (net.Conn, error) {
	network, path, err := parseStreamAddr(addr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{}
	return d.DialContext(ctx, network, path)
}

// parseStreamAddr returns ("unix", path) or ("tcp", addr).
func parseStreamAddr(addr string) (network, path string, err error) {
	switch {
	case strings.HasPrefix(addr, "unix://"):
		// "unix:///abs/path" or "unix://rel/path"
		p := strings.TrimPrefix(addr, "unix://")
		// Strip leading slash from "unix:///abs" → "/abs"
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return "unix", p, nil
	case strings.HasPrefix(addr, "/"):
		return "unix", addr, nil
	case addr == "":
		return "", "", fmt.Errorf("empty address")
	default:
		return "tcp", addr, nil
	}
}
