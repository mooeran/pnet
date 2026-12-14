package config

import (
	"fmt"
	"net"
	"strings"
	"unicode"
)

func validateListenAddress(field, addr string, requireTCPPort bool) error {
	switch {
	case strings.HasPrefix(addr, "@"):
		name := addr[1:]
		if name == "" || strings.IndexFunc(name, unicode.IsSpace) != -1 {
			return fmt.Errorf("%s virtual address %q must have a non-empty name without whitespace", field, addr)
		}
		return nil
	case strings.HasPrefix(addr, "unix://"):
		path := strings.TrimPrefix(addr, "unix://")
		if strings.TrimSpace(path) == "" || path == "/" {
			return fmt.Errorf("%s unix socket %q must have a non-empty path", field, addr)
		}
		return nil
	case strings.HasPrefix(addr, "/"):
		if len(addr) <= 1 || strings.TrimSpace(addr) == "/" {
			return fmt.Errorf("%s unix socket %q must have a non-empty path", field, addr)
		}
		return nil
	default:
		_, port, err := net.SplitHostPort(addr)
		if err != nil || requireTCPPort && strings.TrimSpace(port) == "" {
			return fmt.Errorf("%s must be host:port, unix socket path, or @name: %q", field, addr)
		}
		return nil
	}
}
