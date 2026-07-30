package vpn

import (
	"fmt"
	"runtime"
	"strings"
)

// normalizeTUNName maps configured interface names to platform conventions.
func normalizeTUNName(name string) string {
	name = strings.TrimSpace(name)
	switch runtime.GOOS {
	case "darwin":
		if name == "" || name == "pnet0" {
			return "utun"
		}
		if strings.HasPrefix(name, "utun") {
			return name
		}
		return "utun"
	case "windows":
		if name == "" {
			return "pnet0"
		}
		return name
	default:
		if name == "" {
			return "pnet0"
		}
		return name
	}
}

func tunPlatformHint() string {
	switch runtime.GOOS {
	case "linux":
		return ""
	case "darwin":
		return " (macOS assigns utunN; configured name may differ)"
	case "windows":
		return " (requires Wintun)"
	default:
		return fmt.Sprintf(" (unsupported GOOS %s)", runtime.GOOS)
	}
}
