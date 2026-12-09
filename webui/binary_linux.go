//go:build linux

package webui

import "os"

// openCurrentExecutable opens the image this process is running.
// /proc/self/exe stays pointed at that inode when the on-disk path is replaced.
func openCurrentExecutable() (*os.File, error) {
	return os.Open("/proc/self/exe")
}
