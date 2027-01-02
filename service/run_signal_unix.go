//go:build !windows

package service

import (
	"os"
	"os/signal"
	"syscall"
)

// newDumpSignalCh returns a channel that receives a value whenever SIGUSR1 is
// delivered. Receiving triggers a peer-status dump to stderr. SIGUSR1 is a
// Unix-only signal, so this helper lives behind a build constraint.
func newDumpSignalCh() <-chan os.Signal {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGUSR1)
	return ch
}

func newPathReloadSignal() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	return ch, func() { signal.Stop(ch) }
}
