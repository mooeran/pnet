//go:build windows

package service

import "os"

// newDumpSignalCh returns nil on Windows because SIGUSR1 does not exist there.
// Selecting on a nil channel blocks forever, so the peer-status dump feature
// is silently disabled on Windows.
func newDumpSignalCh() <-chan os.Signal {
	return nil
}

func newPathReloadSignal() (<-chan os.Signal, func()) {
	return nil, func() {}
}
