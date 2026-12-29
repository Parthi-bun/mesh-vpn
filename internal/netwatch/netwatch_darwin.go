package netwatch

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	clockWithSleep    = unix.CLOCK_MONOTONIC_RAW
	clockWithoutSleep = unix.CLOCK_UPTIME_RAW
)

// openReports opens a routing socket, which receives every change to interfaces, addresses
// and routes.
func openReports() (*os.File, error) {
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "routing socket"), nil
}
