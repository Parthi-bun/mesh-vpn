package netwatch

import (
	"os"

	"golang.org/x/sys/unix"
)

const (
	clockWithSleep    = unix.CLOCK_BOOTTIME
	clockWithoutSleep = unix.CLOCK_MONOTONIC
)

// openReports opens a netlink socket that receives changes to interfaces, addresses and
// routes.
func openReports() (*os.File, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	const groups = unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV4_ROUTE |
		unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV6_ROUTE
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "netlink socket"), nil
}
