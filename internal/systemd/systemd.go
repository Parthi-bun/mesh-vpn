// Package systemd tells systemd how a service is doing.
package systemd

import (
	"log/slog"
	"net"
	"os"
)

// socket is where systemd waits for news, or empty if it doesn't. It leaves the environment at once, so that programs
// that this one starts don't get it. Some of them, such as resolvectl, have news as well, and systemd complains about that.
var socket = take("NOTIFY_SOCKET")

func take(variable string) string {
	value := os.Getenv(variable)
	os.Unsetenv(variable)
	return value
}

// Ready tells systemd that this program does its work now. "systemctl start" waits for that, so it can say
// whether the start has worked. If something else has started the program, Ready does nothing.
//
// This is what sd_notify(3) does: https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html
func Ready(log *slog.Logger) {
	if socket == "" {
		return
	}
	if err := send(socket, "READY=1"); err != nil {
		log.Error("can't tell systemd that the start has worked", "error", err)
	}
}

func send(socket, message string) error {
	conn, err := net.Dial("unixgram", socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(message))
	return err
}
