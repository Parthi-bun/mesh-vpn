// Package systemd tells systemd how a service is doing.
package systemd

import (
	"log/slog"
	"net"
	"os"
)

// Ready tells systemd that this program does its work now. "systemctl start" waits for that, so it can say
// whether the start has worked. If something else has started the program, Ready does nothing.
//
// This is what sd_notify(3) does: https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html
func Ready(log *slog.Logger) {
	socket := os.Getenv("NOTIFY_SOCKET")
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
