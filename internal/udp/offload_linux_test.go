package udp

import (
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestBuffers checks that they are as large as this process may make them. With root's permissions, there
// is no limit, but not even root has all of them in a container of an ordinary user.
func TestBuffers(t *testing.T) {
	s, _ := listen(t)
	raw, err := s.conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		option, size int
		limit        string
	}{
		"send":    {unix.SO_SNDBUF, sendBufferSize, "/proc/sys/net/core/wmem_max"},
		"receive": {unix.SO_RCVBUF, receiveBufferSize, "/proc/sys/net/core/rmem_max"},
	} {
		text, err := os.ReadFile(test.limit)
		if errors.Is(err, fs.ErrNotExist) {
			t.Skip("the limit isn't visible in a network namespace")
		}
		if err != nil {
			t.Fatal(err)
		}
		limit, err := strconv.Atoi(strings.TrimSpace(string(text)))
		if err != nil {
			t.Fatal(err)
		}
		var got int
		var failure error
		if err := raw.Control(func(fd uintptr) {
			got, failure = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, test.option)
		}); err != nil || failure != nil {
			t.Fatal(err, failure)
		}
		t.Logf("the buffer to %s has %d bytes", name, got)
		if want := 2 * min(limit, test.size); got < want {
			t.Errorf("the buffer to %s has %d bytes, want at least %d", name, got, want)
		}
	}
}
