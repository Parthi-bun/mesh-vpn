package udp

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func listen(t *testing.T) (*Socket, uint16) {
	t.Helper()
	s, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, s.Port()
}

// newSeries returns datagrams with different contents. The last one has its own size.
func newSeries(count, size, last int) []byte {
	var series []byte
	for i := range count {
		if i == count-1 {
			size = last
		}
		series = append(series, bytes.Repeat([]byte{byte(i + 1)}, size)...)
	}
	return series
}

// receive returns datagrams until there are enough of them, and how many calls that took.
func receive(t *testing.T, s *Socket, want int, source netip.AddrPort) (datagrams [][]byte, calls int) {
	t.Helper()
	deadline := time.AfterFunc(5*time.Second, func() { s.Close() })
	defer deadline.Stop()
	buffer := make([]byte, MaxSeries)
	for len(datagrams) < want {
		n, size, from, err := s.Receive(buffer)
		if err != nil {
			t.Fatalf("after %d of %d datagrams: %v", len(datagrams), want, err)
		}
		if from != source {
			t.Fatalf("received from %v, want %v", from, source)
		}
		datagrams = slices.AppendSeq(datagrams, slices.Chunk(bytes.Clone(buffer[:n]), size))
		calls++
	}
	return datagrams, calls
}

func TestSeriesArrive(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1"} {
		a, portA := listen(t)
		b, portB := listen(t)
		ip := netip.MustParseAddr(address)
		for name, test := range map[string]struct{ count, size, last int }{
			"one datagram":             {1, 100, 100},
			"two":                      {2, 1452, 1452},
			"a shorter one at the end": {5, 1452, 7},
			"as much as possible":      {45, 1452, 1452},
			"too many bytes":           {60, 1452, 100},
			"too many datagrams":       {200, 64, 64},
			"large ones":               {20, 9000, 9000},
		} {
			series := newSeries(test.count, test.size, test.last)
			if err := a.Send(series, test.size, netip.AddrPortFrom(ip, portB)); err != nil {
				t.Fatalf("%s to %s: %v", name, address, err)
			}
			got, calls := receive(t, b, test.count, netip.AddrPortFrom(ip, portA))
			want := slices.Collect(slices.Chunk(series, test.size))
			if !slices.EqualFunc(got, want, bytes.Equal) {
				t.Errorf("%s to %s: the datagrams that arrived aren't the ones that were sent", name, address)
			}
			t.Logf("%s to %s: %d calls to receive %d datagrams", name, address, calls, test.count)
		}
	}
}

// TestEmptyDatagram checks that nobody can stop the tunnel with a series whose size is zero.
func TestEmptyDatagram(t *testing.T) {
	a, portA := listen(t)
	b, portB := listen(t)
	destination := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), portB)
	if _, err := a.conn.WriteToUDPAddrPort(nil, destination); err != nil {
		t.Fatal(err)
	}
	if err := a.Send([]byte("not empty"), 9, destination); err != nil {
		t.Fatal(err)
	}
	got, _ := receive(t, b, 1, netip.AddrPortFrom(destination.Addr(), portA))
	if string(got[0]) != "not empty" {
		t.Errorf("received %q", got[0])
	}
}

func TestSendReportsErrors(t *testing.T) {
	s, _ := listen(t)
	// Port 0 can't be reached.
	if err := s.Send(newSeries(3, 100, 100), 100, netip.MustParseAddrPort("127.0.0.1:0")); err == nil {
		t.Error("Send() reports no error")
	}
}

// TestPartOfSeriesIsLost checks that this isn't an error. Otherwise, all of it would go through the relay
// as well.
func TestPartOfSeriesIsLost(t *testing.T) {
	a, portA := listen(t)
	b, portB := listen(t)
	const tooLarge = 1 << 16
	destination := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), portB)
	if err := a.Send(newSeries(3, tooLarge, 100), tooLarge, destination); err != nil {
		t.Errorf("Send() = %v, although one datagram could be sent", err)
	}
	if got, _ := receive(t, b, 1, netip.AddrPortFrom(destination.Addr(), portA)); len(got[0]) != 100 {
		t.Errorf("received %d bytes instead of the last datagram", len(got[0]))
	}
}

func TestCloseInterruptsReceive(t *testing.T) {
	s, _ := listen(t)
	result := make(chan error)
	go func() {
		_, _, _, err := s.Receive(make([]byte, MaxSeries))
		result <- err
	}()
	time.Sleep(10 * time.Millisecond) // Receiving should have begun, but the test also passes if not.
	s.Close()
	if err := <-result; !errors.Is(err, net.ErrClosed) {
		t.Errorf("Receive() = %v, want net.ErrClosed", err)
	}
}
