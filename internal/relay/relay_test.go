package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
)

var laptop, phone, web = noise.PublicKey{1}, noise.PublicKey{2}, noise.PublicKey{3}

// received is a datagram that a node got from the relay.
type received struct {
	from     noise.PublicKey
	datagram string
}

// client is a node that is connected to a relay.
type client struct {
	*Link
	inbox chan received
	end   chan error // Why the connection has ended.
}

// connect connects a node to a relay over a perfect network.
func connect(t *testing.T, server *Server, key noise.PublicKey) *client {
	t.Helper()
	near, far := net.Pipe()
	go server.Serve(t.Context(), key, far)
	c := &client{Link: NewLink(near), inbox: make(chan received, 1000), end: make(chan error, 1)}
	go func() {
		c.end <- c.Run(t.Context(), func(from noise.PublicKey, datagram []byte) {
			c.inbox <- received{from, string(datagram)}
		})
	}()
	synctest.Wait()
	return c
}

// expect checks what has arrived since the last call.
func (c *client) expect(t *testing.T, want ...received) {
	t.Helper()
	synctest.Wait()
	for _, want := range want {
		select {
		case got := <-c.inbox:
			if got != want {
				t.Errorf("received %.40q from %v, want %.40q from %v", got.datagram, got.from, want.datagram, want.from)
			}
		default:
			t.Errorf("%.40q from %v hasn't arrived", want.datagram, want.from)
		}
	}
	if len(c.inbox) > 0 {
		t.Errorf("%d more datagrams than expected, starting with %.40q", len(c.inbox), (<-c.inbox).datagram)
	}
}

func TestRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := NewServer(slog.New(slog.DiscardHandler))
		a, b, c := connect(t, server, laptop), connect(t, server, phone), connect(t, server, web)
		large := string(bytes.Repeat([]byte("x"), maxDatagramSize))
		a.Send(phone, []byte("one"))
		a.Send(phone, []byte(large))
		b.Send(laptop, []byte("two"))
		a.Send(noise.PublicKey{99}, []byte("to nobody"))
		a.Send(web, []byte("three"))
		b.expect(t, received{laptop, "one"}, received{laptop, large})
		a.expect(t, received{phone, "two"})
		c.expect(t, received{laptop, "three"})

		for name, datagram := range map[string][]byte{"empty": nil, "too large": make([]byte, maxDatagramSize+1)} {
			if a.Send(phone, datagram) {
				t.Errorf("Send() accepted a datagram that is %s", name)
			}
		}
		b.expect(t)
		want := Traffic{Nodes: 3, Datagrams: 4, Bytes: uint64(len("one") + len(large) + len("two") + len("three")), Unreachable: 1}
		if got := server.Traffic(); got != want {
			t.Errorf("Traffic() = %+v, want %+v", got, want)
		}
	})
}

// TestLargeDatagram has a hostile node ignore the limit on the size.
func TestLargeDatagram(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := NewServer(slog.New(slog.DiscardHandler))
		b := connect(t, server, phone)
		near, far := net.Pipe()
		end := make(chan error, 1)
		go func() { end <- server.Serve(t.Context(), laptop, far) }()
		go near.Write(encode(phone, make([]byte, maxDatagramSize+1)))
		if err := <-end; !errors.Is(err, errTooLarge) {
			t.Errorf("Serve() = %v, want %v", err, errTooLarge)
		}
		b.expect(t)
	})
}

// TestIdle leaves a connection alone for a day. Heartbeats keep it alive.
func TestIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := NewServer(slog.New(slog.DiscardHandler))
		a, b := connect(t, server, laptop), connect(t, server, phone)
		time.Sleep(24 * time.Hour)
		a.Send(phone, []byte("still there?"))
		b.expect(t, received{laptop, "still there?"})
	})
}

// TestReplacedConnection has a node connect again while the relay still believes in the old
// connection. The relay has to close that, or a member could use up its memory with thousands.
// The end of the old one mustn't affect the new one.
func TestReplacedConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := NewServer(slog.New(slog.DiscardHandler))
		a, old := connect(t, server, laptop), connect(t, server, phone)
		replacement := connect(t, server, phone)
		select {
		case err := <-old.end:
			if err == nil {
				t.Error("Run() = nil after the connection was closed")
			}
		default:
			t.Error("the old connection is still there")
		}
		a.Send(phone, []byte("hello"))
		replacement.expect(t, received{laptop, "hello"})
	})
}

// silent is a connection on which nothing arrives and everything sent is lost, without an
// error.
type silent struct{ closed chan struct{} }

func (s silent) Read([]byte) (int, error)    { <-s.closed; return 0, io.ErrClosedPipe }
func (s silent) Write(b []byte) (int, error) { return len(b), nil }
func (s silent) Close() error                { close(s.closed); return nil }

func TestSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		err := NewLink(silent{make(chan struct{})}).Run(t.Context(), nil)
		if !errors.Is(err, errSilence) || time.Since(start) != silenceTimeout {
			t.Errorf("Run() = %v after %v, want %v after %v", err, time.Since(start), errSilence, silenceTimeout)
		}
	})
}

// TestSlowReceiver has one node stop reading. That must neither block the relay for others
// nor pile up datagrams.
func TestSlowReceiver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := NewServer(slog.New(slog.DiscardHandler))
		a, c := connect(t, server, laptop), connect(t, server, web)
		_, stuck := net.Pipe()
		go server.Serve(t.Context(), phone, stuck)
		synctest.Wait()

		for range 10 * queueSize {
			a.Send(phone, make([]byte, 1000))
			synctest.Wait()
		}
		server.mu.RLock()
		waiting := len(server.links[phone].queue)
		server.mu.RUnlock()
		if waiting != queueSize {
			t.Errorf("%d datagrams are waiting, want %d", waiting, queueSize)
		}
		if got := server.Traffic(); got.Congested == 0 || got.Congested+got.Datagrams != 10*queueSize {
			t.Errorf("Traffic() = %+v, want %d datagrams in total", got, 10*queueSize)
		}
		a.Send(web, []byte("hello"))
		c.expect(t, received{laptop, "hello"})
	})
}

func TestCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, _ := net.Pipe()
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		if err := NewLink(near).Run(ctx, nil); !errors.Is(err, context.Canceled) {
			t.Errorf("Run() = %v, want %v", err, context.Canceled)
		}
	})
}

func FuzzDecode(f *testing.F) {
	f.Add(encode(laptop, []byte("hello")))
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 1})
	f.Fuzz(func(t *testing.T, stream []byte) {
		reader := bytes.NewReader(stream)
		buffer := make([]byte, noise.KeySize+maxDatagramSize)
		var encoded []byte
		for {
			peer, datagram, err := decode(reader, buffer)
			if err != nil {
				break
			}
			if len(datagram) == 0 {
				encoded = append(encoded, 0, 0)
			} else {
				encoded = append(encoded, encode(peer, datagram)...)
			}
		}
		if !bytes.HasPrefix(stream, encoded) {
			t.Errorf("%x was read as %x", stream, encoded)
		}
	})
}
