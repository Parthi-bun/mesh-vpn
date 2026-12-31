package httpd

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// listener accepts connections inside of a test's bubble, where waiting takes no time.
type listener struct {
	connections chan net.Conn
	failure     chan error
	closed      chan struct{}
}

func newListener() *listener {
	return &listener{make(chan net.Conn), make(chan error), make(chan struct{})}
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case connection := <-l.connections:
		return connection, nil
	case err := <-l.failure:
		return nil, err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *listener) Close() error   { close(l.closed); return nil }
func (l *listener) Addr() net.Addr { return &net.UnixAddr{} }

const request = "GET / HTTP/1.1\r\nHost: test\r\n\r\n"

// connect opens a connection and sends something.
func (l *listener) connect(t *testing.T, text string) net.Conn {
	t.Helper()
	near, far := net.Pipe()
	l.connections <- far
	if _, err := io.WriteString(near, text); err != nil {
		t.Fatal(err)
	}
	return near
}

// start serves requests until the returned function is called, which returns the result.
func start(t *testing.T, handler http.HandlerFunc) (l *listener, stop func() error) {
	l = newListener()
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { result <- Serve(ctx, l, handler, slog.New(slog.DiscardHandler)) }()
	return l, func() error { cancel(); return <-result }
}

func readAnswer(t *testing.T, connection net.Conn) (status int, body string) {
	t.Helper()
	response, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatal(err)
	}
	text, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(text)
}

// TestLastRequest stops the server while it still works on an answer. That one arrives, and takes as long as it needs.
func TestLastRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, stop := start(t, func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(time.Second)
			io.WriteString(w, "hello")
		})
		client := l.connect(t, request)
		synctest.Wait()
		begin, result := time.Now(), make(chan error, 1)
		go func() { result <- stop() }()
		if status, body := readAnswer(t, client); status != http.StatusOK || body != "hello" {
			t.Errorf("the answer is %d, %q", status, body)
		}
		if err := <-result; err != nil || time.Since(begin) >= timeout {
			t.Errorf("Serve() = %v after %v", err, time.Since(begin))
		}
		select {
		case <-l.closed:
		default:
			t.Error("the listener is still open")
		}
	})
}

// TestEndlessRequest has an answer that is never finished. It mustn't keep the program from ending.
func TestEndlessRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, stop := start(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		client := l.connect(t, request)
		synctest.Wait()
		begin := time.Now()
		if err := stop(); err != nil || time.Since(begin) != timeout {
			t.Errorf("Serve() = %v after %v, want nil after %v", err, time.Since(begin), timeout)
		}
		mustBeClosed(t, client)
	})
}

// TestSlowClients has clients that would keep a connection busy forever.
func TestSlowClients(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		answered := make(chan error, 1)
		l, stop := start(t, func(w http.ResponseWriter, _ *http.Request) {
			_, err := w.Write(make([]byte, 1<<20))
			answered <- err
		})
		defer stop()

		begin := time.Now()
		mustBeClosed(t, l.connect(t, strings.TrimSuffix(request, "\r\n")))
		if took := time.Since(begin); took != timeout {
			t.Errorf("a client that doesn't finish its request was cut off after %v, want %v", took, timeout)
		}
		begin = time.Now()
		l.connect(t, request)
		if err := <-answered; err == nil || time.Since(begin) != timeout {
			t.Errorf("a client that doesn't read its answer: %v after %v, want an error after %v", err, time.Since(begin), timeout)
		}
	})
}

// mustBeClosed waits for the end of a connection, and requires that nothing comes before.
func mustBeClosed(t *testing.T, connection net.Conn) {
	t.Helper()
	if text, err := io.ReadAll(connection); err != nil || len(text) > 0 {
		t.Errorf("read %q, %v, want the end of the connection", text, err)
	}
}

func TestLargeHeader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, stop := start(t, func(http.ResponseWriter, *http.Request) { t.Error("the request was accepted") })
		defer stop()
		near, far := net.Pipe()
		l.connections <- far
		go io.WriteString(near, strings.Replace(request, "Host", "X: "+strings.Repeat("x", 2*maxHeaderSize)+"\r\nHost", 1))
		if status, _ := readAnswer(t, near); status != http.StatusRequestHeaderFieldsTooLarge {
			t.Errorf("status %d, want a refusal", status)
		}
	})
}

// TestBrokenListener has the operating system take the address away. The program has to hear of that, and
// connections that are already there don't stay open.
func TestBrokenListener(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, stop := start(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hello") })
		client := l.connect(t, request)
		readAnswer(t, client)
		broken := errors.New("broken")
		l.failure <- broken
		synctest.Wait()
		if err := stop(); !errors.Is(err, broken) {
			t.Errorf("Serve() = %v, want %v", err, broken)
		}
		begin := time.Now()
		mustBeClosed(t, client)
		if waited := time.Since(begin); waited > 0 {
			t.Errorf("the connection was only closed after %v", waited)
		}
	})
}
