package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

func TestAddresses(t *testing.T) {
	server := Server{Host: "control.example.com:8443", Fingerprint: Fingerprint{1, 2, 3}}
	var decoded Server
	if err := decoded.UnmarshalText([]byte(server.String())); err != nil || decoded != server {
		t.Errorf("decoded %v, %v, want %v", decoded, err, server)
	}
	key := JoinKey{Server: server, Admin: signed.PublicKey{4}, Invite: signed.PrivateKey{5}}
	if got, err := ParseJoinKey(key.Text()); err != nil || got != key {
		t.Errorf("ParseJoinKey() = %#v, %v", got, err)
	}
	if text := fmt.Sprint(key); strings.Contains(text, "mesh://") {
		t.Errorf("a join key was printed as %s", text)
	}
	ipv6 := Server{Host: "[2001:db8::1]:8443"}
	if err := decoded.UnmarshalText([]byte(ipv6.String())); err != nil || decoded != ipv6 {
		t.Errorf("decoded %v, %v, want %v", decoded, err, ipv6)
	}
}

func TestInvalidJoinKeys(t *testing.T) {
	valid := JoinKey{Server: Server{Host: "192.0.2.1:8443"}}.Text()
	for name, text := range map[string]string{
		"empty":             "",
		"cut off":           valid[:len(valid)-4],
		"other scheme":      strings.Replace(valid, "mesh://", "https://", 1),
		"no port":           strings.Replace(valid, ":8443", "", 1),
		"address only":      Server{Host: "192.0.2.1:8443"}.String(),
		"not base64":        strings.Replace(valid, "AAAA", "A!AA", 1),
		"control character": valid + "\n",
	} {
		if _, err := ParseJoinKey(text); err == nil {
			t.Errorf("%s: %q was accepted", name, text)
		}
	}
}

// transport answers every request with what is written to a pipe.
type transport struct{ body *io.PipeReader }

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) {
	go func() {
		<-r.Context().Done()
		t.body.CloseWithError(r.Context().Err())
	}()
	return &http.Response{StatusCode: http.StatusOK, Body: t.body}, nil
}

// TestSilentServer checks that a node notices when the connection has died, but not before
// heartbeats have failed to arrive for a while.
// TestRedirect has the server send a client to a service in the client's own network.
func TestRedirect(t *testing.T) {
	service := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("the service was sent %s %s", r.Method, r.URL)
	}))
	defer service.Close()
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		server := httptest.NewTLSServer(http.RedirectHandler(service.URL, status))
		defer server.Close()
		address := Server{Host: server.Listener.Addr().String(), Fingerprint: FingerprintOf(server.Certificate())}
		err := NewClient(address).Watch(t.Context(), NewToken(), nil)
		if refusal, ok := errors.AsType[*Error](err); !ok || refusal.Status != status {
			t.Errorf("Watch() = %v, want a refusal with status %d", err, status)
		}
	}
}

// TestConnections has a client send a request, change its mind while the connection is being made,
// and send another one. In between, the computer may have moved to another network. So the second
// request must not use a connection from before.
func TestConnections(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "{}")
	}))
	connecting, goOn := make(chan struct{}, 10), make(chan struct{})
	var connections atomic.Int32
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
			connecting <- struct{}{}
			<-goOn
		}
	}
	server.StartTLS()
	defer server.Close()
	client := NewClient(Server{Host: server.Listener.Addr().String(), Fingerprint: FingerprintOf(server.Certificate())})
	join := func(ctx context.Context) error {
		_, err := client.Join(ctx, membership.ID{}, signed.Document{}, NewToken())
		return err
	}

	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan error, 1)
	go func() { first <- join(ctx) }()
	<-connecting
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Errorf("Join() = %v after it was cancelled", err)
	}
	close(goOn)
	for i := range 3 {
		if err := join(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := connections.Load(); got != int32(i+2) {
			t.Errorf("after %d more requests, there have been %d connections", i+1, got)
		}
	}
}

func TestTooManyNodes(t *testing.T) {
	list := func(length int) []byte { return []byte(`{"nodes":[{}` + strings.Repeat(",{}", length-1) + `]}`) }
	var network Network
	if err := json.Unmarshal(list(MaxNodes), &network); err != nil || len(network.Nodes) != MaxNodes {
		t.Errorf("%d nodes: decoded %d, %v", MaxNodes, len(network.Nodes), err)
	}
	if err := json.Unmarshal(list(MaxNodes+1), &network); err == nil {
		t.Errorf("%d nodes were accepted", MaxNodes+1)
	}
	for _, text := range []string{`{"nodes":{}}`, `{"nodes":[1]}`} {
		if err := json.Unmarshal([]byte(text), &network); err == nil {
			t.Errorf("%s was accepted", text)
		}
	}
}

func TestSilentServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		body, server := io.Pipe()
		client := &Client{http: &http.Client{Transport: transport{body}}}
		updates := 0
		done := make(chan error, 1)
		go func() { done <- client.Watch(t.Context(), Token{}, func(Network) { updates++ }) }()
		fmt.Fprintln(server, `{"nodes":[]}`)
		for range 10 {
			time.Sleep(HeartbeatInterval)
			fmt.Fprintln(server)
		}
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("gave up despite heartbeats: %v", err)
		default:
		}
		start := time.Now()
		err := <-done
		if err == nil || !strings.Contains(err.Error(), "silent") || time.Since(start) != silenceTimeout {
			t.Errorf("Watch() ended after %s with %v", time.Since(start), err)
		}
		if updates != 1 {
			t.Errorf("%d updates, want 1", updates)
		}
	})
}
