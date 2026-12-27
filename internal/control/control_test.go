package control

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"meshvpn/internal/signed"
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
func TestSilentServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		body, server := io.Pipe()
		client := &Client{http: &http.Client{Transport: transport{body}}}
		updates := 0
		done := make(chan error, 1)
		go func() { done <- client.Watch(t.Context(), Token{}, 1, func(Network) { updates++ }) }()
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
