package metrics

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestWrite(t *testing.T) {
	sent := Counter("sent_bytes_total", "Bytes sent to a peer.", "peer", "path")
	sent.Set(12345678901, "web", "direct")
	sent.Set(0, `a "strange"`+"\n"+`\name`, "relay")
	connected := Gauge("connected", "Whether there is a connection.")
	connected.SetBool(true)
	latency := Gauge("latency_seconds", "How long a ping takes.")
	latency.Set(0.0125)

	var got strings.Builder
	if err := Write(&got, []*Family{sent, connected, latency, Gauge("nothing", "Has no numbers yet.")}); err != nil {
		t.Fatal(err)
	}
	const want = `# HELP sent_bytes_total Bytes sent to a peer.
# TYPE sent_bytes_total counter
sent_bytes_total{peer="web",path="direct"} 12345678901
sent_bytes_total{peer="a \"strange\"\n\\name",path="relay"} 0
# HELP connected Whether there is a connection.
# TYPE connected gauge
connected 1
# HELP latency_seconds How long a ping takes.
# TYPE latency_seconds gauge
latency_seconds 0.0125
# HELP nothing Has no numbers yet.
# TYPE nothing gauge
`
	if got.String() != want {
		t.Errorf("Write() wrote\n%s\nwant\n%s", got.String(), want)
	}
}

func TestServe(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	requests := 0.0
	go func() {
		defer close(stopped)
		serve(ctx, listener, func() []*Family {
			requests++
			f := Counter("requests_total", "Requests so far.")
			f.Set(requests)
			return []*Family{f}
		}, slog.New(slog.DiscardHandler))
	}()

	url := "http://" + listener.Addr().String()
	for _, want := range []string{"requests_total 1\n", "requests_total 2\n"} {
		response, err := http.Get(url + path)
		if err != nil {
			t.Fatal(err)
		}
		text, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || !strings.HasSuffix(string(text), want) {
			t.Errorf("the answer is %q, %v, want %q at the end", text, err, want)
		}
	}
	for _, request := range []struct{ method, path string }{{"GET", "/"}, {"POST", path}, {"GET", "/debug/pprof/"}} {
		r, err := http.NewRequest(request.method, url+request.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode/100 != 4 {
			t.Errorf("%s %s = %s, want a refusal", request.method, request.path, response.Status)
		}
	}
	cancel()
	<-stopped
	if _, err := http.Get(url + path); err == nil {
		t.Error("there is still an answer after the end")
	}
}
