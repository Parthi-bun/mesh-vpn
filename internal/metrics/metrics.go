// Package metrics describes in numbers what a program does, for Prometheus and everything else that reads
// its text format: https://prometheus.io/docs/instrumenting/exposition_formats/
package metrics

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/Parthi-bun/mesh-vpn/internal/httpd"
)

const path = "/metrics"

// Family is a group of numbers with the same meaning. They differ in the values of their labels.
type Family struct {
	name, help, kind string
	labels           []string
	samples          []sample
}

type sample struct {
	number float64
	values []string // Of the labels, in the same order.
}

// Counter returns a family of numbers that only grow. By convention, its name ends in "_total".
func Counter(name, help string, labels ...string) *Family {
	return &Family{name: name, help: help, kind: "counter", labels: labels}
}

// Gauge returns a family of numbers that can also shrink.
func Gauge(name, help string, labels ...string) *Family {
	return &Family{name: name, help: help, kind: "gauge", labels: labels}
}

// Set adds a number to the family, with a value for each label.
func (f *Family) Set(number float64, values ...string) {
	if len(values) != len(f.labels) {
		panic(fmt.Sprintf("metrics: %s has %d labels, not %d", f.name, len(f.labels), len(values)))
	}
	f.samples = append(f.samples, sample{number, values})
}

// SetBool adds a number that is 1 for true and 0 for false.
func (f *Family) SetBool(yes bool, values ...string) {
	if yes {
		f.Set(1, values...)
	} else {
		f.Set(0, values...)
	}
}

var escape = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)

// Write writes families in the text format.
func Write(w io.Writer, families []*Family) error {
	out := bufio.NewWriter(w)
	for _, f := range families {
		fmt.Fprintf(out, "# HELP %s %s\n# TYPE %s %s\n", f.name, f.help, f.name, f.kind)
		for _, s := range f.samples {
			var labels []string
			for i, label := range f.labels {
				labels = append(labels, fmt.Sprintf(`%s="%s"`, label, escape.Replace(s.values[i])))
			}
			out.WriteString(f.name)
			if len(labels) > 0 {
				fmt.Fprintf(out, "{%s}", strings.Join(labels, ","))
			}
			fmt.Fprintf(out, " %s\n", strconv.FormatFloat(s.number, 'f', -1, 64))
		}
	}
	return out.Flush()
}

// Start offers the numbers to everybody who can reach an address, until ctx is cancelled. It calls collect for
// each request. Without an address, it does nothing.
func Start(ctx context.Context, address string, collect func() []*Family, log *slog.Logger) error {
	if address == "" {
		return nil
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("metrics: %w", err)
	}
	log.Info("metrics are available", "url", "http://"+listener.Addr().String()+path)
	go serve(ctx, listener, collect, log)
	return nil
}

func serve(ctx context.Context, listener net.Listener, collect func() []*Family, log *slog.Logger) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) {
		var text bytes.Buffer
		if err := Write(&text, collect()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Write(text.Bytes())
	})
	if err := httpd.Serve(ctx, listener, mux, log); err != nil {
		log.Error("metrics aren't available any more", "error", err)
	}
}
