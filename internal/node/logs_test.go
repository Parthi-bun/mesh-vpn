package node

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// logs collects everything that the nodes and the server of a test have to say, including what is only
// meant for debugging. None of it may contain a secret.
type logs struct {
	mu      sync.Mutex
	text    bytes.Buffer
	secrets []secret
}

type secret struct {
	name  string
	value []byte
}

func (l *logs) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func (l *logs) Write(line []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(line)
}

func (l *logs) keepOut(name string, value []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.secrets = append(l.secrets, secret{name, value})
}

// check looks for the secrets in all forms in which a program could write them by accident.
func (l *logs) check(t *testing.T) {
	l.mu.Lock()
	defer l.mu.Unlock()
	text := l.text.String()
	for _, s := range l.secrets {
		for _, form := range s.forms() {
			if at := strings.Index(text, form); at >= 0 {
				line := text[strings.LastIndex(text[:at], "\n")+1:]
				line, _, _ = strings.Cut(line, "\n")
				t.Errorf("the log contains %s: %s", s.name, line)
			}
		}
	}
}

func (s secret) forms() []string {
	list, inGo := fmt.Sprint(s.value), fmt.Sprintf("%#v", s.value)
	quoted := strconv.Quote(string(s.value))
	forms := []string{string(s.value), quoted[1 : len(quoted)-1], hex.EncodeToString(s.value),
		strings.Trim(list, "[]"), strings.TrimPrefix(inGo[:len(inGo)-1], "[]byte{")}
	// Inside a longer text, such as a join key, base64 looks different depending on what comes before. What is
	// left without the first and the last bytes is the same in one of three cases.
	for before := range 3 {
		middle := s.value[(3-before)%3:]
		middle = middle[:len(middle)/3*3]
		forms = append(forms, base64.RawStdEncoding.EncodeToString(middle), base64.RawURLEncoding.EncodeToString(middle))
	}
	return forms
}

// TestLogsAreChecked makes sure that the check would notice something.
func TestLogsAreChecked(t *testing.T) {
	value := []byte("0123456789abcdef\x00\xff\n3456789ABCDEF")
	forms := secret{"a key", value}.forms()
	contains := func(text string) bool {
		for _, form := range forms {
			if strings.Contains(text, form) {
				return true
			}
		}
		return false
	}
	for _, before := range []string{"", "x", "xy", "xyz"} {
		text := append([]byte(before), value...)
		for name, line := range map[string]string{
			"base64":    base64.StdEncoding.EncodeToString(text),
			"base64url": base64.RawURLEncoding.EncodeToString(append(text, "more"...)),
			"hex":       hex.EncodeToString(text),
			"%v":        fmt.Sprint(text),
			"%#v":       fmt.Sprintf("%#v", text),
			"%s":        string(text),
			"%q":        fmt.Sprintf("%q", text),
		} {
			if !contains("before " + line + " after") {
				t.Errorf("%s with %d bytes in front isn't noticed: %s", name, len(before), line)
			}
		}
	}
	if contains(base64.StdEncoding.EncodeToString([]byte("another key of the same length!!"))) {
		t.Error("another key is taken for this one")
	}
}
