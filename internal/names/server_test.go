package names

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

var web = netip.MustParseAddr("10.90.0.3")

// newResolver starts a server that knows two members. It returns Go's own DNS client, which asks
// only this server.
func newResolver(t *testing.T) (*Server, *net.Resolver) {
	t.Helper()
	server := NewServer(slog.New(slog.DiscardHandler))
	own := netip.MustParseAddr("127.0.0.1")
	address, err := server.listen(own)
	if err != nil {
		t.Fatal(err)
	}
	if address.Addr() != own {
		t.Errorf("the server listens on %v, so others may be able to ask it", address)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
	server.SetMembers(map[string]netip.Addr{"web": web, "build-7": netip.MustParseAddr("10.90.0.4")})
	return server, &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", address.String())
	}}
}

func TestLookup(t *testing.T) {
	server, resolver := newResolver(t)
	for name, want := range map[string]string{
		"web.mesh.internal.":          "10.90.0.3",
		"WEB.Mesh.Internal.":          "10.90.0.3",
		"build-7.mesh.internal.":      "10.90.0.4",
		"nobody.mesh.internal.":       "no such host",
		"www.web.mesh.internal.":      "no such host",
		"mesh.internal.":              "no such host", // It exists, but has no address.
		"web.":                        "server misbehaving",
		"web.example.com.":            "server misbehaving",
		"notmesh.internal.":           "server misbehaving",
		"web.mesh.internal.evil.com.": "server misbehaving",
	} {
		addresses, err := resolver.LookupNetIP(t.Context(), "ip", name)
		if problem := (*net.DNSError)(nil); errors.As(err, &problem) {
			if problem.Err != want {
				t.Errorf("%s: %v, want %s", name, err, want)
			}
		} else if err != nil || len(addresses) != 1 || addresses[0].Unmap().String() != want {
			t.Errorf("%s: %v, %v, want %s", name, addresses, err, want)
		}
	}

	server.SetMembers(map[string]netip.Addr{"laptop": netip.MustParseAddr("10.90.0.1")})
	if addresses, err := resolver.LookupNetIP(t.Context(), "ip4", "web.mesh.internal."); err == nil {
		t.Errorf("web still has the addresses %v after it is gone", addresses)
	}
}

// query returns a question about a name.
func query(flags uint16, questions int, name string, kind, class uint16) []byte {
	b := []byte{0xab, 0xcd}
	for _, field := range []uint16{flags, uint16(questions), 0, 0, 0} {
		b = binary.BigEndian.AppendUint16(b, field)
	}
	for _, label := range strings.Split(name, ".") {
		b = append(append(b, byte(len(label))), label...)
	}
	b = append(b, 0)
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, kind), class)
}

func TestAnswer(t *testing.T) {
	const name = "web." + Domain
	addresses := map[string]netip.Addr{name: web}
	const typeAAAA, classChaos = 28, 3
	good := query(flagRecursionDesired, 1, name, typeA, classInternet)
	withDot := slices.Clone(good)
	withDot[headerSize+4] = '.' // This turns "web", 4, "mesh" into "web", 46, ....
	for what, test := range map[string]struct {
		query   []byte
		want    result
		answers uint16
	}{
		"an address":               {good, success, 1},
		"anything":                 {query(0, 1, name, typeAny, classInternet), success, 1},
		"an IPv6 address":          {query(0, 1, name, typeAAAA, classInternet), success, 0},
		"the domain":               {query(0, 1, Domain, typeA, classInternet), success, 0},
		"a stranger":               {query(0, 1, "nobody."+Domain, typeA, classInternet), nameError, 0},
		"an IPv6 one of a strange": {query(0, 1, "nobody."+Domain, typeAAAA, classInternet), nameError, 0},
		"another domain":           {query(0, 1, "example.com", typeA, classInternet), refused, 0},
		"another class":            {query(0, 1, name, typeA, classChaos), refused, 0},
		"a change":                 {query(5<<11, 1, name, typeA, classInternet), notImplemented, 0},
		"nothing":                  {query(0, 0, name, typeA, classInternet), formatError, 0},
		"two things":               {query(0, 2, name, typeA, classInternet), formatError, 0},
		"half a question":          {good[:len(good)-1], formatError, 0},
		"a label that is too long": {withDot, formatError, 0},
	} {
		got := answer(test.query, addresses)
		if len(got) < headerSize {
			t.Errorf("%s: the answer is %x", what, got)
			continue
		}
		asked, flags := binary.BigEndian.Uint16(test.query[2:]), binary.BigEndian.Uint16(got[2:])
		if string(got[:2]) != "\xab\xcd" || flags&flagResponse == 0 || (flags^asked)&(operationMask|flagRecursionDesired) != 0 {
			t.Errorf("%s: %x doesn't fit the query %x", what, got, test.query)
		}
		if r, answers := result(flags&0xf), binary.BigEndian.Uint16(got[6:]); r != test.want || answers != test.answers {
			t.Errorf("%s: result %d with %d answers, want %d with %d", what, r, answers, test.want, test.answers)
		}
	}
	for what, query := range map[string][]byte{
		"nothing":          nil,
		"half a header":    good[:headerSize-1],
		"another response": answer(good, addresses),
	} {
		if got := answer(query, addresses); got != nil {
			t.Errorf("%s: %x, want no answer at all", what, got)
		}
	}
}

// TestTimeToLive requires that nobody remembers for long what may change at any time.
func TestTimeToLive(t *testing.T) {
	question := query(0, 1, "web."+Domain, typeA, classInternet)
	record := answer(question, map[string]netip.Addr{"web." + Domain: web})[len(question):]
	const beforeTime = 2 + 2 + 2 // The name, the type and the class.
	if seconds := binary.BigEndian.Uint32(record[beforeTime:]); seconds > 60 {
		t.Errorf("others may remember an address for %d seconds", seconds)
	}
}

// FuzzAnswer sends anything to the server. An answer must never be much larger than the question,
// or somebody could use it to flood others.
func FuzzAnswer(f *testing.F) {
	addresses := map[string]netip.Addr{"web." + Domain: web}
	f.Add(query(0, 1, "web."+Domain, typeA, classInternet))
	f.Add(query(0, 1, "example.com", typeAny, classInternet))
	f.Fuzz(func(t *testing.T, query []byte) {
		got := answer(query, addresses)
		const record = 16
		if len(got) > len(query)+record {
			t.Errorf("%d bytes in return for %d", len(got), len(query))
		}
		if got != nil && len(got) < headerSize {
			t.Errorf("the answer is just %x", got)
		}
	})
}

// fakeSystem records the names that it is told.
type fakeSystem struct {
	names   []string
	calls   int
	failure error
}

func (f *fakeSystem) setNames(names []string) error {
	f.names = names
	f.calls++
	return f.failure
}

func (f *fakeSystem) Close() error { return nil }

func TestRegisteredNames(t *testing.T) {
	server, _ := newResolver(t)
	system := new(fakeSystem)
	server.registration = system
	busy := errors.New("the system is busy")
	for _, step := range []struct {
		name    string
		members []string
		failure error
		calls   int
	}{
		{"at first", []string{"web", "laptop"}, nil, 1},
		{"without a change", []string{"laptop", "web"}, nil, 1},
		{"with a new name", []string{"laptop", "phone", "web"}, busy, 2},
		{"after a failure", []string{"laptop", "phone", "web"}, nil, 3},
		{"with too many names", []string{"laptop", "phone", "tablet", "web"}, errTooMany, 4},
		{"after that", []string{"laptop", "phone", "tablet", "web"}, errTooMany, 4},
	} {
		members := make(map[string]netip.Addr)
		for _, name := range step.members {
			members[name] = web
		}
		system.failure = step.failure
		server.SetMembers(members)
		if system.calls != step.calls {
			t.Errorf("%s: the system was told %d times, want %d", step.name, system.calls, step.calls)
		}
		var want []string
		for _, name := range slices.Sorted(slices.Values(step.members)) {
			want = append(want, name+".mesh.internal")
		}
		if !slices.Equal(system.names, want) {
			t.Errorf("%s: the system knows %v, want %v", step.name, system.names, want)
		}
	}
}
