package policy

import (
	"errors"
	"slices"
	"testing"

	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

var (
	laptop = membership.Member{Name: "laptop", Tags: []string{"staff"}}
	phone  = membership.Member{Name: "phone"}
	web    = membership.Member{Name: "web", Tags: []string{"server", "public"}}
)

func TestPermissions(t *testing.T) {
	p := Policy{Rules: []Rule{
		{From: []string{"tag:staff"}, To: []string{"tag:server"}, Allow: []string{"tcp:22", "udp:8000-8100"}},
		{From: []string{"*"}, To: []string{"web"}, Allow: []string{"icmp"}},
		{From: []string{"phone"}, To: []string{"*"}, Allow: []string{"tcp:*"}},
	}}
	if err := p.Check(); err != nil {
		t.Fatal(err)
	}
	ssh, media := Permission{TCP, 22, 22}, Permission{UDP, 8000, 8100}
	ping, anyTCP := Permission{Protocol: ICMP}, Permission{TCP, 0, 65535}
	for _, tc := range []struct {
		from, to membership.Member
		want     []Permission
	}{
		{laptop, web, []Permission{ssh, media, ping}},
		{phone, web, []Permission{ping, anyTCP}},
		{phone, laptop, []Permission{anyTCP}},
		{web, laptop, nil}, // Rules have a direction.
		{laptop, phone, nil},
		// A name isn't a tag, and a tag isn't a name.
		{membership.Member{Name: "staff"}, membership.Member{Name: "server"}, nil},
	} {
		if got := p.Permissions(tc.from, tc.to); !slices.Equal(got, tc.want) {
			t.Errorf("%s to %s: %v, want %v", tc.from.Name, tc.to.Name, got, tc.want)
		}
	}
	if got := (Policy{}).Permissions(laptop, web); len(got) != 0 {
		t.Errorf("an empty policy allows %v", got)
	}
}

func TestPermits(t *testing.T) {
	for _, tc := range []struct {
		permission string
		protocol   Protocol
		port       uint16
		want       bool
	}{
		{"tcp:22", TCP, 22, true},
		{"tcp:22", TCP, 23, false},
		{"tcp:22", UDP, 22, false},
		{"udp:8000-8100", UDP, 8000, true},
		{"udp:8000-8100", UDP, 8100, true},
		{"udp:8000-8100", UDP, 7999, false},
		{"udp:8000-8100", UDP, 8101, false},
		{"tcp:*", TCP, 65535, true},
		{"tcp:*", ICMP, 0, false},
		{"icmp", ICMP, 0, true},
		{"icmp", TCP, 0, false},
		{"*", 47, 0, true},
	} {
		permission, err := parsePermission(tc.permission)
		if err != nil {
			t.Fatal(err)
		}
		if got := permission.Permits(tc.protocol, tc.port); got != tc.want {
			t.Errorf("%q permits protocol %d, port %d: %t, want %t", tc.permission, tc.protocol, tc.port, got, tc.want)
		}
	}
}

func TestInvalidRules(t *testing.T) {
	admin := signed.GenerateKey()
	everyone := []string{"*"}
	for name, rule := range map[string]Rule{
		"no source":       {To: everyone, Allow: everyone},
		"no destination":  {From: everyone, Allow: everyone},
		"nothing allowed": {From: everyone, To: everyone},
		"bad name":        {From: []string{"my laptop"}, To: everyone, Allow: everyone},
		"bad tag":         {From: everyone, To: []string{"tag:"}, Allow: everyone},
		"no port":         {From: everyone, To: everyone, Allow: []string{"tcp"}},
		"bad port":        {From: everyone, To: everyone, Allow: []string{"tcp:65536"}},
		"backwards":       {From: everyone, To: everyone, Allow: []string{"udp:9-8"}},
		"half a range":    {From: everyone, To: everyone, Allow: []string{"udp:9-"}},
		"port for ICMP":   {From: everyone, To: everyone, Allow: []string{"icmp:1"}},
		"other protocol":  {From: everyone, To: everyone, Allow: []string{"sctp:1"}},
	} {
		if _, err := Sign(admin, Policy{Rules: []Rule{rule}}); err == nil {
			t.Errorf("%s: Sign() succeeded", name)
		}
	}
}

func TestSignature(t *testing.T) {
	admin, server := signed.GenerateKey(), signed.GenerateKey()
	document, err := Sign(admin, Policy{Version: 3})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Open(admin.Public(), document); err != nil || got.Version != 3 {
		t.Errorf("Open() = %+v, %v", got, err)
	}
	forged, err := Sign(server, Policy{Version: 4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(admin.Public(), forged); !errors.Is(err, signed.ErrSignature) {
		t.Errorf("Open() error = %v, want ErrSignature", err)
	}
}
