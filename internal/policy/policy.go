// Package policy says which members of a mesh may connect to which others. Whatever no
// rule allows is forbidden.
//
// The administrator signs the policy, so the server that distributes it can't change it.
// Every policy has a higher version than the one before, so the server can't bring back
// an old one either.
package policy

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

const purpose = "policy v1"

// Policy is what the administrator has decided.
type Policy struct {
	Version uint64 `json:"version"`
	Rules   []Rule `json:"rules"`
	// Revoked lists members that have been removed, such as a stolen laptop.
	Revoked []membership.ID `json:"revoked,omitempty"`
}

// Rule allows some members to connect to others. Answers are always allowed, so a rule is
// only needed for the side that starts.
//
// From and To contain names of members, tags in the form "tag:server", or "*" for
// everyone. Allow contains "tcp:22", "udp:8000-8100", "tcp:*", "icmp", or "*" for
// everything.
type Rule struct {
	From  []string `json:"from"`
	To    []string `json:"to"`
	Allow []string `json:"allow"`
}

// Sign checks a policy and signs it on behalf of the administrator.
func Sign(admin signed.PrivateKey, policy Policy) (signed.Document, error) {
	if err := policy.Check(); err != nil {
		return signed.Document{}, err
	}
	return signed.Sign(admin, purpose, policy)
}

// Open checks a signed policy.
func Open(admin signed.PublicKey, document signed.Document) (Policy, error) {
	var policy Policy
	if err := document.Open(admin, purpose, &policy); err != nil {
		return Policy{}, fmt.Errorf("policy: %w", err)
	}
	if err := policy.Check(); err != nil {
		return Policy{}, fmt.Errorf("policy: %w", err)
	}
	return policy, nil
}

// Check reports the first mistake in the rules.
func (p Policy) Check() error {
	for i, rule := range p.Rules {
		if err := rule.check(); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	return nil
}

func (r Rule) check() error {
	if len(r.From) == 0 || len(r.To) == 0 || len(r.Allow) == 0 {
		return errors.New(`"from", "to" and "allow" are all required`)
	}
	for _, selector := range slices.Concat(r.From, r.To) {
		if selector == "*" {
			continue
		}
		if err := membership.CheckName(strings.TrimPrefix(selector, "tag:")); err != nil {
			return err
		}
	}
	for _, text := range r.Allow {
		if _, err := parsePermission(text); err != nil {
			return err
		}
	}
	return nil
}

// Protocol is an IP protocol number.
type Protocol uint8

// The protocols that a rule can name.
const (
	AnyProtocol Protocol = 0
	ICMP        Protocol = 1
	TCP         Protocol = 6
	UDP         Protocol = 17
)

// Permission is a protocol and, for TCP and UDP, a range of ports.
type Permission struct {
	Protocol    Protocol
	First, Last uint16
}

// Permits reports whether the permission covers a protocol and destination port. The port
// only matters for TCP and UDP.
func (p Permission) Permits(protocol Protocol, port uint16) bool {
	switch p.Protocol {
	case AnyProtocol:
		return true
	case TCP, UDP:
		return p.Protocol == protocol && p.First <= port && port <= p.Last
	default:
		return p.Protocol == protocol
	}
}

func parsePermission(text string) (Permission, error) {
	switch text {
	case "*":
		return Permission{Protocol: AnyProtocol}, nil
	case "icmp":
		return Permission{Protocol: ICMP}, nil
	}
	invalid := fmt.Errorf(`%q isn't something to allow: use "tcp:22", "udp:8000-8100", "tcp:*", "icmp" or "*"`, text)
	name, ports, _ := strings.Cut(text, ":")
	protocol, ok := map[string]Protocol{"tcp": TCP, "udp": UDP}[name]
	if !ok {
		return Permission{}, invalid
	}
	if ports == "*" {
		return Permission{Protocol: protocol, First: 0, Last: 65535}, nil
	}
	from, to, isRange := strings.Cut(ports, "-")
	if !isRange {
		to = from
	}
	first, err1 := strconv.ParseUint(from, 10, 16)
	last, err2 := strconv.ParseUint(to, 10, 16)
	if err1 != nil || err2 != nil || first > last {
		return Permission{}, invalid
	}
	return Permission{Protocol: protocol, First: uint16(first), Last: uint16(last)}, nil
}

// Permissions returns what one member may do on another. The policy must have been
// checked.
func (p Policy) Permissions(from, to membership.Member) []Permission {
	var all []Permission
	for _, rule := range p.Rules {
		if !matches(rule.From, from) || !matches(rule.To, to) {
			continue
		}
		for _, text := range rule.Allow {
			if permission, err := parsePermission(text); err == nil {
				all = append(all, permission)
			}
		}
	}
	return all
}

func matches(selectors []string, member membership.Member) bool {
	return slices.ContainsFunc(selectors, func(selector string) bool {
		if tag, isTag := strings.CutPrefix(selector, "tag:"); isTag {
			return slices.Contains(member.Tags, tag)
		}
		return selector == "*" || selector == member.Name
	})
}
