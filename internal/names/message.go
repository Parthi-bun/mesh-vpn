package names

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

// These parts of a DNS message are defined in RFC 1035, section 4.1.
const (
	headerSize = 12

	flagResponse         = 1 << 15
	operationMask        = 0xf << 11 // Zero is an ordinary query.
	flagAuthoritative    = 1 << 10
	flagRecursionDesired = 1 << 8

	typeA         = 1
	typeAny       = 255
	classInternet = 1

	// maxLabelSize is the limit for each part of a name between two dots.
	maxLabelSize = 63
)

// result says how the question went. It takes up the last bits of the flags.
type result uint16

const (
	success        result = 0
	formatError    result = 1
	nameError      result = 3 // There is no such name.
	notImplemented result = 4
	refused        result = 5
)

// timeToLive is for how many seconds others may remember an answer.
const timeToLive = 60

var errQuestion = errors.New("malformed question")

// question is what somebody wants to know.
type question struct {
	raw         []byte // As it was asked. The answer has to repeat it.
	name        string // In lower case, without a dot at the end.
	kind, class uint16
}

// parseQuestion reads the question at the beginning of b.
func parseQuestion(b []byte) (question, error) {
	var labels []string
	rest := b
	for {
		if len(rest) == 0 {
			return question{}, errQuestion
		}
		size := int(rest[0])
		rest = rest[1:]
		if size == 0 {
			break
		}
		// Larger numbers refer to an earlier name in the message, but there is none.
		if size > maxLabelSize || size > len(rest) || bytes.IndexByte(rest[:size], '.') >= 0 {
			return question{}, errQuestion
		}
		labels = append(labels, string(rest[:size]))
		rest = rest[size:]
	}
	if len(rest) < 4 {
		return question{}, errQuestion
	}
	return question{
		raw:   b[:len(b)-len(rest)+4],
		name:  strings.ToLower(strings.Join(labels, ".")),
		kind:  binary.BigEndian.Uint16(rest),
		class: binary.BigEndian.Uint16(rest[2:]),
	}, nil
}

// answer returns the reply to a query, or nil if it deserves none. The names in addresses are
// complete, and in lower case.
func answer(query []byte, addresses map[string]netip.Addr) []byte {
	if len(query) < headerSize {
		return nil
	}
	flags := binary.BigEndian.Uint16(query[2:])
	if flags&flagResponse != 0 {
		return nil // Two servers could go on answering each other forever.
	}
	if flags&operationMask != 0 {
		return reply(query, notImplemented, nil, netip.Addr{})
	}
	if binary.BigEndian.Uint16(query[4:]) != 1 {
		return reply(query, formatError, nil, netip.Addr{})
	}
	q, err := parseQuestion(query[headerSize:])
	if err != nil {
		return reply(query, formatError, nil, netip.Addr{})
	}
	if q.class != classInternet || q.name != Domain && !strings.HasSuffix(q.name, "."+Domain) {
		return reply(query, refused, q.raw, netip.Addr{})
	}
	address, exists := addresses[q.name]
	switch {
	case !exists && q.name != Domain:
		return reply(query, nameError, q.raw, netip.Addr{})
	case q.kind != typeA && q.kind != typeAny:
		return reply(query, success, q.raw, netip.Addr{}) // The name exists, but not with this type.
	}
	return reply(query, success, q.raw, address)
}

// reply builds a reply, with an address unless that is the zero Addr.
func reply(query []byte, r result, question []byte, address netip.Addr) []byte {
	asked := binary.BigEndian.Uint16(query[2:])
	flags := flagResponse | flagAuthoritative | asked&(operationMask|flagRecursionDesired) | uint16(r)
	var questions, answers uint16
	if question != nil {
		questions = 1
	}
	if address.IsValid() {
		answers = 1
	}
	b := append([]byte(nil), query[:2]...) // The ID, by which the other side recognises the reply.
	for _, field := range []uint16{flags, questions, answers, 0, 0} {
		b = binary.BigEndian.AppendUint16(b, field)
	}
	b = append(b, question...)
	if address.IsValid() {
		b = binary.BigEndian.AppendUint16(b, 0xc000|headerSize) // The name is the one in the question.
		b = binary.BigEndian.AppendUint16(b, typeA)
		b = binary.BigEndian.AppendUint16(b, classInternet)
		b = binary.BigEndian.AppendUint32(b, timeToLive)
		b = binary.BigEndian.AppendUint16(b, uint16(address.BitLen()/8))
		b = append(b, address.AsSlice()...)
	}
	return b
}
