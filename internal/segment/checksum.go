package segment

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

var errChecksumPlace = errors.New("the checksum isn't inside the packet")

// CompleteChecksum computes a checksum that the operating system has left to the network hardware. It
// is for everything from start on. The place for it comes offset bytes later, and already contains the
// sum of the addresses, which the checksum also has to cover.
func CompleteChecksum(packet []byte, start, offset int) error {
	if place := start + offset; place+2 > len(packet) {
		return errChecksumPlace
	}
	putChecksum(packet[start+offset:], add(0, packet[start:]))
	return nil
}

// Internet checksums are sums of 16-bit numbers, in which the carry is added again at the other end.
// RFC 1071 explains why it is possible to add 64 bits at once instead, and in any byte order.

// add adds data to a sum. If more is to follow, the data needs an even size.
func add(sum uint64, data []byte) uint64 {
	var carry uint64
	for len(data) >= 64 {
		sum, carry = bits.Add64(sum, binary.NativeEndian.Uint64(data[0:]), carry)
		sum, carry = bits.Add64(sum, binary.NativeEndian.Uint64(data[8:]), carry)
		sum, carry = bits.Add64(sum, binary.NativeEndian.Uint64(data[16:]), carry)
		sum, carry = bits.Add64(sum, binary.NativeEndian.Uint64(data[24:]), carry)
		sum, carry = bits.Add64(sum, binary.NativeEndian.Uint64(data[32:]), carry)
		sum, carry = bits.Add64(sum, binary.NativeEndian.Uint64(data[40:]), carry)
		sum, carry = bits.Add64(sum, binary.NativeEndian.Uint64(data[48:]), carry)
		sum, carry = bits.Add64(sum, binary.NativeEndian.Uint64(data[56:]), carry)
		data = data[64:]
	}
	for len(data) >= 8 {
		sum, carry = bits.Add64(sum, binary.NativeEndian.Uint64(data), carry)
		data = data[8:]
	}
	if len(data) > 0 {
		var rest [8]byte
		copy(rest[:], data)
		sum, carry = bits.Add64(sum, binary.NativeEndian.Uint64(rest[:]), carry)
	}
	sum, carry = bits.Add64(sum, 0, carry)
	return sum + carry
}

// fold reduces a sum to 16 bits.
func fold(sum uint64) uint16 {
	sum = sum>>32 + sum&0xffffffff
	sum = sum>>16 + sum&0xffff
	sum = sum>>16 + sum&0xffff
	return uint16(sum>>16 + sum)
}

// isValid reports whether a sum is right. It has to include the checksum itself.
func isValid(sum uint64) bool { return fold(sum) == 0xffff }

// putChecksum writes the checksum for a sum, which mustn't include an earlier one.
func putChecksum(b []byte, sum uint64) {
	checksum := ^fold(sum)
	if checksum == 0 {
		checksum = 0xffff // This means the same. In UDP, zero says that there is no checksum.
	}
	binary.NativeEndian.PutUint16(b, checksum)
}
