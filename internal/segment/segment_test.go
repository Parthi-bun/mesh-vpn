package segment

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"
)

const (
	flagSYN = 1 << 1
	flagURG = 1 << 5
	flagECE = 1 << 6
	flagCWR = 1 << 7
)

// options are what Linux usually sends: two bytes of padding, and the time.
var options = []byte{1, 1, 8, 10, 0, 1, 2, 3, 4, 5, 6, 7}

// newPacket returns a TCP packet with a correct checksum.
func newPacket(ipv6 bool, sequence uint32, flags byte, options, data []byte) []byte {
	tcp := make([]byte, minTCPSize, minTCPSize+len(options)+len(data))
	binary.BigEndian.PutUint16(tcp[0:], 50000)
	binary.BigEndian.PutUint16(tcp[2:], 443)
	binary.BigEndian.PutUint32(tcp[4:], sequence)
	binary.BigEndian.PutUint32(tcp[8:], 77)
	tcp[12] = byte(minTCPSize+len(options)) / 4 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:], 501)
	tcp = append(append(tcp, options...), data...)

	var packet []byte
	if ipv6 {
		packet = make([]byte, ipv6HeaderSize)
		packet[0], packet[6], packet[7] = 0x60, protocolTCP, 64
		copy(packet[8:], "\xfd\x00from")
		copy(packet[24:], "\xfd\x00to")
	} else {
		packet = make([]byte, ipv4HeaderSize)
		packet[0], packet[6], packet[8], packet[9] = 0x45, 0x40, 64, protocolTCP
		binary.BigEndian.PutUint16(packet[4:], 1000)
		copy(packet[12:], []byte{10, 90, 0, 1, 10, 90, 0, 2})
	}
	packet = append(packet, tcp...)
	correct(packet)
	return packet
}

// correct puts the right sizes and checksums into a packet.
func correct(packet []byte) {
	tcp := packet[ipv4HeaderSize:]
	pseudo := bytes.Clone(packet[12:20])
	if packet[0]>>4 == 6 {
		tcp = packet[ipv6HeaderSize:]
		pseudo = bytes.Clone(packet[8:40])
		binary.BigEndian.PutUint16(packet[4:], uint16(len(tcp)))
	} else {
		binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
		clear(packet[10:12])
		binary.BigEndian.PutUint16(packet[10:], ^slowSum(packet[:ipv4HeaderSize]))
	}
	pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(tcp)))
	pseudo = append(pseudo, 0, 0, 0, protocolTCP)
	clear(tcp[16:18])
	binary.BigEndian.PutUint16(tcp[16:], ^slowSum(append(pseudo, tcp...)))
}

// slowSum adds up 16 bits at a time, as RFC 1071 describes it.
func slowSum(b []byte) uint16 {
	sum := 0
	for i, value := range b {
		if i%2 == 0 {
			sum += int(value) << 8
		} else {
			sum += int(value)
		}
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return uint16(sum)
}

// split returns the segments of a packet.
func split(t testing.TB, packet []byte, size int) [][]byte {
	t.Helper()
	start := ipv4HeaderSize
	if packet[0]>>4 == 6 {
		start = ipv6HeaderSize
	}
	var segments [][]byte
	if err := Split(packet, start, size, func(size int) []byte {
		segments = append(segments, make([]byte, size))
		return segments[len(segments)-1]
	}); err != nil {
		t.Fatal(err)
	}
	return segments
}

func randomData(size int) []byte {
	random := rand.New(rand.NewPCG(1, uint64(size)))
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(random.Uint32())
	}
	return data
}

func TestSum(t *testing.T) {
	for size := range 300 {
		data := randomData(size)
		var want [2]byte
		binary.BigEndian.PutUint16(want[:], slowSum(data))
		if got := fold(add(0, data)); got != binary.NativeEndian.Uint16(want[:]) {
			t.Fatalf("the sum of %d bytes is %#x, want % x in memory", size, got, want)
		}
	}
	largest := bytes.Repeat([]byte{0xff}, maxPacketSize-1)
	if got := fold(add(1<<64-1, largest)); got != 0xffff {
		t.Errorf("the sum of nothing but ones is %#x", got)
	}
}

func TestCompleteChecksum(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		want := newPacket(ipv6, 1, flagACK, options, randomData(501))
		packet, start := bytes.Clone(want), len(want)-501-len(options)-minTCPSize
		// The operating system leaves the sum of the addresses there.
		binary.NativeEndian.PutUint16(packet[start+ChecksumOffset:], fold(sumAddresses(packet, len(packet)-start)))
		if err := CompleteChecksum(packet, start, ChecksumOffset); err != nil {
			t.Error(err)
		}
		if !bytes.Equal(packet, want) {
			t.Errorf("IPv6 = %t: wrong checksum", ipv6)
		}
		if err := CompleteChecksum(packet, len(packet)-ChecksumOffset-1, ChecksumOffset); err == nil {
			t.Error("no error for a checksum behind the end of the packet")
		}
	}
}

func TestSplit(t *testing.T) {
	const start = 1<<32 - 1500 // The numbers begin at zero again in the middle.
	for _, ipv6 := range []bool{false, true} {
		for _, test := range []struct {
			size, segmentSize int
			options           []byte
			flags             byte
		}{
			{3000, 1000, options, flagACK},
			{3001, 1000, options, flagACK | flagPSH},
			{2999, 1000, nil, flagACK | flagFIN | flagPSH},
			{1000, 1000, nil, flagACK | flagPSH},
			{10, 1000, options, flagACK},
			{60000, 1368, options, flagACK | flagECE},
			{0, 1000, nil, flagACK},
		} {
			data := randomData(test.size)
			var want [][]byte
			for offset := 0; offset == 0 || offset < test.size; offset += test.segmentSize {
				end, flags := offset+test.segmentSize, test.flags&^(flagFIN|flagPSH)
				if end >= test.size {
					end, flags = test.size, test.flags
				}
				segment := newPacket(ipv6, start+uint32(offset), flags, test.options, data[offset:end])
				if !ipv6 {
					binary.BigEndian.PutUint16(segment[4:], uint16(1000+offset/test.segmentSize))
					correct(segment)
				}
				want = append(want, segment)
			}
			got := split(t, newPacket(ipv6, start, test.flags, test.options, data), test.segmentSize)
			if !slices.EqualFunc(got, want, bytes.Equal) {
				t.Errorf("IPv6 = %t: wrong segments for %+v", ipv6, test)
			}
		}
	}
}

// TestSplitExtensionHeader has something between the IPv6 header and the one of TCP.
func TestSplitExtensionHeader(t *testing.T) {
	packet := newPacket(true, 5, flagACK, nil, randomData(100))
	extension := []byte{protocolTCP, 0, 1, 4, 0, 0, 0, 0}
	packet = slices.Insert(packet, ipv6HeaderSize, extension...)
	packet[6] = 60 // Options for the destination.
	var segments [][]byte
	if err := Split(packet, ipv6HeaderSize+len(extension), 60, func(size int) []byte {
		segments = append(segments, make([]byte, size))
		return segments[len(segments)-1]
	}); err != nil {
		t.Fatal(err)
	}
	for i, segment := range segments {
		if !bytes.Equal(segment[ipv6HeaderSize:][:len(extension)], extension) || segment[6] != 60 {
			t.Errorf("segment %d has lost its extension header", i)
		}
		// Without the extension header, it has to be an ordinary segment.
		plain := slices.Delete(bytes.Clone(segment), ipv6HeaderSize, ipv6HeaderSize+len(extension))
		plain[6] = protocolTCP
		want := bytes.Clone(plain)
		correct(want)
		binary.BigEndian.PutUint16(plain[4:], uint16(len(plain)-ipv6HeaderSize))
		if !bytes.Equal(plain, want) {
			t.Errorf("segment %d has a wrong checksum", i)
		}
	}
	if len(segments) != 2 {
		t.Errorf("%d segments, want 2", len(segments))
	}
}

func TestSplitMalformed(t *testing.T) {
	packet := newPacket(false, 1, flagACK, options, []byte("data"))
	tooLong := bytes.Clone(packet)
	tooLong[ipv4HeaderSize+tcpSize] = 0xf0
	tooShort := bytes.Clone(packet)
	tooShort[ipv4HeaderSize+tcpSize] = 0x40
	for name, test := range map[string]struct {
		packet      []byte
		start, size int
	}{
		"nothing":                    {nil, ipv4HeaderSize, 100},
		"half a header":              {packet[:ipv4HeaderSize+10], ipv4HeaderSize, 100},
		"header behind the end":      {tooLong[:ipv4HeaderSize+40], ipv4HeaderSize, 100},
		"header of 16 bytes":         {tooShort, ipv4HeaderSize, 100},
		"TCP inside the IP header":   {packet, 10, 100},
		"options out of nowhere":     {append([]byte{0x46}, packet[1:]...), ipv4HeaderSize, 100},
		"neither IPv4 nor IPv6":      {append([]byte{0}, packet[1:]...), ipv4HeaderSize, 100},
		"no space for data":          {packet, ipv4HeaderSize, 0},
		"too small for IPv6":         {append([]byte{0x60}, packet[1:]...), ipv4HeaderSize, 100},
		"start behind the end":       {packet, 1000, 100},
		"start before the beginning": {packet, -1, 100},
	} {
		if err := Split(test.packet, test.start, test.size, func(int) []byte {
			t.Fatalf("%s: there is a segment", name)
			return nil
		}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// FuzzSplit has the operating system hand over anything.
func FuzzSplit(f *testing.F) {
	f.Add(newPacket(false, 1, flagACK|flagPSH, options, randomData(500)), uint16(ipv4HeaderSize), uint16(100))
	f.Add(newPacket(true, 1, flagACK|flagFIN, nil, randomData(500)), uint16(ipv6HeaderSize), uint16(499))
	f.Fuzz(func(t *testing.T, packet []byte, start, size uint16) {
		if len(packet) > maxPacketSize || len(packet)/1000 > int(size) {
			return // Linux doesn't have larger packets, and the others would become too many segments.
		}
		_ = CompleteChecksum(bytes.Clone(packet), int(start), int(size))

		var segments [][]byte
		if err := Split(packet, int(start), int(size), func(size int) []byte {
			segments = append(segments, make([]byte, size))
			return segments[len(segments)-1]
		}); err != nil {
			if len(segments) > 0 {
				t.Errorf("there are %d segments in spite of the error", len(segments))
			}
			return
		}
		dataStart, _ := findData(packet, int(start))
		var data []byte
		for i, segment := range segments {
			if !isValid(sumTCP(segment, int(start))) {
				t.Errorf("segment %d has a wrong checksum", i)
			}
			data = append(data, segment[dataStart:]...)
		}
		if !bytes.Equal(data, packet[dataStart:]) {
			t.Error("the segments don't contain the same data as the packet")
		}
	})
}
