package segment

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
)

// clones returns copies, because Join changes the packets.
func clones(packets [][]byte) [][]byte {
	var copies [][]byte
	for _, packet := range packets {
		copies = append(copies, bytes.Clone(packet))
	}
	return copies
}

// joinAll returns how many packets each of the results was made of, and the results as whole packets.
func joinAll(packets [][]byte) (counts []int, joined []Packet, whole [][]byte) {
	for packet := range Join(clones(packets)) {
		packet.Parts = clones(packet.Parts)
		counts = append(counts, len(packet.Parts))
		joined = append(joined, packet)
		whole = append(whole, slices.Concat(packet.Parts...))
	}
	return counts, joined, whole
}

func TestJoin(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, flags := range []byte{flagACK, flagACK | flagPSH} {
			original := newPacket(ipv6, 1<<32-1500, flags, options, randomData(4100))
			segments := split(t, original, 1000)
			counts, joined, whole := joinAll(segments)
			if !slices.Equal(counts, []int{5}) {
				t.Fatalf("IPv6 = %t: joined %v packets, want 5", ipv6, counts)
			}
			start := len(original) - 4100 - len(options) - minTCPSize
			want := Packet{SegmentSize: 1000, TCPStart: start, DataStart: len(original) - 4100}
			got := joined[0]
			if got.Parts = nil; got.SegmentSize != want.SegmentSize || got.TCPStart != want.TCPStart || got.DataStart != want.DataStart {
				t.Errorf("IPv6 = %t: %+v, want %+v", ipv6, got, want)
			}
			// The operating system only computes the checksum if it needs it.
			if err := CompleteChecksum(whole[0], start, ChecksumOffset); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(whole[0], original) {
				t.Errorf("IPv6 = %t: the joined packet differs from the original", ipv6)
			}
		}
	}
}

// TestJoinDifferentPackets has something about the third packet that keeps it from being joined with
// the first two. The fourth and fifth would follow it.
func TestJoinDifferentPackets(t *testing.T) {
	const tcp = ipv4HeaderSize
	for name, test := range map[string]struct {
		change func(packet []byte)
		want   []int
	}{
		"nothing":            {func([]byte) {}, []int{5}},
		"another port":       {func(p []byte) { p[tcp]++; correct(p) }, []int{2, 1, 2}},
		"another address":    {func(p []byte) { p[15]++; correct(p) }, []int{2, 1, 2}},
		"another sequence":   {func(p []byte) { p[tcp+tcpSequence+3]++; correct(p) }, []int{2, 1, 2}},
		"newer answer":       {func(p []byte) { p[tcp+11]++; correct(p) }, []int{2, 1, 2}},
		"another window":     {func(p []byte) { p[tcp+tcpWindow]++; correct(p) }, []int{2, 1, 2}},
		"later time":         {func(p []byte) { p[tcp+minTCPSize+7]++; correct(p) }, []int{2, 1, 2}},
		"another class":      {func(p []byte) { p[1]++; correct(p) }, []int{2, 1, 2}},
		"another distance":   {func(p []byte) { p[8]--; correct(p) }, []int{2, 1, 2}},
		"another protocol":   {func(p []byte) { p[9] = 17; correct(p) }, []int{2, 1, 2}},
		"a fragment":         {func(p []byte) { p[6] = 0x20; correct(p) }, []int{2, 1, 2}},
		"may be fragmented":  {func(p []byte) { p[6] = 0; correct(p) }, []int{2, 1, 2}},
		"first packet":       {func(p []byte) { p[tcp+tcpFlags] |= flagSYN; correct(p) }, []int{2, 1, 2}},
		"last packet":        {func(p []byte) { p[tcp+tcpFlags] |= flagFIN; correct(p) }, []int{2, 1, 2}},
		"urgent":             {func(p []byte) { p[tcp+tcpFlags] |= flagURG; correct(p) }, []int{2, 1, 2}},
		"congestion":         {func(p []byte) { p[tcp+tcpFlags] |= flagECE; correct(p) }, []int{2, 1, 2}},
		"slowed down":        {func(p []byte) { p[tcp+tcpFlags] |= flagCWR; correct(p) }, []int{2, 1, 2}},
		"no answer":          {func(p []byte) { p[tcp+tcpFlags] = 0; correct(p) }, []int{2, 1, 2}},
		"pushed":             {func(p []byte) { p[tcp+tcpFlags] |= flagPSH; correct(p) }, []int{3, 2}},
		"another number":     {func(p []byte) { p[4]++; correct(p) }, []int{5}},
		"damaged":            {func(p []byte) { p[len(p)-1]++ }, []int{2, 1, 2}},
		"damaged header":     {func(p []byte) { p[11]++ }, []int{2, 1, 2}},
		"options, not data":  {func(p []byte) { p[tcp+tcpSize] += 1 << 4; correct(p) }, []int{2, 1, 2}},
		"another IP version": {func(p []byte) { p[0] = 0x65 }, []int{2, 1, 2}},
		"IP options":         {func(p []byte) { p[0] = 0x46 }, []int{2, 1, 2}},
		"wrong size":         {func(p []byte) { p[3]-- }, []int{2, 1, 2}},
	} {
		packets := split(t, newPacket(false, 1, flagACK, options, randomData(500)), 100)
		test.change(packets[2])
		if counts, _, _ := joinAll(packets); !slices.Equal(counts, test.want) {
			t.Errorf("%s: joined %v packets, want %v", name, counts, test.want)
		}
	}
}

func TestJoinDifferentSizes(t *testing.T) {
	for name, test := range map[string]struct {
		sizes []int
		want  []int
	}{
		"nothing":                 {nil, nil},
		"one":                     {[]int{1000}, []int{1}},
		"no data":                 {[]int{0, 0, 0}, []int{1, 1, 1}},
		"a shorter one":           {[]int{1000, 1000, 500, 1000, 1000}, []int{3, 2}},
		"a longer one":            {[]int{1000, 1000, 1001, 1001}, []int{2, 2}},
		"an answer in between":    {[]int{1000, 1000, 0, 1000}, []int{2, 1, 1}},
		"more than fits into one": {slices.Repeat([]int{1000}, 70), []int{65, 5}},
	} {
		var packets [][]byte
		sequence := uint32(0)
		for _, size := range test.sizes {
			packets = append(packets, newPacket(false, sequence, flagACK, nil, randomData(size)))
			sequence += uint32(size)
		}
		if counts, _, _ := joinAll(packets); !slices.Equal(counts, test.want) {
			t.Errorf("%s: joined %v packets, want %v", name, counts, test.want)
		}
	}
}

// TestJoinDamagedFirst has nothing wrong but the checksum of the very first packet.
func TestJoinDamagedFirst(t *testing.T) {
	packets := split(t, newPacket(true, 1, flagACK, options, randomData(500)), 100)
	packets[0][ipv6HeaderSize+minTCPSize+len(options)]++
	if counts, _, _ := joinAll(packets); !slices.Equal(counts, []int{1, 4}) {
		t.Errorf("joined %v packets, want 1 and 4", counts)
	}
}

// withoutNumber returns an IP packet without the fields that a joined packet can lose: the number that
// only fragments need, and with it the checksum of the IP header.
func withoutNumber(packet []byte) []byte {
	packet = bytes.Clone(packet)
	if len(packet) >= ipv4HeaderSize && packet[0]>>4 == 4 {
		clear(packet[4:6])
		clear(packet[10:12])
	}
	return packet
}

// FuzzJoin joins arbitrary packets. Those that come out have to be the same as before, after Split has
// divided them again.
func FuzzJoin(f *testing.F) {
	for _, ipv6 := range []bool{false, true} {
		packet := newPacket(ipv6, 1, flagACK|flagPSH, options, randomData(500))
		f.Add(slices.Concat(split(f, packet, 100)...), uint16(len(packet)-400), false)
		f.Add(slices.Concat(split(f, packet, 160)...), uint16(len(packet)-340), true)
	}
	f.Fuzz(func(t *testing.T, data []byte, size uint16, repair bool) {
		if size == 0 || len(data)/int(size) > 1000 {
			return
		}
		packets := slices.Collect(slices.Chunk(data, int(size)))
		if repair { // Otherwise, hardly any packet would have the right checksums.
			for _, packet := range packets {
				if len(packet) >= ipv6HeaderSize+minTCPSize {
					correct(packet)
				}
			}
		}
		var got [][]byte
		for packet := range Join(clones(packets)) {
			whole := slices.Concat(packet.Parts...)
			if len(packet.Parts) == 1 {
				got = append(got, whole)
				continue
			}
			if err := Split(whole, packet.TCPStart, packet.SegmentSize, func(size int) []byte {
				got = append(got, make([]byte, size))
				return got[len(got)-1]
			}); err != nil {
				t.Fatal(err)
			}
		}
		if len(got) != len(packets) {
			t.Fatalf("%d packets have become %d", len(packets), len(got))
		}
		for i, packet := range packets {
			if !bytes.Equal(withoutNumber(got[i]), withoutNumber(packet)) {
				t.Errorf("packet %d was\n%x, and is now\n%x", i, packet, got[i])
			}
		}
	})
}

func BenchmarkSplit(b *testing.B) {
	packet := newPacket(false, 1, flagACK, options, randomData(45*1368))
	segment := make([]byte, 1420)
	b.SetBytes(int64(len(packet)))
	b.ReportAllocs()
	for b.Loop() {
		if err := Split(packet, ipv4HeaderSize, 1368, func(size int) []byte { return segment[:size] }); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkJoin(b *testing.B) {
	packet := newPacket(false, 1, flagACK, options, randomData(45*1368))
	segments := split(b, packet, 1368)
	first := bytes.Clone(segments[0])
	packets := make([][]byte, len(segments))
	b.SetBytes(int64(len(packet)))
	b.ReportAllocs()
	for b.Loop() {
		copy(packets, segments)
		copy(segments[0], first) // It has the headers for all of them after the last time.
		for joined := range Join(packets) {
			if len(joined.Parts) != len(segments) {
				b.Fatal("not all segments were joined")
			}
		}
	}
}

func BenchmarkSum(b *testing.B) {
	data := randomData(1420)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		binary.NativeEndian.PutUint16(data, fold(add(0, data)))
	}
}
