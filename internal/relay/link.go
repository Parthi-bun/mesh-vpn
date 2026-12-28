// Package relay carries datagrams between nodes that can't reach each other directly. Each
// node keeps a connection to a server, which passes datagrams on from one to another.
//
// The connections are streams, so that they get through networks that only allow HTTPS. Both
// directions consist of frames: the size of a datagram in two bytes, the public key of the
// node that it goes to or comes from, and the datagram. A size of zero, with nothing behind
// it, is a heartbeat.
//
// The datagrams are encrypted between the nodes. The server sees who talks to whom, when and
// how much, but not what they say.
package relay

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"meshvpn/internal/noise"
)

const (
	// heartbeatInterval is how often each side sends something, even if there is nothing to
	// pass on. It also keeps routers on the way from forgetting the connection.
	heartbeatInterval = 5 * time.Second
	// silenceTimeout is how long the other side may be silent before the connection is
	// given up. Connections can die without a sign, for example if a router restarts.
	silenceTimeout = 3 * heartbeatInterval

	// queueSize is how many datagrams wait for a slow connection. Beyond that they are
	// dropped, as on any other network. A longer queue would only add delay.
	queueSize = 128

	// maxDatagramSize is more than any network between two nodes would let through. Together
	// with queueSize, it limits how much memory a slow connection takes up.
	maxDatagramSize = 2048
	bufferSize      = 1 << 16
)

var (
	errSilence  = errors.New("the other side has gone silent")
	errTooLarge = errors.New("the other side has sent a datagram that is too large")
)

// Link is one end of a connection between a node and a relay.
type Link struct {
	stream io.ReadWriteCloser
	queue  chan []byte // Encoded frames.
}

// NewLink returns a link that uses a stream. Run has to be called to make it work.
func NewLink(stream io.ReadWriteCloser) *Link {
	return &Link{stream: stream, queue: make(chan []byte, queueSize)}
}

// Send passes on a datagram, which it doesn't keep. A node says whom it is for, and a relay
// says whom it is from. Send never waits. It reports false if it had to drop the datagram.
func (l *Link) Send(peer noise.PublicKey, datagram []byte) bool {
	if len(datagram) == 0 || len(datagram) > maxDatagramSize {
		return false
	}
	select {
	case l.queue <- encode(peer, datagram):
		return true
	default:
		return false
	}
}

// Run calls receive for every datagram that arrives, until the connection fails or ctx is
// cancelled. Then it closes the stream and says why. The datagram is only valid during the
// call. If receive has to wait for something, it must stop when its context is cancelled.
func (l *Link) Run(ctx context.Context, receive func(ctx context.Context, peer noise.PublicKey, datagram []byte)) error {
	ctx, cancel := context.WithCancelCause(ctx)
	silence := time.AfterFunc(silenceTimeout, func() { cancel(errSilence) })
	defer silence.Stop()

	var helpers sync.WaitGroup
	helpers.Go(func() { cancel(l.write(ctx)) })
	helpers.Go(func() {
		<-ctx.Done()
		l.stream.Close() // Unblocks both directions.
	})
	reader := bufio.NewReaderSize(l.stream, bufferSize)
	buffer := make([]byte, noise.KeySize+maxDatagramSize)
	for {
		peer, datagram, err := decode(reader, buffer)
		if err != nil {
			cancel(err)
			break
		}
		silence.Reset(silenceTimeout)
		if len(datagram) > 0 {
			receive(ctx, peer, datagram)
		}
	}
	helpers.Wait()
	return context.Cause(ctx)
}

// write sends what is in the queue, and heartbeats, until the connection fails or ctx is
// cancelled.
func (l *Link) write(ctx context.Context) error {
	writer := bufio.NewWriterSize(l.stream, bufferSize)
	heartbeat := time.NewTicker(heartbeatInterval)
	defer heartbeat.Stop()
	for {
		var frame []byte
		select {
		case <-ctx.Done():
			return ctx.Err()
		case frame = <-l.queue:
		case <-heartbeat.C:
			frame = make([]byte, 2)
		}
		if _, err := writer.Write(frame); err != nil {
			return err
		}
		if len(l.queue) > 0 {
			continue // Send as much as possible at once.
		}
		if err := writer.Flush(); err != nil {
			return err
		}
	}
}

func encode(peer noise.PublicKey, datagram []byte) []byte {
	frame := make([]byte, 0, 2+len(peer)+len(datagram))
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(datagram)))
	frame = append(frame, peer[:]...)
	return append(frame, datagram...)
}

// decode reads a frame. The datagram is a part of the buffer, and empty for a heartbeat.
func decode(reader io.Reader, buffer []byte) (peer noise.PublicKey, datagram []byte, err error) {
	if _, err := io.ReadFull(reader, buffer[:2]); err != nil {
		return peer, nil, err
	}
	size := int(binary.BigEndian.Uint16(buffer))
	if size == 0 {
		return peer, nil, nil
	}
	if size > maxDatagramSize {
		return peer, nil, errTooLarge
	}
	frame := buffer[:len(peer)+size]
	if _, err := io.ReadFull(reader, frame); err != nil {
		return peer, nil, err
	}
	return noise.PublicKey(frame[:len(peer)]), frame[len(peer):], nil
}
