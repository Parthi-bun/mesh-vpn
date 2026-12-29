// Command flood exercises cookie replies on the isolated, two-host veth
// created by TestCookiesUnderLoad. It has no configurable destination.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/blake2s"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "flood:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: flood RESPONDER_PUBLIC_KEY")
	}
	public, err := base64.StdEncoding.DecodeString(os.Args[1])
	if err != nil || len(public) != 32 {
		return fmt.Errorf("invalid WireGuard public key")
	}
	key := blake2s.Sum256(append([]byte("mac1----"), public...))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	const workers = 4
	errs := make(chan error, workers)
	var group sync.WaitGroup
	for range workers {
		group.Go(func() {
			if err := send(ctx, key); err != nil {
				errs <- err
				cancel()
			}
		})
	}
	group.Wait()
	close(errs)
	return <-errs
}

func send(ctx context.Context, key [32]byte) error {
	src := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2)}
	dst := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 51820}
	conn, err := net.DialUDP("udp4", src, dst)
	if err != nil {
		return err
	}
	defer conn.Close()
	mac, err := blake2s.New128(key[:])
	if err != nil {
		return err
	}

	// Each burst fills half of the handshake queue, which makes a node count as overloaded. The
	// time in between is for the real peer. It has to get through, even on a slow computer.
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		for range 128 {
			// Type 1, three reserved zeros, random sender index, ephemeral
			// and ciphertext, then MAC1 over the prefix and an empty MAC2.
			var packet [148]byte
			packet[0] = 1
			rand.Read(packet[4:116])
			mac.Reset()
			mac.Write(packet[:116])
			mac.Sum(packet[116:116])
			if _, err := conn.Write(packet[:]); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
