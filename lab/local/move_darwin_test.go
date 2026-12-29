//go:build lab

package local

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestMove connects this Mac to a second network. That one has an address in it that meshd uses
// to find out which way leads to the internet. So to meshd, the Mac is somewhere else now.
func TestMove(t *testing.T) {
	m := newMesh(t)
	m.mustPing(t)
	newLAN(t)
	eventually(t, 5*time.Second, func() error {
		log, err := os.ReadFile(filepath.Join(m.state(), "meshd.log"))
		if err == nil && !bytes.Contains(log, []byte("starting over in another network")) {
			return errors.New("meshd hasn't noticed the move")
		}
		return err
	})
	m.mustPing(t)
	m.mustTransfer(t, 5<<20)
}
