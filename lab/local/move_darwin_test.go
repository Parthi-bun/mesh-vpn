//go:build lab

package local

import "testing"

// TestMove connects this Mac to a second network. That one has an address in it that meshd uses
// to find out which way leads to the internet. So to meshd, the Mac is somewhere else now.
func TestMove(t *testing.T) {
	m := newMesh(t)
	m.mustPing(t)
	newLAN(t)
	m.mustNoticeMove(t)
	m.mustPing(t)
	m.mustTransfer(t, 5<<20)
}
