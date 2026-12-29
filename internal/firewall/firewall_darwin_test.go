package firewall

import "testing"

// TestSystemAnchor has pf tell its rules, once as they should be, and once after somebody has
// removed the important line from /etc/pf.conf.
func TestSystemAnchor(t *testing.T) {
	const others = "scrub-anchor \"com.apple/*\" all fragment reassemble\n"
	const important = "anchor \"com.apple/*\" all\n"
	if !systemAnchor.MatchString(others + important) {
		t.Error("the original rules are refused")
	}
	if systemAnchor.MatchString(others) {
		t.Error("rules are accepted that would never apply")
	}
}
