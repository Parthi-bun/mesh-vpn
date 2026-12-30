// Package version says from which state of the source code a program was built.
package version

import "runtime/debug"

// String returns the name of a release, such as v0.1.0. In between releases, it contains the time and the
// commit. Go gets both from Git when it builds a program.
func String() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "unknown"
}
