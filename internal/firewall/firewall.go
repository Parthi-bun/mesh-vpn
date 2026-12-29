// Package firewall keeps other networks away from a node's address in the mesh.
//
// Without it, a computer on the same Wi-Fi could send packets to that address directly, or
// pretend to be a member. Such packets would never pass through the tunnel, where the mesh's
// own rules are enforced.
package firewall

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// commandTimeout is how long the system's firewall command may take.
const commandTimeout = 10 * time.Second

// run runs a command with the given input, and returns everything that it prints.
func run(ctx context.Context, input, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	command.Stdin = strings.NewReader(input)
	out, err := command.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
