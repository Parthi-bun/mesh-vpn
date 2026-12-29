// Package command runs commands of the operating system.
package command

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// timeout is how long a command may take. The ones that this project uses only need a moment.
const timeout = 10 * time.Second

// Run runs a command with the given input, and returns everything that it prints. If the command
// fails, that is part of the error.
func Run(ctx context.Context, input, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	command.Stdin = strings.NewReader(input)
	out, err := command.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %w: %s", command, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
