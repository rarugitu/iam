// Command iam is the passkey-only OIDC provider (PRD §8 CLI).
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

const usage = `usage:
  iam serve
  iam admin create <username>
  iam admin reenroll <username>
  iam backup <file>
  iam keys rotate [--emergency]
`

// Exit codes.
const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// After the first signal, restore default handling so a second one
	// kills the process instead of waiting out the drain.
	context.AfterFunc(ctx, stop)
	code := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run dispatches a subcommand and returns the process exit code.
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	cmd, err := parse(args)
	if err != nil {
		fmt.Fprintf(stderr, "iam: %v\n%s", err, usage)
		return exitUsage
	}
	if cmd.run == nil {
		fmt.Fprintf(stderr, "iam %s: not implemented\n", cmd.name)
		return exitError
	}
	if err := cmd.run(ctx, cmd, env{getenv: getenv, stdout: stdout, stderr: stderr}); err != nil {
		fmt.Fprintf(stderr, "iam %s: %v\n", cmd.name, err)
		return exitError
	}
	return exitOK
}

// command is a parsed invocation. run is nil until the command is built.
type command struct {
	name      string
	arg       string // username or backup file
	emergency bool
	run       func(ctx context.Context, cmd command, env env) error
}

// env is the process environment a command runs in.
type env struct {
	getenv         func(string) string
	stdout, stderr io.Writer
}

func parse(args []string) (command, error) {
	if len(args) == 0 {
		return command{}, fmt.Errorf("missing command")
	}
	switch args[0] {
	case "serve":
		if len(args) != 1 {
			return command{}, fmt.Errorf("serve takes no arguments")
		}
		return command{name: "serve", run: serveCmd}, nil
	case "admin":
		if len(args) != 3 || (args[1] != "create" && args[1] != "reenroll") {
			return command{}, fmt.Errorf("expected admin create|reenroll <username>")
		}
		run := adminCreate
		if args[1] == "reenroll" {
			run = adminReenroll
		}
		return command{name: "admin " + args[1], arg: args[2], run: run}, nil
	case "backup":
		if len(args) != 2 {
			return command{}, fmt.Errorf("expected backup <file>")
		}
		return command{name: "backup", arg: args[1]}, nil
	case "keys":
		switch {
		case len(args) == 2 && args[1] == "rotate":
			return command{name: "keys rotate", run: keysRotate}, nil
		case len(args) == 3 && args[1] == "rotate" && args[2] == "--emergency":
			return command{name: "keys rotate", emergency: true, run: keysRotate}, nil
		}
		return command{}, fmt.Errorf("expected keys rotate [--emergency]")
	}
	return command{}, fmt.Errorf("unknown command %q", args[0])
}
