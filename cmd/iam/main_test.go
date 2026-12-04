package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		code   int
		stderr string
	}{
		{"no command", nil, exitUsage, "missing command"},
		{"unknown command", []string{"frobnicate"}, exitUsage, "unknown command"},
		{"serve extra arg", []string{"serve", "x"}, exitUsage, "serve takes no arguments"},
		{"admin no subcommand", []string{"admin"}, exitUsage, "admin create|reenroll"},
		{"admin unknown subcommand", []string{"admin", "delete", "bob"}, exitUsage, "admin create|reenroll"},
		{"admin create no username", []string{"admin", "create"}, exitUsage, "admin create|reenroll"},
		{"admin create extra arg", []string{"admin", "create", "bob", "x"}, exitUsage, "admin create|reenroll"},
		{"backup no file", []string{"backup"}, exitUsage, "backup <file|dir>"},
		{"keys no subcommand", []string{"keys"}, exitUsage, "keys rotate"},
		{"keys rotate bad flag", []string{"keys", "rotate", "--force"}, exitUsage, "keys rotate"},
		{"serve no env", []string{"serve"}, exitError, "iam serve: IAM_ISSUER is not set"},
		{"admin create no env", []string{"admin", "create", "bob"}, exitError, "iam admin create: IAM_ISSUER is not set"},
		{"admin reenroll no env", []string{"admin", "reenroll", "bob"}, exitError, "iam admin reenroll: IAM_ISSUER is not set"},
		{"backup no env", []string{"backup", "/tmp/x.db"}, exitError, "iam backup: IAM_DB is not set"},
		{"backup extra arg", []string{"backup", "a", "b"}, exitUsage, "backup <file|dir>"},
		{"keys rotate no env", []string{"keys", "rotate"}, exitError, "iam keys rotate: IAM_DB is not set"},
		{"keys rotate emergency no env", []string{"keys", "rotate", "--emergency"}, exitError, "iam keys rotate: IAM_DB is not set"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tt.args, func(string) string { return "" }, time.Now, &stdout, &stderr)
			if code != tt.code {
				t.Errorf("exit code = %d, want %d", code, tt.code)
			}
			if !strings.Contains(stderr.String(), tt.stderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.stderr)
			}
		})
	}
}

func TestParseEmergency(t *testing.T) {
	cmd, err := parse([]string{"keys", "rotate", "--emergency"})
	if err != nil || !cmd.emergency {
		t.Fatalf("parse = %+v, %v; want emergency", cmd, err)
	}
	cmd, err = parse([]string{"keys", "rotate"})
	if err != nil || cmd.emergency {
		t.Fatalf("parse = %+v, %v; want no emergency", cmd, err)
	}
}
