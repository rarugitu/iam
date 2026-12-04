// Command seed fills an iam database to the PRD §9 scale for the startup
// and idle-RAM gates: 3,000 users and a year of audit entries (about 1–2
// audited events per user per day). It is a test tool run by
// test/footprint/footprint.sh, never part of the iam binary. It writes
// through the real store, rbac and audit code, so the chain is valid under
// the given master key.
//
// Usage: IAM_DB=<file> IAM_MASTER_KEY_FILE=<file> go run ./test/footprint/seed [-entries N]
package main

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/store"
)

const (
	users = 3000 // PRD §9 scale: a few thousand users
	batch = 20000
	year  = 365 * 24 * time.Hour
)

func main() {
	// 2 M is the top of the PRD §9 range (1–2 M entries per year at 3,000
	// users), so the gate measures the worst case.
	entries := flag.Int("entries", 2_000_000, "total audit entries to reach, spread over the past year")
	flag.Parse()
	if err := run(context.Background(), *entries); err != nil {
		fmt.Fprintln(os.Stderr, "seed:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, entries int) error {
	data, err := os.ReadFile(os.Getenv("IAM_MASTER_KEY_FILE"))
	if err != nil {
		return err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return fmt.Errorf("master key: %w", err)
	}
	s, err := store.Open(ctx, os.Getenv("IAM_DB"))
	if err != nil {
		return err
	}
	defer s.Close()

	// The clock walks from a year ago to now, one step per entry, so the
	// entry times look like a year of history.
	end := time.Now()
	t := end.Add(-year)
	step := year / time.Duration(entries)
	now := func() time.Time { t = t.Add(step); return t }
	log, err := audit.New(key, slog.New(slog.NewJSONHandler(io.Discard, nil)), now)
	if err != nil {
		return err
	}
	cli := audit.Actor{ID: audit.ActorCLI}

	subs := make([]string, 0, users)
	for i := 0; i < users; i += batch {
		err := log.Write(ctx, s, func(tx *audit.Tx) error {
			for j := i; j < min(i+batch, users); j++ {
				u, err := rbac.CreateUser(ctx, tx, cli, fmt.Sprintf("user%04d", j))
				if err != nil {
					return err
				}
				subs = append(subs, u.Sub)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}

	// The bulk of a year's entries: logins and session ends from behind
	// Traefik, with the occasional admin change.
	for done := users; done < entries; {
		n := min(batch, entries-done)
		err := log.Write(ctx, s, func(tx *audit.Tx) error {
			for i := done; i < done+n; i++ {
				sub := subs[i%len(subs)]
				ev := audit.Event{Actor: sub, Target: sub, ClientIP: "10.42.0.7:51234"}
				switch i % 10 {
				case 0, 1, 2, 3, 4, 5:
					ev.Action, ev.Details = "login.succeeded", fmt.Sprintf("passkey=%d", i%users+1)
				case 6, 7, 8:
					ev.Action, ev.Details = "session.ended", "reason=logout"
				default:
					ev.Actor, ev.ClientIP = subs[0], "10.42.0.7:40112"
					ev.Action, ev.Details = "user.edited", "description"
				}
				if _, err := tx.Append(ctx, ev); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		done += n
	}
	return nil
}
