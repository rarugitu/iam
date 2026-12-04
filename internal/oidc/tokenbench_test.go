package oidc

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

const (
	// tokenClients is how many apps exchange codes at once. They share
	// the store's single SQLite connection, as in production.
	tokenClients = 8
	// tokenP95Limit is the PRD §9 gate: p95 /token < 50 ms on 2 vCPU.
	tokenP95Limit = 50 * time.Millisecond
	// tokenGateMin is the fewest exchanges whose p95 the gate trusts:
	// with 20 the single slowest one is excluded. Smaller runs (the
	// benchmark's b.N=1 probe) report p95 but never fail.
	tokenGateMin = 20
	// seedDBEnv names a database filled by test/footprint/seed (3,000
	// users, a year of audit entries; PRD §9 scale). When set, the
	// benchmark runs on a copy of it and spreads the exchanges over every
	// user; test/footprint/footprint.sh sets it. Read by this test only.
	seedDBEnv = "BENCH_SEED_DB"
)

// BenchmarkTokenExchange measures full exchanges the way apps make them:
// over TLS to an httptest server, tokenClients at a time on kept-alive
// connections, each one a real SQLite delete + read, PKCE check and RS256
// signing of both tokens. Latency is measured at the client, from sending
// the request to reading the whole body. It reports p95 and fails when p95
// reaches 50 ms (PRD §9). Run on 2 vCPU as the iam-release skill says:
//
//	GOMAXPROCS=2 go test -run '^$' -bench BenchmarkTokenExchange -benchtime 2000x ./internal/oidc
//
// With BENCH_SEED_DB=<file> it runs on a copy of a seeded database (see
// seedDBEnv); footprint.sh does that after seeding.
func BenchmarkTokenExchange(b *testing.B) {
	e := newAuthEnvFrom(b, os.Getenv(seedDBEnv))
	subs := e.tokenUsers()
	codes := make([]string, b.N)
	for i := range codes {
		codes[i] = e.issueCode(subs[i%len(subs)], nil)
	}
	bodies := make([]string, b.N)
	for i, code := range codes {
		bodies[i] = tokenForm(code).Encode()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", e.op.Token)
	srv := httptest.NewUnstartedServer(mux)
	// A kept-alive connection the transport dialed but never used can
	// still be finishing its handshake on the server when srv.Close runs;
	// keep that noise in the benchmark's own log.
	srv.Config.ErrorLog = log.New(b.Output(), "", 0)
	srv.StartTLS()
	b.Cleanup(srv.Close)
	client := srv.Client()
	// One kept-alive connection per client: no spare dials mid-run.
	tr := client.Transport.(*http.Transport)
	tr.MaxConnsPerHost, tr.MaxIdleConnsPerHost = tokenClients, tokenClients
	url := srv.URL + "/token"

	// Open every client's TLS connection before the clock starts: apps
	// keep theirs alive, so handshakes are not part of /token's latency.
	// GET is answered 405 by the mux and touches nothing.
	var warm sync.WaitGroup
	for range tokenClients {
		warm.Go(func() {
			resp, err := client.Get(url)
			if err != nil {
				b.Error(err)
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		})
	}
	warm.Wait()
	if b.Failed() {
		b.FailNow()
	}

	durations := make([]time.Duration, b.N)
	var next atomic.Int64
	var wg sync.WaitGroup
	b.ResetTimer()
	for range tokenClients {
		wg.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= b.N {
					return
				}
				start := time.Now()
				resp, err := client.Post(url, "application/x-www-form-urlencoded", strings.NewReader(bodies[i]))
				if err != nil {
					b.Error(err)
					return
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				durations[i] = time.Since(start)
				if err != nil {
					b.Error(err)
					return
				}
				var tr tokenResponse
				if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &tr) != nil || tr.AccessToken == "" || tr.IDToken == "" {
					b.Errorf("exchange %d: status %d, body %s", i, resp.StatusCode, body)
					return
				}
			}
		})
	}
	wg.Wait()
	b.StopTimer()
	if b.Failed() {
		b.FailNow()
	}

	slices.Sort(durations)
	p95 := durations[(len(durations)*95+99)/100-1]
	b.ReportMetric(float64(p95.Microseconds())/1000, "p95-ms")
	b.ReportMetric(float64(durations[len(durations)/2].Microseconds())/1000, "p50-ms")
	b.ReportMetric(float64(len(subs)), "users")
	if len(durations) >= tokenGateMin && p95 >= tokenP95Limit {
		b.Fatalf("p95 /token = %v over %d exchanges with %d clients, want < %v (PRD §9)", p95, len(durations), tokenClients, tokenP95Limit)
	}
}

// tokenUsers makes every user except bob and carol an active user with
// role reader on app and a session, and returns their subs: alice alone
// on an empty database, alice and the 3,000 seeded users on a seeded one.
// The seeder creates users through the real code, which leaves them
// invited (no passkeys); a year in, they would have enrolled.
func (e *authEnv) tokenUsers() []string {
	e.t.Helper()
	ctx := e.t.Context()
	by := audit.Actor{ID: audit.ActorCLI}
	var subs []string
	err := e.log.Write(ctx, e.s, func(tx *audit.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET status = 'active' WHERE status = 'invited'`); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT sub FROM users WHERE sub NOT IN (?, ?) ORDER BY sub`, bobSub, carolSub)
		if err != nil {
			return err
		}
		for rows.Next() {
			var sub string
			if err := rows.Scan(&sub); err != nil {
				rows.Close()
				return err
			}
			subs = append(subs, sub)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if err := rbac.CreateRole(ctx, tx, by, "app", "reader"); err != nil {
			return err
		}
		for _, sub := range subs {
			if err := rbac.GrantRole(ctx, tx, by, sub, "app", "reader"); err != nil {
				return err
			}
			id, err := session.Create(ctx, tx.Tx, e.now, sub)
			if err != nil {
				return err
			}
			e.sessions[sub] = id
		}
		return nil
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return subs
}
