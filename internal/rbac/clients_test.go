package rbac

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rarugitu/iam/internal/audit"
)

func TestValidClientIDAndRoleName(t *testing.T) {
	for _, s := range []string{"a", "app", "my-app.v2_x", "...", ".a", strings.Repeat("z", 64)} {
		if !ValidClientID(s) || !ValidRoleName(s) {
			t.Errorf("%q rejected", s)
		}
	}
	for _, s := range []string{"", strings.Repeat("z", 65), "App", "a b", "a/b", "a:b", "é", "a\x00", "a*", ".", ".."} {
		if ValidClientID(s) || ValidRoleName(s) {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestValidRedirectURI(t *testing.T) {
	ok := []string{
		"https://app.example.com/callback",
		"https://app.example.com:8443/cb?x=1",
		"https://app.example.com",
		"https://xn--bcher-kva.example/cb",
		"https://[2001:db8::1]:8443/cb",
		"https://[2001:db8::1]/cb",
		"http://127.0.0.1/callback",
		"http://127.0.0.1:8080/callback",
		"http://[::1]/cb",
		"http://[::1]:1234",
		"http://localhost/cb",
		"http://localhost:3000/cb",
		"https://app.example.com/" + strings.Repeat("a", maxURILength-len("https://app.example.com/")),
	}
	for _, u := range ok {
		if !ValidRedirectURI(u) {
			t.Errorf("ValidRedirectURI(%q) = false", u)
		}
	}
	bad := []string{
		"",
		"https://app.example.com/" + strings.Repeat("a", maxURILength),
		"http://app.example.com/cb",          // http only on loopback
		"http://127.0.0.2/cb",                // not one of the three loopback hosts
		"http://127.0.0.1.example.com/cb",    // looks like loopback
		"http://localhost.example.com/cb",    // looks like loopback
		"http://LOCALHOST/cb",                // uppercase host
		"http://[0:0:0:0:0:0:0:1]/cb",        // other spelling of ::1
		"http://127.0.0.1:/cb",               // empty port
		"http://127.0.0.1:99999/cb",          // port out of range
		"http://127.0.0.1:80x/cb",            // non-numeric port
		"http://user@127.0.0.1/cb",           // user info
		"http://127.0.0.1@evil.example/cb",   // user info that looks like loopback
		"https://user:pw@app.example.com/cb", // user info
		"https://app.example.com/cb#frag",    // fragment (RFC 6749 §3.1.2)
		"https://app.example.com/cb#",        // empty fragment
		"https://*.example.com/cb",           // wildcard
		"https://app.example.com/*",          // wildcard
		"HTTPS://app.example.com/cb",         // uppercase scheme
		"https://App.Example.com/cb",         // uppercase host
		"https:///cb",                        // no host
		"https:app.example.com/cb",           // opaque
		"//app.example.com/cb",               // relative
		"/cb",                                // relative
		"app://callback",                     // custom scheme
		"javascript://app.example.com/%0aalert(1)",
		"https://app.example.com/a b",       // space
		"https://app.example.com/\tcb",      // control character
		"https://app.example.com/é",         // non-ASCII
		"https://app.example.com:99999/cb",  // port out of range
		"https://app.example.com:/cb",       // empty port
		"https://app.example.com/cb\\..\\x", // backslash
		"https://app.example.com:port/cb",   // bad port
	}
	for _, u := range bad {
		if ValidRedirectURI(u) {
			t.Errorf("ValidRedirectURI(%q) = true", u)
		}
	}
}

func TestMatchRedirectURI(t *testing.T) {
	tests := []struct {
		registered, requested string
		login, logout         bool // match as a login URI, as a post-logout URI
	}{
		{"https://app.example.com/cb", "https://app.example.com/cb", true, true},
		// Near misses: exact string match only (PRD §5.4).
		{"https://app.example.com/cb", "https://app.example.com/cb/", false, false},
		{"https://app.example.com/cb", "https://app.example.com/CB", false, false},
		{"https://app.example.com/cb", "https://APP.example.com/cb", false, false},
		{"https://app.example.com/cb", "https://app.example.com:443/cb", false, false},
		{"https://app.example.com/cb", "https://app.example.com/cb?x=1", false, false},
		{"https://app.example.com/cb", "https://app.example.com/cb#x", false, false},
		{"https://app.example.com/cb", "https://app.example.com/c%62", false, false},
		{"https://app.example.com/cb", "https://app.example.com/cb/../cb", false, false},
		{"https://app.example.com/cb", "https://app.example.com.evil.example/cb", false, false},
		{"https://app.example.com/cb", "https://evil.example/cb", false, false},
		{"https://app.example.com/cb", "http://app.example.com/cb", false, false},
		{"https://app.example.com/cb", "https://app.example.com/cb ", false, false},
		{"https://app.example.com/cb", "", false, false},
		{"https://app.example.com:8443/cb", "https://app.example.com:9443/cb", false, false},
		{"https://app.example.com:8443/cb", "https://app.example.com/cb", false, false},
		{"https://app.example.com/cb?a=1", "https://app.example.com/cb?a=1&b=2", false, false},
		// Loopback: any port for login URIs (RFC 8252 §7.3), exact for
		// post-logout URIs (PRD §5.3).
		{"http://127.0.0.1/cb", "http://127.0.0.1:51234/cb", true, false},
		{"http://127.0.0.1/cb", "http://127.0.0.1/cb", true, true},
		{"http://127.0.0.1:8080/cb", "http://127.0.0.1:9090/cb", true, false},
		{"http://127.0.0.1:8080/cb", "http://127.0.0.1/cb", true, false},
		{"http://127.0.0.1:8080/cb", "http://127.0.0.1:8080/cb", true, true},
		{"http://[::1]/cb", "http://[::1]:8000/cb", true, false},
		{"http://localhost/cb", "http://localhost:3000/cb", true, false},
		{"http://127.0.0.1", "http://127.0.0.1:5000", true, false},
		{"http://127.0.0.1/cb?x=1", "http://127.0.0.1:5000/cb?x=1", true, false},
		// Loopback near misses: only the port may differ.
		{"http://127.0.0.1/cb", "http://127.0.0.1:51234/cb2", false, false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:51234/CB", false, false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:51234/cb?x=1", false, false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:51234/cb#x", false, false},
		{"http://127.0.0.1/cb", "http://localhost:51234/cb", false, false},
		{"http://127.0.0.1/cb", "http://[::1]:51234/cb", false, false},
		{"http://localhost/cb", "http://127.0.0.1/cb", false, false},
		{"http://127.0.0.1/cb", "https://127.0.0.1:51234/cb", false, false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:/cb", false, false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:99999/cb", false, false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:1e3/cb", false, false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:+80/cb", false, false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:80:80/cb", false, false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:80@evil.example/cb", false, false},
		{"http://127.0.0.1/cb", "http://user@127.0.0.1:80/cb", false, false},
		{"http://127.0.0.1/cb", "http://127.0.0.1.evil.example:80/cb", false, false},
		{"http://127.0.0.1/cb", "http://127.0.0.10:80/cb", false, false},
		{"http://127.0.0.1/cb", "HTTP://127.0.0.1:80/cb", false, false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:80\\@evil.example/cb", false, false},
		// The rule doesn't extend to non-loopback http or https hosts.
		{"https://localhost/cb", "https://localhost:8443/cb", false, false},
	}
	for _, tc := range tests {
		if got := MatchRedirectURI(tc.registered, tc.requested, KindLogin); got != tc.login {
			t.Errorf("login: MatchRedirectURI(%q, %q) = %v, want %v", tc.registered, tc.requested, got, tc.login)
		}
		if got := MatchRedirectURI(tc.registered, tc.requested, KindPostLogout); got != tc.logout {
			t.Errorf("post_logout: MatchRedirectURI(%q, %q) = %v, want %v", tc.registered, tc.requested, got, tc.logout)
		}
	}
}

// allowed calls RedirectURIAllowed in a read transaction.
func (e *env) allowed(clientID, kind, uri string) bool {
	e.t.Helper()
	var ok bool
	err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		var err error
		ok, err = RedirectURIAllowed(e.t.Context(), tx, clientID, kind, uri)
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return ok
}

func TestClients(t *testing.T) {
	e := newEnv(t)
	do := func(fn func(ctx context.Context, tx *audit.Tx) error) error { return e.write(fn) }

	steps := []struct {
		name string
		fn   func(ctx context.Context, tx *audit.Tx) error
		want error
	}{
		{"create", func(ctx context.Context, tx *audit.Tx) error { return CreateClient(ctx, tx, admin, "app") }, nil},
		{"create again", func(ctx context.Context, tx *audit.Tx) error { return CreateClient(ctx, tx, admin, "app") }, ErrExists},
		{"create iam", func(ctx context.Context, tx *audit.Tx) error { return CreateClient(ctx, tx, admin, IAMClient) }, ErrExists},
		{"create invalid", func(ctx context.Context, tx *audit.Tx) error { return CreateClient(ctx, tx, admin, "My App") }, ErrInvalidClientID},
		{"add login URI", func(ctx context.Context, tx *audit.Tx) error {
			return AddRedirectURI(ctx, tx, admin, "app", KindLogin, "https://app.example.com/cb")
		}, nil},
		{"add loopback URI", func(ctx context.Context, tx *audit.Tx) error {
			return AddRedirectURI(ctx, tx, admin, "app", KindLogin, "http://127.0.0.1/cb")
		}, nil},
		{"add post-logout URI", func(ctx context.Context, tx *audit.Tx) error {
			return AddRedirectURI(ctx, tx, admin, "app", KindPostLogout, "https://app.example.com/bye")
		}, nil},
		{"add duplicate URI", func(ctx context.Context, tx *audit.Tx) error {
			return AddRedirectURI(ctx, tx, admin, "app", KindLogin, "https://app.example.com/cb")
		}, ErrExists},
		{"add invalid URI", func(ctx context.Context, tx *audit.Tx) error {
			return AddRedirectURI(ctx, tx, admin, "app", KindLogin, "http://app.example.com/cb")
		}, ErrInvalidRedirectURI},
		{"add wildcard URI", func(ctx context.Context, tx *audit.Tx) error {
			return AddRedirectURI(ctx, tx, admin, "app", KindLogin, "https://*.example.com/cb")
		}, ErrInvalidRedirectURI},
		{"add URI to unknown client", func(ctx context.Context, tx *audit.Tx) error {
			return AddRedirectURI(ctx, tx, admin, "nope", KindLogin, "https://app.example.com/cb")
		}, ErrNotFound},
		{"add URI to iam", func(ctx context.Context, tx *audit.Tx) error {
			return AddRedirectURI(ctx, tx, admin, IAMClient, KindLogin, "https://app.example.com/cb")
		}, ErrBuiltIn},
		{"add URI of unknown kind", func(ctx context.Context, tx *audit.Tx) error {
			return AddRedirectURI(ctx, tx, admin, "app", "logout", "https://app.example.com/cb")
		}, ErrNotFound},
		{"remove unknown URI", func(ctx context.Context, tx *audit.Tx) error {
			return RemoveRedirectURI(ctx, tx, admin, "app", KindPostLogout, "https://app.example.com/cb")
		}, ErrNotFound},
		{"delete iam", func(ctx context.Context, tx *audit.Tx) error { return DeleteClient(ctx, tx, admin, IAMClient) }, ErrBuiltIn},
		{"delete unknown", func(ctx context.Context, tx *audit.Tx) error { return DeleteClient(ctx, tx, admin, "nope") }, ErrNotFound},
	}
	for _, s := range steps {
		if err := do(s.fn); !errors.Is(err, s.want) {
			t.Fatalf("%s: err = %v, want %v", s.name, err, s.want)
		}
	}

	checks := []struct {
		client, kind, uri string
		want              bool
	}{
		{"app", KindLogin, "https://app.example.com/cb", true},
		{"app", KindLogin, "http://127.0.0.1:43210/cb", true},
		{"app", KindLogin, "https://app.example.com/bye", false}, // post-logout URI is not a login URI
		{"app", KindPostLogout, "https://app.example.com/bye", true},
		{"app", KindPostLogout, "https://app.example.com/cb", false}, // and vice versa
		{"app", KindPostLogout, "http://127.0.0.1:43210/cb", false},
		{"app", KindLogin, "https://app.example.com/cb/", false},
		{"other", KindLogin, "https://app.example.com/cb", false}, // unknown client
		{IAMClient, KindLogin, "https://app.example.com/cb", false},
	}
	for _, c := range checks {
		if got := e.allowed(c.client, c.kind, c.uri); got != c.want {
			t.Errorf("RedirectURIAllowed(%q, %q, %q) = %v, want %v", c.client, c.kind, c.uri, got, c.want)
		}
	}

	if err := do(func(ctx context.Context, tx *audit.Tx) error {
		return RemoveRedirectURI(ctx, tx, admin, "app", KindLogin, "http://127.0.0.1/cb")
	}); err != nil {
		t.Fatal(err)
	}
	if e.allowed("app", KindLogin, "http://127.0.0.1:43210/cb") {
		t.Error("removed URI still allowed")
	}

	// Deleting the client removes its URIs, roles and assignments.
	alice := e.seedUser("alice", StatusActive, 1, 0, false)
	if err := do(func(ctx context.Context, tx *audit.Tx) error {
		if err := CreateRole(ctx, tx, admin, "app", "viewer"); err != nil {
			return err
		}
		return GrantRole(ctx, tx, admin, alice, "app", "viewer")
	}); err != nil {
		t.Fatal(err)
	}
	if err := do(func(ctx context.Context, tx *audit.Tx) error { return DeleteClient(ctx, tx, admin, "app") }); err != nil {
		t.Fatal(err)
	}
	if e.allowed("app", KindLogin, "https://app.example.com/cb") {
		t.Error("URI of deleted client still allowed")
	}
	for _, table := range []string{"redirect_uris", "roles"} {
		if n := e.count(`SELECT count(*) FROM ` + table + ` WHERE client_id = 'app'`); n != 0 {
			t.Errorf("%s: %d rows left for deleted client", table, n)
		}
	}
	if n := e.count(`SELECT count(*) FROM user_roles WHERE user_sub = ?`, alice); n != 0 {
		t.Errorf("assignments left for deleted client: %d", n)
	}
	// The client_id can be registered again after deletion (it is the
	// admin's choice), and starts with no URIs.
	if err := do(func(ctx context.Context, tx *audit.Tx) error { return CreateClient(ctx, tx, admin, "app") }); err != nil {
		t.Fatal(err)
	}
	if e.allowed("app", KindPostLogout, "https://app.example.com/bye") {
		t.Error("recreated client inherited URIs")
	}

	want := []string{
		"client.created",
		"client.uri_added kind=login uri=https://app.example.com/cb",
		"client.uri_added kind=login uri=http://127.0.0.1/cb",
		"client.uri_added kind=post_logout uri=https://app.example.com/bye",
		"client.uri_removed kind=login uri=http://127.0.0.1/cb",
		"role.created role=viewer",
		"role.granted client=app role=viewer",
		"client.deleted assignments_removed=1",
		"client.created",
	}
	if got := e.actions(); !slices.Equal(got, want) {
		t.Errorf("audit actions:\n got %q\nwant %q", got, want)
	}
	if n := e.count(`SELECT count(*) FROM audit_log WHERE action LIKE 'client.%' AND target <> 'app'`); n != 0 {
		t.Errorf("%d client entries with the wrong target", n)
	}
	e.verify()
}

func TestRoles(t *testing.T) {
	e := newEnv(t)
	adminSub := e.seedUser("root", StatusActive, 1, 0, false, AdminRole)
	alice := e.seedUser("alice", StatusActive, 1, 0, false)
	do := func(fn func(ctx context.Context, tx *audit.Tx) error) error { return e.write(fn) }
	if err := do(func(ctx context.Context, tx *audit.Tx) error { return CreateClient(ctx, tx, admin, "app") }); err != nil {
		t.Fatal(err)
	}
	actionsBefore := len(e.actions())

	steps := []struct {
		name string
		fn   func(ctx context.Context, tx *audit.Tx) error
		want error
	}{
		{"create", func(ctx context.Context, tx *audit.Tx) error { return CreateRole(ctx, tx, admin, "app", "viewer") }, nil},
		{"create editor", func(ctx context.Context, tx *audit.Tx) error { return CreateRole(ctx, tx, admin, "app", "editor") }, nil},
		{"create again", func(ctx context.Context, tx *audit.Tx) error { return CreateRole(ctx, tx, admin, "app", "viewer") }, ErrExists},
		{"create invalid", func(ctx context.Context, tx *audit.Tx) error { return CreateRole(ctx, tx, admin, "app", "Viewer") }, ErrInvalidRoleName},
		{"create on unknown client", func(ctx context.Context, tx *audit.Tx) error { return CreateRole(ctx, tx, admin, "nope", "viewer") }, ErrNotFound},
		{"create on iam", func(ctx context.Context, tx *audit.Tx) error { return CreateRole(ctx, tx, admin, IAMClient, "auditor") }, ErrBuiltIn},
		{"grant", func(ctx context.Context, tx *audit.Tx) error {
			return GrantRole(ctx, tx, admin, alice, "app", "viewer")
		}, nil},
		{"rename", func(ctx context.Context, tx *audit.Tx) error {
			return RenameRole(ctx, tx, admin, "app", "viewer", "reader")
		}, nil},
		{"rename to taken name", func(ctx context.Context, tx *audit.Tx) error {
			return RenameRole(ctx, tx, admin, "app", "reader", "editor")
		}, ErrExists},
		{"rename to invalid name", func(ctx context.Context, tx *audit.Tx) error {
			return RenameRole(ctx, tx, admin, "app", "reader", "Reader")
		}, ErrInvalidRoleName},
		{"rename unknown", func(ctx context.Context, tx *audit.Tx) error {
			return RenameRole(ctx, tx, admin, "app", "viewer", "x")
		}, ErrNotFound},
		{"rename admin", func(ctx context.Context, tx *audit.Tx) error {
			return RenameRole(ctx, tx, admin, IAMClient, AdminRole, "root")
		}, ErrBuiltIn},
		{"delete admin", func(ctx context.Context, tx *audit.Tx) error { return DeleteRole(ctx, tx, admin, IAMClient, AdminRole) }, ErrBuiltIn},
		{"delete unknown", func(ctx context.Context, tx *audit.Tx) error { return DeleteRole(ctx, tx, admin, "app", "viewer") }, ErrNotFound},
		{"delete on unknown client", func(ctx context.Context, tx *audit.Tx) error { return DeleteRole(ctx, tx, admin, "nope", "reader") }, ErrNotFound},
	}
	for _, s := range steps {
		if err := do(s.fn); !errors.Is(err, s.want) {
			t.Fatalf("%s: err = %v, want %v", s.name, err, s.want)
		}
	}

	// The assignment followed the rename.
	if n := e.count(`SELECT count(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		WHERE ur.user_sub = ? AND r.client_id = 'app' AND r.name = 'reader'`, alice); n != 1 {
		t.Errorf("assignment after rename: %d rows, want 1", n)
	}
	// The built-in role and its holder are untouched.
	if n := e.count(`SELECT count(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		WHERE ur.user_sub = ? AND r.client_id = 'iam' AND r.name = 'admin'`, adminSub); n != 1 {
		t.Errorf("admin assignment: %d rows, want 1", n)
	}

	if err := do(func(ctx context.Context, tx *audit.Tx) error { return DeleteRole(ctx, tx, admin, "app", "reader") }); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM user_roles WHERE user_sub = ?`, alice); n != 0 {
		t.Errorf("assignments of deleted role: %d", n)
	}
	if n := e.count(`SELECT count(*) FROM roles WHERE client_id = 'app'`); n != 1 {
		t.Errorf("roles left = %d, want 1 (editor)", n)
	}

	want := []string{
		"role.created role=viewer",
		"role.created role=editor",
		"role.granted client=app role=viewer",
		"role.renamed role=viewer new_name=reader",
		"role.deleted role=reader assignments_removed=1",
	}
	if got := e.actions()[actionsBefore:]; !slices.Equal(got, want) {
		t.Errorf("audit actions:\n got %q\nwant %q", got, want)
	}
	e.verify()
}

// A failed change in a larger transaction rolls back the changes made
// before it, including their audit entries.
func TestClientChangeRollsBackWithCaller(t *testing.T) {
	e := newEnv(t)
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		if err := CreateClient(ctx, tx, admin, "app"); err != nil {
			return err
		}
		if err := CreateRole(ctx, tx, admin, "app", "viewer"); err != nil {
			return err
		}
		return AddRedirectURI(ctx, tx, admin, "app", KindLogin, "http://app.example.com/cb")
	})
	if !errors.Is(err, ErrInvalidRedirectURI) {
		t.Fatalf("err = %v", err)
	}
	if n := e.count(`SELECT count(*) FROM clients WHERE client_id = 'app'`); n != 0 {
		t.Error("client kept after rollback")
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != 0 {
		t.Errorf("%d audit entries kept after rollback", n)
	}
}

func TestListClientsAndUserRoles(t *testing.T) {
	e := newEnv(t)
	root := e.seedUser("root", StatusActive, 1, 0, false, AdminRole)
	alice := e.seedUser("alice", StatusActive, 1, 0, false)
	if err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		for _, id := range []string{"zed", "app"} {
			if err := CreateClient(ctx, tx, admin, id); err != nil {
				return err
			}
		}
		for _, u := range [][2]string{
			{KindLogin, "https://app.example.com/cb"}, {KindLogin, "http://127.0.0.1/cb"},
			{KindPostLogout, "https://app.example.com/bye"},
		} {
			if err := AddRedirectURI(ctx, tx, admin, "app", u[0], u[1]); err != nil {
				return err
			}
		}
		for _, r := range []string{"viewer", "editor"} {
			if err := CreateRole(ctx, tx, admin, "app", r); err != nil {
				return err
			}
		}
		if err := GrantRole(ctx, tx, admin, alice, "app", "viewer"); err != nil {
			return err
		}
		return GrantRole(ctx, tx, admin, alice, "app", "editor")
	}); err != nil {
		t.Fatal(err)
	}
	err := e.store.Read(t.Context(), func(tx *sql.Tx) error {
		clients, err := ListClients(t.Context(), tx)
		if err != nil {
			return err
		}
		want := []Client{
			{ID: "app", RedirectURIs: []string{"http://127.0.0.1/cb", "https://app.example.com/cb"},
				PostLogoutRedirectURIs: []string{"https://app.example.com/bye"}, Roles: []string{"editor", "viewer"}},
			{ID: IAMClient, RedirectURIs: []string{}, PostLogoutRedirectURIs: []string{}, Roles: []string{AdminRole}},
			{ID: "zed", RedirectURIs: []string{}, PostLogoutRedirectURIs: []string{}, Roles: []string{}},
		}
		if !slices.EqualFunc(clients, want, func(a, b Client) bool {
			return a.ID == b.ID && slices.Equal(a.RedirectURIs, b.RedirectURIs) &&
				slices.Equal(a.PostLogoutRedirectURIs, b.PostLogoutRedirectURIs) && slices.Equal(a.Roles, b.Roles)
		}) {
			t.Errorf("ListClients =\n%+v\nwant\n%+v", clients, want)
		}
		for sub, want := range map[string][]Assignment{
			alice:  {{"app", "editor"}, {"app", "viewer"}},
			root:   {{IAMClient, AdminRole}},
			"nope": {},
		} {
			got, err := UserRoles(t.Context(), tx, sub)
			if err != nil {
				return err
			}
			if got == nil || !slices.Equal(got, want) {
				t.Errorf("UserRoles(%s) = %+v, want %+v", sub, got, want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// PRD §5.4: IsLoopback picks out the URIs of the any-port rule, which
// always need a passkey ceremony; look-alikes and https are not loopback.
func TestIsLoopback(t *testing.T) {
	for uri, want := range map[string]bool{
		"http://127.0.0.1/cb":              true,
		"http://127.0.0.1:53187/cb":        true,
		"http://127.0.0.1":                 true,
		"http://[::1]:8080/cb?x=1":         true,
		"http://localhost/cb":              true,
		"http://localhost:9":               true,
		"https://127.0.0.1/cb":             false,
		"https://localhost:8443/cb":        false,
		"https://app.example.com/cb":       false,
		"http://127.0.0.2/cb":              false,
		"http://127.0.0.1.example.com/cb":  false,
		"http://localhost.example.com/cb":  false,
		"http://127.0.0.1@evil.example/cb": false,
		"http://127.0.0.1:/cb":             false,
		"http://127.0.0.1:99999/cb":        false,
		"HTTP://127.0.0.1/cb":              false,
		"":                                 false,
	} {
		if got := IsLoopback(uri); got != want {
			t.Errorf("IsLoopback(%q) = %v, want %v", uri, got, want)
		}
	}
}
