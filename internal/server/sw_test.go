package server

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// NAV §5.10: the service worker leaves every server path to the browser,
// so an app's sign-in, silent renewal and logout never pass through it.
// Its lists must stay equal to spa.go's: a path added here and not there
// would be handled by the worker.
func TestServiceWorkerServerPaths(t *testing.T) {
	src, err := os.ReadFile("../../web/src/sw.ts")
	if err != nil {
		t.Fatal(err)
	}
	list := func(name string) []string {
		m := regexp.MustCompile(`(?m)^const ` + name + ` = \[([^\]]*)\];`).FindSubmatch(src)
		if m == nil {
			t.Fatalf("sw.ts: no const %s = [...]", name)
		}
		var out []string
		for _, s := range strings.Split(string(m[1]), ",") {
			out = append(out, strings.Trim(strings.TrimSpace(s), `"`))
		}
		return out
	}
	if got := list("serverPaths"); !slices.Equal(got, serverPaths) {
		t.Errorf("sw.ts serverPaths = %q, spa.go has %q", got, serverPaths)
	}
	if got := list("serverPrefixes"); !slices.Equal(got, serverPrefixes) {
		t.Errorf("sw.ts serverPrefixes = %q, spa.go has %q", got, serverPrefixes)
	}
}
