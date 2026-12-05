package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// uiErrorCatalog is the UI module that holds the text for every code the
// API can return (LANG §5.4).
const uiErrorCatalog = "../../web/src/errors.ts"

// apiCodes returns the values of the code* constants in codes.go.
func apiCodes(t *testing.T) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "codes.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, s := range g.Specs {
			v := s.(*ast.ValueSpec)
			for i, name := range v.Names {
				lit, ok := v.Values[i].(*ast.BasicLit)
				if !strings.HasPrefix(name.Name, "code") || !ok || lit.Kind != token.STRING {
					t.Fatalf("codes.go: %s is not a code constant with a string value", name.Name)
				}
				code, _ := strconv.Unquote(lit.Value)
				codes = append(codes, code)
			}
		}
	}
	return codes
}

// TestCodesHaveUIText fails when the API can return a code the UI has no
// text for, so a page never shows a bare code (LANG §5.4, §8). The UI's
// compiler checks that its Polish entry matches the English one.
func TestCodesHaveUIText(t *testing.T) {
	src, err := os.ReadFile(uiErrorCatalog)
	if err != nil {
		t.Fatal(err)
	}
	codes := apiCodes(t)
	if len(codes) < 28 {
		t.Fatalf("codes.go has %d codes, want at least the 28 of LANG §5.4", len(codes))
	}
	seen := map[string]bool{}
	for _, code := range codes {
		if !regexp.MustCompile(`^[a-z]+(_[a-z]+)*$`).MatchString(code) {
			t.Errorf("code %q is not snake_case", code)
		}
		if seen[code] {
			t.Errorf("code %q is defined twice", code)
		}
		seen[code] = true
		if !regexp.MustCompile(`(?m)^\s+` + code + `:`).Match(src) {
			t.Errorf("%s has no text for code %q", uiErrorCatalog, code)
		}
	}
}

// TestVerificationReasonsHaveUIText does the same for the audit chain's
// failure codes, which GET /api/admin/audit/verification returns as reason
// (LANG §5.4) and the audit page turns into text.
func TestVerificationReasonsHaveUIText(t *testing.T) {
	const page = "../../web/src/pages/admin/Audit.tsx"
	src, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "../audit/audit.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, s := range g.Specs {
			v := s.(*ast.ValueSpec)
			for i, name := range v.Names {
				if !strings.HasPrefix(name.Name, "Fail") {
					continue
				}
				code, _ := strconv.Unquote(v.Values[i].(*ast.BasicLit).Value)
				n++
				if !regexp.MustCompile(`(?m)^\s+` + code + `:`).Match(src) {
					t.Errorf("%s has no text for verification code %q", page, code)
				}
			}
		}
	}
	if n != 6 {
		t.Errorf("audit.go has %d Fail* codes, want the 6 of LANG §5.4", n)
	}
}

// TestErrorsAreCodes fails when a handler passes writeError anything but
// a code constant (or the code parameter that carries one): a literal
// sentence would reach the page untranslated (LANG §5.4).
func TestErrorsAreCodes(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if fn, ok := call.Fun.(*ast.Ident); !ok || fn.Name != "writeError" || len(call.Args) != 3 {
				return true
			}
			if arg, ok := call.Args[2].(*ast.Ident); !ok || !strings.HasPrefix(arg.Name, "code") {
				t.Errorf("%s: writeError's code must be a code constant", fset.Position(call.Pos()))
			}
			return true
		})
	}
}
