package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var allVars = []string{envIssuer, envDB, envListen, envMasterKeyFile, envTLSCert, envTLSKey}

// writeKey writes content to a temp file and returns its path.
func writeKey(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func validKey() []byte { return bytes.Repeat([]byte{0xA5}, 32) }

func validEnv(t *testing.T) map[string]string {
	return map[string]string{
		envIssuer:        "https://iam.example.com",
		envDB:            "/data/iam.db",
		envListen:        ":8443",
		envMasterKeyFile: writeKey(t, base64.StdEncoding.EncodeToString(validKey())+"\n"),
		envTLSCert:       "/tls/tls.crt",
		envTLSKey:        "/tls/tls.key",
	}
}

func TestLoadConfigValid(t *testing.T) {
	env := validEnv(t)
	cfg, err := loadConfig(func(k string) string { return env[k] }, allVars...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.issuer != "https://iam.example.com" || cfg.rpID != "iam.example.com" ||
		cfg.db != "/data/iam.db" || cfg.listen != ":8443" ||
		!bytes.Equal(cfg.masterKey, validKey()) ||
		cfg.tlsCert != "/tls/tls.crt" || cfg.tlsKey != "/tls/tls.key" {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestLoadConfigOnlyNeeded(t *testing.T) {
	// `iam backup` needs only the database; other vars may be unset or bad.
	env := map[string]string{envDB: "/data/iam.db", envIssuer: "http://bad"}
	cfg, err := loadConfig(func(k string) string { return env[k] }, envDB)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.db != "/data/iam.db" || cfg.issuer != "" {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestLoadConfigMissing(t *testing.T) {
	for _, name := range allVars {
		t.Run(name, func(t *testing.T) {
			env := validEnv(t)
			delete(env, name)
			_, err := loadConfig(func(k string) string { return env[k] }, allVars...)
			if err == nil || !strings.Contains(err.Error(), name+" is not set") {
				t.Fatalf("err = %v, want %s is not set", err, name)
			}
		})
	}
}

func TestLoadConfigReportsAllErrors(t *testing.T) {
	_, err := loadConfig(func(string) string { return "" }, allVars...)
	if err == nil {
		t.Fatal("want error")
	}
	for _, name := range allVars {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("err %q does not mention %s", err, name)
		}
	}
}

func TestLoadConfigUnknownVar(t *testing.T) {
	_, err := loadConfig(func(string) string { return "x" }, "IAM_OTHER")
	if err == nil {
		t.Fatal("want error for a variable outside PRD §8")
	}
}

func TestParseIssuer(t *testing.T) {
	good := []struct{ in, rpID string }{
		{"https://iam.example.com", "iam.example.com"},
		{"https://localhost:8443", "localhost"},
		{"https://iam.test:9443", "iam.test"},
		{"https://login-1.example.co.uk", "login-1.example.co.uk"},
	}
	for _, tt := range good {
		t.Run(tt.in, func(t *testing.T) {
			iss, rpID, err := parseIssuer(tt.in)
			if err != nil || iss != tt.in || rpID != tt.rpID {
				t.Fatalf("parseIssuer = %q, %q, %v", iss, rpID, err)
			}
		})
	}
	bad := []string{
		"",
		"iam.example.com",
		"http://iam.example.com",
		"HTTPS://iam.example.com",
		"https://",
		"https://iam.example.com/",
		"https://iam.example.com/iam",
		"https://iam.example.com?x=1",
		"https://iam.example.com?",
		"https://iam.example.com#frag",
		"https://iam.example.com#",
		"https://user@iam.example.com",
		"https://user:pw@iam.example.com",
		"https://iam.example.com\\evil",
		"https://IAM.example.com",
		"https://iam.example.com.",
		"https://iam..example.com",
		"https://-iam.example.com",
		"https://iam-.example.com",
		"https://iam_x.example.com",
		"https://iam example.com",
		"https://iam.example.com:",
		"https://iam.example.com:0",
		"https://iam.example.com:65536",
		"https://iam.example.com:08443",
		"https://iam.example.com:https",
		"https://127.0.0.1",
		"https://127.0.0.1:8443",
		"https://[::1]",
		"https://[::1]:8443",
		"https://%69am.example.com",
		"https://" + strings.Repeat("a", 64) + ".example.com",
		"https://" + strings.Repeat("a.", 127) + "com",
	}
	for _, in := range bad {
		t.Run(in, func(t *testing.T) {
			if iss, _, err := parseIssuer(in); err == nil {
				t.Fatalf("parseIssuer(%q) = %q, want error", in, iss)
			}
		})
	}
}

func TestParseListen(t *testing.T) {
	for _, in := range []string{":8443", "127.0.0.1:8443", "[::]:443", "0.0.0.0:9443"} {
		if _, err := parseListen(in); err != nil {
			t.Errorf("parseListen(%q) = %v", in, err)
		}
	}
	for _, in := range []string{"8443", "localhost", ":", ":0", ":65536", ":https", "::1:8443", ":-1"} {
		if _, err := parseListen(in); err == nil {
			t.Errorf("parseListen(%q) = nil, want error", in)
		}
	}
}

func TestReadMasterKey(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString(validKey())
	for name, content := range map[string]string{
		"no newline":      enc,
		"newline":         enc + "\n",
		"crlf and spaces": "  " + enc + "\r\n",
		"wrapped":         enc[:20] + "\n" + enc[20:] + "\n", // decoder skips line breaks
	} {
		t.Run(name, func(t *testing.T) {
			key, err := readMasterKey(writeKey(t, content))
			if err != nil || !bytes.Equal(key, validKey()) {
				t.Fatalf("readMasterKey = %x, %v", key, err)
			}
		})
	}

	secret := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5A}, 31))
	bad := map[string]string{
		"empty":         "",
		"31 bytes":      secret,
		"33 bytes":      base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 33)),
		"64 bytes":      base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64)),
		"raw 32 bytes":  string(validKey()),
		"base64url":     base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xFB}, 32)),
		"unpadded":      base64.RawStdEncoding.EncodeToString(validKey()),
		"not base64":    "this is not a key!!",
		"hex":           strings.Repeat("ab", 32),
		"two keys":      enc + "\n" + enc + "\n",
		"non-canonical": enc[:42] + "B=", // last char carries nonzero padding bits
	}
	for name, content := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := readMasterKey(writeKey(t, content))
			if err == nil {
				t.Fatal("want error")
			}
			if content != "" && strings.Contains(err.Error(), strings.TrimSpace(content)) {
				t.Fatalf("error leaks the file contents: %v", err)
			}
		})
	}

	t.Run("missing file", func(t *testing.T) {
		if _, err := readMasterKey(filepath.Join(t.TempDir(), "nope")); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("directory", func(t *testing.T) {
		if _, err := readMasterKey(t.TempDir()); err == nil {
			t.Fatal("want error")
		}
	})
}

func TestLoadConfigBadValues(t *testing.T) {
	tests := []struct{ name, value string }{
		{envIssuer, "https://iam.example.com/"},
		{envListen, "8443"},
		{envMasterKeyFile, "/nonexistent/master.key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := validEnv(t)
			env[tt.name] = tt.value
			_, err := loadConfig(func(k string) string { return env[k] }, allVars...)
			if err == nil || !strings.HasPrefix(err.Error(), tt.name+": ") {
				t.Fatalf("err = %v, want it to name %s", err, tt.name)
			}
		})
	}
}
