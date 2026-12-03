package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// The only configuration iam reads (PRD §8). Lifetimes and limits are
// constants in code, not settings.
const (
	envIssuer        = "IAM_ISSUER"
	envDB            = "IAM_DB"
	envListen        = "IAM_LISTEN"
	envMasterKeyFile = "IAM_MASTER_KEY_FILE"
	envTLSCert       = "IAM_TLS_CERT"
	envTLSKey        = "IAM_TLS_KEY"
)

// masterKeySize is the master key length in bytes (PRD §6).
const masterKeySize = 32

// config is the validated environment. Fields for variables a command did
// not ask for stay zero.
type config struct {
	issuer    string // https://<host>[:port], no path, query or fragment
	rpID      string // issuer host without port: the WebAuthn RP ID (PRD §8)
	db        string
	listen    string
	masterKey []byte
	tlsCert   string
	tlsKey    string
}

// loadConfig reads and validates the env vars named in need, so that each
// command asks only for what it uses (`iam backup` has no TLS certificate).
// It reports every problem at once. Errors never contain the master key.
func loadConfig(getenv func(string) string, need ...string) (config, error) {
	var cfg config
	var errs []error
	for _, name := range need {
		v := getenv(name)
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is not set", name))
			continue
		}
		var err error
		switch name {
		case envIssuer:
			cfg.issuer, cfg.rpID, err = parseIssuer(v)
		case envDB:
			cfg.db = v
		case envListen:
			cfg.listen, err = parseListen(v)
		case envMasterKeyFile:
			cfg.masterKey, err = readMasterKey(v)
		case envTLSCert:
			cfg.tlsCert = v
		case envTLSKey:
			cfg.tlsKey = v
		default:
			err = errors.New("unknown variable")
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return config{}, err
	}
	return cfg, nil
}

// parseIssuer accepts exactly https://<host>[:port] (PRD §8). The host must
// be a lowercase DNS name, because it becomes the WebAuthn RP ID, which can't
// be an IP address. The issuer is compared byte for byte in tokens and
// discovery, so a trailing slash, userinfo, query or fragment is refused
// rather than normalised.
func parseIssuer(raw string) (issuer, rpID string, err error) {
	const prefix = "https://"
	if !strings.HasPrefix(raw, prefix) {
		return "", "", errors.New("must start with https://")
	}
	hostport := raw[len(prefix):]
	if i := strings.IndexAny(hostport, "/?#@\\"); i >= 0 {
		return "", "", errors.New("must be https://<host> with no path, query, fragment or userinfo")
	}
	host := hostport
	if strings.Contains(hostport, ":") {
		h, port, err := net.SplitHostPort(hostport)
		if err != nil {
			return "", "", errors.New("invalid host or port")
		}
		if err := checkPort(port); err != nil {
			return "", "", err
		}
		host = h
	}
	if err := checkHostname(host); err != nil {
		return "", "", err
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != hostport || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", "", errors.New("must be https://<host> with no path, query, fragment or userinfo")
	}
	return raw, host, nil
}

// checkHostname requires a lowercase DNS name: dot-separated labels of a-z,
// 0-9 and '-', not starting or ending with '-', no trailing dot, and not all
// digits in the last label (which would make it an IPv4 address).
func checkHostname(host string) error {
	if host == "" {
		return errors.New("missing host")
	}
	if len(host) > 253 {
		return errors.New("host name too long")
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("invalid host name %q", host)
		}
		for _, c := range l {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("invalid host name %q (lowercase DNS name required, no IP address)", host)
			}
		}
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return fmt.Errorf("host %q must be a DNS name, not an IP address", host)
	}
	return nil
}

func checkPort(port string) error {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

// parseListen accepts a host:port listen address such as ":8443" or
// "127.0.0.1:8443".
func parseListen(raw string) (string, error) {
	_, port, err := net.SplitHostPort(raw)
	if err != nil {
		return "", errors.New("must be host:port, for example :8443")
	}
	if err := checkPort(port); err != nil {
		return "", err
	}
	return raw, nil
}

// readMasterKey reads a file holding the standard base64 encoding of exactly
// 32 bytes (PRD §6), as written by `head -c 32 /dev/urandom | base64`.
// Surrounding whitespace (the trailing newline) is ignored. Errors don't
// quote the file's contents.
func readMasterKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return nil, fmt.Errorf("read master key file: %w", pe.Err)
		}
		return nil, errors.New("read master key file failed")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, errors.New("master key file is not valid base64")
	}
	if len(key) != masterKeySize {
		return nil, fmt.Errorf("master key is %d bytes, want %d", len(key), masterKeySize)
	}
	return key, nil
}
