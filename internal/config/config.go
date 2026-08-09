// Package config reads and writes the nxrm client configuration.
//
// The configuration lives at ~/.nxrm/config and holds the Nexus base URL plus
// the credential issued by "nxrm login". The file is written with mode 0600
// because it contains a usable credential.
//
// The stored token is a Nexus user token: a "nameCode:passCode" pair. That
// shape is deliberate — it is exactly what Maven, npm and Docker expect as a
// username/password pair, so the same credential can later be written into
// ~/.m2/settings.xml without any transformation.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// FileMode is the permission mask for the config file. The file holds a
// credential, so it must not be group- or world-readable.
const FileMode os.FileMode = 0o600

// DirMode is the permission mask for the ~/.nxrm directory.
const DirMode os.FileMode = 0o700

// ErrNotLoggedIn is returned by Load when no configuration exists yet.
var ErrNotLoggedIn = errors.New("not logged in: run 'nxrm login' first")

// Config is the on-disk client configuration.
type Config struct {
	// URL is the Nexus base URL, with no trailing slash, e.g.
	// "https://nexus.acme.com".
	URL string `json:"url"`

	// User is the Nexus username the credential belongs to. Informational
	// only — it is displayed by "nxrm login --status" and is not sent as a
	// credential.
	User string `json:"user"`

	// Token is the user token in "nameCode:passCode" form.
	Token string `json:"token"`
}

// Dir returns the directory holding the config file, honouring NXRM_CONFIG_DIR
// so that tests never touch the real ~/.nxrm.
func Dir() (string, error) {
	if override := os.Getenv("NXRM_CONFIG_DIR"); override != "" {
		return override, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return filepath.Join(home, ".nxrm"), nil
}

// Path returns the full path to the config file.
func Path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config"), nil
}

// Load reads the configuration. It returns ErrNotLoggedIn if no config file
// exists, which callers should treat as "run nxrm login" rather than a fault.
func Load() (*Config, error) {
	path, err := Path()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotLoggedIn
		}
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("%s is corrupt (%w); delete it and run 'nxrm login' again", path, err)
	}
	if cfg.URL == "" || cfg.Token == "" {
		return nil, ErrNotLoggedIn
	}
	return &cfg, nil
}

// Save writes the configuration, creating the directory if needed. The file is
// written to a temporary path and renamed, so an interrupted write cannot leave
// a half-written credential behind.
func Save(cfg *Config) error {
	dir, err := Dir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, DirMode); err != nil {
		return fmt.Errorf("cannot create %s: %w", dir, err)
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("cannot encode config: %w", err)
	}
	data = append(data, '\n')

	path := filepath.Join(dir, "config")
	tmp := path + ".tmp"

	// Create with the restrictive mode directly rather than chmod-ing after,
	// so the credential is never briefly readable by other users.
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, FileMode)
	if err != nil {
		return fmt.Errorf("cannot write %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("cannot write %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("cannot close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("cannot install %s: %w", path, err)
	}
	return nil
}

// Delete removes the stored configuration. It is not an error if none exists.
func Delete() error {
	path, err := Path()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("cannot remove %s: %w", path, err)
	}
	return nil
}

// NormalizeURL trims whitespace and any trailing slashes from a base URL, and
// supplies a scheme when the user gave a bare host.
//
// The default is https, because a credential is about to be sent to this host
// and defaulting a remote host to cleartext would be the wrong trade. Loopback
// is the exception: a local development Nexus serves plain HTTP, so defaulting
// "localhost:8081" to https produces "server gave HTTP response to HTTPS
// client" — an error whose wording points at TLS when the real problem is a
// scheme the user never typed. There is no confidentiality to protect on
// loopback, so http is both safe and what was meant.
//
// The trailing-slash trim is not cosmetic. A base URL ending in "/" produces
// request paths containing "//", which some load balancers rewrite or reject
// outright — a failure that does not reproduce locally and is painful to
// diagnose in the field.
func NormalizeURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("no Nexus URL given")
	}
	if !strings.Contains(s, "://") {
		if isLoopbackHost(s) {
			s = "http://" + s
		} else {
			s = "https://" + s
		}
	}

	// Reject a scheme with no host before trimming slashes: trimming would turn
	// "https://" into "https:/" and hide the fact that there is no host at all.
	scheme, host, _ := strings.Cut(s, "://")
	if scheme == "" || strings.TrimLeft(host, "/") == "" {
		return "", fmt.Errorf("%q is not a usable URL: no host given", raw)
	}

	return strings.TrimRight(s, "/"), nil
}

// isLoopbackHost reports whether a scheme-less authority names this machine.
//
// The host is compared exactly rather than by prefix or suffix: "localhost" is
// loopback but "localhost.example.com" is a remote host that merely starts with
// the word, and treating it as local would downgrade it to cleartext. net.IP is
// used for the numeric forms so the whole 127.0.0.0/8 range and IPv6 ::1 are
// covered without hand-written string matching.
func isLoopbackHost(authority string) bool {
	// Drop any path, and any user:pass@ prefix, before looking at the host.
	host := authority
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")

	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// TokenParts splits a "nameCode:passCode" user token into its two halves, which
// is the form Maven and npm need. It reports whether the split succeeded.
func TokenParts(token string) (name, pass string, ok bool) {
	name, pass, found := strings.Cut(token, ":")
	if !found || name == "" || pass == "" {
		return "", "", false
	}
	return name, pass, true
}
