package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveThenLoadRoundTrips(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NXRM_CONFIG_DIR", dir)

	want := &Config{URL: "https://nexus.acme.com", User: "jsmith", Token: "Ab3xK9pQ:7fH2mNqZ"}
	if err := Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if *got != *want {
		t.Errorf("round trip: got %+v, want %+v", got, want)
	}
}

// The file holds a usable credential, so the permission mask is a security
// property, not a detail.
func TestSaveUsesOwnerOnlyPermissions(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NXRM_CONFIG_DIR", dir)

	if err := Save(&Config{URL: "https://n.example.com", Token: "a:b"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "config"))
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("permissions = %#o, want 0600 (credential must not be readable by others)", perm)
	}
}

func TestSaveLeavesNoTempFileBehind(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NXRM_CONFIG_DIR", dir)

	if err := Save(&Config{URL: "https://n.example.com", Token: "a:b"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("temp file %s left behind", e.Name())
		}
	}
}

func TestSaveCreatesMissingDirectory(t *testing.T) {
	base := t.TempDir()
	nested := filepath.Join(base, "does", "not", "exist")
	t.Setenv("NXRM_CONFIG_DIR", nested)

	if err := Save(&Config{URL: "https://n.example.com", Token: "a:b"}); err != nil {
		t.Fatalf("Save into a missing directory: %v", err)
	}
	if _, err := Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
}

func TestLoadReportsNotLoggedIn(t *testing.T) {
	t.Setenv("NXRM_CONFIG_DIR", t.TempDir())
	if _, err := Load(); !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("err = %v, want ErrNotLoggedIn", err)
	}
}

// A config present but missing its token is as unusable as no config at all, and
// must produce the same "run nxrm login" guidance rather than a confusing
// half-authenticated state.
func TestLoadTreatsIncompleteConfigAsNotLoggedIn(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NXRM_CONFIG_DIR", dir)

	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(`{"url":"https://n.example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("err = %v, want ErrNotLoggedIn", err)
	}
}

func TestLoadReportsCorruptConfigWithRecoveryHint(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NXRM_CONFIG_DIR", dir)

	if err := os.WriteFile(filepath.Join(dir, "config"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load()
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "nxrm login") {
		t.Errorf("error %q should tell the user how to recover", err)
	}
}

func TestDeleteIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NXRM_CONFIG_DIR", dir)

	if err := Delete(); err != nil {
		t.Errorf("Delete with no config = %v, want nil", err)
	}
	if err := Save(&Config{URL: "https://n.example.com", Token: "a:b"}); err != nil {
		t.Fatal(err)
	}
	if err := Delete(); err != nil {
		t.Errorf("Delete: %v", err)
	}
	if _, err := Load(); !errors.Is(err, ErrNotLoggedIn) {
		t.Errorf("config still present after Delete")
	}
}

// The trailing-slash trim prevents "//" in request paths, which some load
// balancers reject with a 405 that does not reproduce locally.
func TestNormalizeURL(t *testing.T) {
	ok := map[string]string{
		"https://nexus.acme.com":          "https://nexus.acme.com",
		"https://nexus.acme.com/":         "https://nexus.acme.com",
		"https://nexus.acme.com///":       "https://nexus.acme.com",
		"  https://nexus.acme.com/  ":     "https://nexus.acme.com",
		"nexus.acme.com":                  "https://nexus.acme.com",
		"http://localhost:8081":           "http://localhost:8081",
		"http://localhost:8081/":          "http://localhost:8081",
		"https://nexus.acme.com/nexus":    "https://nexus.acme.com/nexus",
		"https://nexus.acme.com/nexus///": "https://nexus.acme.com/nexus",
	}
	for in, want := range ok {
		got, err := NormalizeURL(in)
		if err != nil {
			t.Errorf("NormalizeURL(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("NormalizeURL(%q) = %q, want %q", in, got, want)
		}
	}

	for _, bad := range []string{"", "   ", "https://", "http://"} {
		if _, err := NormalizeURL(bad); err == nil {
			t.Errorf("NormalizeURL(%q) = nil error, want a rejection", bad)
		}
	}
}

// A bare loopback host must default to http, because a local development Nexus
// serves plain HTTP and defaulting to https produces "server gave HTTP response
// to HTTPS client" — an error that reads like a TLS fault when the real cause is
// a scheme the user never typed.
func TestNormalizeURLDefaultsLoopbackToHTTP(t *testing.T) {
	cases := map[string]string{
		"localhost:8081":    "http://localhost:8081",
		"localhost":         "http://localhost",
		"LOCALHOST:8081":    "http://LOCALHOST:8081",
		"127.0.0.1:8081":    "http://127.0.0.1:8081",
		"127.1.2.3:8081":    "http://127.1.2.3:8081", // all of 127.0.0.0/8 is loopback
		"[::1]:8081":        "http://[::1]:8081",
		"localhost:8081/nx": "http://localhost:8081/nx",
	}
	for in, want := range cases {
		got, err := NormalizeURL(in)
		if err != nil {
			t.Errorf("NormalizeURL(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("NormalizeURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// Everything that is not loopback must still default to https: a credential is
// about to be sent to this host, and silently downgrading a remote one to
// cleartext would be the wrong trade.
//
// The lookalikes matter most. "localhost.evil.com" and "notlocalhost" both
// contain the word but are remote hosts, so a prefix or substring check here
// would leak credentials in cleartext to an attacker-controlled domain.
func TestNormalizeURLKeepsHTTPSForEverythingElse(t *testing.T) {
	for _, host := range []string{
		"nexus.acme.com",
		"localhost.evil.com",
		"notlocalhost",
		"localhostx",
		"mylocalhost.com",
		"10.0.0.5:8081",
		"192.168.1.10:8081",
		"127.0.0.1.evil.com",
	} {
		got, err := NormalizeURL(host)
		if err != nil {
			t.Errorf("NormalizeURL(%q): %v", host, err)
			continue
		}
		if !strings.HasPrefix(got, "https://") {
			t.Errorf("NormalizeURL(%q) = %q, want https — only loopback may default to cleartext", host, got)
		}
	}
}

// An explicit scheme is always obeyed: the default only applies when the user
// gave none.
func TestNormalizeURLNeverOverridesAnExplicitScheme(t *testing.T) {
	cases := map[string]string{
		"https://localhost:8081": "https://localhost:8081",
		"http://nexus.acme.com":  "http://nexus.acme.com",
		"http://127.0.0.1:8081":  "http://127.0.0.1:8081",
	}
	for in, want := range cases {
		got, err := NormalizeURL(in)
		if err != nil {
			t.Errorf("NormalizeURL(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("NormalizeURL(%q) = %q, want the scheme left alone", in, got)
		}
	}
}

func TestTokenParts(t *testing.T) {
	name, pass, ok := TokenParts("Ab3xK9pQ:7fH2mNqZ")
	if !ok || name != "Ab3xK9pQ" || pass != "7fH2mNqZ" {
		t.Errorf("TokenParts = (%q, %q, %v)", name, pass, ok)
	}
	for _, bad := range []string{"noseparator", ":onlypass", "onlyname:", ""} {
		if _, _, ok := TokenParts(bad); ok {
			t.Errorf("TokenParts(%q) reported ok, want not ok", bad)
		}
	}
}
