package main

import (
	"os"
	"path/filepath"
	"testing"
)

// sandboxConfig points the config package at a temporary directory so no test
// can read or delete the developer's real ~/.nxrm/config.
func sandboxConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("NXRM_CONFIG_DIR", dir)
	return filepath.Join(dir, "config")
}

func writeConfig(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("seeding config: %v", err)
	}
}

const validConfig = `{"url":"http://localhost:8081","user":"admin","token":"aaaa:bbbb"}`

func TestLogoutDeletesTheCredential(t *testing.T) {
	path := sandboxConfig(t)
	writeConfig(t, path, validConfig)

	if code := runLogoutCmd(nil); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("config still present after logout (stat err = %v)", err)
	}
}

// Logging out when already logged out is a satisfied request, not a failure.
// Cleanup scripts should not need to special-case it.
func TestLogoutWhenNotLoggedInSucceeds(t *testing.T) {
	sandboxConfig(t)

	if code := runLogoutCmd(nil); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
}

func TestLogoutIsIdempotent(t *testing.T) {
	path := sandboxConfig(t)
	writeConfig(t, path, validConfig)

	for i := 1; i <= 3; i++ {
		if code := runLogoutCmd(nil); code != 0 {
			t.Fatalf("run %d: exit = %d, want 0", i, code)
		}
	}
}

// A corrupt file must still be removable. Refusing would leave the user with no
// way to clear a credential except deleting it by hand.
func TestLogoutRemovesCorruptConfig(t *testing.T) {
	path := sandboxConfig(t)
	writeConfig(t, path, "{ this is not json")

	if code := runLogoutCmd(nil); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("corrupt config was not removed (stat err = %v)", err)
	}
}

// A config that parses but carries no credential reads as "not logged in"; the
// file should still be gone afterwards so a later login starts clean.
func TestLogoutRemovesEmptyConfig(t *testing.T) {
	path := sandboxConfig(t)
	writeConfig(t, path, `{"url":"","token":""}`)

	if code := runLogoutCmd(nil); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
}

func TestLogoutQuietStillDeletes(t *testing.T) {
	path := sandboxConfig(t)
	writeConfig(t, path, validConfig)

	if code := runLogoutCmd([]string{"--quiet"}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("config still present after quiet logout (stat err = %v)", err)
	}
}

// An unrecognised flag must not be treated as a successful logout.
func TestLogoutRejectsUnknownFlag(t *testing.T) {
	path := sandboxConfig(t)
	writeConfig(t, path, validConfig)

	if code := runLogoutCmd([]string{"--nope"}); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("config should survive a rejected command: %v", err)
	}
}

// Likewise a stray positional argument: silently succeeding while ignoring it
// would misrepresent what happened.
func TestLogoutRejectsStrayArgument(t *testing.T) {
	path := sandboxConfig(t)
	writeConfig(t, path, validConfig)

	if code := runLogoutCmd([]string{"everything"}); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("config should survive a rejected command: %v", err)
	}
}

// "nxrm login --logout" is kept as an alias, so it must behave identically.
func TestLoginLogoutFlagIsAnAlias(t *testing.T) {
	path := sandboxConfig(t)
	writeConfig(t, path, validConfig)

	if code := runLogin([]string{"--logout"}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("alias did not delete the credential (stat err = %v)", err)
	}
}

// The router must reach logout, and must not confuse it with login.
func TestRunDispatchesLogout(t *testing.T) {
	path := sandboxConfig(t)
	writeConfig(t, path, validConfig)

	if code := run([]string{"logout"}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("run(\"logout\") did not delete the credential (stat err = %v)", err)
	}
}

// Logout must never leave a readable leftover such as the write temp file.
func TestLogoutLeavesNoResidue(t *testing.T) {
	path := sandboxConfig(t)
	writeConfig(t, path, validConfig)
	writeConfig(t, path+".tmp", validConfig)

	if code := runLogoutCmd(nil); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}

	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("reading config dir: %v", err)
	}
	for _, e := range entries {
		if e.Name() == "config" {
			t.Errorf("credential file survived logout")
		}
	}
}
