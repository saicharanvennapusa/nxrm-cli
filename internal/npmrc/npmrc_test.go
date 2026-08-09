package npmrc

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const registry = "http://localhost:8081/repository/npm-group/"

func TestRegistryKeyStripsSchemeAndKeepsTrailingSlash(t *testing.T) {
	cases := map[string]string{
		"http://localhost:8081/repository/npm-group/":  "//localhost:8081/repository/npm-group/",
		"http://localhost:8081/repository/npm-group":   "//localhost:8081/repository/npm-group/",
		"https://nexus.acme.com/repository/npm-proxy/": "//nexus.acme.com/repository/npm-proxy/",
		// A path prefix behind a reverse proxy must be preserved, or npm will not
		// match the key against the request URL.
		"https://acme.com/nexus/repository/npm-group/": "//acme.com/nexus/repository/npm-group/",
	}
	for in, want := range cases {
		if got := RegistryKey(in); got != want {
			t.Errorf("RegistryKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// _auth must be base64 of "user:pass". Nexus authenticates npm over HTTP Basic,
// so anything else produces a 401 that looks like a bad password.
func TestAuthValueIsBase64OfUserColonPass(t *testing.T) {
	// Obviously-fake values on purpose. A real user token here would be a live
	// credential committed to the repository, and the token shape is what is
	// under test, not any particular token.
	const (
		nameCode = "exampleName"
		passCode = "examplePass"
	)
	got := AuthValue(nameCode, passCode)
	decoded, err := base64.StdEncoding.DecodeString(got)
	if err != nil {
		t.Fatalf("value is not valid base64: %v", err)
	}
	if want := nameCode + ":" + passCode; string(decoded) != want {
		t.Errorf("decoded = %q, want %q", decoded, want)
	}
}

func TestEntriesUsesAuthNotAuthToken(t *testing.T) {
	entries := Entries(registry, "u", "p")

	var keys []string
	for _, e := range entries {
		keys = append(keys, e.Key)
	}
	joined := strings.Join(keys, " ")

	if !strings.Contains(joined, ":_auth") {
		t.Errorf("expected an _auth entry, got %v", keys)
	}
	if strings.Contains(joined, "_authToken") {
		t.Errorf("_authToken is a bearer credential Nexus does not issue here: %v", keys)
	}
}

// The value is quoted because npm treats an unquoted base64 string ending in "="
// as a key with an empty value.
func TestAuthValueIsQuoted(t *testing.T) {
	for _, e := range Entries(registry, "user", "pass") {
		if strings.HasSuffix(e.Key, ":_auth") {
			if !strings.HasPrefix(e.Value, `"`) || !strings.HasSuffix(e.Value, `"`) {
				t.Errorf("_auth value must be quoted, got %s", e.Value)
			}
			return
		}
	}
	t.Fatal("no _auth entry produced")
}

// always-auth must be registry-scoped, not global. Verified against yarn
// 1.22.22: with the scoped key it sends Basic; with the unscoped form
// (always-auth=true) it sends no Authorization header at all. npm warns about
// the key either way, so the unscoped form costs the same and buys nothing.
//
// If a future change removes this to silence the npm warning, yarn 1.x users
// start getting 401s that look like a bad password.
func TestAlwaysAuthIsRegistryScoped(t *testing.T) {
	entries := Entries(registry, "u", "p")

	var found bool
	for _, e := range entries {
		if e.Key == "always-auth" {
			t.Errorf("always-auth must be registry-scoped; the global form does not authenticate yarn")
		}
		if e.Key == RegistryKey(registry)+":always-auth" {
			found = true
			if e.Value != "true" {
				t.Errorf("always-auth = %q, want true", e.Value)
			}
		}
	}
	if !found {
		t.Error("scoped always-auth entry is missing; yarn 1.x would send no credential")
	}
}

func TestMergeIntoEmptyFile(t *testing.T) {
	out := Merge("", Entries(registry, "u", "p"))

	for _, want := range []string{
		"registry=http://localhost:8081/repository/npm-group/",
		"//localhost:8081/repository/npm-group/:_auth=",
		"//localhost:8081/repository/npm-group/:always-auth=true",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n---\n%s", want, out)
		}
	}
	if !strings.HasSuffix(out, "\n") {
		t.Error("output must end with a newline")
	}
}

// The whole point of merging: unrelated settings a developer depends on must
// survive. Rewriting the file would silently break their proxy or other
// registries.
func TestMergePreservesUnrelatedSettings(t *testing.T) {
	existing := `; my settings
engine-strict=true
@acme:registry=https://other.example.com/
proxy=http://corp-proxy:3128
`
	out := Merge(existing, Entries(registry, "u", "p"))

	for _, want := range []string{
		"; my settings",
		"engine-strict=true",
		"@acme:registry=https://other.example.com/",
		"proxy=http://corp-proxy:3128",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("merge dropped %q\n---\n%s", want, out)
		}
	}
}

// Running setup twice must not accumulate duplicate keys: npm would use one of
// them and the user could not tell which.
func TestMergeIsIdempotent(t *testing.T) {
	entries := Entries(registry, "u", "p")

	once := Merge("", entries)
	twice := Merge(once, entries)

	if once != twice {
		t.Errorf("second merge changed the file\n--- once ---\n%s\n--- twice ---\n%s", once, twice)
	}
	if n := strings.Count(twice, "always-auth=true"); n != 1 {
		t.Errorf("always-auth appears %d times, want 1\n%s", n, twice)
	}
	if n := strings.Count(twice, "registry=http"); n != 1 {
		t.Errorf("registry appears %d times, want 1\n%s", n, twice)
	}
}

// A rotated token must replace the old one in place, not sit beside it.
func TestMergeUpdatesAnExistingCredential(t *testing.T) {
	first := Merge("", Entries(registry, "olduser", "oldpass"))
	second := Merge(first, Entries(registry, "newuser", "newpass"))

	oldAuth := AuthValue("olduser", "oldpass")
	newAuth := AuthValue("newuser", "newpass")

	if strings.Contains(second, oldAuth) {
		t.Errorf("stale credential survived the merge\n%s", second)
	}
	if !strings.Contains(second, newAuth) {
		t.Errorf("new credential not written\n%s", second)
	}
	if n := strings.Count(second, ":_auth="); n != 1 {
		t.Errorf("_auth appears %d times, want 1\n%s", n, second)
	}
}

// Two different Nexus registries can coexist; configuring one must not disturb
// the other, because their keys differ.
func TestMergeKeepsADifferentRegistrysAuth(t *testing.T) {
	other := "//nexus.other.com/repository/npm/:_auth=\"c29tZTpvdGhlcg==\""
	out := Merge(other+"\n", Entries(registry, "u", "p"))

	if !strings.Contains(out, other) {
		t.Errorf("other registry's auth was lost\n%s", out)
	}
}

func TestMergePreservesKeyPosition(t *testing.T) {
	existing := "registry=http://old/\nengine-strict=true\n"
	out := Merge(existing, Entries(registry, "u", "p"))

	lines := strings.Split(strings.TrimSpace(out), "\n")
	if !strings.HasPrefix(lines[0], "registry=") {
		t.Errorf("registry should stay on the first line, got %q\n%s", lines[0], out)
	}
	if strings.Contains(out, "http://old/") {
		t.Errorf("old registry value survived\n%s", out)
	}
}

// A commented-out key is not a live setting, so it must not be mistaken for one
// to update — the real key still has to be appended.
func TestMergeIgnoresComments(t *testing.T) {
	existing := "; registry=http://commented-out/\n"
	out := Merge(existing, Entries(registry, "u", "p"))

	if !strings.Contains(out, "; registry=http://commented-out/") {
		t.Errorf("comment was modified\n%s", out)
	}
	if !strings.Contains(out, "registry=http://localhost:8081/repository/npm-group/") {
		t.Errorf("live registry key was not added\n%s", out)
	}
}

func TestWriteCreatesFileWithRestrictivePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, ".npmrc")

	existed, err := Write(path, Entries(registry, "u", "p"))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if existed {
		t.Error("existed = true for a new file")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %o, want 600 — the file holds a credential", perm)
	}
}

// A pre-existing world-readable .npmrc must be tightened once it holds a token.
func TestWriteTightensPermissionsOnAnExistingFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, ".npmrc")
	if err := os.WriteFile(path, []byte("engine-strict=true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	existed, err := Write(path, Entries(registry, "u", "p"))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !existed {
		t.Error("existed = false for a file that was already there")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %o, want 600", perm)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "engine-strict=true") {
		t.Errorf("existing content lost\n%s", data)
	}
}

func TestWriteLeavesNoTempFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := Write(filepath.Join(dir, ".npmrc"), Entries(registry, "u", "p")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "tmp") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

// The split is the security-critical property of this package: the entries that
// can be committed must be separable from the ones that cannot.
func TestRegistryEntriesCarryNoSecret(t *testing.T) {
	entries := RegistryEntries(registry)

	if len(entries) != 1 || entries[0].Key != "registry" {
		t.Fatalf("expected exactly a registry line, got %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Key, "_auth") || strings.Contains(e.Value, "_auth") {
			t.Errorf("registry entries must not contain a credential: %+v", e)
		}
	}
	// The trailing slash matters: npm matches by prefix.
	if !strings.HasSuffix(entries[0].Value, "/") {
		t.Errorf("registry value must end in a slash, got %q", entries[0].Value)
	}
}

// Credential entries must not carry the registry line: writing "registry=" into
// ~/.npmrc would point *every* project at this Nexus, including ones that should
// resolve from npmjs.org.
func TestCredentialEntriesDoNotSetTheGlobalRegistry(t *testing.T) {
	for _, e := range CredentialEntries(registry, "u", "p") {
		if e.Key == "registry" {
			t.Errorf("credential entries must not set the default registry: %+v", e)
		}
		if !strings.HasPrefix(e.Key, RegistryKey(registry)) {
			t.Errorf("every credential key must be registry-scoped, got %q", e.Key)
		}
	}
}

// Entries must remain exactly the two halves combined, so the all-in-one mode and
// the split mode cannot drift apart.
func TestEntriesIsRegistryPlusCredential(t *testing.T) {
	got := Entries(registry, "u", "p")
	want := append(RegistryEntries(registry), CredentialEntries(registry, "u", "p")...)

	if len(got) != len(want) {
		t.Fatalf("Entries has %d entries, the two halves have %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

// The ${VAR} form must be unquoted: npm does not reliably expand inside quotes,
// and a quoted reference would be sent literally and fail as an opaque 401.
func TestEnvCredentialEntriesAreUnquotedAndHoldNoSecret(t *testing.T) {
	entries := EnvCredentialEntries(registry, "NPM_AUTH")

	var found bool
	for _, e := range entries {
		if strings.HasSuffix(e.Key, ":_auth") {
			found = true
			if e.Value != "${NPM_AUTH}" {
				t.Errorf("_auth = %q, want a bare ${NPM_AUTH}", e.Value)
			}
		}
		if !strings.HasPrefix(e.Key, RegistryKey(registry)) {
			t.Errorf("key %q is not registry-scoped", e.Key)
		}
	}
	if !found {
		t.Error("no _auth entry produced")
	}
}

// Honouring NPM_CONFIG_USERCONFIG is what makes nxrm write the file npm will
// actually read, and it is what keeps tests away from a real home directory.
func TestUserPathHonoursNpmConfigUserconfig(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "custom.npmrc")
	t.Setenv("NPM_CONFIG_USERCONFIG", custom)

	got, err := UserPath()
	if err != nil {
		t.Fatal(err)
	}
	if got != custom {
		t.Errorf("UserPath() = %q, want %q", got, custom)
	}
}

func TestUserPathDefaultsToHomeNpmrc(t *testing.T) {
	t.Setenv("NPM_CONFIG_USERCONFIG", "")

	got, err := UserPath()
	if err != nil {
		t.Fatal(err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory in this environment")
	}
	if want := filepath.Join(home, ".npmrc"); got != want {
		t.Errorf("UserPath() = %q, want %q", got, want)
	}
}

// A path whose directory does not exist yet is normal for NPM_CONFIG_USERCONFIG
// and for --dir on a fresh checkout.
func TestWriteCreatesMissingParentDirectories(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "deeper", ".npmrc")

	if _, err := Write(path, Entries(registry, "u", "p")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("file not created: %v", err)
	}
}

// Concurrent writes to different files in one directory must not collide on a
// shared staging name, which is why the temp file is unique.
func TestWriteIsSafeForConcurrentWritesInOneDirectory(t *testing.T) {
	dir := t.TempDir()
	const n = 8

	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			path := filepath.Join(dir, fmt.Sprintf(".npmrc-%d", i))
			_, err := Write(path, Entries(registry, "u", "p"))
			errs <- err
		}(i)
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Errorf("concurrent Write failed: %v", err)
		}
	}

	// Every file must be complete, not a half-merged result from a clobbered
	// staging file.
	for i := 0; i < n; i++ {
		data, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf(".npmrc-%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), ":_auth=") {
			t.Errorf("file %d is incomplete:\n%s", i, data)
		}
	}
}

func TestWriteFailsCleanlyOnAnUnwritableDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a non-root user and unix permissions")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	if _, err := Write(filepath.Join(dir, ".npmrc"), Entries(registry, "u", "p")); err == nil {
		t.Error("expected an error writing to a read-only directory")
	}
}
