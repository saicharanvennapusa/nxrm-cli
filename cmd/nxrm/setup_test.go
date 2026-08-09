package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saicharanvennapusa/nxrm-cli/internal/npmrc"
)

const npmRepoListJSON = `[
  {"name":"maven-central","format":"maven2","type":"proxy","url":"%[1]s/repository/maven-central","online":true},
  {"name":"npm-group","format":"npm","type":"group","url":"%[1]s/repository/npm-group","online":true},
  {"name":"npm-hosted","format":"npm","type":"hosted","url":"%[1]s/repository/npm-hosted","online":true}
]`

// fakeNexus serves the repositories endpoint so the command exercises its real
// HTTP path rather than a stubbed-out client.
func fakeNexus(t *testing.T, status int, body func(base string) string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/service/rest/v1/repositories" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body(srv.URL)))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func oneNpmRepo(base string) string {
	return fmt.Sprintf(`[{"name":"npm-group","format":"npm","type":"group","url":"%s/repository/npm-group","online":true}]`, base)
}

func manyNpmRepos(base string) string {
	return fmt.Sprintf(npmRepoListJSON, base)
}

// loggedIn seeds a sandboxed config pointing at the given server.
//
// It also redirects the user-level .npmrc into the test's temp directory. That
// is not optional hygiene: setup npm now writes the credential to ~/.npmrc by
// default, so without this a test run would edit the developer's real npm
// configuration. (It did, once, before this was added.)
func loggedIn(t *testing.T, baseURL string) {
	t.Helper()
	path := sandboxConfig(t)
	writeConfig(t, path, fmt.Sprintf(
		`{"url":%q,"user":"admin","token":"tokenname:tokenpass"}`, baseURL))
	sandboxUserNpmrc(t)
}

// sandboxUserNpmrc points npmrc.UserPath at a throwaway file and returns it.
// Calling it again returns the same path for the same test, so a test can both
// trigger a write and then read what was written.
func sandboxUserNpmrc(t *testing.T) string {
	t.Helper()
	if existing := os.Getenv("NPM_CONFIG_USERCONFIG"); existing != "" {
		return existing
	}
	path := filepath.Join(t.TempDir(), "home.npmrc")
	t.Setenv("NPM_CONFIG_USERCONFIG", path)
	return path
}

// userNpmrc returns the sandboxed user-level file's contents, or "" if the
// command never created it.
func userNpmrc(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(sandboxUserNpmrc(t))
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("reading user .npmrc: %v", err)
	}
	return string(data)
}

// workDir returns a temp directory for .npmrc, so no test writes into the repo.
func workDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

func readNpmrc(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, ".npmrc"))
	if err != nil {
		t.Fatalf("reading .npmrc: %v", err)
	}
	return string(data)
}

// The default split is the security-critical behaviour: registry in the project
// file (committable), credential in ~/.npmrc (private). If this ever regresses
// to writing the token into the project directory, tokens start getting
// committed.
func TestSetupNpmSplitsRegistryFromCredentialByDefault(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}

	project := readNpmrc(t, dir)
	user := userNpmrc(t)
	wantRegistry := srv.URL + "/repository/npm-group/"
	wantAuth := base64.StdEncoding.EncodeToString([]byte("tokenname:tokenpass"))

	if !strings.Contains(project, "registry="+wantRegistry) {
		t.Errorf("project .npmrc missing the registry line\n%s", project)
	}
	// The whole point: no secret in the working tree.
	if strings.Contains(project, wantAuth) || strings.Contains(project, "_auth") {
		t.Errorf("project .npmrc must not contain a credential\n%s", project)
	}
	if strings.Contains(project, "tokenpass") {
		t.Errorf("project .npmrc leaked the passcode\n%s", project)
	}

	if !strings.Contains(user, wantAuth) {
		t.Errorf("user .npmrc missing the credential\n%s", user)
	}
	if !strings.Contains(user, "always-auth=true") {
		t.Errorf("user .npmrc missing always-auth (yarn 1.x needs it)\n%s", user)
	}
	// The credential must be keyed to this registry, or npm will not select it.
	if !strings.Contains(user, npmrc.RegistryKey(wantRegistry)+":_auth") {
		t.Errorf("credential is not keyed to the registry URL\n%s", user)
	}
	// The registry line is a project decision; it should not be forced globally.
	if strings.Contains(user, "registry="+wantRegistry) {
		t.Errorf("user .npmrc should not have the registry line\n%s", user)
	}
}

// The credential file must not be world-readable, wherever it lands.
func TestSetupNpmUserFileIsPrivate(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	info, err := os.Stat(sandboxUserNpmrc(t))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("user .npmrc mode = %o, want 600 — it holds a credential", perm)
	}
}

// --user-only is for a developer who wants the credential without touching a
// repository they may not want to modify.
func TestSetupNpmUserOnlyLeavesTheProjectAlone(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir, "--user-only"}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if _, err := os.Stat(filepath.Join(dir, ".npmrc")); !os.IsNotExist(err) {
		t.Error("--user-only must not create a project .npmrc")
	}
	if !strings.Contains(userNpmrc(t), "_auth") {
		t.Error("--user-only did not write the credential")
	}
}

// --project-only produces the file a team commits: registry, no secret.
func TestSetupNpmProjectOnlyWritesNoCredentialAnywhere(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir, "--project-only"}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	project := readNpmrc(t, dir)
	if !strings.Contains(project, "registry=") {
		t.Errorf("registry line missing\n%s", project)
	}
	if strings.Contains(project, "_auth") {
		t.Errorf("--project-only must not write a credential\n%s", project)
	}
	if got := userNpmrc(t); got != "" {
		t.Errorf("--project-only must not touch ~/.npmrc\n%s", got)
	}
}

// The closing advice must describe the files that were actually written. A single
// shared message previously told --user-only that "the project .npmrc holds no
// secret and is safe to commit" when no project file existed, and told
// --project-only that "the credential is in ~/.npmrc" when no credential had been
// written anywhere — sending the user off to debug the wrong thing.
func TestSetupNpmUserOnlyDoesNotDescribeAProjectFile(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	out := captureStdout(t, func() {
		if code := runSetup([]string{"npm", "--dir", dir, "--user-only"}); code != 0 {
			t.Fatalf("exit = %d, want 0", code)
		}
	})

	if strings.Contains(out, "safe to commit") {
		t.Errorf("--user-only wrote no project file, so nothing is 'safe to commit'\n%s", out)
	}
	if !strings.Contains(out, "No project file was written") {
		t.Errorf("--user-only must say the project file was not written\n%s", out)
	}
}

func TestSetupNpmProjectOnlyDoesNotClaimACredentialExists(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	out := captureStdout(t, func() {
		if code := runSetup([]string{"npm", "--dir", dir, "--project-only"}); code != 0 {
			t.Fatalf("exit = %d, want 0", code)
		}
	})

	if strings.Contains(out, "The credential is in") {
		t.Errorf("--project-only writes no credential, so it must not claim one exists\n%s", out)
	}
	if !strings.Contains(out, "No credential was written") {
		t.Errorf("--project-only must say no credential was written\n%s", out)
	}
}

// An unset CI variable does not fail loudly: npm sends the literal "Basic ${VAR}",
// Nexus answers 400 Malformed Authorization header, and npm prints the HTML body
// as data and exits 0. A green build that never authenticated is the worst
// outcome, so the guard must be spelled out.
func TestSetupNpmCIWarnsThatAnUnsetVariableCanExitZero(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	out := captureStdout(t, func() {
		if code := runSetup([]string{"npm", "--dir", dir, "--ci", "NPM_AUTH"}); code != 0 {
			t.Fatalf("exit = %d, want 0", code)
		}
	})

	if !strings.Contains(out, "exit 0") {
		t.Errorf("--ci must warn that npm can exit 0 without authenticating\n%s", out)
	}
	if !strings.Contains(out, `test -n "$NPM_AUTH"`) {
		t.Errorf("--ci must print a guard naming the variable\n%s", out)
	}
}

// npm ping answers PONG on a repository that allows anonymous reads, so it proves
// nothing about the credential just written. whoami is the real check.
func TestSetupNpmSuggestsWhoamiNotPing(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	out := captureStdout(t, func() {
		if code := runSetup([]string{"npm", "--dir", dir}); code != 0 {
			t.Fatalf("exit = %d, want 0", code)
		}
	})

	if !strings.Contains(out, "npm whoami") {
		t.Errorf("verification advice must be npm whoami\n%s", out)
	}
	if strings.Contains(out, "Verify with:  npm ping") {
		t.Errorf("npm ping succeeds unauthenticated and must not be the advice\n%s", out)
	}
}

func TestRepoNameFromRegistry(t *testing.T) {
	cases := map[string]string{
		"http://localhost:8081/repository/npm-hosted-4/": "npm-hosted-4",
		"https://nexus.acme.com/repository/npm-group/":   "npm-group",
		"https://acme.com/nexus/repository/npm-group/":   "npm-group",
		"https://acme.com/no-repository-segment/":        "<repo>",
		"http://localhost:8081/repository/a/b/":          "<repo>",
		"http://localhost:8081/repository/":              "<repo>",
	}
	for in, want := range cases {
		if got := repoNameFromRegistry(in); got != want {
			t.Errorf("repoNameFromRegistry(%q) = %q, want %q", in, got, want)
		}
	}
}

// --all-in-project is the old behaviour, kept for throwaway directories.
func TestSetupNpmAllInProjectKeepsEverythingInOneFile(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir, "--all-in-project"}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	project := readNpmrc(t, dir)
	wantAuth := base64.StdEncoding.EncodeToString([]byte("tokenname:tokenpass"))
	if !strings.Contains(project, "registry=") || !strings.Contains(project, wantAuth) {
		t.Errorf("--all-in-project should hold both\n%s", project)
	}
	if got := userNpmrc(t); got != "" {
		t.Errorf("--all-in-project must not touch ~/.npmrc\n%s", got)
	}
}

// --ci writes a committable file that defers to an environment variable, so the
// secret lives in the pipeline's secret store rather than in git.
func TestSetupNpmCIUsesAnEnvVarInsteadOfTheSecret(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir, "--ci", "NPM_AUTH"}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	project := readNpmrc(t, dir)
	if !strings.Contains(project, ":_auth=${NPM_AUTH}") {
		t.Errorf("expected an ${NPM_AUTH} reference\n%s", project)
	}
	// The secret itself must not be in a file destined for git.
	wantAuth := base64.StdEncoding.EncodeToString([]byte("tokenname:tokenpass"))
	if strings.Contains(project, wantAuth) || strings.Contains(project, "tokenpass") {
		t.Errorf("--ci leaked the credential into the project file\n%s", project)
	}
	if got := userNpmrc(t); got != "" {
		t.Errorf("--ci must not touch ~/.npmrc\n%s", got)
	}
}

func TestSetupNpmRejectsContradictoryPlacementFlags(t *testing.T) {
	cases := [][]string{
		{"npm", "--user-only", "--project-only"},
		{"npm", "--user-only", "--all-in-project"},
		{"npm", "--project-only", "--all-in-project"},
		{"npm", "--ci", "V", "--user-only"},
		{"npm", "--ci", "V", "--all-in-project"},
	}
	for _, args := range cases {
		if code := runSetup(args); code != 2 {
			t.Errorf("%v: exit = %d, want 2", args, code)
		}
	}
}

// A name npm cannot expand would be sent literally as a credential and fail as
// an opaque error from the server, so reject it here.
func TestSetupNpmRejectsAnInvalidCIVariableName(t *testing.T) {
	for _, name := range []string{"1BAD", "has-dash", "has space", "has$sign"} {
		if code := runSetup([]string{"npm", "--ci", name}); code != 2 {
			t.Errorf("--ci %q: exit = %d, want 2", name, code)
		}
	}
}

// An existing ~/.npmrc with other registries is the normal case, and the whole
// reason writing is a merge: losing another registry's credential would break
// unrelated projects.
func TestSetupNpmPreservesOtherRegistriesInUserNpmrc(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	userPath := sandboxUserNpmrc(t)
	existing := "registry=https://registry.npmjs.org/\n" +
		"//nexus.example.com/repository/npm-all/:_auth=\"c29tZTpvdGhlcg==\"\n" +
		"@anthropic:registry=https://registry.npmjs.org/\n"
	if err := os.WriteFile(userPath, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}

	if code := runSetup([]string{"npm", "--dir", dir}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}

	got := userNpmrc(t)
	for _, want := range []string{
		"registry=https://registry.npmjs.org/",
		`//nexus.example.com/repository/npm-all/:_auth="c29tZTpvdGhlcg=="`,
		"@anthropic:registry=https://registry.npmjs.org/",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("merge dropped %q\n%s", want, got)
		}
	}
	// And the default registry must not be hijacked to Nexus globally.
	if strings.Contains(got, "registry="+srv.URL) {
		t.Errorf("global registry was overwritten\n%s", got)
	}
}

// The single-repository case must not prompt: there is nothing to choose.
func TestSetupNpmDoesNotPromptForASingleRepository(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	// stdin is closed, so any attempt to prompt would fail rather than hang.
	withClosedStdin(t)

	if code := runSetup([]string{"npm", "--dir", dir}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
}

func TestSetupNpmUsesTheRepoFlagWithoutPrompting(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, manyNpmRepos)
	loggedIn(t, srv.URL)
	dir := workDir(t)
	withClosedStdin(t)

	if code := runSetup([]string{"npm", "--repo", "npm-hosted", "--dir", dir}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if got := readNpmrc(t, dir); !strings.Contains(got, "/repository/npm-hosted/") {
		t.Errorf("wrong repository configured\n%s", got)
	}
}

// Asking for a maven repository as an npm registry is a mistake worth naming
// precisely, because "not found" would send the user looking for the wrong thing.
func TestSetupNpmRejectsANonNpmRepository(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, manyNpmRepos)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--repo", "maven-central", "--dir", dir}); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if _, err := os.Stat(filepath.Join(dir, ".npmrc")); !os.IsNotExist(err) {
		t.Error("nothing should have been written")
	}
}

func TestSetupNpmRejectsAnUnknownRepository(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, manyNpmRepos)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--repo", "does-not-exist", "--dir", dir}); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
}

// Without a credential there is nothing to write, and the fix is a login.
func TestSetupNpmRequiresLogin(t *testing.T) {
	sandboxConfig(t)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir}); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if _, err := os.Stat(filepath.Join(dir, ".npmrc")); !os.IsNotExist(err) {
		t.Error("no .npmrc should be written when not logged in")
	}
}

// A token that will not split into user:pass cannot produce npm credentials.
// Writing a broken _auth would surface later as a confusing 401.
func TestSetupNpmRejectsAMalformedToken(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	path := sandboxConfig(t)
	writeConfig(t, path, fmt.Sprintf(`{"url":%q,"user":"admin","token":"no-colon-here"}`, srv.URL))
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir}); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if _, err := os.Stat(filepath.Join(dir, ".npmrc")); !os.IsNotExist(err) {
		t.Error("no .npmrc should be written for an unusable token")
	}
}

func TestSetupNpmPrintDoesNotWriteAnything(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir, "--print"}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if _, err := os.Stat(filepath.Join(dir, ".npmrc")); !os.IsNotExist(err) {
		t.Error("--print must not write a file")
	}
	// --print now plans two files, so both must stay untouched.
	if _, err := os.Stat(sandboxUserNpmrc(t)); !os.IsNotExist(err) {
		t.Error("--print must not write the user .npmrc either")
	}
}

// --print must show both halves of the plan, or a user cannot tell where the
// credential is about to land.
func TestSetupNpmPrintShowsBothFiles(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	out := captureStdout(t, func() {
		if code := runSetup([]string{"npm", "--dir", dir, "--print"}); code != 0 {
			t.Errorf("exit = %d, want 0", code)
		}
	})

	if !strings.Contains(out, filepath.Join(dir, ".npmrc")) {
		t.Errorf("--print did not name the project file\n%s", out)
	}
	if !strings.Contains(out, sandboxUserNpmrc(t)) {
		t.Errorf("--print did not name the user file\n%s", out)
	}
}

// A ${VAR} reference is not a secret, and hiding it would defeat --ci: the user
// needs to see what the file will contain.
func TestSetupNpmPrintShowsTheCIVariableUnmasked(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	out := captureStdout(t, func() {
		if code := runSetup([]string{"npm", "--dir", dir, "--ci", "NPM_AUTH", "--print"}); code != 0 {
			t.Errorf("exit = %d, want 0", code)
		}
	})

	if !strings.Contains(out, "${NPM_AUTH}") {
		t.Errorf("--print masked the env var reference\n%s", out)
	}
	secret := base64.StdEncoding.EncodeToString([]byte("tokenname:tokenpass"))
	if strings.Contains(out, secret) {
		t.Errorf("--print --ci leaked the credential\n%s", out)
	}
}

// Re-running must be safe: the same file, not a growing pile of duplicate keys.
func TestSetupNpmIsIdempotent(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir}); code != 0 {
		t.Fatalf("first run: exit %d", code)
	}
	first := readNpmrc(t, dir)

	if code := runSetup([]string{"npm", "--dir", dir}); code != 0 {
		t.Fatalf("second run: exit %d", code)
	}
	second := readNpmrc(t, dir)

	if first != second {
		t.Errorf("second run changed the file\n--- first ---\n%s\n--- second ---\n%s", first, second)
	}
}

// Idempotency has to hold for the credential file too, or a developer who runs
// setup for two projects accumulates duplicate _auth keys and cannot tell which
// one npm is using.
func TestSetupNpmIsIdempotentInTheUserFile(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir}); code != 0 {
		t.Fatalf("first run: exit %d", code)
	}
	first := userNpmrc(t)
	if code := runSetup([]string{"npm", "--dir", dir}); code != 0 {
		t.Fatalf("second run: exit %d", code)
	}
	second := userNpmrc(t)

	if first != second {
		t.Errorf("second run changed ~/.npmrc\n--- first ---\n%s\n--- second ---\n%s", first, second)
	}
	if n := strings.Count(second, ":_auth="); n != 1 {
		t.Errorf("_auth appears %d times, want 1\n%s", n, second)
	}
}

// The gitignore warning must fire when — and only when — the project file
// actually holds a secret. A warning on a registry-only file is noise, and noisy
// warnings are the ones people learn to ignore.
func TestSetupNpmWarnsAboutGitOnlyWhenTheProjectFileHoldsASecret(t *testing.T) {
	const warning = "not gitignored"

	cases := []struct {
		name     string
		args     []string
		wantWarn bool
	}{
		{"default split has no secret in the tree", nil, false},
		{"project-only has no secret at all", []string{"--project-only"}, false},
		{"ci uses a variable, not a secret", []string{"--ci", "NPM_AUTH"}, false},
		{"all-in-project puts a token in the tree", []string{"--all-in-project"}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
			loggedIn(t, srv.URL)
			dir := workDir(t)
			// A git repository with no .gitignore is the risky shape.
			if err := os.Mkdir(filepath.Join(dir, ".git"), 0o700); err != nil {
				t.Fatal(err)
			}

			args := append([]string{"npm", "--dir", dir}, tc.args...)
			out := captureOutput(t, func() {
				if code := runSetup(args); code != 0 {
					t.Errorf("exit = %d, want 0", code)
				}
			})

			if got := strings.Contains(out, warning); got != tc.wantWarn {
				t.Errorf("gitignore warning present = %v, want %v\n%s", got, tc.wantWarn, out)
			}
		})
	}
}

// With .npmrc already ignored there is nothing to warn about, even in the mode
// that writes a secret.
func TestSetupNpmDoesNotWarnWhenNpmrcIsAlreadyIgnored(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)
	if err := os.Mkdir(filepath.Join(dir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(".npmrc\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out := captureOutput(t, func() {
		if code := runSetup([]string{"npm", "--dir", dir, "--all-in-project"}); code != 0 {
			t.Errorf("exit = %d, want 0", code)
		}
	})
	if strings.Contains(out, "not gitignored") {
		t.Errorf("warned about an already-ignored file\n%s", out)
	}
}

// --ci has to print the value to paste into the pipeline's secret store,
// otherwise the user has no way to obtain it — but it must say it is base64 of
// the token, because exporting the raw token is the easy mistake.
func TestSetupNpmCIPrintsTheValueToStoreInCI(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	out := captureStdout(t, func() {
		if code := runSetup([]string{"npm", "--dir", dir, "--ci", "NPM_AUTH"}); code != 0 {
			t.Errorf("exit = %d, want 0", code)
		}
	})

	want := base64.StdEncoding.EncodeToString([]byte("tokenname:tokenpass"))
	if !strings.Contains(out, "NPM_AUTH="+want) {
		t.Errorf("did not print the value to set\n%s", out)
	}
	if !strings.Contains(out, "base64") {
		t.Errorf("did not say the value is base64, not the raw token\n%s", out)
	}
}

func TestSetupNpmPreservesExistingNpmrcContent(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)
	if err := os.WriteFile(filepath.Join(dir, ".npmrc"), []byte("engine-strict=true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if code := runSetup([]string{"npm", "--dir", dir}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if got := readNpmrc(t, dir); !strings.Contains(got, "engine-strict=true") {
		t.Errorf("existing setting was lost\n%s", got)
	}
}

// With several repositories and no way to ask, the command must say what to do
// rather than pick one silently.
func TestSetupNpmYesRequiresRepoWhenAmbiguous(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, manyNpmRepos)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir, "--yes"}); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
}

// A 403 on the listing is not fatal when the user named a repository: the
// conventional URL is still correct.
func TestSetupNpmProceedsWithRepoFlagWhenListingIsForbidden(t *testing.T) {
	srv := fakeNexus(t, http.StatusForbidden, func(string) string { return `{"message":"no"}` })
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--repo", "npm-group", "--dir", dir}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if got := readNpmrc(t, dir); !strings.Contains(got, "/repository/npm-group/") {
		t.Errorf("registry not written\n%s", got)
	}
}

// Forbidden with no --repo cannot be resolved, so it must fail with advice.
func TestSetupNpmFailsWhenListingForbiddenAndNoRepoGiven(t *testing.T) {
	srv := fakeNexus(t, http.StatusForbidden, func(string) string { return `{"message":"no"}` })
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir}); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
}

func TestSetupNpmFailsWhenNoNpmRepositoriesExist(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, func(base string) string {
		return fmt.Sprintf(`[{"name":"maven-central","format":"maven2","type":"proxy","url":"%s/repository/maven-central","online":true}]`, base)
	})
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir}); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
}

func TestSetupNpmWritesRestrictivePermissions(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := runSetup([]string{"npm", "--dir", dir}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	info, err := os.Stat(filepath.Join(dir, ".npmrc"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %o, want 600 — the file holds a credential", perm)
	}
}

func TestSetupRejectsUnknownTool(t *testing.T) {
	if code := runSetup([]string{"cargo"}); code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}
}

func TestSetupWithNoToolShowsUsage(t *testing.T) {
	if code := runSetup(nil); code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}
}

func TestSetupNpmRejectsStrayArgument(t *testing.T) {
	if code := runSetup([]string{"npm", "extra"}); code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}
}

func TestRunDispatchesSetup(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	if code := run([]string{"setup", "npm", "--dir", dir}); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if _, err := os.Stat(filepath.Join(dir, ".npmrc")); err != nil {
		t.Errorf("run(\"setup npm\") did not write .npmrc: %v", err)
	}
}

// --- gitignore warning ---------------------------------------------------

func TestGitIgnoreDetection(t *testing.T) {
	cases := []struct {
		name      string
		gitignore string
		want      bool
	}{
		{"plain entry", ".npmrc\n", true},
		{"rooted entry", "/.npmrc\n", true},
		{"among others", "node_modules\n.npmrc\ndist\n", true},
		{"absent", "node_modules\ndist\n", false},
		{"unrelated prefix", ".npmrc.bak\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(tc.gitignore), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := gitIgnores(dir, ".npmrc"); got != tc.want {
				t.Errorf("gitIgnores = %v, want %v", got, tc.want)
			}
		})
	}
}

// A .gitignore in a parent directory still protects the file.
func TestGitIgnoreFoundInParentDirectory(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte(".npmrc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "packages", "app")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}

	if !gitIgnores(sub, ".npmrc") {
		t.Error("a parent .gitignore should count")
	}
}

// Outside a git repository there is nothing to commit to, so no warning.
func TestInsideGitRepoDetection(t *testing.T) {
	plain := t.TempDir()
	if insideGitRepo(plain) {
		t.Error("a plain directory is not a git repo")
	}

	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !insideGitRepo(repo) {
		t.Error("directory containing .git should be detected")
	}
	sub := filepath.Join(repo, "a", "b")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if !insideGitRepo(sub) {
		t.Error("subdirectory of a git repo should be detected")
	}
}

// --print must not reveal the credential; the output is meant to be pasteable.
func TestPrintOutputRedactsTheCredential(t *testing.T) {
	srv := fakeNexus(t, http.StatusOK, oneNpmRepo)
	loggedIn(t, srv.URL)
	dir := workDir(t)

	// Both streams: a credential printed to stderr leaks just as readily into a
	// pasted terminal transcript.
	out := captureOutput(t, func() {
		if code := runSetup([]string{"npm", "--dir", dir, "--print"}); code != 0 {
			t.Errorf("exit = %d, want 0", code)
		}
	})

	secret := base64.StdEncoding.EncodeToString([]byte("tokenname:tokenpass"))
	if strings.Contains(out, secret) {
		t.Errorf("--print leaked the credential:\n%s", out)
	}
	if strings.Contains(out, "tokenpass") {
		t.Errorf("--print leaked the passcode:\n%s", out)
	}
}

// --- helpers -------------------------------------------------------------

// withClosedStdin replaces stdin with a closed pipe so a prompt fails fast
// instead of blocking the test run.
func withClosedStdin(t *testing.T) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = old
		r.Close()
	})
}

// captureOutput captures stdout and stderr together.
//
// Both are needed because the warnings live on stderr (ui.Failure) while the
// advice lives on stdout (ui.Info); a test that reads only one of them can
// conclude a warning is missing when it was simply written to the other stream.
func captureOutput(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w

	done := make(chan string)
	go func() {
		var sb strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			sb.Write(buf[:n])
			if err != nil {
				break
			}
		}
		done <- sb.String()
	}()

	fn()

	os.Stdout, os.Stderr = oldOut, oldErr
	w.Close()
	out := <-done
	r.Close()
	return out
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w

	done := make(chan string)
	go func() {
		var sb strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			sb.Write(buf[:n])
			if err != nil {
				break
			}
		}
		done <- sb.String()
	}()

	fn()

	os.Stdout = old
	w.Close()
	out := <-done
	r.Close()
	return out
}
