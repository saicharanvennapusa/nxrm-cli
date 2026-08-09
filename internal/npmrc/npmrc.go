// Package npmrc reads and writes .npmrc files.
//
// An .npmrc is an ini-ish list of "key=value" lines. This package merges nxrm's
// entries into whatever is already there rather than rewriting the file, because
// a developer's .npmrc routinely holds unrelated settings (proxies, other
// scoped registries, engine-strict) that must survive.
//
// The auth field is "_auth", not "_authToken". Nexus authenticates npm clients
// with an HTTP Basic Authorization header, and a user token is a
// "nameCode:passCode" username/password pair — so base64("name:pass") in _auth
// is what the server expects. "_authToken" would send a Bearer token, which
// Nexus does not issue for user tokens.
package npmrc

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// FileMode is the permission mask for a written .npmrc. The file contains a
// usable credential, so it must not be group- or world-readable.
//
// npm itself writes ~/.npmrc as 0600 for the same reason.
const FileMode os.FileMode = 0o600

// Entry is one key=value line.
type Entry struct {
	Key   string
	Value string
}

// AuthValue returns the base64-encoded "user:pass" for an _auth entry.
func AuthValue(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

// RegistryKey converts a registry URL into the scheme-less prefix npm uses to
// key per-registry settings, e.g.
//
//	http://localhost:8081/repository/npm-group/  ->  //localhost:8081/repository/npm-group/
//
// The trailing slash is significant: npm matches these keys by string prefix
// against the request URL, and a key without it fails to match.
func RegistryKey(registryURL string) string {
	s := registryURL
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+len("://"):]
	}
	s = strings.TrimRight(s, "/")
	return "//" + s + "/"
}

// Entries returns the lines that configure npm for one Nexus registry.
//
// always-auth is kept for yarn 1.x, which is the only client here that needs it.
// Measured against a local registry that logs the Authorization header:
//
//   - npm 11.12.1 authenticates from _auth alone, on both reads and writes, and
//     does not need the key.
//   - yarn 1.22.22 with _auth alone sends *no* Authorization header at all; with
//     the registry-scoped key it sends Basic correctly.
//   - the unscoped form (always-auth=true) is strictly worse: yarn still sends
//     nothing, and npm warns either way.
//
// The cost is one npm warning per command ("Unknown project config
// always-auth ... will stop working in the next major version of npm"). That is
// accepted deliberately: a visible warning is better than yarn silently omitting
// the credential and surfacing a 401 that reads like a bad password. When npm
// drops the key entirely, this line should move behind a yarn-only flag.
func Entries(registryURL, user, pass string) []Entry {
	return append(RegistryEntries(registryURL), CredentialEntries(registryURL, user, pass)...)
}

// RegistryEntries returns only the lines that say *where* the registry is.
//
// These carry no secret, so this is the half that belongs in a project .npmrc
// and can be committed: everyone who clones the repository then resolves
// packages through Nexus with no further setup.
func RegistryEntries(registryURL string) []Entry {
	return []Entry{
		{Key: "registry", Value: strings.TrimRight(registryURL, "/") + "/"},
	}
}

// CredentialEntries returns only the lines that prove *who you are*.
//
// These belong in ~/.npmrc, never in a project directory: the project file sits
// in a git working tree, so a credential there is one "git add ." away from
// being published. Keying them by registry URL is what lets one ~/.npmrc hold
// credentials for several registries at once — npm selects by URL prefix, so
// entries for different hosts coexist without interfering.
func CredentialEntries(registryURL, user, pass string) []Entry {
	key := RegistryKey(registryURL)
	return []Entry{
		{Key: key + ":_auth", Value: fmt.Sprintf("%q", AuthValue(user, pass))},
		{Key: key + ":always-auth", Value: "true"},
	}
}

// EnvCredentialEntries returns credential lines that defer to an environment
// variable instead of embedding the secret, for CI.
//
// npm expands ${VAR} inside a value at read time, so the token can come from a
// pipeline secret and the file itself is safe to commit. The value is
// deliberately left unquoted: quoting is needed for a literal base64 string
// ending in "=", but "${VAR}" has no such problem and npm does not expand
// inside quotes reliably across versions.
//
// The variable must hold base64("nameCode:passCode") — the whole _auth value,
// not the raw token. Callers should say so, because exporting the raw token here
// is an easy mistake that fails as an opaque 401.
func EnvCredentialEntries(registryURL, envVar string) []Entry {
	key := RegistryKey(registryURL)
	return []Entry{
		{Key: key + ":_auth", Value: "${" + envVar + "}"},
		{Key: key + ":always-auth", Value: "true"},
	}
}

// Merge returns the contents of an .npmrc with the given entries applied.
//
// Existing keys are updated in place, preserving their position and the rest of
// the file; unknown keys are appended. Comments and blank lines are untouched.
func Merge(existing string, entries []Entry) string {
	var lines []string
	if existing != "" {
		lines = strings.Split(strings.TrimRight(existing, "\n"), "\n")
	}

	applied := make(map[int]bool, len(entries))

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		// Leave comments and blanks alone.
		if trimmed == "" || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, _, found := strings.Cut(trimmed, "=")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		for e, entry := range entries {
			if applied[e] || key != entry.Key {
				continue
			}
			lines[i] = entry.Key + "=" + entry.Value
			applied[e] = true
			break
		}
	}

	// Append whatever was not already present, in the caller's order so the
	// result is deterministic and diff-friendly.
	var missing []int
	for e := range entries {
		if !applied[e] {
			missing = append(missing, e)
		}
	}
	sort.Ints(missing)

	if len(missing) > 0 {
		// Separate appended entries from pre-existing content with a marker, so a
		// reader can tell where these lines came from.
		if len(lines) > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, "; added by nxrm setup npm")
		for _, e := range missing {
			lines = append(lines, entries[e].Key+"="+entries[e].Value)
		}
	}

	return strings.Join(lines, "\n") + "\n"
}

// UserPath returns the path to the user-level ~/.npmrc.
//
// NPM_CONFIG_USERCONFIG is honoured because npm itself honours it: respecting it
// means nxrm writes the same file npm will read, and it gives tests a way to
// avoid touching a real home directory.
func UserPath() (string, error) {
	if override := os.Getenv("NPM_CONFIG_USERCONFIG"); override != "" {
		return override, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return filepath.Join(home, ".npmrc"), nil
}

// Write merges entries into the .npmrc at path and writes it back.
//
// The write goes to a temporary file and is renamed, so an interrupted write
// cannot truncate a developer's existing .npmrc. It returns whether the file
// already existed, which the caller reports differently ("updated" vs
// "created").
func Write(path string, entries []Entry) (existed bool, err error) {
	current, err := os.ReadFile(path)
	switch {
	case err == nil:
		existed = true
	case os.IsNotExist(err):
		existed = false
	default:
		return false, fmt.Errorf("cannot read %s: %w", path, err)
	}

	merged := Merge(string(current), entries)

	dir := filepath.Dir(path)
	// A custom path (NPM_CONFIG_USERCONFIG, or --dir on a fresh tree) may name a
	// directory that does not exist yet.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return existed, fmt.Errorf("cannot create %s: %w", dir, err)
	}

	// A unique temp name, so two concurrent writes cannot clobber each other's
	// staging file and rename a half-merged result into place.
	//
	// Create with the restrictive mode directly rather than chmod-ing after, so
	// the credential is never briefly readable by other users.
	f, err := os.CreateTemp(dir, ".npmrc.nxrm.*.tmp")
	if err != nil {
		return existed, fmt.Errorf("cannot write in %s: %w", dir, err)
	}
	tmp := f.Name()
	if err := f.Chmod(FileMode); err != nil {
		f.Close()
		os.Remove(tmp)
		return existed, fmt.Errorf("cannot set permissions on %s: %w", tmp, err)
	}
	if _, err := f.WriteString(merged); err != nil {
		f.Close()
		os.Remove(tmp)
		return existed, fmt.Errorf("cannot write %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return existed, fmt.Errorf("cannot close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return existed, fmt.Errorf("cannot install %s: %w", path, err)
	}

	// A pre-existing file keeps its own mode through the rename, so tighten it:
	// the file now holds a credential even if it did not before.
	if existed {
		if err := os.Chmod(path, FileMode); err != nil {
			return existed, fmt.Errorf("cannot restrict permissions on %s: %w", path, err)
		}
	}
	return existed, nil
}
