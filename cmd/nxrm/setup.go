package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/saicharanvennapusa/nxrm-cli/internal/config"
	"github.com/saicharanvennapusa/nxrm-cli/internal/nexus"
	"github.com/saicharanvennapusa/nxrm-cli/internal/npmrc"
	"github.com/saicharanvennapusa/nxrm-cli/internal/ui"
)

const setupUsage = `Write client configuration using your stored credential.

Usage:
  nxrm setup <tool> [flags]

Tools:
  npm         Write .npmrc for a Nexus npm registry

Run "nxrm setup npm --help" for details.
`

const setupNpmUsage = `Configure npm to use a Nexus registry.

By default this splits the configuration the way it is meant to be shared:

  ./.npmrc    registry URL only  — safe to commit, so the whole team inherits it
  ~/.npmrc    your credential    — private, never committed

Existing settings in both files are preserved.

Usage:
  nxrm setup npm [flags]

Flags:
  --repo <name>   npm repository to use (prompted if omitted)
  --dir <path>    Directory holding the project .npmrc (default: current directory)
  --user-only     Write only the credential to ~/.npmrc; leave the project alone
  --project-only  Write only the registry line to ./.npmrc; no credential anywhere
  --all-in-project
                  Write registry AND credential into ./.npmrc. Convenient for a
                  throwaway directory, but it puts a token in a git working tree.
  --ci <VAR>      Write a committable credential line that reads ${VAR} at build
                  time instead of embedding the secret. Implies --project-only
                  placement for the auth line.
  --print         Show what would be written, change nothing
  --yes           Do not prompt; requires --repo

Examples:
  nxrm setup npm
  nxrm setup npm --repo npm-group
  nxrm setup npm --user-only
  nxrm setup npm --repo npm-group --ci NPM_AUTH
  nxrm setup npm --repo npm-group --print
`

func runSetup(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, setupUsage)
		return 2
	}

	switch args[0] {
	case "npm":
		return runSetupNpm(args[1:])

	case "help", "--help", "-h":
		fmt.Print(setupUsage)
		return 0

	case "maven", "docker", "pypi", "nuget":
		fmt.Fprintf(os.Stderr, "nxrm setup %s is not implemented in this build.\n\n", args[0])
		fmt.Fprintf(os.Stderr, "  This build implements 'nxrm setup npm'.\n")
		return 2

	default:
		fmt.Fprintf(os.Stderr, "nxrm setup: unknown tool %q\n\n", args[0])
		fmt.Fprint(os.Stderr, setupUsage)
		return 2
	}
}

func runSetupNpm(args []string) int {
	fs := flag.NewFlagSet("setup npm", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stderr, setupNpmUsage) }

	var (
		repoFlag     = fs.String("repo", "", "npm repository to configure")
		dirFlag      = fs.String("dir", "", "directory holding the project .npmrc")
		userOnly     = fs.Bool("user-only", false, "write only the credential to ~/.npmrc")
		projectOnly  = fs.Bool("project-only", false, "write only the registry line to ./.npmrc")
		allInProject = fs.Bool("all-in-project", false, "write registry and credential into ./.npmrc")
		ciVar        = fs.String("ci", "", "use ${VAR} for the credential instead of the secret")
		printOnly    = fs.Bool("print", false, "show what would be written and exit")
		assumeYes    = fs.Bool("yes", false, "do not prompt")
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "nxrm setup npm: unexpected argument %q\n\n", fs.Arg(0))
		fmt.Fprint(os.Stderr, setupNpmUsage)
		return 2
	}

	// Reject contradictory placement up front rather than silently letting one
	// flag win: a user who passes both has a wrong belief about what will happen,
	// and with credentials the wrong belief is the dangerous part.
	if n := countTrue(*userOnly, *projectOnly, *allInProject); n > 1 {
		fmt.Fprint(os.Stderr, "nxrm setup npm: --user-only, --project-only and --all-in-project are mutually exclusive\n\n")
		fmt.Fprint(os.Stderr, setupNpmUsage)
		return 2
	}
	if *ciVar != "" && (*userOnly || *allInProject) {
		fmt.Fprint(os.Stderr, "nxrm setup npm: --ci writes a committable project file, so it cannot be combined with --user-only or --all-in-project\n\n")
		return 2
	}
	if *ciVar != "" && !validEnvVarName(*ciVar) {
		fmt.Fprintf(os.Stderr, "nxrm setup npm: %q is not a usable environment variable name\n", *ciVar)
		return 2
	}

	cfg, err := config.Load()
	if err != nil {
		if errors.Is(err, config.ErrNotLoggedIn) {
			ui.Error(errors.New("not signed in"), "run nxrm login first")
			return 1
		}
		ui.Error(err, "")
		return 1
	}

	user, pass, ok := config.TokenParts(cfg.Token)
	if !ok {
		// A token that will not split cannot be turned into npm credentials, and
		// writing half of one would produce a confusing 401 later.
		ui.Error(fmt.Errorf("stored credential is not in nameCode:passCode form"),
			"run nxrm logout && nxrm login to get a fresh token")
		return 1
	}

	dir := *dirFlag
	if dir == "" {
		cwd, err := os.Getwd()
		if err != nil {
			ui.Error(fmt.Errorf("cannot determine current directory: %w", err), "pass --dir explicitly")
			return 1
		}
		dir = cwd
	}

	repo, code := resolveNpmRepo(cfg, user, pass, *repoFlag, *assumeYes)
	if code != 0 {
		return code
	}

	client := nexus.NewClient(cfg.URL)
	registry := client.RegistryURL(repo)
	projectPath := filepath.Join(dir, ".npmrc")

	// Build the plan first, so --print and the real write cannot disagree about
	// what would happen.
	var plan []fileWrite

	wantProject := !*userOnly
	wantCredential := !*projectOnly || *ciVar != ""

	if wantProject {
		entries := npmrc.RegistryEntries(registry)
		if *allInProject {
			entries = append(entries, npmrc.CredentialEntries(registry, user, pass)...)
		} else if *ciVar != "" {
			entries = append(entries, npmrc.EnvCredentialEntries(registry, *ciVar)...)
		}
		plan = append(plan, fileWrite{
			path:    projectPath,
			entries: entries,
			label:   "project",
			secret:  *allInProject,
		})
	}

	if wantCredential && !*allInProject && *ciVar == "" {
		userPath, err := npmrc.UserPath()
		if err != nil {
			ui.Error(err, "set NPM_CONFIG_USERCONFIG to the .npmrc you want to use")
			return 1
		}
		plan = append(plan, fileWrite{
			path:    userPath,
			entries: npmrc.CredentialEntries(registry, user, pass),
			label:   "user",
			secret:  true,
		})
	}

	if len(plan) == 0 {
		ui.Error(errors.New("nothing to write"), "drop --project-only, or add --ci <VAR>")
		return 1
	}

	if *printOnly {
		for _, w := range plan {
			ui.Info("Would write %s  (%s)", w.path, w.label)
			for _, e := range w.entries {
				fmt.Printf("    %s=%s\n", e.Key, redactEntry(e))
			}
			fmt.Println()
		}
		ui.Info("%s", ui.Dim("  Nothing was changed. Re-run without --print to apply."))
		return 0
	}

	fmt.Println()
	for _, w := range plan {
		existed, err := npmrc.Write(w.path, w.entries)
		if err != nil {
			ui.Error(err, "check permissions on "+filepath.Dir(w.path))
			return 1
		}
		verb := "Created"
		if existed {
			verb = "Updated"
		}
		ui.Success("%s %s", verb, w.path)
	}

	ui.Success("Registry  %s", registry)
	ui.Success("Repository %s (%s)", ui.Bold(repo.Name), repo.Type)
	if *ciVar != "" {
		ui.Success("Credential ${%s} (read from the environment at build time)", *ciVar)
	} else if !*projectOnly {
		ui.Success("Credential %s", ui.Redact(cfg.Token))
	}

	reportPlacement(plan, dir, projectPath, *ciVar, registry, user, pass)
	return 0
}

// fileWrite is one planned file change. secret records whether the entries
// contain a real credential, which decides whether a gitignore warning is
// warranted: a registry-only project file is meant to be committed.
type fileWrite struct {
	path    string
	entries []npmrc.Entry
	label   string
	secret  bool
}

func countTrue(flags ...bool) int {
	n := 0
	for _, f := range flags {
		if f {
			n++
		}
	}
	return n
}

// validEnvVarName guards against a --ci value that npm would not expand, which
// would otherwise send the literal "${...}" text as a credential and fail as an
// opaque 400 from Nexus.
func validEnvVarName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r == '_':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// reportPlacement explains what was written where, and what the user must still
// do. The advice differs per mode, and getting it wrong is how credentials leak.
func reportPlacement(plan []fileWrite, dir, projectPath, ciVar, registry, user, pass string) {
	// Derive what happened from the plan itself rather than from the flags, so the
	// advice cannot drift from the files actually written.
	var secretInProject, wroteProject, wroteUser bool
	var userPath string
	for _, w := range plan {
		switch w.label {
		case "project":
			wroteProject = true
			if w.secret {
				secretInProject = true
			}
		case "user":
			wroteUser = true
			userPath = w.path
		}
	}

	fmt.Println()
	switch {
	case secretInProject:
		// Only warn when the project file actually holds a token. Warning about a
		// registry-only file would be noise, and noisy warnings get ignored.
		ui.Failure("%s contains a credential, because you asked for --all-in-project.", projectPath)
		ui.Info("%s", ui.Dim("  → prefer the default split (credential in ~/.npmrc) for a real project."))
		warnIfCommittable(dir, projectPath)

	case ciVar != "":
		ui.Info("%s", ui.Dim("  This project .npmrc holds no secret, so it is safe to commit."))
		ui.Info("%s", ui.Dim(fmt.Sprintf("  Set %s in your CI secrets to the value below (base64 of the token, not the raw token):", ciVar)))
		fmt.Println()
		fmt.Printf("    %s=%s\n", ciVar, npmrc.AuthValue(user, pass))
		fmt.Println()
		ui.Info("%s", ui.Dim("  Treat that value as a password: set it as a masked variable, do not commit it."))
		// An unset variable does not fail loudly: npm sends the literal text
		// "Basic ${VAR}", Nexus answers 400 Malformed Authorization header, and npm
		// prints the HTML error body as if it were data and exits 0. A green build
		// that never authenticated is worse than a red one, so say so here.
		ui.Info("%s", ui.Dim(fmt.Sprintf("  If %s is unset at build time, npm sends the literal ${%s}: Nexus replies", ciVar, ciVar)))
		ui.Info("%s", ui.Dim("  400 Malformed Authorization header and npm may still exit 0. Fail the job early with:"))
		fmt.Println()
		fmt.Printf("    test -n \"$%s\" || { echo \"%s is not set\"; exit 1; }\n", ciVar, ciVar)

	case !wroteProject && wroteUser:
		// --user-only: no project file was written, so it must not be described.
		ui.Info("%s", ui.Dim(fmt.Sprintf("  The credential is in %s. No project file was written,", userPath)))
		ui.Info("%s", ui.Dim("  so npm still resolves from its default registry here. To point this project"))
		ui.Info("%s", ui.Dim("  at Nexus, add the registry line too:"))
		fmt.Println()
		fmt.Printf("    npm config set registry %s\n", registry)
		fmt.Println()
		ui.Info("%s", ui.Dim("  or re-run without --user-only to write ./.npmrc as well."))

	case wroteProject && !wroteUser:
		// --project-only: no credential exists anywhere, so claiming one is in
		// ~/.npmrc would send the user off to debug the wrong thing.
		ui.Info("%s", ui.Dim("  This project .npmrc holds the registry only and is safe to commit."))
		ui.Info("%s", ui.Dim("  No credential was written anywhere, so authenticated reads and npm publish"))
		ui.Info("%s", ui.Dim("  will fail with 401 until one exists. Add yours with:"))
		fmt.Println()
		fmt.Printf("    nxrm setup npm --repo %s --user-only\n", repoNameFromRegistry(registry))

	default:
		ui.Info("%s", ui.Dim(fmt.Sprintf("  The credential is in %s, so the project .npmrc holds no secret", userPath)))
		ui.Info("%s", ui.Dim("  and is safe to commit — your team then inherits the registry automatically."))
	}

	fmt.Println()
	// npm ping only proves the registry answers: on a repository that allows
	// anonymous reads it returns PONG with no credential at all. whoami is the
	// check that actually exercises the token.
	ui.Info("%s", ui.Dim("  Verify with:  npm whoami        (npm ping succeeds even unauthenticated)"))
	// npm prints "Unknown project config always-auth" on every command in this
	// project. Naming it here stops that warning from looking like a fault in the
	// file we just wrote; the key is deliberate, for yarn 1.x.
	ui.Info("%s", ui.Dim("  npm may warn that \"always-auth\" is unknown — that key is for yarn 1.x and is safe to ignore."))
	fmt.Println()
}

// repoNameFromRegistry recovers the repository name from a registry URL so the
// suggested follow-up command can name it. Returns "<repo>" if the URL does not
// have the expected /repository/<name>/ shape.
func repoNameFromRegistry(registry string) string {
	const marker = "/repository/"
	i := strings.Index(registry, marker)
	if i < 0 {
		return "<repo>"
	}
	name := strings.Trim(registry[i+len(marker):], "/")
	if name == "" || strings.Contains(name, "/") {
		return "<repo>"
	}
	return name
}

// resolveNpmRepo determines which repository to configure, by flag or by asking.
func resolveNpmRepo(
	cfg *config.Config,
	user, pass, wanted string,
	assumeYes bool,
) (nexus.Repository, int) {
	client := nexus.NewClient(cfg.URL)
	ctx := context.Background()

	repos, err := client.Repositories(ctx, user, pass)
	if err != nil {
		// Losing the listing is recoverable: with an explicit --repo we can
		// proceed on the conventional URL, and without one we must ask.
		if wanted != "" {
			if !errors.Is(err, nexus.ErrForbidden) {
				ui.Info("%s", ui.Dim(fmt.Sprintf("  Could not list repositories (%v); using --repo as given.", err)))
			}
			return nexus.Repository{Name: wanted, Format: "npm", Type: "unknown", Online: true}, 0
		}
		if errors.Is(err, nexus.ErrForbidden) {
			ui.Error(errors.New("your account may not list repositories"),
				"ask which npm repository to use, then: nxrm setup npm --repo <name>")
			return nexus.Repository{}, 1
		}
		ui.Error(err, reachabilityHint(cfg.URL, err))
		return nexus.Repository{}, 1
	}

	npmRepos := nexus.FilterFormat(repos, "npm")

	if wanted != "" {
		if repo, found := nexus.Find(npmRepos, wanted); found {
			return repo, 0
		}
		// Distinguish "wrong format" from "does not exist": the two need
		// different corrections, and a bare "not found" sends people hunting.
		if repo, found := nexus.Find(repos, wanted); found {
			ui.Error(fmt.Errorf("%q is a %s repository, not npm", wanted, repo.Format),
				"pick an npm repository: nxrm setup npm")
			return nexus.Repository{}, 1
		}
		ui.Error(fmt.Errorf("no repository named %q on %s", wanted, cfg.URL),
			"list the npm repositories with: nxrm setup npm")
		return nexus.Repository{}, 1
	}

	switch len(npmRepos) {
	case 0:
		ui.Error(fmt.Errorf("no online npm repositories visible on %s", cfg.URL),
			"ask an admin to create an npm repository, or grant your account browse permission on one")
		return nexus.Repository{}, 1

	case 1:
		// Nothing to choose between, so do not make the user answer a question
		// with one possible answer.
		ui.Info("Using the only npm repository: %s", ui.Bold(npmRepos[0].Name))
		return npmRepos[0], 0
	}

	if assumeYes {
		ui.Error(fmt.Errorf("%d npm repositories available, so --yes needs --repo", len(npmRepos)),
			"name one: nxrm setup npm --repo "+npmRepos[0].Name)
		return nexus.Repository{}, 1
	}

	return promptForRepo(cfg.URL, npmRepos)
}

// promptForRepo asks the user to choose from the visible npm repositories.
func promptForRepo(baseURL string, repos []nexus.Repository) (nexus.Repository, int) {
	fmt.Println()
	ui.Info("npm repositories on %s:", baseURL)
	width := 0
	for _, r := range repos {
		if len(r.Name) > width {
			width = len(r.Name)
		}
	}
	for i, r := range repos {
		fmt.Printf("    %d) %-*s  (%s)\n", i+1, width, r.Name, r.Type)
	}
	fmt.Println()

	answer, err := ui.Prompt(fmt.Sprintf("  Which repository? [1-%d, default 1]:", len(repos)))
	if err != nil {
		// A closed stdin (a pipe, a CI job) cannot answer, so say what to do
		// instead of failing on an empty read.
		ui.Error(fmt.Errorf("cannot read input: %w", err),
			"name the repository instead: nxrm setup npm --repo "+repos[0].Name)
		return nexus.Repository{}, 1
	}
	answer = strings.TrimSpace(answer)
	if answer == "" {
		return repos[0], 0
	}

	// Accept a name as well as a number: typing what you see is a reasonable
	// thing to do when the list shows names.
	if repo, found := nexus.Find(repos, answer); found {
		return repo, 0
	}

	n, err := strconv.Atoi(answer)
	if err != nil || n < 1 || n > len(repos) {
		ui.Error(fmt.Errorf("%q is not one of the choices", answer),
			fmt.Sprintf("enter a number from 1 to %d, or the repository name", len(repos)))
		return nexus.Repository{}, 1
	}
	return repos[n-1], 0
}

// warnIfCommittable checks that the .npmrc holding a credential will not be
// committed by accident.
//
// This matters because the file is written into the working directory of a
// project that is usually a git repository. A leaked user token is a real
// credential, so silence here would be the wrong default.
func warnIfCommittable(dir, path string) {
	if !insideGitRepo(dir) {
		return
	}
	if gitIgnores(dir, ".npmrc") {
		return
	}
	fmt.Println()
	ui.Failure("%s is not gitignored and now contains a credential.", path)
	ui.Info("%s", ui.Dim("  → add it before committing:  echo .npmrc >> .gitignore"))
}

func insideGitRepo(dir string) bool {
	for d := dir; ; {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(d)
		if parent == d {
			return false
		}
		d = parent
	}
}

// gitIgnores reports whether any .gitignore from dir upwards lists the name.
//
// This is a deliberately simple check rather than a full gitignore
// implementation: it is used only to decide whether to print a warning, and the
// cost of a false warning is far lower than the cost of a missed credential.
func gitIgnores(dir, name string) bool {
	for d := dir; ; {
		if fileHasLine(filepath.Join(d, ".gitignore"), name) {
			return true
		}
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return false
		}
		parent := filepath.Dir(d)
		if parent == d {
			return false
		}
		d = parent
	}
}

func fileHasLine(path, want string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		line = strings.TrimPrefix(line, "/")
		if line == want || line == want+"/" {
			return true
		}
	}
	return false
}

// redactEntry masks the credential in --print output, so the plan can be shown
// or pasted into a ticket without leaking the token.
func redactEntry(e npmrc.Entry) string {
	if strings.HasSuffix(e.Key, ":_auth") {
		// A ${VAR} reference is not a secret and is the whole point of --ci, so
		// showing it is correct; only a literal credential needs masking.
		if strings.HasPrefix(e.Value, "${") {
			return e.Value
		}
		return "\"" + strings.Repeat("•", 16) + "\"  (base64 of your user token)"
	}
	return e.Value
}
