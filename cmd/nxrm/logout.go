package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/saicharanvennapusa/nxrm-cli/internal/config"
	"github.com/saicharanvennapusa/nxrm-cli/internal/ui"
)

const logoutUsage = `Delete the credential stored by "nxrm login".

Usage:
  nxrm logout [flags]

Flags:
  --quiet    Print nothing on success (for scripts)

This removes the local credential only. It does not revoke the token in Nexus:
a copy on another machine keeps working. To revoke it, reset your user token in
Nexus under your account settings.

Examples:
  nxrm logout
  nxrm logout --quiet
`

func runLogoutCmd(args []string) int {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stderr, logoutUsage) }

	quiet := fs.Bool("quiet", false, "print nothing on success")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	// Reject stray arguments rather than ignoring them: "nxrm logout --all" that
	// silently succeeds while doing something narrower would be misleading.
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "nxrm logout: unexpected argument %q\n\n", fs.Arg(0))
		fmt.Fprint(os.Stderr, logoutUsage)
		return 2
	}

	return logout(*quiet)
}

// logout deletes the stored credential.
//
// Exit status is 0 whether or not a credential was present. Logging out when
// already logged out is a satisfied request, not a failure — scripts that run
// "nxrm logout" during cleanup should not have to special-case it.
func logout(quiet bool) int {
	cfg, err := config.Load()
	switch {
	case err == nil:
		// Have a credential to delete.

	case errors.Is(err, config.ErrNotLoggedIn):
		if !quiet {
			ui.Info("Not signed in; nothing to do.")
		}
		return 0

	default:
		// The file exists but could not be read or parsed. Delete it anyway: the
		// user asked for the credential to be gone, and refusing to remove a
		// corrupt file would leave them stuck with no way forward but rm.
		if derr := config.Delete(); derr != nil {
			ui.Error(derr, "")
			return 1
		}
		if !quiet {
			ui.Success("Removed unreadable config file.")
		}
		return 0
	}

	if err := config.Delete(); err != nil {
		ui.Error(err, "check permissions on ~/.nxrm")
		return 1
	}

	if quiet {
		return 0
	}

	if cfg.User != "" {
		ui.Success("Signed out %s (%s).", ui.Bold(cfg.User), cfg.URL)
	} else {
		ui.Success("Signed out of %s.", cfg.URL)
	}

	// Deliberately explicit. Deleting a local file does not revoke anything
	// server-side, and letting a user believe otherwise would be a security
	// misstatement — the token stays valid for any other machine holding it.
	ui.Info("%s", ui.Dim("  This removed the local credential only. The token is still valid in"))
	ui.Info("%s", ui.Dim("  Nexus — reset your user token there to revoke it."))
	return 0
}
