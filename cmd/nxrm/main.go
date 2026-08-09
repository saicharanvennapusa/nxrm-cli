// Command nxrm is a developer-facing CLI for Sonatype Nexus Repository.
//
// This build implements "nxrm login": a browser-assisted sign-in that leaves a
// short-lived user token on disk, so no password is ever pasted into a config
// file. Other commands from the design (doctor, audit, setup) are stubbed with
// an explicit "not implemented" rather than hidden, so the intended shape of the
// tool is visible.
package main

import (
	"fmt"
	"os"
)

// version is overridden at build time with -ldflags "-X main.version=…".
var version = "0.1.0-dev"

const rootUsage = `nxrm — the developer's front door to Sonatype Nexus Repository

Usage:
  nxrm <command> [flags]

Commands:
  login       Sign in through your browser; store a token, not a password
  logout      Delete the stored credential
  setup npm   Write .npmrc for a Nexus npm registry
  version     Print the version
  help        Show this help

Planned (not implemented in this build):
  doctor      Explain why a deploy or download was blocked
  audit       Check dependencies against policy before you commit
  setup maven Write ~/.m2/settings.xml

Run "nxrm <command> --help" for details on a command.
`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Print(rootUsage)
		return 0
	}

	switch args[0] {
	case "login":
		return runLogin(args[1:])

	case "logout":
		return runLogoutCmd(args[1:])

	case "version", "--version", "-v":
		fmt.Printf("nxrm %s\n", version)
		return 0

	case "help", "--help", "-h":
		fmt.Print(rootUsage)
		return 0

	case "setup":
		return runSetup(args[1:])

	case "doctor", "audit":
		fmt.Fprintf(os.Stderr, "nxrm %s is not implemented in this build.\n\n", args[0])
		fmt.Fprintf(os.Stderr, "  This build demonstrates 'nxrm login' end to end.\n")
		return 2

	default:
		fmt.Fprintf(os.Stderr, "nxrm: unknown command %q\n\n", args[0])
		fmt.Fprint(os.Stderr, rootUsage)
		return 2
	}
}
