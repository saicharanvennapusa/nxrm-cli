package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/saicharanvennapusa/nxrm-cli/internal/config"
	"github.com/saicharanvennapusa/nxrm-cli/internal/nexus"
	"github.com/saicharanvennapusa/nxrm-cli/internal/ui"
)

const loginUsage = `Sign in to Nexus through your browser.

Usage:
  nxrm login [flags]

Flags:
  --url <url>     Nexus base URL (prompted if omitted, remembered afterwards)
  --no-browser    Print the URL instead of opening a browser
  --status        Show who you are currently signed in as, then exit
  --logout        Alias for "nxrm logout"
  --timeout <d>   How long to wait for browser approval (default 5m)

Examples:
  nxrm login
  nxrm login --url https://nexus.acme.com
  nxrm login --no-browser        # headless machines and SSH sessions
  nxrm login --status
`

func runLogin(args []string) int {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stderr, loginUsage) }

	var (
		urlFlag    = fs.String("url", "", "Nexus base URL")
		noBrowser  = fs.Bool("no-browser", false, "print the URL instead of opening a browser")
		status     = fs.Bool("status", false, "show current login status")
		logoutFlag = fs.Bool("logout", false, "delete the stored credential")
		timeout    = fs.Duration("timeout", nexus.DefaultPollTimeout, "how long to wait for approval")
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	switch {
	case *status:
		return runLoginStatus()
	case *logoutFlag:
		// Kept as an alias for "nxrm logout", which is the documented spelling.
		return logout(false)
	}

	// Resolve the base URL: the flag wins, then whatever a previous login
	// stored, then ask. This is why a developer types the URL exactly once.
	baseURL := *urlFlag
	if baseURL == "" {
		if existing, err := config.Load(); err == nil {
			baseURL = existing.URL
		}
	}
	if baseURL == "" {
		entered, err := ui.Prompt("Nexus URL:")
		if err != nil {
			ui.Error(fmt.Errorf("cannot read input: %w", err), "pass the URL directly: nxrm login --url https://nexus.example.com")
			return 1
		}
		baseURL = entered
	}

	normalized, err := config.NormalizeURL(baseURL)
	if err != nil {
		ui.Error(err, "give a URL like https://nexus.acme.com")
		return 1
	}

	client := nexus.NewClient(normalized)
	client.PollTimeout = *timeout

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fmt.Println()

	// Check reachability before opening a browser, so a typo in the URL is
	// reported as a typo rather than as a blank browser tab.
	if err := client.Ping(ctx); err != nil {
		ui.Error(err, reachabilityHint(normalized, err))
		return 1
	}

	sessionID, err := nexus.NewSessionID()
	if err != nil {
		ui.Error(err, "")
		return 1
	}

	if err := client.RequestSession(ctx, sessionID); err != nil {
		if errors.Is(err, nexus.ErrLoginUnsupported) {
			ui.Error(fmt.Errorf("%s does not support CLI login", normalized),
				"this needs a Nexus version with the CLI login endpoint; ask an admin which version is deployed")
			return 1
		}
		ui.Error(err, "")
		return 1
	}

	browserURL := client.BrowserURL(sessionID)
	code := nexus.UserCode(sessionID)

	ui.Info("Opening your browser to sign in…")
	ui.Info("Enter this code when prompted:  %s", ui.Code(code))
	fmt.Println()

	if *noBrowser {
		ui.Info("Open this URL to continue:")
		ui.Info("  %s", browserURL)
	} else if err := ui.OpenBrowser(browserURL); err != nil {
		ui.Info("%s", ui.Dim("Could not open a browser automatically. Open this URL:"))
		ui.Info("  %s", browserURL)
	}
	fmt.Println()
	ui.Info("%s", ui.Dim(fmt.Sprintf("Waiting for approval (up to %s)… press Ctrl-C to cancel", *timeout)))

	cred, err := client.WaitForToken(ctx, sessionID)
	if err != nil {
		if errors.Is(err, nexus.ErrLoginTimeout) {
			ui.Error(err, "run 'nxrm login' again — the code is single-use, so a fresh one is needed")
			return 1
		}
		ui.Error(err, "")
		return 1
	}

	cfg := &config.Config{
		URL:   normalized,
		User:  cred.User,
		Token: cred.Token,
	}
	if err := config.Save(cfg); err != nil {
		ui.Error(err, "check permissions on ~/.nxrm")
		return 1
	}

	path, _ := config.Path()

	fmt.Println()
	if cred.User != "" {
		ui.Success("Signed in as %s", ui.Bold(cred.User))
	} else {
		ui.Success("Signed in")
	}
	if cred.ExpiresIn > 0 {
		ui.Success("Token saved to %s  (expires in %s)", path, humanDuration(time.Duration(cred.ExpiresIn)*time.Second))
	} else {
		ui.Success("Token saved to %s", path)
	}
	fmt.Println()
	return 0
}

func runLoginStatus() int {
	cfg, err := config.Load()
	if err != nil {
		if errors.Is(err, config.ErrNotLoggedIn) {
			ui.Info("Not signed in.")
			ui.Info("")
			ui.Info("  → run %s", ui.Bold("nxrm login"))
			return 1
		}
		ui.Error(err, "")
		return 1
	}
	path, _ := config.Path()
	ui.Info("Signed in to %s", ui.Bold(cfg.URL))
	if cfg.User != "" {
		ui.Info("  user   %s", cfg.User)
	}
	ui.Info("  token  %s", ui.Redact(cfg.Token))
	ui.Info("  config %s", path)
	return 0
}

// reachabilityHint picks the next step that fits the failure.
//
// The generic "check the URL and the VPN" advice is right for a name that does
// not resolve, but actively misleading for a scheme mismatch: Go reports
// "server gave HTTP response to HTTPS client", which reads like a TLS problem
// and sends people to look at certificates or the VPN when the fix is one word
// in the URL they typed.
func reachabilityHint(url string, err error) string {
	msg := err.Error()

	switch {
	case strings.Contains(msg, "server gave HTTP response to HTTPS client"):
		// The host speaks HTTP, so name the exact URL to retry with.
		return fmt.Sprintf("this Nexus serves plain HTTP — try: nxrm login --url %s",
			strings.Replace(url, "https://", "http://", 1))

	case strings.Contains(msg, "http: server gave HTTPS response") ||
		strings.Contains(msg, "malformed HTTP response"):
		return fmt.Sprintf("this Nexus requires TLS — try: nxrm login --url %s",
			strings.Replace(url, "http://", "https://", 1))

	case strings.Contains(msg, "x509") || strings.Contains(msg, "certificate"):
		return "the TLS certificate was rejected — check that this is the right host, and that your machine trusts the internal CA"

	case strings.Contains(msg, "connection refused"):
		// Refused means DNS worked and nothing is listening, so the VPN is not
		// the issue — the server is down or on another port.
		return "nothing is listening there — check Nexus is running and that the port is right"

	case strings.Contains(msg, "no such host"):
		return "that hostname does not resolve — check the spelling, and the VPN if this Nexus is internal"

	default:
		return "check the URL and that you are on the VPN if this Nexus is internal"
	}
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
}
