// Package ui holds terminal output helpers and browser launching.
//
// Output style follows the pitch: quiet on success, specific on failure, and a
// concrete next step whenever something is wrong. Colour is used sparingly and
// disabled when stdout is not a terminal or NO_COLOR is set, so piped output
// stays clean.
package ui

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

var useColor = detectColor()

func detectColor() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

const (
	ansiReset = "\033[0m"
	ansiBold  = "\033[1m"
	ansiDim   = "\033[2m"
	ansiGreen = "\033[32m"
	ansiRed   = "\033[31m"
	ansiCyan  = "\033[36m"
)

func paint(code, s string) string {
	if !useColor {
		return s
	}
	return code + s + ansiReset
}

// Bold returns s emphasised.
func Bold(s string) string { return paint(ansiBold, s) }

// Dim returns s de-emphasised.
func Dim(s string) string { return paint(ansiDim, s) }

// Info prints a plain informational line.
func Info(format string, args ...any) {
	fmt.Fprintf(os.Stdout, format+"\n", args...)
}

// Success prints a line with a green check.
func Success(format string, args ...any) {
	fmt.Fprintf(os.Stdout, "  %s %s\n", paint(ansiGreen, "✓"), fmt.Sprintf(format, args...))
}

// Failure prints a line with a red cross to stderr.
func Failure(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "  %s %s\n", paint(ansiRed, "✗"), fmt.Sprintf(format, args...))
}

// Error prints an error and, when given, a suggested next step. Keeping the
// suggestion next to the error is the whole premise of this tool: an error
// without a next step is what sends people to file a ticket.
func Error(err error, nextStep string) {
	fmt.Fprintf(os.Stderr, "\n%s %v\n", paint(ansiRed, "Error:"), err)
	if nextStep != "" {
		fmt.Fprintf(os.Stderr, "\n  → %s\n", nextStep)
	}
	fmt.Fprintln(os.Stderr)
}

// Code renders the short confirmation code prominently, since the user has to
// read it off the terminal and recognise it in the browser.
func Code(code string) string {
	return paint(ansiBold+ansiCyan, code)
}

// OpenBrowser attempts to open rawURL in the user's default browser.
//
// Failure is not fatal: the caller prints the URL so the user can open it by
// hand. Headless machines, SSH sessions and locked-down desktops all land here,
// and none of them should break login.
func OpenBrowser(rawURL string) error {
	var cmd string
	var args []string

	switch runtime.GOOS {
	case "darwin":
		cmd = "open"
		args = []string{rawURL}
	case "windows":
		cmd = "rundll32"
		args = []string{"url.dll,FileProtocolHandler", rawURL}
	default:
		cmd = "xdg-open"
		args = []string{rawURL}
	}

	path, err := exec.LookPath(cmd)
	if err != nil {
		return fmt.Errorf("no browser launcher found (%s not on PATH)", cmd)
	}
	c := exec.Command(path, args...)
	// Detach stdio: some launchers otherwise write noise over our output.
	c.Stdout = nil
	c.Stderr = nil
	if err := c.Start(); err != nil {
		return fmt.Errorf("cannot launch %s: %w", cmd, err)
	}
	// Reap the child so it does not linger as a zombie for the CLI's lifetime.
	go func() { _ = c.Wait() }()
	return nil
}

// Prompt asks the user for a line of input, returning the trimmed value.
func Prompt(label string) (string, error) {
	fmt.Fprintf(os.Stdout, "%s ", label)
	var line string
	if _, err := fmt.Scanln(&line); err != nil {
		// Scanln errors on an empty line; treat that as an empty answer so the
		// caller can apply its own default rather than crashing.
		if strings.Contains(err.Error(), "unexpected newline") {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// Redact masks a credential for display, keeping just enough to recognise it.
func Redact(secret string) string {
	if secret == "" {
		return ""
	}
	// Show the token name (before the colon) but never the passcode: the name
	// identifies which credential this is, the passcode is the secret.
	if name, _, found := strings.Cut(secret, ":"); found {
		return name + ":" + strings.Repeat("•", 8)
	}
	if len(secret) <= 4 {
		return strings.Repeat("•", 8)
	}
	return secret[:4] + strings.Repeat("•", 8)
}
