// Package nexus implements the HTTP client for the Nexus CLI login protocol.
//
// The flow is a browser-assisted device login, in the same shape JFrog CLI uses
// against Artifactory:
//
//  1. The CLI invents a random session id (a UUID).
//  2. POST .../cli-login/request  {"session":"<uuid>"}   registers it, unauthenticated.
//  3. The CLI opens the browser at a URL carrying that session id. The user
//     authenticates there — normal Nexus login, SSO, MFA, whatever the server
//     is configured for — and approves the session.
//  4. GET .../cli-login/token/<uuid> is polled until it returns 200 with a
//     credential. 400 means "not approved yet, keep waiting".
//
// The CLI never sees the user's password. It cannot receive a callback either —
// a terminal process on a laptop has no public address — which is why step 4
// polls rather than listening.
package nexus

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Protocol paths, relative to the Nexus base URL.
const (
	loginRequestPath = "/service/rest/v1/cli-login/request"
	loginTokenPath   = "/service/rest/v1/cli-login/token/"
	loginVerifyPath  = "/service/rest/v1/cli-login/verify"
	statusPath       = "/service/rest/v1/status"
)

// Polling defaults. The interval is a deliberate trade-off: short enough that
// approval feels instant, long enough that a five-minute wait is ~100 requests
// rather than thousands.
const (
	DefaultPollInterval = 2 * time.Second
	DefaultPollTimeout  = 5 * time.Minute
)

// ErrLoginTimeout is returned when the user never approved the session.
var ErrLoginTimeout = errors.New("timed out waiting for browser approval")

// ErrLoginUnsupported is returned when the server has no CLI-login endpoint,
// which in practice means it predates this feature.
var ErrLoginUnsupported = errors.New("this Nexus server does not support CLI login")

// Client talks to one Nexus server.
type Client struct {
	BaseURL string
	HTTP    *http.Client

	// PollInterval and PollTimeout govern WaitForToken. Zero values mean the
	// defaults above.
	PollInterval time.Duration
	PollTimeout  time.Duration
}

// NewClient returns a Client for the given base URL, which must not have a
// trailing slash (see config.NormalizeURL).
func NewClient(baseURL string) *Client {
	return &Client{
		BaseURL: baseURL,
		HTTP: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// Credential is what the server hands back once a session is approved.
type Credential struct {
	// Token is the user token in "nameCode:passCode" form.
	Token string `json:"token"`

	// User is the authenticated username.
	User string `json:"user"`

	// ExpiresIn is an optional lifetime hint in seconds; 0 means unknown.
	ExpiresIn int64 `json:"expiresIn,omitempty"`
}

// NewSessionID returns a random session identifier.
//
// It uses crypto/rand rather than math/rand because this value is the only
// thing standing between an attacker and a token: anyone who can guess a
// pending session id could poll for someone else's credential.
func NewSessionID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("cannot generate session id: %w", err)
	}
	// Formatted as a UUID purely because it is a familiar shape in logs.
	s := hex.EncodeToString(b)
	return fmt.Sprintf("%s-%s-%s-%s-%s", s[0:8], s[8:12], s[12:16], s[16:20], s[20:32]), nil
}

// UserCode returns the short confirmation code shown to the user, derived from
// the session id.
//
// It exists so a user can tell "the browser page I am looking at belongs to the
// terminal I just typed in", which defends against being phished into approving
// somebody else's pending session. It is not a secret and grants nothing.
func UserCode(sessionID string) string {
	clean := strings.ReplaceAll(sessionID, "-", "")
	if len(clean) < 4 {
		return strings.ToUpper(clean)
	}
	return strings.ToUpper(clean[len(clean)-4:])
}

// Ping checks the server is reachable and speaks Nexus, before the browser is
// opened. Failing here produces a far clearer message than a browser opening on
// a URL that was never going to work.
func (c *Client) Ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+statusPath, nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach %s: %w", c.BaseURL, err)
	}
	defer drainAndClose(resp)

	// 200 is the happy path. Anything in 2xx/3xx/4xx still proves something
	// HTTP-speaking answered; only 5xx and transport errors mean "unusable".
	if resp.StatusCode >= 500 {
		return fmt.Errorf("%s returned %s", c.BaseURL, resp.Status)
	}
	return nil
}

// RequestSession registers a new pending login session. It is deliberately
// unauthenticated — the whole point is that the CLI has no credential yet.
func (c *Client) RequestSession(ctx context.Context, sessionID string) error {
	body, err := json.Marshal(map[string]string{"session": sessionID})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+loginRequestPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("cannot start login: %w", err)
	}
	defer drainAndClose(resp)

	switch {
	case resp.StatusCode == http.StatusOK, resp.StatusCode == http.StatusCreated:
		return nil
	case resp.StatusCode == http.StatusNotFound, resp.StatusCode == http.StatusMethodNotAllowed:
		return ErrLoginUnsupported
	default:
		return fmt.Errorf("cannot start login: server returned %s%s", resp.Status, snippet(resp))
	}
}

// BrowserURL is the URL the user must visit to approve the session.
func (c *Client) BrowserURL(sessionID string) string {
	q := url.Values{}
	q.Set("session", sessionID)
	q.Set("client", "nxrm-cli")
	return c.BaseURL + loginVerifyPath + "?" + q.Encode()
}

// WaitForToken polls until the session is approved, the context is cancelled, or
// PollTimeout elapses.
//
// The status contract mirrors JFrog's: 200 means approved and carries the
// credential, 400 means still pending, anything else is fatal. Treating only 400
// as "keep waiting" matters — polling forever through a 500 would hang the CLI
// on a server fault.
func (c *Client) WaitForToken(ctx context.Context, sessionID string) (*Credential, error) {
	interval := c.PollInterval
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	timeout := c.PollTimeout
	if timeout <= 0 {
		timeout = DefaultPollTimeout
	}

	// The caller's context and our own polling deadline are kept separate so the
	// two can be told apart. Merged into one context, an expired deadline
	// surfaces as "context deadline exceeded" from whichever HTTP call happened
	// to be in flight — an unactionable message where the user needs "run nxrm
	// login again".
	callerCtx := ctx
	pollCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	deadlineExceeded := func() bool {
		return callerCtx.Err() == nil && errors.Is(pollCtx.Err(), context.DeadlineExceeded)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		cred, pending, err := c.fetchToken(pollCtx, sessionID)
		if err != nil {
			if deadlineExceeded() {
				return nil, ErrLoginTimeout
			}
			return nil, err
		}
		if !pending {
			return cred, nil
		}

		select {
		case <-pollCtx.Done():
			if deadlineExceeded() {
				return nil, ErrLoginTimeout
			}
			return nil, callerCtx.Err()
		case <-ticker.C:
		}
	}
}

// fetchToken performs a single poll. pending is true when the user has not
// approved the session yet.
func (c *Client) fetchToken(ctx context.Context, sessionID string) (cred *Credential, pending bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+loginTokenPath+url.PathEscape(sessionID), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		// A transport error mid-poll is usually transient (laptop sleeping,
		// wifi flapping) and the deadline is the real backstop, so keep going.
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		return nil, true, nil
	}
	defer drainAndClose(resp)

	switch resp.StatusCode {
	case http.StatusOK:
		var out Credential
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return nil, false, fmt.Errorf("cannot read credential from server: %w", err)
		}
		if out.Token == "" {
			return nil, false, errors.New("server approved the login but returned an empty token")
		}
		return &out, false, nil

	case http.StatusBadRequest, http.StatusAccepted, http.StatusNotFound:
		// Not approved yet. 404 is included because a server may not
		// materialise the session resource until approval.
		return nil, true, nil

	case http.StatusGone:
		return nil, false, errors.New("login session expired before it was approved")

	default:
		return nil, false, fmt.Errorf("unexpected response while waiting for approval: %s%s", resp.Status, snippet(resp))
	}
}

// drainAndClose closes a response body, draining a little first so the
// connection can be reused rather than torn down.
func drainAndClose(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}

// snippet returns a short, safe fragment of a response body for error messages.
func snippet(resp *http.Response) string {
	if resp == nil || resp.Body == nil {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 512))
	if err != nil || len(bytes.TrimSpace(b)) == 0 {
		return ""
	}
	text := strings.Join(strings.Fields(string(b)), " ")
	if len(text) > 200 {
		text = text[:200] + "…"
	}
	return ": " + text
}
