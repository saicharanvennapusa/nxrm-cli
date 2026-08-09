package nexus

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewSessionIDIsUniqueAndWellFormed(t *testing.T) {
	seen := make(map[string]bool)
	for range 100 {
		id, err := NewSessionID()
		if err != nil {
			t.Fatalf("NewSessionID: %v", err)
		}
		if len(id) != 36 {
			t.Fatalf("session id %q has length %d, want 36", id, len(id))
		}
		if seen[id] {
			t.Fatalf("duplicate session id %q", id)
		}
		seen[id] = true
	}
}

func TestUserCodeIsLastFourUppercased(t *testing.T) {
	cases := map[string]string{
		"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeef087": "F087",
		"1234":                                 "1234",
		"ab":                                   "AB",
	}
	for in, want := range cases {
		if got := UserCode(in); got != want {
			t.Errorf("UserCode(%q) = %q, want %q", in, got, want)
		}
	}
}

// The credential must only be fetched once the user has approved, and the CLI
// must keep waiting through 400s rather than giving up. This is the core of the
// flow, so it is tested against a server that answers pending twice first.
func TestWaitForTokenPollsThroughPending(t *testing.T) {
	var polls int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/cli-login/token/") {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		n := atomic.AddInt32(&polls, 1)
		if n < 3 {
			http.Error(w, `{"error":"authorization_pending"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"Ab3xK9pQ:7fH2mNqZ","user":"jsmith","expiresIn":43200}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	c.PollInterval = 5 * time.Millisecond
	c.PollTimeout = 2 * time.Second

	cred, err := c.WaitForToken(context.Background(), "test-session")
	if err != nil {
		t.Fatalf("WaitForToken: %v", err)
	}
	if cred.Token != "Ab3xK9pQ:7fH2mNqZ" {
		t.Errorf("token = %q", cred.Token)
	}
	if cred.User != "jsmith" {
		t.Errorf("user = %q", cred.User)
	}
	if got := atomic.LoadInt32(&polls); got != 3 {
		t.Errorf("polled %d times, want 3", got)
	}
}

func TestWaitForTokenTimesOutWhenNeverApproved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"authorization_pending"}`, http.StatusBadRequest)
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	c.PollInterval = 5 * time.Millisecond
	c.PollTimeout = 60 * time.Millisecond

	_, err := c.WaitForToken(context.Background(), "test-session")
	if !errors.Is(err, ErrLoginTimeout) {
		t.Fatalf("err = %v, want ErrLoginTimeout", err)
	}
}

// A 500 must abort rather than poll forever: hanging the CLI on a server fault
// is exactly the opaque failure this tool exists to eliminate.
func TestWaitForTokenAbortsOnServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	c.PollInterval = 5 * time.Millisecond
	c.PollTimeout = 2 * time.Second

	start := time.Now()
	_, err := c.WaitForToken(context.Background(), "s")
	if err == nil {
		t.Fatal("expected an error")
	}
	if errors.Is(err, ErrLoginTimeout) {
		t.Fatal("should fail fast on 500, not wait for the timeout")
	}
	if time.Since(start) > time.Second {
		t.Errorf("took %s; should have failed immediately", time.Since(start))
	}
}

func TestWaitForTokenRejectsEmptyToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"","user":"jsmith"}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	c.PollInterval = 5 * time.Millisecond
	c.PollTimeout = time.Second

	if _, err := c.WaitForToken(context.Background(), "s"); err == nil {
		t.Fatal("expected an error for an empty token")
	}
}

func TestWaitForTokenReportsExpiredSession(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusGone)
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	c.PollInterval = 5 * time.Millisecond
	c.PollTimeout = time.Second

	_, err := c.WaitForToken(context.Background(), "s")
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("err = %v, want an expiry message", err)
	}
}

func TestWaitForTokenHonoursContextCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `pending`, http.StatusBadRequest)
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	c.PollInterval = 5 * time.Millisecond
	c.PollTimeout = time.Minute

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	if _, err := c.WaitForToken(ctx, "s"); err == nil {
		t.Fatal("expected cancellation error")
	}
	if time.Since(start) > 2*time.Second {
		t.Error("cancellation did not take effect promptly")
	}
}

func TestRequestSessionSendsSessionAndDetectsUnsupported(t *testing.T) {
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
		buf := make([]byte, 256)
		n, _ := r.Body.Read(buf)
		gotBody = string(buf[:n])
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	if err := c.RequestSession(context.Background(), "abc-123"); err != nil {
		t.Fatalf("RequestSession: %v", err)
	}
	if !strings.Contains(gotBody, `"session":"abc-123"`) {
		t.Errorf("body = %q, want it to carry the session id", gotBody)
	}

	// An older server without the endpoint must produce a specific, actionable
	// error rather than a bare 404.
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer old.Close()

	if err := NewClient(old.URL).RequestSession(context.Background(), "x"); !errors.Is(err, ErrLoginUnsupported) {
		t.Fatalf("err = %v, want ErrLoginUnsupported", err)
	}
}

func TestPingToleratesAuthErrorsButNotServerFailure(t *testing.T) {
	// 401 still proves a Nexus is there; login has not happened yet, so an
	// unauthenticated probe returning 401 must not be treated as unreachable.
	authRequired := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer authRequired.Close()
	if err := NewClient(authRequired.URL).Ping(context.Background()); err != nil {
		t.Errorf("Ping on 401 = %v, want nil", err)
	}

	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer broken.Close()
	if err := NewClient(broken.URL).Ping(context.Background()); err == nil {
		t.Error("Ping on 502 = nil, want an error")
	}

	if err := NewClient("http://127.0.0.1:1").Ping(context.Background()); err == nil {
		t.Error("Ping on a dead port = nil, want an error")
	}
}

func TestBrowserURLCarriesSession(t *testing.T) {
	c := NewClient("https://nexus.acme.com")
	got := c.BrowserURL("abc-123")
	if !strings.HasPrefix(got, "https://nexus.acme.com/service/rest/v1/cli-login/verify?") {
		t.Errorf("BrowserURL = %q", got)
	}
	if !strings.Contains(got, "session=abc-123") {
		t.Errorf("BrowserURL = %q, missing session", got)
	}
	if !strings.Contains(got, "client=nxrm-cli") {
		t.Errorf("BrowserURL = %q, missing client id", got)
	}
}
