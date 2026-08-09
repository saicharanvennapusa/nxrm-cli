package nexus

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The JSON here is the server's RepositoryXO shape, so a field rename on the
// server side shows up as a decode failure in this test.
const repoListJSON = `[
  {"name":"maven-central","format":"maven2","type":"proxy","url":"http://x/repository/maven-central","online":true},
  {"name":"npm-proxy","format":"npm","type":"proxy","url":"http://x/repository/npm-proxy","online":true},
  {"name":"npm-group","format":"npm","type":"group","url":"http://x/repository/npm-group","online":true},
  {"name":"npm-hosted","format":"npm","type":"hosted","url":"http://x/repository/npm-hosted","online":true},
  {"name":"npm-offline","format":"npm","type":"hosted","url":"http://x/repository/npm-offline","online":false}
]`

func repoServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/service/rest/v1/repositories" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRepositoriesDecodesTheServerShape(t *testing.T) {
	srv := repoServer(t, http.StatusOK, repoListJSON)

	repos, err := NewClient(srv.URL).Repositories(context.Background(), "u", "p")
	if err != nil {
		t.Fatalf("Repositories: %v", err)
	}
	if len(repos) != 5 {
		t.Fatalf("got %d repositories, want 5", len(repos))
	}
	if repos[0].Name != "maven-central" || repos[0].Format != "maven2" {
		t.Errorf("first entry decoded wrong: %+v", repos[0])
	}
	if !repos[1].Online {
		t.Error("online flag decoded wrong")
	}
}

// The credential must actually be sent, or the list comes back filtered to
// whatever anonymous can see.
func TestRepositoriesSendsBasicAuth(t *testing.T) {
	var gotUser, gotPass string
	var gotOK bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, gotOK = r.BasicAuth()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
	}))
	defer srv.Close()

	if _, err := NewClient(srv.URL).Repositories(context.Background(), "tokenname", "tokenpass"); err != nil {
		t.Fatalf("Repositories: %v", err)
	}
	if !gotOK {
		t.Fatal("no Authorization header was sent")
	}
	if gotUser != "tokenname" || gotPass != "tokenpass" {
		t.Errorf("sent %q/%q, want tokenname/tokenpass", gotUser, gotPass)
	}
}

func TestRepositoriesReportsForbiddenDistinctly(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		srv := repoServer(t, status, `{"message":"nope"}`)
		_, err := NewClient(srv.URL).Repositories(context.Background(), "u", "p")
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("status %d: err = %v, want ErrForbidden", status, err)
		}
	}
}

// A 500 must not be mistaken for "no repositories": that would send the user
// hunting for a missing repository instead of a broken server.
func TestRepositoriesReportsServerErrors(t *testing.T) {
	srv := repoServer(t, http.StatusInternalServerError, "boom")
	_, err := NewClient(srv.URL).Repositories(context.Background(), "u", "p")
	if err == nil {
		t.Fatal("expected an error")
	}
	if errors.Is(err, ErrForbidden) {
		t.Errorf("500 must not be reported as forbidden: %v", err)
	}
}

func TestFilterFormatKeepsOnlyOnlineNpmAndPutsGroupsFirst(t *testing.T) {
	srv := repoServer(t, http.StatusOK, repoListJSON)
	repos, err := NewClient(srv.URL).Repositories(context.Background(), "u", "p")
	if err != nil {
		t.Fatal(err)
	}

	npm := FilterFormat(repos, "npm")

	var names []string
	for _, r := range npm {
		names = append(names, r.Name)
	}
	want := []string{"npm-group", "npm-hosted", "npm-proxy"}
	if len(names) != len(want) {
		t.Fatalf("got %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("got %v, want %v (groups first, then hosted, then proxy)", names, want)
		}
	}
}

func TestFilterFormatExcludesOfflineRepositories(t *testing.T) {
	repos := []Repository{{Name: "npm-offline", Format: "npm", Type: "hosted", Online: false}}
	if got := FilterFormat(repos, "npm"); len(got) != 0 {
		t.Errorf("offline repository was offered: %+v", got)
	}
}

func TestFindIsCaseInsensitive(t *testing.T) {
	repos := []Repository{{Name: "npm-group", Format: "npm", Online: true}}
	if _, ok := Find(repos, "NPM-Group"); !ok {
		t.Error("Find should match regardless of case")
	}
	if _, ok := Find(repos, "absent"); ok {
		t.Error("Find matched a repository that does not exist")
	}
}

// The server's own URL is authoritative: behind a reverse proxy with a path
// prefix, a URL assembled from the base would be wrong.
func TestRegistryURLPrefersTheServerReportedURL(t *testing.T) {
	c := NewClient("http://localhost:8081")
	got := c.RegistryURL(Repository{Name: "npm-group", URL: "https://acme.com/nexus/repository/npm-group"})
	if got != "https://acme.com/nexus/repository/npm-group/" {
		t.Errorf("got %q, want the server URL with a trailing slash", got)
	}
}

func TestRegistryURLFallsBackToTheConventionalPath(t *testing.T) {
	c := NewClient("http://localhost:8081")
	got := c.RegistryURL(Repository{Name: "npm-group"})
	if got != "http://localhost:8081/repository/npm-group/" {
		t.Errorf("got %q, want the conventional path", got)
	}
}
