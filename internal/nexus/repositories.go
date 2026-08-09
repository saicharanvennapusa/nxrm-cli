package nexus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

const repositoriesPath = "/service/rest/v1/repositories"

// ErrForbidden is returned when the server refuses to list repositories for the
// stored credential. Callers fall back to asking for a name rather than failing.
var ErrForbidden = errors.New("not permitted to list repositories")

// Repository is one entry from GET /service/rest/v1/repositories.
//
// The field set matches the server's RepositoryXO. URL is taken from the server
// rather than assembled from the repository name: the server knows its own
// base URL and any path prefix, so using its answer avoids guessing wrong behind
// a reverse proxy.
type Repository struct {
	Name   string `json:"name"`
	Format string `json:"format"`
	Type   string `json:"type"`
	URL    string `json:"url"`
	Online bool   `json:"online"`
}

// Repositories lists the repositories visible to the given credential.
//
// The server filters this list by browse permission, so an ordinary developer
// sees the repositories they may use rather than being refused outright.
func (c *Client) Repositories(ctx context.Context, user, pass string) ([]Repository, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+repositoriesPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s: %w", c.BaseURL, err)
	}
	defer drainAndClose(resp)

	switch resp.StatusCode {
	case http.StatusOK:
		var out []Repository
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return nil, fmt.Errorf("cannot read repository list: %w", err)
		}
		return out, nil

	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, ErrForbidden

	default:
		return nil, fmt.Errorf("cannot list repositories: server returned %s%s", resp.Status, snippet(resp))
	}
}

// FilterFormat returns the online repositories of one format, sorted so that
// groups come first.
//
// Groups lead because a group is almost always the right choice for a developer:
// it serves the hosted and proxy repositories behind one URL, which is what
// makes a single registry line sufficient.
func FilterFormat(repos []Repository, format string) []Repository {
	var out []Repository
	for _, r := range repos {
		if !strings.EqualFold(r.Format, format) {
			continue
		}
		// An offline repository would produce a registry that cannot serve
		// packages, so it is not offered.
		if !r.Online {
			continue
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := rank(out[i].Type), rank(out[j].Type)
		if ri != rj {
			return ri < rj
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func rank(repoType string) int {
	switch strings.ToLower(repoType) {
	case "group":
		return 0
	case "hosted":
		return 1
	default:
		return 2
	}
}

// Find returns the repository with the given name, if present.
func Find(repos []Repository, name string) (Repository, bool) {
	for _, r := range repos {
		if strings.EqualFold(r.Name, name) {
			return r, true
		}
	}
	return Repository{}, false
}

// RegistryURL returns the npm registry URL for a repository, preferring the
// URL the server reported and falling back to the conventional path.
func (c *Client) RegistryURL(r Repository) string {
	if r.URL != "" {
		return strings.TrimRight(r.URL, "/") + "/"
	}
	return c.BaseURL + "/repository/" + r.Name + "/"
}
