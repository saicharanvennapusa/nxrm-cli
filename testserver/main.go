// Command testserver is a stand-in for Nexus that implements the CLI login
// protocol only.
//
// It exists for two reasons. First, it makes "nxrm login" demonstrable and
// testable without building and booting the Nexus monolith. Second, it pins the
// wire contract as running code: whatever the real Java endpoint does, it has to
// behave like this.
//
// It is a test fixture. It stores sessions in memory, mints fake tokens, and
// accepts any password. It must never be mistaken for a real auth server, which
// is why it prints a warning on startup and binds to localhost only.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

type session struct {
	id        string
	createdAt time.Time
	approved  bool
	user      string
	token     string
}

type store struct {
	mu       sync.Mutex
	sessions map[string]*session
}

func newStore() *store {
	return &store{sessions: make(map[string]*session)}
}

func (s *store) create(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[id] = &session{id: id, createdAt: time.Now()}
}

func (s *store) get(id string) (*session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	return sess, ok
}

func (s *store) approve(id, user string) (*session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return nil, false
	}
	sess.approved = true
	sess.user = user
	// Shaped like a real Nexus user token: nameCode:passCode. The point of
	// matching the shape is that it drops into settings.xml unchanged.
	sess.token = fmt.Sprintf("%s:%s", randomish(8), randomish(24))
	return sess, true
}

// consume returns the session and removes it, making the credential
// single-fetch. A token that can be collected twice is a token an attacker can
// collect after you.
func (s *store) consume(id string) (*session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok || !sess.approved {
		return sess, ok
	}
	delete(s.sessions, id)
	return sess, true
}

func randomish(n int) string {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	for i := range b {
		// Fixture only; not a source of real entropy.
		b[i] = alphabet[int(time.Now().UnixNano()+int64(i*7919))%len(alphabet)]
	}
	return string(b)
}

const verifyPage = `<!doctype html>
<html><head><meta charset="utf-8"><title>Sign in — Nexus (test server)</title>
<style>
 body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#f4f5f7;
      display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
 .card{background:#fff;padding:2.5rem 3rem;border-radius:8px;box-shadow:0 2px 12px rgba(0,0,0,.12);width:24rem}
 h1{font-size:1.25rem;margin:0 0 .25rem}
 .sub{color:#6b778c;font-size:.85rem;margin-bottom:1.5rem}
 .code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:1.5rem;font-weight:700;
       letter-spacing:.2em;background:#f4f5f7;padding:.5rem 1rem;border-radius:4px;display:inline-block;margin:.25rem 0 1.25rem}
 label{display:block;font-size:.8rem;color:#42526e;margin:.75rem 0 .25rem}
 input{width:100%;padding:.55rem .7rem;border:1px solid #dfe1e6;border-radius:4px;font-size:.95rem;box-sizing:border-box}
 button{margin-top:1.5rem;width:100%;padding:.65rem;background:#0052cc;color:#fff;border:0;
        border-radius:4px;font-size:.95rem;font-weight:600;cursor:pointer}
 button:hover{background:#0747a6}
 .warn{margin-top:1.25rem;font-size:.7rem;color:#bf2600;text-align:center}
 .ok{color:#006644;font-size:1rem;text-align:center;line-height:1.6}
</style></head><body><div class="card">
{{if .Done}}
  <div class="ok"><strong>✓ Approved</strong><br>Signed in as {{.User}}.<br>
  <span style="color:#6b778c;font-size:.85rem">You can close this tab and return to your terminal.</span></div>
{{else}}
  <h1>Authorize nxrm CLI</h1>
  <div class="sub">A command-line tool is requesting access to Nexus.</div>
  <div>Confirm this code matches your terminal:</div>
  <div class="code">{{.Code}}</div>
  <form method="POST">
    <input type="hidden" name="session" value="{{.Session}}">
    <label for="u">Username</label>
    <input id="u" name="username" value="admin" autocomplete="username">
    <label for="p">Password</label>
    <input id="p" name="password" type="password" value="admin123" autocomplete="current-password">
    <button type="submit">Sign in and authorize</button>
  </form>
  <div class="warn">TEST SERVER — accepts any password. Not a real Nexus.</div>
{{end}}
</div></body></html>`

func main() {
	addr := flag.String("addr", "127.0.0.1:8099", "listen address (localhost only by design)")
	autoApprove := flag.Bool("auto-approve", false, "approve sessions immediately, without a browser (for automated tests)")
	delay := flag.Duration("approve-delay", 0, "with -auto-approve, wait this long before approving (exercises the polling path)")
	flag.Parse()

	st := newStore()
	tmpl := template.Must(template.New("verify").Parse(verifyPage))

	mux := http.NewServeMux()

	// Stands in for Nexus's real status endpoint, used as a reachability probe.
	mux.HandleFunc("/service/rest/v1/status", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Step 1: the CLI registers a pending session. Unauthenticated by design.
	mux.HandleFunc("/service/rest/v1/cli-login/request", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var body struct{ Session string }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Session) == "" {
			http.Error(w, `{"error":"session required"}`, http.StatusBadRequest)
			return
		}
		st.create(body.Session)
		log.Printf("session registered: %s (code %s)", body.Session, userCode(body.Session))

		if *autoApprove {
			go func(id string) {
				time.Sleep(*delay)
				if _, ok := st.approve(id, "admin"); ok {
					log.Printf("session auto-approved: %s", id)
				}
			}(body.Session)
		}
		w.WriteHeader(http.StatusOK)
	})

	// Step 2: the browser page where a human approves the session.
	mux.HandleFunc("/service/rest/v1/cli-login/verify", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("session")
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			id = r.FormValue("session")
			user := r.FormValue("username")
			if user == "" {
				user = "admin"
			}
			sess, ok := st.approve(id, user)
			if !ok {
				http.Error(w, "unknown or expired session", http.StatusNotFound)
				return
			}
			log.Printf("session approved by browser: %s as %s", sess.id, sess.user)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_ = tmpl.Execute(w, map[string]any{"Done": true, "User": sess.user})
			return
		}

		if _, ok := st.get(id); !ok {
			http.Error(w, "unknown or expired session", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = tmpl.Execute(w, map[string]any{
			"Done":    false,
			"Session": id,
			"Code":    userCode(id),
		})
	})

	// Step 3: the CLI polls here. 400 until approved, then 200 with the token.
	mux.HandleFunc("/service/rest/v1/cli-login/token/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/service/rest/v1/cli-login/token/")
		sess, ok := st.get(id)
		if !ok {
			http.Error(w, `{"error":"unknown session"}`, http.StatusBadRequest)
			return
		}
		if !sess.approved {
			// Pending. The CLI treats 400 as "keep waiting".
			http.Error(w, `{"error":"authorization_pending"}`, http.StatusBadRequest)
			return
		}
		sess, _ = st.consume(id)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":     sess.token,
			"user":      sess.user,
			"expiresIn": 43200,
		})
		log.Printf("token issued for session %s", id)
	})

	log.Printf("┌─────────────────────────────────────────────────────────┐")
	log.Printf("│  TEST SERVER — fake Nexus, accepts any password.        │")
	log.Printf("│  For demonstrating and testing 'nxrm login' only.       │")
	log.Printf("└─────────────────────────────────────────────────────────┘")
	log.Printf("listening on http://%s", *addr)
	if *autoApprove {
		log.Printf("auto-approve is ON (delay %s) — no browser needed", *delay)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}

// userCode mirrors the CLI's derivation so the page shows the same 4 characters
// the terminal printed.
func userCode(sessionID string) string {
	clean := strings.ReplaceAll(sessionID, "-", "")
	if len(clean) < 4 {
		return strings.ToUpper(clean)
	}
	return strings.ToUpper(clean[len(clean)-4:])
}
