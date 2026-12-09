package git

import (
	"context"
	"encoding/base64"
	nethttp "net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/liamg/grabber/settings"
	"github.com/liamg/grabber/ssrf"
)

// setGitConfigEnv passes key/value pairs to git through GIT_CONFIG_*, the way
// a CI job does. It also drops the cached insteadOf rules, before and after.
func setGitConfigEnv(t *testing.T, pairs ...string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not found")
	}
	resetInsteadOfRules := func() { insteadOfRules = sync.OnceValue(loadInsteadOfRules) }
	resetInsteadOfRules()
	t.Cleanup(resetInsteadOfRules)
	t.Setenv("GIT_CONFIG_COUNT", strconv.Itoa(len(pairs)/2))
	for i := 0; i < len(pairs); i += 2 {
		n := strconv.Itoa(i / 2)
		t.Setenv("GIT_CONFIG_KEY_"+n, pairs[i])
		t.Setenv("GIT_CONFIG_VALUE_"+n, pairs[i+1])
	}
}

func TestExtraHeaderAuth(t *testing.T) {
	tests := []struct {
		name    string
		config  []string
		repoURL string
		want    *headerAuth
	}{
		{
			name:    "header for the host",
			config:  []string{"http.https://github.com/.extraheader", "AUTHORIZATION: basic dG9rZW4="},
			repoURL: "https://github.com/org/repo.git",
			want:    &headerAuth{host: "github.com", name: "AUTHORIZATION", value: "basic dG9rZW4="},
		},
		{
			name: "last value wins",
			config: []string{
				"http.https://github.com/.extraheader", "Authorization: first",
				"http.https://github.com/.extraheader", "Authorization: second",
			},
			repoURL: "https://github.com/org/repo.git",
			want:    &headerAuth{host: "github.com", name: "Authorization", value: "second"},
		},
		{
			name:    "unscoped header",
			config:  []string{"http.extraheader", "AUTHORIZATION: basic dG9rZW4="},
			repoURL: "https://github.com/org/repo.git",
		},
		{
			name:    "header other than Authorization",
			config:  []string{"http.https://github.com/.extraheader", "PRIVATE-TOKEN: glpat"},
			repoURL: "https://github.com/org/repo.git",
		},
		{
			name:    "value with a newline",
			config:  []string{"http.https://github.com/.extraheader", "AUTHORIZATION: basic x\nX-Evil: y"},
			repoURL: "https://github.com/org/repo.git",
		},
		{
			name:    "header for another host",
			config:  []string{"http.https://github.com/.extraheader", "AUTHORIZATION: basic dG9rZW4="},
			repoURL: "https://gitlab.com/org/repo.git",
		},
		{
			name:    "empty value resets the header",
			config:  []string{"http.https://github.com/.extraheader", ""},
			repoURL: "https://github.com/org/repo.git",
		},
		{
			name:    "no header configured",
			repoURL: "https://github.com/org/repo.git",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setGitConfigEnv(t, tt.config...)

			got := extraHeaderAuth(context.Background(), tt.repoURL, "github.com")
			switch {
			case tt.want == nil && got != nil:
				t.Errorf("got %+v, want no header", *got)
			case tt.want != nil && (got == nil || *got != *tt.want):
				t.Errorf("got %+v, want %+v", got, *tt.want)
			}
		})
	}
}

// TestExtraHeaderAuth_IgnoresGitDir checks that a repository named by GIT_DIR,
// such as the checkout a CI hook runs in, does not supply the header.
func TestExtraHeaderAuth_IgnoresGitDir(t *testing.T) {
	setGitConfigEnv(t)
	repo := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q", repo},
		{"-C", repo, "config", "http.https://github.com/.extraheader", "AUTHORIZATION: basic local"},
	} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	t.Setenv("GIT_DIR", filepath.Join(repo, ".git"))

	if got := extraHeaderAuth(context.Background(), "https://github.com/org/repo.git", "github.com"); got != nil {
		t.Errorf("got %+v, want no header", *got)
	}
}

func TestHeaderAuth_OnlyRepoHost(t *testing.T) {
	auth := &headerAuth{host: "github.com", name: "Authorization", value: "basic x"}

	tests := []struct {
		url  string
		want string
	}{
		{url: "https://github.com/org/repo.git/info/refs", want: "basic x"},
		{url: "https://objects.example.com/pack", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			req, err := nethttp.NewRequest(nethttp.MethodGet, tt.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := auth.Authorizer(req); err != nil {
				t.Fatal(err)
			}
			if got := req.Header.Get("Authorization"); got != tt.want {
				t.Errorf("Authorization = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRewriteInsteadOf(t *testing.T) {
	tests := []struct {
		name   string
		config []string
		rawURL string
		want   string
	}{
		{
			name:   "no rules",
			rawURL: "https://github.com/org/repo.git",
			want:   "https://github.com/org/repo.git",
		},
		{
			name:   "rule rewrites the prefix",
			config: []string{"url.https://x-access-token:tok@github.com/.insteadOf", "https://github.com/"},
			rawURL: "https://github.com/org/repo.git",
			want:   "https://x-access-token:tok@github.com/org/repo.git",
		},
		{
			name: "longest prefix wins",
			config: []string{
				"url.https://a@github.com/.insteadOf", "https://github.com/",
				"url.https://b@github.com/org/.insteadOf", "https://github.com/org/",
			},
			rawURL: "https://github.com/org/repo.git",
			want:   "https://b@github.com/org/repo.git",
		},
		{
			name:   "ssh form rewritten to https",
			config: []string{"url.https://github.com/.insteadOf", "git@github.com:"},
			rawURL: "git@github.com:org/repo.git",
			want:   "https://github.com/org/repo.git",
		},
		{
			name:   "rule for another host",
			config: []string{"url.https://tok@gitlab.com/.insteadOf", "https://gitlab.com/"},
			rawURL: "https://github.com/org/repo.git",
			want:   "https://github.com/org/repo.git",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setGitConfigEnv(t, tt.config...)

			if got := rewriteInsteadOf(tt.rawURL); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// TestDownload_GitConfigAuth clones from a server that needs basic auth, with
// the credential given only through git config, as a CI job gives it.
func TestDownload_GitConfigAuth(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	const user, pass = "x-access-token", "secret"

	extraHeader := func(srvURL string) []string {
		header := "AUTHORIZATION: basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
		return []string{"http." + srvURL + "/.extraheader", header}
	}
	insteadOf := func(password string) func(srvURL string) []string {
		return func(srvURL string) []string {
			u, _ := url.Parse(srvURL)
			u.User = url.UserPassword(user, password)
			return []string{"url." + u.String() + "/.insteadOf", srvURL + "/"}
		}
	}

	tests := []struct {
		name string
		// config builds the git config for a server at srvURL.
		config           func(srvURL string) []string
		callerPass       string
		noSystemFallback bool
		wantErr          bool
	}{
		{name: "extraheader", config: extraHeader},
		{name: "insteadOf with the token in the URL", config: insteadOf(pass)},
		{name: "caller credential before a stale insteadOf token", config: insteadOf("stale"), callerPass: pass},
		{name: "extraheader ignored without the system fallback", config: extraHeader, noSystemFallback: true, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubCredentialFill(t, nil)
			srv, _ := newGitHTTPServerWithAuth(t, createBareRepo(t), user, pass)
			setGitConfigEnv(t, tt.config(srv.URL)...)

			s := settings.Settings{SSRFLevel: ssrf.None, NoSystemFallback: tt.noSystemFallback}
			if tt.callerPass != "" {
				u, _ := url.Parse(srv.URL)
				s.HTTPSCredentials = []settings.HTTPSCredential{{Host: u.Hostname(), Username: user, Password: tt.callerPass}}
			}
			dst := t.TempDir()
			d := &Downloader{repoURL: srv.URL + "/repo.git"}
			_, err := d.Download(context.Background(), dst, s)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected the clone to fail")
				}
				return
			}
			if err != nil {
				t.Fatalf("clone: %v", err)
			}
			assertFileContains(t, filepath.Join(dst, "file.txt"), "hello")
		})
	}
}
