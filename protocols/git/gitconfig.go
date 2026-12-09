package git

import (
	"context"
	nethttp "net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/liamg/grabber/internal/childenv"
)

// headerAuth sends the header from git's http.<url>.extraheader, the way
// actions/checkout and other CI systems pass a token to git.
type headerAuth struct {
	host  string
	name  string
	value string
}

// insteadOfRule is one url.<base>.insteadOf entry: prefix is replaced by base.
type insteadOfRule struct {
	base   string
	prefix string
}

// repoEnv names the variables that point git at a repository. gitConfig removes
// them, so the config of a checkout in the environment is not read.
var repoEnv = []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_CONFIG"}

// insteadOfRules reads git's insteadOf rules once per process, so a scan with
// many remotes runs git once. A config change needs a new process.
var insteadOfRules = sync.OnceValue(loadInsteadOfRules)

// Authorizer sets the header only on requests to the repository's own host.
// The header is always Authorization, which Go drops on a cross-host redirect.
func (a *headerAuth) Authorizer(r *nethttp.Request) error {
	if r.URL.Host == a.host {
		r.Header.Set(a.name, a.value)
	}
	return nil
}

// gitConfig runs "git config" with args and returns its output. ok is false
// when git is not installed or the lookup finds nothing.
func gitConfig(ctx context.Context, args ...string) (string, bool) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return "", false
	}

	// An empty directory that git does not search above, so no repository's
	// local config (which actions/checkout writes its token into) is read.
	dir, err := os.MkdirTemp("", "grabber-gitconfig-")
	if err != nil {
		return "", false
	}
	defer func() { _ = os.RemoveAll(dir) }()

	env := slices.DeleteFunc(childenv.NonInteractive(), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(repoEnv, name)
	})

	cmd := exec.CommandContext(ctx, gitBin, append([]string{"config"}, args...)...)
	env = append(env, "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))
	cmd.Env = env
	cmd.Dir = dir

	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	return string(out), true
}

// extraHeaderAuth returns the http.<url>.extraheader git configures for
// repoURL on host, or nil. git can report only the last value for a URL, so
// only that one header is sent.
func extraHeaderAuth(ctx context.Context, repoURL, host string) *headerAuth {
	out, ok := gitConfig(ctx, "--get-urlmatch", "http.extraheader", repoURL)
	if !ok {
		return nil
	}
	// An unscoped http.extraheader matches every URL, so it would go to any
	// host a caller names.
	if unscoped, ok := gitConfig(ctx, "--get", "http.extraheader"); ok && unscoped == out {
		return nil
	}
	header := strings.TrimSpace(out)
	// A value with a newline is two headers, which net/http refuses as one.
	if strings.ContainsAny(header, "\r\n") {
		return nil
	}
	name, value, found := strings.Cut(header, ":")
	name = strings.TrimSpace(name)
	if !found || !strings.EqualFold(name, "Authorization") {
		return nil
	}
	return &headerAuth{host: host, name: name, value: strings.TrimSpace(value)}
}

// rewriteInsteadOf applies git's url.<base>.insteadOf rules to rawURL: the
// longest matching prefix is replaced with its base, as git does.
func rewriteInsteadOf(rawURL string) string {
	var best insteadOfRule
	for _, r := range insteadOfRules() {
		if len(r.prefix) > len(best.prefix) && strings.HasPrefix(rawURL, r.prefix) {
			best = r
		}
	}
	if best.prefix == "" {
		return rawURL
	}
	return best.base + strings.TrimPrefix(rawURL, best.prefix)
}

func loadInsteadOfRules() []insteadOfRule {
	out, ok := gitConfig(context.Background(), "-z", "--get-regexp", `^url\..*\.insteadof$`)
	if !ok {
		return nil
	}
	var rules []insteadOfRule
	for entry := range strings.SplitSeq(out, "\x00") {
		key, value, found := strings.Cut(entry, "\n")
		if !found {
			continue
		}
		base := strings.TrimSuffix(strings.TrimPrefix(key, "url."), ".insteadof")
		rules = append(rules, insteadOfRule{base: base, prefix: value})
	}
	return rules
}
