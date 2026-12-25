package upgrade_test

// The stand-in harness on the device, and how the test talks to it.
//
// The harness and the test talk over loopback HTTP, never through files the
// test keeps. A device serving two projects keeps each payload to its own
// project (Task 20500, executor protocol v30): in the host sandbox a payload
// writes its project's tree, its home and a private temporary directory, reads
// its lease files, its harness and the system's directories, and nothing else.
// The rehearsal binds two projects to its device, and since v0.0.8 the
// release's members ask for that and its agent gives it. A harness that
// recorded its start and its results, and blocked on a FIFO, under the test's
// scratch tree reached none of them: on CI, where the agent runs unprivileged,
// Landlock refused every write, and as root the payload's private /tmp hid the
// tree. The rehearsal then timed out waiting for the harness on every push
// from the day v0.0.8 became the latest release (CI run 51192666062 on
// b1c2d57b). The sandbox leaves the network the host's (docs/security/model.md,
// "The host sandbox"), so a server on loopback is within reach however the
// payload is kept, and whatever the release's agent lays out on the device.
// The test's CA travels in the script for the same reason: the file the test
// wrote it to is out of a confined payload's reach.

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// rehearsalStub stands in for Claude Code on the device. The first time it
// runs it clones through the git proxy, tells the test it is blocked — the
// test upgrades the cluster as soon as it hears that — and waits until the
// test releases it; then it pushes through the git proxy and lists pods
// through the Kubernetes monitor, with the session credentials the release
// member minted and the build under test restored, and reports each outcome to
// the test. Any later task finishes at once.
//
// @CONTROL@ is the test's control server, @CA_PEM@ the test's CA, which the
// git proxy's and the Kubernetes monitor's certificates are issued under.
const rehearsalStub = `#!/bin/bash
prompt=$(cat)
ctl="@CONTROL@"
# tell ENDPOINT TEXT posts TEXT to the test's control server and prints its answer.
tell() {
  printf '%s' "$2" | curl -sf --noproxy '*' --max-time 30 --data-binary @- "$ctl/$1"
}
verdict=$(tell start "$$ $(pwd)") || {
  echo "stub claude: the rehearsal's control server at $ctl did not answer" >&2
  exit 1
}
if [ "$verdict" != block ]; then
  echo "stub claude: nothing to wait for"
  echo TASK_DONE
  exit 0
fi
work=$(mktemp -d)
cat > "$work/ca.pem" <<'PEM'
@CA_PEM@
PEM
export GIT_SSL_CAINFO="$work/ca.pem" GIT_TERMINAL_PROMPT=0
if git clone -q https://github.com/acme/tool "$work/tool" 2>"$work/clone.err"; then
  tell result "clone ok"
else
  tell result "clone failed"
  tell error "clone: $(cat "$work/clone.err")"
fi
answer=$(printf '%s' "$$ $(pwd)" | curl -sf --noproxy '*' --max-time 900 --data-binary @- "$ctl/wait")
if [ "$answer" != go ]; then
  echo "stub claude: never released" >&2
  exit 1
fi
cd "$work/tool" || exit 1
n=$(date +%s)-$$
echo "after the upgrade $n" > after.txt
git add after.txt
git -c user.email=rehearsal@example.com -c user.name=Rehearsal commit -qm "after the upgrade" 2>"$work/commit.err" ||
  tell error "commit: $(cat "$work/commit.err")"
if git push -q origin "HEAD:refs/heads/cloop/after-upgrade-$n" 2>"$work/push.err"; then
  tell result "push ok cloop/after-upgrade-$n"
else
  tell result "push failed"
  tell error "push: $(cat "$work/push.err")"
fi
server=$(sed -n 's/^ *server: *//p' "$KUBECONFIG" | head -1)
token=$(sed -n 's/^ *token: *//p' "$KUBECONFIG" | head -1)
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$work/ca.pem" -H "Authorization: Bearer $token" "$server/api/v1/namespaces/app/pods")
tell result "kube $code"
echo "stub claude: finished after the upgrade"
echo TASK_DONE
`

// harnessStart is one start of the stand-in harness.
type harnessStart struct {
	pid, dir string
	claimed  bool // it was told to block
	blocked  bool // it waited for the test to release it
}

// harnessControl is the server the stand-in harness reports to and waits on.
//
// POST /start "<pid> <dir>" answers "block" to the first harness and "quick"
// to every later one; POST /result and /error record an outcome and what went
// wrong; POST /wait "<pid> <dir>" records that the harness is blocked and
// answers "go" once the test releases it.
type harnessControl struct {
	srv *httptest.Server

	mu      sync.Mutex
	claimed bool // a harness was told to block
	starts  []harnessStart
	results []string
	errs    []string
	waiting int // harnesses blocked in /wait now

	releaseOnce sync.Once
	released    chan struct{}
	closeOnce   sync.Once
	closing     chan struct{}
}

// newHarnessControl starts the control server on loopback; it is stopped,
// and any harness still waiting on it let go, when the test ends.
func newHarnessControl(t *testing.T) *harnessControl {
	t.Helper()
	h := &harnessControl{released: make(chan struct{}), closing: make(chan struct{})}
	h.srv = httptest.NewServer(http.HandlerFunc(h.serve))
	// A handler blocked in /wait would keep Close waiting for ever: the
	// harness is let go first.
	t.Cleanup(func() {
		h.closeOnce.Do(func() { close(h.closing) })
		h.srv.Close()
	})
	return h
}

func (h *harnessControl) url() string { return h.srv.URL }

func (h *harnessControl) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "the rehearsal's harness posts", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	body := strings.TrimSpace(string(raw))
	pid, dir, _ := strings.Cut(body, " ")
	switch r.URL.Path {
	case "/start":
		h.mu.Lock()
		verdict := "quick"
		if !h.claimed {
			h.claimed = true
			verdict = "block"
		}
		h.starts = append(h.starts, harnessStart{pid: pid, dir: dir, claimed: verdict == "block"})
		h.mu.Unlock()
		_, _ = io.WriteString(w, verdict)
	case "/result":
		h.mu.Lock()
		h.results = append(h.results, body)
		h.mu.Unlock()
	case "/error":
		h.mu.Lock()
		h.errs = append(h.errs, body)
		h.mu.Unlock()
	case "/wait":
		// The start told to block is the one waiting: a payload in a PID
		// namespace of its own may share its pid with another's.
		h.mu.Lock()
		marked := false
		for i := range h.starts {
			if h.starts[i].claimed && !h.starts[i].blocked {
				h.starts[i].blocked, marked = true, true
				break
			}
		}
		if !marked {
			h.starts = append(h.starts, harnessStart{pid: pid, dir: dir, blocked: true})
		}
		h.waiting++
		h.mu.Unlock()
		defer func() {
			h.mu.Lock()
			h.waiting--
			h.mu.Unlock()
		}()
		select {
		case <-h.released:
			_, _ = io.WriteString(w, "go")
		case <-h.closing:
			http.Error(w, "the rehearsal is over", http.StatusServiceUnavailable)
		case <-r.Context().Done():
		}
	default:
		http.NotFound(w, r)
	}
}

// startCounts counts the harness's starts, and those that blocked.
func (h *harnessControl) startCounts() (all, blocked int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, s := range h.starts {
		all++
		if s.blocked {
			blocked++
		}
	}
	return all, blocked
}

// outcomes is what the harness reported, a line each.
func (h *harnessControl) outcomes() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.results, "\n")
}

// failures is what went wrong where the harness said so, a line each.
func (h *harnessControl) failures() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.errs, "\n")
}

// release lets the blocked harness finish, failing the test if none is
// waiting within 30 seconds.
func (h *harnessControl) release(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		h.mu.Lock()
		waiting := h.waiting
		h.mu.Unlock()
		if waiting > 0 {
			h.releaseOnce.Do(func() { close(h.released) })
			return
		}
		if time.Now().After(deadline) {
			all, blocked := h.startCounts()
			t.Fatalf("no harness was waiting to be released (%d start(s), %d blocked); it reported:\n%s\n%s",
				all, blocked, h.outcomes(), h.failures())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// script is the stand-in harness, talking to this server and trusting caPEM.
func (h *harnessControl) script(caPEM []byte) string {
	return strings.NewReplacer("@CONTROL@", h.url(), "@CA_PEM@", strings.TrimSpace(string(caPEM))).Replace(rehearsalStub)
}

// String describes what the harness did, for a failure message.
func (h *harnessControl) String() string {
	all, blocked := h.startCounts()
	return fmt.Sprintf("%d harness start(s), %d blocked; outcomes %q; failures %q", all, blocked, h.outcomes(), h.failures())
}

// waitHarnessBlocked waits until the stand-in harness on the device is
// waiting for the test to release it; a timeout says what it reported.
func (s *scene) waitHarnessBlocked(limit time.Duration) {
	s.t.Helper()
	deadline := time.Now().Add(limit)
	for {
		if _, blocked := s.harness.startCounts(); blocked == 1 {
			return
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("timed out after %s waiting for the harness to be blocked on the device: %s", limit, s.harness)
		}
		select {
		case <-s.ctx.Done():
			s.t.Fatalf("cancelled while waiting for the harness to be blocked on the device: %s", s.harness)
		case <-time.After(200 * time.Millisecond):
		}
	}
}
