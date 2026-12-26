package ui

// Every run a person starts is followed in its project's Live Output, and what
// is kept of it for a page opened later is whole (Task 20559).

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/localprocess"
	"github.com/blechschmidt/cloop/pkg/pm"
)

// TestRunsAreFollowedWhereverTheyAreStarted: the Overview's Run button, the
// projects grid's, and the first run of a new project. The last two printed into
// the hub's own log, and there was nothing to watch in the project.
func TestRunsAreFollowedWhereverTheyAreStarted(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	hub := setupProjectDir(t, "the hub", nil)
	hubWithControlPlane(t, hub)
	hold := filepath.Join(t.TempDir(), "hold")
	stub := filepath.Join(t.TempDir(), "cloop")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\n[ \"$1\" = run ] || exit 0\n"+
		"echo \"  💭#1 how to go about it\"\necho \"working in $PWD\"\n"+
		"while [ -e '"+hold+"' ]; do sleep 0.05; done\necho finished\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := executor.Bind(hub, localprocess.DefaultID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { executor.DefaultRegistry.Unbind(hub) })

	work := []*pm.Task{{ID: 1, Title: "t", Status: pm.TaskPending}}
	for _, tc := range []struct {
		name  string
		start func(t *testing.T, ts *httptest.Server, dir string)
	}{
		{"overview", func(t *testing.T, ts *httptest.Server, _ string) {
			if code, got := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/run?project_idx=1", `{}`); code != http.StatusOK {
				t.Fatalf("run = %d %v", code, got)
			}
		}},
		{"grid", func(t *testing.T, ts *httptest.Server, _ string) {
			if code, got := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/projects/1/run", `{}`); code != http.StatusOK {
				t.Fatalf("run = %d %v", code, got)
			}
		}},
		{"new project", func(t *testing.T, ts *httptest.Server, dir string) {
			if code, got := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/projects/new",
				`{"dir":`+quote(dir)+`,"goal":"g","autoRun":true}`); code != http.StatusOK || got["autorun_refused"] != nil {
				t.Fatalf("create = %d %v", code, got)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(hold, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(home, "projects", "first-run")
			srv := New(hub, 0, "")
			srv.SelfExe = stub
			srv.RPS, srv.Burst = 1000, 1000
			if tc.name != "new project" {
				dir = setupProjectDir(t, "watched", work)
				srv.Projects = []string{dir}
			}
			ts := httptest.NewServer(srv.Handler())
			t.Cleanup(ts.Close)
			watching := subscribe(t, srv, dir, "someone@example.com")
			tc.start(t, ts, dir)

			// While it runs, not once it is over.
			var live []string
			pushed := ""
			for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
				live = srv.liveLogReplay(dir)
				for _, m := range drainWSMessages(watching) {
					if m.Type == "step_output" {
						pushed += string(m.Data)
					}
				}
				if len(live) >= 2 && strings.Contains(pushed, "working in") {
					break
				}
			}
			if got := strings.Join(live, ""); got != "  💭#1 how to go about it\nworking in "+dir+"\n" {
				t.Errorf("the live output is %q", got)
			}
			if !strings.Contains(pushed, "how to go about it") || !strings.Contains(pushed, "working in") {
				t.Errorf("a dashboard watching the project was sent %q", pushed)
			}
			if !srv.liveLogRunningFor(dir) {
				t.Error("the run is not shown as running")
			}

			if err := os.Remove(hold); err != nil {
				t.Fatal(err)
			}
			for deadline := time.Now().Add(20 * time.Second); srv.liveLogRunningFor(dir) && time.Now().Before(deadline); {
				time.Sleep(20 * time.Millisecond)
			}
			if got := strings.Join(srv.liveLogReplay(dir), ""); !strings.HasSuffix(got, "finished\n") || srv.liveLogRunningFor(dir) {
				t.Errorf("after its end: running %v, output %q", srv.liveLogRunningFor(dir), got)
			}
			awaitQuietProject(t, dir)
		})
	}
}

// TestLiveLogKeepsALineWhole: what is replayed is bounded in lines, and an answer
// that arrives word by word is not one per word. A line that never ends is not
// kept without end either.
func TestLiveLogKeepsALineWhole(t *testing.T) {
	srv := New(t.TempDir(), 0, "")
	dir := filepath.Join(t.TempDir(), "streamed")
	srv.broadcastLog(dir, "before\n")
	words := strings.Repeat("word ", 3*liveLogMaxLines/2)
	for _, w := range strings.SplitAfter(words, " ") {
		srv.broadcastLog(dir, w)
	}
	srv.broadcastLog(dir, "\nafter\nand ")
	srv.broadcastLog(dir, "more\n")
	if got := srv.liveLogReplay(dir); len(got) != 4 || strings.Join(got, "") != "before\n"+words+"\nafter\nand more\n" {
		t.Errorf("the replay has %d lines: %.200q", len(got), got)
	}

	bar := filepath.Join(t.TempDir(), "bar")
	for range 4 * liveLogLineBytes / 10 {
		srv.broadcastLog(bar, "\r[=====>  ]")
	}
	lines := srv.liveLogReplay(bar)
	if len(lines) != 4 && len(lines) != 5 {
		t.Errorf("a line of %d bytes is kept as %d", 4*liveLogLineBytes, len(lines))
	}
	for _, l := range lines {
		if len(l) > liveLogLineBytes {
			t.Errorf("a line of %d bytes was kept", len(l))
		}
	}
}

// TestAStreamOpensWithTheOutputSoFar: what a stream is primed with says that it is
// all of the output, on the WebSocket and on the server-sent events behind a
// proxy alike, so that a page that has some of it already can tell it from more.
func TestAStreamOpensWithTheOutputSoFar(t *testing.T) {
	dir := setupProjectDir(t, "watched", nil)
	srv := New(dir, 0, "")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	srv.broadcastLog(dir, "one\ntw")
	srv.broadcastLog(dir, "o\n")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	type frame struct {
		Chunk  string `json:"chunk"`
		Replay bool   `json:"replay"`
	}
	check := func(stream string, first, next frame) {
		t.Helper()
		if first != (frame{"one\ntwo\n", true}) {
			t.Errorf("%s opens with %+v", stream, first)
		}
		if next != (frame{"three\n", false}) {
			t.Errorf("%s goes on with %+v", stream, next)
		}
	}

	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http")+"/api/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	conn.SetReadLimit(-1)
	read := func() (f frame) {
		t.Helper()
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				t.Fatalf("no more output on the WebSocket: %v", err)
			}
			var msg wsMessage
			if json.Unmarshal(data, &msg) == nil && msg.Type == "step_output" {
				if err := json.Unmarshal(msg.Data, &f); err != nil {
					t.Fatal(err)
				}
				return f
			}
		}
	}
	first := read()
	srv.broadcastLog(dir, "three\n")
	check("the WebSocket", first, read())

	srv.liveLogStartRun(dir)
	srv.broadcastLog(dir, "one\ntwo\n")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	events := bufio.NewReader(resp.Body)
	readEvent := func() (f frame) {
		t.Helper()
		for {
			line, err := events.ReadString('\n')
			if err != nil {
				t.Fatalf("no more output on the event stream: %v", err)
			}
			if line != "event: log\n" {
				continue
			}
			data, _ := events.ReadString('\n')
			if err := json.Unmarshal([]byte(strings.TrimPrefix(data, "data: ")), &f); err != nil {
				t.Fatalf("%q: %v", data, err)
			}
			return f
		}
	}
	first = readEvent()
	srv.broadcastLog(dir, "three\n")
	check("the event stream", first, readEvent())
}

// TestDashboard_LiveOutputIsReplayedOnce: a page used to add what a stream opened
// with to what it had, and to ask for the output over HTTP besides. Whichever
// came last, the output was there twice.
func TestDashboard_LiveOutputIsReplayedOnce(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the bundle")
	}
	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle.js")
	if err := os.WriteFile(bundle, []byte(loadAssets().bundle), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, mustAbs(t, "testdata/livelog_scenarios.js"), mustAbs(t, "testdata/domshim.js"), bundle)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("running the scenario: %v\n%s", err, out)
	}
	var got struct {
		Error       string `json:"error"`
		Opened      string `json:"opened"`
		WentOn      string `json:"went_on"`
		Reconnected bool   `json:"reconnected"`
		CameBack    string `json:"came_back"`
		Asked       int    `json:"asked"`
	}
	if err := json.Unmarshal(out, &got); err != nil || got.Error != "" {
		t.Fatalf("the scenario: %v %s\n%s", err, got.Error, out)
	}
	if got.Opened != "one\ntwo\n" || got.WentOn != "one\ntwo\nthree\n" {
		t.Errorf("a page that opens shows %q, then %q", got.Opened, got.WentOn)
	}
	if !got.Reconnected || got.CameBack != "one\ntwo\nthree\nfour\nfive\n" {
		t.Errorf("a page that reconnects (%v) shows %q", got.Reconnected, got.CameBack)
	}
	if got.Asked != 0 {
		t.Errorf("the page asked for the output %d times over HTTP; the stream brings it", got.Asked)
	}
}
