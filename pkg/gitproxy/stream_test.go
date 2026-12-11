package gitproxy

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// streamClient is a client's side of a push over a stream that it keeps open
// after sending, as an SSH client waiting for the report may.
func streamClient(t *testing.T, chunks ...[]byte) (io.Reader, func()) {
	t.Helper()
	pr, pw := io.Pipe()
	go func() {
		for _, c := range chunks {
			if _, err := pw.Write(c); err != nil {
				return
			}
		}
	}()
	return pr, func() { _ = pw.Close() }
}

// commandSection frames commands as a client sends them, capabilities on the
// first line.
func commandSection(caps string, cmds ...RefUpdate) []byte {
	var b bytes.Buffer
	for i, c := range cmds {
		line := c.Old + " " + c.New + " " + c.Ref
		if i == 0 && caps != "" {
			line += "\x00" + caps
		}
		_ = writePkt(&b, []byte(line+"\n"))
	}
	_ = writeFlush(&b)
	return b.Bytes()
}

// safeBuffer is what the forge reads, safe to inspect once Run returned.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.b.Bytes()...)
}

func onePack(content string) []byte {
	var p testPack
	p.whole(objBlob, []byte(content))
	return p.bytes()
}

// runStream runs a push and fails the test if it does not return in time: a
// client that keeps its side open must not hold the decision up.
func runStream(t *testing.T, sp StreamPush, client io.Reader, upstream io.Writer) StreamOutcome {
	t.Helper()
	done := make(chan StreamOutcome, 1)
	go func() { done <- sp.Run(client, upstream) }()
	select {
	case out := <-done:
		return out
	case <-time.After(10 * time.Second):
		t.Fatal("the push was not decided while the client kept its side open")
	}
	return StreamOutcome{}
}

func pushPolicy() Policy {
	return Policy{AllowCreate: true, AllowUpdate: true, AllowFetch: true}
}

var newBranch = RefUpdate{Old: zeroSHA, New: strings.Repeat("1", 40), Ref: "refs/heads/cloop/feature"}

// TestStreamPushForwardsAnAllowedPushWhole: an allowed, clean push reaches
// the forge byte for byte, checksum included, though the client never ended
// its side, and is recorded with who pushed it.
func TestStreamPushForwardsAnAllowedPushWhole(t *testing.T) {
	cmds := commandSection("report-status side-band-64k agent=git/2.43", newBranch)
	pack := onePack("hello\n")
	client, end := streamClient(t, cmds, pack)
	defer end()
	var events []Event
	up := &safeBuffer{}
	out := runStream(t, StreamPush{Policy: pushPolicy(), Scan: PushScan{Mode: ScanValues, Secrets: testSecrets()},
		SessionID: "sess_1", ProjectID: "/srv/app", RunID: "run_1", Repo: "ssh://git.example:22/app.git",
		Emit: func(e Event) { events = append(events, e) }}, client, up)
	if !out.Forwarded || out.Refused || out.Err != nil {
		t.Fatalf("outcome = %+v", out)
	}
	if want := append(append([]byte(nil), cmds...), pack...); !bytes.Equal(up.Bytes(), want) {
		t.Fatalf("the forge read %d bytes, want the %d the client sent", len(up.Bytes()), len(want))
	}
	if len(events) != 1 || events[0].Kind != EventPushAllowed || events[0].SessionID != "sess_1" ||
		events[0].RepoPath != "ssh://git.example:22/app.git" || !strings.Contains(events[0].Detail, "scanned 1 objects") {
		t.Fatalf("events = %+v", events)
	}
}

// TestStreamPushRefusesWhatThePolicyRefuses: nothing reaches the forge, and
// the client reads git's status report saying why.
func TestStreamPushRefusesWhatThePolicyRefuses(t *testing.T) {
	main := RefUpdate{Old: strings.Repeat("2", 40), New: strings.Repeat("3", 40), Ref: "refs/heads/main"}
	client, end := streamClient(t, commandSection("report-status side-band-64k", main), onePack("x"))
	defer end()
	var events []Event
	up := &safeBuffer{}
	out := runStream(t, StreamPush{Policy: pushPolicy(), Emit: func(e Event) { events = append(events, e) }}, client, up)
	if !out.Refused || len(up.Bytes()) != 0 {
		t.Fatalf("outcome = %+v, the forge read %d bytes", out, len(up.Bytes()))
	}
	report := string(out.Report)
	if !strings.Contains(report, "ng refs/heads/main") || !strings.Contains(report, "cloop git proxy refused this push") {
		t.Fatalf("report = %q", report)
	}
	if len(events) != 1 || events[0].Kind != EventPushDenied || events[0].Refs[0] != "refs/heads/main" {
		t.Fatalf("events = %+v", events)
	}
	if !out.Head.NeedsPack() {
		t.Fatal("an update reads as needing no pack")
	}
}

// TestStreamPushWithholdsTheChecksumOfAPushTheScanRefuses: the forge reads
// the pack up to its checksum and no further, and the client is told which
// credential the push carried — never its value.
func TestStreamPushWithholdsTheChecksumOfAPushTheScanRefuses(t *testing.T) {
	pack := onePack("key = " + testSecret + "\n")
	client, end := streamClient(t, commandSection("report-status side-band-64k", newBranch), pack)
	defer end()
	var events []Event
	up := &safeBuffer{}
	out := runStream(t, StreamPush{Policy: pushPolicy(), Scan: PushScan{Mode: ScanValues, Secrets: testSecrets()},
		RunID: "run_7", Emit: func(e Event) { events = append(events, e) }}, client, up)
	if !out.Refused {
		t.Fatalf("outcome = %+v", out)
	}
	if bytes.HasSuffix(up.Bytes(), pack[len(pack)-20:]) {
		t.Fatal("the forge got the pack's checksum")
	}
	if !strings.Contains(string(out.Report), "carries a credential this run was given") || strings.Contains(string(out.Report), testSecret) {
		t.Fatalf("report = %q", out.Report)
	}
	if len(events) != 1 || events[0].Kind != EventPushSecretRefused || events[0].RunID != "run_7" || len(events[0].Findings) != 1 {
		t.Fatalf("events = %+v", events)
	}
}

// TestStreamPushNeedsNoEndForADelete: a push that only deletes carries no
// pack, and is decided without the client ending its side.
func TestStreamPushNeedsNoEndForADelete(t *testing.T) {
	del := RefUpdate{Old: strings.Repeat("4", 40), New: zeroSHA, Ref: "refs/heads/cloop/old"}
	cmds := commandSection("report-status", del)
	client, end := streamClient(t, cmds)
	defer end()
	pol := pushPolicy()
	pol.AllowDelete = true
	up := &safeBuffer{}
	out := runStream(t, StreamPush{Policy: pol, Scan: PushScan{Mode: ScanValues}}, client, up)
	if !out.Forwarded || !bytes.Equal(up.Bytes(), cmds) {
		t.Fatalf("outcome = %+v, the forge read %q", out, up.Bytes())
	}
	if out.Head.NeedsPack() {
		t.Fatal("a delete reads as needing a pack")
	}
}

// TestStreamPushAnswersWhatIsNotAPush: a client that asked for no report is
// told on stderr; a signed push, a malformed one and an empty one are not
// forwarded; a flush alone is.
func TestStreamPushAnswersWhatIsNotAPush(t *testing.T) {
	main := RefUpdate{Old: strings.Repeat("2", 40), New: strings.Repeat("3", 40), Ref: "refs/heads/main"}
	t.Run("no report asked for", func(t *testing.T) {
		client, end := streamClient(t, commandSection("", main))
		defer end()
		out := runStream(t, StreamPush{Policy: pushPolicy()}, client, &safeBuffer{})
		if !out.Refused || out.Report != nil || !strings.Contains(out.Message, "refs/heads/main") {
			t.Fatalf("outcome = %+v", out)
		}
	})
	t.Run("a signed push", func(t *testing.T) {
		var b bytes.Buffer
		_ = writePkt(&b, []byte("push-cert\x00report-status\n"))
		_ = writeFlush(&b)
		client, end := streamClient(t, b.Bytes())
		defer end()
		up := &safeBuffer{}
		out := runStream(t, StreamPush{Policy: pushPolicy()}, client, up)
		if !out.Refused || len(up.Bytes()) != 0 || !strings.Contains(out.Message, "push-cert") {
			t.Fatalf("outcome = %+v", out)
		}
	})
	t.Run("not pkt-lines", func(t *testing.T) {
		client, end := streamClient(t, []byte("zzzz garbage"))
		defer end()
		up := &safeBuffer{}
		out := runStream(t, StreamPush{Policy: pushPolicy()}, client, up)
		if !out.Refused || len(up.Bytes()) != 0 {
			t.Fatalf("outcome = %+v", out)
		}
	})
	t.Run("nothing at all", func(t *testing.T) {
		out := runStream(t, StreamPush{Policy: pushPolicy()}, strings.NewReader(""), &safeBuffer{})
		if out.Refused || out.Forwarded || out.Err == nil {
			t.Fatalf("outcome = %+v", out)
		}
	})
	t.Run("a flush alone", func(t *testing.T) {
		client, end := streamClient(t, []byte("0000"))
		defer end()
		up := &safeBuffer{}
		out := runStream(t, StreamPush{Policy: pushPolicy()}, client, up)
		if !out.Forwarded || string(up.Bytes()) != "0000" {
			t.Fatalf("outcome = %+v, the forge read %q", out, up.Bytes())
		}
	})
	t.Run("more commands than allowed", func(t *testing.T) {
		pol := pushPolicy()
		pol.MaxCommands = 1
		second := newBranch
		second.Ref = "refs/heads/cloop/other"
		client, end := streamClient(t, commandSection("report-status", newBranch, second))
		defer end()
		out := runStream(t, StreamPush{Policy: pol}, client, &safeBuffer{})
		if !out.Refused || !strings.Contains(string(out.Report), "this session allows 1") {
			t.Fatalf("outcome = %+v", out)
		}
	})
}

// TestStreamPushLeavesAnUnscannedPackToTheCaller: with the scan off, the
// commands go to the forge and the pack is the caller's to copy.
func TestStreamPushLeavesAnUnscannedPackToTheCaller(t *testing.T) {
	cmds := commandSection("report-status", newBranch)
	pack := onePack("key = " + testSecret)
	client, end := streamClient(t, cmds, pack)
	up := &safeBuffer{}
	out := runStream(t, StreamPush{Policy: pushPolicy(), Scan: PushScan{Mode: ScanOff, Secrets: testSecrets()}}, client, up)
	if !out.Forwarded || !out.Unscanned || !bytes.Equal(up.Bytes(), cmds) {
		t.Fatalf("outcome = %+v, the forge read %d bytes", out, len(up.Bytes()))
	}
	got := make([]byte, len(pack))
	if _, err := io.ReadFull(out.Rest, got); err != nil || !bytes.Equal(got, pack) {
		t.Fatalf("the rest = %d bytes, %v", len(got), err)
	}
	end()
}
