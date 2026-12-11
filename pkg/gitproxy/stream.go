package gitproxy

// stream.go holds a push carried over a byte stream to the policy and the push
// scan a push through the proxy is held to (Task 20540).
//
// The egress proxy's SSH relay logs in to an SSH server with a credential the
// hub holds, so a run's `git push git@forge:org/repo` reaches the forge with
// the hub's authority as surely as a push through this proxy does. Without
// this file it would reach it with none of this package's checks: any ref,
// any content. StreamPush is the same decision over the other transport — the
// command section read before a byte goes upstream, each ref update decided
// by the session's Policy, the pack scanned for the run's credentials as it
// streams, its last checksum held until the scan finds nothing — and the
// refusal is written in the status report git reads, exactly as the HTTP path
// writes it.
//
// What differs is the stream itself. Over HTTP the forge's advertisement and
// its answer travel in other requests than the push; over SSH they share one
// channel with it, so the caller relays the forge's side and stops relaying it
// when the push is refused. And an HTTP body ends, where an SSH client need
// not end its side after its pack, and sends no pack at all for a push that
// only deletes: the scan reads a pack only when a command needs one, and stops
// at its checksum (packScanner.stream).

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubmetrics"
)

// StreamPush is one git-receive-pack exchange carried over a stream: what the
// client sends, as it sends it, and what the forge reads.
type StreamPush struct {
	// Policy decides the push's ref updates. Its zero value is normalised to
	// the write-back namespace, as every policy is.
	Policy Policy
	// Scan is how the push is scanned for the credentials its run holds.
	Scan PushScan
	// SessionID, ProjectID, TaskID, RunID and Actor say whose push it is on
	// the events it is recorded with; Repo names where it goes.
	SessionID, ProjectID, TaskID, RunID, Actor, Repo string
	// Emit records each decision. Nil records none.
	Emit func(Event)
	// Now stamps the events; nil is time.Now.
	Now func() time.Time
}

// StreamOutcome is what became of a push.
type StreamOutcome struct {
	// Head is the push's command section; nil when the client sent none, or
	// one that did not parse.
	Head *ReceivePack
	// Forwarded: the push reached the forge, and the forge's answer is the
	// client's to read. When the push scan is off the pack is still to come:
	// the caller copies Rest to the forge as it arrives.
	Forwarded bool
	// Unscanned: Forwarded, and the pack, which follows in Rest, is not
	// scanned.
	Unscanned bool
	// Refused: the forge got no complete push, and the client is to read
	// Report in place of the forge's answer — git's status report when it
	// asked for one, nil when it did not. Message is the refusal in one
	// line, for the client's stderr.
	Refused bool
	Report  []byte
	Message string
	// Err says why the exchange ended neither forwarded nor refused: the
	// client went away mid-push, or the forge stopped reading it, which
	// UpstreamGone says — the forge's answer, if it gave one, is then still
	// the client's to read.
	Err          error
	UpstreamGone bool
	// Rest is what the client sends after what Run read: the pack when the
	// scan is off, and otherwise nothing a git client sends, which the caller
	// drains.
	Rest io.Reader
}

func (sp StreamPush) now() time.Time {
	if sp.Now != nil {
		return sp.Now()
	}
	return time.Now()
}

func (sp StreamPush) emit(e Event) {
	if sp.Emit == nil {
		return
	}
	e.SessionID, e.RepoPath, e.ProjectID, e.TaskID, e.Actor = sp.SessionID, sp.Repo, sp.ProjectID, sp.TaskID, sp.Actor
	if e.At.IsZero() {
		e.At = sp.now()
	}
	sp.Emit(e)
}

// Run reads one push from client and writes to upstream what the policy and
// the scan allow of it. It returns once the push is decided: forwarded,
// refused, or abandoned by one end.
//
// Nothing reaches upstream before every command of the push is allowed, and
// the pack's last checksum only once the scan found nothing in it: a refused
// push leaves the forge an incomplete pack, which receive-pack never applies.
// What the client sends after the push is not read here (Rest).
func (sp StreamPush) Run(client io.Reader, upstream io.Writer) StreamOutcome {
	scan := sp.Scan
	scan.Mode = scan.Mode.Normalize()
	scan.Limits = scan.Limits.withDefaults()
	m := newMatcher(scan.Secrets, scan.Tokens...)
	pol := sp.Policy
	pol.Normalize()

	pr := newPktReader(client, maxCommandSectionBytes)
	head, err := readCommandSection(pr)
	if err != nil {
		if len(pr.raw) == 0 {
			// The client ended before saying anything: no push was made.
			return StreamOutcome{Err: errors.New("the client ended before sending a push"), Rest: pr.br}
		}
		hubmetrics.GitProxyPushes.Inc(hubmetrics.ResultDenied)
		reason := m.redact(err.Error())
		kind := EventRejected
		if errors.Is(err, errPushCert) {
			hubmetrics.GitProxyDenials.Inc(string(DenyPushCert))
			kind = EventPushDenied
		}
		sp.emit(Event{Kind: kind, RunID: sp.RunID, Detail: reason})
		return StreamOutcome{Refused: true, Message: "cloop git proxy refused this push: " + oneLine(reason), Rest: pr.br}
	}

	if len(head.Commands) == 0 {
		// git probing, or a push with nothing to send: a flush alone, which
		// the forge reads as the same and answers with nothing.
		if _, err := upstream.Write(pr.raw); err != nil {
			return StreamOutcome{Head: head, Err: err, UpstreamGone: true, Rest: pr.br}
		}
		return StreamOutcome{Head: head, Forwarded: true, Rest: pr.br}
	}

	refs := m.redactAll(refNames(head.Commands))
	refuse := func(decisions []Decision, global string) StreamOutcome {
		hubmetrics.GitProxyPushes.Inc(hubmetrics.ResultDenied)
		summary := oneLine(refusalSummary(global, decisions))
		out := StreamOutcome{Head: head, Refused: true, Message: "cloop git proxy refused this push: " + summary,
			Rest: pr.br}
		if head.WantsReportStatus() {
			out.Report = refusalBody(head, []string{out.Message}, policyNgLines(head, decisions, global))
		}
		return out
	}
	if len(head.Commands) > pol.MaxCommands {
		hubmetrics.GitProxyDenials.Inc(string(DenyTooManyCommands))
		sp.emit(Event{Kind: EventPushDenied, Refs: refs,
			Detail: fmt.Sprintf("%d ref updates exceeds the %d this session allows", len(head.Commands), pol.MaxCommands)})
		return refuse(nil, fmt.Sprintf("push carries %d ref updates; this session allows %d",
			len(head.Commands), pol.MaxCommands))
	}
	decisions, allowed := pol.DecideAll(head.Commands)
	if !allowed {
		var refused []string
		for _, d := range decisions {
			if !d.Allowed() {
				refused = append(refused, d.Update.Ref+": "+d.Reason())
				if reason, ok := DenyReasonOf(d.Err); ok {
					hubmetrics.GitProxyDenials.Inc(string(reason))
				}
			}
		}
		sp.emit(Event{Kind: EventPushDenied, Refs: refs, Detail: m.redact(strings.Join(refused, "; "))})
		// The report goes back to the client that named these refs, as the
		// HTTP path writes it; only the trail is redacted.
		return refuse(decisions, "")
	}

	if scan.Mode == ScanOff {
		hubmetrics.GitProxyPushScans.Inc(ScanResultUnscanned)
		hubmetrics.GitProxyPushes.Inc(hubmetrics.ResultAllowed)
		sp.emit(Event{Kind: EventPushAllowed, Refs: refs,
			Detail: m.redact(summarize(head.Commands)) + "; not scanned (" + SettingPushScan + ": off)"})
		if _, err := upstream.Write(pr.raw); err != nil {
			return StreamOutcome{Head: head, Err: err, UpstreamGone: true, Rest: pr.br}
		}
		return StreamOutcome{Head: head, Forwarded: true, Unscanned: true, Rest: pr.br}
	}

	g := newPushGate()
	go runPushScan(g, pr.br, head, m, scan.Mode, scan.Limits, pol.MaxPackBytes, nil, true)
	copied := make(chan error, 1)
	go func() {
		_, err := io.Copy(upstream, io.MultiReader(bytes.NewReader(pr.raw), g.pr))
		if err != nil && !errors.Is(err, errPushScanRefused) {
			// The forge's side would not take what it was given: nothing
			// reads the pipe any more, and the scan stops.
			g.abandonUpstream()
		}
		copied <- err
	}()
	<-g.done
	cerr := <-copied
	out := g.out

	hubmetrics.GitProxyPushScans.Inc(out.result())
	hubmetrics.GitProxyPushScanBytes.Add(float64(out.inflated))
	hubmetrics.GitProxyPushScanSeconds.Observe(out.work.Seconds())

	if out.refused() {
		hubmetrics.GitProxyPushes.Inc(hubmetrics.ResultDenied)
		sr := describeScanRefusal(out)
		ev := sr.event
		ev.RunID, ev.Refs = sp.RunID, refs
		sp.emit(ev)
		hubmetrics.GitProxyDenials.Inc(string(sr.denial))
		res := StreamOutcome{Head: head, Refused: true, Message: sr.lines[0], Rest: pr.br}
		if head.WantsReportStatus() {
			res.Report = refusalBody(head, sr.lines, ngLines(head, sr.reason))
		}
		return res
	}
	if out.err != nil {
		sp.emit(Event{Kind: EventRejected, Refs: refs, Detail: "push not completed: " + out.err.msg})
		return StreamOutcome{Head: head, Err: errors.New(out.err.msg), UpstreamGone: out.err.stop == stopUpstream,
			Rest: pr.br}
	}
	if cerr != nil && !errors.Is(cerr, errPushScanRefused) {
		sp.emit(Event{Kind: EventRejected, Refs: refs, Detail: "push not completed: the forge stopped reading the push"})
		return StreamOutcome{Head: head, Err: cerr, UpstreamGone: true, Rest: pr.br}
	}
	hubmetrics.GitProxyPushes.Inc(hubmetrics.ResultAllowed)
	sp.emit(Event{Kind: EventPushAllowed, Refs: refs, Detail: m.redact(summarize(head.Commands)) + fmt.Sprintf(
		"; scanned %d objects (%s inflated) for the run's credentials and found none",
		out.objects, humanBytes(out.inflated))})
	return StreamOutcome{Head: head, Forwarded: true, Rest: pr.br}
}
