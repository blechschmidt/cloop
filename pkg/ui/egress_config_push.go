package ui

// A project's egress proxy configuration pushed to the dashboards that show it
// (Task 20542).
//
// The Overview's Egress proxy section is drawn from GET
// /api/projects/{idx}/egress and kept current without polling: when something
// it shows changes, every dashboard showing the project is sent the
// configuration as its own GET would answer — rendered per recipient, because
// what it says depends on who is looking (egress_config_api.go): which
// credentials are named, why a destination is out of reach, whether there is
// anything to bind. A dashboard whose credential has ended, or that may no
// longer read the project, is sent nothing.
//
// What owes a push, and how it reaches every hub member:
//
//   - a binding made or ended through the API, on this member or another
//     (the cluster bus carries the projects it names);
//   - a credential, an egress grant or a firewall changing anywhere, which
//     may change every project's configuration — announced on the bus too;
//   - a run's proxy session opening or closing on this member, announced on
//     the bus like a binding; and the proxy presenting or refusing a
//     credential, or refusing a request, for a run, which only this member's
//     dashboards are told of as it happens (notifyEgressActivity);
//   - who may see which project changing — a share, a team, a project added
//     or removed — which each member learns of itself.
//
// One drain delivers what is owed, a round at a time, reading the
// configuration and each recipient's access afresh every round; what is owed
// while a round renders is the next round's. Rounds are spaced so that a run
// being refused request after request costs its project's dashboards a push
// every half second, not one per request.

import (
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/hubcluster"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/projectreaders"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// invalidateEgress: a project's egress configuration changed on a member, and
// every member tells its dashboards.
const invalidateEgress = "egress"

// egressPushSpacing is the least time between two push rounds.
var egressPushSpacing = 500 * time.Millisecond

// egressNotice names the projects whose configuration changed, or all.
type egressNotice struct {
	Projects []string `json:"projects,omitempty"`
	All      bool     `json:"all,omitempty"`
}

// egressPushState is what this member owes its dashboards.
type egressPushState struct {
	mu sync.Mutex
	// owed are the normalised policy-project paths whose dashboards are owed
	// their configuration; all owes every project's.
	owed     map[string]bool
	all      bool
	draining bool
	// rounds counts finished rounds, so a test can wait for one.
	rounds atomic.Uint64
	// stopped is set at Shutdown: no push opens the control plane after it.
	stopped atomic.Bool
}

// stopEgressPushes ends the pushes: what is owed is dropped, and nothing
// opens the control plane for one again.
func (s *Server) stopEgressPushes() { s.egressPush.stopped.Store(true) }

// egressPushHub is the Server whose dashboards hear of what package-level
// code changes: a run's proxy session, and what the proxy records.
var egressPushHub atomic.Pointer[Server]

// setEgressPushServer names the Server those changes are pushed through.
func setEgressPushServer(s *Server) {
	if s != nil {
		egressPushHub.Store(s)
	}
}

// notifyEgressProject owes the dashboards of the project a run at workDir
// belongs to its configuration, on every member: its proxy session opened or
// closed here, or the proxy recorded something for it.
func notifyEgressProject(workDir string) {
	if s := egressPushHub.Load(); s != nil && workDir != "" {
		s.egressChanged(policyProjectPath(workDir))
	}
}

// notifyEgressActivity owes this member's dashboards of a project its
// configuration: the egress proxy here recorded a credential presented or
// refused, or a request refused, for one of its runs. Not announced on the
// bus: a run refused request after request would otherwise add a bus row to
// each audit row, and every member reads the rows from the shared trail when
// it next renders the project.
func notifyEgressActivity(project string) {
	if s := egressPushHub.Load(); s != nil && project != "" {
		s.oweEgress(distinctEgressPaths([]string{project}), false)
	}
}

// egressChanged owes the dashboards of the projects at paths their
// configuration, on this member and — through the bus — on every other.
func (s *Server) egressChanged(paths ...string) {
	paths = distinctEgressPaths(paths)
	if len(paths) == 0 {
		return
	}
	s.publishInvalidate(invalidateEgress, egressNotice{Projects: paths})
	s.oweEgress(paths, false)
}

// egressChangedAll owes every project's dashboards their configuration, here
// and on every member: a credential, an egress grant or a firewall changed,
// which any project's configuration may depend on.
func (s *Server) egressChangedAll() {
	s.publishInvalidate(invalidateEgress, egressNotice{All: true})
	s.oweEgress(nil, true)
}

// egressRefreshAll owes every project's dashboards their configuration on
// this member: who may see what changed, which each member learns itself.
func (s *Server) egressRefreshAll() {
	s.oweEgress(nil, true)
}

// onBusEgress is another member's notice, for this member's dashboards.
func (s *Server) onBusEgress(ev hubcluster.Event) {
	var n egressNotice
	if err := ev.Decode(&n); err != nil {
		return
	}
	s.oweEgress(distinctEgressPaths(n.Projects), n.All)
}

// distinctEgressPaths normalises paths to the policy projects they belong to,
// dropping blanks and repeats.
func distinctEgressPaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		p = projectreaders.NormalizePath(secretbroker.NormalizeProjectID(policyProjectPath(p)))
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// oweEgress records what is owed and starts the drain unless it runs.
func (s *Server) oweEgress(paths []string, all bool) {
	if (len(paths) == 0 && !all) || s.egressPush.stopped.Load() {
		return
	}
	st := &s.egressPush
	st.mu.Lock()
	if st.owed == nil {
		st.owed = map[string]bool{}
	}
	for _, p := range paths {
		st.owed[p] = true
	}
	st.all = st.all || all
	start := !st.draining
	st.draining = true
	st.mu.Unlock()
	if start {
		go s.drainEgressPushes()
	}
}

// drainEgressPushes delivers what is owed, a round at a time, until nothing
// is.
func (s *Server) drainEgressPushes() {
	st := &s.egressPush
	defer func() {
		// Whatever this round owed is lost with it, never the drain: the
		// next change starts another.
		if v := recover(); v != nil {
			s.log().Error(logger.EventAuthz, 0, "egress configuration: push to dashboards panicked",
				map[string]interface{}{"panic": fmt.Sprint(v)})
			st.mu.Lock()
			st.draining = false
			st.mu.Unlock()
		}
	}()
	var last time.Time
	take := func(owed map[string]bool, all bool) (map[string]bool, bool) {
		st.mu.Lock()
		defer st.mu.Unlock()
		if owed == nil {
			owed = map[string]bool{}
		}
		for p := range st.owed {
			owed[p] = true
		}
		all = all || st.all
		st.owed, st.all = nil, false
		return owed, all
	}
	for {
		owed, all := take(nil, false)
		if len(owed) == 0 && !all || st.stopped.Load() {
			st.mu.Lock()
			// Owed while this looked is the next drain's: one starts when the
			// next change is owed, since draining is false.
			if len(st.owed) == 0 && !st.all || st.stopped.Load() {
				st.draining = false
				st.mu.Unlock()
				return
			}
			st.mu.Unlock()
			continue
		}
		// Rounds are spaced, and what is owed meanwhile joins the round.
		if wait := egressPushSpacing - time.Since(last); !last.IsZero() && wait > 0 {
			time.Sleep(wait)
			owed, all = take(owed, all)
		}
		if st.stopped.Load() {
			continue
		}
		s.pushEgress(owed, all)
		last = time.Now()
		st.rounds.Add(1)
	}
}

// egressRecipient is one stream credential's authority, as a request
// carrying it would have it now.
type egressRecipient struct {
	g        *grant
	identity string
	visible  []multiui.ProjectEntry
}

// pushEgress sends this member's dashboards of each project owed — every
// project, with all — its configuration, rendered for each dashboard's
// credential.
func (s *Server) pushEgress(owed map[string]bool, all bool) {
	var rooms []multiui.ProjectEntry
	for _, e := range s.allProjectEntries() {
		key := projectreaders.NormalizePath(secretbroker.NormalizeProjectID(policyProjectPath(e.Path)))
		if !(all || owed[key]) || !s.hasStreamClients(e.Path) {
			continue
		}
		rooms = append(rooms, e)
	}
	if len(rooms) == 0 {
		return
	}
	recipients := map[streamCredential]*egressRecipient{}
	recipientFor := func(c streamCredential) *egressRecipient {
		if rc, seen := recipients[c]; seen {
			return rc
		}
		var rc *egressRecipient
		if user, tok, _, ok := s.credentialAuthority(c); ok {
			if g := s.credentialGrant(c, user, tok); g != nil {
				rc = &egressRecipient{g: g, visible: s.recipientProjectEntries(user, tok, g)}
				if user != nil {
					rc.identity = user.OwnerKey()
				}
			}
		}
		recipients[c] = rc
		return rc
	}
	for _, entry := range rooms {
		base, err := s.egressBaseFor(entry)
		if err != nil {
			s.log().Warn(logger.EventAuthz, 0, "egress configuration: read it to push",
				map[string]interface{}{"project": entry.Path, "error": secretbroker.RedactString(err.Error())})
			continue
		}
		rendered := map[streamCredential]json.RawMessage{}
		s.deliverRendered(entry.Path,
			func(d json.RawMessage) wsMessage { return wsMessage{Type: "project_egress", Data: d} },
			func(d string) sseEvent { return sseEvent{Event: "project_egress", Data: d} },
			func(c streamCredential) json.RawMessage {
				if data, seen := rendered[c]; seen {
					return data
				}
				var data json.RawMessage
				if rc := recipientFor(c); rc != nil && entryListed(rc.visible, entry.Path) &&
					rc.g.decide(s.entryScope(entry)).Allows(authz.PermProjectRead) {
					if raw, err := json.Marshal(egressViewFor(base, s.egressViewerFor(rc.g, rc.identity, entry))); err == nil {
						data = raw
					}
				}
				rendered[c] = data
				return data
			})
	}
}

// egressPushAuditor passes every event to inner, and owes the dashboards of
// the project a row is about their configuration when the row is one the
// Egress proxy section lists: a credential presented or refused, a session's
// refresh token rotated, or a request the proxy refused.
func egressPushAuditor(inner secretbroker.Auditor) secretbroker.Auditor {
	return secretbroker.AuditorFunc(func(ev secretbroker.Event) {
		inner.Audit(ev)
		switch ev.Action {
		case secretbroker.ActionEgressCredentialUse, secretbroker.ActionEgressCredentialRefuse:
			notifyEgressActivity(ev.ProjectID)
		case secretbroker.ActionEgressConnect, secretbroker.ActionEgressRequest:
			if ev.Decision == secretbroker.DecisionDeny {
				notifyEgressActivity(ev.ProjectID)
			}
		}
	})
}
