package ui

// gitproxy.go runs the git interception proxy alongside the hub and routes
// every git workspace through it (Task 20184).
//
// # Why it lives in the hub process and not in a `cloop git-proxy` command
//
// A session is minted at dispatch, in the driver, and authenticated later by
// the proxy when the sandbox's git connects. Sessions live in a
// *gitproxy.Registry, which is memory — so the process that mints must be the
// process that serves. A standalone proxy command would authenticate against
// an empty registry and refuse every request the hub had authorised.
//
// That is a property of the design rather than an omission: the alternative is
// a shared session store, which means the forge credential at rest in a second
// place, for a topology nobody has asked for.
//
// # What turning it on changes
//
// One thing, and only for git workspaces: the sandbox's remote becomes the
// proxy's URL and its credential becomes a session token. The forge PAT stops
// being delivered into sandboxes at all. Everything downstream — the
// provisioning fetch, the write-back push, grant matching, the audit rows —
// works unchanged, because gitproxy.Minted.RepoURL preserves the owner/name
// path that executor.Workspace.RepoPath reads.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/gitproxycreds"
	"github.com/blechschmidt/cloop/pkg/gitproxy"
	"github.com/blechschmidt/cloop/pkg/hubca"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/blechschmidt/cloop/pkg/tlsconf"
)

// workspaceSessionRenewEvery overrides how often a workspace session a driver
// holds is looked at for renewal (gitproxycreds.Source.RenewEvery). Zero —
// production — is gitproxy.RenewTick of the session TTL; tests shorten it.
var workspaceSessionRenewEvery time.Duration

// gitProxyReapInterval is how often lapsed sessions are swept out of the
// registry. Expiry is enforced at authentication regardless, so this is
// hygiene — without it the map grows for the life of the process — and the
// interval only decides how long a dead entry occupies memory.
const gitProxyReapInterval = 5 * time.Minute

// gitProxyService is the running proxy and the registry it authenticates
// against. The zero value is "not configured", which every method tolerates so
// callers need no nil checks.
type gitProxyService struct {
	reg      *gitproxy.Registry
	proxy    *gitproxy.Proxy
	baseURL  string
	policy   gitproxy.Policy
	ttl      time.Duration
	listener net.Listener
	// stopReaping ends the sweep goroutine on Close. The reaper outlives any
	// single request context — sessions are minted at dispatch and swept long
	// after — so it is tied to the service's own life, not a caller's.
	stopReaping context.CancelFunc
	// auditDB is the handle the event sink writes through. May be nil.
	auditDB *statedb.DB
	// githubUpstream overrides githubUpstreamBase for the scoped sessions the
	// guard mints. Empty — the forge is github.com — everywhere but in tests,
	// which put a local forge behind the proxy; nothing reads it from config.
	githubUpstream string
	// certs is the certificate the hub issued the proxy itself, under
	// tls: auto (Task 20409); nil when it serves cert_file and key_file.
	certs *monitorCert
	// scanMode and scanLimits are the hub's push scan settings (Task 20436):
	// executors.git_proxy.push_scan and its limits. A project's own setting
	// may tighten the mode (gitproxy_pushscan.go).
	scanMode   gitproxy.ScanMode
	scanLimits gitproxy.ScanLimits
}

// gitProxySingleton is the process's proxy, or nil when none is configured.
//
// Process-wide, like the executor registry and the agent hub it feeds, and for
// the same reason: two Server instances in one process share one set of
// executors, so they must share the registry whose sessions those executors'
// sandboxes authenticate against. It is also what lets the two wiring sites —
// the agent hub's credential factory and reconciliation's Kubernetes driver —
// find the proxy without either of them being handed a Server.
var (
	gitProxySingleton atomic.Pointer[gitProxyService]
	gitProxyOnce      sync.Once
	// gitProxyRequired records that the config asked for a proxy. It is set
	// even when starting one failed, which is the whole point: "the operator
	// wants interception" and "interception is available" are different facts,
	// and conflating them is how a security control silently becomes optional.
	gitProxyRequired atomic.Bool
)

// activeGitProxy returns the running proxy, or nil.
func activeGitProxy() *gitProxyService { return gitProxySingleton.Load() }

// ensureGitProxy starts the proxy cfg configures for the control plane in dir,
// once per process.
//
// cfg is the hub's effective configuration, handed down by bootstrapExecutors
// rather than re-read here, so an executors.git_proxy section in the hub's
// per-instance overlay starts the proxy (Task 20364). Reading the bare
// config.yaml instead made the proxy impossible to enable for one of two
// dashboards sharing a directory without enabling it for both. A nil cfg is a
// configuration that could not be read, and starts nothing.
//
// It must run before any executor is registered: the Kubernetes driver is
// given its credential source during reconciliation, which happens in New,
// and a source handed out before the proxy existed would route nothing. That
// ordering is the reason this is called from the top of bootstrapExecutors
// rather than from Run alongside the other background services.
//
// A failure is loud but not fatal. `cloop ui` is also how a single-project
// install runs, and refusing to boot the whole dashboard over a proxy
// certificate would be a poor trade — but a hub that silently dropped a
// security control its config asked for would be worse, so the message says
// exactly what is not in effect.
func ensureGitProxy(cfg *config.Config, dir string) {
	gitProxyOnce.Do(func() {
		if cfg == nil {
			return
		}
		gitProxyRequired.Store(cfg.Executors.GitProxy.Enabled)
		svc, err := startGitProxy(cfg, dir)
		if err != nil {
			fmt.Fprintf(os.Stderr,
				"ui: git interception proxy NOT started: %v\n"+
					"    executors.git_proxy is enabled, so no git workspace can be provisioned:\n"+
					"    dispatches needing one will be refused rather than handed the forge\n"+
					"    credential directly. Fix the section or set enabled: false.\n", err)
			return
		}
		gitProxySingleton.Store(svc)
	})
}

// startGitProxy builds and starts the proxy described by cfg, or returns nil
// when the section is disabled.
//
// An enabled-but-broken section is an error rather than a silent skip. The
// proxy is a security control, and a hub that came up without one an operator
// had asked for would be a hub whose sandboxes hold forge credentials while
// its config file says they do not.
func startGitProxy(cfg *config.Config, dir string) (*gitProxyService, error) {
	if cfg == nil || !cfg.Executors.GitProxy.Enabled {
		return nil, nil
	}
	g := cfg.Executors.GitProxy

	var tlsCfg *tls.Config
	var err error
	if !g.AutoTLS() {
		tlsCfg, err = tlsconf.ServerConfig(g.CertFile, g.KeyFile, g.MinTLSVersion)
		if err != nil {
			return nil, fmt.Errorf("git proxy TLS: %w", err)
		}
	}

	// Listen first: with no advertise URL the base is the bound address, and
	// an ephemeral port is not knowable until the listener exists.
	addr := strings.TrimSpace(g.ListenAddr)
	if addr == "" {
		addr = gitproxy.DefaultListenAddr
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("git proxy listen on %s: %w", addr, err)
	}

	baseURL, err := gitproxy.AdvertisedBaseURL(g.AdvertiseURL, ln.Addr())
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	// tls: auto (Task 20409): a leaf from the hub's own CA for the names the
	// sandboxes reach the proxy at, which needs the bound address and the
	// advertised one, so it is issued after both are known.
	var certs *monitorCert
	if g.AutoTLS() {
		certs, err = startMonitorCertificate(hubca.GitProxy, dir, baseURL, sansListenAddr(g.ListenAddr, ln.Addr()))
		if err == nil {
			tlsCfg, err = certs.srv.TLSConfig(g.MinTLSVersion)
		}
		if err != nil {
			certs.close()
			_ = ln.Close()
			return nil, fmt.Errorf("git proxy TLS (tls: auto): %w", err)
		}
	}
	reg, err := gitproxy.NewRegistry(baseURL)
	if err != nil {
		certs.close()
		_ = ln.Close()
		return nil, fmt.Errorf("git proxy registry: %w", err)
	}
	// The audit handle is opened here and held for the proxy's life, which is
	// the process's. That is the same bargain the agent hub makes with its own
	// handle: a connection per dispatch would leak, a connection per process
	// does not. A database that will not open costs the audit trail, not the
	// boundary — the proxy still refuses what it should.
	var auditDB *statedb.DB
	if db, dbErr := statedb.Open(state.DBPath(dir)); dbErr == nil {
		// dir is the control plane's. The proxy runs outside every sandbox and
		// arbitrates for the whole fleet, so its decisions are the hub's.
		auditDB = db.AsControlPlane()
	} else {
		fmt.Fprintf(os.Stderr,
			"ui: git proxy decisions will go to stderr, not the audit trail: %v\n", dbErr)
	}
	// Sessions are recorded as owned by this process, so another hub process
	// the sandbox's git request reaches can forward it here (Task 20354).
	// A push the scan refused is also filed in its run's history (Task
	// 20436).
	reg.OnEvent = withProxySessionOwnership(ownerGitProxy, gitProxySessionEvent,
		withPushScanJournal(gitProxyAuditSink(auditDB)))
	if auditDB != nil {
		// Lease-path sessions are recorded (Task 20383), so the process that
		// adopts a run after this one stops can restore them.
		reg.Store = newGitSessionStore(auditDB)
	}

	// Set below, before the proxy serves anything: the scan hook reads the
	// service's settings.
	var svc *gitProxyService
	px, err := gitproxy.New(reg, gitproxy.Options{
		Fallback: clusterProxyFallback(ownerGitProxy, clusterAPIProxyGit),
		// Every push is scanned for the credentials its run was given
		// before the forge may accept it (Task 20436).
		PushScan: func(sess *gitproxy.Session) gitproxy.PushScan { return svc.pushScanFor(sess) },
		// The model relay for sandboxed runs (Task 20435), served beside the
		// proxy so a sandbox reaches both at one address, over one
		// certificate, through one firewall rule.
		// OpenRouter's API beside it (Task 20550).
		Routes: []gitproxy.Route{
			{Prefix: modelRelayMount, Handler: http.HandlerFunc(serveModelRelayOnGitProxy)},
			{Prefix: openRouterRelayMount, Handler: http.HandlerFunc(serveModelRelayOnGitProxy)},
		},
		// A foreign read — a run fetching another project's repository — is
		// served only while that project's readers list names the run's,
		// asked at every request (Task 20499).
		Readers: gitProxyReaders(auditDB),
	})
	if err != nil {
		certs.close()
		_ = ln.Close()
		return nil, fmt.Errorf("git proxy: %w", err)
	}

	reapCtx, stopReaping := context.WithCancel(context.Background())
	svc = &gitProxyService{
		reg:         reg,
		proxy:       px,
		baseURL:     baseURL,
		policy:      g.Policy(),
		ttl:         time.Duration(g.SessionTTLMinutes()) * time.Minute,
		listener:    ln,
		stopReaping: stopReaping,
		auditDB:     auditDB,
		certs:       certs,
		scanMode:    g.PushScanMode(),
		scanLimits:  g.PushScanLimits(),
	}

	go func() {
		if err := px.Serve(tls.NewListener(ln, tlsCfg)); err != nil {
			fmt.Fprintf(os.Stderr, "ui: git proxy stopped: %v\n", err)
		}
	}()
	go svc.reap(reapCtx)

	fmt.Fprintf(os.Stderr,
		"ui: git interception proxy on %s, advertised as %s; pushes limited to %s and scanned for %s\n",
		ln.Addr(), baseURL, strings.Join(svc.policy.AllowedRefs, ", "), scanModeDescription(svc.scanMode))
	if certs != nil {
		leaf := certs.srv.Current()
		fmt.Fprintf(os.Stderr,
			"ui: git proxy serves a certificate the hub issued (tls: auto) for %s, valid until %s; "+
				"sandboxes are told to trust the hub CA for %s only\n",
			strings.Join(leaf.SANs(), ", "), leaf.Cert.NotAfter.UTC().Format(time.RFC3339), baseURL)
	}
	return svc, nil
}

// sansListenAddr is the listen address a monitor's certificate names: the
// configured one when there is one — an unspecified bind names nothing — and
// otherwise the address the default loopback bind took, which is also the base
// URL when nothing is advertised.
func sansListenAddr(configured string, bound net.Addr) string {
	if c := strings.TrimSpace(configured); c != "" {
		return c
	}
	if bound == nil {
		return ""
	}
	return bound.String()
}

// reap sweeps lapsed sessions until ctx ends.
func (s *gitProxyService) reap(ctx context.Context) {
	if s == nil {
		return
	}
	t := time.NewTicker(gitProxyReapInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.reg.ReapExpired()
			// And the push scan values of runs no session names any more.
			sweepRunPushScans()
		}
	}
}

// Wrap decorates a credential source so its workspaces route through the
// proxy. A nil service returns src unchanged, which is what makes every call
// site free of configuration checks.
//
// A source that cannot be decorated is returned undecorated *and* reported,
// rather than dropped: refusing to lease at all would take out private-repo
// fetches on an executor whose only fault is that a proxy could not be
// interposed, and silently proceeding would be worse. In practice New only
// fails on programmer error — the policy and TTL were validated at load.
func (s *gitProxyService) Wrap(execID string, src executor.WorkspaceCredentialSource) executor.WorkspaceCredentialSource {
	if src == nil {
		return src
	}
	if s == nil {
		if gitProxyRequired.Load() {
			// The config asked for interception and there is none. Handing back
			// the undecorated source would deliver the forge PAT into every
			// sandbox while the config file says otherwise — the exact silent
			// downgrade the section exists to prevent. Refusing costs the git
			// workspaces on this hub and nothing else; the dashboard, the
			// bind-mount executors and every non-git workload keep working.
			return unavailableWorkspaceSource()
		}
		return src
	}
	wrapped, err := gitproxycreds.New(src, s.reg, s.policy, s.ttl, execID, workspaceLeaseActor)
	if err == nil {
		wrapped.RenewEvery = workspaceSessionRenewEvery
	}
	if err != nil {
		fmt.Fprintf(os.Stderr,
			"ui: executor %s is NOT routed through the git proxy: %v\n", execID, err)
		if gitProxyRequired.Load() {
			// Same reasoning as the s == nil branch above, which this used to
			// contradict: returning src here hands the forge PAT to every
			// sandbox on this executor while the config says interception is
			// on. That the cause is a policy this process failed to validate
			// rather than a proxy that failed to start makes no difference to
			// what the sandbox ends up holding.
			return unavailableWorkspaceSource()
		}
		return src
	}
	return wrapped
}

// Close stops serving and drops every live session.
//
// A session that is not recorded is closed rather than merely abandoned, so
// the audit trail records why it ended. A recorded one — a lease-path session,
// standing on a lease the process adopting its run takes over — is suspended
// instead (Task 20383): its workload outlives this process on its executor, and
// closing it would turn the restart into a 401 for that workload's next fetch.
// Its record stays open, and the adopter restores it.
func (s *gitProxyService) Close() {
	if s == nil {
		return
	}
	if s.stopReaping != nil {
		s.stopReaping()
	}
	// A request held for an adoption gets its answer now, not after the
	// proxy's shutdown waited out the hold (Task 20383).
	abortSessionHolds()
	for _, sess := range s.reg.Sessions() {
		if sess.Durable() {
			if s.reg.Suspend(sess.ID, "the hub is shutting down") {
				releaseSuspendedSessions(ownerGitProxy, []string{sess.ID})
			}
			continue
		}
		s.reg.Close(sess.ID, "the hub is shutting down")
	}
	if s.proxy != nil {
		_ = s.proxy.Close()
	}
	s.certs.close()
	if s.auditDB != nil {
		_ = s.auditDB.Close()
	}
}

// unavailableWorkspaceSource refuses every workspace, for the hub that was
// told to intercept and could not. See gitproxycreds.Refusing for why it
// refuses rather than returning no source at all.
func unavailableWorkspaceSource() executor.WorkspaceCredentialSource {
	return gitproxycreds.Refusing("executors.git_proxy is enabled but the git interception " +
		"proxy is not running, so no workspace credential can be brokered; see the hub's " +
		"startup log for why it failed to start, or set executors.git_proxy.enabled: false " +
		"to provision workspaces by handing the forge credential to the sandbox as before")
}

// Addr reports where the proxy is listening, for diagnostics.
func (s *gitProxyService) Addr() string {
	if s == nil || s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// BaseURL reports what sandboxes are pointed at.
func (s *gitProxyService) BaseURL() string {
	if s == nil {
		return ""
	}
	return s.baseURL
}

// gitProxyAuditSink forwards the proxy's authorisation decisions to the hub's
// hash-chained audit trail, falling back to stderr when there is no database.
//
// push_denied is the row that matters: it is the only place a sandbox's
// attempt to reach a protected branch is written down, and nothing else in
// cloop would record it. The handler runs on the request goroutine, so it does
// only a single insert — a slow sink here would block a push.
func gitProxyAuditSink(db *statedb.DB) func(gitproxy.Event) {
	if db == nil {
		return func(e gitproxy.Event) {
			fmt.Fprintf(os.Stderr, "git-proxy: %s\n", e.String())
		}
	}
	return func(e gitproxy.Event) {
		// Only identifiers, ref names and reasons — the same fields
		// Event.String renders. gitproxy.Event has no field that could hold
		// credential material or object content, which is what makes this
		// safe to write to a table an operator exports.
		fields := map[string]any{
			"kind":       string(e.Kind),
			"session_id": e.SessionID,
			"repo":       e.RepoPath,
			"project_id": e.ProjectID,
			"task_id":    e.TaskID,
			"refs":       e.Refs,
			"detail":     e.Detail,
		}
		// A foreign read names the project whose repository it reads for
		// project_id's run (Task 20499).
		if e.ReadsProject != "" {
			fields["reads_project"] = e.ReadsProject
		}
		// A refusal by the push scan says which run, and where the push
		// carries what — objects and provenance, never the value (Task
		// 20436).
		if e.Scan != "" {
			fields["scan"] = e.Scan
			fields["run_id"] = e.RunID
		}
		if len(e.Findings) > 0 {
			fields["findings"] = e.Findings
		}
		payload, err := json.Marshal(fields)
		if err != nil {
			payload = []byte(`{}`)
		}
		if err := db.AppendAuditEvent(&statedb.AuditEvent{
			Timestamp:  e.At,
			Actor:      e.Actor,
			EventType:  string(auditaction.GitProxyEvent(string(e.Kind))),
			EntityType: "gitproxy",
			EntityID:   e.SessionID,
			Payload:    string(payload),
		}); err != nil {
			// A push must not fail because the audit sink did, but a decision
			// that went unrecorded has to be visible somewhere.
			fmt.Fprintf(os.Stderr, "git-proxy: audit write failed (%v) for: %s\n", err, e.String())
		}
	}
}
