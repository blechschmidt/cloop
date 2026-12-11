package ui

// A project's egress proxy configuration over REST (Task 20542):
//
//	GET    /api/projects/{idx}/egress                 the configuration, as the caller may see it
//	POST   /api/projects/{idx}/egress/bindings        bind a proxy-only credential to destinations
//	DELETE /api/projects/{idx}/egress/bindings/{id}   end a binding
//
// A project binds proxy-only credentials (egress_credential secrets, Task
// 20537) to destinations, and the hub's egress proxy presents them on its
// runs' requests there (Tasks 20538–20541). This is the view of that: where
// the proxy is and how this project's runs use it, each binding and what it
// reaches, the SSH relay's hosts, whether the executor's firewall lets the
// proxy take the runs to each bound destination, the sessions live now, and
// the newest credentials presented and refused.
//
// # Who sees what
//
// Everybody who may read the project sees its configuration. Nobody is ever
// sent a credential's value: the view is built from the bindings and the
// secrets' metadata, and opens no payload. What depends on the viewer:
//
//   - a credential's name and id: its owner's personal one to its owner, any
//     to a hub administrator, and a shared one to those who may see the
//     organisation's secrets (secret.grant or secret.request on the hub: the
//     inventory and the catalogue); anybody else sees the binding without
//     them;
//   - why a destination is outside the executor's firewall, which names the
//     executor's rules: to the project's config.write holders, as the
//     firewall card answers them;
//   - the controls: binding takes secret.own on the project for one's own
//     credential, and for a shared one secret.grant both on the project and
//     on the hub — the organisation's credentials are brokered by who may
//     grant them, as POST /api/grants holds them, and a role on one project
//     alone does not hand them to it; ending a binding is its credential's
//     owner's, or secret.revoke's on the project.
//
// # Writes
//
// Binding asks for a recent sign-in on a hub with single sign-on; ending one
// does not, as taking access away never does. Both are audited by the secret
// broker (egress_credential.bind and .unbind), and every dashboard showing the
// project is pushed its new configuration (egress_config_push.go).

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/egressbroker"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/fwpolicy"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretstore"
	"github.com/blechschmidt/cloop/pkg/sessionrecord"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// egressActivityLimit is how many injection rows, and how many proxy
// refusals, the view shows.
const egressActivityLimit = 20

// The modes a project's runs use the egress proxy in.
const (
	// egressModeOff: no binding and no egress grant; the runs do not use it.
	egressModeOff = "off"
	// egressModeGrant: a session under the project's egress grant, which the
	// bound destinations get their credentials on as well.
	egressModeGrant = "grant"
	// egressModeBindings: a session for the bindings alone; through the
	// proxy the runs reach the bound destinations and nothing else.
	egressModeBindings = "bindings_only"
	// egressModeRefused: the project binds credentials and its runs would be
	// refused, for the reasons the view names.
	egressModeRefused = "refused"
)

// egressConfigView is GET /api/projects/{idx}/egress, and each
// project_egress push.
type egressConfigView struct {
	Project string `json:"project"`
	Path    string `json:"path"`
	// Feature is set for a feature's entry, whose runs use its project's
	// bindings; Note says so.
	Feature bool   `json:"feature,omitempty"`
	Note    string `json:"note,omitempty"`

	Proxy egressProxyView `json:"proxy"`
	// Mode is one of the egressMode constants, and ModeNote the sentence
	// that says what it means for this project's runs.
	Mode     string `json:"mode"`
	ModeNote string `json:"mode_note"`
	// Blockers are why the runs would be refused, in mode refused.
	Blockers []string `json:"blockers,omitempty"`

	Executor *egressExecutorView   `json:"executor,omitempty"`
	Grant    *egressBoundGrantView `json:"grant,omitempty"`
	// CA describes the interception CA a run trusts for the bound https
	// hosts: one per session, so the fingerprints are the live sessions'.
	CA egressCAView `json:"ca"`

	Bindings []egressBindingView `json:"bindings"`
	SSHRelay []egressSSHView     `json:"ssh_relay"`
	Superset egressSupersetView  `json:"superset"`
	Sessions []egressSessionView `json:"sessions"`
	Activity []egressActivityRow `json:"activity"`

	// CanBind says the caller may bind a credential here, and Bindable lists
	// those they may bind; sent only with CanBind.
	CanBind  bool                 `json:"can_bind"`
	Bindable []egressBindableView `json:"bindable,omitempty"`
}

// egressProxyView is the hub's egress proxy, as this member hosts it.
type egressProxyView struct {
	// Enabled says executors.egress.enabled is set on this hub.
	Enabled bool `json:"enabled"`
	// Running says this member's proxy is listening.
	Running bool `json:"running"`
	// Endpoint is where a run is pointed when its executor has no route of
	// its own: the advertised address, or the bound one.
	Endpoint string `json:"endpoint,omitempty"`
	// Presents says the proxy can open the secret store, and so presents
	// proxy-only credentials at all.
	Presents bool   `json:"presents"`
	Note     string `json:"note,omitempty"`
}

type egressExecutorView struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

type egressBoundGrantView struct {
	ID      string `json:"id"`
	Summary string `json:"summary"`
}

type egressCAView struct {
	// Hosts are the https hosts a session's CA is constrained to: the
	// project's bound https destinations.
	Hosts []string `json:"hosts"`
	// Fingerprints are the SHA-256 fingerprints of the live sessions' CAs.
	Fingerprints []string `json:"fingerprints"`
}

// egressBindingView is one standing binding.
type egressBindingView struct {
	ID string `json:"id"`
	// SecretID and SecretName are left out, and NameHidden set, for a viewer
	// who may not see which credential it is.
	SecretID   string `json:"secret_id,omitempty"`
	SecretName string `json:"secret_name,omitempty"`
	NameHidden bool   `json:"name_hidden,omitempty"`
	Scheme     string `json:"scheme,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	// Owner is the personal credential's owner; empty for a shared one.
	Owner     string    `json:"owner,omitempty"`
	Personal  bool      `json:"personal,omitempty"`
	Mine      bool      `json:"mine,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
	// State is active, suspended or unusable; StateNote says why it is not
	// active.
	State      string `json:"state"`
	StateNote  string `json:"state_note,omitempty"`
	ExpiryNote string `json:"expiry_note,omitempty"`

	Destinations []egressDestView `json:"destinations"`
	CanUnbind    bool             `json:"can_unbind"`
}

// egressDestView is one destination of a binding.
type egressDestView struct {
	URL        string   `json:"url"`
	Scheme     string   `json:"scheme"`
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	PathPrefix string   `json:"path_prefix,omitempty"`
	Methods    []string `json:"methods,omitempty"`
	// Flags are the options set on it: websocket, cleartext, commands,
	// agent_forwarding, x11_forwarding, port_forwarding.
	Flags    []string        `json:"flags,omitempty"`
	Branches []string        `json:"branches,omitempty"`
	Reach    egressReachView `json:"reach"`
}

// egressReachView is the firewall superset check for one destination: how a
// run reaches it through the proxy, or that dispatch would refuse it.
type egressReachView struct {
	OK bool `json:"ok"`
	// Via is grant, firewall or unfiltered when OK.
	Via    string `json:"via,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// egressSSHView is one host the SSH relay logs in to for the project's runs.
type egressSSHView struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	BindingID string `json:"binding_id"`
	// Pin is how the credential verifies the server: known_hosts or
	// host_key, when the viewer may see which credential it is.
	Pin string `json:"pin,omitempty"`
}

// egressSupersetView sums the firewall superset check up.
type egressSupersetView struct {
	Executor string `json:"executor,omitempty"`
	// Name is the level that bounds the executor, for config.write holders.
	Name       string `json:"name,omitempty"`
	Unfiltered bool   `json:"unfiltered,omitempty"`
	OK         bool   `json:"ok"`
	Refused    int    `json:"refused"`
	Note       string `json:"note,omitempty"`
}

// egressSessionView is one live proxy session of the project's runs.
type egressSessionView struct {
	ID            string    `json:"id"`
	RunID         string    `json:"run_id,omitempty"`
	TaskID        string    `json:"task_id,omitempty"`
	ExecutorID    string    `json:"executor_id,omitempty"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	GrantID       string    `json:"grant_id,omitempty"`
	BindingsOnly  bool      `json:"bindings_only,omitempty"`
	Bound         []string  `json:"bound,omitempty"`
	SSHHosts      []string  `json:"ssh_hosts,omitempty"`
	CAFingerprint string    `json:"ca_fingerprint,omitempty"`
	BytesUp       int64     `json:"bytes_up"`
	BytesDown     int64     `json:"bytes_down"`
	Requests      int64     `json:"requests,omitempty"`
	// Here says this member serves it; another member's sessions are read
	// from their records.
	Here bool `json:"here,omitempty"`
}

// egressActivityRow is one entry of the project's egress log.
type egressActivityRow struct {
	At time.Time `json:"at"`
	// Kind is injected, refused (a credential asked for and not presented)
	// or proxy_refused (a connection or request the proxy refused).
	Kind        string `json:"kind"`
	Host        string `json:"host,omitempty"`
	Port        int    `json:"port,omitempty"`
	Destination string `json:"destination,omitempty"`
	BindingID   string `json:"binding_id,omitempty"`
	SecretName  string `json:"secret_name,omitempty"`
	NameHidden  bool   `json:"name_hidden,omitempty"`
	Reason      string `json:"reason,omitempty"`
	RunID       string `json:"run_id,omitempty"`
	TaskID      string `json:"task_id,omitempty"`
}

// egressBindableView is a credential the caller may bind here.
type egressBindableView struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Scheme        string   `json:"scheme"`
	Protocol      string   `json:"protocol"`
	Personal      bool     `json:"personal,omitempty"`
	SSHPin        string   `json:"ssh_pin,omitempty"`
	SSHHosts      []string `json:"ssh_hosts,omitempty"`
	TokenEndpoint string   `json:"token_endpoint,omitempty"`
	// Bound says it is bound here already: the broker takes one binding per
	// credential and project.
	Bound bool `json:"bound,omitempty"`
}

// ── who is looking ───────────────────────────────────────────────────────────

// egressViewer is who a configuration is rendered for.
type egressViewer struct {
	// identity is the viewer's owner key, normalised; "" without sign-on.
	identity string
	// admin: user.manage on the hub, which sees every credential's name.
	admin bool
	// sharedNames: may see the names of the organisation's shared secrets.
	sharedNames bool
	// firewallDetail: config.write on the project.
	firewallDetail bool
	// bindOwn: secret.own on the project. bindShared: secret.grant on the
	// project and on the hub.
	bindOwn    bool
	bindShared bool
	// unbindAny: secret.revoke on the project.
	unbindAny bool
	// grantDetail: may read the project's egress grant — its id and what it
	// opens — as the grants list and the firewall card answer it: the
	// organisation's secrets' readers, or config.write on the project.
	grantDetail bool
}

// egressViewerFor is the viewer a caller holding g, signed in as identity, is
// for the project entry names.
func (s *Server) egressViewerFor(g *grant, identity string, entry multiui.ProjectEntry) egressViewer {
	global := g.decide(authz.GlobalScope)
	proj := g.decide(s.entryScope(entry))
	v := egressNamesViewer(global, identity)
	v.firewallDetail = proj.Allows(authz.PermConfigWrite)
	v.bindOwn = proj.Allows(authz.PermSecretOwn)
	v.bindShared = proj.Allows(authz.PermSecretGrant) && global.Allows(authz.PermSecretGrant)
	v.unbindAny = proj.Allows(authz.PermSecretRevoke)
	v.grantDetail = global.Allows(authz.PermSecretGrant) || proj.Allows(authz.PermConfigWrite)
	return v
}

// egressNamesViewer is the hub-wide part of a viewer, which is all that
// decides whose credentials' names it may see.
func egressNamesViewer(global authz.Decision, identity string) egressViewer {
	return egressViewer{
		identity:    secretbroker.NormalizeOwner(identity),
		admin:       global.Allows(authz.PermUserManage),
		sharedNames: global.Allows(authz.PermSecretGrant) || global.Allows(authz.PermSecretRequest),
	}
}

// egressRequestViewer is egressViewerFor for a request.
func (s *Server) egressRequestViewer(r *http.Request, entry multiui.ProjectEntry) egressViewer {
	return s.egressViewerFor(s.grantFor(r), s.secretViewer(r).Identity, entry)
}

// shownReason is a proxy's reason as v may read it: "" when it quotes the
// name of a proxy-only credential v may not see. The proxy's refusals name
// the credential they could not present.
func (v egressViewer) shownReason(reason string, secrets map[string]secretbroker.Secret) string {
	if reason == "" || v.admin {
		return reason
	}
	for _, sec := range secrets {
		if sec.Name != "" && !v.seesOwner(sec.Owner) && strings.Contains(reason, sec.Name) {
			return ""
		}
	}
	return reason
}

// egressCredentialsIn is the proxy-only credentials in store, by id.
func egressCredentialsIn(store *secretstore.Store) (map[string]secretbroker.Secret, error) {
	all, err := store.ListSecrets()
	if err != nil {
		return nil, fmt.Errorf("read the hub's secrets: %w", err)
	}
	out := map[string]secretbroker.Secret{}
	for _, sec := range all {
		if sec.Kind == secretbroker.KindEgressCredential {
			out[sec.ID] = sec
		}
	}
	return out, nil
}

// hideEgressNames clears the reasons of the proxy refusals in rows that
// quote the name of a proxy-only credential the caller may not see, as the
// project's Egress proxy section does. When the names cannot be read, no
// reason is shown.
func (s *Server) hideEgressNames(r *http.Request, rows []egressView) {
	quoted := false
	for _, e := range rows {
		quoted = quoted || e.Reason != ""
	}
	if !quoted {
		return
	}
	v := egressNamesViewer(s.grantFor(r).decide(authz.GlobalScope), s.secretViewer(r).Identity)
	if v.admin {
		return
	}
	var secrets map[string]secretbroker.Secret
	db, err := s.controlPlaneDB()
	if err == nil {
		var store *secretstore.Store
		if store, err = secretstore.New(db); err == nil {
			secrets, err = egressCredentialsIn(store)
		}
		db.Close()
	}
	for i := range rows {
		if err != nil {
			rows[i].Reason = ""
			continue
		}
		rows[i].Reason = v.shownReason(rows[i].Reason, secrets)
	}
}

// seesOwner reports whether the viewer may know which credential a binding
// owned by owner presents ("" for a shared one).
func (v egressViewer) seesOwner(owner string) bool {
	if v.admin {
		return true
	}
	if o := secretbroker.NormalizeOwner(owner); o != "" {
		return v.identity != "" && o == v.identity
	}
	return v.sharedNames
}

// mayBindSecret reports whether the viewer may bind sec here.
func (v egressViewer) mayBindSecret(sec secretbroker.Secret) bool {
	if sec.Personal() {
		return v.bindOwn && sec.OwnedBy(v.identity)
	}
	return v.bindShared
}

// ── what every viewer's view is made from ────────────────────────────────────

// egressBase is a project's configuration before it is rendered for anyone:
// read once per request, and once per push round for every dashboard showing
// the project.
type egressBase struct {
	entry   multiui.ProjectEntry
	project string

	proxy egressProxyView
	// standing are the project's standing bindings, oldest first.
	standing []secretbroker.InjectionBinding
	// secrets are the egress_credential secrets on the hub, by id: the
	// bindings' and the candidates to bind.
	secrets map[string]secretbroker.Secret

	ex    executor.Executor
	grant *egressbroker.Grant
	// verdicts are the firewall superset check of each active binding's
	// destinations, keyed by egressVerdictKey.
	verdicts     map[string]reachVerdict
	supersetName string
	unfiltered   bool
	supersetErr  string
	blockers     []string

	sessions []egressSessionView
	activity []statedb.EgressActivity
}

func egressVerdictKey(bindingID string, d secretbroker.Destination) string {
	return bindingID + "\x00" + d.String()
}

// egressBaseFor reads entry's configuration. A control plane with no database
// yet has no bindings, grants or sessions.
func (s *Server) egressBaseFor(entry multiui.ProjectEntry) (*egressBase, error) {
	b := &egressBase{
		entry:   entry,
		project: secretbroker.NormalizeProjectID(policyProjectPath(entry.Path)),
		secrets: map[string]secretbroker.Secret{},
	}
	b.proxy = hostedEgressProxyView()

	b.ex = projectExecutorFor(b.project)
	var db *statedb.DB
	if _, err := os.Stat(state.DBPath(s.WorkDir)); err == nil {
		h, err := s.controlPlaneDB()
		if err != nil {
			return nil, err
		}
		db = h
		defer db.Close()
	}
	if db != nil {
		store, err := secretstore.New(db)
		if err != nil {
			return nil, err
		}
		standing, err := store.ListProjectInjectionBindings(b.project)
		if err != nil {
			return nil, fmt.Errorf("read the project's credential bindings: %w", err)
		}
		for _, ib := range standing {
			if secretbroker.NormalizeProjectID(ib.ProjectID) == b.project && ib.Standing() {
				b.standing = append(b.standing, ib)
			}
		}
		sort.SliceStable(b.standing, func(i, j int) bool {
			if !b.standing[i].CreatedAt.Equal(b.standing[j].CreatedAt) {
				return b.standing[i].CreatedAt.Before(b.standing[j].CreatedAt)
			}
			return b.standing[i].ID < b.standing[j].ID
		})
		if b.secrets, err = egressCredentialsIn(store); err != nil {
			return nil, err
		}
		if b.ex != nil {
			grants, gerr := readEgressGrantsFrom(db)
			if gerr == nil {
				rec, _ := recordedExecutor(db, b.ex)
				req := secretbroker.NewRequester(rec, secretbroker.RequestScope{ProjectID: b.project})
				b.grant = pickEgressGrant(grants, req, "", time.Now()).active
			}
		}
		b.sessions = projectEgressSessions(db, b.project)
		// A project that binds nothing, holds no grant and has no session
		// uses no proxy: its log is not read on every render.
		if len(b.standing) > 0 || b.grant != nil || len(b.sessions) > 0 {
			if rows, aerr := db.ProjectEgressActivity(b.project, egressActivityLimit); aerr == nil {
				b.activity = rows
			}
		}
	} else {
		b.sessions = projectEgressSessions(nil, b.project)
	}
	b.checkReach()
	b.blockers = b.dispatchBlockers()
	return b, nil
}

// hostedEgressProxyView describes this member's egress proxy.
func hostedEgressProxyView() egressProxyView {
	v := egressProxyView{Enabled: egressProxyWanted.Load()}
	svc := activeEgressProxy()
	if svc == nil {
		v.Note = egressProxyUnavailable()
		return v
	}
	v.Running = true
	v.Endpoint = svc.defaultEndpoint()
	v.Presents = svc.injector != nil
	if !v.Presents {
		v.Note = "the hub's egress proxy cannot open the secret store, so it presents no proxy-only credentials: " +
			"start the hub with its sealing key"
	}
	return v
}

// activeBindings are the base's bindings that present now.
func (b *egressBase) activeBindings() []secretbroker.InjectionBinding {
	var out []secretbroker.InjectionBinding
	for _, ib := range b.standing {
		if ib.Active() {
			out = append(out, ib)
		}
	}
	return out
}

// checkReach is the firewall superset check of every active destination,
// against the executor the project's runs land on and the project's egress
// grant — the check dispatch makes (bindingReach).
func (b *egressBase) checkReach() {
	b.verdicts = map[string]reachVerdict{}
	active := b.activeBindings()
	if len(active) == 0 {
		return
	}
	viaGrant, direct, name, err := bindingReachInputs(b.ex, b.grant)
	if err != nil {
		b.supersetErr = err.Error()
	}
	b.supersetName, b.unfiltered = name, direct.Unfiltered
	for _, ib := range active {
		for _, d := range ib.Destinations {
			var v reachVerdict
			if err != nil {
				v = reachVerdict{why: "the executor's firewall superset could not be read: " + err.Error()}
			} else {
				v = boundDestinationReach(d, viaGrant, direct)
			}
			b.verdicts[egressVerdictKey(ib.ID, d)] = v
		}
	}
}

// dispatchBlockers are why a run of the project would be refused now, as
// dispatch (applyBindingEgress) would say it, or nil. Only for a project that
// binds credentials: one that does not is never refused for them. The route
// to the proxy and the coexistence with the hub's other proxies depend on the
// run itself, and are checked when it starts.
func (b *egressBase) dispatchBlockers() []string {
	active := b.activeBindings()
	if len(active) == 0 {
		return nil
	}
	var out []string
	switch {
	case !b.proxy.Running:
		out = append(out, b.proxy.Note)
	case !b.proxy.Presents:
		out = append(out, b.proxy.Note)
	}
	if b.ex == nil {
		return append(out, "no executor resolves for this project")
	}
	if !b.ex.Capabilities().NetworkEgress {
		out = append(out, "executor "+b.ex.ID()+" gives its sandboxes no network, so there is no route to the proxy")
	}
	var trust bool
	for _, ib := range active {
		for _, d := range ib.Destinations {
			if d.Scheme == secretbroker.ProtocolHTTPS || d.Scheme == secretbroker.ProtocolSSH {
				trust = true
			}
			if v, ok := b.verdicts[egressVerdictKey(ib.ID, d)]; ok && !v.ok {
				out = append(out, fmt.Sprintf("%s (binding %s) is out of reach: %s", d, ib.ID, v.why))
			}
		}
	}
	if trust {
		if why, _ := egressTrustUndeliverable(b.ex); why != "" {
			out = append(out, why)
		}
	}
	return out
}

// mode says how the project's runs use the proxy, naming the grant for a
// viewer who may read it.
func (b *egressBase) mode(v egressViewer) (string, string) {
	grant := "the project's egress grant"
	if b.grant != nil && v.grantDetail {
		grant = "egress grant " + b.grant.ID
	}
	active := len(b.activeBindings())
	switch {
	case active == 0 && b.grant == nil:
		if len(b.standing) > 0 {
			return egressModeOff, "Its bindings are suspended, so this project's runs present no credential and do not use the egress proxy."
		}
		return egressModeOff, "This project binds no credential and holds no egress grant, so its runs do not use the egress proxy."
	case len(b.blockers) > 0:
		return egressModeRefused, "This project binds credentials the hub cannot give its runs now, so a run is refused until what is named is fixed."
	case active == 0:
		return egressModeGrant, "Runs get a proxy session under " + grant + ". No credential is bound, so the proxy presents none."
	case b.grant != nil:
		return egressModeGrant, "Runs get a proxy session under " + grant + ", and the proxy presents the bound credentials on their requests to the bound destinations."
	}
	return egressModeBindings, "Runs get a proxy session for the bound credentials alone: through the proxy they reach the bound destinations and nothing else, and the proxy presents the credentials there."
}

// ── rendering ────────────────────────────────────────────────────────────────

// egressViewFor renders b for v. The GET answers with it and each push sends
// each dashboard what it makes for that dashboard's credential, so the two
// cannot disagree about what is shown to whom.
func egressViewFor(b *egressBase, v egressViewer) egressConfigView {
	out := egressConfigView{
		Project: b.entry.Name, Path: b.entry.Path,
		Proxy:    b.proxy,
		Bindings: []egressBindingView{}, SSHRelay: []egressSSHView{}, Sessions: []egressSessionView{},
		Activity: []egressActivityRow{},
		CA:       egressCAView{Hosts: []string{}, Fingerprints: []string{}},
	}
	if b.entry.IsFeature() {
		out.Feature = true
		out.Note = "A feature's runs use the credentials its project binds; bind and unbind them on the project."
	}
	out.Mode, out.ModeNote = b.mode(v)
	if out.Mode == egressModeRefused {
		out.Blockers = egressBlockersFor(b, v)
	}
	if b.ex != nil {
		out.Executor = &egressExecutorView{ID: b.ex.ID(), Kind: b.ex.Kind()}
	}
	if b.grant != nil && v.grantDetail {
		out.Grant = &egressBoundGrantView{ID: b.grant.ID, Summary: b.grant.Summary()}
	}

	byID := map[string]secretbroker.InjectionBinding{}
	refused := 0
	caHosts := map[string]bool{}
	for _, ib := range b.standing {
		byID[ib.ID] = ib
		bv := egressBindingFor(b, ib, v)
		for _, dv := range bv.Destinations {
			if ib.Active() && !dv.Reach.OK {
				refused++
			}
		}
		if ib.Active() {
			for _, d := range ib.Destinations {
				switch d.Scheme {
				case secretbroker.ProtocolHTTPS:
					caHosts[d.Host] = true
				case secretbroker.ProtocolSSH:
					ssh := egressSSHView{Host: d.Host, Port: d.Port, BindingID: ib.ID}
					if sec, ok := b.secrets[ib.SecretID]; ok && v.seesOwner(ib.Owner) {
						ssh.Pin = strings.TrimSpace(sec.Metadata[secretbroker.MetaEgressSSHPin])
					}
					out.SSHRelay = append(out.SSHRelay, ssh)
				}
			}
		}
		out.Bindings = append(out.Bindings, bv)
	}
	for h := range caHosts {
		out.CA.Hosts = append(out.CA.Hosts, h)
	}
	sort.Strings(out.CA.Hosts)

	out.Superset = egressSupersetView{OK: refused == 0, Refused: refused, Unfiltered: b.unfiltered}
	if b.ex != nil {
		out.Superset.Executor = b.ex.ID()
	}
	if v.firewallDetail {
		out.Superset.Name = b.supersetName
	}
	switch {
	case len(b.activeBindings()) == 0:
		out.Superset.Note = "No credential is bound, so there is nothing for the proxy to reach."
	case b.unfiltered:
		out.Superset.Note = "The executor's sandboxes reach the network unfiltered, so the proxy may take its runs to every bound destination."
	case refused == 0:
		out.Superset.Note = "Every bound destination is inside the executor's firewall superset or named by the project's egress grant."
	case refused == 1:
		out.Superset.Note = "One bound destination is outside the executor's firewall superset and no egress grant names it: a run is refused until it is."
	default:
		out.Superset.Note = fmt.Sprintf("%d bound destinations are outside the executor's firewall superset and no egress grant names them: a run is refused until they are.", refused)
	}

	for _, sv := range b.sessions {
		if !v.grantDetail {
			sv.GrantID = ""
		}
		out.Sessions = append(out.Sessions, sv)
		if sv.CAFingerprint != "" {
			out.CA.Fingerprints = append(out.CA.Fingerprints, sv.CAFingerprint)
		}
	}

	for _, a := range b.activity {
		out.Activity = append(out.Activity, egressActivityFor(b, a, byID, v))
	}

	out.CanBind = !b.entry.IsFeature() && (v.bindOwn || v.bindShared)
	if out.CanBind {
		bound := map[string]bool{}
		for _, ib := range b.standing {
			bound[ib.SecretID] = true
		}
		for _, sec := range b.secrets {
			if !v.mayBindSecret(sec) {
				continue
			}
			out.Bindable = append(out.Bindable, egressBindableFor(sec, bound[sec.ID]))
		}
		sort.Slice(out.Bindable, func(i, j int) bool { return out.Bindable[i].Name < out.Bindable[j].Name })
	}
	return out
}

// egressBlockersFor is b's blockers as v may read them: a destination's
// detail names the executor's rules, so it goes to config.write holders and
// everyone else is told it is out of reach.
func egressBlockersFor(b *egressBase, v egressViewer) []string {
	if v.firewallDetail {
		return append([]string(nil), b.blockers...)
	}
	out := make([]string, 0, len(b.blockers))
	for _, line := range b.blockers {
		if i := strings.Index(line, " is out of reach: "); i >= 0 {
			line = line[:i] + " is outside the executor's firewall superset, and no egress grant of the project names it"
		}
		out = append(out, line)
	}
	return out
}

// egressBindingFor renders one binding for v.
func egressBindingFor(b *egressBase, ib secretbroker.InjectionBinding, v egressViewer) egressBindingView {
	bv := egressBindingView{
		ID: ib.ID, Owner: ib.Owner, Personal: ib.Personal(),
		Mine:      ib.Personal() && v.identity != "" && secretbroker.NormalizeOwner(ib.Owner) == v.identity,
		CreatedAt: ib.CreatedAt, CreatedBy: ib.CreatedBy, State: "active",
		Destinations: []egressDestView{},
	}
	sec, have := b.secrets[ib.SecretID]
	if v.seesOwner(ib.Owner) {
		bv.SecretID = ib.SecretID
		if have {
			bv.SecretName = sec.Name
		}
	} else {
		bv.NameHidden = true
	}
	if have {
		if scheme, err := secretbroker.EgressCredentialScheme(sec); err == nil {
			bv.Scheme, bv.Protocol = string(scheme), scheme.Protocol()
		}
		if end, ok := secretbroker.EgressCredentialNotAfter(sec); ok {
			bv.ExpiryNote = secretbroker.CertificateExpiryNote(end, time.Now())
		}
	}
	switch {
	case !ib.SuspendedAt.IsZero():
		bv.State = "suspended"
		bv.StateNote = "suspended " + ib.SuspendedAt.UTC().Format(time.RFC3339) + ": its owner was deactivated at the identity provider"
	case !have:
		bv.State = "unusable"
		bv.StateNote = "its credential no longer exists, so the proxy refuses to present it"
	}
	bv.CanUnbind = v.admin || v.unbindAny || (bv.Mine && v.bindOwn)
	for _, d := range ib.Destinations {
		dv := egressDestView{
			URL: destinationURL(d), Scheme: d.Scheme, Host: d.Host, Port: d.Port, PathPrefix: d.PathPrefix,
			Methods: d.Methods, Branches: d.Branches,
		}
		for _, f := range []struct {
			on   bool
			name string
		}{
			{d.WebSocket, "websocket"}, {d.Cleartext, "cleartext"}, {d.Commands, "commands"},
			{d.AgentForwarding, "agent_forwarding"}, {d.X11Forwarding, "x11_forwarding"}, {d.PortForwarding, "port_forwarding"},
		} {
			if f.on {
				dv.Flags = append(dv.Flags, f.name)
			}
		}
		if ib.Active() {
			verdict := b.verdicts[egressVerdictKey(ib.ID, d)]
			dv.Reach = egressReachView{OK: verdict.ok, Via: verdict.via}
			switch {
			case verdict.ok:
			case v.firewallDetail:
				dv.Reach.Detail = verdict.why
			default:
				dv.Reach.Detail = "outside the executor's firewall superset, and no egress grant of the project names it"
			}
		}
		bv.Destinations = append(bv.Destinations, dv)
	}
	return bv
}

// destinationURL is a destination as a URL: scheme, host, port and path, with
// the methods and flags left to their own fields.
func destinationURL(d secretbroker.Destination) string {
	host := d.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return d.Scheme + "://" + host + ":" + strconv.Itoa(d.Port) + d.PathPrefix
}

// egressActivityFor renders one log row for v. A row about a credential the
// viewer may not see loses its name, and its reason, which may quote it.
func egressActivityFor(b *egressBase, a statedb.EgressActivity, byID map[string]secretbroker.InjectionBinding,
	v egressViewer) egressActivityRow {
	row := egressActivityRow{
		At: a.At, Host: a.Host, Port: a.Port, BindingID: a.BindingID,
		Reason: v.shownReason(a.Reason, b.secrets), RunID: a.RunID, TaskID: a.TaskID,
	}
	switch a.Action {
	case string(secretbroker.ActionEgressCredentialUse):
		row.Kind = "injected"
		row.Destination = a.Constraints
	case string(secretbroker.ActionEgressCredentialRefuse):
		row.Kind = "refused"
		row.Destination = a.Constraints
	default:
		row.Kind = "proxy_refused"
		return row
	}
	// Whose credential it was: the binding's, when it still stands, else the
	// secret's. The name is the secret's own — the trail redacts it.
	owner, known, secretID := "", false, a.SecretID
	if ib, ok := byID[a.BindingID]; ok {
		owner, known = ib.Owner, true
		if secretID == "" {
			secretID = ib.SecretID
		}
	}
	sec, haveSec := b.secrets[secretID]
	if haveSec && !known {
		owner, known = sec.Owner, true
	}
	if (known && v.seesOwner(owner)) || v.admin {
		if haveSec {
			row.SecretName = sec.Name
		}
		return row
	}
	row.NameHidden = true
	row.Reason = ""
	return row
}

// egressBindableFor describes a credential for the bind dialog.
func egressBindableFor(sec secretbroker.Secret, bound bool) egressBindableView {
	out := egressBindableView{ID: sec.ID, Name: sec.Name, Personal: sec.Personal(), Bound: bound}
	if scheme, err := secretbroker.EgressCredentialScheme(sec); err == nil {
		out.Scheme, out.Protocol = string(scheme), scheme.Protocol()
	}
	out.SSHPin = strings.TrimSpace(sec.Metadata[secretbroker.MetaEgressSSHPin])
	out.TokenEndpoint = strings.TrimSpace(sec.Metadata[secretbroker.MetaEgressTokenEndpoint])
	var entries []struct {
		Patterns []string `json:"patterns"`
	}
	if raw := sec.Metadata[secretbroker.MetaEgressSSHHosts]; raw != "" && json.Unmarshal([]byte(raw), &entries) == nil {
		for _, e := range entries {
			for _, p := range e.Patterns {
				if strings.HasPrefix(p, "|1|") {
					p = "(a hashed host)"
				}
				out.SSHHosts = append(out.SSHHosts, p)
			}
		}
	}
	return out
}

// ── sessions ─────────────────────────────────────────────────────────────────

// projectEgressSessions lists the live proxy sessions of a project's runs:
// this member's from memory, with their counters as they stand, and every
// other member's from their records.
func projectEgressSessions(db *statedb.DB, project string) []egressSessionView {
	seen := map[string]bool{}
	var out []egressSessionView
	for _, egr := range liveEgress.snapshot() {
		sess := egr.sess
		if sess == nil || sess.Closed() || secretbroker.NormalizeProjectID(policyProjectPath(egr.workDir)) != project {
			continue
		}
		v := egressSessionView{
			ID: sess.ID, RunID: sess.RunID, TaskID: sess.TaskID, ExecutorID: sess.ExecutorID,
			IssuedAt: sess.IssuedAt, ExpiresAt: sess.ExpiresAt(), GrantID: sess.GrantID,
			BindingsOnly: sess.BindingsOnly(), SSHHosts: sess.SSHRelayHosts(),
			CAFingerprint: certFingerprint(sess.InterceptCertPEM()),
			BytesUp:       sess.BytesUp(), BytesDown: sess.BytesDown(), Requests: sess.Requests(), Here: true,
		}
		for _, d := range sess.BoundReach() {
			v.Bound = append(v.Bound, d.String())
		}
		seen[v.ID] = true
		out = append(out, v)
	}
	if db != nil {
		rows, err := db.ListProxySessions(statedb.ProxySessionFilter{Kind: statedb.ProxySessionEgress, OpenOnly: true})
		if err == nil {
			now := time.Now()
			for _, row := range rows {
				if seen[row.SessionID] || secretbroker.NormalizeProjectID(row.ProjectID) != project ||
					(!row.ExpiresAt.IsZero() && row.ExpiresAt.Before(now)) {
					continue
				}
				v := egressSessionView{
					ID: row.SessionID, RunID: row.RunID, TaskID: row.TaskID, ExecutorID: row.ExecutorID,
					IssuedAt: row.IssuedAt, ExpiresAt: row.ExpiresAt, GrantID: row.GrantID,
				}
				var scope sessionrecord.EgressScope
				if json.Unmarshal([]byte(row.Scope), &scope) == nil {
					v.SSHHosts = scope.SSHHosts
					v.CAFingerprint = certFingerprint([]byte(scope.InterceptCA))
					for _, d := range scope.Bound {
						v.Bound = append(v.Bound, d.String())
					}
					v.BindingsOnly = row.GrantID == "" && len(scope.Bound) > 0
				}
				var c egressbroker.SessionCounters
				if json.Unmarshal([]byte(row.Counters), &c) == nil {
					v.BytesUp, v.BytesDown, v.Requests = c.BytesUp, c.BytesDown, c.Requests
				}
				out = append(out, v)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].IssuedAt.After(out[j].IssuedAt) })
	return out
}

// certFingerprint is the SHA-256 fingerprint of a PEM certificate, as
// `openssl x509 -fingerprint -sha256` prints it; "" for none.
func certFingerprint(pemBytes []byte) string {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return ""
	}
	sum := sha256.Sum256(block.Bytes)
	parts := make([]string, len(sum))
	for i, c := range sum {
		parts[i] = fmt.Sprintf("%02X", c)
	}
	return "SHA256:" + strings.Join(parts, ":")
}

// ── reach ────────────────────────────────────────────────────────────────────

// reachVerdict is how a run reaches one bound destination through the proxy,
// or why it cannot.
type reachVerdict struct {
	ok bool
	// via is grant, firewall or unfiltered.
	via string
	why string
}

// bindingReachInputs are what a bound destination is checked against: the
// project's egress grant, and the firewall superset of the executor its runs
// land on — nothing at all when no executor resolves.
func bindingReachInputs(ex executor.Executor, grant *egressbroker.Grant) (viaGrant, direct secretbroker.ProjectReach,
	supersetName string, err error) {
	if grant != nil {
		viaGrant.Egress = []secretbroker.EgressReach{{GrantID: grant.ID, Hosts: grant.Hosts, CIDRs: grant.CIDRs,
			Ports: grant.Ports}}
	}
	if ex == nil {
		return viaGrant, direct, "", nil
	}
	superset, supersetName, err := fwpolicy.Superset(ex)
	if err != nil {
		return viaGrant, direct, "", err
	}
	return viaGrant, secretbroker.ProjectReach{Unfiltered: superset == nil, Firewall: superset}, supersetName, nil
}

// boundDestinationReach checks one bound destination: named by the grant,
// else — never for an address the proxy refuses without a grant's CIDR —
// inside the executor's firewall superset.
func boundDestinationReach(d secretbroker.Destination, viaGrant, direct secretbroker.ProjectReach) reachVerdict {
	// An address the proxy refuses without a grant's CIDR is reached through
	// one of those alone, whatever the grant's hosts say: the proxy's own
	// address check (CheckAddr) waives the block for a CIDR and nothing else.
	if a, err := netip.ParseAddr(d.Host); err == nil {
		if why := egressbroker.BlockReason(a); why != "" {
			for _, g := range viaGrant.Egress {
				if prefixesContain(g.CIDRs, a) && hasPort(g.Ports, d.Port) {
					return reachVerdict{ok: true, via: "grant"}
				}
			}
			return reachVerdict{why: fmt.Sprintf("%s is a %s address: the egress proxy presents credentials from "+
				"the hub's network, not the run's, and reaches such an address only where the project's egress "+
				"grant names its CIDR", d, why)}
		}
	}
	if ok, _ := viaGrant.Reaches(d); ok {
		return reachVerdict{ok: true, via: "grant"}
	}
	if ok, why := direct.Reaches(d); !ok {
		return reachVerdict{why: why}
	}
	if direct.Unfiltered {
		return reachVerdict{ok: true, via: "unfiltered"}
	}
	return reachVerdict{ok: true, via: "firewall"}
}

// prefixesContain reports whether any of cidrs contains a.
func prefixesContain(cidrs []string, a netip.Addr) bool {
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil && p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

func hasPort(ports []int, port int) bool {
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

// ── handlers ─────────────────────────────────────────────────────────────────

// handleProjectEgress serves GET /api/projects/{idx}/egress.
func (s *Server) handleProjectEgress(w http.ResponseWriter, r *http.Request) {
	entry, ok := s.projectAtIdx(w, r)
	if !ok {
		return
	}
	b, err := s.egressBaseFor(entry)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, secretbroker.RedactString(err.Error())))
		return
	}
	jsonOK(w, egressViewFor(b, s.egressRequestViewer(r, entry)))
}

// egressDestinationInput is one destination of a bind request: a URL with
// the options beside it, or the fields themselves.
type egressDestinationInput struct {
	URL string `json:"url,omitempty"`
	secretbroker.Destination
}

// egressBindRequest is POST /api/projects/{idx}/egress/bindings.
type egressBindRequest struct {
	// Secret is the egress_credential secret's id or name.
	Secret       string                   `json:"secret"`
	Destinations []egressDestinationInput `json:"destinations"`
	// Path, when set, is the path of the project the caller means: a list
	// that moved since the caller read it would otherwise put {idx} on
	// another project, and the credential with it.
	Path string `json:"path,omitempty"`
}

// destination turns the input into a destination for the broker to validate.
func (in egressDestinationInput) destination() (secretbroker.Destination, error) {
	if strings.TrimSpace(in.URL) == "" {
		return in.Destination, nil
	}
	raw := strings.TrimSpace(in.URL)
	scheme, rest, _ := strings.Cut(raw, "://")
	if strings.EqualFold(scheme, secretbroker.ProtocolHTTP) {
		// ParseDestination normalizes as it parses, and an http destination
		// is valid only marked cleartext, which a URL cannot say: parse it as
		// https and mark it after.
		d, err := secretbroker.ParseDestination("https://"+rest, in.Methods...)
		if err != nil {
			return secretbroker.Destination{}, err
		}
		d.Scheme, d.Cleartext, d.WebSocket = secretbroker.ProtocolHTTP, in.Cleartext, in.WebSocket
		if !urlNamesPort(rest) {
			d.Port = 80
		}
		if in.PathPrefix != "" {
			d.PathPrefix = in.PathPrefix
		}
		return d.Normalize()
	}
	d, err := secretbroker.ParseDestination(raw, in.Methods...)
	if err != nil {
		return secretbroker.Destination{}, err
	}
	if in.PathPrefix != "" {
		if d.PathPrefix != "" && d.PathPrefix != in.PathPrefix {
			return secretbroker.Destination{}, fmt.Errorf("%w: %s names a path and path_prefix names another",
				secretbroker.ErrInvalidBinding, in.URL)
		}
		d.PathPrefix = in.PathPrefix
	}
	d.Cleartext, d.WebSocket = in.Cleartext || d.Cleartext, in.WebSocket
	d.AgentForwarding, d.X11Forwarding, d.PortForwarding = in.AgentForwarding, in.X11Forwarding, in.PortForwarding
	d.Commands, d.Branches = in.Commands, in.Branches
	return d, nil
}

// urlNamesPort reports whether the authority of a URL's rest — what follows
// "scheme://" — names a port.
func urlNamesPort(rest string) bool {
	authority := rest
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority = rest[:i]
	}
	if strings.HasPrefix(authority, "[") {
		return strings.Contains(authority, "]:")
	}
	return strings.Contains(authority, ":")
}

// handleProjectEgressBind serves POST /api/projects/{idx}/egress/bindings.
func (s *Server) handleProjectEgressBind(w http.ResponseWriter, r *http.Request) {
	entry, ok := s.projectAtIdx(w, r)
	if !ok {
		return
	}
	if entry.IsFeature() {
		apierror.WriteError(w, apierror.New(apierror.CodeConflict,
			"a feature's runs use the credentials its project binds: bind it on "+s.featureParentLabel(entry)))
		return
	}
	var req egressBindRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if p := strings.TrimSpace(req.Path); p != "" && p != entry.Path {
		apierror.WriteError(w, apierror.New(apierror.CodeConflict,
			"the project list changed: index "+r.PathValue("idx")+" is no longer the project you meant; reload and try again"))
		return
	}
	detail := s.permissionsFor(r, s.entryScope(entry)).Allows(authz.PermConfigWrite)
	if strings.TrimSpace(req.Secret) == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "secret is required: the proxy-only credential to bind"))
		return
	}
	dests := make([]secretbroker.Destination, 0, len(req.Destinations))
	for _, in := range req.Destinations {
		d, err := in.destination()
		if err != nil {
			writeBindingError(w, err, detail)
			return
		}
		dests = append(dests, d)
	}

	project := secretbroker.NormalizeProjectID(entry.Path)
	b, db, done, err := s.bindingBroker()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	defer done()

	// What the runs reach, as dispatch will check it: the project's egress
	// grant, and the firewall superset of the executor they land on. An
	// address the proxy refuses without a grant's CIDR is refused here too,
	// which the broker's own check of the reach does not know about.
	ex := projectExecutorFor(project)
	var grant *egressbroker.Grant
	if ex != nil {
		if grants, gerr := readEgressGrantsFrom(db); gerr == nil {
			rec, _ := recordedExecutor(db, ex)
			grant = pickEgressGrant(grants, secretbroker.NewRequester(rec, secretbroker.RequestScope{ProjectID: project}),
				"", time.Now()).active
		}
	}
	viaGrant, direct, _, rerr := bindingReachInputs(ex, grant)
	if rerr != nil {
		msg := "the executor's firewall superset could not be read"
		if detail {
			msg += ": " + rerr.Error()
		}
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, msg))
		return
	}
	reach := secretbroker.ProjectReach{ProjectID: project, Unfiltered: direct.Unfiltered, Firewall: direct.Firewall,
		Egress: viaGrant.Egress}
	for _, d := range dests {
		n, nerr := d.Normalize()
		if nerr != nil {
			continue // the broker refuses it, with its own words
		}
		if v := boundDestinationReach(n, viaGrant, direct); !v.ok {
			if a, perr := netip.ParseAddr(n.Host); perr == nil && egressbroker.BlockReason(a) != "" {
				writeBindingError(w, fmt.Errorf("%w: %s", secretbroker.ErrDestinationUnreachable, v.why), detail)
				return
			}
		}
	}

	viewer := s.secretViewer(r)
	g := s.grantFor(r)
	scope := s.entryScope(entry)
	authority := secretbroker.ProjectAuthorityFunc(func(projectID string, sec secretbroker.Secret) error {
		if secretbroker.NormalizeProjectID(projectID) != project {
			return fmt.Errorf("this request is about %s", project)
		}
		d := g.decide(scope)
		if sec.Personal() {
			if !d.Allows(authz.PermSecretOwn) {
				return fmt.Errorf("binding your own credential needs %s on the project", authz.PermSecretOwn)
			}
			return nil
		}
		// The organisation's credentials are brokered by who may grant them
		// on the hub, as a grant of one is (holdsSharedSecretWrite); a role on
		// this project alone does not hand them to it.
		if !d.Allows(authz.PermSecretGrant) || !g.decide(authz.GlobalScope).Allows(authz.PermSecretGrant) {
			return fmt.Errorf("binding a shared credential needs %s on the project and on the hub", authz.PermSecretGrant)
		}
		return nil
	})
	ib, err := b.Bind(r.Context(), secretbroker.BindRequest{
		SecretRef: strings.TrimSpace(req.Secret), ProjectID: project, Destinations: dests,
		Actor: s.auditActor(r), Viewer: viewer, Authority: authority, Reach: reach,
	})
	if err != nil {
		writeBindingError(w, err, detail)
		return
	}
	// A project removed while it was being bound has had its bindings ended
	// (dropProjectBindings) before this one stood: end it too, or a project
	// registered at the path later would inherit the credential.
	if !s.projectRegistered(entry.Path) {
		_, _ = b.Unbind(r.Context(), secretbroker.UnbindRequest{BindingID: ib.ID, Actor: s.auditActor(r),
			Viewer: secretbroker.PrivilegedViewer(s.auditActor(r)), Cause: secretbroker.UnbindProjectDeleted,
			Reason: "the project was removed while it was being bound"})
		kickEgressBindings()
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, "the project was removed while it was being bound"))
		return
	}
	s.broadcastAuditAppend(string(secretbroker.ActionEgressCredentialBind))
	s.egressChanged(entry.Path)

	view := egressBindingView{ID: ib.ID}
	if base, berr := s.egressBaseFor(entry); berr == nil {
		v := s.egressRequestViewer(r, entry)
		for _, sb := range base.standing {
			if sb.ID == ib.ID {
				view = egressBindingFor(base, sb, v)
			}
		}
	}
	jsonOK(w, map[string]any{
		"binding": view,
		"note":    "Runs started from now on present it. A run already going keeps the destinations it started with.",
	})
}

// handleProjectEgressUnbind serves DELETE /api/projects/{idx}/egress/bindings/{id}.
func (s *Server) handleProjectEgressUnbind(w http.ResponseWriter, r *http.Request) {
	entry, ok := s.projectAtIdx(w, r)
	if !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "a binding id is required"))
		return
	}
	project := secretbroker.NormalizeProjectID(policyProjectPath(entry.Path))
	b, db, done, err := s.bindingBroker()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	defer done()
	store, err := secretstore.New(db)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	// A binding of another project is not this route's to end, whatever the
	// caller may do there: the gate authorized this project, not that one.
	ib, err := store.GetInjectionBinding(id)
	if err != nil || secretbroker.NormalizeProjectID(ib.ProjectID) != project {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "this project has no binding "+clipID(id, 64)))
		return
	}
	g := s.grantFor(r)
	scope := s.entryScope(entry)
	removal := secretbroker.ProjectAuthorityFunc(func(projectID string, _ secretbroker.Secret) error {
		if secretbroker.NormalizeProjectID(projectID) != project {
			return fmt.Errorf("this request is about %s", project)
		}
		if !g.decide(scope).Allows(authz.PermSecretRevoke) {
			return fmt.Errorf("ending a binding of a credential that is not yours needs %s on the project",
				authz.PermSecretRevoke)
		}
		return nil
	})
	ended, err := b.Unbind(r.Context(), secretbroker.UnbindRequest{
		BindingID: ib.ID, Actor: s.auditActor(r), Viewer: s.secretViewer(r), Authority: removal,
		Reason: "unbound from the dashboard or the API",
	})
	if err != nil {
		writeBindingError(w, err, true)
		return
	}
	// A run holding a connection on the strength of the binding loses it now.
	kickEgressBindings()
	s.broadcastAuditAppend(string(secretbroker.ActionEgressCredentialUnbind))
	s.egressChanged(entry.Path)
	jsonOK(w, map[string]any{"ok": true, "id": ended.ID, "unbound_at": ended.UnboundAt})
}

// bindingBroker opens a secret broker for bindings over the control plane:
// without the sealing key, since binding, unbinding and reading bindings open
// no payload — a hub whose key is not at hand can still take a credential out
// of a project.
func (s *Server) bindingBroker() (*secretbroker.Broker, *statedb.DB, func(), error) {
	if _, err := os.Stat(state.DBPath(s.WorkDir)); err != nil {
		return nil, nil, nil, fmt.Errorf("the control plane has no state database yet")
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		return nil, nil, nil, err
	}
	store, err := secretstore.New(db)
	if err != nil {
		_ = db.Close()
		return nil, nil, nil, err
	}
	b, err := secretbroker.New(store, secretbroker.WithoutKey(), secretbroker.WithAuditor(secretstore.NewAuditor(db)))
	if err != nil {
		_ = db.Close()
		return nil, nil, nil, err
	}
	return b, db, func() { _ = db.Close() }, nil
}

// projectRegistered reports whether a project is on the hub's registry.
func (s *Server) projectRegistered(path string) bool {
	for _, e := range s.allProjectEntries() {
		if e.Path == path {
			return true
		}
	}
	return false
}

// writeBindingError maps a broker refusal of a bind or unbind to its status.
// detail says the caller may read the executor's firewall rules (config.write
// on the project): why a destination is out of reach quotes them, so anyone
// else is told only that it is.
func writeBindingError(w http.ResponseWriter, err error, detail bool) {
	msg := secretbroker.RedactString(err.Error())
	switch {
	case errors.Is(err, secretbroker.ErrDestinationUnreachable) && !detail:
		msg = "a destination is outside what the project's runs may reach: the executor's firewall superset, or " +
			"an egress grant of the project, has to let it through; ask someone who may change the project's " +
			"configuration which one"
	case errors.Is(err, secretbroker.ErrSecretNotFound):
		// The broker names a credential it resolved: one the caller may not
		// see is not named back to them by its id.
		msg = "there is no proxy-only credential by that name or id that you may bind"
	}
	switch {
	case errors.Is(err, secretbroker.ErrBindingConflict):
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, msg).WithDetails(map[string]any{"reason": "binding_conflict"}))
	case errors.Is(err, secretbroker.ErrDestinationUnreachable):
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, msg).WithDetails(map[string]any{"reason": "destination_unreachable"}))
	case errors.Is(err, secretbroker.ErrBindForbidden), errors.Is(err, secretbroker.ErrNotOwner):
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden, msg))
	case errors.Is(err, secretbroker.ErrSecretNotFound), errors.Is(err, secretbroker.ErrBindingNotFound):
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, msg))
	case errors.Is(err, secretbroker.ErrBindingsUnsupported):
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, msg))
	case errors.Is(err, secretbroker.ErrInvalidBinding), errors.Is(err, secretbroker.ErrInvalidKind),
		errors.Is(err, secretbroker.ErrMalformedPayload):
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, msg))
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, msg))
	default:
		apierror.WriteError(w, apierror.New(apierror.CodeInternal, msg))
	}
}

// clipID cuts s to n bytes for a message.
func clipID(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
