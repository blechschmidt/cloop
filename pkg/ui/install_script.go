package ui

// install_script.go serves the bootstrap installer for an edge device: the
// one-command onboarding path (Task 20172).
//
// The script itself is thin — it locates a cloop binary and hands off to
// `cloop executor agent install`, where the hardening actually lives (see
// pkg/executor/install). What this handler contributes is the deployment's
// identity: the WebSocket URL agents dial, and the SPKI fingerprint that says
// which server is allowed to answer at it. Both are derived from the request,
// because a hosted hub sits behind a reverse proxy and the URL it calls itself
// in a config file is frequently not the one the operator's browser reached.
//
// One body, two addresses, because it has two readers with nothing in common:
//
//   - GET /install.sh/{enrollment} is the device's (Task 20521). A device
//     holds exactly one thing when it runs the command the Executors panel
//     showed: the enrollment bundle. It has no session, no API token and no
//     static token, and on a hub with sign-in it never will. So this address
//     is answered before the hub's authentication (isDeviceInstallScript), for
//     as long as the enrollment it names could still enroll a device: minted,
//     not revoked, not redeemed and not expired (remote.RedeemableEnrollment),
//     and not a pool runner's. Until it was, the installer was gated like
//     /install.sh below, and the command the panel showed failed on every hub
//     with sign-in: its first act was an anonymous fetch of a route that
//     wanted executor.manage, so a device got `curl: (22) … 401` and nothing
//     else.
//   - GET /install.sh is an operator's, reading the script in a browser before
//     deciding to run it. It wants executor.manage, the same permission as
//     minting an enrollment token.
//
// The device presents the enrollment's ID, not its token, and that is the
// point. The bundle carries the hub's pin so that the agent can check whom it
// is talking to before the token leaves the device; curl checks no pin, so a
// fetch that carried the token would send it to whoever answered. The ID is
// no secret — it is logged when the token is minted, kept in the audit trail
// and listed by `cloop executor agents` — and it needs to be none: it names a
// live enrollment, which keeps the script, and the hub's build that it names,
// from anonymous callers.
//
// Two refusals shape both addresses:
//
//   - Plaintext is refused outright. This response is piped into a root shell
//     on a device that has not yet decided who to trust. Anyone able to modify
//     it in flight owns the device, and over HTTP that is anyone on the path.
//     There is no loopback exemption: a device that can only reach the hub
//     over loopback does not need an installer.
//   - Whoever may not have the script at all is refused before the transport
//     is checked, so the difference between the two refusals tells them
//     nothing about how this deployment is served.
//
// The enrollment token is deliberately NOT in the response. The operator
// carries it separately, in CLOOP_ENROLL_BUNDLE, so this endpoint stays
// idempotent, cacheable-by-nobody, and free of anything worth stealing.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/install"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/executorstore"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/blechschmidt/cloop/pkg/tlsconf"
)

// installScriptPath is where an operator reads the bootstrap script.
//
// Deliberately at the root rather than under /api: it exists to be typed into
// a `curl` by a human, and `curl https://hub/install.sh` is the shape everyone
// already recognises.
const installScriptPath = "/install.sh"

// deviceInstallScriptPrefix is where a device fetches it: installScriptPath,
// then the ID of the enrollment the device was handed, as one segment
// (Task 20521).
const deviceInstallScriptPrefix = installScriptPath + "/"

// isDeviceInstallScript reports whether r is a device fetching the installer
// for its enrollment, which is answered before the hub's authentication: the
// first kind of servedBeforeAuth entry in what it answers with, a script that
// holds no project's, tenant's or user's data, and the second in how, since
// the handler admits only a request naming a live enrollment.
//
// Narrow on purpose: GET and HEAD, and exactly one segment after the prefix.
// Anything else meets authMiddleware like every other request, and a longer
// path could only ever reach a route that wants a hub credential.
func isDeviceInstallScript(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	id, ok := strings.CutPrefix(r.URL.Path, deviceInstallScriptPrefix)
	return ok && id != "" && !strings.Contains(id, "/")
}

// handleInstallScript serves GET /install.sh to an operator, whom the route
// gate has already held to executor.manage.
func (s *Server) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.serveInstallScript(w, r)
}

// handleDeviceInstallScript serves GET /install.sh/{enrollment} to a device
// that holds the enrollment's bundle and nothing else (Task 20521). It reads
// no credential, so it is the enrollment's state alone that decides: the
// script is served while a device could still redeem the enrollment, and
// otherwise refused with the reason redemption itself would give.
func (s *Server) handleDeviceInstallScript(w http.ResponseWriter, r *http.Request) {
	rec, ok := s.enrollmentForInstaller(w, r.PathValue("enrollment"))
	if !ok {
		return
	}
	if s.serveInstallScript(w, r) {
		// The first time a device reaches the hub, and the place to look when
		// one never connects. The ID and name, as minting logged them; never
		// the token, which this request did not carry.
		fmt.Fprintf(os.Stderr, "ui: served the installer for enrollment %s (%s) to %s\n",
			rec.ID, rec.Name, s.clientIP(r))
	}
}

// enrollmentForInstaller resolves the enrollment a device's installer URL
// names, writing the refusal itself when the installer must not be served.
//
// Refusals are plain text, like the plaintext one, because whoever reads them
// is a person: a terminal shows curl's status line, and the operator who
// opens the URL in a browser to see why reads the body. Nothing in them is
// taken from the request.
func (s *Server) enrollmentForInstaller(w http.ResponseWriter, id string) (remote.EnrollmentRecord, bool) {
	unknown := func() (remote.EnrollmentRecord, bool) {
		refuseDeviceInstall(w, http.StatusNotFound,
			"no enrollment by this ID is waiting for a device on this hub. Copy the install command from the "+
				"Executors panel again, or enroll the device anew there.")
		return remote.EnrollmentRecord{}, false
	}
	// Refused before storage is asked: the path is anybody's to send.
	if !remote.ValidEnrollmentID(id) {
		return unknown()
	}
	unavailable := func(err error) (remote.EnrollmentRecord, bool) {
		fmt.Fprintf(os.Stderr, "ui: installer for enrollment %s: %v\n", id, err)
		refuseDeviceInstall(w, http.StatusServiceUnavailable,
			"this hub cannot read its enrollments right now. Try again shortly.")
		return remote.EnrollmentRecord{}, false
	}
	// The handle the executor pools keep for the agent endpoint, opened once
	// and closed at shutdown: an anonymous request must never cost a SQLite
	// open of its own.
	pools, err := s.poolStore()
	if err != nil {
		return unavailable(err)
	}
	// A pool runner's token is recorded beside a device's, and its runner is
	// a Pod the controller starts with its configuration in hand. It has no
	// use for an installer, so its enrollment is not one this address knows.
	if _, err := pools.RunnerOf(id); err == nil {
		return unknown()
	} else if !errors.Is(err, statedb.ErrPoolRunnerNotFound) {
		return unavailable(err)
	}
	store, err := executorstore.New(pools.DB())
	if err != nil {
		return unavailable(err)
	}
	rec, err := remote.RedeemableEnrollment(store, id, time.Now())
	switch {
	case err == nil:
		return rec, true
	case errors.Is(err, remote.ErrTokenInvalid):
		return unknown()
	case errors.Is(err, remote.ErrRevoked):
		refuseDeviceInstall(w, http.StatusGone, fmt.Sprintf(
			"this enrollment was revoked at %s. Enroll the device again from the Executors panel, and run "+
				"the command it shows.", rec.RevokedAt.UTC().Format(time.RFC3339)))
	case errors.Is(err, remote.ErrTokenAlreadyUsed):
		refuseDeviceInstall(w, http.StatusGone, fmt.Sprintf(
			"this enrollment already enrolled a device, at %s, and each one enrolls a single device. Enroll "+
				"this device anew from the Executors panel.", rec.RedeemedAt.UTC().Format(time.RFC3339)))
	case errors.Is(err, remote.ErrTokenExpired):
		refuseDeviceInstall(w, http.StatusGone, fmt.Sprintf(
			"this enrollment expired at %s before a device used it. Enroll the device again from the "+
				"Executors panel, and run the command it shows.", rec.ExpiresAt.UTC().Format(time.RFC3339)))
	default:
		return unavailable(err)
	}
	return remote.EnrollmentRecord{}, false
}

// refuseDeviceInstall writes one of the device installer's refusals. Never a
// script: curl -f drops the body of an error, and without -f a shell would
// try to run it.
func refuseDeviceInstall(w http.ResponseWriter, status int, why string) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "cloop: "+why, status)
}

// serveInstallScript writes the script to a caller already entitled to it,
// over TLS only, and reports whether it did.
func (s *Server) serveInstallScript(w http.ResponseWriter, r *http.Request) bool {
	if !s.requestIsTLS(r) {
		// 403 rather than a redirect: a redirect would be followed silently
		// by curl -L, and the operator would never learn that the first
		// request — the one an attacker could have answered — went in the
		// clear.
		http.Error(w, installScriptPlaintextRefusal, http.StatusForbidden)
		return false
	}

	// What the script installs, and what it holds every binary to: this hub's
	// own protocol (Task 20421).
	src := bootstrapSource(r.Context())
	body := install.BootstrapScript(install.BootstrapParams{
		Server:          s.agentConnectURL(r),
		Pin:             s.transportPin(),
		HubVersion:      hubVersion(),
		HubProtocol:     remote.ProtocolVersion,
		EdgeCommit:      src.Commit,
		EdgeUnavailable: src.EdgeWhyNot,
	})

	// text/plain, not application/x-sh: an operator who opens the URL in a
	// browser should read the script, not download and lose track of it.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// A stale installer would pin a rotated key or name a decommissioned
	// host, and either produces a device that never connects.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return true
	}
	_, _ = w.Write([]byte(body))
	return true
}

// installScriptPlaintextRefusal explains the refusal in the terminal where it
// lands, since the caller is a shell pipeline and not a browser.
const installScriptPlaintextRefusal = `cloop: refusing to serve install.sh over plaintext HTTP.

This script is piped into a root shell on a device that does not yet know
which control plane to trust. Over HTTP, anyone on the network path can
replace it. Serve the hub over HTTPS — configure ui.tls (or run
` + "`cloop hub tls-init`" + ` for a development certificate), or terminate TLS at a
proxy that sets X-Forwarded-Proto: https.
`

// transportPin returns this hub's SPKI fingerprint, or "" when it has no
// certificate of its own.
//
// A failure to read the configured certificate returns "" rather than an
// error: the script says plainly when there is no pin, which is a better
// outcome than a 500 that leaves the operator with no installer at all. The
// same derivation backs `cloop executor enroll`, so the CLI and the dashboard
// cannot disagree about which key a device should expect.
//
// The warning fires once per process. A certificate that cannot be read will
// fail on every request, and a line per request would bury the one that
// explains it.
func (s *Server) transportPin() string {
	cert := strings.TrimSpace(s.TLSCertFile)
	if cert == "" {
		return ""
	}
	pin, err := tlsconf.PinFromCertFile(cert)
	if err != nil {
		pinWarnOnce.Do(func() {
			fmt.Fprintf(os.Stderr,
				"ui: cannot derive an SPKI pin from %s (%v); install.sh and enrollment "+
					"will be served without one\n", cert, err)
		})
		return ""
	}
	return pin
}

// pinWarnOnce keeps the unreadable-certificate warning to one line per process.
var pinWarnOnce sync.Once

// installCommandFor renders the copy-paste snippet the Executors panel shows.
//
// The bundle travels in the environment rather than as an argument: argv is
// world-readable through /proc for the lifetime of the process, so an argument
// form would expose the token to every local user on the device at exactly the
// moment it is still redeemable.
//
// The script is fetched from the enrollment's own address, which a device
// with nothing but the bundle can read (Task 20521). The URL is quoted like
// the bundle: a bracketed IPv6 host is a glob to a shell, and zsh refuses to
// run a command whose glob matches nothing.
//
// When the hub runs a build of main that CI signed, the snippet installs that
// build, and says so in the command itself: `install.sh --channel edge` is the
// device operator's choice of channel, made where they can read it, and never
// implied by the script (Task 20421).
//
// A sandbox limit the enrollment asks for is in the command the same way, as
// the installer's own --sandbox flags (Task 20553): whoever runs it decides
// where payloads run on their device, and reads that decision here, not
// inside the bundle. The values are ParseSandboxPin's — a mode, an
// allowlisted engine and a runtime name of [A-Za-z0-9._-] — so they need no
// quoting.
func (s *Server) installCommandFor(r *http.Request, bundle, enrollmentID string, src executor.BootstrapSource,
	sandbox *executor.SandboxPin) string {
	url := s.externalBaseURL(r) + deviceInstallScriptPrefix + enrollmentID
	cmd := fmt.Sprintf("CLOOP_ENROLL_BUNDLE=%s \\\n  sh -c \"$(curl -fsSL %s)\"",
		shellSingleQuote(bundle), shellSingleQuote(url))
	var args []string
	if src.Edge {
		args = append(args, "--channel", "edge")
	}
	args = append(args, sandbox.Args()...)
	if len(args) > 0 {
		cmd += " install.sh " + strings.Join(args, " ")
	}
	return cmd
}

// bootstrapSource decides what the installer installs (Task 20421): this hub's
// own build from the edge channel when CI signed and published it, otherwise
// the latest release. Resolving the hub's edge build asks GitHub, through the
// cache the Upgrade dialog shares and within its time bound; a release has no
// edge build to ask about.
func bootstrapSource(ctx context.Context) executor.BootstrapSource {
	lookupCtx, cancel := context.WithTimeout(ctx, edgeLookupTimeout)
	defer cancel()
	return executor.ChooseBootstrapSource(remote.ProtocolVersion, hubEdgeOffer(lookupCtx))
}

// externalBaseURL reconstructs the origin the caller reached: the scheme and
// host the connection, or a trusted proxy's X-Forwarded-Proto and
// X-Forwarded-Host, report (Task 20394 — a header from anyone else is not
// believed).
func (s *Server) externalBaseURL(r *http.Request) string {
	v := s.clientView(r)
	host := v.Host
	if host == "" {
		host = "YOUR-CONTROL-PLANE"
	}
	return v.Scheme + "://" + host
}

// shellSingleQuote makes a value safe to paste into a POSIX shell.
//
// Unconditional quoting, not "quote when it looks risky": the value is a
// base64url blob whose alphabet is safe today, and a conditional rule is one
// encoding change away from emitting a command that does something other than
// what it displays.
func shellSingleQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}
