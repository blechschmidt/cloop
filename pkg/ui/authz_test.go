package ui

// Claim-based RBAC enforcement tests (Task 20164).
//
// Four properties are pinned here:
//
//  1. Route coverage — every route declares a permission, and every
//     mutating route declares a *mutating* one. This is the check that
//     stops a new endpoint from shipping unguarded.
//  2. Disclosure — an unauthorized caller gets 404 for scopes it cannot
//     read and 403 only where it already has read access, so error codes
//     are not an existence oracle.
//  3. Permission resolution end to end — group claims from a real ID token
//     become the permission set the frontend gates on.
//  4. Backwards compatibility — with OIDC disabled, and with OIDC enabled
//     but no policy configured, nothing changes.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/eventlog"
)

// mutatingMethods are the HTTP verbs that change state.
var mutatingMethods = map[string]bool{
	http.MethodPost:   true,
	http.MethodPut:    true,
	http.MethodPatch:  true,
	http.MethodDelete: true,
}

// isMutatingPermission reports whether perm gates a state change. Only the
// two read permissions are non-mutating; PermPublic is neither (it means
// "unguarded") and is handled separately by the public allowlist.
func isMutatingPermission(perm authz.Permission) bool {
	switch perm {
	case authz.PermProjectRead, authz.PermExecutorRead, authz.PermPublic, "":
		return false
	}
	return true
}

// splitPattern lives in routes.go (Task 20257). It used to be defined here
// too, with the same semantics — an empty method means the route accepts every
// verb and does its own checking — and two copies of the parser that decides
// what a route's method is are one copy too many once the route table also
// has to describe itself. The tests below use the production function.

// publicRouteAllowlist is the complete set of routes permitted to declare
// authz.PermPublic. Making a route public is a security decision, so it
// requires editing this list — a new unguarded route cannot appear by
// accident or by copy-paste.
// scimPublicReason is why the SCIM service declares no permission (Task 20415).
const scimPublicReason = "SCIM 2.0 provisioning. The caller is an identity provider, which holds no " +
	"session and must hold no other credential of the hub's: every route authenticates the " +
	"cloop_scim_ bearer minted for it (scimEnter — an HMAC compared in constant time, revoked " +
	"credentials refused, wrong ones counted toward the address's failure lockout) and accepts " +
	"nothing else, not an API token and not the static token. Each credential is rate-limited on " +
	"its own, every refusal and every change is audited as scim:<name>, and a hub without single " +
	"sign-on answers 404. Served before authentication too (isSCIMEndpoint)"

// knowledgeRunPublicReason is why the run-scoped knowledge search declares no
// permission (Task 20472).
const knowledgeRunPublicReason = "the run-scoped knowledge search. The caller is a run, which holds no cloop " +
	"session and no API token — only the cloop_know1_ knowledge session token minted for it at dispatch, whose " +
	"SHA-256 is compared in constant time with the one the hub recorded; a malformed, unknown, wrong, closed or " +
	"lapsed token is refused identically. The session names one project and is answered as knowledge.RunPrincipal " +
	"— viewer of that project and of nothing else — through its bindings and narrowing; it lives only while the " +
	"run does, each session is rate-limited, every answer is bounded and scrubbed by pkg/redact, and every query " +
	"is audited. Served before authentication too (isKnowledgeRunEndpoint)"

// poolControllerPublicReason justifies the executor pool controller's routes.
const poolControllerPublicReason = "an executor pool's controller (Task 20482). The caller is a controller " +
	"process outside the hub — a Kubernetes operator — which holds no cloop session and must hold no " +
	"other credential of the hub's: only the cloop_pool1_ credential minted for its pool, presented in the " +
	"Authorization header and compared in constant time against a SHA-256 the hub holds " +
	"(pkg/executorpool/store.go). An unknown, revoked or malformed credential, and one whose pool was " +
	"revoked, is refused with the same 401. The feed tells the controller only its own pool's counts and " +
	"its own pool's runners' states, and the runner tokens it mints are single-use, bound to the pool, " +
	"valid ten minutes at most and refused past the pool's max_runners. Retirement (Task 20483) reaches " +
	"only the pool's own runners, and the hub's record decides it: a busy runner is never retired; the " +
	"per-IP rate limiter still applies"

var publicRouteAllowlist = map[string]string{
	"/":                  "the SPA shell; authMiddleware already gated whether this caller may load it",
	"/assets/":           "content-hashed CSS/JS served same-origin for the CSP",
	"GET /auth/login":    "login machinery — gating it would require being signed in to sign in",
	"GET /auth/callback": "login machinery",
	"POST /auth/logout":  "signing out must always be possible",
	"GET /auth/renew": "silent claim renewal (Task 20359). Public for a reason no permission could stand in for: " +
		"the flow ends with the identity provider sending a hidden frame back to the callback, and a cross-site " +
		"navigation into a nested browsing context carries no cookie. It authenticates itself instead: " +
		"BeginRenew requires a valid session cookie on the leg that does carry one and binds that session into " +
		"the one-shot state, and the callback acts on that state alone. It sets no cookie on any path, so it " +
		"can re-assert a session's claims and never establish, extend or re-key one",
	"POST /api/session/logout-all": "ends only the caller's own sessions, scoped to their session's subject " +
		"and taking no id — there is no parameter that could reach someone else's, and requiring a " +
		"permission would put an operator in the path of the one action a user must be able to take " +
		"immediately after losing a device",
	"POST /api/device/code": "a terminal asking for a sign-in code (`cloop login`, Task 20412) holds no credential " +
		"yet — that is what it is asking for. Served before authentication too (isDeviceGrantEndpoint). Bounded " +
		"rather than gated: codes per client address and hub-wide, a code is worth nothing until a signed-in " +
		"person approves it, and the request commits to a session credential the terminal already holds",
	"POST /api/device/token": "the same terminal polling for the answer (Task 20412). It names a 256-bit device " +
		"code, learns about that code alone, is held to the polling interval by slow_down, and hands out no " +
		"credential even once approved — the terminal committed to its own when it asked for the code",
	"GET /invite": "the page an invitation into a customer opens (Task 20523): a static document compiled " +
		"into the binary, the same on every hub and holding nobody's data, served before authentication so " +
		"that its script can take the token out of the address bar before a sign-in redirect could carry the " +
		"fragment to the identity provider; everything it shows comes from the two routes below",
	"POST /api/invitations/lookup": "what an invitation token opens (Task 20523). Answered only for a " +
		"signed-in session (401 otherwise, API and static tokens included); for an address other than the " +
		"invited one it says only that, masked — a person invited into a customer typically holds no role " +
		"on the hub until they join, so any permission would refuse the people the route exists for",
	"POST /api/invitations/accept": "joining a customer through an invitation (Task 20523): self-scoped — " +
		"the caller joins as themselves, only if their signed-in email is the invited address, once, " +
		"before it expires and while its sender may still invite; a session only, no token; refused for a " +
		"hub administrator by role policy, whom joining would confine",
	"GET /device": "the terminal sign-in approval page (Task 20412): a static document like the SPA shell, " +
		"loaded only after authMiddleware sent a browser without a session through sign-in and back; everything " +
		"it shows comes from the three decision routes below",
	"POST /api/device/lookup": "the approval page reading one code (Task 20412). Self-scoped like logout-all — it " +
		"resolves the code for the caller's own browser session and nobody else's — and oidcauth refuses any " +
		"credential but a browser's session cookie; misses are rate-limited per session",
	"POST /api/device/approve": "approving signs the caller's own terminal in as the caller (Task 20412): no role " +
		"it could exceed, nobody else it could act for. oidcauth takes only a browser session cookie — never a " +
		"terminal's session or an API token — and the approval completes only through a fresh identity-provider " +
		"round trip for the same subject",
	"POST /api/device/deny": "refusing a code a terminal asked for (Task 20412): self-scoped, browser sessions only, " +
		"and denying grants nothing",
	"GET /api/me": "reports the caller's own permissions; the UI cannot render without it",
	"GET /api/budget/shares": "the caller's own daily budget and the budget shares naming them (Task 20535): " +
		"self-scoped like /api/quota/me — the handler takes no identity and answers only for the person the " +
		"session or token acts for, so there is nobody else's to reach; a static token is told it has no budget",
	"DELETE /api/budget/shares/{identity}": "the caller stopping a share of their own daily budget (Task 20535): " +
		"self-scoped — the share removed is always the caller's own, keyed by the identity the session acts " +
		"for, and ending it only takes away; a person demoted below run.start must still be able to stop " +
		"colleagues spending their budget",
	"DELETE /api/budget/shared-with-me/{owner}": "the caller giving back a budget a colleague shared with them " +
		"(Task 20535): self-scoped — it removes only a share naming the caller, and only takes away",
	"POST /api/billing/stripe/webhook": "Stripe's notifications (Task 20528). Stripe holds no session and must hold " +
		"no credential of the hub's: every delivery is authenticated by the Stripe-Signature HMAC over its body " +
		"with the endpoint's signing secret, compared in constant time, refused outside a five-minute tolerance " +
		"of the hub's clock and taken once by its event ID; the route has a rate limit of its own and a 1 MiB " +
		"body, and answers 404 on a hub that bills through no billing system. Served before authentication too " +
		"(isBillingWebhook)",
	"POST /api/billing/paypal/webhook": "PayPal's notifications (Task 20529). PayPal holds no session and must hold " +
		"no credential of the hub's: every delivery is authenticated by PayPal's SHA256withRSA signature over its " +
		"transmission ID and time, the hub's webhook ID and the body's CRC32 — verified by PayPal's " +
		"verify-webhook-signature API or against PayPal's certificate from PayPal's own host — refused once older " +
		"than the hub remembers event IDs, and taken once by its event ID; the route has rate limits of its own and a " +
		"1 MiB body, and answers 404 on a hub that does not bill through PayPal. Served before authentication too " +
		"(isBillingWebhook)",
	"GET /api/approvals": "the caller's own approvals inbox (Task 20427): every item is admitted by the rule its " +
		"decision route enforces — secret.grant hub-wide and on the request's subject, the delegation ceiling for a " +
		"fleet-wide ask, never one's own request; token.admin and every role of the token under an enforced " +
		"policy — so a caller who may decide nothing gets an empty list. Gating it would turn the navigation badge " +
		"into a 403 and an audit row on every broadcast for anyone whose only role is on one project",
	"GET /api/approvals/count": "the number the navigation badge shows, from the same per-caller computation as " +
		"GET /api/approvals (Task 20427); with it the caller's own pending request ids, which are theirs to know",
	"POST /api/client-error": "browser error reports; writes no state and must work for a user with no role",
	"POST /api/csp-report": "Content-Security-Policy violation reports, sent by the browser itself (Task 20408). " +
		"Served before authentication too (isCSPReport): the glasses page's credential is a header its script " +
		"adds and the sign-in documents are for someone not yet signed in, so the report a browser sends from " +
		"either carries none. It counts what it is told and records a bounded amount (csp.go); it reads and " +
		"changes nothing else",
	"GET /auth/sign-in.js": "the sign-in documents' script (Task 20408): static, identical on every hub, " +
		"and loaded by the post-login landing page and the renewal frame's result, neither of which can depend " +
		"on a session — public like the rest of /auth/",
	"GET /install.sh/{enrollment}": "the edge-device installer as a device fetches it (Task 20521). The device " +
		"holds the enrollment bundle it was handed and no hub credential, and on a hub with sign-in it never " +
		"will, so the route gate has nothing it could check. The handler decides instead: the script is served " +
		"only while the enrollment the path names could still enroll a device (remote.RedeemableEnrollment — " +
		"minted, not revoked, redeemed or expired, and not a pool runner's), and only over TLS. It takes the " +
		"enrollment's ID, never its token, so nothing secret travels before the agent has checked the hub's " +
		"pin. The script holds no project, tenant or user data; it names the hub's URL, pin and build, which " +
		"is why an anonymous caller without a live enrollment is refused. Served before authentication too " +
		"(isDeviceInstallScript), and the per-IP rate limiter still applies",
	"GET /api/version": "the hub's own build info (Task 20249). Read-only, identical for every caller, " +
		"carrying no project, tenant or user data. Public here still means authenticated — only " +
		"isPublicShell bypasses authMiddleware — so the build fingerprint reaches exactly the people " +
		"already entitled to load the dashboard and never an anonymous scanner. It is not gated on a " +
		"permission because the frontend compares it on every reconnect to notice it is running stale " +
		"JavaScript, which has to keep working for a user whose role grants nothing",
	"GET /api/quota/me": "reports the caller's own quota and live usage, scoped by construction — the " +
		"handler takes no identity and reads the one on the request, so no parameter could reach " +
		"someone else's. Strictly read-only: raising a quota is PUT /api/quotas/{identity}, gated on " +
		"user.manage. A tenant who cannot see why a run was refused files a ticket instead of waiting",
	"GET /glasses": "the display-glasses shell: a static document with no project data, served " +
		"before authentication (isPublicShell) for the same reason /assets/ is. A wearable has no " +
		"keyboard, console or address bar, so a dead link must be able to load the page that says " +
		"so rather than render a raw 401 JSON body. Every field it draws comes from the gated " +
		"/api/glasses/* routes",
	// The icons (Task 20228). One justification covers all six: they are
	// static images and a static manifest compiled into the binary, byte-
	// identical on every deployment, carrying no project, tenant or user data.
	// They disclose only that a cloop hub is listening, which "/" already
	// discloses by serving the login page to anyone who asks. Gating them
	// would not protect anything — it would just mean no icon, because
	// nothing that fetches one sends a credential: a browser probes
	// /favicon.ico with no Authorization header, and a display-glasses
	// launcher fetches the tile in a request of its own rather than as a
	// subresource of the tokenised page the wearer saved.
	"GET /favicon.ico":          "static icon, see the note above",
	"GET /icon-192.png":         "static icon, see the note above",
	"GET /apple-touch-icon.png": "static icon, see the note above",
	"GET /icon-512.png":         "static icon, see the note above",
	"GET /icon.svg":             "static icon, see the note above",
	"GET /manifest.webmanifest": "static web app manifest naming the icons above; no project data",

	// CI/CD federation (Task 20278). These two are unauthenticated in the
	// sense this list means — no hub permission gates them — but they are not
	// unauthenticated in the sense that matters: each one authenticates
	// against a credential the route gate has no way to check, and does so
	// before it acts.
	"POST /api/ci/token": "the OIDC exchange. The caller is a CI runner presenting a forge-signed " +
		"assertion; it holds no cloop credential and the whole point is that it never will. " +
		"pkg/ciauth verifies the signature against the issuer's published keys, pins iss/aud/exp " +
		"and refuses a replayed jti, then matches the claims against an allowlist an operator " +
		"wrote — so trust requires both the forge's signature and a stored rule, and a valid " +
		"token from an unlisted repository gets nothing. Refuses outright when ui.ci.enabled is " +
		"false, and the per-IP rate limiter still applies",
	// A pipeline whose rule names sandboxes runs its agent there (Task 20548).
	"POST /api/ci/runs": "a pipeline hands the hub a task to run in its rule's sandbox. Authenticated by " +
		"a runs session minted at /api/ci/token for a rule that names sandboxes — the same constant-time " +
		"token check as the relay, restored or forwarded across hub members the same way — and refused " +
		"to a relay session. The project is the rule's, never the request's; the run lands only on an " +
		"executor that isolates from the hub's host and names the rule (checkPipelineReservation), and a " +
		"session starts at most its rule's max_requests runs. Per-IP rate limiter still applies",
	"GET /api/ci/runs/{id}": "a pipeline reads back a run it started: the same runs-session check, and a " +
		"run another session started is not found. Answers the task's status and result, nothing else",
	"/api/ci/anthropic/": "the Anthropic relay. Authenticated by the session token minted above, " +
		"compared in constant time against a hash the hub holds (pkg/claudeproxy/session.go); an " +
		"unknown, expired or revoked token is refused identically so probing learns nothing. The " +
		"session's policy bounds which models, how many requests and how large a body, and the " +
		"hub's own Anthropic credential is attached only after that policy has returned nil",
	"/_anthropic/": "the model relay for sandboxed runs (Task 20435). The caller is a sandboxed harness, " +
		"which holds no cloop credential — only the cloop_relay_ token minted for its run, compared in " +
		"constant time against a hash the hub holds (pkg/claudeproxy/session.go); an unknown or expired " +
		"token is refused identically, and only an ended session's own token is told why. The session " +
		"stands on the run's secret lease and ends with it or its grant, its policy bounds the models and " +
		"the output, the payer's daily budgets are checked before a call is relayed, and the run's Claude " +
		"credential is attached only after both. Answers 404 unless executors.model_relay serves on the " +
		"dashboard's listener",
	"/_openrouter/": "OpenRouter's API through the same model relay (Task 20550): the same cloop_relay_ " +
		"session token, standing on the same lease, and relayed only when the session's credential is an " +
		"OpenRouter key — a Claude session's token is refused there, as an OpenRouter session's is at " +
		"/_anthropic/. Every model the request may be billed on must be permitted, the payer's daily budgets " +
		"and the project's customer holds are checked first, and the person's key is attached only after " +
		"all of them. Answers 404 unless executors.model_relay serves on the dashboard's listener",

	// The run-scoped knowledge search (Task 20472), and the questions a run
	// asks with the same session about the projects it reads (Task 20501):
	// one justification for the five routes.
	"POST /api/run/knowledge/search":            knowledgeRunPublicReason,
	"POST /api/run/knowledge/get":               knowledgeRunPublicReason,
	"POST /api/run/knowledge/citations":         knowledgeRunPublicReason,
	"POST /api/run/knowledge/readonly":          knowledgeRunPublicReason,
	"POST /api/run/knowledge/readonly/snapshot": knowledgeRunPublicReason,
	// A seeded run's tasks' input files (Task 20511), with the same session.
	"POST /api/run/knowledge/inputs":      knowledgeRunPublicReason,
	"POST /api/run/knowledge/inputs/file": knowledgeRunPublicReason,
	// The files a seeded run's tasks attach (Task 20513), with the same session.
	"POST /api/run/knowledge/results": knowledgeRunPublicReason,
	// Whether a run's customer's budget holds it (Task 20527), with the same
	// session.
	"POST /api/run/knowledge/budget": knowledgeRunPublicReason,

	// Executor pool controllers (Task 20482): one justification for both.
	"GET /api/pool-controller/feed":            poolControllerPublicReason,
	"POST /api/pool-controller/runners":        poolControllerPublicReason,
	"POST /api/pool-controller/runners/retire": poolControllerPublicReason,
	"POST /api/pool-controller/status":         poolControllerPublicReason,
	"POST /api/pool-controller/nodes":          poolControllerPublicReason,
	"/charts/cloop-executor-controller.tgz": "the executor controller's Helm chart (Task 20486), which `helm install " +
		"<URL>` fetches with no credential the hub could accept: the chart in deploy/helm compiled into this build, " +
		"identical on every hub of the build and holding nothing of anyone's — the hub's URL, its pin and a pool's " +
		"credential are in the command an administrator was shown, never in the chart. GET and HEAD only",

	// SCIM 2.0 provisioning (Task 20415): one justification for the service.
	"GET /scim/v2/ServiceProviderConfig": scimPublicReason,
	"GET /scim/v2/ResourceTypes":         scimPublicReason,
	"GET /scim/v2/ResourceTypes/{id}":    scimPublicReason,
	"GET /scim/v2/Schemas":               scimPublicReason,
	"GET /scim/v2/Schemas/{id}":          scimPublicReason,
	"GET /scim/v2/Users":                 scimPublicReason,
	"POST /scim/v2/Users":                scimPublicReason,
	"GET /scim/v2/Users/{id}":            scimPublicReason,
	"PUT /scim/v2/Users/{id}":            scimPublicReason,
	"PATCH /scim/v2/Users/{id}":          scimPublicReason,
	"DELETE /scim/v2/Users/{id}":         scimPublicReason,
	"GET /scim/v2/Groups":                scimPublicReason,
	"POST /scim/v2/Groups":               scimPublicReason,
	"GET /scim/v2/Groups/{id}":           scimPublicReason,
	"PUT /scim/v2/Groups/{id}":           scimPublicReason,
	"PATCH /scim/v2/Groups/{id}":         scimPublicReason,
	"DELETE /scim/v2/Groups/{id}":        scimPublicReason,
	"/scim/v2/":                          scimPublicReason,

	"GET /api/glasses/link": "reports whether the caller holds a display-glasses link, never the link " +
		"itself (the secret is not stored). Scoped by construction: the owner is read off the session " +
		"and no parameter names a user. glassesSelfService additionally refuses any caller presenting " +
		"a token, so a leaked link cannot enumerate its own successor",
	"POST /api/glasses/link": "mints the caller's own read-only link, bounded three ways that do not " +
		"depend on a permission: it carries `viewer` and nothing else, its authority is intersected " +
		"with its owner's live authority on every request (authz.Intersect), and glassesSelfService " +
		"refuses a token-authenticated caller so a link can never mint a successor with a fresh " +
		"expiry. Gating it would deny a user with no global role the ability to issue themselves a " +
		"credential strictly weaker than the session they already hold",
	"DELETE /api/glasses/link": "revokes the caller's own link, the same reasoning as " +
		"POST /api/session/logout-all: a user who has lost a device must be able to withdraw their " +
		"credential without an operator in the path",

	// Telemetry ingest (Task 20251). One justification, two routes: they are
	// the same handler behind two paths, split only because a display-glasses
	// token is pinned by tokenKindAdmitted to the /api/glasses/ prefix and
	// widening that pin to reach /api/telemetry would trade the whole of its
	// containment for one endpoint.
	"POST /api/telemetry": "browser diagnostic trails, the same reasoning as POST /api/client-error: " +
		"an instrument that records only while the page is healthy records nothing about the failures " +
		"worth investigating, and a user whose role grants nothing still has a broken page to report. " +
		"Public here means no *permission* is required, not that no credential is — only isPublicShell " +
		"bypasses authMiddleware, and it covers GET /glasses alone — so ingest reaches exactly the " +
		"people already entitled to load a page, never an anonymous scanner. Bounded on top of that: " +
		"pkg/telemetry clamps every field and caps the batch, credentials are scrubbed before storage, " +
		"the body limit is 2 MiB rather than the 10 MiB default, the per-IP rate limiter applies as " +
		"everywhere, and the table trims itself on the write path. Identity and address are stamped " +
		"from the request, so a batch reports rather than asserts who sent it. Write-only: reading a " +
		"trail back is audit.read",
	// The may-I-send probe (Task 20311). Public because it is the mechanism by
	// which a page finds out to stay silent, and a gate on it would mean the
	// pages that cannot pass the gate are the ones that send anyway.
	"GET /api/telemetry/config": "tells the asking page one boolean: whether this hub collects its " +
		"trail. It exists because collection is off unless an operator turned it on, and a front end " +
		"that posted first and read the 404 would already have sent the data — over the network and " +
		"past whatever sits in between — on exactly the hub that wanted none of it. Read-only, takes " +
		"no parameters, and scoped to the caller's own front end, so a dashboard learns nothing about " +
		"the glasses policy or about any project, user or tenant. The hub still refuses the ingest " +
		"independently, so a client that lies about having asked gains nothing",
	"GET /api/glasses/telemetry/config": "the wearable's half of the route above, on this prefix " +
		"because tokenKindAdmitted pins a glasses token to /api/glasses/ and widening that pin for a " +
		"boolean would trade the containment for a convenience. Same disclosure: one flag about the " +
		"asking page",

	"POST /api/glasses/telemetry": "the wearable's half of the route above, and the surface telemetry " +
		"exists for — glasses have no console, no network inspector, and a wearer who can report only " +
		"a sentence of prose. A separate path rather than a shared one because tokenKindAdmitted pins " +
		"a glasses token to the /api/glasses/ prefix, and widening that pin would trade the whole of " +
		"its containment for one endpoint. It is the weakest thing under that prefix: write-only, and " +
		"it returns 204 whatever happens, so it discloses nothing a caller did not already send",
}

// TestEveryRouteDeclaresAPermission is the route-coverage check: every entry
// in the table passes validation, and no route is public unless it is on the
// reviewed allowlist.
func TestEveryRouteDeclaresAPermission(t *testing.T) {
	t.Parallel()

	srv := &Server{WorkDir: t.TempDir()}
	table := srv.routeTable()
	if len(table) == 0 {
		t.Fatal("routeTable() is empty — the discovery path broke")
	}

	seen := map[string]bool{}
	for _, rs := range table {
		if err := rs.validate(); err != nil {
			t.Errorf("invalid route spec: %v", err)
			continue
		}
		if seen[rs.Pattern] {
			t.Errorf("route %q is registered twice — http.ServeMux would panic", rs.Pattern)
		}
		seen[rs.Pattern] = true

		if rs.Perm == authz.PermPublic {
			if _, ok := publicRouteAllowlist[rs.Pattern]; !ok {
				t.Errorf("route %q declares PermPublic but is not on publicRouteAllowlist.\n"+
					"Making a route unauthenticated is a security decision: add it to the "+
					"allowlist in authz_test.go with a justification, or give it a real permission.",
					rs.Pattern)
			}
		}
	}

	// A stale allowlist entry is a route that was deleted or locked down;
	// leaving it behind would let a future route silently reuse the name.
	for pattern := range publicRouteAllowlist {
		if !seen[pattern] {
			t.Errorf("publicRouteAllowlist names %q, which is no longer registered — remove the stale entry", pattern)
		}
	}
}

// TestMutatingRoutesRequireMutatingPermissions is the property that actually
// prevents privilege escalation: a route that changes state must not be
// gated on a read permission.
//
// Two classes of route are checked:
//
//   - Method-prefixed routes ("POST /api/tasks"): the verb is in the
//     pattern, so the requirement is directly checkable.
//   - Prefix-less routes ("/api/run"): the handler does its own method
//     check, so the handler body is scanned for evidence that it accepts a
//     mutating verb, and the permission that would apply to that verb is
//     the one checked.
func TestMutatingRoutesRequireMutatingPermissions(t *testing.T) {
	t.Parallel()

	srv := &Server{WorkDir: t.TempDir()}
	sources := serverSource + "\n" + providerCallsSource + "\n" + executorsAPISource +
		"\n" + routesSource + "\n" + installScriptSource +
		// attach_api.go holds handleAttachWS, which is registered prefix-less (a
		// WebSocket upgrade is a GET, like /api/ws) and so is checked by scanning
		// the handler body rather than by reading a verb out of the pattern.
		// Without the source here the scan finds nothing and reports the handler
		// missing — which is this list's way of saying "register your file".
		"\n" + attachAPISource +
		// executor_sandbox_api.go holds handleExecutorSandbox, registered
		// prefix-less because one handler serves the read and the write, so the
		// verbs it accepts are only discoverable from its body (Task 20307).
		"\n" + executorSandboxAPISource +
		// executor_policy_api.go holds handleExecutorLimits and
		// handleExecutorAudience, both prefix-less for the same reason
		// (Task 20310).
		"\n" + executorPolicyAPISource +
		// suggest_api.go holds the suggestions panel's handlers, prefix-less
		// since before the route table existed (moved there by Task 20342).
		"\n" + suggestAPISource +
		// virtual_executors_api.go holds handleVirtualExecutors and
		// handleVirtualExecutor, prefix-less for the sandbox route's reason
		// (Task 20345).
		"\n" + virtualExecutorsAPISource +
		// firewall_api.go holds handleExecutorFirewall and
		// handleProjectFirewall, prefix-less for the same reason (Task 20363).
		"\n" + firewallAPISource +
		// history.go holds handleEventHistory, registered prefix-less with its
		// methods listed beside it, as it was in server.go (Task 20384).
		"\n" + historySource +
		// executor_labels.go holds handleExecutorLabels, prefix-less because
		// one handler serves the read and the edit (Task 20432).
		"\n" + executorLabelsSource +
		// chat_api.go holds handleChat and handleChatHistory, prefix-less as
		// they were in server.go (Task 20536).
		"\n" + chatAPISource
	handlerNames := handlerNamesByPattern()

	for _, rs := range srv.routeTable() {
		if rs.Perm == authz.PermPublic {
			continue // covered by the allowlist test
		}
		method, _, _ := splitPattern(rs.Pattern)

		if method != "" {
			if !mutatingMethods[method] {
				continue
			}
			if !isMutatingPermission(rs.permFor(method)) {
				t.Errorf("route %q is a %s (state-changing) but requires only %q — "+
					"a read permission must not authorize a mutation",
					rs.Pattern, method, rs.permFor(method))
			}
			continue
		}

		// Prefix-less route: find which verbs the handler accepts.
		handler := handlerNames[rs.Pattern]
		if handler == "" {
			t.Errorf("route %q: could not determine its handler name from routes.go — "+
				"the extraction regex in handlerNamesByPattern broke", rs.Pattern)
			continue
		}
		body := handlerBody(sources, handler)
		if body == "" {
			t.Errorf("route %q: handler %s not found in the embedded sources", rs.Pattern, handler)
			continue
		}
		for verb, marker := range map[string][]string{
			http.MethodPost:   {"requirePOST(", "http.MethodPost"},
			http.MethodPut:    {"http.MethodPut"},
			http.MethodPatch:  {"http.MethodPatch"},
			http.MethodDelete: {"http.MethodDelete"},
		} {
			if !containsAnyMarker(body, marker) {
				continue
			}
			if !isMutatingPermission(rs.permFor(verb)) {
				t.Errorf("route %q (handler %s) accepts %s but that verb resolves to %q — "+
					"add a MethodPerms entry or raise Perm",
					rs.Pattern, handler, verb, rs.permFor(verb))
			}
		}
	}
}

// TestRegisterRoutesUsesTheRouteTable is the anti-drift backstop. Enforcement
// lives in gate(), which registerRoutes applies to every table entry; a raw
// mux.HandleFunc would bypass it entirely. The only permitted call site is
// the one inside the table loop.
func TestRegisterRoutesUsesTheRouteTable(t *testing.T) {
	t.Parallel()

	// Any mux.HandleFunc whose first argument is a string literal is a
	// hand-registered route that skipped the permission gate.
	re := regexp.MustCompile(`mux\.HandleFunc\("`)
	for _, src := range []struct{ name, body string }{
		{"routes.go", routesSource},
		{"server.go", serverSource},
		{"executors_api.go", executorsAPISource},
		{"executor_sandbox_api.go", executorSandboxAPISource},
		{"executor_policy_api.go", executorPolicyAPISource},
		{"virtual_executors_api.go", virtualExecutorsAPISource},
		{"firewall_api.go", firewallAPISource},
		{"history.go", historySource},
		{"executor_labels.go", executorLabelsSource},
		{"chat_api.go", chatAPISource},
		{"suggest_api.go", suggestAPISource},
		{"provider_calls.go", providerCallsSource},
	} {
		if loc := re.FindStringIndex(src.body); loc != nil {
			line := 1 + strings.Count(src.body[:loc[0]], "\n")
			t.Errorf("%s:%d registers a route with a literal path via mux.HandleFunc, "+
				"bypassing the permission gate. Add it to routeTable() in routes.go instead.",
				src.name, line)
		}
	}

	// And the table loop must still be the thing that registers.
	if !strings.Contains(routesSource, "mux.HandleFunc(rs.Pattern, s.gate(rs))") {
		t.Error("registerRoutes no longer wires the route table through s.gate — " +
			"permissions would not be enforced")
	}
}

// handlerNamesByPattern maps each route pattern to its handler method name,
// read from the route table source.
func handlerNamesByPattern() map[string]string {
	re := regexp.MustCompile(`Pattern:\s*"([^"]+)",\s*Handler:\s*s\.([a-zA-Z]+),`)
	out := map[string]string{}
	for _, m := range re.FindAllStringSubmatch(routesSource, -1) {
		out[m[1]] = m[2]
	}
	return out
}

// handlerBody returns the source of the named Server method, bounded by the
// next top-level func declaration. Returns "" when not found.
func handlerBody(src, name string) string {
	sig := "func (s *Server) " + name + "("
	i := strings.Index(src, sig)
	if i < 0 {
		return ""
	}
	rest := src[i+len(sig):]
	if rel := strings.Index(rest, "\nfunc "); rel >= 0 {
		return rest[:rel]
	}
	return rest
}

func containsAnyMarker(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// ── End-to-end enforcement ──────────────────────────────────────────────────

// rbacFixture is one OIDC-enabled dashboard plus a signed-in client for each
// role under test.
//
// Building a server and driving a full login flow per test is expensive under
// -race — enough that a dozen of them measurably load the machine and flake
// the package's wall-clock deadline tests. One fixture serves every
// enforcement assertion: the policy is fixed, and each client differs only in
// the group claim its ID token carried.
type rbacFixture struct {
	srv *Server
	ts  *httptest.Server

	viewer   *http.Client // group "readers"   → viewer
	operator *http.Client // group "engineers" → operator
	admin    *http.Client // group "owners"    → admin
	unmapped *http.Client // no matching group → deny-by-default
}

// newRBACFixture builds the shared server and logs each client in. The IdP's
// released groups are flipped between logins, which is safe because logins are
// sequential here.
func newRBACFixture(t *testing.T) *rbacFixture {
	t.Helper()

	idp := newUIFakeIdP(t)
	srv, ts := newOIDCTestServer(t, idp, "", nil)

	resolver, err := authz.New(rbacPolicy())
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	srv.Authz = resolver

	loginAs := func(groups []string) *http.Client {
		idp.groups = groups
		c := jarClient(t)
		login(t, c, ts)
		return c
	}
	return &rbacFixture{
		srv:      srv,
		ts:       ts,
		viewer:   loginAs([]string{"readers"}),
		operator: loginAs([]string{"engineers"}),
		// "/owners" exercises the Keycloak group-path form against the
		// bare "owners" binding in one go.
		admin:    loginAs([]string{"/owners"}),
		unmapped: loginAs([]string{"contractors-with-no-binding"}),
	}
}

// rbacPolicy is the policy the shared fixture enforces.
func rbacPolicy() authz.Config {
	return authz.Config{
		Bindings: []authz.Binding{
			{Claim: authz.ClaimGroup, Value: "readers", Role: authz.RoleViewer},
			{Claim: authz.ClaimGroup, Value: "engineers", Role: authz.RoleOperator},
			{Claim: authz.ClaimGroup, Value: "owners", Role: authz.RoleAdmin},
		},
	}
}

// do issues a request with the signed-in jar client and returns the status.
func do(t *testing.T, c *http.Client, method, url string, body string) (int, string) {
	t.Helper()
	var rdr *strings.Reader
	if body == "" {
		rdr = strings.NewReader("")
	} else {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	return resp.StatusCode, string(buf[:n])
}

// TestEnforcementAcrossRoles drives every role in the ladder against the same
// server, asserting what each may and may not do — and, crucially, which
// status code a denial produces.
func TestEnforcementAcrossRoles(t *testing.T) {
	f := newRBACFixture(t)

	// ── Viewer: can read, cannot act. Denials are 403 because the viewer
	// already has read access, so the resource's existence is not a secret.
	t.Run("viewer reads succeed", func(t *testing.T) {
		if code, body := do(t, f.viewer, http.MethodGet, f.ts.URL+"/api/state", ""); code != http.StatusOK {
			t.Fatalf("viewer GET /api/state = %d, want 200 (body: %s)", code, body)
		}
	})

	viewerDenied := []struct{ method, path, body string }{
		{http.MethodPost, "/api/run", `{}`},
		{http.MethodPost, "/api/stop", `{}`},
		{http.MethodPost, "/api/tasks", `{"title":"x"}`},
		{http.MethodPost, "/api/task/add", `{"title":"x"}`},
		{http.MethodDelete, "/api/tasks/1", ""},
		{http.MethodDelete, "/api/tasks/1/attachments/" + strings.Repeat("a", 32), ""},
		{http.MethodPost, "/api/options/toggle", `{"flag":"auto_evolve","value":true}`},
		{http.MethodPost, "/api/reset", `{}`},
		{http.MethodPost, "/api/executors/enroll", `{}`},
		// The chat spends the caller's model budget and can change the plan;
		// clearing it starts a new conversation (Task 20536).
		{http.MethodPost, "/api/chat", `{"message":"x"}`},
		{http.MethodDelete, "/api/chat/history", ""},
	}
	for _, m := range viewerDenied {
		t.Run("viewer 403 on "+m.method+" "+m.path, func(t *testing.T) {
			code, body := do(t, f.viewer, m.method, f.ts.URL+m.path, m.body)
			if code != http.StatusForbidden {
				t.Fatalf("= %d, want 403 (body: %s)", code, body)
			}
			var env struct {
				Error struct {
					Code    string         `json:"code"`
					Message string         `json:"message"`
					Details map[string]any `json:"details"`
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(body), &env); err != nil {
				t.Fatalf("403 body is not the structured error shape: %v (body: %s)", err, body)
			}
			if env.Error.Code != "FORBIDDEN" {
				t.Errorf("error.code = %q, want FORBIDDEN", env.Error.Code)
			}
			if env.Error.Details["required_permission"] == nil {
				t.Error("403 should name the required permission so the UI can explain it")
			}
			// The denial must not echo policy internals back to the caller.
			if strings.Contains(body, "binding") {
				t.Errorf("403 body leaks policy internals: %s", body)
			}
		})
	}

	// ── Operator: drives execution, cannot reconfigure.
	operatorAllowed := []struct{ method, path, body string }{
		{http.MethodGet, "/api/state", ""},
		{http.MethodPost, "/api/tasks", `{"title":"from operator"}`},
		{http.MethodDelete, "/api/chat/history", ""},
	}
	for _, a := range operatorAllowed {
		t.Run("operator allowed "+a.method+" "+a.path, func(t *testing.T) {
			if code, body := do(t, f.operator, a.method, f.ts.URL+a.path, a.body); code == http.StatusForbidden || code == http.StatusNotFound {
				t.Errorf("= %d, want it allowed (body: %s)", code, body)
			}
		})
	}
	operatorDenied := []struct{ method, path, body string }{
		{http.MethodPost, "/api/options/toggle", `{"flag":"auto_evolve","value":true}`},
		{http.MethodPost, "/api/config/set", `{"key":"provider","value":"ollama"}`},
		{http.MethodPost, "/api/executors/enroll", `{}`},
		{http.MethodPost, "/api/reset", `{}`},
	}
	for _, d := range operatorDenied {
		t.Run("operator 403 on "+d.method+" "+d.path, func(t *testing.T) {
			if code, body := do(t, f.operator, d.method, f.ts.URL+d.path, d.body); code != http.StatusForbidden {
				t.Errorf("= %d, want 403 (body: %s)", code, body)
			}
		})
	}

	// ── Unmapped user: must not be able to tell a project it cannot read
	// from one that does not exist.
	unmappedProjectRoutes := []struct{ method, path, body string }{
		{http.MethodGet, "/api/state", ""},
		{http.MethodGet, "/api/tasks", ""},
		{http.MethodPost, "/api/run", `{}`},
		{http.MethodPost, "/api/tasks", `{"title":"x"}`},
		{http.MethodGet, "/api/analytics", ""},
		{http.MethodGet, "/api/tasks/1/attachments", ""},
	}
	for _, r := range unmappedProjectRoutes {
		t.Run("unmapped 404 on "+r.method+" "+r.path, func(t *testing.T) {
			code, body := do(t, f.unmapped, r.method, f.ts.URL+r.path, r.body)
			if code != http.StatusNotFound {
				t.Fatalf("= %d, want 404 (body: %s)", code, body)
			}
			// Identical to a genuine miss: no hint that this was an
			// authorization failure.
			low := strings.ToLower(body)
			if strings.Contains(low, "permission") || strings.Contains(low, "role") ||
				strings.Contains(low, "forbidden") {
				t.Errorf("404 body discloses that this is an authorization failure: %s", body)
			}
		})
	}
	t.Run("unmapped 403 on a global scope", func(t *testing.T) {
		// Global scope has no existence to protect, so 403 is correct.
		if code, _ := do(t, f.unmapped, http.MethodPost, f.ts.URL+"/api/executors/enroll", `{}`); code != http.StatusForbidden {
			t.Errorf("= %d, want 403", code)
		}
	})

	// ── An index the caller cannot see is nonexistent, not forbidden.
	for _, idx := range []string{"99", "abc"} {
		t.Run("unreadable project_idx="+idx+" is 404", func(t *testing.T) {
			if code, body := do(t, f.admin, http.MethodGet, f.ts.URL+"/api/state?project_idx="+idx, ""); code != http.StatusNotFound {
				t.Errorf("= %d, want 404 (body: %s)", code, body)
			}
		})
	}

	// ── /api/me is what the frontend gates its controls on.
	t.Run("me reports the viewer permission set", func(t *testing.T) {
		code, body := do(t, f.viewer, http.MethodGet, f.ts.URL+"/api/me", "")
		if code != http.StatusOK {
			t.Fatalf("GET /api/me = %d, want 200", code)
		}
		var me struct {
			OIDCEnabled       bool     `json:"oidc_enabled"`
			Authenticated     bool     `json:"authenticated"`
			Role              string   `json:"role"`
			Permissions       []string `json:"permissions"`
			GlobalPermissions []string `json:"global_permissions"`
		}
		if err := json.Unmarshal([]byte(body), &me); err != nil {
			t.Fatalf("/api/me is not JSON: %v (body: %s)", err, body)
		}
		if !me.OIDCEnabled || !me.Authenticated {
			t.Errorf("oidc_enabled=%v authenticated=%v, want both true", me.OIDCEnabled, me.Authenticated)
		}
		if me.Role != "viewer" {
			t.Errorf("role = %q, want viewer", me.Role)
		}
		sort.Strings(me.Permissions)
		if want := "executor.read,project.read,view.prefs"; strings.Join(me.Permissions, ",") != want {
			t.Errorf("permissions = %v, want [%s]", me.Permissions, want)
		}
		if me.GlobalPermissions == nil {
			t.Error("global_permissions must be present so fleet tabs can be gated")
		}
	})

	// ── Claim-shape end to end: the admin client logged in with the
	// Keycloak group-path form "/owners" against a bare "owners" binding.
	t.Run("keycloak group path matches a bare binding", func(t *testing.T) {
		code, body := do(t, f.admin, http.MethodGet, f.ts.URL+"/api/me", "")
		if code != http.StatusOK {
			t.Fatalf("GET /api/me = %d", code)
		}
		var me struct {
			Role string `json:"role"`
		}
		if err := json.Unmarshal([]byte(body), &me); err != nil {
			t.Fatalf("decode /api/me: %v", err)
		}
		if me.Role != "admin" {
			t.Errorf("role = %q, want admin — '/owners' should match the bare 'owners' binding", me.Role)
		}
	})

	// ── Audit: denials always, privileged grants too, routine reads never.
	t.Run("decisions are audited", func(t *testing.T) {
		log, err := eventlog.Open(f.srv.WorkDir)
		if err != nil {
			t.Fatalf("open event log: %v", err)
		}
		defer log.Close()
		events, _, err := log.List(eventlog.AuditFilter{})
		if err != nil {
			t.Fatalf("list audit events: %v", err)
		}

		var denials, grants, readGrants int
		for _, ev := range events {
			switch ev.EventType {
			case "authz.denied":
				denials++
				if ev.Actor != "alice@example.com" {
					t.Errorf("denial recorded actor %q, want the acting subject", ev.Actor)
				}
				if !strings.Contains(ev.Payload, `"outcome":"denied"`) {
					t.Errorf("denial payload missing outcome: %s", ev.Payload)
				}
			case "authz.granted":
				if strings.Contains(ev.Payload, `"permission":"project.read"`) {
					readGrants++
				}
				if strings.Contains(ev.Payload, `"permission":"task.mutate"`) {
					grants++
					if ev.Actor != "alice@example.com" {
						t.Errorf("grant recorded actor %q, want the acting subject", ev.Actor)
					}
				}
			}
		}
		if denials == 0 {
			t.Error("no authz.denied record was written for the rejected mutations")
		}
		if grants == 0 {
			t.Error("no authz.granted record for the operator's permitted task.mutate")
		}
		if readGrants > 0 {
			t.Errorf("%d routine read grants were audited — the log would drown in dashboard polling", readGrants)
		}
		report, err := log.Verify()
		if err != nil {
			t.Fatalf("verify audit chain: %v", err)
		}
		if !report.OK {
			t.Errorf("audit chain broken after authz appends: %+v", report)
		}
	})
}

// TestScopedBindingEnforcedPerProject drives the scoped-precedence rule
// through the HTTP layer: the same user is an operator on one project and a
// viewer on another, and the API agrees as they switch.
func TestScopedBindingEnforcedPerProject(t *testing.T) {
	dirB := setupProjectDir(t, "project B", nil)

	idp := newUIFakeIdP(t)
	idp.groups = []string{"engineers"}
	srv, ts := newOIDCTestServer(t, idp, "", nil)
	// The server's own workdir is project 0; dirB becomes project 1.
	srv.Projects = []string{dirB}

	absB, err := filepath.Abs(dirB)
	if err != nil {
		t.Fatalf("abs(%s): %v", dirB, err)
	}
	resolver, err := authz.New(authz.Config{
		Bindings: []authz.Binding{
			// Operator everywhere…
			{Claim: authz.ClaimGroup, Value: "engineers", Role: authz.RoleOperator},
			// …but held down to viewer on project B, bound by path.
			{Claim: authz.ClaimGroup, Value: "engineers", Role: authz.RoleViewer, Project: absB},
		},
	})
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	srv.Authz = resolver

	c := jarClient(t)
	login(t, c, ts)

	// Both projects are readable.
	for _, idx := range []string{"0", "1"} {
		if code, body := do(t, c, http.MethodGet, ts.URL+"/api/state?project_idx="+idx, ""); code != http.StatusOK {
			t.Errorf("GET /api/state?project_idx=%s = %d, want 200 (body: %s)", idx, code, body)
		}
	}

	// Project 0: the global operator binding applies.
	if code, body := do(t, c, http.MethodPost, ts.URL+"/api/tasks?project_idx=0", `{"title":"on A"}`); code == http.StatusForbidden {
		t.Errorf("operator POST /api/tasks on project 0 = 403, want allowed (body: %s)", body)
	}
	// Project 1: the path-scoped downgrade to viewer applies.
	if code, body := do(t, c, http.MethodPost, ts.URL+"/api/tasks?project_idx=1", `{"title":"on B"}`); code != http.StatusForbidden {
		t.Errorf("viewer-on-B POST /api/tasks = %d, want 403 (body: %s)", code, body)
	}
}

// TestOIDCDisabledGrantsEverything is the backwards-compatibility guarantee:
// single-tenant local use must not change at all.
func TestOIDCDisabledGrantsEverything(t *testing.T) {
	dir := setupProjectDir(t, cloopGoal, nil)
	srv := New(dir, 0, "")
	// A resolver that would deny everything, to prove it is not consulted.
	resolver, err := authz.New(authz.Config{DefaultRole: authz.RoleNone})
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	srv.Authz = resolver
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	if srv.authzActive() {
		t.Fatal("RBAC must not be active with OIDC disabled")
	}
	for _, path := range []string{"/", "/api/state", "/api/tasks", "/api/executors"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
			t.Errorf("GET %s = %d with OIDC disabled — behavior changed", path, resp.StatusCode)
		}
	}

	// /api/me must still report a full permission set so the frontend
	// renders every control locally.
	me := apiGET(t, ts, "/api/me")
	perms, _ := me["permissions"].([]any)
	if len(perms) != len(authz.AllPermissions) {
		t.Errorf("/api/me reported %d permissions with OIDC disabled, want all %d",
			len(perms), len(authz.AllPermissions))
	}
}

// TestOIDCEnabledWithoutPolicyKeepsLegacyBehavior guards the upgrade path:
// a deployment that turned on SSO before RBAC existed has no role_mappings,
// and enforcing an empty policy would lock every user out of their own
// dashboard.
func TestOIDCEnabledWithoutPolicyKeepsLegacyBehavior(t *testing.T) {
	idp := newUIFakeIdP(t)
	srv, ts := newOIDCTestServer(t, idp, "", nil)

	// Exactly what cmd/ui_cmd.go builds when no role_mappings are set.
	resolver, err := authz.New(authz.Config{})
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	srv.Authz = resolver

	if srv.authzActive() {
		t.Fatal("RBAC must not be active without a configured policy")
	}

	c := jarClient(t)
	login(t, c, ts)
	for _, path := range []string{"/api/state", "/api/tasks", "/api/projects"} {
		if code, body := do(t, c, http.MethodGet, ts.URL+path, ""); code != http.StatusOK {
			t.Errorf("GET %s = %d without a configured policy, want 200 (body: %s)", path, code, body)
		}
	}
}

// TestStaticTokenBypassesRBAC keeps API automation working: the bearer token
// is the deployment's own secret, so presenting it is an operator
// credential, exactly as it was before RBAC.
func TestStaticTokenBypassesRBAC(t *testing.T) {
	idp := newUIFakeIdP(t)
	srv, ts := newOIDCTestServer(t, idp, "s3cret", nil)
	resolver, err := authz.New(authz.Config{DefaultRole: authz.RoleNone})
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	srv.Authz = resolver

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/state", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("token request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("token-authenticated GET /api/state = %d, want 200", resp.StatusCode)
	}
}

// ── Frontend gating ─────────────────────────────────────────────────────────

// TestFrontendPermissionAttributesAreValid checks that every data-perm /
// data-global-perm attribute in the dashboard names a real permission. A
// typo would silently gate nothing (can() would compare against a string the
// server never emits), leaving a control visible that 403s on click.
func TestFrontendPermissionAttributesAreValid(t *testing.T) {
	t.Parallel()

	valid := map[string]bool{}
	for _, p := range authz.AllPermissions {
		valid[string(p)] = true
	}

	re := regexp.MustCompile(`data-(?:global-)?perm="([^"]+)"`)
	matches := re.FindAllStringSubmatch(dashboardSource, -1)
	if len(matches) == 0 {
		t.Fatal("no data-perm attributes found — the frontend does not gate any control on permissions")
	}
	for _, m := range matches {
		if !valid[m[1]] {
			t.Errorf("dashboard gates a control on %q, which is not a known permission "+
				"(see authz.AllPermissions) — the gate would never deny", m[1])
		}
	}
}

// TestFrontendGatesTheHighRiskControls names the controls that must not be
// clickable by a role that cannot use them. These are the actions that spend
// money, change what code runs, or reshape a project.
func TestFrontendGatesTheHighRiskControls(t *testing.T) {
	t.Parallel()

	required := []struct{ marker, perm, why string }{
		{`id="ctrlRun"`, "run.start", "starting a run spends the token budget"},
		{`id="ctrlStop"`, "run.stop", "stopping a run"},
		// The same pair on the Tasks tab (Task 20253). A second copy of a
		// control is a second chance to forget its gate.
		{`id="tasksCtrlRun"`, "run.start", "starting a run from the Tasks tab spends the token budget"},
		{`id="tasksCtrlStop"`, "run.stop", "stopping a run from the Tasks tab"},
		{`id="goalEditBtn"`, "project.write", "changing the goal reshapes the project"},
		{`id="instructionsEditBtn"`, "project.write", "changing instructions reshapes the project"},
		{`data-action="submitAddTask"`, "task.mutate", "adding a task"},
		{`id="suggestBtn"`, "task.mutate", "brainstorming spends provider budget"},
		// The dialog is deferred (Task 20386); the action fetches it.
		{`data-action="openEnrollModal"`, "executor.manage", "enrolling a device lets it run workloads"},
	}
	for _, r := range required {
		t.Run(r.perm+" on "+r.marker, func(t *testing.T) {
			i := strings.Index(dashboardSource, r.marker)
			if i < 0 {
				t.Fatalf("control %s no longer exists in the dashboard — update this test", r.marker)
			}
			// Scan the enclosing tag for the permission attribute.
			start := strings.LastIndex(dashboardSource[:i], "<")
			end := strings.Index(dashboardSource[i:], ">")
			if start < 0 || end < 0 {
				t.Fatalf("could not isolate the tag around %s", r.marker)
			}
			tag := dashboardSource[start : i+end]
			if !strings.Contains(tag, `data-perm="`+r.perm+`"`) &&
				!strings.Contains(tag, `data-global-perm="`+r.perm+`"`) {
				t.Errorf("control %s is not gated on %q (%s).\nTag: %s",
					r.marker, r.perm, r.why, tag)
			}
		})
	}
}

// TestFrontendHandles403Gracefully checks the client degrades instead of
// failing silently when the server denies an action: both API helpers must
// route through the shared response parser, and that parser must explain a
// 403 and re-resolve the permission set (which a policy change may have
// altered under the client).
func TestFrontendHandles403Gracefully(t *testing.T) {
	t.Parallel()

	required := []struct{ snippet, why string }{
		{"function parseAPIResponse(r, retry)", "the shared response parser must exist"},
		{"if (r.status === 403)", "403 must be handled distinctly from other errors"},
		{"function handleForbidden(", "denials need a dedicated explanation path"},
		{"refreshPermissions()", "a 403 means the client's permission view is stale"},
		{"function applyPermissionGating(", "controls must be hidden/disabled by permission"},
		{"parseAPIResponse(r, _again ? null : () => api(url, body, true))", "api() must use the shared parser"},
		{"parseAPIResponse(r, _again ? null : () => apiMethod(method, url, body, true))", "apiMethod() must use the shared parser"},
	}
	for _, r := range required {
		if !strings.Contains(dashboardSource, r.snippet) {
			t.Errorf("dashboard is missing %q — %s", r.snippet, r.why)
		}
	}

	// Neither helper may keep its own 401-only handling, which would let a
	// 403 fall through to .json() and surface as an unexplained failure.
	if strings.Count(dashboardSource, "if (r.status === 401) { handleUnauthorized(r); return Promise.reject(new Error('401')); }") > 1 {
		t.Error("more than one inline 401 handler remains — every API helper should " +
			"route through parseAPIResponse so 403s are handled uniformly")
	}

	// The claim-age retry is bounded at one attempt (Task 20359): the replay
	// passes _again, so a hub that keeps refusing for a reason a renewal
	// cannot fix is reported rather than renewed against in a loop.
	for _, snippet := range []string{"function api(url, body, _again)", "function apiMethod(method, url, body, _again)"} {
		if !strings.Contains(dashboardSource, snippet) {
			t.Errorf("dashboard is missing %q — the claim-renewal retry must be bounded at one attempt", snippet)
		}
	}
	// And only a denial the hub marked renewable is retried: which reasons
	// qualify is the server's judgement, not the browser's guess.
	if !strings.Contains(dashboardSource, "if (retry && details.renewable)") {
		t.Error("handleForbidden retries denials the server did not mark renewable")
	}
	// No call site may open the token prompt on a 401 by itself: on an SSO hub
	// that prompt asks for a credential no identity provider issues (Task
	// 20330). handleUnauthorized decides, and is the one caller.
	if n := strings.Count(dashboardSource, "showLoginModal();"); n != 1 {
		t.Errorf("showLoginModal() is called %d times, want once, from handleUnauthorized", n)
	}
}

// TestUnresolvableProjectIdxDoesNotFallBackToGlobalScope is a regression
// guard for a fail-open in scope derivation.
//
// The zero authz.Scope *is* the global scope. If an unresolvable {idx} path
// segment produced the zero Scope, the permission would be evaluated against
// the caller's fleet-wide authority — so a user holding a global run.start
// could pass the gate for a project index they cannot see, and only the
// handler's own range check would stop them. The gate must refuse first.
func TestUnresolvableProjectIdxDoesNotFallBackToGlobalScope(t *testing.T) {
	idp := newUIFakeIdP(t)
	idp.groups = []string{"engineers"}
	srv, ts := newOIDCTestServer(t, idp, "", nil)

	// A globally-scoped operator: holds run.start everywhere.
	resolver, err := authz.New(authz.Config{
		Bindings: []authz.Binding{
			{Claim: authz.ClaimGroup, Value: "engineers", Role: authz.RoleOperator},
		},
	})
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	srv.Authz = resolver

	c := jarClient(t)
	login(t, c, ts)

	// Sanity: a resolvable index is not refused. Asserted on a read-only
	// route on purpose — POSTing to .../run would start an actual workload
	// and register a live executor session that outlives this test, which
	// pollutes global fleet state for the rest of the package.
	if code, body := do(t, c, http.MethodGet, ts.URL+"/api/state?project_idx=0", ""); code != http.StatusOK {
		t.Fatalf("GET /api/state?project_idx=0 = %d for a resolvable index (body: %s)", code, body)
	}

	for _, idx := range []string{"99", "-1", "abc"} {
		t.Run("idx="+idx, func(t *testing.T) {
			code, body := do(t, c, http.MethodPost, ts.URL+"/api/projects/"+idx+"/run", `{}`)
			if code != http.StatusNotFound {
				t.Errorf("POST /api/projects/%s/run = %d, want 404 — an unresolvable "+
					"index must not be evaluated against the global scope (body: %s)",
					idx, code, body)
			}
		})
	}
}

// TestScopeForNeverSilentlyWidens asserts the invariant directly, so the
// property survives even if the routes above change shape.
func TestScopeForNeverSilentlyWidens(t *testing.T) {
	t.Parallel()

	srv := &Server{WorkDir: t.TempDir()}
	req := httptest.NewRequest(http.MethodPost, "/api/projects/99/run", nil)
	req.SetPathValue("idx", "99")

	scope, ok := srv.scopeFor(scopeProjectIdx, req)
	if ok {
		t.Fatal("an out-of-range project index reported ok=true")
	}
	if !scope.IsGlobal() {
		t.Fatal("test assumption broken: the unresolved scope is expected to be the zero value")
	}
	// The point: ok=false is the ONLY thing distinguishing this from a
	// legitimate global-scope request, so callers must honour it.
	if globalScope, globalOK := srv.scopeFor(scopeGlobal, req); !globalOK || globalScope != scope {
		t.Error("an unresolved project scope must be indistinguishable from the global " +
			"scope by value alone — which is exactly why gate() must check ok")
	}
}

// TestNoAuditWritesWhenRBACIsInactive pins a behavioural *and* performance
// invariant. With OIDC disabled every request is granted everything, so an
// authz record would say nothing beyond "a request happened" — while costing
// a SQLite open on every mutation. Auditing unconditionally regressed the
// single-tenant hot path (and tripled the package's -race runtime) before
// this guard was added.
func TestNoAuditWritesWhenRBACIsInactive(t *testing.T) {
	dir := setupProjectDir(t, cloopGoal, nil)
	srv := New(dir, 0, "")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	if srv.authzActive() {
		t.Fatal("test assumption broken: RBAC should be inactive with OIDC disabled")
	}

	// Drive a privileged mutation that would otherwise be audited.
	c := &http.Client{}
	if code, _ := do(t, c, http.MethodPost, ts.URL+"/api/tasks", `{"title":"local task"}`); code >= 500 {
		t.Fatalf("POST /api/tasks failed with %d", code)
	}

	log, err := eventlog.Open(dir)
	if err != nil {
		t.Fatalf("open event log: %v", err)
	}
	defer log.Close()
	events, _, err := log.List(eventlog.AuditFilter{})
	if err != nil {
		t.Fatalf("list audit events: %v", err)
	}
	for _, ev := range events {
		if strings.HasPrefix(ev.EventType, "authz.") {
			t.Errorf("authz record %q written with RBAC inactive — single-tenant "+
				"behavior must be unchanged and the mutation path must not pay "+
				"for an audit open", ev.EventType)
		}
	}
}
