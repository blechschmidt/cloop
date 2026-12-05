// Identity resolution and blast-radius planning.
//
// Everything here runs before a single row is written, and --dry-run stops
// after it. That split is deliberate: the operator sees exactly the set the
// write will act on, because it *is* the set the write acts on.

package offboard

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apitoken"
	"github.com/blechschmidt/cloop/pkg/projectmember"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// BuildPlan resolves the identity and collects every surface it holds.
func BuildPlan(o Options) (Plan, error) {
	if o.DB == nil {
		return Plan{}, fmt.Errorf("offboard: nil database")
	}
	input := strings.TrimSpace(o.Identity)
	if input == "" && o.Target == nil {
		return Plan{}, fmt.Errorf("offboard: identity is required")
	}

	sessions, err := o.DB.ListSessions()
	if err != nil {
		return Plan{}, fmt.Errorf("list sessions: %w", err)
	}
	store, err := apitoken.NewSQLStore(o.DB)
	if err != nil {
		return Plan{}, err
	}
	tokens, err := store.List()
	if err != nil {
		return Plan{}, fmt.Errorf("list api tokens: %w", err)
	}

	var (
		target   Target
		warnings []string
	)
	if o.Target != nil {
		// Resolved by the caller (Task 20415): taken as it is, and only
		// completed with the canonical key a plan needs.
		target = o.Target.normalized(input)
		warnings = unreadableOwnerWarnings(tokens)
	} else {
		target, warnings = resolve(input, sessions, tokens)
	}
	plan := Plan{Target: target, Warnings: warnings}

	// Sessions. The live authenticator when there is one — it is the authority
	// in both store modes, and on a hub with no durable store the table read
	// above is empty however many people are signed in.
	if o.Sessions != nil {
		live, err := o.Sessions.List()
		if err != nil {
			return Plan{}, fmt.Errorf("list live sessions: %w", err)
		}
		for _, s := range live {
			if target.matchesIdentity(s.Subject, s.Email) || target.matchesAccount(s.Username, s.OID) {
				plan.Sessions = append(plan.Sessions, s)
			}
		}
	} else {
		for _, row := range sessions {
			if !target.matchesSession(row) {
				continue
			}
			plan.Sessions = append(plan.Sessions, SessionRef{
				ID:        row.ID,
				Subject:   row.Subject,
				Email:     row.Email,
				IP:        row.IP,
				IssuedAt:  row.IssuedAt,
				ExpiresAt: row.ExpiresAt,
				Kind:      defaultKind(row.Kind),
				Username:  row.Username,
				OID:       row.OID,
			})
		}
	}

	// Tokens and glasses links. Only live ones: a token already revoked or
	// expired is not a surface, and listing it would inflate the blast radius
	// an operator is being asked to approve.
	now := o.now()
	for _, tok := range tokens {
		if !tok.RevokedAt.IsZero() {
			continue
		}
		if !tok.ExpiresAt.IsZero() && !now.Before(tok.ExpiresAt) {
			continue
		}
		if !target.matchesOwner(tok.Owner) {
			continue
		}
		ref := TokenRef{
			ID:        tok.ID,
			Name:      tok.Name,
			Prefix:    tok.Prefix,
			Kind:      tok.Kind,
			Owner:     tok.Owner.Key(),
			Roles:     tok.Roles,
			ExpiresAt: tok.ExpiresAt,
		}
		if tok.Kind == apitoken.KindGlasses {
			plan.Glasses = append(plan.Glasses, ref)
		} else {
			plan.Tokens = append(plan.Tokens, ref)
		}
	}

	// Deny bindings.
	denies, denyWarnings := plannedDenies(target)
	plan.Denies = denies
	plan.Warnings = append(plan.Warnings, denyWarnings...)

	// Project memberships (Task 20366): projects this person can reach but
	// does not own. Read from the table itself — it is the authority; every
	// reader, the hub's request path included, caches exactly these rows. A
	// failure is a warning: Run removes memberships by identity, not by the
	// paths listed here, so what is lost is the preview, and that must not
	// be a reason to refuse to offboard somebody.
	if members, err := o.DB.ListProjectMembers(); err != nil {
		plan.Warnings = append(plan.Warnings,
			fmt.Sprintf("could not enumerate project memberships: %v", err))
	} else {
		keys := map[string]bool{}
		for _, k := range target.OwnerKeys() {
			keys[k] = true
		}
		for _, m := range members {
			if keys[projectmember.NormalizeKey(m.IdentityKey)] {
				plan.Memberships = append(plan.Memberships, MembershipRef{
					Path: m.ProjectPath, Role: m.Role, Identity: m.IdentityKey,
				})
			}
		}
	}

	// Named team memberships (Task 20478), read the same way and for the same
	// reason: Run removes them by identity, so a failure costs the preview.
	if members, err := o.DB.ListTeamMembers(); err != nil {
		plan.Warnings = append(plan.Warnings,
			fmt.Sprintf("could not enumerate team memberships: %v", err))
	} else {
		keys := map[string]bool{}
		for _, k := range target.OwnerKeys() {
			keys[k] = true
		}
		for _, m := range members {
			if keys[projectmember.NormalizeKey(m.IdentityKey)] {
				plan.TeamMemberships = append(plan.TeamMemberships, TeamMembershipRef{
					Team: m.TeamSlug, Identity: m.IdentityKey,
				})
			}
		}
	}

	// Budget shares naming the person either way (Task 20535), read the same
	// way and for the same reason: Run removes them by identity.
	if shares, err := o.DB.ListBudgetShares(); err != nil {
		plan.Warnings = append(plan.Warnings,
			fmt.Sprintf("could not enumerate budget shares: %v", err))
	} else {
		keys := map[string]bool{}
		for _, k := range target.OwnerKeys() {
			keys[k] = true
		}
		for _, b := range shares {
			if keys[b.Owner] || keys[b.Sharee] {
				plan.BudgetShares = append(plan.BudgetShares, BudgetShareRef{Owner: b.Owner, Sharee: b.Sharee})
			}
		}
	}

	// A legal hold placed on any spelling of the person (Task 20415) keeps
	// what they stored, as --keep-credentials does. Unreadable holds keep it
	// too: an offboarding that cannot tell whether evidence is under a hold
	// must not destroy it, and severing access does not depend on knowing.
	if h, held, err := o.DB.LegalHoldFor(target.OwnerKeys()); err != nil {
		o.KeepCredentials = true
		plan.Warnings = append(plan.Warnings, "legal holds could not be read, so this run keeps the stored "+
			"credentials as if one were placed: "+err.Error())
	} else if held {
		o.KeepCredentials = true
		plan.Hold = &HoldRef{Identity: h.Identity, Reason: h.Reason, PlacedAt: h.PlacedAt, PlacedBy: h.PlacedBy}
	}

	// What the identity keeps here (Task 20400): personal secrets and the
	// grants over them, requests it filed, Claude logins.
	plan.Credentials = planCredentials(o, target, tokens, &plan.Warnings)

	// Projects — reported, never deleted.
	ownerKeys := target.OwnerKeys()
	if o.Projects != nil {
		owned, err := o.Projects.Owned(ownerKeys)
		if err != nil {
			plan.Warnings = append(plan.Warnings,
				fmt.Sprintf("could not enumerate owned projects: %v", err))
		} else {
			plan.Projects = owned
		}
	} else {
		plan.Warnings = append(plan.Warnings,
			"project ownership was not checked: no project registry available to this run")
	}

	// Running tasks in those projects.
	if o.Tasks != nil {
		for _, p := range plan.Projects {
			running, err := o.Tasks.Running(p.Path)
			if err != nil {
				plan.Warnings = append(plan.Warnings,
					fmt.Sprintf("could not read running tasks for %s: %v", p.Path, err))
				continue
			}
			for _, t := range running {
				t.ProjectName = p.Name
				plan.Tasks = append(plan.Tasks, t)
			}
		}
	} else if len(plan.Projects) > 0 {
		plan.Warnings = append(plan.Warnings,
			"running tasks were not checked: no execution surface available to this run")
	}

	// Leases held on behalf of those projects.
	if o.Leases != nil {
		owned := map[string]struct{}{}
		for _, p := range plan.Projects {
			owned[p.Path] = struct{}{}
		}
		personal := map[string]PersonalGrantRef{}
		for _, g := range plan.Credentials.Grants {
			personal[g.ID] = g
		}
		for _, l := range o.Leases.LiveLeases() {
			if _, ok := owned[l.ProjectID]; ok {
				plan.Leases = append(plan.Leases, l)
				continue
			}
			// A lease on somebody else's project can still hold this person's
			// credential, through a grant over one of their personal secrets.
			// It is not released — the rest of what it carries belongs to the
			// colleague's run — but it is named: the grant is revoked below,
			// so the lease is not extended, and it lapses within its period.
			for _, id := range l.GrantIDs {
				if g, ok := personal[id]; ok {
					plan.Warnings = append(plan.Warnings, fmt.Sprintf(
						"lease %s on %s (executor %s) holds %s, a personal credential of this identity: "+
							"its grant is revoked by this run, so the lease is not extended and lapses by %s — "+
							"revoke the lease under Secrets → Leases to end it sooner",
						l.ID, l.ProjectID, l.ExecutorID, g.SecretName, l.ExpiresAt.UTC().Format(time.RFC3339)))
					break
				}
			}
		}
	} else {
		plan.Warnings = append(plan.Warnings,
			"secret leases were not checked: no broker available to this run")
	}

	return plan, nil
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

// ResolveTarget expands seeds — emails, and subjects spelt "sub:<subject>" —
// into every identifier that addresses the same person, as an operator's input
// is expanded (Task 20415). A SCIM directory calls it with the identifiers the
// identity provider vouched for, and checks the result for an ambiguity before
// acting on it.
func ResolveTarget(db *statedb.DB, seeds []string) (Target, error) {
	if db == nil {
		return Target{}, fmt.Errorf("offboard: nil database")
	}
	sessions, err := db.ListSessions()
	if err != nil {
		return Target{}, fmt.Errorf("list sessions: %w", err)
	}
	store, err := apitoken.NewSQLStore(db)
	if err != nil {
		return Target{}, err
	}
	tokens, err := store.List()
	if err != nil {
		return Target{}, fmt.Errorf("list api tokens: %w", err)
	}
	var out Target
	for i, seed := range seeds {
		seed = strings.TrimSpace(seed)
		if seed == "" {
			continue
		}
		t, _ := resolve(seed, sessions, tokens)
		if i == 0 || out.Input == "" {
			out.Input = seed
		}
		out.Emails = mergeSorted(out.Emails, t.Emails)
		out.Subjects = mergeSorted(out.Subjects, t.Subjects)
	}
	return out.normalized(out.Input), nil
}

// normalized completes a caller-resolved target: lowercased emails, usernames
// and oids, sorted and deduplicated, and a canonical key.
func (t Target) normalized(input string) Target {
	lower := func(in []string) []string {
		var out []string
		for _, v := range in {
			if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
				out = append(out, v)
			}
		}
		return mergeSorted(nil, out)
	}
	exact := func(in []string) []string {
		var out []string
		for _, v := range in {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
		return mergeSorted(nil, out)
	}
	out := Target{
		Input:     t.Input,
		Emails:    lower(t.Emails),
		Subjects:  exact(t.Subjects),
		Usernames: lower(t.Usernames),
		OIDs:      lower(t.OIDs),
	}
	if out.Input == "" {
		out.Input = input
	}
	switch {
	case len(out.Emails) > 0:
		out.Key = out.Emails[0]
	case len(out.Subjects) > 0:
		out.Key = "sub:" + out.Subjects[0]
	case t.Key != "":
		out.Key = t.Key
	default:
		out.Key = out.Label()
	}
	return out
}

// mergeSorted returns the sorted union of a and b.
func mergeSorted(a, b []string) []string {
	seen := map[string]struct{}{}
	for _, v := range a {
		seen[v] = struct{}{}
	}
	for _, v := range b {
		seen[v] = struct{}{}
	}
	return sortedKeys(seen)
}

// resolve expands what the operator typed into every identifier that addresses
// the same person.
//
// It is a fixpoint rather than a single pass because the identifiers chain: an
// email matches a session, that session supplies a subject, and the subject
// matches a token whose owner carries no email at all. One pass would stop at
// the session and leave the token live — a departed user's PAT still working,
// which is the exact failure this package exists to prevent.
//
// The loop is bounded by the number of distinct identifiers in the two tables,
// and terminates because each iteration either adds one or stops.
func resolve(input string, sessions []statedb.SessionRow, tokens []apitoken.Token) (Target, []string) {
	t := Target{Input: input}
	emails := map[string]struct{}{}
	subjects := map[string]struct{}{}

	// Seed from the literal input. "sub:x" is accepted because that is how an
	// owner key spells a subject, and an operator copying one out of the
	// dashboard should not have to strip the prefix.
	seed := strings.TrimSpace(input)
	seedSub := strings.TrimPrefix(seed, "sub:")

	matchesLiteral := func(sub, email string) bool {
		if email != "" && strings.EqualFold(email, seed) {
			return true
		}
		if sub != "" && (sub == seed || sub == seedSub) {
			return true
		}
		return false
	}

	for {
		grew := false
		note := func(sub, email string) {
			if email != "" {
				k := strings.ToLower(email)
				if _, ok := emails[k]; !ok {
					emails[k] = struct{}{}
					grew = true
				}
			}
			if sub != "" {
				if _, ok := subjects[sub]; !ok {
					subjects[sub] = struct{}{}
					grew = true
				}
			}
		}
		known := func(sub, email string) bool {
			if email != "" {
				if _, ok := emails[strings.ToLower(email)]; ok {
					return true
				}
			}
			if sub != "" {
				if _, ok := subjects[sub]; ok {
					return true
				}
			}
			return matchesLiteral(sub, email)
		}

		for _, row := range sessions {
			if known(row.Subject, row.Email) {
				note(row.Subject, row.Email)
			}
		}
		for _, tok := range tokens {
			if tok.Owner == nil {
				continue
			}
			if known(tok.Owner.Sub, tok.Owner.Email) {
				note(tok.Owner.Sub, tok.Owner.Email)
			}
		}
		if !grew {
			break
		}
	}

	t.Emails = sortedKeys(emails)
	t.Subjects = sortedKeys(subjects)

	// Nothing on this hub matched. The identity may still be one the operator
	// wants denied pre-emptively — a name from an HR feed that never signed in
	// here — so fall back to reading the input the way the `hub role` commands
	// do: an address is an email, anything else is a subject.
	if len(t.Emails) == 0 && len(t.Subjects) == 0 {
		if strings.Contains(seed, "@") {
			t.Emails = []string{strings.ToLower(seed)}
		} else {
			t.Subjects = []string{seedSub}
		}
	}

	if len(t.Emails) > 0 {
		t.Key = t.Emails[0]
	} else {
		t.Key = "sub:" + t.Subjects[0]
	}

	return t, unreadableOwnerWarnings(tokens)
}

// unreadableOwnerWarnings reports tokens whose owner binding did not decode.
//
// These cannot be matched, and — critically — cannot be proven *not* to belong
// to the departing user. Silently skipping them would let an offboarding report
// success over a credential that may well be theirs. Naming them puts the
// decision in front of the operator, who can revoke by id.
func unreadableOwnerWarnings(tokens []apitoken.Token) []string {
	var ids []string
	for _, tok := range tokens {
		if !tok.OwnerUnreadable || !tok.RevokedAt.IsZero() {
			continue
		}
		ids = append(ids, tok.ID)
	}
	if len(ids) == 0 {
		return nil
	}
	sort.Strings(ids)
	return []string{fmt.Sprintf(
		"%d live token(s) have an unreadable owner binding and cannot be matched to "+
			"any identity: %s — review them by hand (`cloop hub token revoke <id>`); "+
			"they may belong to this user",
		len(ids), strings.Join(ids, ", "))}
}

// matchesIdentity reports whether a (subject, email) pair is this person.
func (t Target) matchesIdentity(sub, email string) bool {
	for _, s := range t.Subjects {
		if sub != "" && sub == s {
			return true
		}
	}
	for _, e := range t.Emails {
		if email != "" && strings.EqualFold(email, e) {
			return true
		}
	}
	return false
}

// matchesAccount reports whether a preferred_username or oid is one this
// identity was resolved with (Task 20415).
func (t Target) matchesAccount(username, oid string) bool {
	for _, u := range t.Usernames {
		if username != "" && strings.EqualFold(strings.TrimSpace(username), u) {
			return true
		}
	}
	for _, o := range t.OIDs {
		if oid != "" && strings.EqualFold(strings.TrimSpace(oid), o) {
			return true
		}
	}
	return false
}

// matchesSession reports whether a session row belongs to this identity.
func (t Target) matchesSession(row statedb.SessionRow) bool {
	if t.matchesIdentity(row.Subject, row.Email) || t.matchesAccount(row.Username, row.OID) {
		return true
	}
	// owner_key is denormalised onto the row, so a session whose subject and
	// email columns are somehow empty is still reachable.
	if row.OwnerKey != "" {
		for _, k := range t.OwnerKeys() {
			if strings.EqualFold(row.OwnerKey, k) {
				return true
			}
		}
	}
	return false
}

// matchesOwner reports whether a token's owner binding is this identity.
//
// An unbound token (nil owner) never matches: it belongs to the hub rather than
// to a person, and revoking every unbound token because somebody left would
// break service accounts that have nothing to do with them. Those are surfaced
// as a warning instead when their binding is unreadable.
func (t Target) matchesOwner(o *apitoken.Owner) bool {
	if o == nil {
		return false
	}
	for _, s := range t.Subjects {
		if o.Sub != "" && o.Sub == s {
			return true
		}
	}
	for _, e := range t.Emails {
		if o.Email != "" && strings.EqualFold(o.Email, e) {
			return true
		}
	}
	if t.matchesAccount(o.Username, o.OID) {
		return true
	}
	if key := o.Key(); key != "" {
		for _, k := range t.OwnerKeys() {
			if strings.EqualFold(key, k) {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func marshalPayload(payload map[string]any) (string, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode audit payload: %w", err)
	}
	return string(b), nil
}

// defaultKind names a stored session kind, reading a row from before the
// column as the browser session it is.
func defaultKind(kind string) string {
	if kind == "" {
		return statedb.SessionKindBrowser
	}
	return kind
}
