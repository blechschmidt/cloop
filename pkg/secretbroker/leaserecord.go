package secretbroker

// leaserecord.go: a lease outlives the hub process that issued it (Task 20382).
//
// A lease used to exist only in the broker that issued it — in the memory of
// one hub process. That process kept it alive while its run was live, swept it
// when it lapsed and released it when the run ended. When the process stopped
// — a deploy, a crash, the nightly restart of a hub while a device was running
// a task — the run carried on and its credentials were held by nobody: never
// extended, never swept, never released, and absent from every list an
// operator could read.
//
// A broker built WithLeaseRecords writes each lease it issues to a LeaseStore,
// naming itself the holder, and keeps the record in step: Extend moves its
// deadline, Release deletes it. Both are fenced on the holder, so a process
// that lost a lease to another — the one that adopted its run — can neither
// keep it alive nor end it.
//
// Restore is how a lease changes hands: the process adopting a run takes the
// lease over, after the same checks Extend makes, and from then on it is that
// process's to extend and release. RetireRecord ends a recorded lease that
// nobody will take over — its run ended while no hub held it, or it lapsed.
//
// What a record carries is ids and names: the requester, the actor, the kinds,
// the grants. Never material. A process that takes a lease over has the grants
// and can re-derive whatever it needs from them, so nothing that could be
// replayed is ever written down.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubmetrics"
)

// LeaseRecord is the durable account of a live lease.
type LeaseRecord struct {
	ID string
	// Holder is the hub process that keeps the lease alive and owes its
	// release.
	Holder    string
	Requester Requester
	Actor     string
	IssuedAt  time.Time
	ExpiresAt time.Time
	Kinds     []Kind
	GrantIDs  []string
}

// LeaseStore persists LeaseRecords. Optional: a Store that does not implement
// it keeps leases in memory only, as every broker did before Task 20382.
//
// The conditional writes are what make a lease safe to hand over: each one
// names the holder it expects, so of two processes racing to take the same
// lease over only one succeeds, and the one that lost it cannot write over the
// winner's record.
type LeaseStore interface {
	// PutLease inserts or replaces a record.
	PutLease(r LeaseRecord) error
	// GetLease returns one record, or a wrapped ErrLeaseNotFound.
	GetLease(id string) (LeaseRecord, error)
	// ListLeases returns every record.
	ListLeases() ([]LeaseRecord, error)
	// ExtendLease moves a record's deadline if holder holds it, and reports
	// whether it did.
	ExtendLease(id, holder string, expiresAt time.Time) (bool, error)
	// TakeLease moves a record from one holder to another if from still holds
	// it, and reports whether it did.
	TakeLease(id, from, holder string) (bool, error)
	// DeleteLease removes a record if holder holds it, and reports whether it
	// did.
	DeleteLease(id, holder string) (bool, error)
}

// LeaseGrantStore is an optional LeaseStore extension that rewrites the grants
// a held lease carries if holder still holds it (Task 20403). A store without
// it keeps the grants a record was written with: a process taking such a lease
// over meets a withdrawn grant as revoked, and withdraws it again —
// idempotently — rather than carrying it.
type LeaseGrantStore interface {
	SetLeaseGrants(id, holder string, grantIDs []string) (bool, error)
}

// LeaseWithholdStore is an optional LeaseStore extension that rewrites the
// grants a held lease must withhold if holder still holds it (Task 20533): a
// grant taken back from a live lease is withheld from it for the rest of its
// life, by the process that takes it over as by the one that holds it. A store
// without it keeps the map the record was written with, and a process taking
// such a lease over could deliver a grant taken back from it while the grant
// still stands — so the hub takes such a grant back by revoking, or records
// the lease's revocation, never relying on this alone.
type LeaseWithholdStore interface {
	SetLeaseWithhold(id, holder string, withhold map[string]string) (bool, error)
}

// WithLeaseRecords makes every non-empty lease this broker issues durable,
// held by holder — the hub process's cluster member id. An empty holder
// records nothing: a lease that names no process is one nothing could take
// over from it.
func WithLeaseRecords(holder string) Option {
	return func(b *Broker) {
		b.leaseHolder = strings.TrimSpace(holder)
	}
}

// LeaseHolder returns the process this broker holds leases for, or "".
func (b *Broker) LeaseHolder() string { return b.leaseHolder }

// leaseRecords returns the store's LeaseStore when this broker keeps records.
func (b *Broker) leaseRecords() (LeaseStore, bool) {
	if b.leaseHolder == "" {
		return nil, false
	}
	ls, ok := b.store.(LeaseStore)
	return ls, ok
}

// recordLease writes rec, held by this broker. It reports whether the lease is
// now recorded; false with a nil error means this broker keeps no records.
func (b *Broker) recordLease(rec LeaseRecord) (bool, error) {
	ls, ok := b.leaseRecords()
	if !ok {
		return false, nil
	}
	rec.Holder = b.leaseHolder
	if err := ls.PutLease(rec); err != nil {
		return false, err
	}
	return true, nil
}

// extendRecord moves this broker's record of leaseID to deadline. moved
// reports that the record is not this broker's any more: another process took
// it over, or it was retired.
func (b *Broker) extendRecord(leaseID string, deadline time.Time) (moved bool, err error) {
	ls, ok := b.leaseRecords()
	if !ok {
		return false, nil
	}
	extended, err := ls.ExtendLease(leaseID, b.leaseHolder, deadline)
	if err != nil {
		return false, err
	}
	return !extended, nil
}

// dropRecord deletes this broker's record of leaseID, and reports whether
// another process holds the lease instead — in which case the release is not
// this broker's to make. A record that is simply gone, or a store that cannot
// be read, is not a handover: the release goes ahead.
func (b *Broker) dropRecord(leaseID string) (handedOver bool) {
	ls, ok := b.leaseRecords()
	if !ok {
		return false
	}
	deleted, err := ls.DeleteLease(leaseID, b.leaseHolder)
	if err != nil || deleted {
		return false
	}
	rec, err := ls.GetLease(leaseID)
	if err != nil {
		return false
	}
	return rec.Holder != b.leaseHolder
}

// LeaseRecords returns every recorded lease. Nil when this broker keeps none.
func (b *Broker) LeaseRecords() ([]LeaseRecord, error) {
	ls, ok := b.leaseRecords()
	if !ok {
		return nil, nil
	}
	return ls.ListLeases()
}

// Restore takes over a lease another hub process issued, for the run this one
// adopted: from here on this broker extends it and releases it.
//
// It refuses what Extend would refuse — a lease that lapsed while nobody held
// it, a grant revoked or expired since, a grant no longer issued to the
// requester, a secret that is gone — because taking a lease over is extending
// its life past the process that issued it, and nothing may keep a credential
// alive that its grants no longer allow. A lease another process took over
// first is refused with ErrLeaseMoved.
//
// A lease some of whose grants were revoked while nobody held it, and some not,
// is taken over rather than refused (Task 20403): the returned Lease names the
// revoked ones in Withdrawn, for the adopting process to take back from the
// workload and drop (DropLeaseGrant), and the run keeps the grants nobody
// revoked. Only a lease every grant of which was withdrawn is refused whole.
//
// The returned Lease names the materials the lease carries — grant, secret,
// kind, constraints — and holds none of their values: the workload already has
// them, and this process has no business re-reading them to hold a lease.
func (b *Broker) Restore(ctx context.Context, leaseID string, opts ...RestoreOption) (*Lease, error) {
	var o restoreOptions
	for _, opt := range opts {
		opt(&o)
	}
	ev := Event{Action: ActionRenew, LeaseID: leaseID}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ls, ok := b.leaseRecords()
	if !ok {
		return nil, b.denyf(ev, ErrLeaseNotFound,
			"lease %s cannot be taken over: this broker keeps no lease records", leaseID)
	}
	rec, err := ls.GetLease(leaseID)
	if err != nil {
		if errors.Is(err, ErrLeaseNotFound) {
			return nil, b.denyf(ev, ErrLeaseNotFound,
				"lease %s has no record to take over: it was released, or issued by a hub that kept none", leaseID)
		}
		return nil, fmt.Errorf("secretbroker: read lease %s: %w", leaseID, err)
	}
	ev.Actor = rec.Actor
	ev.ExecutorID = rec.Requester.ExecutorID
	ev.ProjectID = rec.Requester.ProjectID
	ev.RunID = rec.Requester.RunID

	// A revoked lease is never handed on (Task 20419), and whether it was
	// revoked has to be known first: a store that cannot say is a takeover
	// tried again, never one made on a guess. The revocation is decisive
	// whatever else holds — a lapsed lease that was also revoked is refused as
	// revoked, which is what the process enforcing it needs to know.
	whole, revokedGrants, rerr := b.leaseRevoked(leaseID)
	if rerr != nil {
		return nil, fmt.Errorf("secretbroker: take over lease %s: read its revocations: %w", leaseID, rerr)
	}
	if whole != nil {
		return nil, b.refuseRevoked(ev, *whole, "cannot be taken over")
	}

	now := b.now()
	if !now.Before(rec.ExpiresAt) {
		return nil, b.denyf(ev, ErrLeaseExpired,
			"lease %s lapsed at %s while no hub process held it, and cannot be taken over",
			leaseID, rec.ExpiresAt.UTC().Format(time.RFC3339))
	}
	var withdrawn []WithdrawnGrant
	for _, id := range rec.GrantIDs {
		if r, revoked := revokedGrants[id]; revoked {
			// One grant of the lease revoked on the lease itself (Task 20419):
			// withdrawn like a revoked grant, or — the lease's only grant —
			// the whole lease refused.
			if len(rec.GrantIDs) == 1 {
				ev.GrantID = id
				return nil, b.refuseRevoked(ev, r, "holds no other grant, so it cannot be taken over")
			}
			withdrawn = append(withdrawn, WithdrawnGrant{GrantID: id,
				Reason: "grant " + id + " of lease " + leaseID + " " + describeRevocation(r)})
			continue
		}
		_, sentinel, why, final := b.standing(id, rec.Requester, now)
		if sentinel == nil {
			continue
		}
		if !final {
			// The store did not answer. That says nothing about the grant, so
			// neither a takeover nor a withdrawal: the caller tries again.
			return nil, fmt.Errorf("secretbroker: take over lease %s: grant %s%s", leaseID, id, why)
		}
		if errors.Is(sentinel, ErrGrantExpired) || len(rec.GrantIDs) == 1 {
			// An expired grant bounds the lease, which lapsed with it; and a
			// lease of one grant has nothing left to take over without it.
			ev.GrantID = id
			return nil, b.denyf(ev, sentinel, "lease %s holds grant %s%s", leaseID, id, why)
		}
		withdrawn = append(withdrawn, WithdrawnGrant{GrantID: id, Reason: "grant " + id + strings.TrimPrefix(why, ",")})
	}
	if len(withdrawn) == len(rec.GrantIDs) {
		ev.GrantID = withdrawn[0].GrantID
		return nil, b.denyf(ev, ErrGrantRevoked,
			"lease %s holds no grant that still authorises it: %s", leaseID, withdrawn[0].Reason)
	}
	from := rec.Holder
	if from != b.leaseHolder {
		if o.mayTake != nil {
			// Asked last, just before the conditional write: a holder that
			// changes after the answer fails the write below.
			if err := o.mayTake(from); err != nil {
				if errors.Is(err, ErrLeaseMoved) {
					return nil, b.denyf(ev, ErrLeaseMoved, "lease %s cannot be taken over from hub process %s: %v",
						leaseID, from, err)
				}
				return nil, fmt.Errorf("secretbroker: take over lease %s: %w", leaseID, err)
			}
		}
		took, err := ls.TakeLease(leaseID, from, b.leaseHolder)
		if err != nil {
			return nil, fmt.Errorf("secretbroker: take over lease %s: %w", leaseID, err)
		}
		if !took {
			return nil, b.denyf(ev, ErrLeaseMoved,
				"lease %s was taken over by another hub process first", leaseID)
		}
	}

	b.mu.Lock()
	b.leases[leaseID] = &leaseState{
		requester: rec.Requester, actor: rec.Actor, expiresAt: rec.ExpiresAt,
		kinds: append([]Kind(nil), rec.Kinds...), grantIDs: append([]string(nil), rec.GrantIDs...),
		recorded: true,
	}
	b.mu.Unlock()
	// The App tokens the lease feeds come with it (Task 20383): their slots,
	// holding no token yet, to be re-minted at the recorded scope. Slots that
	// cannot be read just now are retried before they are needed.
	b.slotRestoreMu.Lock()
	_ = b.restoreSlots(ev, rec, from)
	b.slotRestoreMu.Unlock()
	for _, k := range rec.Kinds {
		hubmetrics.LeaseEvents.Inc(string(k), hubmetrics.LeaseRenewed)
	}

	ev.Decision = DecisionAllow
	ev.ExpiresAt = rec.ExpiresAt
	ev.Reason = "taken over by the hub process that adopted its run"
	if from != "" && from != b.leaseHolder {
		ev.Reason += " (held until then by " + from + ")"
	}
	if len(withdrawn) > 0 {
		ids := make([]string, 0, len(withdrawn))
		for _, w := range withdrawn {
			ids = append(ids, w.GrantID)
		}
		ev.Reason += "; its revoked grant(s) " + strings.Join(ids, ", ") + " are taken back from the workload"
	}
	b.emit(ev)

	return &Lease{
		ID:         leaseID,
		ExecutorID: rec.Requester.ExecutorID,
		ProjectID:  rec.Requester.ProjectID,
		RunID:      rec.Requester.RunID,
		ActsFor:    rec.Requester.ActsFor,
		IssuedAt:   rec.IssuedAt,
		ExpiresAt:  rec.ExpiresAt,
		Materials:  b.heldMaterials(rec.GrantIDs),
		Withdrawn:  withdrawn,
	}, nil
}

// RestoreOption narrows what Restore takes over.
type RestoreOption func(*restoreOptions)

type restoreOptions struct {
	mayTake func(holder string) error
}

// TakingFrom has Restore ask may whether it may take the lease from the
// process holding it (Task 20451), after every other check and just before
// the conditional write that takes it — so a holder that changes after the
// answer fails the write. nil lets it; an error wrapping ErrLeaseMoved refuses
// the takeover as moved, with a denied row; any other error is returned as
// one the caller may try again.
//
// The hub's process adopting a run asks it whether it still owns the run: a
// retry from a process the run has moved away from must not take the lease
// back from the process that adopted the run since and holds it for the run.
func TakingFrom(may func(holder string) error) RestoreOption {
	return func(o *restoreOptions) { o.mayTake = may }
}

// HeldLease describes a lease this broker holds — its ids, its current
// deadline and the grants it carries, by name — without opening any of its
// materials. It is for a caller that keeps a lease alive past the call that
// issued it and must not keep the material that call returned: the workspace
// lease a git proxy session stands on (Task 20390). False for a lease this
// broker does not hold.
func (b *Broker) HeldLease(leaseID string) (*Lease, bool) {
	b.mu.Lock()
	st, ok := b.leases[leaseID]
	var (
		req     Requester
		expires time.Time
		grants  []string
	)
	if ok {
		req, expires = st.requester, st.expiresAt
		grants = append(grants, st.grantIDs...)
	}
	b.mu.Unlock()
	if !ok {
		return nil, false
	}
	return &Lease{
		ID:         leaseID,
		ExecutorID: req.ExecutorID,
		ProjectID:  req.ProjectID,
		RunID:      req.RunID,
		ActsFor:    req.ActsFor,
		IssuedAt:   b.now(),
		ExpiresAt:  expires,
		Materials:  b.heldMaterials(grants),
	}, true
}

// heldMaterials describes the materials a taken-over lease carries without
// opening any of them.
func (b *Broker) heldMaterials(grantIDs []string) []Material {
	var out []Material
	for _, id := range grantIDs {
		g, err := b.store.GetGrant(id)
		if err != nil {
			continue
		}
		s, err := b.store.GetSecret(g.SecretID)
		if err != nil {
			continue
		}
		out = append(out, Material{
			GrantID:     g.ID,
			SecretID:    s.ID,
			SecretName:  s.Name,
			Kind:        s.Kind,
			Constraints: g.Constraints,
			Summary:     "delivered before the hub process holding it stopped",
		})
	}
	return out
}

// RetireRecord ends a recorded lease that no hub process will take over: its
// run ended while nobody held it, or it lapsed and has been swept from the
// devices that held it. The record goes — conditionally on it still being
// held by rec.Holder, so a lease a process took over meanwhile is left alone —
// and the lease's trail gets the release row its holder never wrote. It
// reports whether the record was retired.
func (b *Broker) RetireRecord(rec LeaseRecord, reason string) (bool, error) {
	ls, ok := b.store.(LeaseStore)
	if !ok {
		return false, nil
	}
	deleted, err := ls.DeleteLease(rec.ID, rec.Holder)
	if err != nil || !deleted {
		return false, err
	}
	// Its App token slots go with it — held by the same process as the
	// record was, which need not be this one.
	if ss, ok := b.store.(AppSlotStore); ok {
		_, _ = ss.DeleteAppSlots(rec.ID, rec.Holder)
	}
	b.mu.Lock()
	delete(b.leases, rec.ID)
	b.mu.Unlock()
	// Any App token this broker minted for the lease goes too. A token minted
	// by the process that stopped is out of anyone's reach and lapses on
	// GitHub's own clock.
	b.destroyLeaseTokens(context.Background(), rec.ID, "lease retired: "+reason)
	for _, k := range rec.Kinds {
		hubmetrics.LeaseEvents.Inc(string(k), hubmetrics.LeaseRevoked)
	}
	b.emit(Event{
		Action:     ActionRelease,
		Actor:      rec.Actor,
		LeaseID:    rec.ID,
		ExecutorID: rec.Requester.ExecutorID,
		ProjectID:  rec.Requester.ProjectID,
		RunID:      rec.Requester.RunID,
		Decision:   DecisionAllow,
		Reason:     reason,
	})
	return true, nil
}

// LeaseRecordFor returns the record of leaseID, or a wrapped ErrLeaseNotFound.
func (b *Broker) LeaseRecordFor(leaseID string) (LeaseRecord, error) {
	ls, ok := b.store.(LeaseStore)
	if !ok {
		return LeaseRecord{}, wrapf(ErrLeaseNotFound, "lease %s: no lease records are kept here", leaseID)
	}
	return ls.GetLease(leaseID)
}

// HeldElsewhere reports whether leaseID is recorded as held by a hub process
// other than this broker's: taken over with its run. False when this broker
// keeps no records or the record cannot be read — the answer that leaves a
// lease with the process that issued it.
func (b *Broker) HeldElsewhere(leaseID string) bool {
	ls, ok := b.leaseRecords()
	if !ok {
		return false
	}
	rec, err := ls.GetLease(leaseID)
	if err != nil {
		return false
	}
	return rec.Holder != b.leaseHolder
}

// RedactionValues returns the plaintext a held lease's credentials carry, for
// a hub process that must scrub its workload's output without having issued
// it: the one that took the lease over with its run (Task 20382). The issuing
// process scrubbed with what it delivered. A rehydrated handle has nothing,
// because a dispatched Spec's secrets are never persisted.
//
// It is RedactionCredentials without the provenance. Nil for a lease this
// broker does not hold.
func (b *Broker) RedactionValues(leaseID string) []string {
	creds := b.RedactionCredentials(leaseID)
	if len(creds) == 0 {
		return nil
	}
	out := make([]string, 0, len(creds))
	for _, c := range creds {
		out = append(out, c.Value)
	}
	return out
}

// GrantCredentials re-derives every credential the grants grantIDs deliver to
// a run of req, each with its provenance: the values a project move scans
// the working copy it captures from a device for (Task 20495), so a value the
// project's runs were given cannot leave the device in it. It is
// RedactionCredentials for grants rather than a lease: the runs that held
// them are over by the time a move captures. Nothing is minted or rendered,
// and a grant or secret that cannot be read is skipped — the caller compares
// what it asked for with what came back.
func (b *Broker) GrantCredentials(grantIDs []string, req Requester) ([]CredentialValue, int) {
	var (
		out    []CredentialValue
		opened int
	)
	for _, id := range grantIDs {
		g, err := b.store.GetGrant(id)
		if err != nil {
			continue
		}
		s, err := b.store.GetSecret(g.SecretID)
		if err != nil {
			continue
		}
		mat, err := b.rederiveMaterial(s, g, req, "project-move", "")
		if err != nil {
			continue
		}
		opened++
		out = append(out, mat.credentialValues()...)
	}
	return dedupeCredentialValues(out), opened
}

// RedactionCredentials re-derives, for a lease this broker took over, every
// credential its grants delivered, each with its provenance. These are the
// values the adopted run's output is scrubbed of and its pushes are scanned
// for (Task 20436), which a refusal names by grant and secret.
//
// Each grant's material is rebuilt through the delivery's own narrowing
// (rederiveMaterial) and taken apart by the code that takes a delivered lease
// apart (Lease.CredentialValues). That covers the delivered keys of an env
// secret, a personal access token, a kubeconfig's tokens and client keys after
// MinimizeKubeconfig (Task 20454), a registry's auth with the password inside
// it, and an egress proxy secret's URL with its password. So the set equals
// what the lease delivered, less what only a delivery could produce. Nothing
// is minted or rendered. A GitHub App installation token and the tokens of
// the sessions a guard minted have no stored plaintext, so the adopting
// process finds those by the hashes recorded when they were minted
// (redact.Tokens).
func (b *Broker) RedactionCredentials(leaseID string) []CredentialValue {
	b.mu.Lock()
	st, ok := b.leases[leaseID]
	var (
		grantIDs []string
		req      Requester
		actor    string
	)
	if ok {
		grantIDs = append(grantIDs, st.grantIDs...)
		req, actor = st.requester, st.actor
	}
	b.mu.Unlock()
	var out []CredentialValue
	for _, id := range grantIDs {
		g, err := b.store.GetGrant(id)
		if err != nil {
			continue
		}
		s, err := b.store.GetSecret(g.SecretID)
		if err != nil {
			continue
		}
		mat, err := b.rederiveMaterial(s, g, req, actor, leaseID)
		if err != nil {
			continue
		}
		out = append(out, mat.credentialValues()...)
	}
	return dedupeCredentialValues(out)
}
