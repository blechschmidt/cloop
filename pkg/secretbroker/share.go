package secretbroker

// Sharing a personal secret with named people (Task 20533).
//
// A personal secret is its owner's to spend, and a personal Claude credential
// granted to a project counts only for the runs its owner starts. Sharing is
// the owner deciding that named colleagues may use it too: a person it is
// shared with sees that it exists (never its value), may grant it to the
// projects and executors they manage — the grant records them as its Delegate
// — and the hub counts it for their runs through the grants they made of it.
//
// The rules, each enforced here rather than in a handler, for the reason
// ownership.go gives:
//
//   - Only the owner shares. An admin may see a colleague's personal secret
//     and may destroy it, and may not hand it to anyone; a person it is shared
//     with may not pass it on.
//   - Only a Shareable kind (env). The hub narrows further, to an env secret
//     that holds nothing but a Claude credential.
//   - The owner stops sharing whenever they like, and the person may give a
//     share back. Either way every grant that person made of the secret is
//     revoked (RevokedUnshared), which takes it back from the workloads
//     holding it through OnGrantRevoked like any revocation; the hub also
//     takes it back from that person's runs that hold it through the owner's
//     own grants.
//   - Deleting the secret removes its shares with it, in one transaction.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Share is one person a personal secret is shared with.
type Share struct {
	SecretID string `json:"secret_id"`
	// Identity is the person, normalised as Secret.Owner is.
	Identity string    `json:"identity"`
	SharedBy string    `json:"shared_by,omitempty"`
	SharedAt time.Time `json:"shared_at"`
}

// ShareStore is an optional Store extension that keeps the shares of personal
// secrets. A store that implements it must also fill Secret.SharedWith on
// GetSecret and ListSecrets, and remove a secret's shares when the secret is
// deleted. A broker over a store without it shares nothing
// (ErrSharingUnsupported), and every secret it reads is shared with no one.
type ShareStore interface {
	// PutSecretShare records a share, reporting whether it is new. A share
	// that is already there is kept as it was. A secret that does not exist
	// is a wrapped ErrSecretNotFound.
	PutSecretShare(sh Share) (bool, error)
	// DeleteSecretShare removes a share, reporting whether there was one.
	DeleteSecretShare(secretID, identity string) (bool, error)
	// ListSecretShares lists the shares of one secret, or of every secret
	// when secretID is empty.
	ListSecretShares(secretID string) ([]Share, error)
	// ListSharesWith lists every share with one person.
	ListSharesWith(identity string) ([]Share, error)
}

// Sharing errors.
var (
	// ErrSharingUnsupported: this broker's store keeps no shares.
	ErrSharingUnsupported = errors.New("secretbroker: this store does not keep secret shares")
	// ErrNotShareable: the secret is not one that may be shared — a shared
	// secret, which has no owner to share it, or a kind sharing is not for.
	ErrNotShareable = errors.New("secretbroker: this secret cannot be shared")
	// ErrInvalidShare: the person named is no one, or the owner themselves.
	ErrInvalidShare = errors.New("secretbroker: invalid share")
)

// maxShareIdentity bounds the identity a share names: an email address is at
// most 320 bytes, and an issuer subject is far shorter.
const maxShareIdentity = 320

// ValidShareIdentity checks that identity names one person in the namespace
// owners are kept in: an email address, or "sub:" and an issuer subject. It
// returns the identity normalised. The hub parses the identities people type
// more strictly before they reach here; this is the floor every caller meets.
func ValidShareIdentity(identity string) (string, error) {
	id := NormalizeOwner(identity)
	switch {
	case id == "":
		return "", wrapf(ErrInvalidShare, "name the person to share it with")
	case len(id) > maxShareIdentity:
		return "", wrapf(ErrInvalidShare, "an identity is at most %d characters", maxShareIdentity)
	}
	for _, r := range id {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", wrapf(ErrInvalidShare, "an identity has no spaces or control characters")
		}
	}
	if rest, ok := strings.CutPrefix(id, "sub:"); ok {
		if rest == "" {
			return "", wrapf(ErrInvalidShare, "a sub: identity needs the issuer's subject after the colon")
		}
		return id, nil
	}
	local, domain, ok := strings.Cut(id, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return "", wrapf(ErrInvalidShare, "%q is not an email address or sub:<subject>", SafeRef(identity))
	}
	return id, nil
}

// shareStore returns the store's ShareStore, if it keeps shares.
func (b *Broker) shareStore() (ShareStore, bool) {
	ss, ok := b.store.(ShareStore)
	return ss, ok
}

// KeepsShares reports whether this broker's store keeps shares.
func (b *Broker) KeepsShares() bool {
	_, ok := b.shareStore()
	return ok
}

// SecretShares lists the shares of one secret, or of every secret when
// secretID is empty; nil on a store that keeps none. Unscoped: a caller
// serving a request narrows it to the secrets its viewer may see the sharing
// of — their own.
func (b *Broker) SecretShares(secretID string) ([]Share, error) {
	ss, ok := b.shareStore()
	if !ok {
		return nil, nil
	}
	return ss.ListSecretShares(strings.TrimSpace(secretID))
}

// ShareRequest asks to share a personal secret with one person.
type ShareRequest struct {
	// SecretRef is the secret's ID or name.
	SecretRef string
	// With is the person to share it with.
	With string
	// Viewer is who asks; only the secret's owner may share it.
	Viewer Viewer
	// Actor is who the audit row names.
	Actor string
}

// ShareSecret shares a personal secret with one person. It reports the share
// and whether it is new: sharing again changes nothing and is not an error.
func (b *Broker) ShareSecret(ctx context.Context, req ShareRequest) (Share, bool, error) {
	if err := ctx.Err(); err != nil {
		return Share{}, false, err
	}
	ev := Event{Action: ActionShare, Actor: req.Actor}
	with, err := ValidShareIdentity(req.With)
	if err != nil {
		return Share{}, false, b.denyErr(ev, err)
	}
	ev.Subject = ShareSubject(with)
	ss, ok := b.shareStore()
	if !ok {
		return Share{}, false, b.denyf(ev, ErrSharingUnsupported, "nothing can be shared on this hub")
	}
	s, err := resolveSecret(b.store, req.SecretRef)
	if err != nil || !s.VisibleTo(req.Viewer) {
		// As DescribeSecretFor: not yours to see is reported as absent.
		return Share{}, false, b.denyf(ev, ErrSecretNotFound, "%s", SafeRef(req.SecretRef))
	}
	ev.SecretID, ev.SecretName, ev.Kind = s.ID, s.Name, s.Kind
	switch {
	case !s.Personal():
		return Share{}, false, b.denyf(ev, ErrNotShareable,
			"%s is a shared secret: it belongs to the organisation, and a grant decides who uses it", s.Name)
	case !s.OwnedBy(req.Viewer.Identity):
		return Share{}, false, b.denyf(ev, ErrNotOwner, "only %s, who owns %s, can share it", s.Owner, s.Name)
	case !s.Kind.Shareable():
		return Share{}, false, b.denyf(ev, ErrNotShareable,
			"%s is a %s secret, and only an env secret holding a harness credential can be shared", s.Name, s.Kind)
	case with == NormalizeOwner(s.Owner):
		return Share{}, false, b.denyf(ev, ErrInvalidShare, "%s is already yours", s.Name)
	}
	sh := Share{SecretID: s.ID, Identity: with, SharedBy: req.Actor, SharedAt: b.now().UTC()}
	added, err := ss.PutSecretShare(sh)
	if err != nil {
		if errors.Is(err, ErrSecretNotFound) {
			return Share{}, false, b.denyf(ev, ErrSecretNotFound, "%s", SafeRef(req.SecretRef))
		}
		return Share{}, false, b.denyf(ev, ErrSharingUnsupported, "record the share: %v", err)
	}
	if !added {
		// The share stands as first recorded; report that one.
		if list, lerr := ss.ListSecretShares(s.ID); lerr == nil {
			for _, cur := range list {
				if NormalizeOwner(cur.Identity) == with {
					sh = cur
				}
			}
		}
	}
	ev.Decision = DecisionAllow
	ev.Reason = "shared with " + with
	if !added {
		ev.Reason = "already shared with " + with
	}
	b.emit(ev)
	return sh, added, nil
}

// ShareSubject renders the person a share names for an audit row's subject.
func ShareSubject(identity string) string { return "person:" + NormalizeOwner(identity) }

// UnshareRequest asks to stop sharing a personal secret with one person.
type UnshareRequest struct {
	// SecretRef is the secret's ID or name.
	SecretRef string
	// With is the person it should no longer be shared with.
	With string
	// Viewer is who asks: the secret's owner, or With giving the share back.
	Viewer Viewer
	// Actor is who the audit rows name.
	Actor string
}

// Unshared is what stopping a share did.
type Unshared struct {
	Secret Secret
	// Identity is the person the secret is no longer shared with.
	Identity string
	// Removed says there was a share to remove; false for one already gone,
	// which still revokes any grant the person had made.
	Removed bool
	// Revoked are the grants the person had made of the secret, revoked now.
	Revoked []GrantRevocation
}

// UnshareSecret stops sharing a personal secret with one person — asked by its
// owner, or by the person giving the share back — and revokes every grant that
// person made of it. Idempotent: a share already gone is not an error.
func (b *Broker) UnshareSecret(ctx context.Context, req UnshareRequest) (Unshared, error) {
	if err := ctx.Err(); err != nil {
		return Unshared{}, err
	}
	ev := Event{Action: ActionUnshare, Actor: req.Actor}
	with, err := ValidShareIdentity(req.With)
	if err != nil {
		return Unshared{}, b.denyErr(ev, err)
	}
	ev.Subject = ShareSubject(with)
	ss, ok := b.shareStore()
	if !ok {
		return Unshared{}, b.denyf(ev, ErrSharingUnsupported, "nothing is shared on this hub")
	}
	s, err := resolveSecret(b.store, req.SecretRef)
	if err != nil || !s.VisibleTo(req.Viewer) {
		return Unshared{}, b.denyf(ev, ErrSecretNotFound, "%s", SafeRef(req.SecretRef))
	}
	ev.SecretID, ev.SecretName, ev.Kind = s.ID, s.Name, s.Kind
	viewer := NormalizeOwner(req.Viewer.Identity)
	giveBack := viewer != "" && viewer == with
	if !s.OwnedBy(req.Viewer.Identity) && !giveBack {
		return Unshared{}, b.denyf(ev, ErrNotOwner, "only %s, who owns %s, can stop sharing it", s.Owner, s.Name)
	}
	removed, err := ss.DeleteSecretShare(s.ID, with)
	if err != nil {
		return Unshared{}, b.denyf(ev, ErrSharingUnsupported, "remove the share: %v", err)
	}
	why := fmt.Sprintf("%s stopped sharing %s with %s", s.Owner, s.Name, with)
	if giveBack {
		why = fmt.Sprintf("%s gave back the share of %s, a personal credential of %s", with, s.Name, s.Owner)
	}
	out := Unshared{Secret: s, Identity: with, Removed: removed}
	out.Secret.SharedWith = without(s.SharedWith, with)
	revoked, rerr := b.revokeDelegateGrants(ctx, func(g Grant) bool { return g.SecretID == s.ID }, with, req.Actor, why)
	out.Revoked = revoked
	ev.Decision = DecisionAllow
	ev.Reason = why
	if !removed {
		ev.Reason = why + " (it was no longer shared)"
	}
	if len(revoked) > 0 {
		ev.Reason += fmt.Sprintf("; %d grant(s) they made revoked", len(revoked))
	}
	b.emit(ev)
	if rerr != nil {
		return out, fmt.Errorf("secretbroker: %s, but revoking the grants they made failed: %w", why, rerr)
	}
	return out, nil
}

// DroppedShares is what removing every share with one person did.
type DroppedShares struct {
	// Shares are the shares removed.
	Shares []Share
	// Revoked are the grants the person had made of other people's secrets.
	Revoked []GrantRevocation
}

// DropSharesWith removes every share with one person and revokes every grant
// they made as a Delegate — what offboarding them requires. It is unscoped:
// the hub's offboarding and the hub-host CLI call it, never a request on the
// person's own behalf. reason goes on every audit row.
func (b *Broker) DropSharesWith(ctx context.Context, identity, actor, reason string) (DroppedShares, error) {
	var out DroppedShares
	if err := ctx.Err(); err != nil {
		return out, err
	}
	with := NormalizeOwner(identity)
	if with == "" {
		return out, nil
	}
	if strings.TrimSpace(reason) == "" {
		reason = "no longer shared with " + with
	}
	var errs []error
	if ss, ok := b.shareStore(); ok {
		shares, err := ss.ListSharesWith(with)
		if err != nil {
			return out, fmt.Errorf("secretbroker: list the shares with %s: %w", with, err)
		}
		for _, sh := range shares {
			removed, derr := ss.DeleteSecretShare(sh.SecretID, sh.Identity)
			ev := Event{Action: ActionUnshare, Actor: actor, Subject: ShareSubject(with), SecretID: sh.SecretID}
			if s, serr := b.store.GetSecret(sh.SecretID); serr == nil {
				ev.SecretName, ev.Kind = s.Name, s.Kind
			}
			if derr != nil {
				errs = append(errs, derr)
				_ = b.denyf(ev, ErrSharingUnsupported, "remove the share: %v", derr)
				continue
			}
			if removed {
				out.Shares = append(out.Shares, sh)
				ev.Decision, ev.Reason = DecisionAllow, reason
				b.emit(ev)
			}
		}
	}
	revoked, err := b.revokeDelegateGrants(ctx, func(Grant) bool { return true }, with, actor, reason)
	out.Revoked = revoked
	if err != nil {
		errs = append(errs, err)
	}
	return out, errors.Join(errs...)
}

// DropSharesOf removes every share of the personal secrets owner owns, and
// reports the shares removed — what offboarding the owner requires, a legal
// hold included: a share is authority to spend the owner's credential, and a
// held secret is evidence, not a credential anyone should go on spending. The
// grants made through those shares are grants over the owner's secrets, which
// the offboarding revokes with the rest. Unscoped, like DropSharesWith.
func (b *Broker) DropSharesOf(ctx context.Context, owner, actor, reason string) ([]Share, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	who := NormalizeOwner(owner)
	ss, ok := b.shareStore()
	if who == "" || !ok {
		return nil, nil
	}
	if strings.TrimSpace(reason) == "" {
		reason = "its owner " + who + " is no longer on the hub"
	}
	secrets, err := b.store.ListSecrets()
	if err != nil {
		return nil, fmt.Errorf("secretbroker: list the secrets of %s: %w", who, err)
	}
	var (
		out  []Share
		errs []error
	)
	for _, s := range secrets {
		if !s.Personal() || NormalizeOwner(s.Owner) != who {
			continue
		}
		shares, err := ss.ListSecretShares(s.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, sh := range shares {
			ev := Event{Action: ActionUnshare, Actor: actor, Subject: ShareSubject(sh.Identity),
				SecretID: s.ID, SecretName: s.Name, Kind: s.Kind}
			removed, derr := ss.DeleteSecretShare(s.ID, sh.Identity)
			if derr != nil {
				errs = append(errs, derr)
				_ = b.denyf(ev, ErrSharingUnsupported, "remove the share: %v", derr)
				continue
			}
			if removed {
				out = append(out, sh)
				ev.Decision, ev.Reason = DecisionAllow, reason
				b.emit(ev)
			}
		}
	}
	return out, errors.Join(errs...)
}

// revokeDelegateGrants revokes every standing grant that keep selects and with
// made as a Delegate, with cause RevokedUnshared. Each revocation is announced
// (OnGrantRevoked) as any is, so the hub takes it back from running workloads.
func (b *Broker) revokeDelegateGrants(ctx context.Context, keep func(Grant) bool, with, actor, reason string) ([]GrantRevocation, error) {
	grants, err := b.store.ListGrants()
	if err != nil {
		return nil, fmt.Errorf("list grants: %w", err)
	}
	now := b.now()
	var (
		out  []GrantRevocation
		errs []error
	)
	sort.SliceStable(grants, func(i, j int) bool { return grants[i].ID < grants[j].ID })
	for _, g := range grants {
		if NormalizeOwner(g.Delegate) != with || !g.Standing(now) || !keep(g) {
			continue
		}
		rev, revokedNow, rerr := b.RevokeGrant(ctx, RevokeGrantRequest{
			GrantID: g.ID, Actor: actor, Cause: RevokedUnshared, Reason: reason,
		})
		if rerr != nil {
			errs = append(errs, rerr)
			continue
		}
		if revokedNow {
			out = append(out, rev)
		}
	}
	return out, errors.Join(errs...)
}

// without returns list less identity, compared normalised.
func without(list []string, identity string) []string {
	want := NormalizeOwner(identity)
	out := make([]string, 0, len(list))
	for _, v := range list {
		if NormalizeOwner(v) != want {
			out = append(out, v)
		}
	}
	return out
}
