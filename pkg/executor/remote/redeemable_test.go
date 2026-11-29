package remote_test

// RedeemableEnrollment is what the hub's device installer asks before it
// answers GET /install.sh/{id} (Task 20521). Two properties carry its weight:
//
//   - it agrees with redemption about every token state, so the installer is
//     served exactly while the token in the device's bundle could still enroll
//     it, and refused with redemption's own reason otherwise; and
//   - it never spends the token: a device fetches the installer before it
//     enrolls, and a fetch that burned the token would leave it an installer
//     it could not use.

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor/remote"
)

func TestRedeemableEnrollmentAgreesWithRedeem(t *testing.T) {
	minted := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) func() time.Time { return func() time.Time { return minted.Add(d) } }

	for _, tc := range []struct {
		name string
		// prepare brings the token into its state and returns when to ask.
		prepare func(t *testing.T, store *memStore, token string, rec remote.EnrollmentRecord) time.Time
		want    error
	}{
		{"live", func(*testing.T, *memStore, string, remote.EnrollmentRecord) time.Time {
			return minted.Add(time.Minute)
		}, nil},
		{"expired", func(*testing.T, *memStore, string, remote.EnrollmentRecord) time.Time {
			return minted.Add(2 * time.Hour)
		}, remote.ErrTokenExpired},
		{"revoked", func(t *testing.T, store *memStore, _ string, rec remote.EnrollmentRecord) time.Time {
			if _, err := remote.Revoke(store, rec.ID, minted.Add(time.Minute)); err != nil {
				t.Fatalf("Revoke: %v", err)
			}
			return minted.Add(2 * time.Minute)
		}, remote.ErrRevoked},
		{"redeemed", func(t *testing.T, store *memStore, token string, _ remote.EnrollmentRecord) time.Time {
			if _, _, err := remote.Redeem(store, token, remote.RedeemOptions{Now: at(time.Minute)}); err != nil {
				t.Fatalf("Redeem: %v", err)
			}
			return minted.Add(2 * time.Minute)
		}, remote.ErrTokenAlreadyUsed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemStore()
			token, rec, err := remote.Mint(store, remote.MintOptions{Name: "edge-1", TTL: time.Hour, Now: at(0)})
			if err != nil {
				t.Fatalf("Mint: %v", err)
			}
			now := tc.prepare(t, store, token, rec)

			got, err := remote.RedeemableEnrollment(store, rec.ID, now)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("RedeemableEnrollment = %v, want %v", err, tc.want)
			}
			if got.ID != rec.ID || got.Name != "edge-1" {
				t.Errorf("RedeemableEnrollment returned record %q (%q), want %q (edge-1)", got.ID, got.Name, rec.ID)
			}
			if tc.want == nil {
				// Asking spent nothing: the token still enrolls a device.
				if _, _, err := remote.Redeem(store, token, remote.RedeemOptions{Now: func() time.Time { return now }}); err != nil {
					t.Fatalf("the token no longer redeems after RedeemableEnrollment said it was live: %v", err)
				}
				return
			}
			// Redemption at the same instant refuses for the same reason, in
			// the same words: the installer's refusal is redemption's.
			_, _, rerr := remote.Redeem(store, token, remote.RedeemOptions{Now: func() time.Time { return now }})
			if !errors.Is(rerr, tc.want) || rerr.Error() != err.Error() {
				t.Errorf("Redeem says %q, RedeemableEnrollment says %q", rerr, err)
			}
		})
	}
}

// TestRedeemableEnrollmentNeverSpendsTheToken asks many times, as a device
// retrying its download would, and the token still enrolls exactly once.
func TestRedeemableEnrollmentNeverSpendsTheToken(t *testing.T) {
	store := newMemStore()
	token, rec, err := remote.Mint(store, remote.MintOptions{Name: "edge-1"})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	for i := 0; i < 5; i++ {
		if _, err := remote.RedeemableEnrollment(store, rec.ID, time.Now()); err != nil {
			t.Fatalf("ask %d: %v", i, err)
		}
	}
	if stored, _ := store.GetEnrollment(rec.ID); stored.Redeemed() {
		t.Fatal("asking whether the enrollment is live redeemed it")
	}
	if _, _, err := remote.Redeem(store, token, remote.RedeemOptions{}); err != nil {
		t.Fatalf("Redeem after asking: %v", err)
	}
	if _, _, err := remote.Redeem(store, token, remote.RedeemOptions{}); !errors.Is(err, remote.ErrTokenAlreadyUsed) {
		t.Fatalf("the token redeemed twice: %v", err)
	}
}

// TestRedeemableEnrollmentRefusesWhatIsNotAnID: the ID comes from a request
// path, so anything not shaped as one is refused before storage is asked —
// including the token itself, whose secret must never be accepted here.
func TestRedeemableEnrollmentRefusesWhatIsNotAnID(t *testing.T) {
	store := newMemStore()
	token, rec, err := remote.Mint(store, remote.MintOptions{Name: "edge-1"})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if !remote.ValidEnrollmentID(rec.ID) {
		t.Fatalf("a minted id %q is not a valid enrollment id", rec.ID)
	}
	for _, id := range []string{
		"", " ", "x", token, rec.ID + "A", rec.ID[:len(rec.ID)-1], rec.ID + "\n",
		strings.Repeat("A", 15) + "=", "../" + rec.ID[3:], rec.ID[:15] + "/",
	} {
		if remote.ValidEnrollmentID(id) {
			t.Errorf("ValidEnrollmentID(%q) = true", id)
		}
		if _, err := remote.RedeemableEnrollment(store, id, time.Now()); !errors.Is(err, remote.ErrTokenInvalid) {
			t.Errorf("RedeemableEnrollment(%q) = %v, want ErrTokenInvalid", id, err)
		}
	}
	// A well-formed ID nobody minted is unknown, not malformed.
	unknown := "AAAAAAAAAAAAAAAA"
	if !remote.ValidEnrollmentID(unknown) {
		t.Fatalf("%q should be shaped as an id", unknown)
	}
	if _, err := remote.RedeemableEnrollment(store, unknown, time.Now()); !errors.Is(err, remote.ErrTokenInvalid) {
		t.Errorf("an unknown id = %v, want ErrTokenInvalid", err)
	}
}
