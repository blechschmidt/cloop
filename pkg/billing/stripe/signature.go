package stripe

// signature.go: Stripe's webhook signatures.
//
// Stripe signs each delivery with the endpoint's signing secret (whsec_…) and
// sends the signature in the Stripe-Signature header:
//
//	Stripe-Signature: t=1798765432,v1=5257a869…,v1=38c9f77a…,v0=6ffbb59b…
//
// t is when Stripe signed the delivery, in Unix seconds — not when the event
// was created, and new on every retry. Each v1 is the hex HMAC-SHA256, under a
// signing secret, of t, a dot and the body exactly as sent; there are several
// while a secret is rolled. v0 and anything else are ignored.
//
// A delivery is taken when one v1 matches one of the hub's secrets, compared
// in constant time, and t is within the tolerance of the hub's clock — in
// either direction, so a signature from the future is not a way around the
// age check. A delivery replayed within the tolerance is refused by its event
// ID instead (pkg/billing).

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// SignatureHeader is the header Stripe signs deliveries in.
const SignatureHeader = "Stripe-Signature"

// DefaultTolerance is how far a signature's time may be from the hub's clock:
// five minutes, as Stripe's own libraries take.
const DefaultTolerance = 5 * time.Minute

// Bounds on what a signature header may hold, so a crafted one costs nothing.
const (
	maxSignatureHeader = 4096
	maxSignatures      = 16
)

// Signature verification failures.
var (
	ErrNoSignature         = errors.New("no Stripe-Signature header")
	ErrMalformedHeader     = errors.New("the Stripe-Signature header is malformed")
	ErrNoV1Signature       = errors.New("the Stripe-Signature header has no v1 signature")
	ErrSignatureMismatch   = errors.New("no v1 signature matches the webhook's signing secret")
	ErrSignatureTooOld     = errors.New("the signature is older than the tolerance")
	ErrSignatureFromFuture = errors.New("the signature is from further in the future than the tolerance")
)

// Sign returns the Stripe-Signature header Stripe would send for body signed
// with secret at t: for the fake Stripe server and the tests.
func Sign(secret []byte, t time.Time, body []byte) string {
	ts := strconv.FormatInt(t.Unix(), 10)
	return "t=" + ts + ",v1=" + hex.EncodeToString(signatureOf(secret, ts, body))
}

func signatureOf(secret []byte, ts string, body []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts))
	mac.Write([]byte{'.'})
	mac.Write(body)
	return mac.Sum(nil)
}

// VerifySignature checks header, a Stripe-Signature value, against body and
// secrets at now. It returns the signature's time, or why the delivery is
// refused.
func VerifySignature(header string, body []byte, secrets [][]byte, now time.Time, tolerance time.Duration) (time.Time, error) {
	header = strings.TrimSpace(header)
	if header == "" {
		return time.Time{}, ErrNoSignature
	}
	if len(header) > maxSignatureHeader {
		return time.Time{}, fmt.Errorf("%w: longer than %d bytes", ErrMalformedHeader, maxSignatureHeader)
	}
	var ts string
	var sigs [][]byte
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "t":
			if ts != "" {
				return time.Time{}, fmt.Errorf("%w: two timestamps", ErrMalformedHeader)
			}
			ts = strings.TrimSpace(v)
		case "v1":
			if len(sigs) >= maxSignatures {
				return time.Time{}, fmt.Errorf("%w: more than %d signatures", ErrMalformedHeader, maxSignatures)
			}
			raw, err := hex.DecodeString(strings.TrimSpace(v))
			if err != nil || len(raw) != sha256.Size {
				// A signature that cannot be one is skipped, as Stripe's
				// libraries do: another v1 may still match.
				continue
			}
			sigs = append(sigs, raw)
		}
	}
	if ts == "" {
		return time.Time{}, fmt.Errorf("%w: no timestamp", ErrMalformedHeader)
	}
	secs, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || secs <= 0 {
		return time.Time{}, fmt.Errorf("%w: the timestamp is not a number of seconds", ErrMalformedHeader)
	}
	if len(sigs) == 0 {
		return time.Time{}, ErrNoV1Signature
	}
	matched := false
	for _, secret := range secrets {
		if len(secret) == 0 {
			continue
		}
		want := signatureOf(secret, ts, body)
		for _, s := range sigs {
			// Every comparison is made, so the time taken says nothing about
			// which secret or which signature came close.
			if hmac.Equal(want, s) {
				matched = true
			}
		}
	}
	if !matched {
		return time.Time{}, ErrSignatureMismatch
	}
	signed := time.Unix(secs, 0).UTC()
	if tolerance <= 0 {
		tolerance = DefaultTolerance
	}
	switch age := now.Sub(signed); {
	case age > tolerance:
		return signed, fmt.Errorf("%w: signed %s ago, the tolerance is %s", ErrSignatureTooOld,
			age.Truncate(time.Second), tolerance)
	case -age > tolerance:
		return signed, fmt.Errorf("%w: signed %s ahead of the hub's clock, the tolerance is %s",
			ErrSignatureFromFuture, (-age).Truncate(time.Second), tolerance)
	}
	return signed, nil
}
