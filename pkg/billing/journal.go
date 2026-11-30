package billing

// journal.go: the keys of billing_sync rows and the requests frozen in them.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/statedb"
)

// keyPart escapes one component of a journal key, so a "/" inside an ID
// cannot make two keys alike.
func keyPart(s string) string { return url.PathEscape(strings.TrimSpace(s)) }

// CustomerKey is the journal key of the request creating customerID's account
// at provider for link generation gen.
func CustomerKey(provider, customerID string, gen int) string {
	return strings.Join([]string{statedb.BillingSyncCustomer, keyPart(provider), keyPart(customerID),
		strconv.Itoa(gen)}, "/")
}

// UsageKey is the journal key of revision rev of customerID's usage of kind
// in the hour starting at hour.
func UsageKey(provider, customerID, kind string, hour time.Time, rev int) string {
	return strings.Join([]string{statedb.BillingSyncUsage, keyPart(provider), keyPart(customerID), keyPart(kind),
		strconv.FormatInt(hour.UTC().Unix(), 10), strconv.Itoa(rev)}, "/")
}

// PassThroughSubject names what a pass-through row invoices within its day:
// the cloud, the pool, the currency the cloud billed in and the posting's
// kind.
func PassThroughSubject(cloud, pool, currency, kind string) string {
	return strings.Join([]string{keyPart(cloud), keyPart(pool), keyPart(currency), keyPart(kind)}, "/")
}

// PassThroughKey is the journal key of revision rev of customerID's
// pass-through of subject on the day starting at day.
func PassThroughKey(provider, customerID, subject string, day time.Time, rev int) string {
	return strings.Join([]string{statedb.BillingSyncPassThrough, keyPart(provider), keyPart(customerID), subject,
		strconv.FormatInt(day.UTC().Unix(), 10), strconv.Itoa(rev)}, "/")
}

// IdempotencyKey is the key a journal row is sent under: derived from the row's
// key alone, so every hub process sending the row sends the same, and short
// enough for any billing system (Stripe takes 255 characters, and a meter
// event's identifier 100).
func IdempotencyKey(key string) string {
	sum := sha256.Sum256([]byte("cloop-billing\x00" + key))
	return "cloop-" + hex.EncodeToString(sum[:20])
}

// encodeRequest freezes a request for the journal.
func encodeRequest(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("billing: encode a request: %w", err)
	}
	return string(b), nil
}

// DecodeCustomer reads the request of a customer row.
func DecodeCustomer(request string) (CustomerSpec, error) {
	var s CustomerSpec
	if err := json.Unmarshal([]byte(request), &s); err != nil {
		return CustomerSpec{}, fmt.Errorf("billing: read a customer request: %w", err)
	}
	return s, nil
}

// DecodeUsage reads the request of a usage row.
func DecodeUsage(request string) (UsageLine, error) {
	var l UsageLine
	if err := json.Unmarshal([]byte(request), &l); err != nil {
		return UsageLine{}, fmt.Errorf("billing: read a usage request: %w", err)
	}
	return l, nil
}

// DecodePassThrough reads the request of a pass-through row.
func DecodePassThrough(request string) (PassThroughItem, error) {
	var it PassThroughItem
	if err := json.Unmarshal([]byte(request), &it); err != nil {
		return PassThroughItem{}, fmt.Errorf("billing: read a pass-through request: %w", err)
	}
	return it, nil
}
