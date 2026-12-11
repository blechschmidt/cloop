package hubdoctor

// Proxy-only credentials whose certificate is running out (Task 20539).
//
// A client certificate the egress proxy presents, or an SSH user certificate,
// stops working on a date written into it, and the run that needed it finds
// out by being refused. The hub records each certificate's end when the
// credential is stored, so this check reads that and opens no payload: a
// credential within secretbroker.CertificateExpiryWarning of its end is
// named, and so is one past it, which the proxy already refuses.

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretstore"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// checkEgressCredentialExpiry names the proxy-only credentials whose
// certificate has expired or expires soon.
func checkEgressCredentialExpiry(dir string, add addFn) {
	secrets, ok := egressCredentialSecrets(dir)
	if !ok {
		add(Finding{
			Check:    "egress.credential_expiry",
			Title:    "Proxy-only credential certificates",
			Severity: SeverityWarn,
			Message:  "the secret store could not be read, so no certificate's end was checked",
		})
		return
	}
	reportCertificateEnds(secrets, time.Now(), add)
}

// reportCertificateEnds is the check over secrets as of now.
func reportCertificateEnds(secrets []secretbroker.Secret, now time.Time, add addFn) {
	var expired, soon []string
	carrying := 0
	for _, s := range secrets {
		end, ok := secretbroker.EgressCredentialNotAfter(s)
		if !ok {
			continue
		}
		carrying++
		owner := ""
		if s.Owner != "" {
			owner = ", " + s.Owner + "'s"
		}
		switch left := end.Sub(now); {
		case left <= 0:
			expired = append(expired, fmt.Sprintf("%s (expired %s%s)", s.Name, end.UTC().Format(time.RFC3339), owner))
		case left < secretbroker.CertificateExpiryWarning:
			soon = append(soon, fmt.Sprintf("%s (expires %s%s)", s.Name, end.UTC().Format(time.RFC3339), owner))
		}
	}
	if carrying == 0 {
		return
	}
	sort.Strings(expired)
	sort.Strings(soon)
	const remedy = "Issue a renewed certificate, mint it as a new egress_credential secret " +
		"(`cloop secret mint … --kind egress_credential`), bind it where the old one is bound, then delete the old one"
	if len(expired) > 0 {
		add(Finding{
			Check:    "egress.credential_expiry",
			Title:    "Proxy-only credential certificates",
			Severity: SeverityWarn,
			Message: fmt.Sprintf("%d proxy-only credential(s) carry a certificate past its end, which the egress "+
				"proxy refuses to present: %s", len(expired), strings.Join(clipList(expired, 10), "; ")),
			Remediation: remedy,
			Details:     map[string]any{"expired": expired},
		})
	}
	if len(soon) > 0 {
		add(Finding{
			Check:    "egress.credential_expiry",
			Title:    "Proxy-only credential certificates",
			Severity: SeverityWarn,
			Message: fmt.Sprintf("%d proxy-only credential(s) carry a certificate that expires within %d days: %s",
				len(soon), int(secretbroker.CertificateExpiryWarning/(24*time.Hour)), strings.Join(clipList(soon, 10), "; ")),
			Remediation: remedy,
			Details:     map[string]any{"expiring": soon},
		})
	}
	if len(expired) == 0 && len(soon) == 0 {
		add(Finding{
			Check:    "egress.credential_expiry",
			Title:    "Proxy-only credential certificates",
			Severity: SeverityPass,
			Message: fmt.Sprintf("%d proxy-only credential(s) carry a certificate, none within %d days of its end",
				carrying, int(secretbroker.CertificateExpiryWarning/(24*time.Hour))),
		})
	}
}

// clipList keeps the first n entries and says how many more there are.
func clipList(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(append([]string(nil), in[:n]...), fmt.Sprintf("and %d more", len(in)-n))
}

// egressCredentialSecrets lists the egress_credential secrets, payloads
// sealed. ok is false when the store exists and could not be read.
func egressCredentialSecrets(dir string) (out []secretbroker.Secret, ok bool) {
	dbPath := state.DBPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		return nil, true
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return nil, false
	}
	defer func() { _ = db.Close() }()
	store, err := secretstore.New(db)
	if err != nil {
		return nil, false
	}
	all, err := store.ListSecrets()
	if err != nil {
		return nil, false
	}
	for _, s := range all {
		if s.Kind == secretbroker.KindEgressCredential {
			out = append(out, s)
		}
	}
	return out, true
}
