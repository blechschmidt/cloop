package hubdoctor

import (
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// TestCertificateEndsAreReportedFromTheRecordedMetadata (Task 20539): a
// proxy-only credential whose certificate expires within the warning window,
// or has expired, is named; one far from its end passes; one that carries no
// certificate, or another kind, says nothing.
func TestCertificateEndsAreReportedFromTheRecordedMetadata(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	cred := func(name, owner string, end time.Time) secretbroker.Secret {
		s := secretbroker.Secret{Name: name, Kind: secretbroker.KindEgressCredential, Owner: owner,
			Metadata: map[string]string{secretbroker.MetaEgressScheme: "mtls_client_cert"}}
		if !end.IsZero() {
			s.Metadata[secretbroker.MetaEgressNotAfter] = end.Format(time.RFC3339)
		}
		return s
	}
	var got []Finding
	add := func(f Finding) { got = append(got, f) }
	reportCertificateEnds([]secretbroker.Secret{
		cred("billing-cert", "", now.Add(10*24*time.Hour)),
		cred("old-cert", "alice@example.com", now.Add(-time.Hour)),
		cred("fresh-cert", "", now.Add(200*24*time.Hour)),
		cred("bearer", "", time.Time{}),
		{Name: "pat", Kind: secretbroker.KindGitHubPAT, Metadata: map[string]string{
			secretbroker.MetaEgressNotAfter: now.Add(time.Hour).Format(time.RFC3339)}},
	}, now, add)
	if len(got) != 2 {
		t.Fatalf("got %d findings: %+v", len(got), got)
	}
	expired, soon := got[0], got[1]
	if expired.Severity != SeverityWarn || !strings.Contains(expired.Message, "old-cert (expired 2026-12-11T11:00:00Z, alice@example.com's)") ||
		strings.Contains(expired.Message, "billing-cert") {
		t.Errorf("expired finding: %+v", expired)
	}
	if soon.Severity != SeverityWarn || !strings.Contains(soon.Message, "billing-cert (expires 2026-12-21T12:00:00Z)") ||
		strings.Contains(soon.Message, "fresh-cert") || strings.Contains(soon.Message, "pat") {
		t.Errorf("expiring finding: %+v", soon)
	}
	if expired.Check != "egress.credential_expiry" || expired.Remediation == "" {
		t.Errorf("finding id %q, remedy %q", expired.Check, expired.Remediation)
	}

	got = nil
	reportCertificateEnds([]secretbroker.Secret{cred("fresh-cert", "", now.Add(200*24*time.Hour))}, now, add)
	if len(got) != 1 || got[0].Severity != SeverityPass {
		t.Errorf("a certificate far from its end: %+v", got)
	}
	got = nil
	reportCertificateEnds([]secretbroker.Secret{cred("bearer", "", time.Time{})}, now, add)
	if len(got) != 0 {
		t.Errorf("credentials without certificates reported %+v", got)
	}
}
