package redact

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func TestFormsGuardTheMinimumLength(t *testing.T) {
	for _, v := range []string{"", "short", "1234567", "  1234567  ", Marker, "<redacted:leased>"} {
		if f := Forms(v); len(f) != 0 {
			t.Errorf("Forms(%q) = %v, want nothing", v, f)
		}
	}
	f := Forms("12345678")
	if len(f) == 0 || f[0].Text != "12345678" || f[0].Kind != FormRaw {
		t.Fatalf("an eight-byte value is not matched as delivered first: %v", f)
	}
}

func TestFormsCoverBase64AndPercentEncodings(t *testing.T) {
	v := "s3cr3t/value+with=chars&more"
	have := map[string]string{}
	for _, f := range Forms(v) {
		have[f.Text] = f.Kind
	}
	for _, want := range []struct{ text, kind string }{
		{v, FormRaw},
		{url.QueryEscape(v), FormPercent},
		{url.PathEscape(v), FormPercent},
	} {
		if have[want.text] != want.kind {
			t.Errorf("Forms(%q) lacks %q as %s (have %v)", v, want.text, want.kind, have)
		}
	}
	// The base64 of the value on its own, in both alphabets, contains a core.
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		encoded := enc.EncodeToString([]byte(v))
		found := false
		for text, kind := range have {
			if kind == FormBase64 && strings.Contains(encoded, text) {
				found = true
			}
		}
		if !found {
			t.Errorf("no base64 form of %q is in %q", v, encoded)
		}
	}
}

func TestBase64CoresMatchEveryAlignment(t *testing.T) {
	v := []byte("correct-horse-battery-staple")
	cores := Base64Cores(base64.StdEncoding, v)
	if len(cores) != 3 {
		t.Fatalf("Base64Cores = %v, want three", cores)
	}
	for shift := 0; shift < 3; shift++ {
		for tail := 0; tail < 3; tail++ {
			blob := append(append(bytes.Repeat([]byte{0xA5}, shift), v...), bytes.Repeat([]byte{0x5A}, tail)...)
			enc := base64.StdEncoding.EncodeToString(blob)
			if !strings.Contains(enc, cores[shift]) {
				t.Errorf("shift %d tail %d: %q not in %q", shift, tail, cores[shift], enc)
			}
		}
	}
}

func TestPEMPrivateKeyLinesAreMatchedAndCertificatesAreNot(t *testing.T) {
	body := strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ", 1)
	key := "-----BEGIN PRIVATE KEY-----\n" + body + "Q7x9\n" + body[:40] + "ZZ\n-----END PRIVATE KEY-----\n"
	lines := PEMBodyLines(key)
	if len(lines) != 2 {
		t.Fatalf("PEMBodyLines = %v, want two body lines", lines)
	}
	cert := strings.ReplaceAll(key, "PRIVATE KEY", "CERTIFICATE")
	if l := PEMBodyLines(cert); len(l) != 0 {
		t.Fatalf("a certificate contributed lines %v", l)
	}
	// A key pasted into JSON with escaped newlines is the same key.
	if l := PEMBodyLines(strings.ReplaceAll(key, "\n", `\n`)); len(l) != 2 {
		t.Fatalf("escaped newlines: %v", l)
	}
}
