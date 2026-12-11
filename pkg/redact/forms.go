package redact

// forms.go lists the encodings a secret value is written in (Task 20538).
//
// A Set matches values as they were delivered. Two scanners need more than
// that: the git proxy's push scan (pkg/gitproxy), which looks for a run's
// credentials in the objects it pushes, and the egress proxy's response
// scrubber (pkg/egressbroker), which removes a credential it presented on a
// run's behalf from whatever the destination answers. Both look for the value
// as delivered and in the forms a tool or a person writes it in — base64 in
// both alphabets, percent-encoded, and a private key's PEM lines — and both
// take those forms from here, so a form one of them learns the other does too.

import (
	"encoding/base64"
	"net/url"
	"sort"
	"strings"
)

// The kinds of form Forms returns. Each is a phrase that completes "the value
// was found …", which is how the push scan reports a match.
const (
	FormRaw     = "as delivered"
	FormBase64  = "base64-encoded"
	FormPercent = "percent-encoded"
	FormPEMLine = "a line of its PEM block"
)

// Form is one encoding of a value.
type Form struct {
	Text string
	Kind string
}

// pemLineMin is the shortest line of a PEM block matched on its own. A body
// line is 64 characters; the last is shorter and can be four, which is too
// short to say anything.
const pemLineMin = 16

// Forms returns the encodings of v worth matching: v itself, the base64 of it
// in both alphabets at all three alignments, its percent-encodings, and the
// base64 lines of a private key PEM block it holds. None is shorter than
// MinLen, and a value that is a placeholder a redactor left behind has none.
// Leading and trailing whitespace is trimmed first: a token file's newline is
// not part of the credential.
func Forms(v string) []Form {
	v = strings.TrimSpace(v)
	if len(v) < MinLen || IsPlaceholder(v) {
		return nil
	}
	var out []Form
	add := func(text, kind string) {
		if len(text) < MinLen {
			return
		}
		for _, f := range out {
			if f.Text == text {
				return
			}
		}
		out = append(out, Form{Text: text, Kind: kind})
	}
	add(v, FormRaw)
	for _, line := range PEMBodyLines(v) {
		add(line, FormPEMLine)
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		for _, core := range Base64Cores(enc, []byte(v)) {
			add(core, FormBase64)
		}
	}
	for _, esc := range PercentForms(v) {
		add(esc, FormPercent)
	}
	return out
}

// Base64Cores returns, for each of the three alignments v can start at inside
// a larger encoded input, the characters of its encoding that depend on v
// alone. A value encoded on its own contains the first; one encoded at byte
// offset 1 or 2 of something longer contains the second or third. A core
// shorter than MinLen is left out.
func Base64Cores(enc *base64.Encoding, v []byte) []string {
	out := make([]string, 0, 3)
	for shift := 0; shift < 3; shift++ {
		buf := make([]byte, shift+len(v))
		copy(buf[shift:], v)
		s := enc.EncodeToString(buf)
		// Characters before the value's first full sextet depend on the bytes
		// in front of it.
		lead := [3]int{0, 2, 3}[shift]
		// And those after its last full sextet on the bytes behind it — which
		// for a value encoded on its own is the padding.
		end := len(s)
		switch len(buf) % 3 {
		case 1:
			end -= 3
		case 2:
			end -= 2
		}
		if end-lead >= MinLen {
			out = append(out, s[lead:end])
		}
	}
	return out
}

// PercentForms returns v percent-encoded as a query value, as a path segment,
// as URL userinfo, and with every byte outside RFC 3986's unreserved set
// escaped in either case of hex — each only when it differs from v.
func PercentForms(v string) []string {
	var out []string
	out = append(out, url.QueryEscape(v), url.PathEscape(v))
	if u := url.UserPassword("x", v).String(); strings.HasPrefix(u, "x:") {
		out = append(out, u[2:])
	}
	upper, lower := strictEscape(v)
	out = append(out, upper, lower)
	keep := out[:0]
	for _, s := range out {
		if s != v {
			keep = append(keep, s)
		}
	}
	return keep
}

// strictEscape escapes every byte outside RFC 3986's unreserved set.
func strictEscape(v string) (upper, lower string) {
	const hexU, hexL = "0123456789ABCDEF", "0123456789abcdef"
	var u, l strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			u.WriteByte(c)
			l.WriteByte(c)
			continue
		}
		u.WriteByte('%')
		u.WriteByte(hexU[c>>4])
		u.WriteByte(hexU[c&15])
		l.WriteByte('%')
		l.WriteByte(hexL[c>>4])
		l.WriteByte(hexL[c&15])
	}
	return u.String(), l.String()
}

// PEMBodyLines returns the base64 lines of every private key PEM block in v,
// whether its lines are broken by real newlines or by the escaped "\n" of a
// JSON string — a service account key file carries its private key the second
// way. Only private keys: a certificate or a public key in a credential is
// published by design, and its lines turn up in every repository that pins it.
func PEMBodyLines(v string) []string {
	if !strings.Contains(v, "PRIVATE KEY-----") {
		return nil
	}
	norm := strings.ReplaceAll(v, `\r\n`, "\n")
	norm = strings.ReplaceAll(norm, `\n`, "\n")
	norm = strings.ReplaceAll(norm, "\r\n", "\n")
	var out []string
	in := false
	for _, line := range strings.Split(norm, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "-----BEGIN"):
			in = strings.Contains(line, "PRIVATE KEY")
			continue
		case strings.HasPrefix(line, "-----END"):
			in = false
			continue
		}
		// Armor headers (Proc-Type, DEK-Info) say how a key is encrypted,
		// which is the same for every key encrypted that way.
		if !in || len(line) < pemLineMin || strings.Contains(line, ":") {
			continue
		}
		out = append(out, line)
	}
	sort.Strings(out)
	return out
}
