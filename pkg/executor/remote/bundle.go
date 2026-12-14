package remote

// bundle.go is the operator-carried output of enrollment: everything a device
// needs to reach the right control plane, in one blob.
//
// Before this existed, `cloop executor enroll` printed a URL and a token, and
// the device took the URL on faith. That is the gap this closes. A token is
// proof the *device* is authorised; it says nothing about whether the server
// that answered is the control plane. An attacker who can answer DNS — a
// hostile coffee-shop network, a compromised upstream resolver, a
// mis-transcribed hostname — collects the enrollment token from the first
// connection and enrolls itself instead. Carrying the hub's SPKI pin alongside
// the token makes the trust mutual: the device proves who it is, and the pin
// proves who the server is, both before any credential leaves the device.
//
// The pin is over the public key, not the certificate, so a routine
// certificate renewal that reuses the key does not invalidate every bundle and
// every enrolled device. See pkg/tlsconf for the reasoning in full.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
)

// Bundle is the enrollment payload handed to a device.
//
// It is deliberately JSON with an unpadded-base64 envelope rather than a
// bespoke format: an operator pastes it into a terminal, a provisioning script
// pipes it through a file, and both need it to survive being a single opaque
// word with no shell-special characters in it.
type Bundle struct {
	// Server is the control-plane WebSocket URL the device dials.
	Server string `json:"server"`
	// Token is the single-use enrollment token.
	Token string `json:"token"`
	// Pin is the hub's SPKI fingerprint ("sha256:<base64>"), or "" when the
	// control plane has no TLS certificate configured. An empty pin is not a
	// silent downgrade: the device still refuses plaintext to a non-loopback
	// host, so an unpinned bundle can only be used against a server with a
	// publicly-trusted certificate, or over loopback.
	Pin string `json:"pin,omitempty"`
	// EnrollmentID identifies the minted token for revocation.
	EnrollmentID string `json:"enrollment_id"`
	// Name is the operator-facing label the device will carry.
	Name string `json:"name"`
	// WorkDirRoot is the filesystem root the device confines workloads to.
	WorkDirRoot string `json:"workdir_root,omitempty"`
	// ExpiresAt is when the token stops being redeemable.
	ExpiresAt time.Time `json:"expires_at"`
	// Sandbox is the limit the hub's administrator asked this device to put
	// on where its payloads run, when they enrolled it (Task 20553). It is a
	// request to check, never a setting to adopt: the limit itself is the
	// device operator's, given as --sandbox flags that the printed commands
	// carry where they can read them. The installer and the agent refuse to
	// enroll a device whose own limit does not satisfy this one, so a command
	// copied without its flags — or provisioning written before limits
	// existed — fails on the device instead of enrolling it unlimited.
	Sandbox *executor.SandboxPin `json:"sandbox,omitempty"`
}

// bundlePrefix tags the encoded form so a mis-pasted string fails with a
// useful message instead of a base64 error.
const bundlePrefix = "cloopenroll1."

// bundlePrefixSandbox tags a bundle that asks for a sandbox limit (Task
// 20553). A prefix of its own so a cloop that predates limits refuses the
// bundle outright ("not an enrollment bundle") instead of decoding it,
// ignoring the field it does not know, and enrolling the device unlimited.
const bundlePrefixSandbox = "cloopenroll2."

// IsBundle reports whether s is shaped as an encoded enrollment bundle, of
// either version.
func IsBundle(s string) bool {
	v := strings.TrimSpace(s)
	return strings.HasPrefix(v, bundlePrefix) || strings.HasPrefix(v, bundlePrefixSandbox)
}

// Validate reports whether the bundle has the fields a device needs.
func (b Bundle) Validate() error {
	if strings.TrimSpace(b.Server) == "" {
		return fmt.Errorf("remote: enrollment bundle has no server URL")
	}
	if strings.TrimSpace(b.Token) == "" {
		return fmt.Errorf("remote: enrollment bundle has no token")
	}
	if err := b.Sandbox.Validate(); err != nil {
		return fmt.Errorf("remote: enrollment bundle asks for a sandbox limit this build cannot enforce: %w", err)
	}
	return nil
}

// Encode renders the bundle as a single copy-pasteable token.
func (b Bundle) Encode() (string, error) {
	b.Sandbox = b.Sandbox.Normalized()
	raw, err := json.Marshal(b)
	if err != nil {
		return "", fmt.Errorf("remote: encode enrollment bundle: %w", err)
	}
	prefix := bundlePrefix
	if b.Sandbox != nil {
		prefix = bundlePrefixSandbox
	}
	return prefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeBundle parses the output of Encode.
func DecodeBundle(s string) (Bundle, error) {
	v := strings.TrimSpace(s)
	body, v1 := strings.CutPrefix(v, bundlePrefix)
	if !v1 {
		var v2 bool
		if body, v2 = strings.CutPrefix(v, bundlePrefixSandbox); !v2 {
			return Bundle{}, fmt.Errorf("remote: not an enrollment bundle (expected a %s… string)", bundlePrefix)
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return Bundle{}, fmt.Errorf("remote: decode enrollment bundle: %w", err)
	}
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return Bundle{}, fmt.Errorf("remote: parse enrollment bundle: %w", err)
	}
	// A version-1 bundle never asks for a limit: one that does was edited,
	// and a request smuggled past the prefix that makes older builds refuse
	// it is not one to honour.
	if v1 && b.Sandbox != nil {
		return Bundle{}, fmt.Errorf("remote: enrollment bundle %s… carries a sandbox limit, which only a %s… "+
			"bundle may; copy the command from the hub again", bundlePrefix, bundlePrefixSandbox)
	}
	b.Sandbox = b.Sandbox.Normalized()
	if err := b.Validate(); err != nil {
		return Bundle{}, err
	}
	return b, nil
}

// CheckSandbox reports whether a device limited to have may enroll with this
// bundle: nil when the bundle asks for no limit or have satisfies the one it
// asks for, and otherwise an error that names both and the flags to pass.
// The installer and the agent call it before the token leaves the device, so
// a refusal costs nothing — the token stays redeemable until it expires.
func (b Bundle) CheckSandbox(have *executor.SandboxPin) error {
	if have.Satisfies(b.Sandbox) {
		return nil
	}
	want := b.Sandbox.Normalized()
	limited := "this device sets no limit"
	if have.Pinned() {
		limited = "this device is limited to " + have.Describe()
	}
	return fmt.Errorf("this enrollment is for a device that runs payloads only %s, as the hub's "+
		"administrator chose when they enrolled it, and %s. Pass %s — the command the Executors "+
		"panel printed carries them — or ask for an enrollment without a limit",
		want.Where(), limited, strings.Join(want.Args(), " "))
}

// TokenFileMode is the permission an enrollment file must carry. It is the
// same 0600 the agent's long-lived credential uses, for the same reason: the
// contents are a bearer credential for as long as they are unredeemed.
const TokenFileMode os.FileMode = 0o600

// ReadTokenFile loads enrollment material from a file, accepting either a
// bundle or a bare token.
//
// This is what lets an installed service keep the token out of its command
// line (see pkg/executor/install): a unit file is world-readable and
// `systemctl show` prints ExecStart to anyone, so the credential travels as a
// path and is read here instead.
//
// Accepting both forms is not laxity — an operator with a bare token from an
// older hub, and a provisioning system writing the bundle the dashboard
// displays, should both work without the operator having to know which one
// they hold. The prefix makes the two unambiguous.
//
// warning is non-empty when the file is readable by anyone but its owner. It
// is a warning rather than a refusal for the reason set out in the agent's
// credential loader: bricking a fleet because a provisioning script ran with
// the wrong umask is a worse outcome than the exposure, and the operator can
// act on a warning by revoking the token.
func ReadTokenFile(path string) (b Bundle, warning string, err error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return Bundle{}, "", fmt.Errorf("remote: no enrollment file path given")
	}
	info, err := os.Stat(clean)
	if err != nil {
		return Bundle{}, "", fmt.Errorf("remote: read enrollment file %s: %w", clean, err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		warning = fmt.Sprintf(
			"enrollment file %s is mode %04o; it should be %04o — treat the token as exposed and revoke it after enrolling",
			clean, perm, TokenFileMode)
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return Bundle{}, warning, fmt.Errorf("remote: read enrollment file %s: %w", clean, err)
	}
	body := strings.TrimSpace(string(raw))
	if body == "" {
		return Bundle{}, warning, fmt.Errorf("remote: enrollment file %s is empty", clean)
	}
	if IsBundle(body) {
		bundle, decErr := DecodeBundle(body)
		if decErr != nil {
			return Bundle{}, warning, decErr
		}
		return bundle, warning, nil
	}
	// A bare token carries no server or pin; the caller supplies those from
	// its own flags. Validate is deliberately not called here for that
	// reason — a token-only file is a legitimate input, not an invalid
	// bundle.
	if strings.ContainsAny(body, " \t\n") {
		return Bundle{}, warning, fmt.Errorf(
			"remote: enrollment file %s does not look like a token or a %s… bundle", clean, bundlePrefix)
	}
	return Bundle{Token: body}, warning, nil
}

// Command renders the copy-pasteable device command for this bundle.
//
// The pin is included as a flag rather than left to the bundle blob because
// the flag form is what an operator reads, checks against what the control
// plane printed, and notices when it is missing.
func (b Bundle) Command() string {
	var sb strings.Builder
	sb.WriteString("cloop executor agent")
	sb.WriteString(" --server " + shellQuote(b.Server))
	sb.WriteString(" --token " + shellQuote(b.Token))
	if p := strings.TrimSpace(b.Pin); p != "" {
		sb.WriteString(" --pin " + shellQuote(p))
	}
	// The sandbox limit as flags, never only inside the bundle: whoever runs
	// this decides how payloads run on their device, and reads it here.
	for _, a := range b.Sandbox.Args() {
		sb.WriteString(" " + shellQuote(a))
	}
	return sb.String()
}

// shellQuote wraps a value in single quotes when it contains anything a shell
// would interpret, so a copied command does the same thing it displays.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("-_.:/@+=", r):
		default:
			safe = false
		}
		if !safe {
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// MintBundle mints an enrollment token and wraps it, with the hub's pin, into
// the blob the operator carries to the device.
//
// It is a thin layer over Mint rather than a replacement so the storage-facing
// contract (single-use, hash-only persistence, MAC-bound tokens) stays in one
// place and is exercised by both paths.
func MintBundle(store Store, opts MintOptions) (Bundle, EnrollmentRecord, error) {
	token, rec, err := Mint(store, opts)
	if err != nil {
		return Bundle{}, EnrollmentRecord{}, err
	}
	return Bundle{
		Server:       strings.TrimSpace(opts.Server),
		Token:        token,
		Pin:          strings.TrimSpace(opts.Pin),
		EnrollmentID: rec.ID,
		Name:         rec.Name,
		WorkDirRoot:  rec.WorkDirRoot,
		ExpiresAt:    rec.ExpiresAt,
		Sandbox:      rec.Sandbox,
	}, rec, nil
}
