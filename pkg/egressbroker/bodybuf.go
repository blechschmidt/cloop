package egressbroker

// bodybuf.go holds a request body whole for a credential that needs it (Task
// 20539).
//
// Most credentials are presented on a request as it streams through: a header
// is added and the body follows untouched. Two are not. An AWS SigV4 signature
// covers the SHA-256 of the body, which is known only once the body has been
// read; and a Digest credential answers a challenge the destination sends back
// in a 401, after which the request is sent again, body and all. For those the
// proxy reads the body before it sends anything, up to a cap per request and a
// budget across all of them, and refuses a request whose body is larger with
// 413 — saying which credential needed it held, and how large a body may be —
// rather than sending it unsigned or unauthenticated.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"

	"golang.org/x/sync/semaphore"
)

const (
	// DefaultMaxHeldBody is the largest request body the proxy holds whole
	// for a credential that needs it, when Options.MaxHeldBody is unset.
	DefaultMaxHeldBody = 8 << 20
	// DefaultHeldBodyBudget bounds what the proxy holds across every request
	// at once, when Options.HeldBodyBudget is unset.
	DefaultHeldBodyBudget = 64 << 20
)

func (o Options) maxHeldBody() int64 {
	if o.MaxHeldBody > 0 {
		return o.MaxHeldBody
	}
	return DefaultMaxHeldBody
}

func (o Options) heldBodyBudget() int64 {
	b := o.HeldBodyBudget
	if b <= 0 {
		b = DefaultHeldBodyBudget
	}
	// One body of the largest size must always fit.
	return max(b, o.maxHeldBody())
}

// heldBody is a request body the proxy read whole.
type heldBody struct {
	data []byte
	// release gives the body's share of the budget back. Idempotent.
	release func()
}

// reader returns a fresh reader over the body.
func (h *heldBody) reader() io.ReadCloser {
	if h == nil || len(h.data) == 0 {
		return http.NoBody
	}
	return io.NopCloser(bytes.NewReader(h.data))
}

// attach makes out send the held body, as often as the transport asks for it.
func (h *heldBody) attach(out *http.Request) {
	out.Body = h.reader()
	out.ContentLength = int64(len(h.data))
	out.TransferEncoding = nil
	out.GetBody = func() (io.ReadCloser, error) { return h.reader(), nil }
}

// heldPerSession is the most one session may hold at once: two bodies of
// the largest size, so a run's own requests can overlap while no run can
// take the budget from the others.
func (o Options) heldPerSession() int64 {
	return min(o.heldBodyBudget(), 2*o.maxHeldBody())
}

// holdBody reads body whole, for the credential named by what, or refuses: a
// body over the cap — by its declared length before a byte of it is read, or
// by what arrives — is ErrBodyTooLarge, and one that would take the proxy past
// its budget, or sess past its share of it, is ErrProxyBusy. The budget is
// taken as the bytes arrive, so a body declared large and never sent holds
// none of it. A request without a body holds nothing.
func (p *Proxy) holdBody(sess *Session, body io.ReadCloser, length int64, what string) (*heldBody, error) {
	if body == nil || body == http.NoBody || length == 0 {
		return &heldBody{release: func() {}}, nil
	}
	limit := p.opts.maxHeldBody()
	if length > limit {
		return nil, fmt.Errorf("%w: %s needs the request body held whole, and it is %s, more than the %s the proxy holds",
			ErrBodyTooLarge, what, sizeText(length), sizeText(limit))
	}
	var reserved int64
	giveBack := func() {
		if reserved > 0 {
			p.held.Release(reserved)
			if sess != nil {
				sess.heldBytes.Add(-reserved)
			}
			reserved = 0
		}
	}
	var data []byte
	buf := make([]byte, 32<<10)
	for {
		n, rerr := body.Read(buf)
		if n > 0 {
			if int64(len(data)+n) > limit {
				giveBack()
				return nil, fmt.Errorf("%w: %s needs the request body held whole, and it is larger than the %s the proxy holds",
					ErrBodyTooLarge, what, sizeText(limit))
			}
			if err := p.reserveHeld(sess, int64(n), what); err != nil {
				giveBack()
				return nil, err
			}
			reserved += int64(n)
			data = append(data, buf[:n]...)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			giveBack()
			if errors.Is(rerr, ErrQuotaExceeded) {
				return nil, rerr
			}
			return nil, fmt.Errorf("%w: the request body could not be read: %v", ErrInvalidRequest, rerr)
		}
	}
	h := &heldBody{data: data}
	var once sync.Once
	h.release = func() { once.Do(giveBack) }
	return h, nil
}

// reserveHeld takes n bytes of the budget for sess, or refuses.
func (p *Proxy) reserveHeld(sess *Session, n int64, what string) error {
	if sess != nil {
		share := p.opts.heldPerSession()
		if sess.heldBytes.Add(n) > share {
			sess.heldBytes.Add(-n)
			return fmt.Errorf("%w: %s needs the request body held whole, and this run's session already holds "+
				"the %s one session may; retry once its other requests are done", ErrProxyBusy, what, sizeText(share))
		}
	}
	if !p.held.TryAcquire(n) {
		if sess != nil {
			sess.heldBytes.Add(-n)
		}
		return fmt.Errorf("%w: %s needs the request body held whole, and the proxy is holding as many as it may; "+
			"retry shortly", ErrProxyBusy, what)
	}
	return nil
}

// newHeldBudget is the semaphore the proxy's held bodies share.
func newHeldBudget(o Options) *semaphore.Weighted {
	return semaphore.NewWeighted(o.heldBodyBudget())
}

// sizeText writes a size for a sentence: "512 bytes", "1 KiB", "8 MiB",
// "1.5 MiB".
func sizeText(n int64) string {
	const kib, mib = 1 << 10, 1 << 20
	switch {
	case n < kib:
		return fmt.Sprintf("%d bytes", n)
	case n < mib:
		if n%kib == 0 {
			return fmt.Sprintf("%d KiB", n/kib)
		}
		return fmt.Sprintf("%.1f KiB", float64(n)/kib)
	case n%mib == 0:
		return fmt.Sprintf("%d MiB", n/mib)
	}
	return fmt.Sprintf("%.1f MiB", float64(n)/mib)
}
