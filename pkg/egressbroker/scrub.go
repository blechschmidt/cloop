package egressbroker

// scrub.go removes the credentials a session presented from what comes back
// to its workload (Task 20538).
//
// The egress proxy presents a proxy-only credential on a run's behalf so the
// run never holds it. A destination can hand it back anyway: an endpoint that
// echoes the request's headers, an error page that quotes them, a redirect
// whose Location carries a query parameter. So every answer the proxy relays
// to a session that has presented a credential — headers, bodies, trailers,
// WebSocket frames — is scrubbed of every value it presented, as delivered and
// in every encoding redact.Forms knows (base64 in both alphabets and at every
// alignment, percent-encoding), and JSON-escaped.
//
// Matches are masked in place with as many bytes as they had. An answer
// therefore keeps its length: its Content-Length and Content-Range still hold,
// a WebSocket frame's length field still matches its payload, and a response
// can be streamed through the scrubber without being buffered whole. The mask
// begins with redact.Marker when the match is long enough to hold it.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/redact"
)

// maxScrubHoldback bounds how many trailing bytes a stream withholds while
// waiting to see whether they start a match. Longer patterns — a private key's
// base64 — are still masked whenever they arrive within one chunk.
const maxScrubHoldback = 8 << 10

// scrubber is an immutable set of byte patterns to mask. A nil scrubber masks
// nothing.
type scrubber struct {
	// pats is sorted longest first, so the longest match at a position wins.
	pats  [][]byte
	first [256]bool
	max   int
}

// newScrubber builds the patterns for values, or returns nil when none is long
// enough to match (redact.MinLen).
func newScrubber(values []string) *scrubber {
	seen := map[string]bool{}
	var pats []string
	add := func(s string) {
		if len(s) >= redact.MinLen && !seen[s] {
			seen[s] = true
			pats = append(pats, s)
		}
	}
	for _, v := range values {
		for _, f := range redact.Forms(v) {
			add(f.Text)
			for _, esc := range jsonForms(f.Text) {
				add(esc)
			}
		}
	}
	if len(pats) == 0 {
		return nil
	}
	sortLongestFirst(pats)
	s := &scrubber{pats: make([][]byte, 0, len(pats))}
	for _, p := range pats {
		b := []byte(p)
		s.pats = append(s.pats, b)
		s.first[b[0]] = true
		if len(b) > s.max {
			s.max = len(b)
		}
	}
	return s
}

// jsonForms returns v as the body of a JSON string (without the quotes), in
// each way encoders write one, when that differs from v: with HTML characters
// escaped (Go's default) or not, and each of those with every slash escaped
// too (PHP's default).
func jsonForms(v string) []string {
	var forms []string
	for _, escapeHTML := range []bool{true, false} {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(escapeHTML)
		if err := enc.Encode(v); err != nil {
			continue
		}
		raw := strings.TrimSuffix(b.String(), "\n")
		body := raw[1 : len(raw)-1]
		forms = append(forms, body, strings.ReplaceAll(body, "/", `\/`))
	}
	var out []string
	for _, f := range forms {
		if f == v {
			continue
		}
		dup := false
		for _, o := range out {
			dup = dup || o == f
		}
		if !dup {
			out = append(out, f)
		}
	}
	return out
}

func sortLongestFirst(ss []string) {
	// Insertion sort: a session presents a handful of values.
	for i := 1; i < len(ss); i++ {
		for j := i; j > 0 && (len(ss[j]) > len(ss[j-1]) || len(ss[j]) == len(ss[j-1]) && ss[j] < ss[j-1]); j-- {
			ss[j], ss[j-1] = ss[j-1], ss[j]
		}
	}
}

// mask masks, in place, every byte of b that lies in a match of a pattern
// that b holds whole, and reports how many bytes it masked. Overlapping
// matches are masked as their union: detection at a position reads only bytes
// at or after it, which masking has not reached yet.
func (s *scrubber) mask(b []byte) int { return s.maskBefore(b, len(b)) }

// maskBefore is mask for the matches that start before limit. A stream masks
// the bytes it is about to forward this way: a match that starts in the tail
// it withholds is judged on the next write, with the bytes that follow it.
func (s *scrubber) maskBefore(b []byte, limit int) int {
	if s == nil || len(b) == 0 {
		return 0
	}
	masked := 0
	end, start := 0, 0
	for i := 0; i < len(b); i++ {
		if i < limit && s.first[b[i]] {
			for _, p := range s.pats {
				if len(p) <= len(b)-i && bytes.Equal(b[i:i+len(p)], p) {
					if i >= end {
						start = i
					}
					if i+len(p) > end {
						end = i + len(p)
					}
					break
				}
			}
		}
		if i < end {
			b[i] = maskByte(i - start)
			masked++
		}
	}
	return masked
}

// maskByte is the byte at offset k of a mask: redact.Marker, then asterisks.
func maskByte(k int) byte {
	if k < len(redact.Marker) {
		return redact.Marker[k]
	}
	return '*'
}

// holdback returns how many trailing bytes of b a stream withholds: the
// longest pattern's length less one, whatever the bytes are.
//
// It must not depend on the bytes. A stream that held back only a tail that
// could start a pattern would answer a question about the secret: a workload
// that gets a destination to echo its own bytes at the end of a write learns,
// from whether they arrive at once, whether they begin the credential, and
// can recover it a byte at a time.
func (s *scrubber) holdback(b []byte) int {
	if s == nil || s.max <= 1 {
		return 0
	}
	return min(s.max-1, maxScrubHoldback, len(b))
}

// String returns v with every match masked.
func (s *scrubber) String(v string) string {
	if s == nil || v == "" {
		return v
	}
	b := []byte(v)
	if s.mask(b) == 0 {
		return v
	}
	return string(b)
}

// contains reports whether v holds a match.
func (s *scrubber) contains(v string) bool {
	if s == nil {
		return false
	}
	for _, p := range s.pats {
		if strings.Contains(v, string(p)) {
			return true
		}
	}
	return false
}

// scrubHeader masks every value in h, in place, and drops a field whose name
// carries a match: a name cannot be masked into another valid one, and a
// destination that names a field after a credential is echoing it.
func scrubHeader(h http.Header, s *scrubber) {
	if s == nil {
		return
	}
	for k, vals := range h {
		if s.contains(k) {
			delete(h, k)
			continue
		}
		for i, v := range vals {
			vals[i] = s.String(v)
		}
	}
}

// scrubFlushDelay is how long a stream withholds its tail when no more bytes
// arrive: what a write held back is released, its complete matches masked,
// once this has passed. A destination that writes a credential in pieces
// further apart than this gets the pieces past the scrubber; one that writes
// it at once, or in pieces that arrive together, does not.
const scrubFlushDelay = 100 * time.Millisecond

// scrubWriter scrubs a stream on its way to dst. current is asked for the
// scrubber on every write, so a value the session presents while an answer is
// streaming is masked from then on.
//
// A match that straddles two writes is caught: every write withholds the same
// number of trailing bytes (holdback), released with the next write, with
// Flush at the stream's end, or after scrubFlushDelay without one. Only a
// complete match is ever masked, and when bytes are released depends on the
// clock and the stream's length alone, so neither tells the workload anything
// about what the bytes are. Every forwarded chunk is flushed when dst can
// flush, so a streamed answer is not held up behind a buffer.
//
// Safe for concurrent use: the delayed release writes from a timer.
type scrubWriter struct {
	dst     io.Writer
	current func() *scrubber

	mu      sync.Mutex
	pending []byte
	timer   *time.Timer
	// gen numbers the armed release, so a timer that fired while a write
	// held the lock does not release the next write's tail early.
	gen  uint64
	done bool
	err  error
}

func newScrubWriter(dst io.Writer, current func() *scrubber) *scrubWriter {
	return &scrubWriter{dst: dst, current: current}
}

// Write masks p together with what an earlier write withheld, forwards all but
// the withheld tail, and arms the tail's release.
func (w *scrubWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.done {
		return 0, io.ErrClosedPipe
	}
	if w.err != nil {
		return 0, w.err
	}
	w.stopTimer()
	s := w.current()
	if s == nil && len(w.pending) == 0 {
		if _, err := w.dst.Write(p); err != nil {
			w.err = err
			return 0, err
		}
		w.flushDst()
		return len(p), nil
	}
	w.pending = append(w.pending, p...)
	hold := s.holdback(w.pending)
	s.maskBefore(w.pending, len(w.pending)-hold)
	if emit := w.pending[:len(w.pending)-hold]; len(emit) > 0 {
		if _, err := w.dst.Write(emit); err != nil {
			w.err = err
			return 0, err
		}
		w.flushDst()
	}
	w.pending = append([]byte(nil), w.pending[len(w.pending)-hold:]...)
	if len(w.pending) > 0 {
		w.gen++
		gen := w.gen
		w.timer = time.AfterFunc(scrubFlushDelay, func() { w.release(gen) })
	}
	return len(p), nil
}

// release forwards the withheld tail after scrubFlushDelay passed without a
// write.
func (w *scrubWriter) release(gen uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if gen != w.gen || w.done || w.err != nil || len(w.pending) == 0 {
		return
	}
	w.current().mask(w.pending)
	if _, err := w.dst.Write(w.pending); err != nil {
		w.err = err
	}
	w.pending = nil
	w.flushDst()
}

// Flush forwards whatever is withheld, its complete matches masked, at the
// stream's normal end. No write may follow.
func (w *scrubWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopTimer()
	w.done = true
	if w.err != nil {
		return w.err
	}
	if len(w.pending) == 0 {
		return nil
	}
	w.current().mask(w.pending)
	_, err := w.dst.Write(w.pending)
	w.pending = nil
	w.flushDst()
	return err
}

// Abort drops whatever is withheld, at an abnormal end: the tail of a stream
// that was cut may be the start of a credential whose rest never came.
func (w *scrubWriter) Abort() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopTimer()
	w.done = true
	w.pending = nil
}

func (w *scrubWriter) stopTimer() {
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	w.gen++
}

func (w *scrubWriter) flushDst() {
	if f, ok := w.dst.(http.Flusher); ok {
		f.Flush()
	}
}
