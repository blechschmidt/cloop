package cloudcost

// httpretry.go: how cloudcost asks a cloud API something and waits when it is
// told to.
//
// Cost Management meters its Query API in query processing units per tenant
// (12 per 10 seconds, 60 per minute, 600 per hour) and answers 429 when they
// run out, naming the wait in x-ms-ratelimit-microsoft.costmanagement-*-retry-
// after headers; 503s name it in Retry-After; the Retail Prices API and Entra
// ID answer 429 with Retry-After too. A wait the cloud names is honoured, up to
// maxWait; one it does not is backed off exponentially. A cloud asking for
// more than maxWait ends the call with a ThrottledError, which ends the sync
// until then rather than holding the leader for an hour.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubmetrics"
)

// Retry bounds.
const (
	// DefaultMaxWait is the longest single wait a call honours.
	DefaultMaxWait = 10 * time.Minute
	// defaultAttempts is how many times a call is made at most.
	defaultAttempts = 6
	// throttleBackoff and serverBackoff are the first waits after a 429 and
	// after a server error that named none; each further one doubles.
	throttleBackoff = 10 * time.Second
	serverBackoff   = 2 * time.Second
)

// retryAfterHeaders are the headers a wait is named in, the standard one and
// Cost Management's own. The longest named is waited.
var retryAfterHeaders = []string{
	"Retry-After",
	"x-ms-ratelimit-microsoft.costmanagement-qpu-retry-after",
	"x-ms-ratelimit-microsoft.costmanagement-entity-retry-after",
	"x-ms-ratelimit-microsoft.costmanagement-tenant-retry-after",
	"x-ms-ratelimit-microsoft.costmanagement-clienttype-retry-after",
	"x-ms-ratelimit-microsoft.consumption-retry-after",
}

// requester sends a cloud API's requests and waits out what it is told to.
type requester struct {
	client   *http.Client
	provider string
	// sleep waits d or until ctx ends; tests replace it.
	sleep    func(ctx context.Context, d time.Duration) error
	maxWait  time.Duration
	attempts int
	now      func() time.Time
}

// answer is a response read whole.
type answer struct {
	status int
	header http.Header
	body   []byte
}

// sleepCtx waits d, or until ctx ends.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// retryAfter returns the longest wait h names, and whether it names one.
func retryAfter(h http.Header, now time.Time) (time.Duration, bool) {
	var best time.Duration
	found := false
	for _, name := range retryAfterHeaders {
		v := strings.TrimSpace(h.Get(name))
		if v == "" {
			continue
		}
		var d time.Duration
		if secs, err := strconv.ParseFloat(v, 64); err == nil {
			if math.IsNaN(secs) || math.IsInf(secs, 0) || secs < 0 {
				continue
			}
			if secs > 7*24*3600 {
				secs = 7 * 24 * 3600
			}
			d = time.Duration(secs * float64(time.Second))
		} else if t, err := http.ParseTime(v); err == nil {
			d = t.Sub(now)
			if d < 0 {
				d = 0
			}
		} else {
			continue
		}
		if !found || d > best {
			best, found = d, true
		}
	}
	return best, found
}

// retryable reports whether a status is worth asking again.
func retryable(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// do sends the request build makes until it is answered with something other
// than a throttle or a server error, and returns that answer read whole, up
// to limit bytes. throttled counts the 429s it waited out. api names the API
// for metrics and errors.
func (r *requester) do(ctx context.Context, api string, limit int64, build func() (*http.Request, error)) (answer, int, error) {
	attempts := r.attempts
	if attempts <= 0 {
		attempts = defaultAttempts
	}
	maxWait := r.maxWait
	if maxWait <= 0 {
		maxWait = DefaultMaxWait
	}
	sleep := r.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	now := r.now
	if now == nil {
		now = time.Now
	}
	throttled := 0
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return answer{}, throttled, err
		}
		req, err := build()
		if err != nil {
			return answer{}, throttled, err
		}
		resp, err := r.client.Do(req)
		var wait time.Duration
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return answer{}, throttled, ctx.Err()
			}
			// A connection that failed: transient as often as not.
			lastErr = fmt.Errorf("%s: %w", api, err)
			wait = serverBackoff << attempt
		default:
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
			_ = resp.Body.Close()
			if rerr != nil {
				lastErr = fmt.Errorf("%s: read the answer: %w", api, rerr)
				wait = serverBackoff << attempt
				break
			}
			if int64(len(body)) > limit {
				return answer{}, throttled, fmt.Errorf("%s answered more than %d bytes", api, limit)
			}
			a := answer{status: resp.StatusCode, header: resp.Header, body: body}
			if !retryable(resp.StatusCode) {
				return a, throttled, nil
			}
			named, ok := retryAfter(resp.Header, now())
			if resp.StatusCode == http.StatusTooManyRequests {
				throttled++
				hubmetrics.CloudCostThrottled.Inc(r.provider, api)
				wait = throttleBackoff << attempt
				lastErr = &ThrottledError{API: api, RetryAfter: wait}
			} else {
				wait = serverBackoff << attempt
				lastErr = fmt.Errorf("%s answered %d: %s", api, resp.StatusCode, firstLine(string(body)))
			}
			if ok {
				wait = named
			}
			if wait > maxWait {
				if resp.StatusCode == http.StatusTooManyRequests {
					return answer{}, throttled, &ThrottledError{API: api, RetryAfter: wait}
				}
				return answer{}, throttled, fmt.Errorf("%w; it asks the hub to wait %s", lastErr, wait.Round(time.Second))
			}
			if t, ok := lastErr.(*ThrottledError); ok {
				t.RetryAfter = wait
			}
		}
		if attempt == attempts-1 {
			break
		}
		if wait > maxWait {
			wait = maxWait
		}
		if err := sleep(ctx, wait); err != nil {
			return answer{}, throttled, err
		}
	}
	if lastErr == nil {
		lastErr = errors.New(api + ": no answer")
	}
	return answer{}, throttled, lastErr
}

// firstLine is the first line of s, short enough for an error.
func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
