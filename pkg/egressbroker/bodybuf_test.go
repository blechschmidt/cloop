package egressbroker

// Bodies held whole for a credential that needs them (Task 20539): the cap
// per request, the budget across requests taken as bytes arrive, one
// session's share of it, and the budget given back.

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHeldBodiesHaveACapAndShareABudget(t *testing.T) {
	b, err := New(NewMemStore())
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProxy(b, Options{MaxHeldBody: 100, HeldBodyBudget: 150})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	body := func(n int) io.ReadCloser { return io.NopCloser(strings.NewReader(strings.Repeat("b", n))) }

	if _, err := p.holdBody(nil, body(101), 101, "test"); !errors.Is(err, ErrBodyTooLarge) {
		t.Errorf("a declared length over the cap: %v", err)
	}
	if _, err := p.holdBody(nil, body(101), -1, "test"); !errors.Is(err, ErrBodyTooLarge) {
		t.Errorf("an unknown length that runs over the cap: %v", err)
	}
	h1, err := p.holdBody(nil, body(100), 100, "test")
	if err != nil || len(h1.data) != 100 {
		t.Fatalf("a body at the cap: %v", err)
	}
	if _, err := p.holdBody(nil, body(60), 60, "test"); !errors.Is(err, ErrProxyBusy) {
		t.Errorf("a body past the budget: %v", err)
	}
	// The budget is taken as bytes arrive: a body of unknown length takes
	// only what it holds.
	small, err := p.holdBody(nil, body(10), -1, "test")
	if err != nil {
		t.Fatalf("a small body of unknown length with 50 left: %v", err)
	}
	small.release()
	h1.release()
	h1.release() // given back once
	h2, err := p.holdBody(nil, body(50), -1, "test")
	if err != nil {
		t.Fatalf("after the first was released: %v", err)
	}
	h3, err := p.holdBody(nil, body(100), 100, "test")
	if err != nil {
		t.Fatalf("the rest of the budget: %v", err)
	}
	h2.release()
	h3.release()
	if !p.held.TryAcquire(150) {
		t.Error("the budget was not given back whole")
	}
	p.held.Release(150)

	// No body holds nothing, and a held body can be sent more than once.
	h4, err := p.holdBody(nil, http.NoBody, 0, "test")
	if err != nil || len(h4.data) != 0 || h4.reader() != http.NoBody {
		t.Errorf("no body: %v", err)
	}
	h5, _ := p.holdBody(nil, body(5), 5, "test")
	req, _ := http.NewRequest("POST", "https://example.com/", nil)
	h5.attach(req)
	again, _ := req.GetBody()
	a, _ := io.ReadAll(req.Body)
	b2, _ := io.ReadAll(again)
	if string(a) != "bbbbb" || string(b2) != "bbbbb" || req.ContentLength != 5 {
		t.Errorf("attached %q, again %q, length %d", a, b2, req.ContentLength)
	}
	h5.release()
	if s := sizeText(1536); s != "1.5 KiB" {
		t.Errorf("sizeText(1536) = %q", s)
	}
}

func TestOneSessionHoldsAtMostItsShareOfTheBudget(t *testing.T) {
	b, err := New(NewMemStore())
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProxy(b, Options{MaxHeldBody: 100, HeldBodyBudget: 1000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	body := func(n int) io.ReadCloser { return io.NopCloser(strings.NewReader(strings.Repeat("b", n))) }
	greedy, other := &Session{}, &Session{}
	var held []*heldBody
	for i := 0; i < 2; i++ {
		h, err := p.holdBody(greedy, body(100), 100, "test")
		if err != nil {
			t.Fatalf("body %d of the session's share: %v", i, err)
		}
		held = append(held, h)
	}
	_, err = p.holdBody(greedy, body(10), 10, "test")
	if !errors.Is(err, ErrProxyBusy) || !strings.Contains(err.Error(), "this run's session already holds the 200 bytes") {
		t.Fatalf("a body past the session's share: %v", err)
	}
	// Another session is not held up by it.
	h, err := p.holdBody(other, body(100), 100, "test")
	if err != nil {
		t.Fatalf("another session: %v", err)
	}
	h.release()
	for _, h := range held {
		h.release()
	}
	if got := greedy.heldBytes.Load(); got != 0 {
		t.Errorf("the session still counts %d held bytes", got)
	}
	if _, err := p.holdBody(greedy, body(100), 100, "test"); err != nil {
		t.Errorf("after its bodies were released: %v", err)
	}
}

func TestABodyThatHasNotArrivedHoldsNothing(t *testing.T) {
	b, err := New(NewMemStore())
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProxy(b, Options{MaxHeldBody: 100, HeldBodyBudget: 150})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	sess := &Session{}
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		h, err := p.holdBody(sess, pr, 100, "test")
		if err == nil {
			h.release()
		}
		done <- err
	}()
	// The body is declared and nothing of it has arrived: the budget and the
	// session's share are untouched while the proxy waits.
	if _, err := pw.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	// The write returns once the bytes are read, a moment before they are
	// counted.
	deadline := time.Now().Add(2 * time.Second)
	for sess.heldBytes.Load() != 10 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := sess.heldBytes.Load(); got != 10 {
		t.Errorf("after ten bytes the session holds %d", got)
	}
	if !p.held.TryAcquire(140) {
		t.Error("a body declared as 100 bytes that sent ten holds more than ten of the budget")
	} else {
		p.held.Release(140)
	}
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("holdBody: %v", err)
	}
	if got := sess.heldBytes.Load(); got != 0 {
		t.Errorf("after release the session holds %d", got)
	}
}
