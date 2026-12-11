package egressbroker

// intercept_conn.go is the plumbing of a terminated connection (Task 20538):
// the workload's socket beneath the proxy's TLS, the handles a connection
// registers with its session, the one-connection listener its HTTP server
// accepts from, and the gate its handlers pass.

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// interceptConn is the workload's side of a terminated connection, beneath
// the proxy's TLS: every byte is metered against the session's quotas, every
// deadline the HTTP server sets is capped at the session's expiry, and its
// closing is signalled.
//
// The cap is applied here rather than by putting the socket in the session's
// deadline set: a renewal would then set the socket's deadline to the new
// expiry and wipe the server's own, shorter, idle and header timeouts.
type interceptConn struct {
	net.Conn
	sess    *Session
	pending []byte
	closed  chan struct{}
	once    sync.Once
	failure atomic.Pointer[error]

	dlMu sync.Mutex
	// readDL and writeDL are what the HTTP server asked for, zero for none;
	// expiry is the session's.
	readDL, writeDL, expiry time.Time
}

func (c *interceptConn) Read(b []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(b, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	n, err := c.Conn.Read(b)
	if n > 0 {
		if qerr := c.sess.addUp(int64(n)); qerr != nil {
			c.fail(qerr)
			return 0, qerr
		}
	}
	return n, err
}

func (c *interceptConn) Write(b []byte) (int, error) {
	if qerr := c.sess.addDown(int64(len(b))); qerr != nil {
		c.fail(qerr)
		return 0, qerr
	}
	return c.Conn.Write(b)
}

func (c *interceptConn) fail(err error) {
	c.failure.CompareAndSwap(nil, &err)
	_ = c.Close()
}

func (c *interceptConn) err() error {
	if p := c.failure.Load(); p != nil {
		return *p
	}
	return nil
}

func (c *interceptConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// capped returns t, or the session's expiry when t is later or unset. The
// caller holds dlMu.
func (c *interceptConn) capped(t time.Time) time.Time {
	if c.expiry.IsZero() {
		return t
	}
	if t.IsZero() || t.After(c.expiry) {
		return c.expiry
	}
	return t
}

// setExpiry moves the session's expiry, keeping whatever shorter deadline
// the HTTP server set.
func (c *interceptConn) setExpiry(t time.Time) {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	c.expiry = t
	_ = c.Conn.SetReadDeadline(c.capped(c.readDL))
	_ = c.Conn.SetWriteDeadline(c.capped(c.writeDL))
}

func (c *interceptConn) SetDeadline(t time.Time) error {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	c.readDL, c.writeDL = t, t
	if err := c.Conn.SetReadDeadline(c.capped(t)); err != nil {
		return err
	}
	return c.Conn.SetWriteDeadline(c.capped(t))
}

func (c *interceptConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	c.readDL = t
	return c.Conn.SetReadDeadline(c.capped(t))
}

func (c *interceptConn) SetWriteDeadline(t time.Time) error {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	c.writeDL = t
	return c.Conn.SetWriteDeadline(c.capped(t))
}

// sessionHandle is what a terminated connection registers with its session in
// place of a socket: the session's deadline moves the connection's expiry
// (expire, when set), and ending the session closes the connection's side
// it stands for. A connection registers two, one per side, so a session's
// count of open tunnels counts it once.
type sessionHandle struct {
	expire func(time.Time)
	close  func()
	once   sync.Once
}

func (h *sessionHandle) Read([]byte) (int, error)  { return 0, net.ErrClosed }
func (h *sessionHandle) Write([]byte) (int, error) { return 0, net.ErrClosed }

func (h *sessionHandle) Close() error {
	h.once.Do(func() {
		if h.close != nil {
			h.close()
		}
	})
	return nil
}

func (h *sessionHandle) LocalAddr() net.Addr  { return handleAddr{} }
func (h *sessionHandle) RemoteAddr() net.Addr { return handleAddr{} }

func (h *sessionHandle) SetDeadline(t time.Time) error {
	if h.expire != nil {
		h.expire(t)
	}
	return nil
}

func (h *sessionHandle) SetReadDeadline(time.Time) error  { return nil }
func (h *sessionHandle) SetWriteDeadline(time.Time) error { return nil }

type handleAddr struct{}

func (handleAddr) Network() string { return "cloop" }
func (handleAddr) String() string  { return "terminated connection" }

// oneConnListener hands an HTTP server one connection, then blocks until it
// is closed.
type oneConnListener struct {
	conn     net.Conn
	addr     net.Addr
	mu       sync.Mutex
	handed   bool
	done     <-chan struct{}
	stop     chan struct{}
	stopOnce sync.Once
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.handed {
		l.handed = true
		l.mu.Unlock()
		return l.conn, nil
	}
	l.mu.Unlock()
	select {
	case <-l.done:
	case <-l.stop:
	}
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error {
	l.stopOnce.Do(func() { close(l.stop) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.addr }

// trackedConn is a connection to a destination, registered with its
// terminated connection and the proxy until it closes.
type trackedConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		if c.release != nil {
			c.release()
		}
	})
	return c.Conn.Close()
}

// handlerGate counts the handlers of a terminated connection, so its end can
// wait for them.
type handlerGate struct {
	mu     sync.Mutex
	n      int
	closed bool
	idle   chan struct{}
}

func (g *handlerGate) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.n++
	return true
}

func (g *handlerGate) leave() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n--
	if g.closed && g.n == 0 && g.idle != nil {
		close(g.idle)
		g.idle = nil
	}
}

func (g *handlerGate) closeAndWait(limit time.Duration) {
	g.mu.Lock()
	g.closed = true
	if g.n == 0 {
		g.mu.Unlock()
		return
	}
	ch := make(chan struct{})
	g.idle = ch
	g.mu.Unlock()
	select {
	case <-ch:
	case <-time.After(limit):
	}
}
