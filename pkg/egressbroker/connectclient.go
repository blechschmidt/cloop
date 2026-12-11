package egressbroker

// connectclient.go is the workload's end of a CONNECT (Task 20540): what
// `cloop egress connect` runs as OpenSSH's ProxyCommand, so a run's ssh, git
// and scp reach the SSH relay — or any other host the session's grant names —
// through the proxy, with the session credential its environment carries.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// connectHandshakeTimeout bounds the CONNECT's own exchange with the proxy.
const connectHandshakeTimeout = 30 * time.Second

// ProxyURLFromEnv returns the session's proxy URL from the environment a
// workload was given: HTTPS_PROXY, https_proxy, HTTP_PROXY or http_proxy, the
// first that is set.
func ProxyURLFromEnv() string {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// ParseConnectDestination reads the destination a ProxyCommand names: a host
// and a port as two arguments ("%h %p"), or one "[user@]host[:port]" ("%r@%h:%p"),
// port 22 when it names none. An IPv6 address may be bracketed, or bare with
// the port after its last colon. The user, which SSH carries itself, is
// dropped.
func ParseConnectDestination(args []string) (string, error) {
	var host, port string
	switch len(args) {
	case 2:
		host, port = args[0], args[1]
	case 1:
		spec := args[0]
		if at := strings.LastIndexByte(spec, '@'); at >= 0 {
			spec = spec[at+1:]
		}
		switch {
		case strings.HasPrefix(spec, "["):
			end := strings.IndexByte(spec, ']')
			if end < 0 {
				return "", fmt.Errorf("destination %q has an unterminated IPv6 literal", clipText(args[0], 80))
			}
			host, port = spec[1:end], strings.TrimPrefix(spec[end+1:], ":")
		case strings.Count(spec, ":") == 1:
			host, port, _ = strings.Cut(spec, ":")
		case strings.Count(spec, ":") > 1:
			// A bare IPv6 address, the port after its last colon when what
			// follows it is a number.
			i := strings.LastIndexByte(spec, ':')
			if _, err := strconv.Atoi(spec[i+1:]); err == nil && net.ParseIP(spec[:i]) != nil {
				host, port = spec[:i], spec[i+1:]
			} else {
				host = spec
			}
		default:
			host = spec
		}
	default:
		return "", errors.New("name the destination as host port, or [user@]host[:port]")
	}
	if port == "" {
		port = "22"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("destination port %q is not a port", clipText(port, 20))
	}
	host = strings.TrimSpace(host)
	if host == "" || strings.ContainsAny(host, " \t\r\n/@") {
		return "", fmt.Errorf("destination host %q is not a host", clipText(host, 80))
	}
	return net.JoinHostPort(host, strconv.Itoa(n)), nil
}

// DialThrough opens a CONNECT to target through the proxy at proxyURL — an
// "http://id:token@host:port" URL, as Redemption.ProxyURL and HTTPS_PROXY
// carry it — and returns the connection once the proxy has answered 200. A
// refusal comes back with the proxy's verdict and its reason.
func DialThrough(ctx context.Context, proxyURL, target string) (net.Conn, error) {
	u, err := url.Parse(strings.TrimSpace(proxyURL))
	if err != nil || u.Host == "" {
		return nil, errors.New("the egress proxy URL does not parse; expected http://session:token@host:port")
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("the egress proxy URL's scheme is %q; the proxy speaks http", clipText(u.Scheme, 20))
	}
	id := u.User.Username()
	token, _ := u.User.Password()
	if id == "" || token == "" {
		return nil, errors.New("the egress proxy URL carries no session credential")
	}
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "80")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("reach the egress proxy at %s: %w", addr, err)
	}
	deadline := time.Now().Add(connectHandshakeTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: " +
		FormatProxyCredential(id, token) + "\r\nUser-Agent: cloop-egress-connect\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send the CONNECT to the egress proxy: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read the egress proxy's answer to the CONNECT: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		_ = conn.Close()
		reason := strings.TrimSpace(strings.SplitN(string(body), "\n", 2)[0])
		if v := resp.Header.Get("X-Cloop-Egress-Verdict"); v != "" {
			return nil, fmt.Errorf("the egress proxy refused %s: %s (%s): %s", target, resp.Status, v, reason)
		}
		return nil, fmt.Errorf("the egress proxy refused %s: %s: %s", target, resp.Status, reason)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, r: br}, nil
}

// bufferedConn reads what the proxy's answer left buffered before the socket.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// CloseWrite ends the sending half, when the socket can.
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Splice copies in to conn and conn to out until the far end closes. The end
// of in ends the sending half only, so what the far end still sends arrives.
func Splice(conn net.Conn, in io.Reader, out io.Writer) error {
	sent := make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, in)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		sent <- err
	}()
	_, err := io.Copy(out, conn)
	_ = conn.Close()
	if err != nil && !isBenignCopyErr(err) {
		return err
	}
	return nil
}
