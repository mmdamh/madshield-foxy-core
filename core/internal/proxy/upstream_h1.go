package proxy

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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmdamh/madshield-foxy-core/core/internal/controlplane"
	"github.com/mmdamh/madshield-foxy-core/core/internal/logx"
)

// proxy.transport "h1": a tunnel is a TLS connection of its own to Mozilla's
// proxy, with one HTTP/1.1 CONNECT on it (RFC 9110, section 9.3.6), the way a
// browser uses an HTTPS proxy that does not multiplex. Nothing is shared
// between tunnels: a network that slows or cuts long connections, or that
// treats one big HTTP/2 connection badly, then loses one tunnel instead of all
// of them. The price is a TLS handshake per tunnel (resumed from the ticket
// cache where the server allows it).
//
// To keep that price off the time a page waits, one finished connection is
// kept ready. It is made only after a tunnel was opened (never on a timer), it
// is closed again after h1ReadyMaxAge, and an idle session therefore sends and
// holds nothing: no keepalive, no wake-ups. UDP is not carried here; the
// controller's own HTTP/2 connection for it (udp.go) is unchanged.

var (
	// h1ReadyMaxAge is how long the ready connection waits for a tunnel
	// before it is closed: a server closes idle connections of its own, and
	// one that did would cost a failed CONNECT. A variable for the tests.
	h1ReadyMaxAge = 20 * time.Second
)

// h1MaxDials bounds the connections being made at once, so that a burst of
// tunnels (a page opening dozens) does not become a burst of handshakes that
// the network or the server answers with a refusal.
const h1MaxDials = 8

// h1ReadBuffer is the buffer that takes the server's answer to CONNECT. The
// answer is short; anything the server sends behind it is kept for the tunnel.
const h1ReadBuffer = 1024

type h1ProxySession struct {
	proxyURL  *url.URL
	proxyHost string
	timeout   time.Duration
	health    sessionFailureTracker

	tokenMu sync.RWMutex
	token   string

	// dialSlots holds one entry per connection being made.
	dialSlots chan struct{}

	mu         sync.Mutex
	closed     bool
	ready      net.Conn
	readyTimer *time.Timer
	refilling  bool
	tunnels    map[*h1Stream]struct{}

	alive atomic.Bool
}

// newH1ProxySessionContext makes the session and its first connection, which
// shows that the server takes HTTP/1.1 and waits as the ready connection.
// It gives up when parent is done (the server race cancels the sessions that
// lost); the session it returns does not depend on parent.
func newH1ProxySessionContext(parent context.Context, proxyURL *url.URL, token string, timeout time.Duration) (*h1ProxySession, error) {
	if !headerSafe(token) {
		return nil, errors.New("proxy session token is not usable in a header")
	}
	proxyHost := proxyURL.Host
	if proxyURL.Port() == "" {
		proxyHost = proxyURL.Hostname() + ":443"
	}
	s := &h1ProxySession{
		proxyURL:  proxyURL,
		proxyHost: proxyHost,
		timeout:   timeout,
		token:     token,
		dialSlots: make(chan struct{}, h1MaxDials),
		tunnels:   make(map[*h1Stream]struct{}),
	}
	conn, err := s.dial(parent)
	if err != nil {
		return nil, err
	}
	s.alive.Store(true)
	s.keepReady(conn)
	logx.Info("upstream HTTP/1.1 session established proxy=%s", proxyHost)
	return s, nil
}

// dial makes one connection to the proxy with TLS done, for HTTP/1.1. The
// timeout covers resolving, connecting, and the handshake.
func (s *h1ProxySession) dial(parent context.Context) (net.Conn, error) {
	select {
	case s.dialSlots <- struct{}{}:
		defer func() { <-s.dialSlots }()
	case <-parent.Done():
		return nil, parent.Err()
	}
	ctx, cancel := parent, context.CancelFunc(func() {})
	if s.timeout > 0 {
		ctx, cancel = context.WithTimeout(parent, s.timeout)
	}
	defer cancel()
	conn, _, err := dialUpstreamTLS(withUpstreamProto(ctx, alpnProtoHTTP1), s.proxyURL, s.proxyHost)
	return conn, err
}

// keepReady keeps conn as the ready connection when there is room for it.
func (s *h1ProxySession) keepReady(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.ready != nil {
		_ = conn.Close()
		return
	}
	s.ready = conn
	s.readyTimer = time.AfterFunc(h1ReadyMaxAge, func() { s.expireReady(conn) })
}

// expireReady closes conn if it is still the ready connection.
func (s *h1ProxySession) expireReady(conn net.Conn) {
	s.mu.Lock()
	owned := s.ready == conn
	if owned {
		s.ready, s.readyTimer = nil, nil
	}
	s.mu.Unlock()
	if owned {
		_ = conn.Close()
	}
}

// claimReady hands over the ready connection (nil when there is none) and
// starts making the next one, which is what a tunnel in a busy moment finds.
func (s *h1ProxySession) claimReady() net.Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	conn := s.ready
	s.ready = nil
	if s.readyTimer != nil {
		s.readyTimer.Stop()
		s.readyTimer = nil
	}
	if !s.closed && !s.refilling {
		s.refilling = true
		go s.refill()
	}
	return conn
}

// refill makes the next ready connection.
func (s *h1ProxySession) refill() {
	conn, err := s.dial(context.Background())
	s.mu.Lock()
	s.refilling = false
	s.mu.Unlock()
	if err != nil {
		return
	}
	s.keepReady(conn)
}

func (s *h1ProxySession) OpenTunnel(authority string) (net.Conn, error) {
	if s.isClosed() {
		return nil, ErrNoUsableSession
	}
	if !headerSafe(authority) {
		return nil, fmt.Errorf("proxy CONNECT: %q is not a usable address", authority)
	}
	// A ready connection the server closed meanwhile fails before any answer:
	// a new one is made then. An answer, even a refusal, is final.
	if ready := s.claimReady(); ready != nil {
		conn, answered, err := s.ask(ready, authority)
		if err == nil || answered {
			return conn, s.health.observe(authority, err)
		}
	}
	raw, err := s.dial(context.Background())
	if err != nil {
		return nil, s.health.observe(authority, err)
	}
	conn, _, err := s.ask(raw, authority)
	return conn, s.health.observe(authority, err)
}

// connect asks on raw for a tunnel to authority and reads the answer. answered
// is true when the server did answer, so that another connection would not do
// better. raw is closed on any failure.
func (s *h1ProxySession) ask(raw net.Conn, authority string) (net.Conn, bool, error) {
	if s.timeout > 0 {
		_ = raw.SetDeadline(time.Now().Add(s.timeout))
	}
	head := "CONNECT " + authority + " HTTP/1.1\r\n" +
		"Host: " + authority + "\r\n" +
		"Proxy-Authorization: Bearer " + s.bearerToken() + "\r\n" +
		// The same name the HTTP/2 transport gives, which is Firefox's.
		"User-Agent: " + controlplane.FirefoxUserAgent() + "\r\n" +
		"\r\n"
	if _, err := io.WriteString(raw, head); err != nil {
		_ = raw.Close()
		return nil, false, s.noAnswer(err)
	}
	br := bufio.NewReaderSize(raw, h1ReadBuffer)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = raw.Close()
		return nil, false, s.noAnswer(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		_ = resp.Body.Close()
		_ = raw.Close()
		return nil, true, &proxyConnectHTTPError{
			statusCode: resp.StatusCode,
			status:     resp.Status,
			body:       strings.TrimSpace(string(body)),
		}
	}
	// The tunnel has no deadline of its own: the relay sets what it wants.
	_ = raw.SetDeadline(time.Time{})
	tunnel := &h1Stream{Conn: raw, owner: s}
	tunnel.pending.Store(br)
	if !s.register(tunnel) {
		_ = raw.Close()
		return nil, true, ErrNoUsableSession
	}
	return tunnel, true, nil
}

// noAnswer reports a CONNECT that got no answer. A timeout is the open
// timeout of the other transports, which the session's health counts.
func (s *h1ProxySession) noAnswer(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return &tunnelOpenTimeoutError{timeout: s.timeout}
	}
	return fmt.Errorf("proxy CONNECT over HTTP/1.1: %w", err)
}

func (s *h1ProxySession) register(t *h1Stream) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.tunnels[t] = struct{}{}
	return true
}

func (s *h1ProxySession) forget(t *h1Stream) {
	s.mu.Lock()
	delete(s.tunnels, t)
	s.mu.Unlock()
}

func (s *h1ProxySession) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// IsAlive is true until Close: the session has no long connection whose loss
// would end it.
func (s *h1ProxySession) IsAlive() bool { return s.alive.Load() }

func (s *h1ProxySession) bearerToken() string {
	s.tokenMu.RLock()
	defer s.tokenMu.RUnlock()
	return s.token
}

func (s *h1ProxySession) UpdateToken(token string) error {
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("empty proxy session token")
	}
	if !headerSafe(token) {
		return errors.New("proxy session token is not usable in a header")
	}
	s.tokenMu.Lock()
	s.token = token
	s.tokenMu.Unlock()
	return nil
}

// Close ends the tunnels and the ready connection, as closing an HTTP/2
// session ends its streams.
func (s *h1ProxySession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.alive.Store(false)
	ready := s.ready
	s.ready = nil
	if s.readyTimer != nil {
		s.readyTimer.Stop()
		s.readyTimer = nil
	}
	open := make([]*h1Stream, 0, len(s.tunnels))
	for t := range s.tunnels {
		open = append(open, t)
	}
	s.mu.Unlock()
	if ready != nil {
		_ = ready.Close()
	}
	for _, t := range open {
		_ = t.Close()
	}
	return nil
}

// headerSafe reports whether v can go into a header line as it is: no
// control character, no space. An address a client names (a SOCKS5 domain is
// any bytes) or a token must not be able to end the line and start another.
func headerSafe(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c <= 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// h1Stream is a CONNECT tunnel on a TLS connection of its own.
type h1Stream struct {
	net.Conn
	owner *h1ProxySession
	// pending holds what the server sent behind its answer, until it has been
	// read; the connection is read directly after that.
	pending atomic.Pointer[bufio.Reader]
	once    sync.Once
}

func (t *h1Stream) Read(p []byte) (int, error) {
	if br := t.pending.Load(); br != nil {
		if br.Buffered() > 0 {
			return br.Read(p)
		}
		t.pending.Store(nil)
	}
	return t.Conn.Read(p)
}

// CloseWrite ends what this side sends and keeps reading, as the relay of a
// finished upload does.
func (t *h1Stream) CloseWrite() error {
	if w, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (t *h1Stream) Close() error {
	err := t.Conn.Close()
	t.once.Do(func() { t.owner.forget(t) })
	return err
}
