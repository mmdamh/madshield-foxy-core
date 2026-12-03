package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// h1TestSession is a session that has made no connection: ask works on the
// connection it is given.
func h1TestSession(timeout time.Duration) *h1ProxySession {
	return &h1ProxySession{
		timeout: timeout,
		token:   "tok-123",
		tunnels: make(map[*h1Stream]struct{}),
	}
}

// readRequestHead reads a request's lines up to the empty one.
func readRequestHead(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	var head strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Errorf("reading the request: %v", err)
			return head.String()
		}
		head.WriteString(line)
		if line == "\r\n" {
			return head.String()
		}
	}
}

func TestHeaderSafe(t *testing.T) {
	for _, ok := range []string{"example.com:443", "1.2.3.4:80", "[2001:db8::1]:443", "a.b-c_d:8443", "tok.en-1"} {
		if !headerSafe(ok) {
			t.Errorf("headerSafe(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "a b:443", "a\r\nX-Evil: 1:443", "a\nb", "a\x00b", "a\tb", "a\x7fb"} {
		if headerSafe(bad) {
			t.Errorf("headerSafe(%q) = true", bad)
		}
	}
}

func TestUpstreamProtoDefaultsToHTTP2(t *testing.T) {
	if got := upstreamProtoOf(t.Context()); got != alpnProtoH2 {
		t.Fatalf("default protocol = %q, want h2", got)
	}
	ctx := withUpstreamProto(t.Context(), alpnProtoHTTP1)
	if got := upstreamProtoOf(ctx); got != alpnProtoHTTP1 {
		t.Fatalf("protocol = %q, want http/1.1", got)
	}
}

func TestUpstreamALPNLists(t *testing.T) {
	if got := upstreamALPN(alpnProtoHTTP1); len(got) != 1 || got[0] != "http/1.1" {
		t.Errorf("HTTP/1.1 hello offers %v, want only http/1.1", got)
	}
	if got := upstreamALPN(alpnProtoH2); len(got) != 2 || got[0] != "h2" || got[1] != "http/1.1" {
		t.Errorf("HTTP/2 hello offers %v, want Firefox's list", got)
	}
	if got := goALPN(alpnProtoHTTP1); len(got) != 1 || got[0] != "http/1.1" {
		t.Errorf("Go's HTTP/1.1 hello offers %v", got)
	}
	if got := goALPN(alpnProtoH2); len(got) != 1 || got[0] != "h2" {
		t.Errorf("Go's HTTP/2 hello offers %v", got)
	}
}

func TestProtoAccepted(t *testing.T) {
	cases := []struct {
		proto, got string
		want       bool
	}{
		{alpnProtoH2, "h2", true},
		{alpnProtoH2, "", false},
		{alpnProtoH2, "http/1.1", false},
		{alpnProtoHTTP1, "http/1.1", true},
		{alpnProtoHTTP1, "", true},
		{alpnProtoHTTP1, "h2", false},
	}
	for _, c := range cases {
		if got := protoAccepted(c.proto, c.got); got != c.want {
			t.Errorf("protoAccepted(%q, %q) = %t, want %t", c.proto, c.got, got, c.want)
		}
	}
	if !errors.Is(protoUnavailable(alpnProtoHTTP1), errProxyHTTP1Unavailable) || !HTTP1Unavailable(protoUnavailable(alpnProtoHTTP1)) {
		t.Error("HTTP/1.1 unavailable is not recognised")
	}
	if HTTP1Unavailable(errProxyHTTP2Unavailable) {
		t.Error("an HTTP/2 refusal must not look like an HTTP/1.1 one")
	}
	if !isProtoUnavailable(errProxyHTTP2Unavailable) || !isProtoUnavailable(errProxyHTTP1Unavailable) || isProtoUnavailable(io.EOF) {
		t.Error("isProtoUnavailable")
	}
}

func TestH1AskSendsConnectAndKeepsWhatFollows(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	s := h1TestSession(2 * time.Second)

	gotHead := make(chan string, 1)
	gotUp := make(chan string, 1)
	go func() {
		br := bufio.NewReader(server)
		gotHead <- readRequestHead(t, br)
		// The answer and the first bytes of the tunnel arrive together.
		_, _ = io.WriteString(server, "HTTP/1.1 200 Connection Established\r\n\r\nhello")
		buf := make([]byte, 2)
		_, _ = io.ReadFull(br, buf)
		gotUp <- string(buf)
	}()

	conn, answered, err := s.ask(client, "example.com:443")
	if err != nil || !answered {
		t.Fatalf("ask: answered=%t err=%v", answered, err)
	}
	defer conn.Close()

	head := <-gotHead
	for _, want := range []string{
		"CONNECT example.com:443 HTTP/1.1\r\n",
		"Host: example.com:443\r\n",
		"Proxy-Authorization: Bearer tok-123\r\n",
		"User-Agent: ",
	} {
		if !strings.Contains(head, want) {
			t.Errorf("request lacks %q:\n%s", want, head)
		}
	}

	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("tunnel read = %q, %v; want the bytes sent behind the answer", buf, err)
	}
	if _, err := io.WriteString(conn, "up"); err != nil {
		t.Fatalf("tunnel write: %v", err)
	}
	if got := <-gotUp; got != "up" {
		t.Fatalf("server received %q, want %q", got, "up")
	}
}

func TestH1AskRefusalIsAnAnswer(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	s := h1TestSession(2 * time.Second)

	go func() {
		br := bufio.NewReader(server)
		readRequestHead(t, br)
		_, _ = io.WriteString(server, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 4\r\n\r\nnope")
	}()

	conn, answered, err := s.ask(client, "example.com:443")
	if conn != nil {
		t.Fatal("a refusal gave a connection")
	}
	if !answered {
		t.Fatal("a refusal is an answer: another connection would not do better")
	}
	var refused *proxyConnectHTTPError
	if !errors.As(err, &refused) || refused.statusCode != 407 || refused.body != "nope" {
		t.Fatalf("err = %v, want the 407 with its body", err)
	}
	if !shouldRebuildProxySession(err) {
		t.Error("a 407 must lead to a new pass")
	}
}

func TestH1AskClosedWithoutAnswerIsNotAnAnswer(t *testing.T) {
	client, server := net.Pipe()
	s := h1TestSession(2 * time.Second)

	go func() {
		br := bufio.NewReader(server)
		readRequestHead(t, br)
		_ = server.Close() // a ready connection the server had already given up on
	}()

	conn, answered, err := s.ask(client, "example.com:443")
	if conn != nil || err == nil {
		t.Fatalf("conn=%v err=%v, want a failure", conn, err)
	}
	if answered {
		t.Fatal("a connection closed without an answer says nothing about the destination: another one is tried")
	}
}

func TestH1AskTimeoutIsAnOpenTimeout(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	s := h1TestSession(80 * time.Millisecond)

	go func() {
		br := bufio.NewReader(server)
		readRequestHead(t, br)
		time.Sleep(time.Second) // never answers
	}()

	_, answered, err := s.ask(client, "example.com:443")
	var timedOut *tunnelOpenTimeoutError
	if !errors.As(err, &timedOut) {
		t.Fatalf("err = %v, want the open timeout the session's health counts", err)
	}
	if answered {
		t.Fatal("a timeout is not an answer")
	}
}

func TestH1CloseEndsTunnelsAndRefusesNewOnes(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	s := h1TestSession(2 * time.Second)
	s.alive.Store(true)

	go func() {
		br := bufio.NewReader(server)
		readRequestHead(t, br)
		_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\n\r\n")
	}()
	conn, _, err := s.ask(client, "example.com:443")
	if err != nil {
		t.Fatalf("ask: %v", err)
	}
	if !s.IsAlive() {
		t.Fatal("a session is alive until it is closed")
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if s.IsAlive() {
		t.Error("a closed session is not alive")
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("closing the session must end its tunnels")
	}
	if _, err := s.OpenTunnel("example.com:443"); !errors.Is(err, ErrNoUsableSession) {
		t.Errorf("OpenTunnel on a closed session = %v, want ErrNoUsableSession", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("a second Close = %v, want nil", err)
	}
}

func TestH1OpenTunnelRefusesAnAddressThatCouldSplitTheRequest(t *testing.T) {
	s := h1TestSession(time.Second)
	for _, bad := range []string{"a\r\nProxy-Authorization: Bearer x:443", "a b:443", ""} {
		if conn, err := s.OpenTunnel(bad); err == nil || conn != nil {
			t.Errorf("OpenTunnel(%q) = %v, %v; want a refusal before anything is sent", bad, conn, err)
		}
	}
}

func TestH1UpdateToken(t *testing.T) {
	s := h1TestSession(time.Second)
	if err := s.UpdateToken("new-token"); err != nil || s.bearerToken() != "new-token" {
		t.Fatalf("UpdateToken: %v, token %q", err, s.bearerToken())
	}
	for _, bad := range []string{"", "  ", "a\r\nb"} {
		if err := s.UpdateToken(bad); err == nil {
			t.Errorf("UpdateToken(%q) accepted it", bad)
		}
	}
	if s.bearerToken() != "new-token" {
		t.Error("a refused token replaced the good one")
	}
}
