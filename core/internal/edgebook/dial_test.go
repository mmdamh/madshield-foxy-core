package edgebook

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeConn struct {
	addr   netip.Addr
	closed atomic.Bool
}

// fakeNet scripts what each address does when a connection to it is made.
type fakeNet struct {
	mu     sync.Mutex
	script map[netip.Addr]func(ctx context.Context) error
	calls  map[netip.Addr]int
	conns  []*fakeConn
}

func newFakeNet() *fakeNet {
	return &fakeNet{script: map[netip.Addr]func(context.Context) error{}, calls: map[netip.Addr]int{}}
}

func (f *fakeNet) run(ctx context.Context, a netip.Addr) (*fakeConn, error) {
	f.mu.Lock()
	f.calls[a]++
	fn := f.script[a]
	f.mu.Unlock()
	if fn != nil {
		if err := fn(ctx); err != nil {
			return nil, err
		}
	}
	c := &fakeConn{addr: a}
	f.mu.Lock()
	f.conns = append(f.conns, c)
	f.mu.Unlock()
	return c, nil
}

func (f *fakeNet) discard(c *fakeConn) { c.closed.Store(true) }

func (f *fakeNet) open() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.conns {
		if !c.closed.Load() {
			n++
		}
	}
	return n
}

func (f *fakeNet) count(a netip.Addr) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[a]
}

func dialer(b *Book, f *fakeNet) Dialer[*fakeConn] {
	return Dialer[*fakeConn]{Book: b, Host: host, Stagger: 30 * time.Millisecond, Run: f.run, Discard: f.discard}
}

func fail(msg string) func(context.Context) error {
	return func(context.Context) error { return errors.New(msg) }
}

func hang(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }

var (
	a1 = ip("203.0.113.1")
	a2 = ip("203.0.113.2")
	a3 = ip("203.0.113.3")
)

func TestDialPrimaryWorksOneConnectionOnly(t *testing.T) {
	b, _ := newBook()
	f := newFakeNet()
	c, addr, err := dialer(b, f).Dial(context.Background(), []netip.Addr{a1, a2, a3})
	if err != nil || addr != a1 || c.addr != a1 {
		t.Fatalf("got %v %v %v", c, addr, err)
	}
	if f.count(a2) != 0 || f.count(a3) != 0 {
		t.Fatal("a healthy primary must not start any other connection")
	}
	if !b.Trusted(host, a1) {
		t.Fatal("the winner is trusted after its verified handshake")
	}
}

func TestDialPrimaryDownAlternateWorks(t *testing.T) {
	b, _ := newBook()
	f := newFakeNet()
	f.script[a1] = fail("dial tcp: connect: connection refused")
	var logs []string
	d := dialer(b, f)
	d.Log = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	_, addr, err := d.Dial(context.Background(), []netip.Addr{a1, a2})
	if err != nil || addr != a2 {
		t.Fatalf("the alternate must connect: %v %v", addr, err)
	}
	if len(logs) != 1 {
		t.Fatalf("the use of an alternative address is logged once: %v", logs)
	}
	// The next connection starts with what worked.
	b2 := b.Order(host, []netip.Addr{a1, a2})
	if b2[0] != a2 {
		t.Fatalf("the address that worked is preferred next time: %v", b2)
	}
}

func TestDialAllInvalidGivesPreciseError(t *testing.T) {
	b, _ := newBook()
	f := newFakeNet()
	f.script[a1] = fail("tls: handshake failure")
	f.script[a2] = fail("dial tcp: i/o timeout")
	_, _, err := dialer(b, f).Dial(context.Background(), []netip.Addr{a1, a2})
	if err == nil {
		t.Fatal("expected an error")
	}
	msg := err.Error()
	for _, want := range []string{host, "2 address", "tls", "timeout"} {
		if !contains(msg, want) {
			t.Fatalf("error %q should mention %q", msg, want)
		}
	}
	if b.Trusted(host, a1) || b.Trusted(host, a2) {
		t.Fatal("nothing is trusted")
	}
}

func TestDialTCPOkButTLSInvalidIsNeverTrusted(t *testing.T) {
	b, _ := newBook()
	f := newFakeNet()
	// The TCP connection opened (Run got that far) but the handshake failed: Run returns an error.
	f.script[a1] = fail("tls: first record does not look like a TLS handshake")
	_, _, err := dialer(b, f).Dial(context.Background(), []netip.Addr{a1})
	if err == nil || b.Trusted(host, a1) {
		t.Fatalf("a reachable address with a failing handshake is not trusted (err=%v)", err)
	}
}

func TestDialCertificateFailureQuarantinesAndFallsBack(t *testing.T) {
	b, _ := newBook()
	f := newFakeNet()
	f.script[a1] = func(context.Context) error { return x509.HostnameError{Host: host} }
	_, addr, err := dialer(b, f).Dial(context.Background(), []netip.Addr{a1, a2})
	if err != nil || addr != a2 {
		t.Fatalf("an address with a bad certificate is skipped: %v %v", addr, err)
	}
	if !b.Quarantined(host, a1) {
		t.Fatal("the bad-certificate address is quarantined")
	}
	// ...and the next dial does not even try it.
	f.mu.Lock()
	before := f.calls[a1]
	f.mu.Unlock()
	if _, _, err := dialer(b, f).Dial(context.Background(), []netip.Addr{a1, a2}); err != nil {
		t.Fatal(err)
	}
	if f.count(a1) != before {
		t.Fatal("a quarantined address is not tried again")
	}
}

func TestDialStaggerStartsNextOnlyWhenFirstIsSlow(t *testing.T) {
	b, _ := newBook()
	f := newFakeNet()
	f.script[a1] = hang
	start := time.Now()
	_, addr, err := dialer(b, f).Dial(context.Background(), []netip.Addr{a1, a2})
	if err != nil || addr != a2 {
		t.Fatalf("%v %v", addr, err)
	}
	if time.Since(start) < 25*time.Millisecond {
		t.Fatal("the second address starts after the stagger, not at once")
	}
	if f.open() != 1 {
		t.Fatalf("exactly the winner stays open, got %d", f.open())
	}
}

func TestDialLosersAreClosed(t *testing.T) {
	b, _ := newBook()
	f := newFakeNet()
	// Both complete: the first after 60ms, the second at once (it starts at 30ms). The second wins; the first may still finish: it must be closed.
	f.script[a1] = func(ctx context.Context) error {
		select {
		case <-time.After(60 * time.Millisecond):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	_, addr, err := dialer(b, f).Dial(context.Background(), []netip.Addr{a1, a2})
	if err != nil || addr != a2 {
		t.Fatalf("%v %v", addr, err)
	}
	time.Sleep(120 * time.Millisecond)
	if f.open() != 1 {
		t.Fatalf("only the winner may stay open, got %d", f.open())
	}
}

func TestDialFatalEndsWithoutTryingOthers(t *testing.T) {
	b, _ := newBook()
	f := newFakeNet()
	errNoH2 := errors.New("proxy does not speak h2")
	f.script[a1] = func(context.Context) error { return errNoH2 }
	d := dialer(b, f)
	d.Fatal = func(err error) bool { return errors.Is(err, errNoH2) }
	_, _, err := d.Dial(context.Background(), []netip.Addr{a1, a2, a3})
	if !errors.Is(err, errNoH2) {
		t.Fatalf("got %v", err)
	}
	if f.count(a2) != 0 {
		t.Fatal("no other address would do better")
	}
}

func TestDialCancelRecordsNothingAndStopsWork(t *testing.T) {
	b, _ := newBook()
	f := newFakeNet()
	f.script[a1], f.script[a2] = hang, hang
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, _, err := dialer(b, f).Dial(ctx, []netip.Addr{a1, a2}); done <- err }()
	time.Sleep(60 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel must end the dial")
	}
	for _, a := range []netip.Addr{a1, a2} {
		if b.Quarantined(host, a) || b.Trusted(host, a) {
			t.Fatal("a cancelled attempt says nothing about an address")
		}
	}
}

func TestDialDiscoveryOnlyAfterAllFailAndOnlyOnce(t *testing.T) {
	b, c := newBook()
	f := newFakeNet()
	f.script[a1] = fail("dial tcp: connection refused")
	calls := 0
	d := dialer(b, f)
	d.Discover = func(context.Context) ([]netip.Addr, error) { calls++; return []netip.Addr{a3}, nil }
	// a3 works: found by discovery after a1 failed.
	_, addr, err := d.Dial(context.Background(), []netip.Addr{a1})
	if err != nil || addr != a3 || calls != 1 {
		t.Fatalf("discovery finds an address once the known one fails: %v %v calls=%d", addr, err, calls)
	}
	// A working network never discovers.
	b2, _ := newBook()
	f2 := newFakeNet()
	d2 := dialer(b2, f2)
	d2.Discover = func(context.Context) ([]netip.Addr, error) {
		t.Fatal("must not discover while the primary works")
		return nil, nil
	}
	if _, _, err := d2.Dial(context.Background(), []netip.Addr{a1}); err != nil {
		t.Fatal(err)
	}
	// Repeated failures do not discover on every attempt.
	b3, c3 := newBook()
	f3 := newFakeNet()
	f3.script[a1], f3.script[a3] = fail("dial tcp: connection refused"), fail("dial tcp: connection refused")
	n := 0
	d3 := dialer(b3, f3)
	d3.Discover = func(context.Context) ([]netip.Addr, error) { n++; return []netip.Addr{a3}, nil }
	for i := 0; i < 6; i++ {
		_, _, _ = d3.Dial(context.Background(), []netip.Addr{a1})
		c3.advance(time.Minute)
	}
	if n > 1 {
		t.Fatalf("discovery is rate limited, ran %d times in 6 minutes", n)
	}
	_ = c
}

func TestDialDiscoveryFailureDoesNotBlockOrHideTheError(t *testing.T) {
	b, _ := newBook()
	f := newFakeNet()
	f.script[a1] = fail("dial tcp: connection refused")
	d := dialer(b, f)
	d.Discover = func(ctx context.Context) ([]netip.Addr, error) { return nil, errors.New("dns down") }
	_, _, err := d.Dial(context.Background(), []netip.Addr{a1})
	if err == nil || !contains(err.Error(), "refused") {
		t.Fatalf("the connection's own error is returned: %v", err)
	}
	d.DiscoverTimeout = 20 * time.Millisecond
	b2, _ := newBook()
	d.Book = b2
	d.Discover = hangDiscover
	start := time.Now()
	_, _, _ = d.Dial(context.Background(), []netip.Addr{a1})
	if time.Since(start) > time.Second {
		t.Fatal("a discovery that hangs is cut by its timeout")
	}
}

func hangDiscover(ctx context.Context) ([]netip.Addr, error) { <-ctx.Done(); return nil, ctx.Err() }

func TestDialNoAddress(t *testing.T) {
	b, _ := newBook()
	if _, _, err := dialer(b, newFakeNet()).Dial(context.Background(), nil); !errors.Is(err, ErrNoAddress) {
		t.Fatalf("got %v", err)
	}
}

func TestDialSequentialReconnectsKeepUsingTheGoodAddress(t *testing.T) {
	b, _ := newBook()
	f := newFakeNet()
	f.script[a1] = fail("dial tcp: connection refused")
	for i := 0; i < 5; i++ {
		_, addr, err := dialer(b, f).Dial(context.Background(), []netip.Addr{a1, a2})
		if err != nil || addr != a2 {
			t.Fatalf("round %d: %v %v", i, addr, err)
		}
	}
	if f.count(a1) > FailsToQuarantine {
		t.Fatalf("a failing address is dropped after %d tries, was tried %d times", FailsToQuarantine, f.count(a1))
	}
}

func TestDialNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	for i := 0; i < 30; i++ {
		b, _ := newBook()
		f := newFakeNet()
		f.script[a1] = hang
		f.script[a3] = fail("tls: handshake failure")
		d := dialer(b, f)
		if _, _, err := d.Dial(context.Background(), []netip.Addr{a1, a3, a2}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutines leaked: %d -> %d", before, after)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
