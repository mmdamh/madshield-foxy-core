package edgebook

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newBook() (*Book, *clock) {
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	b := New()
	b.now = c.now
	return b, c
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

const host = "proxy.example.net"

func TestPrimaryWorksStaysFirst(t *testing.T) {
	b, _ := newBook()
	a, c := ip("203.0.113.1"), ip("203.0.113.2")
	b.Observe(host, []netip.Addr{a, c})
	b.Verified(host, a, 80*time.Millisecond)
	got := b.Order(host, []netip.Addr{c, a})
	if got[0] != a {
		t.Fatalf("the verified address must come first, got %v", got)
	}
}

func TestTCPOnlyNeverTrusted(t *testing.T) {
	b, _ := newBook()
	a := ip("203.0.113.1")
	b.Observe(host, []netip.Addr{a})
	// A TCP connect that succeeded is not recorded at all: only Verified trusts an address.
	if b.Trusted(host, a) {
		t.Fatal("an observed address must not be trusted")
	}
	b.Failed(host, a, ReasonTLS) // TCP ok, TLS failed
	if b.Trusted(host, a) {
		t.Fatal("a failed handshake must not trust the address")
	}
}

func TestPrimaryDownAlternateWorks(t *testing.T) {
	b, _ := newBook()
	p, alt := ip("203.0.113.1"), ip("203.0.113.2")
	b.Observe(host, []netip.Addr{p, alt})
	b.Verified(host, p, 50*time.Millisecond)
	for i := 0; i < FailsToQuarantine; i++ {
		b.Failed(host, p, ReasonTCP)
	}
	got := b.Order(host, []netip.Addr{p, alt})
	if len(got) != 1 || got[0] != alt {
		t.Fatalf("the primary is quarantined, the alternate is next: %v", got)
	}
	b.Verified(host, alt, 90*time.Millisecond)
	if !b.Trusted(host, alt) {
		t.Fatal("the alternate is trusted after a verified handshake")
	}
}

func TestAllInvalidStillReturnsOneSlowly(t *testing.T) {
	b, _ := newBook()
	x, y := ip("203.0.113.1"), ip("203.0.113.2")
	b.Observe(host, []netip.Addr{x, y})
	b.Failed(host, x, ReasonCert)
	b.Failed(host, y, ReasonCert)
	got := b.Order(host, []netip.Addr{x, y})
	if len(got) != 1 {
		t.Fatalf("with every address quarantined exactly one is offered (verification will still refuse it): %v", got)
	}
}

func TestCertFailureQuarantinesAtOnceAndEscalates(t *testing.T) {
	b, c := newBook()
	a := ip("203.0.113.9")
	b.Observe(host, []netip.Addr{a})
	b.Failed(host, a, ReasonCert)
	if !b.Quarantined(host, a) {
		t.Fatal("a certificate failure quarantines at once")
	}
	c.advance(CertQuarantine + time.Second)
	if b.Quarantined(host, a) {
		t.Fatal("the quarantine ends")
	}
	b.Failed(host, a, ReasonCert)
	c.advance(CertQuarantine + time.Second)
	if !b.Quarantined(host, a) {
		t.Fatal("the second quarantine is longer")
	}
}

func TestRepeatedFailuresQuarantineAndExpire(t *testing.T) {
	b, c := newBook()
	a := ip("203.0.113.5")
	b.Observe(host, []netip.Addr{a})
	b.Failed(host, a, ReasonTimeout)
	b.Failed(host, a, ReasonTimeout)
	if b.Quarantined(host, a) {
		t.Fatal("two failures are not yet a quarantine")
	}
	b.Failed(host, a, ReasonTimeout)
	if !b.Quarantined(host, a) {
		t.Fatal("three in a row are")
	}
	c.advance(QuarantineBase + time.Second)
	if b.Quarantined(host, a) {
		t.Fatal("quarantine expires")
	}
}

func TestSuccessClearsFailures(t *testing.T) {
	b, _ := newBook()
	a := ip("203.0.113.5")
	b.Observe(host, []netip.Addr{a})
	b.Failed(host, a, ReasonTCP)
	b.Failed(host, a, ReasonTCP)
	b.Verified(host, a, time.Second)
	b.Failed(host, a, ReasonTCP)
	b.Failed(host, a, ReasonTCP)
	if b.Quarantined(host, a) {
		t.Fatal("a success starts the count over")
	}
}

func TestOrderPrefersVerifiedThenUnknownIPv4ThenFailed(t *testing.T) {
	b, c := newBook()
	v, u4, u6, f := ip("203.0.113.1"), ip("203.0.113.2"), ip("2001:db8::1"), ip("203.0.113.3")
	b.Observe(host, []netip.Addr{u6, f, u4, v})
	b.Verified(host, v, 100*time.Millisecond)
	b.Failed(host, f, ReasonTLS)
	c.advance(time.Minute)
	got := b.Order(host, []netip.Addr{u6, f, u4, v})
	want := []netip.Addr{v, u4, u6, f}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order %v, want %v", got, want)
		}
	}
}

func TestOrderBoundedAndDeduped(t *testing.T) {
	b, _ := newBook()
	var fresh []netip.Addr
	for i := 1; i <= 12; i++ {
		fresh = append(fresh, ip(fmt.Sprintf("203.0.113.%d", i)))
	}
	fresh = append(fresh, fresh[0], fresh[1])
	b.Observe(host, fresh)
	got := b.Order(host, fresh)
	if len(got) != MaxCandidates {
		t.Fatalf("at most %d candidates, got %d", MaxCandidates, len(got))
	}
	seen := map[netip.Addr]bool{}
	for _, a := range got {
		if seen[a] {
			t.Fatal("duplicate candidate")
		}
		seen[a] = true
	}
}

func TestUnusableAddressesIgnored(t *testing.T) {
	b, _ := newBook()
	bad := []netip.Addr{ip("0.0.0.0"), ip("127.0.0.1"), ip("224.0.0.1"), ip("169.254.1.1"), {}}
	b.Observe(host, bad)
	if b.Len(host) != 0 {
		t.Fatal("unspecified, loopback, multicast and link-local addresses are never candidates")
	}
	if len(b.Order(host, bad)) != 0 {
		t.Fatal("nor are they ordered")
	}
}

func TestRememberedVerifiedAddressSurvivesDNSChange(t *testing.T) {
	b, _ := newBook()
	old, now := ip("203.0.113.1"), ip("203.0.113.50")
	b.Observe(host, []netip.Addr{old})
	b.Verified(host, old, 60*time.Millisecond)
	got := b.Order(host, []netip.Addr{now})
	if len(got) != 2 || got[0] != old {
		t.Fatalf("the verified address is kept even when DNS moved on, and tried first: %v", got)
	}
}

func TestExpiredDataNotReused(t *testing.T) {
	b, c := newBook()
	old := ip("203.0.113.1")
	b.Observe(host, []netip.Addr{old})
	b.Verified(host, old, time.Second)
	c.advance(VerifiedTTL + time.Hour)
	if got := b.Order(host, nil); len(got) != 0 {
		t.Fatalf("an expired verified address must not be reused: %v", got)
	}
	if b.Trusted(host, old) {
		t.Fatal("expired trust")
	}
	b.Prune()
	if b.Len(host) != 0 {
		t.Fatal("prune drops expired entries")
	}
	u := ip("203.0.113.2")
	b.Observe(host, []netip.Addr{u})
	c.advance(SeenTTL + time.Hour)
	b.Prune()
	if b.Len(host) != 0 {
		t.Fatal("an unverified address that DNS stopped giving expires")
	}
}

func TestNetworkChangeResetsFailureStateKeepsTrust(t *testing.T) {
	b, _ := newBook()
	a, c := ip("203.0.113.1"), ip("203.0.113.2")
	b.Observe(host, []netip.Addr{a, c})
	b.Verified(host, a, time.Second)
	for i := 0; i < FailsToQuarantine; i++ {
		b.Failed(host, a, ReasonTCP)
	}
	b.Failed(host, c, ReasonCert)
	b.NetworkChanged()
	if b.Quarantined(host, a) || b.Quarantined(host, c) {
		t.Fatal("quarantines are about the old network")
	}
	if !b.Trusted(host, a) {
		t.Fatal("what was verified stays valid")
	}
}

func TestDiscoveryIsRareAndOnlyWhenNeeded(t *testing.T) {
	b, c := newBook()
	a := ip("203.0.113.1")
	b.Observe(host, []netip.Addr{a})
	b.Verified(host, a, time.Second)
	if b.ShouldDiscover(host) {
		t.Fatal("no discovery while a trusted address works")
	}
	b.Failed(host, a, ReasonCert) // quarantined for an hour: nothing usable is left
	if !b.ShouldDiscover(host) {
		t.Fatal("discovery is allowed once no address is usable")
	}
	b.NoteDiscover(host)
	if b.ShouldDiscover(host) {
		t.Fatal("not again right away")
	}
	c.advance(DiscoverInterval + time.Second)
	if !b.ShouldDiscover(host) {
		t.Fatal("allowed after the interval")
	}
	b.NoteDiscover(host)
	c.advance(DiscoverInterval + time.Second)
	b.NoteDiscover(host)
	c.advance(DiscoverInterval + time.Second)
	if b.ShouldDiscover(host) {
		t.Fatal("at most DiscoverPerHour an hour")
	}
	c.advance(time.Hour)
	b.Failed(host, a, ReasonCert)
	if !b.ShouldDiscover(host) {
		t.Fatal("the hourly limit passes")
	}
}

func TestBoundsOnHostsAndAddresses(t *testing.T) {
	b, _ := newBook()
	for i := 0; i < 50; i++ {
		b.Observe(fmt.Sprintf("h%d.example", i), []netip.Addr{ip("203.0.113.1")})
	}
	n := 0
	for i := 0; i < 50; i++ {
		if b.Len(fmt.Sprintf("h%d.example", i)) > 0 {
			n++
		}
	}
	if n != MaxHosts {
		t.Fatalf("hosts are bounded: %d", n)
	}
	var many []netip.Addr
	for i := 1; i <= 100; i++ {
		many = append(many, ip(fmt.Sprintf("198.51.100.%d", i)))
	}
	b.Observe("h0.example", many)
	if b.Len("h0.example") > MaxAddrsPerHost {
		t.Fatalf("addresses per host are bounded: %d", b.Len("h0.example"))
	}
	// A trusted address is never evicted by candidates.
	b2, _ := newBook()
	t0 := ip("203.0.113.200")
	b2.Observe(host, []netip.Addr{t0})
	b2.Verified(host, t0, time.Second)
	b2.Observe(host, many)
	if !b2.Trusted(host, t0) {
		t.Fatal("a trusted address survives a flood of candidates")
	}
}

func TestPersistenceRoundTripAndPermissions(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "edges.json")
	b, c := newBook()
	if err := b.Load(file); err != nil {
		t.Fatal(err)
	}
	a := ip("203.0.113.1")
	b.Observe(host, []netip.Addr{a})
	b.Verified(host, a, 70*time.Millisecond)
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(file)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("file mode: %v %v", st, err)
	}
	data, _ := os.ReadFile(file)
	for _, secret := range []string{"token", "password", "cookie", "auth"} {
		if strings.Contains(strings.ToLower(string(data)), secret) {
			t.Fatalf("the file must hold addresses and times only, found %q", secret)
		}
	}
	b2, _ := newBook()
	b2.now = c.now
	if err := b2.Load(file); err != nil {
		t.Fatal(err)
	}
	if !b2.Trusted(host, a) {
		t.Fatal("a verified address survives a restart")
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".edgebook-*"))
	if len(left) != 0 {
		t.Fatalf("no temp file is left behind: %v", left)
	}
}

func TestCorruptOrHostileFilesDoNotCrash(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"empty":     "",
		"garbage":   "\x00\x01 not json",
		"truncated": `{"version":1,"hosts":{"a.example":[{"addr":"203.0.1`,
		"badver":    `{"version":99,"hosts":{}}`,
		"badaddr":   `{"version":1,"hosts":{"a.example":[{"addr":"nope"}]}}`,
		"future":    `{"version":1,"hosts":{"a.example":[{"addr":"203.0.113.1","seen":"2999-01-01T00:00:00Z","verified":"2999-01-01T00:00:00Z","fails":-5,"strikes":9999,"quarantine":"2999-01-01T00:00:00Z"}]}}`,
		"huge":      strings.Repeat("a", maxFileBytes+10),
	} {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		b, _ := newBook()
		_ = b.Load(file) // may report an error; must not panic
		_ = b.Order("a.example", []netip.Addr{ip("203.0.113.1")})
	}
	// The "future" file loads, but its times and counters are clamped.
	b, c := newBook()
	if err := b.Load(filepath.Join(dir, "future")); err != nil {
		t.Fatal(err)
	}
	if b.Quarantined("a.example", ip("203.0.113.1")) && b.hosts["a.example"].addrs[ip("203.0.113.1")].Quarantine.After(c.now().Add(CertQuarantineMax)) {
		t.Fatal("a quarantine far in the future is clamped")
	}
	// A corrupt file leaves an empty, working book.
	b3, _ := newBook()
	if err := b3.Load(filepath.Join(dir, "garbage")); err == nil {
		t.Fatal("garbage is reported")
	}
	b3.Observe(host, []netip.Addr{ip("203.0.113.1")})
	if b3.Len(host) != 1 {
		t.Fatal("the book works after a bad file")
	}
}

func TestSaveIsThrottled(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "edges.json")
	b, c := newBook()
	_ = b.Load(file)
	a := ip("203.0.113.1")
	b.Observe(host, []netip.Addr{a})
	b.Verified(host, a, time.Second) // first save
	for i := 0; i < 2; i++ {
		b.Failed(host, a, ReasonTCP)
		c.advance(time.Second)
	}
	data, _ := os.ReadFile(file)
	if strings.Contains(string(data), `"fails"`) {
		t.Fatal("a change inside the save interval must not be written yet")
	}
	c.advance(SaveInterval)
	b.Failed(host, a, ReasonTCP)
	data, _ = os.ReadFile(file)
	if b.dirty || !strings.Contains(string(data), `"strikes"`) {
		t.Fatalf("a change after the interval is written: %s", data)
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		err  error
		want Reason
	}{
		{x509.UnknownAuthorityError{}, ReasonCert},
		{x509.HostnameError{Host: "a"}, ReasonCert},
		{&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, ReasonCert},
		{fmt.Errorf("wrap: %w", x509.CertificateInvalidError{Reason: x509.Expired}), ReasonCert},
		{errors.New("tls: failed to verify certificate: x509: something"), ReasonCert},
		{errors.New("CRYPTO_ERROR 0x12a: bad certificate"), ReasonCert},
		{errors.New("tls: handshake failure"), ReasonTLS},
		{errors.New("remote error: tls: internal error"), ReasonTLS},
		{errors.New("TLS handshake timeout"), ReasonTLS},
		{context.DeadlineExceeded, ReasonTimeout},
		{&net.OpError{Op: "dial", Err: errors.New("i/o timeout")}, ReasonTimeout},
		{errors.New("dial tcp 1.2.3.4:443: connect: connection refused"), ReasonTCP},
		{errors.New("proxy did not negotiate h2: protocol not negotiated"), ReasonProtocol},
	}
	for _, c := range cases {
		if got := Classify(c.err); got != c.want {
			t.Errorf("Classify(%v) = %v, want %v", c.err, got, c.want)
		}
	}
	if Classify(nil) != 0 || IsCertError(nil) {
		t.Fatal("nil is nothing")
	}
}

func TestConcurrentUseIsSafe(t *testing.T) {
	b := New()
	done := make(chan struct{})
	for g := 0; g < 8; g++ {
		go func(g int) {
			defer func() { done <- struct{}{} }()
			for i := 0; i < 500; i++ {
				a := ip(fmt.Sprintf("203.0.113.%d", (i+g)%40+1))
				b.Observe(host, []netip.Addr{a})
				b.Order(host, []netip.Addr{a})
				if i%3 == 0 {
					b.Verified(host, a, time.Millisecond)
				} else {
					b.Failed(host, a, ReasonTCP)
				}
				if i%97 == 0 {
					b.NetworkChanged()
				}
				b.ShouldDiscover(host)
			}
		}(g)
	}
	for g := 0; g < 8; g++ {
		<-done
	}
	if b.Len(host) > MaxAddrsPerHost {
		t.Fatal("bound violated under concurrency")
	}
}

func TestRTTIsRememberedForTrustedAddressesOnly(t *testing.T) {
	b, c := newBook()
	a := ip("203.0.113.1")
	if got := b.RTT(host, a); got != 0 {
		t.Fatalf("RTT of an unknown address = %v, want 0", got)
	}
	b.Verified(host, a, 120*time.Millisecond)
	if got := b.RTT(host, a); got != 120*time.Millisecond {
		t.Fatalf("RTT = %v, want 120ms", got)
	}
	c.advance(VerifiedTTL + time.Hour)
	if got := b.RTT(host, a); got != 0 {
		t.Fatalf("RTT of an expired address = %v, want 0", got)
	}
}
