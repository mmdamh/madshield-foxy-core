// Package edgebook remembers, for the proxy's own host names, which of the
// addresses they resolve to actually worked, and in what order to try them.
//
// Trust. An address is trusted only after a TLS handshake made with the
// host's own name as the server name (so the certificate was checked against
// that name) has completed; the caller says so with Verified. A TCP
// connection that opened proves nothing and is never recorded as success. An
// address whose certificate does not verify is quarantined, and nothing in
// this package (or its callers) turns certificate verification off.
//
// Cost. The book is a map in memory with a small file behind it: there is no
// goroutine, no timer and no probing of its own. Addresses come only from the
// DNS answers the program already asks for (Observe), and an extra lookup is
// allowed only while every known address fails, and then rarely
// (ShouldDiscover). Entries expire, so a stale address is never reused.
package edgebook

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Why an address failed.
type Reason uint8

const (
	ReasonTCP      Reason = iota + 1 // the connection did not open
	ReasonTLS                        // the TLS handshake failed (not the certificate)
	ReasonTimeout                    // nothing answered in time
	ReasonCert                       // the certificate did not verify for the host's name
	ReasonProtocol                   // the server did not speak the protocol that was asked for
)

func (r Reason) String() string {
	switch r {
	case ReasonTCP:
		return "tcp"
	case ReasonTLS:
		return "tls"
	case ReasonTimeout:
		return "timeout"
	case ReasonCert:
		return "certificate"
	case ReasonProtocol:
		return "protocol"
	}
	return "unknown"
}

// Limits and times. Starting values, not measured optima.
const (
	MaxHosts          = 24
	MaxAddrsPerHost   = 16
	MaxCandidates     = 4 // what Order returns at most
	FailsToQuarantine = 3
	QuarantineBase    = 5 * time.Minute
	QuarantineMax     = time.Hour
	CertQuarantine    = time.Hour
	CertQuarantineMax = 24 * time.Hour
	VerifiedTTL       = 7 * 24 * time.Hour
	SeenTTL           = 24 * time.Hour
	SaveInterval      = 30 * time.Second
	DiscoverInterval  = 10 * time.Minute
	DiscoverPerHour   = 3
	fileVersion       = 1
	maxFileBytes      = 256 << 10
)

type entry struct {
	Addr       netip.Addr `json:"addr"`
	Seen       time.Time  `json:"seen"`
	Verified   time.Time  `json:"verified,omitempty"`
	Failed     time.Time  `json:"failed,omitempty"`
	Fails      int        `json:"fails,omitempty"`
	Quarantine time.Time  `json:"quarantine,omitempty"`
	Strikes    int        `json:"strikes,omitempty"`
	RTTms      int        `json:"rtt_ms,omitempty"`
}

type hostState struct {
	addrs     map[netip.Addr]*entry
	discovers []time.Time
}

// Book is safe for concurrent use. The zero value is not usable: use New.
type Book struct {
	mu       sync.Mutex
	hosts    map[string]*hostState
	file     string
	dirty    bool
	lastSave time.Time
	now      func() time.Time
}

// New returns an empty book that remembers in memory only.
func New() *Book { return &Book{hosts: map[string]*hostState{}, now: time.Now} }

func normHost(h string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".") }

// host returns the state of h, making it when there is room. Caller holds mu.
func (b *Book) host(h string, create bool) *hostState {
	h = normHost(h)
	if h == "" {
		return nil
	}
	if s, ok := b.hosts[h]; ok {
		return s
	}
	if !create || len(b.hosts) >= MaxHosts {
		return nil
	}
	s := &hostState{addrs: map[netip.Addr]*entry{}}
	b.hosts[h] = s
	return s
}

func usable(a netip.Addr) bool {
	return a.IsValid() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && !a.IsLinkLocalUnicast()
}

// Observe records addresses a DNS answer gave for host. They are candidates,
// not trusted addresses: only Verified makes one trusted.
func (b *Book) Observe(host string, addrs []netip.Addr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	hs := b.host(host, true)
	if hs == nil {
		return
	}
	now := b.now()
	for _, a := range addrs {
		a = a.Unmap()
		if !usable(a) {
			continue
		}
		if e, ok := hs.addrs[a]; ok {
			if now.Sub(e.Seen) > time.Minute {
				e.Seen = now
				b.dirty = true
			}
			continue
		}
		if len(hs.addrs) >= MaxAddrsPerHost && !b.evictOne(hs) {
			continue
		}
		hs.addrs[a] = &entry{Addr: a, Seen: now}
		b.dirty = true
	}
}

// evictOne frees a slot by dropping the oldest address that was never
// verified. A trusted address is never dropped. It reports whether it did.
func (b *Book) evictOne(hs *hostState) bool {
	var worst *entry
	for _, e := range hs.addrs {
		if !e.Verified.IsZero() {
			continue // a trusted address is never evicted for a candidate
		}
		if worst == nil || e.Seen.Before(worst.Seen) {
			worst = e
		}
	}
	if worst == nil {
		return false
	}
	delete(hs.addrs, worst.Addr)
	return true
}

func (e *entry) quarantined(now time.Time) bool { return e.Quarantine.After(now) }

func (e *entry) trusted(now time.Time) bool {
	return !e.Verified.IsZero() && now.Sub(e.Verified) <= VerifiedTTL
}

// Order returns the addresses to try, best first, at most MaxCandidates.
// fresh is what DNS just said; verified addresses remembered from before are
// added after them even when DNS no longer lists them (a name's answers move
// around), as long as they have not expired. Quarantined addresses are
// left out; when every one is quarantined the one whose quarantine ends first
// is returned alone, so that a connection is still tried, slowly.
//
// The order: addresses that completed a verified handshake (fewest failures,
// then fastest), then addresses never tried (IPv4 first), then addresses that
// failed before but are not quarantined (the one that failed longest ago
// first).
func (b *Book) Order(host string, fresh []netip.Addr) []netip.Addr {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	hs := b.host(host, false)
	type cand struct {
		a     netip.Addr
		rank  int
		idx   int
		e     *entry
		fresh bool
	}
	var cands []cand
	seen := map[netip.Addr]bool{}
	add := func(a netip.Addr, isFresh bool, idx int) {
		a = a.Unmap()
		if !usable(a) || seen[a] {
			return
		}
		seen[a] = true
		var e *entry
		if hs != nil {
			e = hs.addrs[a]
		}
		if !isFresh && (e == nil || !e.trusted(now)) {
			return // a remembered address is only worth keeping when it was verified and is not stale
		}
		cands = append(cands, cand{a: a, idx: idx, e: e, fresh: isFresh})
	}
	for i, a := range fresh {
		add(a, true, i)
	}
	if hs != nil {
		var cached []*entry
		for _, e := range hs.addrs {
			cached = append(cached, e)
		}
		sort.Slice(cached, func(i, j int) bool { return cached[i].Addr.Less(cached[j].Addr) })
		for i, e := range cached {
			add(e.Addr, false, len(fresh)+i)
		}
	}
	var live []cand
	var soonest *cand
	for i := range cands {
		c := cands[i]
		if c.e != nil && c.e.quarantined(now) {
			if soonest == nil || c.e.Quarantine.Before(soonest.e.Quarantine) {
				cc := c
				soonest = &cc
			}
			continue
		}
		switch {
		case c.e != nil && c.e.trusted(now) && c.e.Fails == 0:
			c.rank = 0
		case c.e == nil || (c.e.Verified.IsZero() && c.e.Failed.IsZero()):
			c.rank = 1
		default:
			c.rank = 2
		}
		live = append(live, c)
	}
	if len(live) == 0 {
		if soonest != nil {
			return []netip.Addr{soonest.a}
		}
		return nil
	}
	sort.SliceStable(live, func(i, j int) bool {
		x, y := live[i], live[j]
		if x.rank != y.rank {
			return x.rank < y.rank
		}
		switch x.rank {
		case 0:
			if x.e.RTTms != y.e.RTTms && x.e.RTTms > 0 && y.e.RTTms > 0 {
				return x.e.RTTms < y.e.RTTms
			}
			return x.e.Verified.After(y.e.Verified)
		case 1:
			if x.a.Is4() != y.a.Is4() {
				return x.a.Is4()
			}
		case 2:
			return x.e.Failed.Before(y.e.Failed)
		}
		return x.idx < y.idx
	})
	out := make([]netip.Addr, 0, MaxCandidates)
	for _, c := range live {
		if len(out) == MaxCandidates {
			break
		}
		out = append(out, c.a)
	}
	return out
}

// Verified records that a TLS handshake with host's own name as the server
// name completed over addr: the certificate verified. rtt is the time the
// whole connection took; zero when unknown.
func (b *Book) Verified(host string, addr netip.Addr, rtt time.Duration) {
	addr = addr.Unmap()
	b.mu.Lock()
	defer b.mu.Unlock()
	hs := b.host(host, true)
	if hs == nil || !usable(addr) {
		return
	}
	now := b.now()
	e := hs.addrs[addr]
	if e == nil {
		if len(hs.addrs) >= MaxAddrsPerHost && !b.evictOne(hs) {
			return
		}
		e = &entry{Addr: addr}
		hs.addrs[addr] = e
	}
	e.Seen, e.Verified, e.Fails, e.Strikes, e.Quarantine = now, now, 0, 0, time.Time{}
	if ms := int(rtt / time.Millisecond); ms > 0 {
		if e.RTTms == 0 {
			e.RTTms = ms
		} else {
			e.RTTms = (e.RTTms*7 + ms*3) / 10
		}
	}
	b.dirty = true
	b.saveLocked(now)
}

// Failed records that addr failed for host. A certificate that does not
// verify quarantines the address at once; other failures do after
// FailsToQuarantine in a row. Each further quarantine lasts twice as long.
func (b *Book) Failed(host string, addr netip.Addr, why Reason) {
	addr = addr.Unmap()
	b.mu.Lock()
	defer b.mu.Unlock()
	hs := b.host(host, true)
	if hs == nil || !usable(addr) {
		return
	}
	now := b.now()
	e := hs.addrs[addr]
	if e == nil {
		if len(hs.addrs) >= MaxAddrsPerHost && !b.evictOne(hs) {
			return
		}
		e = &entry{Addr: addr, Seen: now}
		hs.addrs[addr] = e
	}
	e.Failed = now
	e.Fails++
	switch {
	case why == ReasonCert:
		e.Strikes++
		e.Quarantine = now.Add(grow(CertQuarantine, e.Strikes, CertQuarantineMax))
		e.Fails = 0
	case e.Fails >= FailsToQuarantine:
		e.Strikes++
		e.Quarantine = now.Add(grow(QuarantineBase, e.Strikes, QuarantineMax))
		e.Fails = 0
	}
	b.dirty = true
	b.saveLocked(now)
}

func grow(base time.Duration, strikes int, max time.Duration) time.Duration {
	d := base
	for i := 1; i < strikes && d < max; i++ {
		d *= 2
	}
	if d > max {
		d = max
	}
	return d
}

// NetworkChanged clears every failure and quarantine: they were about the
// old network. What was verified stays (verification is about the server, not
// the path), and the discovery limiter starts over.
func (b *Book) NetworkChanged() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, hs := range b.hosts {
		hs.discovers = nil
		for _, e := range hs.addrs {
			e.Fails, e.Strikes, e.Quarantine, e.Failed = 0, 0, time.Time{}, time.Time{}
		}
	}
	b.dirty = true
	b.saveLocked(b.now())
}

// ShouldDiscover reports whether looking for more addresses for host is
// allowed now: only while no address of the host is trusted and usable, at
// most DiscoverPerHour times an hour and DiscoverInterval apart. It does not
// count the discovery; NoteDiscover does.
func (b *Book) ShouldDiscover(host string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	hs := b.host(host, false)
	now := b.now()
	if hs == nil {
		return b.host(host, true) != nil // a host not known yet may look once
	}
	for _, e := range hs.addrs {
		if e.trusted(now) && !e.quarantined(now) && e.Fails == 0 {
			return false
		}
	}
	var recent int
	var last time.Time
	for _, t := range hs.discovers {
		if now.Sub(t) < time.Hour {
			recent++
			if t.After(last) {
				last = t
			}
		}
	}
	return recent < DiscoverPerHour && (last.IsZero() || now.Sub(last) >= DiscoverInterval)
}

// NoteDiscover counts a discovery that is about to run.
func (b *Book) NoteDiscover(host string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	hs := b.host(host, true)
	if hs == nil {
		return
	}
	now := b.now()
	kept := hs.discovers[:0]
	for _, t := range hs.discovers {
		if now.Sub(t) < time.Hour {
			kept = append(kept, t)
		}
	}
	hs.discovers = append(kept, now)
}

// Trusted reports whether addr has a verified handshake that has not
// expired (for logs and the status).
func (b *Book) Trusted(host string, addr netip.Addr) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	hs := b.host(host, false)
	if hs == nil {
		return false
	}
	e := hs.addrs[addr.Unmap()]
	return e != nil && e.trusted(b.now())
}

// RTT is the connection time remembered for addr (zero when none was
// measured, or when the address is not trusted).
func (b *Book) RTT(host string, addr netip.Addr) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	hs := b.host(host, false)
	if hs == nil {
		return 0
	}
	e := hs.addrs[addr.Unmap()]
	if e == nil || !e.trusted(b.now()) {
		return 0
	}
	return time.Duration(e.RTTms) * time.Millisecond
}

// Quarantined reports whether addr is quarantined now.
func (b *Book) Quarantined(host string, addr netip.Addr) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	hs := b.host(host, false)
	if hs == nil {
		return false
	}
	e := hs.addrs[addr.Unmap()]
	return e != nil && e.quarantined(b.now())
}

// Prune drops what has expired and returns how many entries were dropped.
func (b *Book) Prune() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pruneLocked(b.now())
}

func (b *Book) pruneLocked(now time.Time) int {
	n := 0
	for h, hs := range b.hosts {
		for a, e := range hs.addrs {
			stale := e.Verified.IsZero() && now.Sub(e.Seen) > SeenTTL && !e.quarantined(now)
			old := !e.Verified.IsZero() && now.Sub(e.Verified) > VerifiedTTL
			if stale || old {
				delete(hs.addrs, a)
				n++
			}
		}
		if len(hs.addrs) == 0 && len(hs.discovers) == 0 {
			delete(b.hosts, h)
		}
	}
	if n > 0 {
		b.dirty = true
	}
	return n
}

// Hosts and Len are for tests and the status.
func (b *Book) Len(host string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if hs := b.host(host, false); hs != nil {
		return len(hs.addrs)
	}
	return 0
}

type fileDoc struct {
	Version int                 `json:"version"`
	Hosts   map[string][]*entry `json:"hosts"`
}

// Load makes file the place the book is kept and reads what it holds. A
// missing file is an empty book; an unreadable or invalid one is an error
// the caller may log, and the book stays empty. What is read is checked:
// addresses must be valid, times are not trusted into the future, counters
// are bounded, and expired entries are dropped.
func (b *Book) Load(file string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.file = file
	f, err := os.Open(file)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	var doc fileDoc
	dec := json.NewDecoder(&limitedReader{r: f, left: maxFileBytes})
	if err := dec.Decode(&doc); err != nil {
		return err
	}
	if doc.Version != fileVersion {
		return errors.New("edgebook: unknown file version")
	}
	now := b.now()
	clamp := func(t time.Time, ceil time.Time) time.Time {
		if t.After(ceil) {
			return ceil
		}
		return t
	}
	loaded := map[string]*hostState{}
	for h, list := range doc.Hosts {
		h = normHost(h)
		if h == "" || len(loaded) >= MaxHosts {
			continue
		}
		hs := &hostState{addrs: map[netip.Addr]*entry{}}
		for _, e := range list {
			if e == nil || len(hs.addrs) >= MaxAddrsPerHost {
				continue
			}
			e.Addr = e.Addr.Unmap()
			if !usable(e.Addr) {
				continue
			}
			e.Seen, e.Verified, e.Failed = clamp(e.Seen, now), clamp(e.Verified, now), clamp(e.Failed, now)
			if e.Fails < 0 || e.Fails > 1000 {
				e.Fails = 0
			}
			if e.Strikes < 0 || e.Strikes > 32 {
				e.Strikes = 0
			}
			if e.RTTms < 0 || e.RTTms > 600000 {
				e.RTTms = 0
			}
			if max := now.Add(CertQuarantineMax); e.Quarantine.After(max) {
				e.Quarantine = max
			}
			hs.addrs[e.Addr] = e
		}
		loaded[h] = hs
	}
	b.hosts = loaded
	b.pruneLocked(now)
	b.dirty = false
	return nil
}

type limitedReader struct {
	r    *os.File
	left int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, errors.New("edgebook: file too large")
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

// Flush writes the book now when it changed (call when the program stops).
func (b *Book) Flush() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.writeLocked(b.now())
}

// saveLocked writes at most once per SaveInterval, and only when something changed.
func (b *Book) saveLocked(now time.Time) {
	if !b.dirty || b.file == "" || now.Sub(b.lastSave) < SaveInterval {
		return
	}
	_ = b.writeLocked(now)
}

func (b *Book) writeLocked(now time.Time) error {
	if !b.dirty || b.file == "" {
		return nil
	}
	b.pruneLocked(now)
	doc := fileDoc{Version: fileVersion, Hosts: map[string][]*entry{}}
	for h, hs := range b.hosts {
		list := make([]*entry, 0, len(hs.addrs))
		for _, e := range hs.addrs {
			list = append(list, e)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Addr.Less(list[j].Addr) })
		doc.Hosts[h] = list
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	b.lastSave = now
	if err := writeAtomic(b.file, data); err != nil {
		return err
	}
	b.dirty = false
	return nil
}

// writeAtomic replaces file with data, whole or not at all.
func writeAtomic(file string, data []byte) error {
	dir := filepath.Dir(file)
	tmp, err := os.CreateTemp(dir, ".edgebook-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(name)
		if werr != nil {
			return werr
		}
		return cerr
	}
	if err := os.Chmod(name, 0o600); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, file); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

// IsCertError reports whether err says a certificate did not verify (wrong
// name, unknown authority, expired, ...), as opposed to a handshake that
// failed for another reason.
func IsCertError(err error) bool {
	if err == nil {
		return false
	}
	var (
		unknown  x509.UnknownAuthorityError
		hostname x509.HostnameError
		invalid  x509.CertificateInvalidError
		verify   *tls.CertificateVerificationError
	)
	if errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) || errors.As(err, &verify) {
		return true
	}
	s := strings.ToLower(err.Error())
	for _, w := range []string{"x509:", "failed to verify certificate", "bad certificate", "unknown certificate authority", "certificate is not valid", "certificate has expired", "0x12a", "0x12e", "0x130"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// Classify maps an error of a connection attempt to a Reason.
func Classify(err error) Reason {
	switch {
	case err == nil:
		return 0
	case IsCertError(err):
		return ReasonCert
	}
	s := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded) || strings.Contains(s, "timeout") || strings.Contains(s, "deadline exceeded"):
		if strings.Contains(s, "handshake") || strings.Contains(s, "tls") {
			return ReasonTLS
		}
		return ReasonTimeout
	case strings.Contains(s, "alpn") || strings.Contains(s, "protocol not negotiated") || strings.Contains(s, "unavailable"):
		return ReasonProtocol
	case strings.Contains(s, "tls") || strings.Contains(s, "handshake") || strings.Contains(s, "remote error") || strings.Contains(s, "alert"):
		return ReasonTLS
	}
	return ReasonTCP
}
