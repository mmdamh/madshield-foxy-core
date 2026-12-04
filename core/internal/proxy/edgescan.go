package proxy

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"sort"
	"sync"
	"time"

	"github.com/mmdamh/madshield-foxy-core/core/internal/edgebook"
	"github.com/mmdamh/madshield-foxy-core/core/internal/handshake"
	"github.com/mmdamh/madshield-foxy-core/core/internal/hellosplit"
	"github.com/mmdamh/madshield-foxy-core/core/internal/logx"
)

// Which of a proxy's addresses a connection uses decides how fast it is: the
// name resolves to a few addresses, the network treats the path to each of
// them in its own way, and on a congested or filtered network one path can be
// many times slower than another that reaches the same service. The edge book
// (upstream_edge.go) picks among the addresses DNS gives; when the proxy sits
// behind a CDN there are many more addresses that serve it, and DNS shows only
// the few it chose for this resolver.
//
// The edge scan looks for a better one, rarely and cheaply:
//
//   - it runs only for a proxy whose DNS answers are inside the CDN's
//     published ranges (edgeScanRanges), once per network and again no sooner
//     than edgeScanRefresh later, after edgeScanDelay so that the connection
//     the user is waiting for is made first;
//   - it takes a small random sample of addresses of those ranges and makes
//     ONE handshake to each, with the proxy's own name and the full
//     certificate check, a few at a time: an address that does not serve the
//     proxy fails the check and is dropped; nothing else is sent, and no
//     user traffic goes to an address that was not verified;
//   - it hands the fastest few to the edge book as verified, so that the next
//     connection starts with them (a book already prefers the fastest
//     verified address, and remembers them across restarts), and a failure of
//     one later is handled the way the book handles any address.
//
// It costs a few dozen small handshakes per network. It is off unless the
// program is told to scan (EnableUpstreamEdgeScan).

// edgeScanRanges are the address ranges the CDN that fronts Mozilla's proxy
// publishes for its network (IPv4; the IPv6 addresses of a name are what DNS
// gives). A scan only ever connects inside them.
var edgeScanRanges = mustPrefixes(
	"23.235.32.0/20", "43.249.72.0/22", "90.98.0.0/17", "90.98.128.0/18",
	"103.244.50.0/24", "103.245.222.0/23", "103.245.224.0/24", "104.156.80.0/20",
	"140.248.64.0/18", "140.248.128.0/17", "146.75.0.0/17", "151.101.0.0/16",
	"157.52.64.0/18", "167.82.0.0/17", "167.82.128.0/20", "167.82.160.0/20",
	"167.82.224.0/20", "172.111.64.0/18", "185.31.16.0/22", "199.27.72.0/21",
	"199.232.0.0/16",
)

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Starting values, not measured optima. Variables for the tests.
var (
	// edgeScanDelay is how long after a connection a scan waits.
	edgeScanDelay = 8 * time.Second
	// edgeScanSample is how many addresses a scan tries at most.
	edgeScanSample = 24
	// edgeScanWorkers is how many handshakes run at once.
	edgeScanWorkers = 4
	// edgeScanTimeout bounds one handshake.
	edgeScanTimeout = 3 * time.Second
	// edgeScanPace is the pause before a worker starts its next handshake.
	edgeScanPace = 120 * time.Millisecond
	// edgeScanStopAfter ends a scan that has this many answers already.
	edgeScanStopAfter = 6
	// edgeScanKeep is how many of the fastest answers are handed to the book.
	edgeScanKeep = 3
	// edgeScanRefresh and edgeScanRetry are the shortest times before the next
	// scan on the same network, after one that found addresses and after one
	// that did not.
	edgeScanRefresh = 6 * time.Hour
	edgeScanRetry   = 3 * time.Minute
	// A connection moves to a found address at once only when that address
	// answered this much faster than the one in use.
	edgeScanBetterFactor = 2
	edgeScanBetterBy     = 80 * time.Millisecond
)

var errNoShape = errors.New("no handshake shape to probe with")

type quietUpstreamKey struct{}

// withQuietUpstreamLog makes the connections ctx dials log at debug level:
// a scan makes dozens of them that no one needs a line for.
func withQuietUpstreamLog(ctx context.Context) context.Context {
	return context.WithValue(ctx, quietUpstreamKey{}, true)
}

func quietUpstreamLog(ctx context.Context) bool {
	q, _ := ctx.Value(quietUpstreamKey{}).(bool)
	return q
}

// probeFunc makes one verified handshake to addr and reports how long the
// connection took.
type probeFunc func(ctx context.Context, addr netip.Addr) (time.Duration, error)

type edgeScanner struct {
	mu       sync.Mutex
	enabled  bool
	pending  bool // a scan is waiting for its delay, or running
	cancel   context.CancelFunc
	lastDone time.Time
	lastHit  bool
	gen      uint64 // changes with the network: a scan of an older one is dropped
	better   func()
}

var upstreamScan = &edgeScanner{}

// EnableUpstreamEdgeScan turns the scan on or off. Off stops one that runs.
func EnableUpstreamEdgeScan(on bool) {
	s := upstreamScan
	s.mu.Lock()
	s.enabled = on
	cancel := s.cancel
	if !on {
		s.cancel = nil
	}
	s.mu.Unlock()
	if !on && cancel != nil {
		cancel()
	}
}

// SetUpstreamEdgeScanBetter sets what is called, once, when a scan found an
// address that answers much faster than the one in use: the owner of the
// connection can open a new session, which starts with that address.
func SetUpstreamEdgeScanBetter(fn func()) {
	s := upstreamScan
	s.mu.Lock()
	s.better = fn
	s.mu.Unlock()
}

// networkChanged drops a scan of the old network and allows one on the new.
func (s *edgeScanner) networkChanged() {
	s.mu.Lock()
	s.gen++
	s.lastDone, s.lastHit = time.Time{}, false
	cancel := s.cancel
	s.cancel = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// stop ends a scan that is waiting or running (the program is stopping).
func (s *edgeScanner) stop() {
	s.mu.Lock()
	s.gen++
	cancel := s.cancel
	s.cancel = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func inEdgeScanRanges(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range edgeScanRanges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// due reports whether a scan should be started now. Caller holds mu.
func (s *edgeScanner) due(now time.Time) bool {
	if !s.enabled || s.pending {
		return false
	}
	if s.lastDone.IsZero() {
		return true
	}
	wait := edgeScanRetry
	if s.lastHit {
		wait = edgeScanRefresh
	}
	return now.Sub(s.lastDone) >= wait
}

// maybeStart schedules a scan for the proxy name after a connection was made
// for it, when one is due and the proxy is behind the CDN: fresh, the
// addresses DNS gave, say so.
func (s *edgeScanner) maybeStart(proxyURL *url.URL, proxyHost, name string, fresh []netip.Addr, book *edgebook.Book) {
	behindCDN := false
	for _, a := range fresh {
		if inEdgeScanRanges(a) {
			behindCDN = true
			break
		}
	}
	if !behindCDN {
		return
	}
	s.mu.Lock()
	if !s.due(time.Now()) {
		s.mu.Unlock()
		return
	}
	s.pending = true
	gen := s.gen
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.mu.Unlock()

	probe := func(ctx context.Context, addr netip.Addr) (time.Duration, error) {
		return probeEdge(ctx, proxyURL, proxyHost, addr)
	}
	go func() {
		defer cancel()
		select {
		case <-time.After(edgeScanDelay):
		case <-ctx.Done():
			s.finish(gen, false)
			return
		}
		hit, better := scanEdges(ctx, book, name, fresh, probe)
		s.finish(gen, hit)
		if better {
			s.mu.Lock()
			fn := s.better
			current := s.gen == gen
			s.mu.Unlock()
			if fn != nil && current {
				fn()
			}
		}
	}()
}

// finish records the end of a scan, unless the network changed meanwhile.
func (s *edgeScanner) finish(gen uint64, hit bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = false
	if s.gen != gen {
		return
	}
	s.lastDone, s.lastHit = time.Now(), hit
}

// edgeSample picks up to n distinct addresses at random from the ranges,
// leaving out the ones in skip. A range is chosen in proportion to its size.
func edgeSample(ranges []netip.Prefix, n int, skip map[netip.Addr]bool) []netip.Addr {
	var weights []uint64
	var total uint64
	for _, p := range ranges {
		size := uint64(1) << (32 - p.Bits())
		weights = append(weights, size)
		total += size
	}
	if total == 0 || n <= 0 {
		return nil
	}
	out := make([]netip.Addr, 0, n)
	seen := map[netip.Addr]bool{}
	for tries := 0; len(out) < n && tries < n*8; tries++ {
		pick := rand.Uint64N(total)
		var p netip.Prefix
		for i, w := range weights {
			if pick < w {
				p = ranges[i]
				break
			}
			pick -= w
		}
		base := p.Masked().Addr().As4()
		host := uint32(rand.Uint64N(uint64(1) << (32 - p.Bits())))
		v := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
		v |= host
		a := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		if last := a.As4()[3]; last == 0 || last == 255 {
			continue // network and broadcast addresses of a /24
		}
		if seen[a] || skip[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

type edgeAnswer struct {
	addr netip.Addr
	rtt  time.Duration
}

// scanEdges runs one scan and reports whether any address answered, and
// whether the fastest one is much faster than the best address known before.
func scanEdges(ctx context.Context, book *edgebook.Book, name string, fresh []netip.Addr, probe probeFunc) (hit, better bool) {
	var baseline time.Duration
	skip := map[netip.Addr]bool{}
	for _, a := range fresh {
		skip[a.Unmap()] = true
	}
	if order := book.Order(name, fresh); len(order) > 0 {
		baseline = book.RTT(name, order[0])
	}
	sample := edgeSample(edgeScanRanges, edgeScanSample, skip)

	scanCtx, stop := context.WithCancel(ctx)
	defer stop()
	jobs := make(chan netip.Addr)
	var mu sync.Mutex
	var answers []edgeAnswer
	var wg sync.WaitGroup
	for w := 0; w < edgeScanWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for addr := range jobs {
				hctx, cancel := context.WithTimeout(scanCtx, edgeScanTimeout)
				rtt, err := probe(hctx, addr)
				cancel()
				if err == nil {
					mu.Lock()
					answers = append(answers, edgeAnswer{addr, rtt})
					enough := len(answers) >= edgeScanStopAfter
					mu.Unlock()
					if enough {
						stop()
					}
				}
				select {
				case <-time.After(edgeScanPace):
				case <-scanCtx.Done():
				}
			}
		}()
	}
feed:
	for _, a := range sample {
		select {
		case jobs <- a:
		case <-scanCtx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	if ctx.Err() != nil {
		return false, false // stopped from outside: the network changed or the program is ending
	}
	sort.Slice(answers, func(i, j int) bool { return answers[i].rtt < answers[j].rtt })
	if len(answers) == 0 {
		logx.Info("proxy address scan found no faster address host=%s tried=%d", name, len(sample))
		return false, false
	}
	if len(answers) > edgeScanKeep {
		answers = answers[:edgeScanKeep]
	}
	for _, a := range answers {
		book.Verified(name, a.addr, a.rtt)
	}
	best := answers[0]
	better = baseline > 0 && best.rtt*time.Duration(edgeScanBetterFactor) <= baseline && baseline-best.rtt >= edgeScanBetterBy
	logx.Info("proxy address scan finished host=%s tried=%d best_ip=%s best=%s in_use=%s better=%t",
		name, len(sample), best.addr, best.rtt.Round(time.Millisecond), baseline.Round(time.Millisecond), better)
	return true, better
}

// probeEdge makes one connection to addr in the first handshake shape a real
// connection would start with, checks the certificate against the proxy's own
// name, and closes it. Nothing is sent over it.
func probeEdge(ctx context.Context, proxyURL *url.URL, proxyHost string, addr netip.Addr) (time.Duration, error) {
	name := proxyURL.Hostname()
	echMaybe := handshake.ECHEligible(name) && !upstreamECH.Absent(name)
	shapes := handshake.Order(handshake.Shapes(hellosplit.Configured(), echMaybe), rememberedShape())
	if len(shapes) == 0 {
		return 0, errNoShape
	}
	began := time.Now()
	link, err := dialShape(withQuietUpstreamLog(withPinnedAddr(ctx, addr)), shapes[0], proxyHost, name)
	if err != nil {
		return 0, err
	}
	took := time.Since(began)
	link.discard()
	return took, nil
}
