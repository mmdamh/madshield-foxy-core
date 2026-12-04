package proxy

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mmdamh/madshield-foxy-core/core/internal/edgebook"
)

const scanHost = "p.example.net"

// fastScan makes the scan's pauses short for a test.
func fastScan(t *testing.T) {
	t.Helper()
	oldPace, oldDelay, oldTimeout := edgeScanPace, edgeScanDelay, edgeScanTimeout
	edgeScanPace, edgeScanDelay, edgeScanTimeout = time.Millisecond, time.Millisecond, time.Second
	t.Cleanup(func() { edgeScanPace, edgeScanDelay, edgeScanTimeout = oldPace, oldDelay, oldTimeout })
}

func TestEdgeSampleStaysInRangesAndIsDistinct(t *testing.T) {
	skip := map[netip.Addr]bool{netip.MustParseAddr("151.101.1.1"): true}
	got := edgeSample(edgeScanRanges, 40, skip)
	if len(got) != 40 {
		t.Fatalf("sample size = %d, want 40", len(got))
	}
	seen := map[netip.Addr]bool{}
	for _, a := range got {
		if !inEdgeScanRanges(a) {
			t.Errorf("%s is outside the ranges", a)
		}
		if seen[a] {
			t.Errorf("%s twice", a)
		}
		seen[a] = true
		if last := a.As4()[3]; last == 0 || last == 255 {
			t.Errorf("%s is a network or broadcast address", a)
		}
		if skip[a] {
			t.Errorf("%s was to be skipped", a)
		}
	}
	if edgeSample(edgeScanRanges, 0, nil) != nil {
		t.Error("a sample of none must be empty")
	}
}

func TestInEdgeScanRanges(t *testing.T) {
	for _, in := range []string{"151.101.65.1", "199.232.10.2", "146.75.3.3", "::ffff:151.101.1.1"} {
		if !inEdgeScanRanges(netip.MustParseAddr(in)) {
			t.Errorf("%s should be inside", in)
		}
	}
	for _, out := range []string{"8.8.8.8", "2a04:4e42::1", "151.102.0.1", "10.0.0.1"} {
		if inEdgeScanRanges(netip.MustParseAddr(out)) {
			t.Errorf("%s should be outside", out)
		}
	}
}

// scriptedProbe answers by address: rtt for the ones in answers, an error otherwise.
func scriptedProbe(answers map[netip.Addr]time.Duration) (probeFunc, *int) {
	var mu sync.Mutex
	calls := 0
	return func(ctx context.Context, addr netip.Addr) (time.Duration, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if rtt, ok := answers[addr]; ok {
			return rtt, nil
		}
		return 0, errors.New("no")
	}, &calls
}

// answerEveryOther makes every probe succeed, with an rtt that grows with a counter.
func countingProbe(base time.Duration) probeFunc {
	var mu sync.Mutex
	n := 0
	return func(ctx context.Context, addr netip.Addr) (time.Duration, error) {
		mu.Lock()
		n++
		d := base + time.Duration(n)*time.Millisecond
		mu.Unlock()
		return d, nil
	}
}

func TestScanKeepsTheFastestAndReportsAMuchBetterOne(t *testing.T) {
	fastScan(t)
	oldN, oldStop := edgeScanSample, edgeScanStopAfter
	edgeScanSample, edgeScanStopAfter = 12, 1000
	t.Cleanup(func() { edgeScanSample, edgeScanStopAfter = oldN, oldStop })

	book := edgebook.New()
	inUse := netip.MustParseAddr("151.101.0.5")
	book.Observe(scanHost, []netip.Addr{inUse})
	book.Verified(scanHost, inUse, 400*time.Millisecond)

	// Every probe answers; the first ones are the fastest, from 11 ms up.
	hit, better := scanEdges(t.Context(), book, scanHost, []netip.Addr{inUse}, countingProbe(10*time.Millisecond))
	if !hit || !better {
		t.Fatalf("hit=%t better=%t, want both: 11 ms against 400 ms", hit, better)
	}
	order := book.Order(scanHost, []netip.Addr{inUse})
	if len(order) == 0 || order[0] == inUse {
		t.Fatalf("order = %v: a much faster verified address must come first", order)
	}
	if got := book.RTT(scanHost, order[0]); got > 14*time.Millisecond {
		t.Errorf("first address rtt = %v, want one of the fastest", got)
	}
	// Only the fastest few were handed over (plus the one in use).
	if n := book.Len(scanHost); n != edgeScanKeep+1 {
		t.Errorf("book holds %d addresses, want %d", n, edgeScanKeep+1)
	}
}

func TestScanNotMuchBetterDoesNotAskForAReconnect(t *testing.T) {
	fastScan(t)
	oldN := edgeScanSample
	edgeScanSample = 6
	t.Cleanup(func() { edgeScanSample = oldN })

	book := edgebook.New()
	inUse := netip.MustParseAddr("151.101.0.5")
	book.Verified(scanHost, inUse, 120*time.Millisecond)
	hit, better := scanEdges(t.Context(), book, scanHost, []netip.Addr{inUse}, countingProbe(90*time.Millisecond))
	if !hit {
		t.Fatal("the probes answered")
	}
	if better {
		t.Error("91 ms against 120 ms is not worth reopening a session")
	}
}

func TestScanWithNoAnswerDoesNotTouchTheBook(t *testing.T) {
	fastScan(t)
	oldN := edgeScanSample
	edgeScanSample = 8
	t.Cleanup(func() { edgeScanSample = oldN })

	book := edgebook.New()
	probe, calls := scriptedProbe(nil)
	hit, better := scanEdges(t.Context(), book, scanHost, nil, probe)
	if hit || better {
		t.Errorf("hit=%t better=%t with no answer", hit, better)
	}
	if *calls != 8 {
		t.Errorf("%d probes, want one per sampled address (8)", *calls)
	}
	if book.Len(scanHost) != 0 {
		t.Error("addresses that did not answer must not be recorded, as failures or otherwise")
	}
}

func TestScanStopsEarlyWhenEnoughAnswered(t *testing.T) {
	fastScan(t)
	oldN, oldStop, oldW := edgeScanSample, edgeScanStopAfter, edgeScanWorkers
	edgeScanSample, edgeScanStopAfter, edgeScanWorkers = 24, 3, 1
	t.Cleanup(func() { edgeScanSample, edgeScanStopAfter, edgeScanWorkers = oldN, oldStop, oldW })

	probe, calls := scriptedProbe(nil)
	counting := func(ctx context.Context, addr netip.Addr) (time.Duration, error) {
		_, _ = probe(ctx, addr)
		return 20 * time.Millisecond, nil
	}
	hit, _ := scanEdges(t.Context(), edgebook.New(), scanHost, nil, counting)
	if !hit {
		t.Fatal("hit = false")
	}
	if *calls > 4 {
		t.Errorf("%d probes after 3 answers were enough", *calls)
	}
}

func TestScanStoppedFromOutsideReportsNothing(t *testing.T) {
	fastScan(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	book := edgebook.New()
	hit, better := scanEdges(ctx, book, scanHost, nil, countingProbe(time.Millisecond))
	if hit || better || book.Len(scanHost) != 0 {
		t.Errorf("a cancelled scan changed something: hit=%t better=%t len=%d", hit, better, book.Len(scanHost))
	}
}

func TestScannerDueRules(t *testing.T) {
	s := &edgeScanner{}
	now := time.Now()
	if s.due(now) {
		t.Error("a disabled scanner is never due")
	}
	s.enabled = true
	if !s.due(now) {
		t.Error("never ran: due")
	}
	s.pending = true
	if s.due(now) {
		t.Error("one is already waiting or running")
	}
	s.pending = false
	s.lastDone, s.lastHit = now, true
	if s.due(now.Add(edgeScanRefresh - time.Minute)) {
		t.Error("too soon after a scan that found addresses")
	}
	if !s.due(now.Add(edgeScanRefresh)) {
		t.Error("due after the refresh time")
	}
	s.lastHit = false
	if s.due(now.Add(edgeScanRetry - time.Second)) {
		t.Error("too soon after a scan that found nothing")
	}
	if !s.due(now.Add(edgeScanRetry)) {
		t.Error("due after the retry time")
	}
}

func TestNetworkChangeAllowsANewScanAndDropsTheOld(t *testing.T) {
	s := &edgeScanner{enabled: true, lastDone: time.Now(), lastHit: true}
	cancelled := false
	s.cancel = func() { cancelled = true }
	gen := s.gen
	s.networkChanged()
	if !cancelled {
		t.Error("a running scan of the old network must be cancelled")
	}
	if s.gen == gen {
		t.Error("the generation must change")
	}
	if !s.due(time.Now()) {
		t.Error("a new network is due a scan at once")
	}
	// The scan of the old network ends later: it must not mark the new one as done.
	s.pending = true
	s.finish(gen, true)
	if !s.lastDone.IsZero() {
		t.Error("an old scan's end was recorded for the new network")
	}
	if s.pending {
		t.Error("pending must clear when a scan ends")
	}
}

func TestNoScanForAProxyOutsideTheCDN(t *testing.T) {
	s := &edgeScanner{enabled: true}
	s.maybeStart(nil, "p.example.net:443", scanHost, []netip.Addr{netip.MustParseAddr("203.0.113.9")}, edgebook.New())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending || s.cancel != nil {
		t.Error("a scan was scheduled for a proxy that is not behind the CDN")
	}
}

func TestQuietUpstreamLogFlag(t *testing.T) {
	if quietUpstreamLog(t.Context()) {
		t.Error("quiet by default")
	}
	if !quietUpstreamLog(withQuietUpstreamLog(t.Context())) {
		t.Error("the flag was lost")
	}
}
