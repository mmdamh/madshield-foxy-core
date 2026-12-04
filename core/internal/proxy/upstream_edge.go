package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"time"

	"github.com/mmdamh/madshield-foxy-core/core/internal/edgebook"
	"github.com/mmdamh/madshield-foxy-core/core/internal/logx"
	"github.com/mmdamh/madshield-foxy-core/core/internal/resolver"
)

// A proxy's name can resolve to several addresses, and one of them can be the
// one a network drops, filters or answers wrongly while the others work.
// upstreamEdges remembers which address completed a verified TLS handshake
// (with the proxy's own name as the server name, so its certificate was
// checked against that name) and which failed, so that a connection starts
// with the one that worked and moves on to another one when it does not. See
// package edgebook for the rules; the connection itself is made by the
// handshake shape race (upstream_race.go) with the address chosen here.
//
// The server name and the certificate check never change with the address:
// the address only decides where the TCP connection goes.

// upstreamEdges is the book of the proxies' addresses.
var upstreamEdges = edgebook.New()

var (
	// upstreamEdgeStagger is how long an address runs alone before the next
	// one starts: on a working network exactly one connection is made. A
	// variable for the tests.
	upstreamEdgeStagger = 3 * time.Second
	// edgeLookupTimeout bounds the lookup that gives the addresses.
	edgeLookupTimeout = 4 * time.Second
)

// SetUpstreamEdgeFile makes file where the proxies' addresses that worked are
// kept across restarts, and starts from what it holds. A file that cannot be
// read is ignored (the book starts empty).
func SetUpstreamEdgeFile(file string) {
	if err := upstreamEdges.Load(file); err != nil {
		logx.Warn("loading the remembered proxy addresses failed path=%s err=%s", file, logx.Err(err))
	}
}

// FlushUpstreamEdges writes the book now (the program is stopping).
func FlushUpstreamEdges() {
	upstreamScan.stop()
	if err := upstreamEdges.Flush(); err != nil {
		logx.Warn("saving the remembered proxy addresses failed err=%s", logx.Err(err))
	}
}

// UpstreamNetworkChanged forgets the failures and quarantines of the old
// network. Addresses that completed a verified handshake stay.
func UpstreamNetworkChanged() {
	upstreamEdges.NetworkChanged()
	upstreamScan.networkChanged()
	logx.Debug("remembered proxy address failures cleared after a network change")
}

type pinnedAddrKey struct{}

// withPinnedAddr makes the connections ctx dials go to addr instead of
// whatever the proxy's name resolves to.
func withPinnedAddr(ctx context.Context, addr netip.Addr) context.Context {
	return context.WithValue(ctx, pinnedAddrKey{}, addr)
}

func pinnedAddr(ctx context.Context) (netip.Addr, bool) {
	a, ok := ctx.Value(pinnedAddrKey{}).(netip.Addr)
	return a, ok && a.IsValid()
}

// edgeTracked reports whether connections to name use the book: a name (not
// an address) that is connected to directly, not through the user's own proxy
// (which resolves names itself).
func edgeTracked(name string) bool {
	if name == "" {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	return !resolver.HasUpstreamProxy()
}

// dialUpstreamTLS connects to proxyHost and completes TLS with proxyURL's
// name, for HTTP/2. It tries the proxy's addresses in the order of the book
// (the one that worked first) and, for each, makes the connection with the
// handshake shape race (dialUpstreamShapes).
func dialUpstreamTLS(ctx context.Context, proxyURL *url.URL, proxyHost string) (net.Conn, *watchedConn, error) {
	name := proxyURL.Hostname()
	if edgeTracked(name) {
		lookupCtx, cancel := context.WithTimeout(ctx, edgeLookupTimeout)
		addrs, err := resolver.LookupNetIP(lookupCtx, name)
		cancel()
		if err == nil && len(addrs) > 0 {
			upstreamEdges.Observe(name, addrs)
			upstreamScan.maybeStart(proxyURL, proxyHost, name, addrs, upstreamEdges)
			conn, raw, err := dialUpstreamEdges(ctx, proxyURL, proxyHost, name, addrs)
			if !errors.Is(err, edgebook.ErrNoAddress) {
				return conn, raw, err
			}
			// None of the addresses can be a proxy's (loopback, say): connect as before.
		}
		// No addresses: the connection below reports why.
	}
	return dialUpstreamShapes(ctx, proxyURL, proxyHost)
}

func dialUpstreamEdges(ctx context.Context, proxyURL *url.URL, proxyHost, name string, addrs []netip.Addr) (net.Conn, *watchedConn, error) {
	d := edgebook.Dialer[upstreamLink]{
		Book:    upstreamEdges,
		Host:    name,
		Stagger: upstreamEdgeStagger,
		Run: func(ctx context.Context, addr netip.Addr) (upstreamLink, error) {
			conn, raw, err := dialUpstreamShapes(withPinnedAddr(ctx, addr), proxyURL, proxyHost)
			if err != nil {
				return upstreamLink{}, err
			}
			return upstreamLink{conn: conn, raw: raw}, nil
		},
		Discard: upstreamLink.discard,
		// A proxy that does not speak the protocol asked for does not on its other addresses either.
		Fatal: isProtoUnavailable,
		Discover: func(ctx context.Context) ([]netip.Addr, error) {
			return resolver.LookupFresh(ctx, name)
		},
		Log: func(format string, args ...any) { logx.Info(format, args...) },
	}
	link, _, err := d.Dial(ctx, addrs)
	if err != nil {
		return nil, nil, err
	}
	return link.conn, link.raw, nil
}
