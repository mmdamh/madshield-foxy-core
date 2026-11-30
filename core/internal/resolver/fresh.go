package resolver

import (
	"context"
	"errors"
	"net/netip"
	"strings"
)

// MadShield: more addresses for a name, for the edge book (internal/edgebook).

// HasUpstreamProxy reports whether connections go through the user's own
// SOCKS5 proxy (network.upstream_proxy). That proxy resolves names itself, so
// an address chosen here would not be the one connected to.
func HasUpstreamProxy() bool { return upstream.Load() != nil }

// LookupFresh resolves host again, ignoring the cache, and asks a second,
// independent source: when DoH/DoT/DNS servers are configured the system
// resolver is asked as well (and the other way round it is the only source).
// The answers are merged, deduplicated, IPv4 first. It is for the rare case
// where every known address of a proxy name has failed, and honours HostGuard
// like every lookup, so only names the program is allowed to reach are asked.
func LookupFresh(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []netip.Addr{addr}, nil
	}
	if err := guardHost(host); err != nil {
		return nil, err
	}
	var all []netip.Addr
	var firstErr error
	if r := Current(); !r.System() {
		result, ttl, err := r.race(ctx, host)
		if err == nil {
			r.remember(host, result, clampTTL(ttl))
			all = append(all, result.Addrs...)
		} else {
			firstErr = err
		}
	}
	if result, err := systemLookup(ctx, host); err == nil {
		all = append(all, result.Addrs...)
	} else if firstErr == nil {
		firstErr = err
	}
	seen := map[netip.Addr]bool{}
	unique := all[:0:0]
	for _, a := range all {
		a = a.Unmap()
		if !seen[a] {
			seen[a] = true
			unique = append(unique, a)
		}
	}
	if len(unique) == 0 {
		if firstErr == nil {
			firstErr = errors.New("no addresses for " + host)
		}
		return nil, firstErr
	}
	return orderAddrs(unique), nil
}
