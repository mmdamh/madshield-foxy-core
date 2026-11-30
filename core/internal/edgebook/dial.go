package edgebook

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/mmdamh/madshield-foxy-core/core/internal/dialrace"
)

// ErrNoAddress means there was no address to try.
var ErrNoAddress = errors.New("edgebook: no address to try")

// Dialer connects to one of a host's addresses, trying them in the order of
// the book, and records what happened in it.
//
// Run makes a complete connection to the address: TCP, and a TLS handshake
// whose server name and certificate check are those of Host (not of the
// address). It must return nil only after that handshake verified the server;
// Dial then trusts the address (Book.Verified). Run must stop when ctx is done.
//
// Cost: the first address is tried alone. The next starts only when the first
// has failed or has run for Stagger, so a working network makes exactly one
// connection. At most MaxCandidates addresses are tried, a connection that
// loses the race is cancelled and, if it completed anyway, closed by Discard.
type Dialer[T any] struct {
	Book    *Book
	Host    string
	Stagger time.Duration
	Run     func(ctx context.Context, addr netip.Addr) (T, error)
	Discard func(T)
	// Fatal reports an error no other address would escape (the server
	// does not speak the protocol asked for); the race ends with it.
	Fatal func(err error) bool
	// Discover looks for more addresses of Host; nil means never. It is
	// asked only after every known address failed, and only as often as
	// Book.ShouldDiscover allows.
	Discover        func(ctx context.Context) ([]netip.Addr, error)
	DiscoverTimeout time.Duration
	// Log receives one line for a notable event: an alternative address
	// used, a discovery run. Nil: silent.
	Log func(format string, args ...any)
}

func (d Dialer[T]) logf(format string, args ...any) {
	if d.Log != nil {
		d.Log(format, args...)
	}
}

// Dial connects using fresh, the addresses DNS gave for Host. It returns the
// connection, the address it is on, and the error of the last pass when no
// address worked.
func (d Dialer[T]) Dial(ctx context.Context, fresh []netip.Addr) (T, netip.Addr, error) {
	var none T
	tried := map[netip.Addr]bool{}
	first := true
	var primary netip.Addr
	var lastErr error
	for pass := 0; pass < 2; pass++ {
		order := d.Book.Order(d.Host, fresh)
		var next []netip.Addr
		for _, a := range order {
			if !tried[a] {
				next = append(next, a)
			}
		}
		if len(next) > 0 {
			if first {
				primary = next[0]
				first = false
			}
			value, addr, err := d.pass(ctx, next, tried)
			if err == nil {
				if addr != primary {
					d.logf("an alternative address connected host=%s ip=%s first_choice=%s", d.Host, addr, primary)
				}
				return value, addr, nil
			}
			lastErr = err
			if ctx.Err() != nil || (d.Fatal != nil && d.Fatal(err)) {
				return none, netip.Addr{}, err
			}
		} else if pass == 0 {
			lastErr = ErrNoAddress
		}
		if pass == 1 || d.Discover == nil || !d.Book.ShouldDiscover(d.Host) {
			break
		}
		d.Book.NoteDiscover(d.Host)
		timeout := d.DiscoverTimeout
		if timeout <= 0 {
			timeout = 4 * time.Second
		}
		dctx, cancel := context.WithTimeout(ctx, timeout)
		found, err := d.Discover(dctx)
		cancel()
		if err != nil || len(found) == 0 {
			// The main path is never blocked by a discovery that found nothing: the error of the connection is the answer.
			d.logf("looking for more addresses found nothing host=%s", d.Host)
			break
		}
		d.Book.Observe(d.Host, found)
		fresh = found
		d.logf("looked for more addresses after every known one failed host=%s found=%d", d.Host, len(found))
	}
	return none, netip.Addr{}, lastErr
}

// pass races addrs once and records every attempt's outcome.
func (d Dialer[T]) pass(ctx context.Context, addrs []netip.Addr, tried map[netip.Addr]bool) (T, netip.Addr, error) {
	attempts := make([]dialrace.Attempt[T], len(addrs))
	for i, a := range addrs {
		tried[a] = true
		attempts[i] = dialrace.Attempt[T]{
			Name: a.String(),
			Run:  func(ctx context.Context) (T, error) { return d.Run(ctx, a) },
		}
	}
	var reasons []string
	won, err := dialrace.Race(ctx, attempts, dialrace.Options[T]{
		Stagger: d.Stagger,
		Fatal:   d.Fatal,
		Discard: d.Discard,
		Observe: func(o dialrace.Outcome) {
			a := addrs[o.Index]
			switch {
			case o.Err == nil:
				d.Book.Verified(d.Host, a, o.Elapsed)
			case errors.Is(o.Err, context.Canceled):
				// Cancelled by the caller or by a winner: says nothing about the address.
			default:
				why := Classify(o.Err)
				d.Book.Failed(d.Host, a, why)
				reasons = append(reasons, why.String())
			}
		},
	})
	if err != nil {
		var none T
		return none, netip.Addr{}, summarize(d.Host, addrs, reasons, err)
	}
	return won.Value, addrs[won.Index], nil
}

// summarize says, in one error, that no address worked and how each failed;
// the errors of the attempts stay reachable with errors.Is and errors.As.
func summarize(host string, addrs []netip.Addr, reasons []string, err error) error {
	var all *dialrace.AllFailedError
	if !errors.As(err, &all) {
		return err
	}
	counts := map[string]int{}
	for _, r := range reasons {
		counts[r]++
	}
	var parts []string
	for r, n := range counts {
		parts = append(parts, fmt.Sprintf("%s x%d", r, n))
	}
	sort.Strings(parts)
	if len(parts) == 0 {
		parts = append(parts, "no attempt finished")
	}
	return fmt.Errorf("no verified connection to %s on %d address(es) (%s): %w", host, len(addrs), strings.Join(parts, ", "), err)
}
