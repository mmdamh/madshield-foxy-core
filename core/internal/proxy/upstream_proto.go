package proxy

import (
	"context"
	"errors"
)

// The application protocol a connection to Mozilla's proxy is made for. The
// handshake helpers (upstream_tls.go, upstream_race.go, upstream_edge.go) are
// shared by every TCP transport, so the protocol travels with the context
// instead of through each signature: no value means HTTP/2, which is what
// every connection made before the "h1" transport existed asks for.
const (
	alpnProtoH2    = "h2"
	alpnProtoHTTP1 = "http/1.1"
)

type upstreamProtoKey struct{}

// withUpstreamProto makes connections dialed with ctx offer proto in ALPN
// (and only proto) and require it back.
func withUpstreamProto(ctx context.Context, proto string) context.Context {
	return context.WithValue(ctx, upstreamProtoKey{}, proto)
}

// upstreamProtoOf is the protocol ctx asks for: HTTP/2 unless it says so.
func upstreamProtoOf(ctx context.Context) string {
	if p, ok := ctx.Value(upstreamProtoKey{}).(string); ok && p != "" {
		return p
	}
	return alpnProtoH2
}

// upstreamALPN is the ALPN list a hello for proto carries. HTTP/2 keeps the
// list Firefox sends (h2 first, HTTP/1.1 behind it); HTTP/1.1 offers nothing
// else, so the server cannot pick h2 for a connection that will speak 1.1.
func upstreamALPN(proto string) []string {
	if proto == alpnProtoHTTP1 {
		return []string{alpnProtoHTTP1}
	}
	return []string{alpnProtoH2, alpnProtoHTTP1}
}

// goALPN is the list Go's own hello carries.
func goALPN(proto string) []string {
	if proto == alpnProtoHTTP1 {
		return []string{alpnProtoHTTP1}
	}
	return []string{alpnProtoH2}
}

var errProxyHTTP1Unavailable = errors.New("proxy did not negotiate HTTP/1.1")

// protoUnavailable is the error for a server that did not take proto.
func protoUnavailable(proto string) error {
	if proto == alpnProtoHTTP1 {
		return errProxyHTTP1Unavailable
	}
	return errProxyHTTP2Unavailable
}

// isProtoUnavailable reports whether err says the server does not speak the
// protocol that was asked for: no other shape or address would change it.
func isProtoUnavailable(err error) bool {
	return errors.Is(err, errProxyHTTP2Unavailable) || errors.Is(err, errProxyHTTP1Unavailable)
}

// protoAccepted reports whether the protocol the server picked (empty when
// the server sent no ALPN) is the one asked for. A server that answers an
// HTTP/1.1-only offer with no ALPN at all speaks HTTP/1.1 by default.
func protoAccepted(proto, negotiated string) bool {
	if negotiated == proto {
		return true
	}
	return proto == alpnProtoHTTP1 && negotiated == ""
}

// HTTP1Unavailable reports whether err is a server that answered the offer of
// HTTP/1.1 with another protocol (or none that it could use), for the engine
// to go on with HTTP/2.
func HTTP1Unavailable(err error) bool { return errors.Is(err, errProxyHTTP1Unavailable) }
