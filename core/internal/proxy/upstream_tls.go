package proxy

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"

	utls "github.com/refraction-networking/utls"
	"github.com/refraction-networking/utls/dicttls"
)

var (
	// upstreamTLSSessions and upstreamFirefoxSessions let a new connection to a
	// server resume TLS, which saves the time of a whole handshake when the
	// network cuts connections and the program reconnects.
	upstreamTLSSessions     = tls.NewLRUClientSessionCache(32)
	upstreamFirefoxSessions = utls.NewLRUClientSessionCache(32)
	// The HTTP/1.1 transport has caches of its own: a ticket from a
	// connection that offered h2 must not be offered to a server for one that
	// asks for 1.1 only, and the reverse.
	upstreamTLSSessionsH1     = tls.NewLRUClientSessionCache(32)
	upstreamFirefoxSessionsH1 = utls.NewLRUClientSessionCache(32)

	// upstreamGoTLS is set while the handshake shape that last connected
	// sends Go's hello, not Firefox's (the connection race, in
	// upstream_race.go, remembers the shape). A network or server that takes
	// only Go's gets it first on each new connection. Clearing it forgets a
	// remembered shape with Go's hello.
	upstreamGoTLS atomic.Bool
)

// firefoxHello is the ClientHello of desktop Firefox 158, in its order, which
// Firefox keeps from one connection to the next. A spec is good for one
// connection.
func firefoxHello() *utls.ClientHelloSpec {
	return firefoxHelloFor(upstreamALPN(alpnProtoH2))
}

// firefoxHelloFor is firefoxHello with alpn in the ALPN extension.
func firefoxHelloFor(alpn []string) *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12,
		TLSVersMax: utls.VersionTLS13,
		CipherSuites: []uint16{
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []uint8{0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.X25519MLKEM768, utls.X25519, utls.CurveP256, utls.CurveP384, utls.CurveP521,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []uint8{0}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: alpn},
			&utls.StatusRequestExtension{},
			&utls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP384AndSHA384, utls.ECDSAWithP521AndSHA512, utls.ECDSAWithSHA1,
			}},
			&utls.SCTExtension{},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.X25519MLKEM768}, {Group: utls.X25519}, {Group: utls.CurveP256},
			}},
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP384AndSHA384, utls.ECDSAWithP521AndSHA512,
				utls.PSSWithSHA256, utls.PSSWithSHA384, utls.PSSWithSHA512,
				utls.PKCS1WithSHA256, utls.PKCS1WithSHA384, utls.PKCS1WithSHA512,
				utls.ECDSAWithSHA1, utls.PKCS1WithSHA1,
			}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.FakeRecordSizeLimitExtension{Limit: 0x4001},
			&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{
				utls.CertCompressionZlib, utls.CertCompressionBrotli, utls.CertCompressionZstd,
			}},
			&utls.GREASEEncryptedClientHelloExtension{
				CandidateCipherSuites: []utls.HPKESymmetricCipherSuite{
					{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
					{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
				},
				CandidatePayloadLens: []uint16{224},
			},
			&utls.UtlsPreSharedKeyExtension{},
		},
	}
}

// firefoxHandshake completes TLS on raw with Firefox's hello.
func firefoxHandshake(ctx context.Context, raw net.Conn, name string) (net.Conn, error) {
	proto := upstreamProtoOf(ctx)
	sessions := upstreamFirefoxSessions
	if proto == alpnProtoHTTP1 {
		sessions = upstreamFirefoxSessionsH1
	}
	conn := utls.UClient(raw, &utls.Config{
		RootCAs:            upstreamRoots.Load(),
		ServerName:         name,
		ClientSessionCache: sessions,
		OmitEmptyPsk:       true,
	}, utls.HelloCustom)
	if err := conn.ApplyPreset(firefoxHelloFor(upstreamALPN(proto))); err != nil {
		return nil, err
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if !protoAccepted(proto, conn.ConnectionState().NegotiatedProtocol) {
		return nil, protoUnavailable(proto)
	}
	return conn, nil
}

// goHandshake completes TLS on raw with Go's own hello.
func goHandshake(ctx context.Context, raw net.Conn, name string) (net.Conn, error) {
	proto := upstreamProtoOf(ctx)
	sessions := upstreamTLSSessions
	if proto == alpnProtoHTTP1 {
		sessions = upstreamTLSSessionsH1
	}
	conn := tls.Client(raw, &tls.Config{
		RootCAs:            upstreamRoots.Load(),
		ServerName:         name,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         goALPN(proto),
		ClientSessionCache: sessions,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if !protoAccepted(proto, conn.ConnectionState().NegotiatedProtocol) {
		return nil, protoUnavailable(proto)
	}
	return conn, nil
}
