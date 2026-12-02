// Package link connects two nodes: a TLS 1.3 channel in which both sides prove their Ed25519
// identity, and on top of it requests and replies that either side may send at any time.
package link

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

// An Identity is a node's signing key together with the certificate that carries it in
// handshakes.
type Identity struct {
	key         ed25519.PrivateKey
	certificate tls.Certificate
}

// NewIdentity wraps key for use in handshakes.
func NewIdentity(key ed25519.PrivateKey) (*Identity, error) {
	// The certificate is only a container for the key: peers read the key out of it and never
	// look at names, dates or issuers, so those are fixed.
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(253402300799, 0), // 9999-12-31, the last date X.509 can express
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("link: creating the identity certificate: %w", err)
	}
	return &Identity{
		key:         key,
		certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
	}, nil
}

// Public returns the key peers will see.
func (id *Identity) Public() ed25519.PublicKey { return id.key.Public().(ed25519.PublicKey) }

// Secure runs the handshake over raw, as the dialing or the accepting side, and returns the
// encrypted connection and the key the peer proved to hold. Nodes of different networks cannot
// complete it. Secure closes raw when it fails.
func (id *Identity) Secure(ctx context.Context, raw net.Conn, network string, dialing bool) (net.Conn, ed25519.PublicKey, error) {
	protocol := "cmpute/1/" + network
	config := &tls.Config{
		Certificates: []tls.Certificate{id.certificate},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{protocol},
		// There is no certificate authority: a peer is whoever holds the key it presents, which
		// the handshake signature proves. Callers compare that key with the one they expect.
		InsecureSkipVerify:     true,
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true, // a ticket would link a node's connections to each other
	}
	conn := tls.Server(raw, config)
	if dialing {
		conn = tls.Client(raw, config)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, nil, fmt.Errorf("link: handshake: %w", err)
	}
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != protocol {
		conn.Close()
		return nil, nil, errors.New("link: the peer belongs to a different network")
	}
	peer, ok := state.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		conn.Close()
		return nil, nil, errors.New("link: the peer's identity is not an Ed25519 key")
	}
	return conn, peer, nil
}
