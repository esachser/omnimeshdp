// SPDX-License-Identifier: GPL-3.0-or-later

package hbone

import (
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

const (
	// idleConnTimeout closes a connection that has had no tunnel for this long.
	idleConnTimeout = 90 * time.Second
	// tlsClientIdleTimeout forgets a TLS client that has opened no tunnel for this
	// long. Its open tunnels continue.
	tlsClientIdleTimeout = 5 * time.Minute
	// tlsClientSweepInterval limits how often unused TLS clients are looked for.
	tlsClientSweepInterval = time.Minute
)

// tlsClientKey identifies the connections that tunnels may share. It is built from
// what the server sees, and never from the address of a *tls.Config: the runtime
// reuses addresses, which would let a tunnel use another workload's identity.
type tlsClientKey struct {
	host string
	// serverID is the SPIFFE ID the server must present. Connections that verified
	// one service's identity are never used for another.
	serverID string
	// certificate is the SHA-256 of the client certificate, or zero without one. A
	// renewed certificate therefore gets a new connection.
	certificate [sha256.Size]byte
	// verifiesServer separates configurations that check the server's certificate
	// from those that do not. Configurations that check it in different ways are not
	// told apart, so callers must use one policy for each host and certificate.
	verifiesServer bool
}

type tlsClientEntry struct {
	client   *http.Client
	lastUsed time.Time
}

// tlsClientCache keeps one HTTP client for each key and forgets unused ones. It is
// safe for concurrent use.
type tlsClientCache struct {
	// newClient builds the client for a host. The configuration is the cache's own copy.
	newClient func(host string, config *tls.Config) *http.Client
	now       func() time.Time

	mu        sync.Mutex
	entries   map[tlsClientKey]*tlsClientEntry
	lastSweep time.Time
}

func newTLSClientCache(newClient func(string, *tls.Config) *http.Client) *tlsClientCache {
	return &tlsClientCache{
		newClient: newClient,
		now:       time.Now,
		entries:   make(map[tlsClientKey]*tlsClientEntry),
	}
}

// get returns the client for the host, the server identity and the certificate in
// config. The client asks for serverID by SNI and refuses any other server identity.
func (c *tlsClientCache) get(host, serverID string, config *tls.Config) (*http.Client, error) {
	certificate, err := clientCertificate(config)
	if err != nil {
		return nil, fmt.Errorf("get client certificate: %w", err)
	}
	key := tlsClientKey{
		host:           host,
		serverID:       serverID,
		verifiesServer: !config.InsecureSkipVerify || config.VerifyPeerCertificate != nil || config.VerifyConnection != nil,
	}
	if certificate != nil {
		key.certificate = sha256.Sum256(certificate.Certificate[0])
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.sweepLocked(now)

	entry, ok := c.entries[key]
	if !ok {
		entry = &tlsClientEntry{client: c.newClient(host, connectionConfig(config, certificate, serverID))}
		c.entries[key] = entry
	}
	entry.lastUsed = now
	return entry.client, nil
}

func (c *tlsClientCache) sweepLocked(now time.Time) {
	if now.Sub(c.lastSweep) < tlsClientSweepInterval {
		return
	}
	c.lastSweep = now
	for key, entry := range c.entries {
		if now.Sub(entry.lastUsed) >= tlsClientIdleTimeout {
			delete(c.entries, key)
			// Connections with open tunnels close later, through idleConnTimeout.
			entry.client.CloseIdleConnections()
		}
	}
}

// connectionConfig returns a copy of config that presents exactly certificate, also on a
// later reconnection, and accepts only a server with the identity serverID.
func connectionConfig(config *tls.Config, certificate *tls.Certificate, serverID string) *tls.Config {
	own := config.Clone()
	if certificate != nil {
		own.Certificates = nil
		own.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return certificate, nil
		}
	}
	if serverID != "" {
		requireServerID(own, serverID)
	}
	return own
}

// clientCertificate returns the certificate that config presents to a server, or nil
// if it has none.
func clientCertificate(config *tls.Config) (*tls.Certificate, error) {
	if config.GetClientCertificate != nil {
		certificate, err := config.GetClientCertificate(&tls.CertificateRequestInfo{})
		if err != nil {
			return nil, err
		}
		if certificate == nil || len(certificate.Certificate) == 0 {
			return nil, nil
		}
		return certificate, nil
	}
	if len(config.Certificates) > 0 && len(config.Certificates[0].Certificate) > 0 {
		return &config.Certificates[0], nil
	}
	return nil, nil
}

// requireServerID makes config ask for serverID by SNI and accept only a server
// whose leaf certificate carries exactly that SPIFFE ID. It runs after the chain
// checks config already does.
func requireServerID(config *tls.Config, serverID string) {
	config.ServerName = model.ServiceSNI(serverID)
	verify := config.VerifyConnection
	config.VerifyConnection = func(cs tls.ConnectionState) error {
		if verify != nil {
			if err := verify(cs); err != nil {
				return err
			}
		}
		if len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("%w: no server certificate", domain.ErrDestinationIdentityMismatch)
		}
		leaf := cs.PeerCertificates[0]
		if len(leaf.URIs) != 1 || leaf.URIs[0].String() != serverID {
			got := make([]string, 0, len(leaf.URIs))
			for _, u := range leaf.URIs {
				got = append(got, u.String())
			}
			return fmt.Errorf("%w: want %s, got %v", domain.ErrDestinationIdentityMismatch, serverID, got)
		}
		return nil
	}
}
