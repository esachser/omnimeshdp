// SPDX-License-Identifier: GPL-3.0-or-later

package hbone

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/esachser/omnimeshdp/internal/domain/model"
)

// A TLS connection verifies the certificates only when it opens. So the receiving agent
// closes a connection when the certificate of the caller expires. To keep the tunnels of a
// healthy caller open, the calling agent renews the connection first: over another
// connection, opened with the caller's new certificate, it sends a secret that only the
// two ends of the old connection know. The new handshake proves the identity, and the
// secret proves that the old connection belongs to the same caller.

const (
	// renewalPath is where the receiving agent accepts renewals.
	renewalPath = "/omnimesh/v1/connection-renewal"
	// headerRenewalSecret carries the secret of the connection to renew.
	headerRenewalSecret = "x-omnimesh-connection-secret"
	// renewalLabel and renewalSecretSize define the secret, see RFC 8446 section 7.5.
	renewalLabel      = "EXPORTER-omnimesh-connection-renewal"
	renewalSecretSize = 32

	// renewalTimeout limits one attempt to renew a connection.
	renewalTimeout = 10 * time.Second
	// minRenewalRetry and maxRenewalRetry limit the wait before the next attempt, which is
	// a tenth of the time that is left.
	minRenewalRetry = 250 * time.Millisecond
	maxRenewalRetry = 30 * time.Second
	// expiryCheckInterval is how often the time is compared with the end of the
	// certificate. A single long timer would not notice that the clock was changed or
	// that the machine slept.
	expiryCheckInterval = time.Minute
)

// errNotRenewable means that the other side does not know renewals or the connection.
var errNotRenewable = errors.New("the receiving agent does not renew this connection")

// renewalSecret returns the secret that both ends of a connection derive from its keys.
func renewalSecret(state *tls.ConnectionState) (string, error) {
	secret, err := state.ExportKeyingMaterial(renewalLabel, nil, renewalSecretSize)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(secret), nil
}

// certificateIdentity returns the SPIFFE ID in cert, or "".
func certificateIdentity(cert *x509.Certificate) string {
	for _, uri := range cert.URIs {
		if uri.Scheme == "spiffe" {
			return uri.String()
		}
	}
	return ""
}

// callerConn is a connection from another agent. It is closed when the certificate of the
// caller expires, unless the caller renews it.
type callerConn struct {
	conn net.Conn
	once sync.Once

	mu       sync.Mutex
	identity string
	secret   string
	expires  time.Time // zero when the caller showed no certificate
	timer    *time.Timer
	closed   bool
}

type callerConnKey struct{}

// trackConn puts the connection into the context of its requests.
func (s *Server) trackConn(ctx context.Context, conn net.Conn) context.Context {
	caller := &callerConn{conn: conn}
	s.callerConns.Store(conn, caller)
	return context.WithValue(ctx, callerConnKey{}, caller)
}

// forgetConn ends the tracking of a closed connection.
func (s *Server) forgetConn(conn net.Conn) {
	value, ok := s.callerConns.LoadAndDelete(conn)
	if !ok {
		return
	}
	caller := value.(*callerConn)
	caller.mu.Lock()
	defer caller.mu.Unlock()
	caller.closed = true
	if caller.timer != nil {
		caller.timer.Stop()
	}
	if caller.secret != "" {
		s.renewable.Delete(caller.secret)
	}
}

// callerValid reports whether the certificate of the caller is still valid, or was
// renewed. The first request of a connection starts to watch it.
func (s *Server) callerValid(r *http.Request) bool {
	caller, ok := r.Context().Value(callerConnKey{}).(*callerConn)
	if !ok || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return true // there is no certificate that could expire
	}
	caller.once.Do(func() { s.watchCaller(caller, r.TLS) })
	caller.mu.Lock()
	defer caller.mu.Unlock()
	return !caller.closed && time.Now().Before(caller.expires)
}

func (s *Server) watchCaller(caller *callerConn, state *tls.ConnectionState) {
	secret, err := renewalSecret(state)
	if err != nil {
		log.Printf("Proxy HBONE server cannot renew the connection from %s, it ends with the certificate of the caller: %v\n", caller.conn.RemoteAddr(), err)
	}
	caller.mu.Lock()
	defer caller.mu.Unlock()
	if caller.closed {
		return
	}
	caller.identity = certificateIdentity(state.PeerCertificates[0])
	caller.expires = state.PeerCertificates[0].NotAfter
	if err == nil {
		caller.secret = secret
		s.renewable.Store(secret, caller)
	}
	caller.timer = time.AfterFunc(untilExpiryCheck(caller.expires), caller.closeIfExpired)
}

func untilExpiryCheck(expires time.Time) time.Duration {
	return max(0, min(time.Until(expires), expiryCheckInterval))
}

func (c *callerConn) closeIfExpired() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if time.Now().Before(c.expires) {
		c.timer.Reset(untilExpiryCheck(c.expires))
		c.mu.Unlock()
		return
	}
	c.closed = true
	identity, expires := c.identity, c.expires
	c.mu.Unlock()
	log.Printf("Proxy HBONE server closes the connection from %s: the certificate of %s expired at %s and was not renewed\n",
		c.conn.RemoteAddr(), identity, expires.UTC().Format(time.RFC3339))
	_ = c.conn.Close()
}

// renew keeps the connection open until expires, if it is still open and belongs to identity.
func (c *callerConn) renew(identity string, expires time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || identity == "" || identity != c.identity || !time.Now().Before(c.expires) {
		return false
	}
	if expires.After(c.expires) {
		c.expires = expires
	}
	return true
}

// serveRenewal renews the connection whose secret the request carries. The request must
// come over a connection that the same identity opened with a certificate that is valid
// now. How long that connection itself was renewed does not count.
func (s *Server) serveRenewal(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "A client certificate is required", http.StatusForbidden)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	identity := certificateIdentity(leaf)
	value, ok := s.renewable.Load(r.Header.Get(headerRenewalSecret))
	if !ok || !time.Now().Before(leaf.NotAfter) || !value.(*callerConn).renew(identity, leaf.NotAfter) {
		log.Printf("Proxy HBONE server refused to renew a connection for %s from %s\n", identity, r.RemoteAddr)
		// The same answer for every reason, so that it tells nothing about a secret.
		http.Error(w, "No such connection of this caller", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// CurrentTLSConfig returns the TLS configuration with the present certificate of a caller.
type CurrentTLSConfig func(ctx context.Context) (*tls.Config, error)

// connRenewer renews the connections to other agents that have open tunnels.
type connRenewer struct {
	// renew sends the secret of a connection over one opened with config.
	renew func(ctx context.Context, host, serverID, secret string, config *tls.Config) error

	mu    sync.Mutex
	conns map[*tls.Conn]*renewedConn
}

// renewedConn is a connection with open tunnels. Its goroutine is started with the first
// tunnel and stopped by the last one.
type renewedConn struct {
	host, serverID string
	stop           context.CancelFunc
	// tunnels has the certificate source of each tunnel. Tunnels of several processes
	// of one service share a connection, and a process may end before the others.
	tunnels map[*Tunnel]CurrentTLSConfig
}

// add renews conn for as long as tunnel is open. certificate is what conn was opened with.
func (c *connRenewer) add(conn *tls.Conn, tunnel *Tunnel, host, serverID string, certificate *tls.Certificate, current CurrentTLSConfig) error {
	leaf, err := leafCertificate(certificate)
	if err != nil {
		return err
	}
	state := conn.ConnectionState()
	secret, err := renewalSecret(&state)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	renewed, ok := c.conns[conn]
	if !ok {
		ctx, cancel := context.WithCancel(context.Background())
		renewed = &renewedConn{host: host, serverID: serverID, stop: cancel, tunnels: make(map[*Tunnel]CurrentTLSConfig)}
		c.conns[conn] = renewed
		go c.run(ctx, renewed, secret, leaf)
	}
	renewed.tunnels[tunnel] = current
	return nil
}

// remove is called when tunnel closes.
func (c *connRenewer) remove(conn *tls.Conn, tunnel *Tunnel) {
	c.mu.Lock()
	defer c.mu.Unlock()
	renewed, ok := c.conns[conn]
	if !ok {
		return
	}
	delete(renewed.tunnels, tunnel)
	if len(renewed.tunnels) == 0 {
		renewed.stop()
		delete(c.conns, conn)
	}
}

// run renews the connection each time its certificate gets close to its end.
func (c *connRenewer) run(ctx context.Context, conn *renewedConn, secret string, leaf *x509.Certificate) {
	for {
		wait := time.Until(renewalTime(leaf))
		for failed := false; ; failed = true {
			if !sleep(ctx, wait) {
				return
			}
			if !time.Now().Before(leaf.NotAfter) {
				log.Printf("HBONE connection to %s was not renewed before its certificate expired; the receiving agent closes it\n", conn.host)
				return
			}
			next, err := c.renewOnce(ctx, conn, secret, leaf)
			if err == nil {
				leaf = next
				break
			}
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, errNotRenewable) {
				log.Printf("HBONE connection to %s: %v\n", conn.host, err)
				return
			}
			remaining := time.Until(leaf.NotAfter)
			wait = min(max(remaining/10, minRenewalRetry), maxRenewalRetry)
			if !failed {
				log.Printf("Could not renew the HBONE connection to %s yet, trying again until its certificate expires in %v: %v\n",
					conn.host, remaining.Round(time.Second), err)
			}
		}
	}
}

// renewalTime is in the last quarter of the certificate's life, when the certificate
// source already returns a new one (RenewCertificateAt). A random part spreads the
// renewals of many connections.
func renewalTime(leaf *x509.Certificate) time.Time {
	spread := leaf.NotAfter.Sub(leaf.NotBefore) / 20
	return model.RenewCertificateAt(leaf.NotBefore, leaf.NotAfter).Add(rand.N(spread + 1))
}

func sleep(ctx context.Context, wait time.Duration) bool {
	timer := time.NewTimer(max(0, wait))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// renewOnce asks the certificate sources of the open tunnels until one of them allows to
// renew the connection. It returns the new certificate.
func (c *connRenewer) renewOnce(ctx context.Context, conn *renewedConn, secret string, old *x509.Certificate) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, renewalTimeout)
	defer cancel()
	c.mu.Lock()
	sources := make([]CurrentTLSConfig, 0, len(conn.tunnels))
	for _, current := range conn.tunnels {
		sources = append(sources, current)
	}
	c.mu.Unlock()

	err := errors.New("no tunnel is open")
	for _, current := range sources {
		var config *tls.Config
		var certificate *tls.Certificate
		var leaf *x509.Certificate
		if config, err = current(ctx); err != nil {
			continue
		}
		if certificate, err = clientCertificate(config); err != nil {
			continue
		}
		if leaf, err = leafCertificate(certificate); err != nil {
			continue
		}
		if !leaf.NotAfter.After(old.NotAfter) {
			err = errors.New("there is no new certificate yet")
			continue
		}
		if err = c.renew(ctx, conn.host, conn.serverID, secret, config); err != nil {
			return nil, err
		}
		return leaf, nil
	}
	return nil, err
}

func leafCertificate(certificate *tls.Certificate) (*x509.Certificate, error) {
	if certificate == nil || len(certificate.Certificate) == 0 {
		return nil, errors.New("there is no client certificate")
	}
	if certificate.Leaf != nil {
		return certificate.Leaf, nil
	}
	return x509.ParseCertificate(certificate.Certificate[0])
}

// sendRenewal opens or reuses a connection with the certificate in config and sends the
// secret of the connection to renew over it.
func (c *Client) sendRenewal(ctx context.Context, host, serverID, secret string, config *tls.Config) error {
	client, url, err := c.getClient(host, serverID, config)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+renewalPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set(headerRenewalSecret, secret)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil
	case http.StatusNotFound, http.StatusMethodNotAllowed: // agents without renewals answer 405
		return fmt.Errorf("%w (HTTP %d)", errNotRenewable, resp.StatusCode)
	default:
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
}
