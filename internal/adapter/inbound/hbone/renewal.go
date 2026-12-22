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

// A TLS connection verifies the certificates only when it opens. So each agent closes a
// connection when the certificate of the other side expires. To keep the tunnels between
// healthy services open, the calling agent renews the connection first: it opens another
// connection, where both sides show their present certificates, and sends a secret over it
// that only the two ends of the old connection know. The new handshake proves the
// identities. The secret proves to the receiving agent that the old connection belongs to
// the same caller, and its answer proves the same to the calling agent.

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

// peerConn is a connection with another agent. It is closed when the certificate of the
// other side expires, unless it is renewed.
type peerConn struct {
	conn net.Conn
	once sync.Once

	mu       sync.Mutex
	identity string
	node     string // the calling node, once it proved it
	secret   string
	expires  time.Time // zero when the other side showed no certificate
	timer    *time.Timer
	closed   bool
}

// watch closes the connection when the certificate that the other side showed expires.
func (c *peerConn) watch(leaf *x509.Certificate, secret string) (open bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.identity, c.expires, c.secret = certificateIdentity(leaf), leaf.NotAfter, secret
	c.timer = time.AfterFunc(untilExpiryCheck(c.expires), c.closeIfExpired)
	return true
}

// forget ends the watch of a connection that closed. It returns the secret.
func (c *peerConn) forget() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
	}
	return c.secret
}

func untilExpiryCheck(expires time.Time) time.Duration {
	return max(0, min(time.Until(expires), expiryCheckInterval))
}

func (c *peerConn) closeIfExpired() {
	c.mu.Lock()
	if c.closed || c.timer == nil {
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
	log.Printf("Closing the HBONE connection with %s: the certificate of %s expired at %s and was not renewed\n",
		c.conn.RemoteAddr(), identity, expires.UTC().Format(time.RFC3339))
	_ = c.conn.Close()
}

// belongsTo reports whether the connection comes from node. The first tunnel decides it.
func (c *peerConn) belongsTo(node string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node == "" {
		c.node = node
	}
	return c.node == node
}

// renew keeps the connection open until expires, if it is still open and belongs to
// identity on node.
func (c *peerConn) renew(identity, node string, expires time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || identity == "" || identity != c.identity || node != c.node || !time.Now().Before(c.expires) {
		return false
	}
	if expires.After(c.expires) {
		c.expires = expires
	}
	return true
}

type callerConnKey struct{}

// trackConn puts the connection into the context of its requests.
func (s *Server) trackConn(ctx context.Context, conn net.Conn) context.Context {
	caller := &peerConn{conn: conn}
	s.callerConns.Store(conn, caller)
	return context.WithValue(ctx, callerConnKey{}, caller)
}

// forgetConn ends the tracking of a closed connection.
func (s *Server) forgetConn(conn net.Conn) {
	value, ok := s.callerConns.LoadAndDelete(conn)
	if !ok {
		return
	}
	if secret := value.(*peerConn).forget(); secret != "" {
		s.renewable.Delete(secret)
	}
}

// callerValid reports whether the certificate of the caller is still valid, or was
// renewed. The first request of a connection starts to watch it.
func (s *Server) callerValid(r *http.Request) bool {
	caller, ok := r.Context().Value(callerConnKey{}).(*peerConn)
	if !ok || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return true // there is no certificate that could expire
	}
	caller.once.Do(func() { s.watchCaller(caller, r.TLS) })
	caller.mu.Lock()
	defer caller.mu.Unlock()
	return !caller.closed && time.Now().Before(caller.expires)
}

func (s *Server) watchCaller(caller *peerConn, state *tls.ConnectionState) {
	secret, err := renewalSecret(state)
	if err != nil {
		log.Printf("Proxy HBONE server cannot renew the connection from %s, it ends with the certificate of the caller: %v\n", caller.conn.RemoteAddr(), err)
	}
	if secret != "" {
		s.renewable.Store(secret, caller)
	}
	if !caller.watch(state.PeerCertificates[0], secret) && secret != "" {
		s.renewable.Delete(secret) // closed in the meantime
	}
}

// serveRenewal renews the connection whose secret the request carries. The request must
// come over a connection that the same identity, on the same node, opened with a
// certificate that is valid now. How long that connection itself was renewed does not count.
func (s *Server) serveRenewal(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "A client certificate is required", http.StatusForbidden)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	identity := certificateIdentity(leaf)
	node, err := s.callingNode(r)
	value, ok := s.renewable.Load(r.Header.Get(headerRenewalSecret))
	if err != nil || !ok || !time.Now().Before(leaf.NotAfter) || !value.(*peerConn).renew(identity, node, leaf.NotAfter) {
		log.Printf("Proxy HBONE server refused to renew a connection for %s on node %q from %s (node proof: %v)\n", identity, node, r.RemoteAddr, err)
		// The same answer for every reason, so that it tells nothing about a secret.
		http.Error(w, "No such connection of this caller", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// closeNotifier calls onClose when the connection is closed.
type closeNotifier struct {
	net.Conn
	onClose func()
}

func (c *closeNotifier) Close() error {
	c.onClose()
	return c.Conn.Close()
}

// destination returns what watches the connection to another agent, or nil.
func (c *Client) destination(conn *tls.Conn) *peerConn {
	if value, ok := c.destinations.Load(conn); ok {
		return value.(*peerConn)
	}
	return nil
}

// watchDestination closes conn when the certificate of the destination expires.
func (c *Client) watchDestination(conn *tls.Conn) {
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return
	}
	destination := &peerConn{conn: conn}
	c.destinations.Store(conn, destination)
	destination.watch(state.PeerCertificates[0], "")
}

// forgetDestination is called when conn closes.
func (c *Client) forgetDestination(conn *tls.Conn) {
	if value, ok := c.destinations.LoadAndDelete(conn); ok {
		value.(*peerConn).forget()
	}
}

// CurrentTLSConfig returns the TLS configuration with the present certificate of a caller.
type CurrentTLSConfig func(ctx context.Context) (*tls.Config, error)

// NodeProof returns a new proof of the calling node for the receiving agent.
type NodeProof func() (string, error)

// renewalSource gives what a renewal needs to show. proof may be nil.
type renewalSource struct {
	config CurrentTLSConfig
	proof  NodeProof
}

// connRenewer renews the connections to other agents that have open tunnels.
type connRenewer struct {
	// renew sends the secret of a connection over a new one opened with config. It returns
	// the certificate that the destination shows there.
	renew func(ctx context.Context, host, serverID, secret, proof string, config *tls.Config) (*x509.Certificate, error)

	mu    sync.Mutex
	conns map[*tls.Conn]*renewedConn
}

// renewedConn is a connection with open tunnels. Its goroutine is started with the first
// tunnel and stopped by the last one.
type renewedConn struct {
	host, serverID string
	secret         string
	destination    *peerConn
	stop           context.CancelFunc
	// tunnels has the source of the certificate and the node proof of each tunnel. Tunnels of several processes
	// of one service share a connection, and a process may end before the others.
	tunnels map[*Tunnel]renewalSource
}

// connCertificates are the certificates that keep a connection open.
type connCertificates struct {
	own, destination *x509.Certificate
}

func (c connCertificates) renewalTime() time.Time {
	own, destination := renewalTime(c.own), renewalTime(c.destination)
	if destination.Before(own) {
		return destination
	}
	return own
}

// expires returns when the first of them ends.
func (c connCertificates) expires() time.Time {
	if c.destination.NotAfter.Before(c.own.NotAfter) {
		return c.destination.NotAfter
	}
	return c.own.NotAfter
}

// add renews conn for as long as tunnel is open. certificate is what conn was opened with.
func (c *connRenewer) add(conn *tls.Conn, destination *peerConn, tunnel *Tunnel, host, serverID string, certificate *tls.Certificate, source renewalSource) error {
	leaf, err := leafCertificate(certificate)
	if err != nil {
		return err
	}
	state := conn.ConnectionState()
	if destination == nil || len(state.PeerCertificates) == 0 {
		return errors.New("the destination showed no certificate")
	}
	secret, err := renewalSecret(&state)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	renewed, ok := c.conns[conn]
	if !ok {
		ctx, cancel := context.WithCancel(context.Background())
		renewed = &renewedConn{
			host: host, serverID: serverID, secret: secret, destination: destination,
			stop: cancel, tunnels: make(map[*Tunnel]renewalSource),
		}
		c.conns[conn] = renewed
		go c.run(ctx, renewed, connCertificates{own: leaf, destination: state.PeerCertificates[0]})
	}
	renewed.tunnels[tunnel] = source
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

// run renews the connection each time one of its certificates gets close to its end.
func (c *connRenewer) run(ctx context.Context, conn *renewedConn, certificates connCertificates) {
	for {
		wait := time.Until(certificates.renewalTime())
		for failed := false; ; failed = true {
			if !sleep(ctx, wait) {
				return
			}
			if !time.Now().Before(certificates.expires()) {
				log.Printf("HBONE connection to %s was not renewed before a certificate expired, so it is closed\n", conn.host)
				return
			}
			next, err := c.renewOnce(ctx, conn, certificates)
			if err == nil {
				certificates = next
				break
			}
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, errNotRenewable) {
				log.Printf("HBONE connection to %s: %v\n", conn.host, err)
				return
			}
			remaining := time.Until(certificates.expires())
			wait = min(max(remaining/10, minRenewalRetry), maxRenewalRetry)
			if !failed {
				log.Printf("Could not renew the HBONE connection to %s yet, trying again until a certificate expires in %v: %v\n",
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
// renew the connection. It returns the certificates that keep the connection open now.
func (c *connRenewer) renewOnce(ctx context.Context, conn *renewedConn, old connCertificates) (connCertificates, error) {
	ctx, cancel := context.WithTimeout(ctx, renewalTimeout)
	defer cancel()
	destinationDue := !time.Now().Before(model.RenewCertificateAt(old.destination.NotBefore, old.destination.NotAfter))
	c.mu.Lock()
	sources := make([]renewalSource, 0, len(conn.tunnels))
	for _, source := range conn.tunnels {
		sources = append(sources, source)
	}
	c.mu.Unlock()

	err := errors.New("no tunnel is open")
	for _, source := range sources {
		var config *tls.Config
		var certificate *tls.Certificate
		var leaf *x509.Certificate
		if config, err = source.config(ctx); err != nil {
			continue
		}
		if certificate, err = clientCertificate(config); err != nil {
			continue
		}
		if leaf, err = leafCertificate(certificate); err != nil {
			continue
		}
		next := old
		if leaf.NotAfter.After(old.own.NotAfter) {
			next.own = leaf
		} else if !destinationDue {
			err = errors.New("there is no new certificate yet")
			continue
		}
		var proof string
		if source.proof != nil {
			if proof, err = source.proof(); err != nil {
				continue
			}
		}
		destination, err := c.renew(ctx, conn.host, conn.serverID, conn.secret, proof, config)
		if err != nil {
			return old, err
		}
		if !conn.destination.renew(certificateIdentity(destination), "", destination.NotAfter) {
			return old, fmt.Errorf("%w: it is closed or belongs to another service", errNotRenewable)
		}
		if destination.NotAfter.After(old.destination.NotAfter) {
			next.destination = destination
		}
		if next == old {
			return old, errors.New("the destination has no new certificate yet")
		}
		return next, nil
	}
	return old, err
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

// sendRenewal sends the secret of the connection to renew over a new connection that is
// used only for this, because only a new handshake shows that the destination still has a
// valid certificate. It returns that certificate.
func (c *Client) sendRenewal(ctx context.Context, host, serverID, secret, proof string, config *tls.Config) (*x509.Certificate, error) {
	certificate, err := clientCertificate(config)
	if err != nil {
		return nil, err
	}
	client := c.newTLSClient(host, connectionConfig(config, certificate, serverID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+renewalPath, nil)
	if err != nil {
		return nil, err
	}
	req.Close = true // close the connection after the answer
	req.Header.Set(headerRenewalSecret, secret)
	if proof != "" {
		req.Header.Set(HeaderNodeProof, proof)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			return nil, errors.New("the destination showed no certificate")
		}
		return resp.TLS.PeerCertificates[0], nil
	case http.StatusNotFound, http.StatusMethodNotAllowed: // agents without renewals answer 405
		return nil, fmt.Errorf("%w (HTTP %d)", errNotRenewable, resp.StatusCode)
	default:
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
}
