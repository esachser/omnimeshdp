// SPDX-License-Identifier: GPL-3.0-or-later

package hbone

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

// TLS checks the validity period of a certificate (RFC 5280 section 4.1.2.5) only in the
// handshake, and HTTP/2 forbids to authenticate again on an open connection (RFC 9113
// section 9.2.3). So a connection may be open for longer than its certificates. The open
// tunnels stay, but a new tunnel needs a connection whose certificates are valid. The setting
// disconnect_expired_cert, which Teleport has too, also closes the connection with its open
// tunnels when the certificate that the other side showed expires.

// expiryCheckInterval is how often the time is compared with the end of the certificate.
// A single long timer would not notice that the clock was changed or the machine slept.
const expiryCheckInterval = time.Minute

// expiringConn is the TCP connection below TLS. It closes itself when the certificate
// given to watch expires.
type expiringConn struct {
	net.Conn

	mu      sync.Mutex
	peer    string
	expires time.Time
	timer   *time.Timer // nil until watch is called
	closed  bool
}

// watch starts to wait for the end of leaf. Only the first call has an effect.
func (c *expiringConn) watch(leaf *x509.Certificate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.timer != nil {
		return
	}
	c.expires = leaf.NotAfter
	if len(leaf.URIs) > 0 {
		c.peer = leaf.URIs[0].String()
	}
	c.timer = time.AfterFunc(c.untilCheck(), func() { c.closeIfExpired() })
}

func (c *expiringConn) untilCheck() time.Duration {
	return max(0, min(time.Until(c.expires), expiryCheckInterval))
}

// closeIfExpired closes the connection if the certificate expired. Tunnels call it too,
// because the timer may be late. It reports whether the connection is closed.
func (c *expiringConn) closeIfExpired() bool {
	c.mu.Lock()
	if c.closed || c.timer == nil || time.Now().Before(c.expires) {
		if !c.closed && c.timer != nil {
			c.timer.Reset(c.untilCheck())
		}
		defer c.mu.Unlock()
		return c.closed
	}
	peer, expires := c.peer, c.expires
	c.mu.Unlock()
	log.Printf("Closing the HBONE connection with %s: the certificate of %s expired at %s\n",
		c.RemoteAddr(), peer, expires.UTC().Format(time.RFC3339))
	_ = c.Close()
	return true
}

// Close closes the connection and ends the wait.
func (c *expiringConn) Close() error {
	c.mu.Lock()
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
	return c.Conn.Close()
}

// expiringConnOf returns the expiringConn below conn, or nil if there is none.
func expiringConnOf(conn net.Conn) *expiringConn {
	if tlsConn, ok := conn.(*tls.Conn); ok {
		conn = tlsConn.NetConn()
	}
	expiring, _ := conn.(*expiringConn)
	return expiring
}

// expiringListener makes each accepted connection an expiringConn.
type expiringListener struct{ net.Listener }

func (l expiringListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &expiringConn{Conn: conn}, nil
}

type callerConnKey struct{}

// withCallerConn puts the connection into the context of its requests.
func withCallerConn(ctx context.Context, conn net.Conn) context.Context {
	return context.WithValue(ctx, callerConnKey{}, expiringConnOf(conn))
}

// callerExpired reports whether the certificate of the caller of r expired. The first
// request of a connection starts to watch it, if such connections are closed.
func callerExpired(r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	leaf := r.TLS.PeerCertificates[0]
	if conn, _ := r.Context().Value(callerConnKey{}).(*expiringConn); conn != nil {
		conn.watch(leaf)
		conn.closeIfExpired()
	}
	return !time.Now().Before(leaf.NotAfter)
}
