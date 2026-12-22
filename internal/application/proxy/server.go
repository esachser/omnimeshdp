// SPDX-License-Identifier: GPL-3.0-or-later

package proxy

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/inbound"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

var _ inbound.ProxyService = (*ServerSideService)(nil)

// ServerSideService wraps the HTTP/2 HBONE server as an inbound proxy service.
type ServerSideService struct {
	server *hbone.Server
}

// NewServerSideService creates a new ServerSideService listening on listenAddr.
// If serverTLS is provided, the server enforces HTTP/2 over TLS with mTLS.
func NewServerSideService(listenAddr string, serverTLS ...*tls.Config) *ServerSideService {
	if listenAddr == "" {
		listenAddr = "0.0.0.0:15008"
	}
	return &ServerSideService{
		server: hbone.NewServer(listenAddr, serverTLS...),
	}
}

// SetServiceCertificates makes the server answer each connection as the local
// service the caller asks for by SNI (RFC-0007).
func (s *ServerSideService) SetServiceCertificates(resolver inbound.ServiceCertificateResolver) {
	s.server.SetServiceCertificates(resolver)
}

// SetNodeVerifier makes the server refuse tunnels that do not prove which node calls.
func (s *ServerSideService) SetNodeVerifier(nodes inbound.NodeVerifier) {
	s.server.SetNodeVerifier(nodes)
}

// SetDisconnectExpired sets whether a connection is closed when the certificate of the
// caller expires. By default its open tunnels stay.
func (s *ServerSideService) SetDisconnectExpired(disconnect bool) {
	s.server.SetDisconnectExpired(disconnect)
}

// SetTLSConfig updates the server's mTLS configuration.
func (s *ServerSideService) SetTLSConfig(cfg *tls.Config) {
	s.server.SetTLSConfig(cfg)
}

// SetServices configures the locally deployed services used to resolve incoming HBONE service IDs.
func (s *ServerSideService) SetServices(services []model.NodeServiceInfo) {
	s.server.SetServices(services)
}

// UpdateServices incrementally adds/updates and removes locally deployed services.
func (s *ServerSideService) UpdateServices(added, removed []model.NodeServiceInfo) {
	s.server.UpdateServices(added, removed)
}

// SetNodeID configures the local node ID attached to inbound HTTP metadata.
func (s *ServerSideService) SetNodeID(nodeID string) {
	s.server.SetNodeID(nodeID)
}

// SetHTTPBridge configures an L7 HTTPStreamBridge for inbound HTTP/1.1 and HTTP/2 inspection.
func (s *ServerSideService) SetHTTPBridge(bridge inbound.HTTPStreamBridge) {
	s.server.SetHTTPBridge(bridge)
}

// SetAuthorizer configures an inbound Authorizer evaluated on incoming HBONE connections.
func (s *ServerSideService) SetAuthorizer(authorizer inbound.Authorizer) {
	s.server.SetAuthorizer(authorizer)
}

// SetNodeGate makes the server refuse tunnels from blocked nodes, and close the open ones
// when a node is blocked.
func (s *ServerSideService) SetNodeGate(gate inbound.NodeGate) {
	s.server.SetNodeGate(gate)
}

// PoliciesChanged makes the server check its open connections again, and close those that
// the authorizer no longer allows.
func (s *ServerSideService) PoliciesChanged() {
	s.server.PoliciesChanged()
}

// SetTelemetry configures the TelemetryProvider used for inbound HBONE metrics and tracing.
func (s *ServerSideService) SetTelemetry(tp outbound.TelemetryProvider) {
	s.server.SetTelemetry(tp)
}

// Start runs the HBONE server until context cancellation.
func (s *ServerSideService) Start(ctx context.Context) error {
	return s.server.Start(ctx)
}

// Serve serves traffic on the provided listener until context cancellation.
func (s *ServerSideService) Serve(ctx context.Context, ln net.Listener) error {
	return s.server.Serve(ctx, ln)
}
