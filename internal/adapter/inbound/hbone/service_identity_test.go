// SPDX-License-Identifier: GPL-3.0-or-later

package hbone_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

const (
	paymentsID = "spiffe://omnimesh.local/ns/prod/sa/payments"
	billingID  = "spiffe://omnimesh.local/ns/prod/sa/billing"
)

// fakeServiceCerts answers a server name with a fixed certificate, standing in
// for the SPIRE lookup of the process behind the service's port.
type fakeServiceCerts struct {
	bySNI map[string]struct {
		cert *tls.Certificate
		svc  string // NodeServiceInfo.ID
	}
}

func (f *fakeServiceCerts) CertificateForSNI(_ context.Context, sni string, services []model.NodeServiceInfo) (*tls.Certificate, model.NodeServiceInfo, error) {
	entry, ok := f.bySNI[sni]
	if !ok {
		return nil, model.NodeServiceInfo{}, domain.ErrNoServiceForSNI
	}
	for _, svc := range services {
		if svc.ID == entry.svc {
			return entry.cert, svc, nil
		}
	}
	return nil, model.NodeServiceInfo{}, domain.ErrNoServiceForSNI
}

func certOf(svid *x509svid.SVID) *tls.Certificate {
	cert := &tls.Certificate{PrivateKey: svid.PrivateKey, Leaf: svid.Certificates[0]}
	for _, c := range svid.Certificates {
		cert.Certificate = append(cert.Certificate, c.Raw)
	}
	return cert
}

type identityHarness struct {
	addr             string
	paymentsAccepts  *atomic.Int32
	billingAccepts   *atomic.Int32
	callerTLS        *tls.Config
	callerID         string
	paymentsSVID     *x509svid.SVID
	billingSVID      *x509svid.SVID
	serverWithCerts  func(*fakeServiceCerts) string
	serverWithoutRes func() string
}

// newIdentityHarness prepares a node with two local services, payments-1 and
// billing-1, whose base TLS configuration presents the node's own SVID.
func newIdentityHarness(t *testing.T) *identityHarness {
	t.Helper()
	td := spiffeid.RequireTrustDomainFromString("omnimesh.local")
	caCert, caKey, bundle := createTestCA(t)
	nodeSVID := createTestSPIFFEWorkloadSVID(t, caCert, caKey, nodeID)
	callerSVID := createTestSPIFFEWorkloadSVID(t, caCert, caKey, ordersID)
	h := &identityHarness{
		callerTLS:    tlsconfig.MTLSClientConfig(callerSVID, bundle, tlsconfig.AuthorizeMemberOf(td)),
		callerID:     ordersID,
		paymentsSVID: createTestSPIFFEWorkloadSVID(t, caCert, caKey, paymentsID),
		billingSVID:  createTestSPIFFEWorkloadSVID(t, caCert, caKey, billingID),
	}
	paymentsLn, paymentsAccepts := countedBackend(t)
	billingLn, billingAccepts := countedBackend(t)
	h.paymentsAccepts, h.billingAccepts = paymentsAccepts, billingAccepts

	start := func(resolver *fakeServiceCerts) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen hbone: %v", err)
		}
		srv := hbone.NewServer(ln.Addr().String(), tlsconfig.MTLSServerConfig(nodeSVID, bundle, tlsconfig.AuthorizeMemberOf(td)))
		srv.SetServices([]model.NodeServiceInfo{
			{Namespace: "prod", Name: "payments", ID: "payments-1", Host: "127.0.0.1", Port: paymentsLn.Addr().(*net.TCPAddr).Port},
			{Namespace: "prod", Name: "billing", ID: "billing-1", Host: "127.0.0.1", Port: billingLn.Addr().(*net.TCPAddr).Port},
		})
		srv.SetAuthorizer(&allowAllAuthorizer{})
		if resolver != nil {
			srv.SetServiceCertificates(resolver)
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go func() { _ = srv.Serve(ctx, ln) }()
		return ln.Addr().String()
	}
	h.serverWithCerts = func(r *fakeServiceCerts) string { return start(r) }
	h.serverWithoutRes = func() string { return start(nil) }
	return h
}

func (h *identityHarness) open(addr, nodeServiceID, serverID string) error {
	tun, err := hbone.NewClient().OpenTunnelWithOptions(context.Background(), hbone.TunnelOptions{
		ConnectTimeout: 2 * time.Second,
		TargetHost:     addr,
		RealDest:       "10.0.0.5:8080",
		NodeServiceID:  nodeServiceID,
		Identity:       h.callerID,
		TLSConfig:      h.callerTLS.Clone(),
		ServerID:       serverID,
	})
	if err == nil {
		_ = tun.Close()
	}
	return err
}

func resolverFor(entries map[string]*tls.Certificate, svcFor map[string]string) *fakeServiceCerts {
	r := &fakeServiceCerts{bySNI: map[string]struct {
		cert *tls.Certificate
		svc  string
	}{}}
	for id, cert := range entries {
		r.bySNI[model.ServiceSNI(id)] = struct {
			cert *tls.Certificate
			svc  string
		}{cert, svcFor[id]}
	}
	return r
}

// E04-3: a caller reaches a service only through an agent that presents that
// service's own SVID. A node that merely announces the service sees no data.
func TestServiceIdentity_CallerRequiresDestinationServiceSVID(t *testing.T) {
	h := newIdentityHarness(t)
	honest := resolverFor(
		map[string]*tls.Certificate{paymentsID: certOf(h.paymentsSVID), billingID: certOf(h.billingSVID)},
		map[string]string{paymentsID: "payments-1", billingID: "billing-1"},
	)

	tests := []struct {
		name          string
		addr          string
		nodeServiceID string
		serverID      string
		wantErr       error  // checked with errors.Is when set
		wantErrText   string // checked in the message when set
		wantPayments  int32
	}{
		{
			name:          "the agent presents the service's SVID",
			addr:          h.serverWithCerts(honest),
			nodeServiceID: "payments-1", serverID: paymentsID,
			wantPayments: 1,
		},
		{
			name:          "the agent presents its node SVID",
			addr:          h.serverWithoutRes(),
			nodeServiceID: "payments-1", serverID: paymentsID,
			wantErrText: domain.ErrDestinationIdentityMismatch.Error(),
		},
		{
			name: "the node announces payments but no process holds its SVID",
			addr: h.serverWithCerts(resolverFor(
				map[string]*tls.Certificate{billingID: certOf(h.billingSVID)},
				map[string]string{billingID: "billing-1"},
			)),
			nodeServiceID: "payments-1", serverID: paymentsID,
			wantErrText: "tls",
		},
		{
			name: "the agent presents another service's SVID",
			addr: h.serverWithCerts(resolverFor(
				map[string]*tls.Certificate{paymentsID: certOf(h.billingSVID)},
				map[string]string{paymentsID: "payments-1"},
			)),
			nodeServiceID: "payments-1", serverID: paymentsID,
			wantErrText: domain.ErrDestinationIdentityMismatch.Error(),
		},
		{
			name:          "a connection verified as billing asks for payments",
			addr:          h.serverWithCerts(honest),
			nodeServiceID: "payments-1", serverID: billingID,
			wantErrText: "421",
		},
		{
			name:          "mTLS without the expected identity",
			addr:          h.serverWithCerts(honest),
			nodeServiceID: "payments-1", serverID: "",
			wantErr: domain.ErrDestinationIdentityUnknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := h.paymentsAccepts.Load()
			err := h.open(tt.addr, tt.nodeServiceID, tt.serverID)
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, want %v", err, tt.wantErr)
				}
			case tt.wantErrText != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantErrText) {
					t.Fatalf("error = %v, want one mentioning %q", err, tt.wantErrText)
				}
			default:
				if err != nil {
					t.Fatalf("tunnel refused: %v", err)
				}
			}
			// The backend accepts asynchronously; give it a moment.
			deadline := time.Now().Add(500 * time.Millisecond)
			for h.paymentsAccepts.Load()-before < tt.wantPayments && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if got := h.paymentsAccepts.Load() - before; got != tt.wantPayments {
				t.Errorf("payments backend dialed %d times, want %d", got, tt.wantPayments)
			}
		})
	}
}
