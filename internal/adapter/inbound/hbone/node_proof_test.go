// SPDX-License-Identifier: GPL-3.0-or-later

package hbone_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
)

// fakeNodes accepts "proof of <node>".
type fakeNodes struct{}

func (fakeNodes) VerifyNode(proof string) (string, error) {
	if node, ok := strings.CutPrefix(proof, "proof of "); ok {
		return node, nil
	}
	return "", domain.ErrInvalidNodeProof
}

func proofOf(node string) hbone.NodeProof {
	return func() (string, error) { return "proof of " + node, nil }
}

// nodeServer starts a receiving agent that checks nodes if verify is set.
func nodeServer(t *testing.T, verify bool) (addr string, ca *testCA, authorizer *recordingHBONEAuthorizer) {
	t.Helper()
	ca = newTestCA(t, "mesh CA")
	_, _, bundle := createTestCA(t)
	bundle.AddX509Authority(ca.cert)
	svid := createTestSPIFFEWorkloadSVID(t, ca.cert, ca.key, nodeID)
	port, _ := countingBackend(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := hbone.NewServer(ln.Addr().String(), tlsconfig.MTLSServerConfig(svid, bundle, tlsconfig.AuthorizeMemberOf(spiffeid.RequireTrustDomainFromString("omnimesh.local"))))
	srv.SetServices([]model.NodeServiceInfo{{Namespace: "prod", Name: "payments", ID: "payments-1", Host: "127.0.0.1", Port: port}})
	authorizer = &recordingHBONEAuthorizer{allowCaller: ordersID}
	srv.SetAuthorizer(authorizer)
	if verify {
		srv.SetNodeVerifier(fakeNodes{})
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	return ln.Addr().String(), ca, authorizer
}

// With mTLS, only the proof decides which node calls. The header alone is never believed.
func TestHBONEServer_ChecksCallingNode(t *testing.T) {
	tests := []struct {
		name     string
		verify   bool
		proof    hbone.NodeProof
		wantNode string
		refused  bool
	}{
		{"proven node", true, proofOf("node-1"), "node-1", false},
		{"no proof", true, nil, "", true},
		{"wrong proof", true, func() (string, error) { return "forged", nil }, "", true},
		{"server that cannot check", false, proofOf("node-1"), "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr, ca, authorizer := nodeServer(t, tt.verify)
			config, _ := shortLived(t, ca, ordersID, time.Hour)
			tunnel, err := hbone.NewClient().OpenTunnelWithOptions(context.Background(), hbone.TunnelOptions{
				ConnectTimeout: 2 * time.Second, TargetHost: addr, RealDest: "10.0.0.5:8080", NodeServiceID: "payments-1",
				SourceNodeID: "node-claimed", TLSConfig: config, ServerID: nodeID, NodeProof: tt.proof,
			})
			if tt.refused {
				var status *domain.TunnelStatusError
				if !errors.As(err, &status) || status.StatusCode != http.StatusUnauthorized {
					t.Errorf("error = %v, want HTTP 401", err)
				}
				if n := authorizer.calls.Load(); n != 0 {
					t.Errorf("policies were asked %d times for a refused tunnel", n)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer tunnel.Close()
			if got := authorizer.lastRequest().SourceNodeID; got != tt.wantNode {
				t.Errorf("policies got node %q, want %q", got, tt.wantNode)
			}
		})
	}
}

// All tunnels of a connection come from one node, and only that node renews it.
func TestHBONEServer_ConnectionBelongsToOneNode(t *testing.T) {
	addr, ca, _ := nodeServer(t, true)
	config, _ := shortLived(t, ca, ordersID, time.Hour)
	client := hbone.NewClient()
	open := func(node string) (*hbone.Tunnel, error) {
		return client.OpenTunnelWithOptions(context.Background(), hbone.TunnelOptions{
			ConnectTimeout: 2 * time.Second, TargetHost: addr, RealDest: "10.0.0.5:8080", NodeServiceID: "payments-1",
			TLSConfig: config, ServerID: nodeID, NodeProof: proofOf(node),
		})
	}
	tunnel, err := open("node-1")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	if again, err := open("node-2"); err == nil {
		_ = again.Close()
		t.Error("another node opened a tunnel on the connection of node-1")
	}

	victim := newRawAgent(t, addr, config)
	victim.proof = "proof of node-1"
	if got := victim.connect(t); got != http.StatusOK {
		t.Fatalf("tunnel of node-1: status %d", got)
	}
	for _, tt := range []struct {
		proof string
		want  int
	}{{"proof of node-2", http.StatusNotFound}, {"", http.StatusNotFound}, {"proof of node-1", http.StatusNoContent}} {
		renewer := newRawAgent(t, addr, config)
		renewer.proof = tt.proof
		if got := renewer.renew(t, victim.secret); got != tt.want {
			t.Errorf("renewal with %q: status %d, want %d", tt.proof, got, tt.want)
		}
	}
}

// connect opens a tunnel and returns the HTTP status.
func (a *rawAgent) connect(t *testing.T) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodConnect, "https://"+a.addr, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(hbone.HeaderNodeServiceID, "payments-1")
	req.Header.Set(hbone.HeaderNodeProof, a.proof)
	resp, err := a.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}
