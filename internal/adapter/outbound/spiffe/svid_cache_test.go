// SPDX-License-Identifier: GPL-3.0-or-later

package spiffe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/domain"
	delegatedidentityv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/agent/delegatedidentity/v1"
	spiretypes "github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc"
)

// fakeProcesses maps a process id to the start time and identity of its process.
type fakeProcesses map[uint64]struct {
	start uint64
	id    string
}

func (p fakeProcesses) startTime(pid uint64) (uint64, error) {
	process, ok := p[pid]
	if !ok {
		return 0, errors.New("no such process")
	}
	return process.start, nil
}

// fakeSPIRE answers with a certificate for the process that has the id now.
type fakeSPIRE struct {
	delegatedidentityv1.DelegatedIdentityClient
	t         *testing.T
	processes fakeProcesses
	lifetime  time.Duration
	calls     int
	onCall    func()
}

type fakeStream struct {
	grpc.ClientStream
	response *delegatedidentityv1.SubscribeToX509SVIDsResponse
}

func (s fakeStream) Recv() (*delegatedidentityv1.SubscribeToX509SVIDsResponse, error) {
	return s.response, nil
}

func (f *fakeSPIRE) SubscribeToX509SVIDs(_ context.Context, req *delegatedidentityv1.SubscribeToX509SVIDsRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[delegatedidentityv1.SubscribeToX509SVIDsResponse], error) {
	f.calls++
	process := f.processes[uint64(req.GetPid())]
	if f.onCall != nil {
		f.onCall()
	}
	return fakeStream{response: &delegatedidentityv1.SubscribeToX509SVIDsResponse{
		X509Svids: []*delegatedidentityv1.X509SVIDWithKey{f.issue(process.id)},
	}}, nil
}

func (f *fakeSPIRE) issue(id string) *delegatedidentityv1.X509SVIDWithKey {
	f.t.Helper()
	uri, err := url.Parse(id)
	if err != nil {
		f.t.Fatalf("parse id: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(int64(f.calls)),
		URIs:         []*url.URL{uri},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(f.lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		f.t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		f.t.Fatalf("marshal key: %v", err)
	}
	return &delegatedidentityv1.X509SVIDWithKey{
		X509Svid:    &spiretypes.X509SVID{CertChain: [][]byte{certificate}, ExpiresAt: template.NotAfter.Unix()},
		X509SvidKey: keyDER,
	}
}

const (
	ordersID  = "spiffe://omnimesh.local/ns/prod/sa/orders"
	billingID = "spiffe://omnimesh.local/ns/prod/sa/billing"
)

func newTestProvider(t *testing.T, processes fakeProcesses) (*DelegatedWorkloadProvider, *fakeSPIRE) {
	t.Helper()
	spire := &fakeSPIRE{t: t, processes: processes, lifetime: time.Hour}
	return NewDelegatedWorkloadProviderWithClient(spire, nil, "omnimesh.local", WithProcessStartTime(processes.startTime)), spire
}

func wantIdentity(t *testing.T, provider *DelegatedWorkloadProvider, pid uint64, want string) {
	t.Helper()
	_, got, err := provider.GetCertificateByPID(context.Background(), pid)
	if err != nil {
		t.Fatalf("GetCertificateByPID(%d) error = %v", pid, err)
	}
	if got != want {
		t.Errorf("GetCertificateByPID(%d) identity = %q, want %q", pid, got, want)
	}
}

func TestDelegatedWorkloadProvider_RecycledProcessID(t *testing.T) {
	processes := fakeProcesses{7: {start: 100, id: ordersID}}
	provider, spire := newTestProvider(t, processes)

	wantIdentity(t, provider, 7, ordersID)
	wantIdentity(t, provider, 7, ordersID)
	if spire.calls != 1 {
		t.Errorf("SPIRE was asked %d times for one process, want 1", spire.calls)
	}

	// The process ends and another one gets its id.
	processes[7] = struct {
		start uint64
		id    string
	}{start: 200, id: billingID}
	wantIdentity(t, provider, 7, billingID)
}

func TestDelegatedWorkloadProvider_ProcessReplacedDuringLookup(t *testing.T) {
	processes := fakeProcesses{7: {start: 100, id: ordersID}}
	provider, spire := newTestProvider(t, processes)
	spire.onCall = func() {
		processes[7] = struct {
			start uint64
			id    string
		}{start: 200, id: billingID}
	}

	if _, id, err := provider.GetCertificateByPID(context.Background(), 7); !errors.Is(err, domain.ErrSVIDNotFound) {
		t.Errorf("identity = %q, error = %v; want ErrSVIDNotFound", id, err)
	}
	spire.onCall = nil
	wantIdentity(t, provider, 7, billingID)
}

func TestDelegatedWorkloadProvider_UnknownStartTimeIsNotCached(t *testing.T) {
	processes := fakeProcesses{7: {start: 100, id: ordersID}}
	provider, spire := newTestProvider(t, processes)
	provider.startTime = func(uint64) (uint64, error) { return 0, errors.New("access denied") }

	wantIdentity(t, provider, 7, ordersID)
	wantIdentity(t, provider, 7, ordersID)
	if spire.calls != 2 {
		t.Errorf("SPIRE was asked %d times, want 2", spire.calls)
	}
	if len(provider.cache) != 0 {
		t.Errorf("the cache has %d entries, want 0", len(provider.cache))
	}
}

func TestDelegatedWorkloadProvider_ForgetsOldEntries(t *testing.T) {
	processes := fakeProcesses{
		1: {start: 1, id: ordersID},
		2: {start: 2, id: billingID},
		3: {start: 3, id: ordersID},
	}
	provider, spire := newTestProvider(t, processes)
	now := time.Now()
	provider.now = func() time.Time { return now }

	wantIdentity(t, provider, 1, ordersID)
	wantIdentity(t, provider, 2, billingID)
	spire.lifetime = time.Minute + cacheExpiryMargin // expires before the next sweep ends
	wantIdentity(t, provider, 3, ordersID)
	if len(provider.cache) != 3 {
		t.Fatalf("the cache has %d entries, want 3", len(provider.cache))
	}

	delete(processes, 2) // ends without its id being used again
	now = now.Add(svidCacheSweepInterval + time.Second)
	wantIdentity(t, provider, 1, ordersID)
	if len(provider.cache) != 1 || provider.cache[1] == nil {
		t.Errorf("the cache has %d entries, want only process 1", len(provider.cache))
	}
}

// Without a trust bundle the receiving agent could not be verified, so no client
// configuration is built (E04-3, finding 4).
func TestDelegatedWorkloadProvider_ClientNeedsTrustBundle(t *testing.T) {
	provider, _ := newTestProvider(t, fakeProcesses{})
	if _, _, err := provider.GetClientTLSConfigByPID(context.Background(), 7); !errors.Is(err, domain.ErrNoTrustBundle) {
		t.Fatalf("GetClientTLSConfigByPID without a bundle: error = %v, want ErrNoTrustBundle", err)
	}
}
