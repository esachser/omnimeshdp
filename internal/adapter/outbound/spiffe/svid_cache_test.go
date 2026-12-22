// SPDX-License-Identifier: GPL-3.0-or-later

package spiffe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"log"
	"math/big"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	delegatedidentityv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/agent/delegatedidentity/v1"
	spiretypes "github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc"
)

// fakeProcesses maps a process id to the start time and identity of its process. A
// process with several identities has them separated by spaces.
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
	response := &delegatedidentityv1.SubscribeToX509SVIDsResponse{}
	for _, id := range strings.Fields(process.id) {
		response.X509Svids = append(response.X509Svids, f.issue(id))
	}
	return fakeStream{response: response}, nil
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
	certs, err := provider.GetCertificatesByPID(context.Background(), pid)
	if err != nil {
		t.Fatalf("GetCertificatesByPID(%d) error = %v", pid, err)
	}
	if len(certs) != 1 || certs[want] == nil {
		t.Errorf("GetCertificatesByPID(%d) = %d certificates, want only %q", pid, len(certs), want)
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

	if certs, err := provider.GetCertificatesByPID(context.Background(), 7); !errors.Is(err, domain.ErrSVIDNotFound) {
		t.Errorf("%d certificates, error = %v; want ErrSVIDNotFound", len(certs), err)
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

// A process that matches the selectors of two services keeps both certificates for the
// receiving side, but cannot call out: the agent cannot tell which service is calling.
func TestDelegatedWorkloadProvider_ProcessWithSeveralIdentities(t *testing.T) {
	tests := []struct {
		name        string
		ids         []string
		wantCerts   int
		wantCallErr error
		wantWarning bool
	}{
		{"one identity", []string{ordersID}, 1, nil, false},
		{"one identity from two entries", []string{ordersID, ordersID}, 1, nil, false},
		{"two identities", []string{ordersID, billingID}, 2, domain.ErrAmbiguousIdentity, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logged bytes.Buffer
			log.SetOutput(&logged)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })

			processes := fakeProcesses{7: {start: 100, id: strings.Join(tt.ids, " ")}}
			spire := &fakeSPIRE{t: t, processes: processes, lifetime: time.Hour}
			bundle := x509bundle.New(spiffeid.RequireTrustDomainFromString("omnimesh.local"))
			provider := NewDelegatedWorkloadProviderWithClient(spire, bundle, "omnimesh.local", WithProcessStartTime(processes.startTime))

			certs, err := provider.GetCertificatesByPID(context.Background(), 7)
			if err != nil || len(certs) != tt.wantCerts {
				t.Fatalf("GetCertificatesByPID = %d certificates, error %v; want %d", len(certs), err, tt.wantCerts)
			}
			for _, id := range tt.ids {
				if cert := certs[id]; cert == nil || cert.Leaf.URIs[0].String() != id {
					t.Errorf("no certificate of %q under its own identity", id)
				}
			}

			_, id, err := provider.GetClientTLSConfigByPID(context.Background(), 7)
			if !errors.Is(err, tt.wantCallErr) {
				t.Fatalf("GetClientTLSConfigByPID error = %v, want %v", err, tt.wantCallErr)
			}
			if tt.wantCallErr == nil && id != ordersID {
				t.Errorf("caller identity = %q, want %q", id, ordersID)
			}
			if tt.wantCallErr != nil && !(strings.Contains(err.Error(), ordersID) && strings.Contains(err.Error(), billingID)) {
				t.Errorf("error %q does not name both identities", err)
			}

			// The second lookup came from the cache, so the warning is logged once.
			want := 0
			if tt.wantWarning {
				want = 1
			}
			if got := strings.Count(logged.String(), "not expected"); got != want {
				t.Errorf("%d warnings logged, want %d: %s", got, want, logged.String())
			}
		})
	}
}

// A certificate is replaced in the last quarter of its life, so that new connections are
// not cut soon after they open. When SPIRE has no new one yet, it is not asked for each connection.
func TestDelegatedWorkloadProvider_ReplacesCertificateEarly(t *testing.T) {
	provider, spire := newTestProvider(t, fakeProcesses{7: {start: 100, id: ordersID}})
	start := time.Now()
	now := start
	provider.now = func() time.Time { return now }
	spire.lifetime = 3 * time.Hour // of 4 hours in total, because it began an hour ago
	wantCalls := func(at time.Duration, want int) {
		t.Helper()
		now = start.Add(at)
		wantIdentity(t, provider, 7, ordersID)
		if spire.calls != want {
			t.Errorf("after %v: SPIRE was asked %d times, want %d", at, spire.calls, want)
		}
	}
	wantCalls(0, 1)
	wantCalls(2*time.Hour-time.Minute, 1)
	spire.lifetime = 3*time.Hour - 2*time.Minute // SPIRE still has an old one
	wantCalls(2*time.Hour+time.Second, 2)
	wantCalls(2*time.Hour+svidRecheckInterval/2, 2)
	wantCalls(2*time.Hour+2*svidRecheckInterval, 3)
}
