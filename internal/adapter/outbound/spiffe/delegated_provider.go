// SPDX-License-Identifier: GPL-3.0-or-later

package spiffe

import (
	"context"
	"crypto/tls"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/esachser/omnimeshdp/internal/adapter/outbound/procinfo"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	delegatedidentityv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/agent/delegatedidentity/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

var _ outbound.WorkloadSVIDProvider = (*DelegatedWorkloadProvider)(nil)

const (
	// cacheExpiryMargin is how long before its end a certificate is renewed.
	cacheExpiryMargin = 30 * time.Second
	// svidCacheSweepInterval limits how often old cache entries are looked for.
	svidCacheSweepInterval = time.Minute
)

// cachedSVID is the certificate of one process. The process id alone does not identify
// the process, because the system gives it to another one later.
type cachedSVID struct {
	startTime uint64
	svid      *x509svid.SVID
	expiresAt time.Time
	serial    string
}

// DelegatedWorkloadProvider retrieves workload SVIDs and mTLS configs from the SPIRE Agent Delegated Identity API.
type DelegatedWorkloadProvider struct {
	conn         *grpc.ClientConn
	client       delegatedidentityv1.DelegatedIdentityClient
	bundleSource x509bundle.Source
	trustDomain  spiffeid.TrustDomain
	cache        map[uint64]*cachedSVID
	cacheMu      sync.RWMutex
	lastSweep    time.Time // protected by cacheMu
	metrics      outbound.MetricRecorder
	startTime    func(pid uint64) (uint64, error)
	now          func() time.Time
}

// ProviderOption changes a default of DelegatedWorkloadProvider.
type ProviderOption func(*DelegatedWorkloadProvider)

// WithProcessStartTime replaces procinfo.StartTime, for tests.
func WithProcessStartTime(startTime func(pid uint64) (uint64, error)) ProviderOption {
	return func(p *DelegatedWorkloadProvider) { p.startTime = startTime }
}

// NewDelegatedWorkloadProvider connects to the SPIRE Agent Delegated Identity API endpoint.
func NewDelegatedWorkloadProvider(
	ctx context.Context,
	socketPath string,
	bundleSource x509bundle.Source,
	trustDomainStr string,
	options ...ProviderOption,
) (*DelegatedWorkloadProvider, error) {
	if socketPath == "" {
		return nil, fmt.Errorf("spire delegated identity: socketPath is required")
	}

	address, dialer := getSpireDialer(socketPath)

	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}
	if dialer != nil {
		opts = append(opts, grpc.WithContextDialer(dialer))
	}

	conn, err := grpc.NewClient(address, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to SPIRE delegated identity at %q: %w", socketPath, err)
	}

	client := delegatedidentityv1.NewDelegatedIdentityClient(conn)

	provider := NewDelegatedWorkloadProviderWithClient(client, bundleSource, trustDomainStr, options...)
	provider.conn = conn
	return provider, nil
}

// NewDelegatedWorkloadProviderWithClient creates a provider with a pre-configured client (useful for testing).
func NewDelegatedWorkloadProviderWithClient(
	client delegatedidentityv1.DelegatedIdentityClient,
	bundleSource x509bundle.Source,
	trustDomainStr string,
	options ...ProviderOption,
) *DelegatedWorkloadProvider {
	var td spiffeid.TrustDomain
	if trustDomainStr != "" {
		parsedTD, err := spiffeid.TrustDomainFromString(trustDomainStr)
		if err == nil {
			td = parsedTD
		}
	}

	p := &DelegatedWorkloadProvider{
		client:       client,
		bundleSource: bundleSource,
		trustDomain:  td,
		cache:        make(map[uint64]*cachedSVID),
		startTime:    procinfo.StartTime,
		now:          time.Now,
	}
	for _, option := range options {
		option(p)
	}
	return p
}

// SetMetrics configures an optional MetricRecorder for emitting SVID expiry and rotation metrics.
func (p *DelegatedWorkloadProvider) SetMetrics(metrics outbound.MetricRecorder) {
	if p == nil {
		return
	}
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	p.metrics = metrics
}

// GetClientTLSConfigByPID queries the SPIRE Agent Delegated Identity API for the SVID corresponding to the PID,
// and returns a *tls.Config ready for mTLS client connection along with the SPIFFE ID string.
// Without a trust bundle the server cannot be verified, so it returns an error.
func (p *DelegatedWorkloadProvider) GetClientTLSConfigByPID(ctx context.Context, pid uint64) (*tls.Config, string, error) {
	if p.bundleSource == nil {
		return nil, "", fmt.Errorf("%w: refusing an unverified mTLS client", domain.ErrNoTrustBundle)
	}
	svid, err := p.svidByPID(ctx, pid)
	if err != nil {
		return nil, "", err
	}
	tlsConfig := tlsconfig.MTLSClientConfig(svid, p.bundleSource, p.peerAuthorizer())
	tlsConfig.NextProtos = []string{"h2"}
	return tlsConfig, svid.ID.String(), nil
}

// GetCertificateByPID returns the SVID of the process pid as a TLS certificate,
// with its SPIFFE ID. The receiving agent presents it as the destination
// service's identity (RFC-0007).
func (p *DelegatedWorkloadProvider) GetCertificateByPID(ctx context.Context, pid uint64) (*tls.Certificate, string, error) {
	svid, err := p.svidByPID(ctx, pid)
	if err != nil {
		return nil, "", err
	}
	cert := &tls.Certificate{PrivateKey: svid.PrivateKey, Leaf: svid.Certificates[0]}
	for _, c := range svid.Certificates {
		cert.Certificate = append(cert.Certificate, c.Raw)
	}
	return cert, svid.ID.String(), nil
}

func (p *DelegatedWorkloadProvider) peerAuthorizer() tlsconfig.Authorizer {
	if !p.trustDomain.IsZero() {
		return tlsconfig.AuthorizeMemberOf(p.trustDomain)
	}
	return tlsconfig.AuthorizeAny()
}

// svidByPID returns the SVID of the process pid, from the cache when it is still
// valid for the same process.
func (p *DelegatedWorkloadProvider) svidByPID(ctx context.Context, pid uint64) (*x509svid.SVID, error) {
	if pid == 0 {
		return nil, fmt.Errorf("%w: invalid pid 0", domain.ErrSVIDNotFound)
	}

	now := p.now()
	p.sweepCache(now)

	// Without a start time, a recycled id would go unnoticed, so nothing is cached.
	startTime, startErr := p.startTime(pid)

	p.cacheMu.RLock()
	cached, ok := p.cache[pid]
	metrics := p.metrics
	p.cacheMu.RUnlock()

	var svid *x509svid.SVID
	var prevSerial string
	if ok && startErr == nil && cached.startTime == startTime {
		prevSerial = cached.serial
		if now.Before(cached.expiresAt) {
			svid = cached.svid
		}
	}

	if svid == nil {
		if p.client == nil {
			return nil, fmt.Errorf("%w: client not initialized", domain.ErrDelegatedIdentityFailed)
		}

		streamCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()

		req := &delegatedidentityv1.SubscribeToX509SVIDsRequest{
			Pid: int32(pid),
		}

		stream, err := p.client.SubscribeToX509SVIDs(streamCtx, req)
		if err != nil {
			return nil, fmt.Errorf("%w: SubscribeToX509SVIDs failed for PID %d: %v", domain.ErrDelegatedIdentityFailed, pid, err)
		}

		resp, err := stream.Recv()
		if err != nil {
			return nil, fmt.Errorf("%w: failed to receive SVID stream for PID %d: %v", domain.ErrDelegatedIdentityFailed, pid, err)
		}

		svids := resp.GetX509Svids()
		if len(svids) == 0 || svids[0].GetX509Svid() == nil {
			return nil, fmt.Errorf("%w: no SVID returned by SPIRE for PID %d", domain.ErrSVIDNotFound, pid)
		}

		svidWithKey := svids[0]
		rawChain := svidWithKey.GetX509Svid().GetCertChain()
		if len(rawChain) == 0 {
			return nil, fmt.Errorf("%w: empty certificate chain for PID %d", domain.ErrSVIDNotFound, pid)
		}

		var certBytes []byte
		for _, c := range rawChain {
			certBytes = append(certBytes, c...)
		}

		parsedSVID, err := x509svid.ParseRaw(certBytes, svidWithKey.GetX509SvidKey())
		if err != nil {
			return nil, fmt.Errorf("failed to parse SVID raw credentials for PID %d: %w", pid, err)
		}
		svid = parsedSVID

		// SPIRE looked the process up by its id alone. If the process changed meanwhile,
		// the certificate may belong to either one.
		if startErr == nil {
			after, err := p.startTime(pid)
			if err != nil || after != startTime {
				return nil, fmt.Errorf("%w: process %d ended during the lookup", domain.ErrSVIDNotFound, pid)
			}
		}

		expiresAt := time.Unix(svidWithKey.GetX509Svid().GetExpiresAt(), 0)
		var newSerial string
		if len(svid.Certificates) > 0 && svid.Certificates[0].SerialNumber != nil {
			newSerial = svid.Certificates[0].SerialNumber.String()
		}
		if metrics != nil {
			spiffeID := svid.ID.String()
			expirySec := time.Until(expiresAt).Seconds()
			if expirySec < 0 {
				expirySec = 0
			}
			metrics.RecordGauge(ctx, outbound.MetricMTLSSVIDExpirySeconds, expirySec,
				outbound.MetricAttrSPIFFEIDAttr(spiffeID),
			)
			if prevSerial != "" && newSerial != "" && prevSerial != newSerial {
				metrics.AddCounter(ctx, outbound.MetricMTLSSVIDRotationsTotal, 1,
					outbound.MetricAttrSPIFFEIDAttr(spiffeID),
				)
			}
		}

		cacheExpiry := expiresAt.Add(-cacheExpiryMargin)
		if startErr == nil && cacheExpiry.After(now) {
			p.cacheMu.Lock()
			p.cache[pid] = &cachedSVID{
				startTime: startTime,
				svid:      svid,
				expiresAt: cacheExpiry,
				serial:    newSerial,
			}
			p.cacheMu.Unlock()
		}
	}

	return svid, nil
}

// sweepCache forgets certificates that expired and those of processes that ended, so
// that the cache does not grow and private keys do not stay in memory.
func (p *DelegatedWorkloadProvider) sweepCache(now time.Time) {
	p.cacheMu.Lock()
	if now.Sub(p.lastSweep) < svidCacheSweepInterval {
		p.cacheMu.Unlock()
		return
	}
	p.lastSweep = now
	entries := maps.Clone(p.cache)
	p.cacheMu.Unlock()

	// Ask the system about the processes without holding the lock.
	maps.DeleteFunc(entries, func(pid uint64, entry *cachedSVID) bool {
		startTime, err := p.startTime(pid)
		return err == nil && startTime == entry.startTime && now.Before(entry.expiresAt)
	})

	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	for pid, entry := range entries {
		if p.cache[pid] == entry {
			delete(p.cache, pid)
		}
	}
}

// Close closes the underlying gRPC client connection to the SPIRE Agent.
func (p *DelegatedWorkloadProvider) Close() error {
	p.cacheMu.Lock()
	p.cache = make(map[uint64]*cachedSVID)
	p.cacheMu.Unlock()

	if p.conn != nil {
		return p.conn.Close()
	}
	return nil
}
