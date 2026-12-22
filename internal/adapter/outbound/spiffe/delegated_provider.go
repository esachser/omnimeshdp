// SPDX-License-Identifier: GPL-3.0-or-later

package spiffe

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/esachser/omnimeshdp/internal/adapter/outbound/procinfo"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	delegatedidentityv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/agent/delegatedidentity/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

var (
	_ outbound.WorkloadSVIDProvider        = (*DelegatedWorkloadProvider)(nil)
	_ outbound.WorkloadCertificateProvider = (*DelegatedWorkloadProvider)(nil)
	_ outbound.WorkloadTokenProvider       = (*DelegatedWorkloadProvider)(nil)
)

const (
	// cacheExpiryMargin is how long before its end a certificate is not used any more
	// without asking SPIRE again.
	cacheExpiryMargin = 30 * time.Second
	// svidRecheckInterval limits how often SPIRE is asked for a new certificate while it
	// still returns one that should be replaced.
	svidRecheckInterval = 10 * time.Second
	// svidCacheSweepInterval limits how often old cache entries are looked for.
	svidCacheSweepInterval = time.Minute
)

// cachedSVIDs are the certificates of one process, one per SPIFFE ID. The process id
// alone does not identify the process, because the system gives it to another one later.
type cachedSVIDs struct {
	startTime uint64
	svids     []*x509svid.SVID
	expiresAt time.Time // when SPIRE is asked again
}

// DelegatedWorkloadProvider retrieves workload SVIDs and mTLS configs from the SPIRE Agent Delegated Identity API.
type DelegatedWorkloadProvider struct {
	conn         *grpc.ClientConn
	client       delegatedidentityv1.DelegatedIdentityClient
	bundleSource x509bundle.Source
	trustDomain  spiffeid.TrustDomain
	cache        map[uint64]*cachedSVIDs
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
		cache:        make(map[uint64]*cachedSVIDs),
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
// Without a trust bundle the server cannot be verified, so it returns an error. So does
// a process with several identities: picking one could give the caller the permissions
// of another service.
func (p *DelegatedWorkloadProvider) GetClientTLSConfigByPID(ctx context.Context, pid uint64) (*tls.Config, string, error) {
	if p.bundleSource == nil {
		return nil, "", fmt.Errorf("%w: refusing an unverified mTLS client", domain.ErrNoTrustBundle)
	}
	svids, err := p.svidsByPID(ctx, pid)
	if err != nil {
		return nil, "", err
	}
	if len(svids) > 1 {
		return nil, "", fmt.Errorf("%w: PID %d holds %s", domain.ErrAmbiguousIdentity, pid, identityList(svids))
	}
	svid := svids[0]
	tlsConfig := tlsconfig.MTLSClientConfig(svid, p.bundleSource, p.peerAuthorizer())
	tlsConfig.NextProtos = []string{"h2"}
	return tlsConfig, svid.ID.String(), nil
}

// GetCertificatesByPID returns the SVIDs of the process pid as TLS certificates, by
// SPIFFE ID. The receiving agent presents the one of the destination service (RFC-0007).
func (p *DelegatedWorkloadProvider) GetCertificatesByPID(ctx context.Context, pid uint64) (map[string]*tls.Certificate, error) {
	svids, err := p.svidsByPID(ctx, pid)
	if err != nil {
		return nil, err
	}
	certs := make(map[string]*tls.Certificate, len(svids))
	for _, svid := range svids {
		cert := &tls.Certificate{PrivateKey: svid.PrivateKey, Leaf: svid.Certificates[0]}
		for _, c := range svid.Certificates {
			cert.Certificate = append(cert.Certificate, c.Raw)
		}
		certs[svid.ID.String()] = cert
	}
	return certs, nil
}

// GetJWTSVIDsByPID returns new JWT-SVIDs of the process pid for audience, by SPIFFE ID.
func (p *DelegatedWorkloadProvider) GetJWTSVIDsByPID(ctx context.Context, pid uint64, audience string) (map[string]string, error) {
	if pid == 0 {
		return nil, fmt.Errorf("%w: invalid pid 0", domain.ErrSVIDNotFound)
	}
	if p.client == nil {
		return nil, fmt.Errorf("%w: client not initialized", domain.ErrDelegatedIdentityFailed)
	}
	startTime, startErr := p.startTime(pid)

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := p.client.FetchJWTSVIDs(ctx, &delegatedidentityv1.FetchJWTSVIDsRequest{
		Audience: []string{audience},
		Pid:      int32(pid),
	})
	if status.Code(err) == codes.PermissionDenied {
		return nil, fmt.Errorf("%w: SPIRE issued no JWT-SVID to PID %d: %v", domain.ErrSVIDNotFound, pid, err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: FetchJWTSVIDs failed for PID %d: %v", domain.ErrDelegatedIdentityFailed, pid, err)
	}

	// As for certificates, the process id must still be the same process.
	if startErr == nil {
		after, err := p.startTime(pid)
		if err != nil || after != startTime {
			return nil, fmt.Errorf("%w: process %d ended during the lookup", domain.ErrSVIDNotFound, pid)
		}
	}

	tokens := make(map[string]string, len(resp.GetSvids()))
	for _, svid := range resp.GetSvids() {
		id := "spiffe://" + svid.GetId().GetTrustDomain() + svid.GetId().GetPath()
		tokens[id] = svid.GetToken()
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("%w: no JWT-SVID returned by SPIRE for PID %d", domain.ErrSVIDNotFound, pid)
	}
	return tokens, nil
}

// identityList names the identities of svids, for logs and errors.
func identityList(svids []*x509svid.SVID) string {
	ids := make([]string, len(svids))
	for i, svid := range svids {
		ids[i] = svid.ID.String()
	}
	slices.Sort(ids)
	return strings.Join(ids, ", ")
}

func (p *DelegatedWorkloadProvider) peerAuthorizer() tlsconfig.Authorizer {
	if !p.trustDomain.IsZero() {
		return tlsconfig.AuthorizeMemberOf(p.trustDomain)
	}
	return tlsconfig.AuthorizeAny()
}

// svidsByPID returns the SVIDs of the process pid, one per SPIFFE ID and at least one,
// from the cache when they are still valid for the same process.
func (p *DelegatedWorkloadProvider) svidsByPID(ctx context.Context, pid uint64) ([]*x509svid.SVID, error) {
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

	var previous []*x509svid.SVID
	if ok && startErr == nil && cached.startTime == startTime {
		if now.Before(cached.expiresAt) {
			return cached.svids, nil
		}
		previous = cached.svids
	}

	svids, expiresAt, err := p.fetchSVIDs(ctx, pid)
	if err != nil {
		return nil, err
	}

	// SPIRE looked the process up by its id alone. If the process changed meanwhile,
	// the certificates may belong to either one.
	if startErr == nil {
		after, err := p.startTime(pid)
		if err != nil || after != startTime {
			return nil, fmt.Errorf("%w: process %d ended during the lookup", domain.ErrSVIDNotFound, pid)
		}
	}

	if len(svids) > 1 {
		log.Printf("Warning: process %d matches the SPIRE selectors of %d identities, which is not expected: %s. "+
			"Outgoing mesh connections of this process are refused; make the selectors of these services more specific\n",
			pid, len(svids), identityList(svids))
	}
	recordSVIDMetrics(ctx, metrics, svids, previous)

	// A certificate is replaced well before its end, so that new connections are not
	// cut soon after they open (hbone/certificate_expiry.go).
	cacheExpiry := expiresAt.Add(-cacheExpiryMargin)
	for _, svid := range svids {
		renewAt := model.RenewCertificateAt(svid.Certificates[0].NotBefore, svid.Certificates[0].NotAfter)
		if recheck := now.Add(svidRecheckInterval); renewAt.Before(recheck) {
			renewAt = recheck
		}
		if renewAt.Before(cacheExpiry) {
			cacheExpiry = renewAt
		}
	}
	if startErr == nil && cacheExpiry.After(now) {
		p.cacheMu.Lock()
		p.cache[pid] = &cachedSVIDs{startTime: startTime, svids: svids, expiresAt: cacheExpiry}
		p.cacheMu.Unlock()
	}
	return svids, nil
}

// fetchSVIDs asks SPIRE for the SVIDs of the process pid. It keeps one per SPIFFE ID
// and returns when the first of them expires.
func (p *DelegatedWorkloadProvider) fetchSVIDs(ctx context.Context, pid uint64) ([]*x509svid.SVID, time.Time, error) {
	if p.client == nil {
		return nil, time.Time{}, fmt.Errorf("%w: client not initialized", domain.ErrDelegatedIdentityFailed)
	}

	streamCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	stream, err := p.client.SubscribeToX509SVIDs(streamCtx, &delegatedidentityv1.SubscribeToX509SVIDsRequest{
		Pid: int32(pid),
	})
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: SubscribeToX509SVIDs failed for PID %d: %v", domain.ErrDelegatedIdentityFailed, pid, err)
	}
	resp, err := stream.Recv()
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: failed to receive SVID stream for PID %d: %v", domain.ErrDelegatedIdentityFailed, pid, err)
	}
	if len(resp.GetX509Svids()) == 0 {
		return nil, time.Time{}, fmt.Errorf("%w: no SVID returned by SPIRE for PID %d", domain.ErrSVIDNotFound, pid)
	}

	var (
		svids     []*x509svid.SVID
		expiresAt time.Time
		seen      = make(map[spiffeid.ID]bool)
	)
	for _, withKey := range resp.GetX509Svids() {
		rawChain := withKey.GetX509Svid().GetCertChain()
		if len(rawChain) == 0 {
			return nil, time.Time{}, fmt.Errorf("%w: empty certificate chain for PID %d", domain.ErrSVIDNotFound, pid)
		}
		svid, err := x509svid.ParseRaw(slices.Concat(rawChain...), withKey.GetX509SvidKey())
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("failed to parse SVID raw credentials for PID %d: %w", pid, err)
		}
		// Two registration entries may give the same identity; that is not ambiguous.
		if seen[svid.ID] {
			continue
		}
		seen[svid.ID] = true
		svids = append(svids, svid)
		expiry := time.Unix(withKey.GetX509Svid().GetExpiresAt(), 0)
		if expiresAt.IsZero() || expiry.Before(expiresAt) {
			expiresAt = expiry
		}
	}
	return svids, expiresAt, nil
}

// recordSVIDMetrics reports when each new certificate expires, and a rotation for each
// identity whose certificate differs from the previous one.
func recordSVIDMetrics(ctx context.Context, metrics outbound.MetricRecorder, svids, previous []*x509svid.SVID) {
	if metrics == nil {
		return
	}
	for _, svid := range svids {
		id := outbound.MetricAttrSPIFFEIDAttr(svid.ID.String())
		leaf := svid.Certificates[0]
		metrics.RecordGauge(ctx, outbound.MetricMTLSSVIDExpirySeconds, max(0, time.Until(leaf.NotAfter).Seconds()), id)
		for _, old := range previous {
			if old.ID == svid.ID && old.Certificates[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 {
				metrics.AddCounter(ctx, outbound.MetricMTLSSVIDRotationsTotal, 1, id)
			}
		}
	}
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
	maps.DeleteFunc(entries, func(pid uint64, entry *cachedSVIDs) bool {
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
	p.cache = make(map[uint64]*cachedSVIDs)
	p.cacheMu.Unlock()

	if p.conn != nil {
		return p.conn.Close()
	}
	return nil
}
