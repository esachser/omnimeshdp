// SPDX-License-Identifier: GPL-3.0-or-later

// Package serviceidentity lets the receiving agent answer a tunnel as the
// destination service: it presents the SVID of the process that listens on the
// service's port, so only a node that really runs the service can complete the
// handshake (RFC-0007, roadmap E04-3).
package serviceidentity

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync"

	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/inbound"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

// Resolver implements inbound.ServiceCertificateResolver.
type Resolver struct {
	finder outbound.ListeningProcessFinder
	certs  outbound.WorkloadCertificateProvider

	mu sync.Mutex
	// last remembers which service answered a server name, so the next handshake
	// usually needs one process lookup instead of one per local service.
	last map[string]string // sni -> NodeServiceInfo.Key()
}

var _ inbound.ServiceCertificateResolver = (*Resolver)(nil)

// NewResolver returns a Resolver that finds service processes with finder and
// their certificates with certs.
func NewResolver(finder outbound.ListeningProcessFinder, certs outbound.WorkloadCertificateProvider) *Resolver {
	return &Resolver{finder: finder, certs: certs, last: make(map[string]string)}
}

// CertificateForSNI returns the certificate of the local service whose process
// holds the identity sni names. The process is looked up on every call, so a
// service that stopped, or was replaced by another program, no longer matches.
func (r *Resolver) CertificateForSNI(ctx context.Context, sni string, services []model.NodeServiceInfo) (*tls.Certificate, model.NodeServiceInfo, error) {
	if sni == "" {
		return nil, model.NodeServiceInfo{}, fmt.Errorf("%w: the caller sent no server name", domain.ErrNoServiceForSNI)
	}
	r.mu.Lock()
	lastKey := r.last[sni]
	r.mu.Unlock()

	// Try the service that answered last time first.
	ordered := make([]model.NodeServiceInfo, 0, len(services))
	for _, svc := range services {
		if svc.Key() == lastKey {
			ordered = append([]model.NodeServiceInfo{svc}, ordered...)
		} else {
			ordered = append(ordered, svc)
		}
	}

	var errs []error
	for _, svc := range ordered {
		certs, err := r.serviceCertificates(ctx, svc)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", svc.Key(), err))
			continue
		}
		cert := certificateFor(sni, certs)
		if cert == nil {
			errs = append(errs, fmt.Errorf("%s: its process holds another identity", svc.Key()))
			continue
		}
		r.mu.Lock()
		r.last[sni] = svc.Key()
		r.mu.Unlock()
		return cert, svc, nil
	}
	if len(errs) == 0 {
		return nil, model.NodeServiceInfo{}, fmt.Errorf("%w: %s: this node has no services", domain.ErrNoServiceForSNI, sni)
	}
	return nil, model.NodeServiceInfo{}, fmt.Errorf("%w: %s: %w", domain.ErrNoServiceForSNI, sni, errors.Join(errs...))
}

// certificateFor returns the certificate whose identity sni names, or nil. A process
// may hold more than one identity; each of them is really its own, so any may answer.
func certificateFor(sni string, certs map[string]*tls.Certificate) *tls.Certificate {
	for id, cert := range certs {
		if model.ServiceSNI(id) == sni {
			return cert
		}
	}
	return nil
}

func (r *Resolver) serviceCertificates(ctx context.Context, svc model.NodeServiceInfo) (map[string]*tls.Certificate, error) {
	if svc.Port <= 0 || svc.Port > 65535 {
		return nil, fmt.Errorf("no port")
	}
	pid, err := r.finder.ListeningPID(uint16(svc.Port))
	if err != nil {
		return nil, err
	}
	return r.certs.GetCertificatesByPID(ctx, pid)
}
