// SPDX-License-Identifier: GPL-3.0-or-later

package serviceidentity

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/inbound"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

// Prover implements inbound.ServiceProver with the JWT-SVID of the process behind the
// service's port (RFC-0007, roadmap E06-2).
type Prover struct {
	finder   outbound.ListeningProcessFinder
	tokens   outbound.WorkloadTokenProvider
	audience string
}

var _ inbound.ServiceProver = (*Prover)(nil)

// NewProver returns a Prover that finds service processes with finder and requests
// their tokens for audience from tokens.
func NewProver(finder outbound.ListeningProcessFinder, tokens outbound.WorkloadTokenProvider, audience string) *Prover {
	return &Prover{finder: finder, tokens: tokens, audience: audience}
}

// ProveService returns the token of svc's process whose identity is svc.
func (p *Prover) ProveService(ctx context.Context, svc model.NodeServiceInfo) (string, error) {
	pid, err := servicePID(p.finder, svc)
	if err != nil {
		return "", err
	}
	tokens, err := p.tokens.GetJWTSVIDsByPID(ctx, pid, p.audience)
	if err != nil {
		return "", err
	}
	for id, token := range tokens {
		if parsed, ok := model.ParseSPIFFEIdentity(id); ok && parsed.IsWorkload && parsed.Namespace == svc.Namespace && parsed.ServiceName == svc.Name {
			return token, nil
		}
	}
	return "", fmt.Errorf("%w: process %d holds %s, not the identity of %s/%s",
		domain.ErrSVIDNotFound, pid, strings.Join(slices.Sorted(maps.Keys(tokens)), ", "), svc.Namespace, svc.Name)
}

// servicePID returns the process that listens on svc's port.
func servicePID(finder outbound.ListeningProcessFinder, svc model.NodeServiceInfo) (uint64, error) {
	if svc.Port <= 0 || svc.Port > 65535 {
		return 0, fmt.Errorf("the service has no port, so its process cannot be found")
	}
	return finder.ListeningPID(uint16(svc.Port))
}
