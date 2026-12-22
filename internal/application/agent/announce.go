// SPDX-License-Identifier: GPL-3.0-or-later

package agent

import (
	"context"
	"log"
	"time"

	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/inbound"
)

const (
	// defaultProofRetryInterval is how often a service that could not be proven is
	// tried again, for example because its process has not started yet.
	defaultProofRetryInterval = 5 * time.Second
	// proofTimeout limits one round of proofs, so an unresponsive SPIRE agent does not
	// hold up a reconnection.
	proofTimeout = 10 * time.Second
)

// SetServiceProver makes the agent announce a service only with a proof that this node
// runs it, which the control plane requires when SPIRE is enabled (E06-2). A service
// that cannot be proven yet is tried again until it can, or until it is removed. Call
// it before the first service is sent. Without a prover, services are announced at once.
func (a *ControlPlaneAgent) SetServiceProver(prover inbound.ServiceProver) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.prover = prover
}

// markPendingLocked queues services for proof, keeping the reason of those already
// queued. The caller holds a.mu.
func (a *ControlPlaneAgent) markPendingLocked(services []model.NodeServiceInfo) {
	for _, svc := range services {
		if _, ok := a.pending[svc.Key()]; !ok {
			a.pending[svc.Key()] = ""
		}
	}
}

// wakeAnnouncer makes runAnnouncer try the pending services now.
func (a *ControlPlaneAgent) wakeAnnouncer() {
	select {
	case a.announceNow <- struct{}{}:
	default: // already awake
	}
}

// runAnnouncer proves and announces pending services until ctx ends. StreamUpdates
// starts it and waits for it to stop.
func (a *ControlPlaneAgent) runAnnouncer(ctx context.Context) {
	a.mu.Lock()
	interval := a.proofRetryInterval
	a.mu.Unlock()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.announceNow:
		case <-ticker.C:
		}
		a.announcePending(ctx)
	}
}

// announcePending announces the pending services that can be proven now.
func (a *ControlPlaneAgent) announcePending(ctx context.Context) {
	// Not during a reconnection: a new stream must start with the registration.
	a.announceMu.Lock()
	defer a.announceMu.Unlock()

	a.mu.Lock()
	if a.offline {
		a.mu.Unlock()
		return // the next registration carries new proofs
	}
	var services []model.NodeServiceInfo
	for _, svc := range a.lastServices {
		if _, ok := a.pending[svc.Key()]; ok {
			services = append(services, svc)
		}
	}
	a.mu.Unlock()
	if len(services) == 0 {
		return
	}
	proven := a.proveServices(ctx, services)

	// A service removed while it was being proven must not be announced after that.
	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	proven = a.stillWanted(proven)
	if len(proven) == 0 {
		return
	}
	if err := a.client.SendServiceUpdates(ctx, proven, nil); err != nil {
		if ctx.Err() == nil {
			log.Printf("[ControlPlaneAgent] Warning: failed to announce %d proven services, trying again: %v\n", len(proven), err)
		}
		return
	}
	a.markAnnounced(proven)
}

// proveServices returns copies of the services that can be proven now, with their
// tokens. It logs why the others cannot, once per reason.
func (a *ControlPlaneAgent) proveServices(ctx context.Context, services []model.NodeServiceInfo) []model.NodeServiceInfo {
	a.mu.Lock()
	prover := a.prover
	a.mu.Unlock()

	proofCtx, cancel := context.WithTimeout(ctx, proofTimeout)
	defer cancel()
	proven := make([]model.NodeServiceInfo, 0, len(services))
	for _, svc := range services {
		token, err := prover.ProveService(proofCtx, svc)
		if err == nil {
			svc.IdentityToken = token
			proven = append(proven, svc)
			continue
		}
		if ctx.Err() != nil {
			return proven
		}
		a.mu.Lock()
		reason, ok := a.pending[svc.Key()]
		changed := ok && reason != err.Error()
		if changed {
			a.pending[svc.Key()] = err.Error()
		}
		a.mu.Unlock()
		if changed {
			log.Printf("[ControlPlaneAgent] Service %s is not announced yet, this node cannot prove it runs it: %v\n", svc.Key(), err)
		}
	}
	return proven
}

// stillWanted returns the services that are still deployed as they were when proven.
func (a *ControlPlaneAgent) stillWanted(services []model.NodeServiceInfo) []model.NodeServiceInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	current := make(map[string]model.NodeServiceInfo, len(a.lastServices))
	for _, svc := range a.lastServices {
		current[svc.Key()] = svc
	}
	var wanted []model.NodeServiceInfo
	for _, svc := range services {
		if now, ok := current[svc.Key()]; ok && now.Equal(svc) {
			wanted = append(wanted, svc)
		}
	}
	return wanted
}

func (a *ControlPlaneAgent) markAnnounced(services []model.NodeServiceInfo) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, svc := range services {
		delete(a.pending, svc.Key())
		log.Printf("[ControlPlaneAgent] Service %s announced with a proof of its identity.\n", svc.Key())
	}
}
