// SPDX-License-Identifier: GPL-3.0-or-later

package orchestrator_test

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/application/orchestrator"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

// brokenProcessor is a packet processor whose subnet updates fail while broken is set.
type brokenProcessor struct {
	mockUpdatableProcessor
	broken bool // guarded by mu
}

func (p *brokenProcessor) UpdateSubnets(subnets []string) error {
	p.mu.Lock()
	broken := p.broken
	p.mu.Unlock()
	if broken {
		return errors.New("driver does not answer")
	}
	return p.mockUpdatableProcessor.UpdateSubnets(subnets)
}

func (p *brokenProcessor) setBroken(broken bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.broken = broken
}

// The agent confirms every message after applying it. A packet filter that does not
// follow the configuration is reported until it does, also by messages that have
// nothing to do with it.
func TestOrchestrator_ConfirmsConfig(t *testing.T) {
	cfg := validTestConfig()
	cfg.Spire.Disabled = true
	namespace := func(name, subnet string) *omnimeshv1.ScopeUpdate {
		return &omnimeshv1.ScopeUpdate{
			Type:       omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_ADD,
			Namespaces: []*omnimeshv1.NamespaceInfo{{Name: name, Subnets: []string{subnet}}},
		}
	}
	service := &omnimeshv1.ScopeUpdate{
		Type:     omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_ADD,
		Services: []*omnimeshv1.ServiceInfo{{Namespace: "ns-1", Name: "svc", MeshAddr: "10.10.10.1", Port: 80}},
	}

	proc := &brokenProcessor{}
	cp := &mockControlPlaneClient{
		snapshotToReturn: &omnimeshv1.ScopeSnapshot{Namespaces: []*omnimeshv1.NamespaceInfo{{Name: "ns-1", Subnets: []string{"10.10.10.0/24"}}}},
		updatesCh:        make(chan *omnimeshv1.ScopeUpdate),
		confirmCh:        make(chan error, 10),
	}
	orch := orchestrator.NewOrchestrator(
		orchestrator.WithConfig(cfg),
		orchestrator.WithProcessorFactory(func(string, []string, uint16) (outbound.PacketProcessor, error) { return proc, nil }),
		orchestrator.WithControlPlaneClientFactory(func(string, outbound.TLSConfigProvider) outbound.ControlPlaneClient { return cp }),
		orchestrator.WithListenerOpener(func(_, address string) (net.Listener, error) { return newMockListener(address), nil }),
	)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- orch.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()

	confirmed := func(step string, wantErr bool) {
		t.Helper()
		select {
		case err := <-cp.confirmCh:
			if wantErr != (err != nil) || wantErr && !strings.Contains(err.Error(), "driver does not answer") {
				t.Errorf("%s: confirmed with error %v, want an error: %v", step, err, wantErr)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: not confirmed", step)
		}
	}
	confirmed("snapshot", false)
	cp.updatesCh <- service
	confirmed("service", false)
	proc.setBroken(true)
	cp.updatesCh <- namespace("ns-2", "10.10.12.0/24")
	confirmed("namespace with a broken filter", true)
	cp.updatesCh <- service
	confirmed("service with a broken filter", true)
	proc.setBroken(false)
	cp.updatesCh <- service
	confirmed("service after the filter works again", false)

	proc.mu.Lock()
	defer proc.mu.Unlock()
	if n := len(proc.updates); n != 1 || len(proc.updates[0]) != 2 {
		t.Errorf("filter updates = %v, want one with both subnets", proc.updates)
	}
}
