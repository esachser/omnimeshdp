// SPDX-License-Identifier: GPL-3.0-or-later

package orchestrator_test

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/application/orchestrator"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

// startingProcessor captures traffic once ready is closed. Run returns runErr at once
// when it is set, or failLater after ready when that is set.
type startingProcessor struct {
	ready     chan struct{}
	runErr    error
	failLater chan error
	closeOnce sync.Once
}

func newStartingProcessor() *startingProcessor {
	return &startingProcessor{ready: make(chan struct{})}
}

func (p *startingProcessor) Ready() <-chan struct{} { return p.ready }

func (p *startingProcessor) Run(ctx context.Context) error {
	if p.runErr != nil {
		return p.runErr
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-p.failLater:
		return err
	}
}

func (p *startingProcessor) GetIdentityByPID(uint64) (string, bool) { return "", false }

func (p *startingProcessor) GetOriginalPacketInfo(net.Addr, uintptr) (*model.OriginalPacketInfo, error) {
	return nil, nil
}

func (p *startingProcessor) Close() error { return nil }

func (p *startingProcessor) becomeReady() { p.closeOnce.Do(func() { close(p.ready) }) }

func newInterceptionOrchestrator(t *testing.T, cp *mockControlPlaneClient, processors ...*startingProcessor) *orchestrator.Orchestrator {
	t.Helper()
	cfg := validTestConfig()
	cfg.Spire.Disabled = true
	cfg.ControlPlane.Address = "http://127.0.0.1:9091"
	var mu sync.Mutex
	next := 0
	return orchestrator.NewOrchestrator(
		orchestrator.WithConfig(cfg),
		orchestrator.WithInterceptionStartTimeout(200*time.Millisecond),
		orchestrator.WithProcessorFactory(func(string, []string, uint16) (outbound.PacketProcessor, error) {
			mu.Lock()
			defer mu.Unlock()
			if next >= len(processors) {
				t.Errorf("more processors were created than the %d expected", len(processors))
				return nil, errors.New("no more processors")
			}
			next++
			return processors[next-1], nil
		}),
		orchestrator.WithControlPlaneClientFactory(func(string, outbound.TLSConfigProvider) outbound.ControlPlaneClient {
			return cp
		}),
		orchestrator.WithListenerOpener(func(_, address string) (net.Listener, error) {
			return newMockListener(address), nil
		}),
	)
}

// runInBackground runs orch and returns a channel with the result of Run.
func runInBackground(t *testing.T, orch *orchestrator.Orchestrator) <-chan error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		errCh <- orch.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return errCh
}

// waitFor waits up to 5 seconds for cond to hold.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting until %s", what)
}

func TestOrchestrator_StartupFailsWithoutInterception(t *testing.T) {
	tests := []struct {
		name      string
		processor func() *startingProcessor
	}{
		{"capture fails at once", func() *startingProcessor {
			p := newStartingProcessor()
			p.runErr = errors.New(`failed to open \\.\Omnimesh driver: file not found`)
			return p
		}},
		{"capture never starts", newStartingProcessor},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			orch := newInterceptionOrchestrator(t, &mockControlPlaneClient{}, tt.processor())
			select {
			case err := <-runInBackground(t, orch):
				if !errors.Is(err, domain.ErrPacketProcessorInitFailed) {
					t.Errorf("Run() error = %v, want ErrPacketProcessorInitFailed", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Run() kept going without interception")
			}
		})
	}
}

func TestOrchestrator_ReadyWhenInterceptionIsActive(t *testing.T) {
	cp := &mockControlPlaneClient{}
	processor := newStartingProcessor()
	orch := newInterceptionOrchestrator(t, cp, processor)
	if err := orch.Ready(); err == nil {
		t.Error("Ready() = nil before Run, want an error")
	}
	runInBackground(t, orch)

	time.Sleep(50 * time.Millisecond)
	if err := orch.Ready(); err == nil {
		t.Error("Ready() = nil while capture is starting, want an error")
	}
	processor.becomeReady()
	waitFor(t, "the agent is ready", func() bool { return orch.Ready() == nil })
}

func TestOrchestrator_NotReadyWhenInterceptionStopsLater(t *testing.T) {
	processor := newStartingProcessor()
	processor.failLater = make(chan error, 1)
	processor.becomeReady()
	orch := newInterceptionOrchestrator(t, &mockControlPlaneClient{}, processor)
	runInBackground(t, orch)
	waitFor(t, "the agent is ready", func() bool { return orch.Ready() == nil })

	processor.failLater <- errors.New("driver unloaded")
	waitFor(t, "the agent is not ready", func() bool { return orch.Ready() != nil })
}

func TestOrchestrator_NotReadyWhenSubnetChangeFails(t *testing.T) {
	updates := make(chan *omnimeshv1.ScopeUpdate, 1)
	cp := &mockControlPlaneClient{updatesCh: updates}
	first := newStartingProcessor()
	first.becomeReady()
	second := newStartingProcessor()
	second.runErr = errors.New("driver rejected the configuration")
	orch := newInterceptionOrchestrator(t, cp, first, second)
	runInBackground(t, orch)
	waitFor(t, "the agent is ready", func() bool { return orch.Ready() == nil })

	updates <- &omnimeshv1.ScopeUpdate{
		Type:       omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_ADD,
		Namespaces: []*omnimeshv1.NamespaceInfo{{Name: "payments", Subnets: []string{"10.10.20.0/24"}}},
	}
	waitFor(t, "the agent is not ready", func() bool { return orch.Ready() != nil })
}
