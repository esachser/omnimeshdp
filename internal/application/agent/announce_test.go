// SPDX-License-Identifier: GPL-3.0-or-later

package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

// recordingClient records what the agent sends, as "add <key> <token>",
// "remove <key>" and "register <key> <token> ...".
type recordingClient struct {
	outbound.ControlPlaneClient
	mu        sync.Mutex
	sent      []string
	sendErrs  int           // fail this many service updates
	breakNow  chan struct{} // ends the current stream
	connected int
}

func (c *recordingClient) record(verb string, services []model.NodeServiceInfo) {
	for _, svc := range services {
		c.sent = append(c.sent, strings.TrimSpace(verb+" "+svc.Key()+" "+svc.IdentityToken))
	}
}

func (c *recordingClient) Connect(context.Context) error { return nil }
func (c *recordingClient) Close() error                  { return nil }

func (c *recordingClient) RegisterAndGetSnapshot(_ context.Context, reg *model.NodeRegistration) (*omnimeshv1.ScopeSnapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.connected++
	c.record("register", reg.Services)
	return &omnimeshv1.ScopeSnapshot{}, nil
}

func (c *recordingClient) SendUpdateServices(ctx context.Context, services []model.NodeServiceInfo) error {
	return c.SendServiceUpdates(ctx, services, nil)
}

func (c *recordingClient) SendServiceUpdates(_ context.Context, added, removed []model.NodeServiceInfo) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sendErrs > 0 {
		c.sendErrs--
		return errors.New("stream is not connected")
	}
	c.record("add", added)
	c.record("remove", removed)
	return nil
}

func (c *recordingClient) ConfirmConfig(context.Context, error) error { return nil }

func (c *recordingClient) StreamUpdates(ctx context.Context, _ func(*omnimeshv1.ScopeUpdate)) error {
	select {
	case <-ctx.Done():
		return nil
	case <-c.breakNow:
		return errors.New("stream lost")
	}
}

func (c *recordingClient) log() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.sent)
}

// switchProver proves the services that are running.
type switchProver struct {
	mu       sync.Mutex
	running  map[string]bool
	attempts int
	onProve  func()
}

func (p *switchProver) ProveService(_ context.Context, svc model.NodeServiceInfo) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.attempts++
	if p.onProve != nil {
		p.onProve()
	}
	if !p.running[svc.Name] {
		return "", errors.New("no process listens on the port")
	}
	return "token-" + svc.Name, nil
}

func (p *switchProver) set(name string, running bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running[name] = running
}

func (p *switchProver) tried() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.attempts
}

var (
	payments = model.NodeServiceInfo{Namespace: "prod", Name: "payments", Port: 9000}
	orders   = model.NodeServiceInfo{Namespace: "prod", Name: "orders", Port: 9001}
)

func newProvingAgent(prover *switchProver) (*ControlPlaneAgent, *recordingClient) {
	client := &recordingClient{breakNow: make(chan struct{})}
	a := NewControlPlaneAgentWithConfig(client, "node-a", "")
	a.SetRetryInterval(time.Millisecond)
	a.proofRetryInterval = 5 * time.Millisecond
	a.SetServiceProver(prover)
	return a, client
}

func stream(t *testing.T, a *ControlPlaneAgent) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = a.StreamUpdates(ctx, nil)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("StreamUpdates did not stop")
		}
	})
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("not reached in 5 seconds: %s", what)
}

// A service that is not running yet does not hold up the others, and is announced once
// its process starts. Each is announced once.
func TestAnnounce_WaitsForTheProcess(t *testing.T) {
	prover := &switchProver{running: map[string]bool{"payments": true}}
	a, client := newProvingAgent(prover)
	client.sendErrs = 1 // a failed send is tried again
	if err := a.SendDeployedServices(context.Background(), []model.NodeServiceInfo{payments, orders}); err != nil {
		t.Fatal(err)
	}
	stream(t, a)

	eventually(t, "payments announced", func() bool {
		return slices.Equal(client.log(), []string{"add prod/payments token-payments"})
	})
	before := prover.tried()
	eventually(t, "orders tried again", func() bool { return prover.tried() > before+2 })
	if got := client.log(); len(got) != 1 {
		t.Fatalf("sent %v before orders was running", got)
	}

	prover.set("orders", true)
	want := []string{"add prod/payments token-payments", "add prod/orders token-orders"}
	eventually(t, "orders announced", func() bool { return len(client.log()) == 2 })
	settled := prover.tried()
	time.Sleep(50 * time.Millisecond)
	if got := client.log(); !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
	if prover.tried() != settled {
		t.Error("announced services are still being proven")
	}
}

// Removals need no proof and are sent at once. A removed service is not announced
// later, even if it was being proven when it was removed.
func TestAnnounce_RemovedServiceIsNotAnnounced(t *testing.T) {
	prover := &switchProver{running: map[string]bool{"payments": true}}
	a, client := newProvingAgent(prover)
	var once sync.Once
	prover.onProve = func() {
		once.Do(func() {
			if err := a.SendServiceUpdates(context.Background(), nil, []model.NodeServiceInfo{payments}); err != nil {
				t.Errorf("remove: %v", err)
			}
		})
	}
	if err := a.SendServiceUpdates(context.Background(), []model.NodeServiceInfo{payments}, nil); err != nil {
		t.Fatal(err)
	}
	stream(t, a)

	eventually(t, "the removal", func() bool { return len(client.log()) > 0 })
	time.Sleep(50 * time.Millisecond)
	if got := client.log(); !slices.Equal(got, []string{"remove prod/payments"}) {
		t.Errorf("sent %v, want only the removal", got)
	}
}

// After a reconnection the registration carries new proofs, so the control plane keeps
// the routes. A service that stopped is left out and announced again when it returns.
func TestAnnounce_ReconnectProvesAgain(t *testing.T) {
	prover := &switchProver{running: map[string]bool{"payments": true, "orders": true}}
	a, client := newProvingAgent(prover)
	if err := a.SendDeployedServices(context.Background(), []model.NodeServiceInfo{payments, orders}); err != nil {
		t.Fatal(err)
	}
	stream(t, a)
	eventually(t, "both announced", func() bool { return len(client.log()) == 2 })

	prover.set("orders", false)
	client.breakNow <- struct{}{}
	eventually(t, "the reconnection", func() bool { return len(client.log()) == 4 })
	if got, want := client.log()[2:], []string{"register prod/payments token-payments", "add prod/payments token-payments"}; !slices.Equal(got, want) {
		t.Errorf("reconnection sent %v, want %v", got, want)
	}

	prover.set("orders", true)
	eventually(t, "orders announced again", func() bool { return len(client.log()) == 5 })
	if got := client.log()[4]; got != "add prod/orders token-orders" {
		t.Errorf("sent %q, want orders", got)
	}
}

// Without a prover (SPIRE disabled), services are sent at once and without a token.
func TestAnnounce_WithoutProver(t *testing.T) {
	client := &recordingClient{}
	a := NewControlPlaneAgentWithConfig(client, "node-a", "")
	if err := a.SendDeployedServices(context.Background(), []model.NodeServiceInfo{payments}); err != nil {
		t.Fatal(err)
	}
	if err := a.SendServiceUpdates(context.Background(), []model.NodeServiceInfo{orders}, []model.NodeServiceInfo{payments}); err != nil {
		t.Fatal(err)
	}
	if got, want := client.log(), []string{"add prod/payments", "add prod/orders", "remove prod/payments"}; !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
}
