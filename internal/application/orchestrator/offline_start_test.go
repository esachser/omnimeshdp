// SPDX-License-Identifier: GPL-3.0-or-later

package orchestrator_test

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/adapter/outbound/configfile"
	"github.com/esachser/omnimeshdp/internal/application/orchestrator"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
	"google.golang.org/protobuf/proto"
)

var errUnreachable = errors.New("connection refused")

func offlineOrchestrator(cp *mockControlPlaneClient, store outbound.ConfigStore, maxAge string) *orchestrator.Orchestrator {
	cfg := validTestConfig()
	cfg.Spire.Disabled = true
	cfg.ControlPlane.Address = "http://127.0.0.1:9091"
	cfg.ControlPlane.SavedConfigMaxAge = maxAge
	return orchestrator.NewOrchestrator(
		orchestrator.WithConfig(cfg),
		orchestrator.WithConfigStore(store),
		orchestrator.WithRetryInterval(5*time.Millisecond),
		orchestrator.WithProcessorFactory(func(string, []string, uint16) (outbound.PacketProcessor, error) {
			return &mockUpdatableProcessor{}, nil
		}),
		orchestrator.WithControlPlaneClientFactory(func(string, outbound.TLSConfigProvider) outbound.ControlPlaneClient { return cp }),
		orchestrator.WithListenerOpener(func(_, address string) (net.Listener, error) { return newMockListener(address), nil }),
	)
}

// start runs orch until stop is called, which returns the result of Run.
func start(orch *orchestrator.Orchestrator) (stop func() error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- orch.Run(ctx) }()
	return func() error {
		cancel()
		return <-done
	}
}

func snapshotWith(service, subnet string) *omnimeshv1.ScopeSnapshot {
	return &omnimeshv1.ScopeSnapshot{
		Services:        []*omnimeshv1.ServiceInfo{{Namespace: "prod", Name: service, MeshAddr: "10.10.10.1", Port: 80}},
		Routes:          []*omnimeshv1.RouteInfo{{Namespace: "prod", ServiceName: service, TargetNodes: []*omnimeshv1.NodeEndpointInfo{{NodeId: "node-b", Addr: "10.0.0.2:15008", RouteName: "r1"}}}},
		TrafficPolicies: []*omnimeshv1.TrafficPolicyInfo{{Namespace: "prod", Name: "retry", TargetServiceName: service}},
		AuthzPolicies:   []*omnimeshv1.AuthzPolicyInfo{{Namespace: "prod", Name: "allow-orders"}},
		Namespaces:      []*omnimeshv1.NamespaceInfo{{Name: "prod", Subnets: []string{subnet}}},
		EndpointHealth:  []*omnimeshv1.EndpointHealthInfo{{Namespace: "prod", ServiceName: service, NodeId: "node-b", Status: omnimeshv1.EndpointHealthStatus_ENDPOINT_HEALTH_STATUS_UNHEALTHY}},
	}
}

// An agent keeps what the control plane sent, also in updates, and starts with it when
// the control plane is down. It then takes over the new configuration.
func TestOrchestrator_StartsWithSavedConfig(t *testing.T) {
	store := configfile.NewStore(filepath.Join(t.TempDir(), "saved-config.json"))

	cp := &mockControlPlaneClient{
		snapshotToReturn: snapshotWith("payments", "10.10.10.0/24"),
		updatesCh:        make(chan *omnimeshv1.ScopeUpdate),
		confirmCh:        make(chan error, 10),
	}
	orch := offlineOrchestrator(cp, store, "24h")
	stop := start(orch)
	<-cp.confirmCh
	cp.updatesCh <- &omnimeshv1.ScopeUpdate{
		Type:          omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_ADD,
		Services:      []*omnimeshv1.ServiceInfo{{Namespace: "prod", Name: "billing", MeshAddr: "10.10.10.2", Port: 80}},
		AuthzPolicies: []*omnimeshv1.AuthzPolicyInfo{{Namespace: "prod", Name: "allow-reports"}},
	}
	<-cp.confirmCh
	cp.updatesCh <- &omnimeshv1.ScopeUpdate{
		Type:          omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_REMOVE,
		AuthzPolicies: []*omnimeshv1.AuthzPolicyInfo{{Namespace: "prod", Name: "allow-orders"}},
	}
	<-cp.confirmCh
	if err := stop(); err != nil { // the last change is saved when the agent stops
		t.Fatalf("Run() error = %v", err)
	}

	want := snapshotWith("payments", "10.10.10.0/24")
	want.EndpointHealth = nil // it would be out of date
	want.AuthzPolicies = []*omnimeshv1.AuthzPolicyInfo{{Namespace: "prod", Name: "allow-reports"}}
	want.Services = append(want.Services, &omnimeshv1.ServiceInfo{Namespace: "prod", Name: "billing", MeshAddr: "10.10.10.2", Port: 80})
	saved, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !proto.Equal(saved.Config, want) {
		t.Fatalf("saved configuration = %v\nwant %v", saved.Config, want)
	}

	down := &mockControlPlaneClient{
		connectErr:       errUnreachable,
		snapshotToReturn: snapshotWith("payments", "10.10.20.0/24"),
		confirmCh:        make(chan error, 10),
		updatesCh:        make(chan *omnimeshv1.ScopeUpdate),
	}
	orch = offlineOrchestrator(down, store, "24h")
	stop = start(orch)
	waitFor(t, "the agent is ready without the control plane", func() bool { return orch.Ready() == nil })
	if got := orch.Subnets(); len(got) != 1 || got[0] != "10.10.10.0/24" {
		t.Errorf("subnets = %v, want the saved ones", got)
	}
	select {
	case <-down.confirmCh:
		t.Error("the agent confirmed a configuration that the control plane did not send")
	default:
	}

	down.setErrors(nil, nil) // the control plane is back
	waitFor(t, "the new configuration is used", func() bool {
		got := orch.Subnets()
		return len(got) == 1 && got[0] == "10.10.20.0/24"
	})
	down.mu.Lock()
	registered := down.lastRegistration
	down.mu.Unlock()
	if registered == nil || !strings.HasSuffix(registered.Addr, ":15008") || strings.HasPrefix(registered.Addr, "127.") {
		t.Errorf("registration after the outage = %+v, want the configured external address", registered)
	}
	if err := stop(); err != nil {
		t.Errorf("Run() error = %v", err)
	}
}

// Without a usable saved configuration the agent keeps trying and says why.
func TestOrchestrator_WaitsForTheControlPlane(t *testing.T) {
	saved := func(age time.Duration) outbound.SavedConfig {
		return outbound.SavedConfig{NodeID: "node-1", ControlPlane: "http://127.0.0.1:9091", CurrentAt: time.Now().Add(-age), Config: snapshotWith("payments", "10.10.10.0/24")}
	}
	tests := []struct {
		name   string
		maxAge string
		saved  *outbound.SavedConfig
	}{
		{"nothing saved", "24h", nil},
		{"too old", "24h", new(saved(25 * time.Hour))},
		{"turned off", "0", new(saved(time.Minute))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := configfile.NewStore(filepath.Join(t.TempDir(), "saved-config.json"))
			if tt.saved != nil {
				if err := store.Save(*tt.saved); err != nil {
					t.Fatal(err)
				}
			}
			cp := &mockControlPlaneClient{connectErr: errUnreachable}
			orch := offlineOrchestrator(cp, store, tt.maxAge)
			stop := start(orch)
			waitFor(t, "the agent says that it waits", func() bool {
				err := orch.Ready()
				return err != nil && strings.Contains(err.Error(), "no configuration yet") && strings.Contains(err.Error(), errUnreachable.Error())
			})
			cp.setErrors(nil, errors.New("storage is down")) // it answers, but has a problem
			waitFor(t, "the agent tried again", func() bool {
				err := orch.Ready()
				return err != nil && strings.Contains(err.Error(), "storage is down")
			})
			cp.setErrors(nil, nil)
			waitFor(t, "the agent is ready", func() bool { return orch.Ready() == nil })
			if err := stop(); err != nil {
				t.Errorf("Run() error = %v", err)
			}
		})
	}
}

// Stopping an agent that still waits for its first configuration is not an error.
func TestOrchestrator_StopsWhileWaiting(t *testing.T) {
	orch := offlineOrchestrator(&mockControlPlaneClient{connectErr: errUnreachable}, nil, "")
	stop := start(orch)
	waitFor(t, "the agent waits", func() bool { return strings.Contains(orch.Ready().Error(), "no configuration yet") })
	if err := stop(); err != nil {
		t.Errorf("Run() error = %v", err)
	}
}

// A refused node must not use its saved configuration: not at the start, not once the
// control plane answers later, and not at the next start.
func TestOrchestrator_RefusedNode(t *testing.T) {
	for _, reachableAtStart := range []bool{true, false} {
		store := configfile.NewStore(filepath.Join(t.TempDir(), "saved-config.json"))
		if err := store.Save(outbound.SavedConfig{NodeID: "node-1", ControlPlane: "http://127.0.0.1:9091", CurrentAt: time.Now(), Config: snapshotWith("payments", "10.10.10.0/24")}); err != nil {
			t.Fatal(err)
		}
		cp := &mockControlPlaneClient{snapshotErr: domain.ErrControlPlaneRefused}
		if !reachableAtStart {
			cp.connectErr = errUnreachable
		}
		orch := offlineOrchestrator(cp, store, "24h")
		ended := runInBackground(t, orch)
		if !reachableAtStart {
			waitFor(t, "the agent works with the saved configuration", func() bool { return orch.Ready() == nil })
			cp.setErrors(nil, domain.ErrControlPlaneRefused)
		}
		select {
		case err := <-ended:
			if !errors.Is(err, domain.ErrControlPlaneRefused) {
				t.Errorf("reachable at start %v: Run() error = %v, want ErrControlPlaneRefused", reachableAtStart, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("reachable at start %v: the agent of a refused node keeps running", reachableAtStart)
		}
		if _, err := store.Load(); !errors.Is(err, domain.ErrNoSavedConfig) {
			t.Errorf("reachable at start %v: saved configuration after the refusal: error = %v, want none", reachableAtStart, err)
		}
	}
}
