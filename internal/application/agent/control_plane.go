// SPDX-License-Identifier: GPL-3.0-or-later

package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/inbound"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

/*
Control plane connection lifecycle:
When the connection to the control plane is lost, the data plane continues
operating uninterrupted with its current routing status and packet interception rules.
In the background, the control plane agent continuously attempts to reconnect, waiting
longer after each failure, re-registers the node, retrieves an updated ScopeSnapshot, and
resumes streaming updates. The first connection is made in the same way, and an agent with
a saved configuration does not wait for it (StartOffline).
*/

// ControlPlaneAgent orchestrates node registration and telemetry/update streaming with omnimeshcontrol.
type ControlPlaneAgent struct {
	client        outbound.ControlPlaneClient
	nodeID        string
	target        string
	retryInterval time.Duration // first wait, see retryWait

	registerTimeout time.Duration

	mu               sync.Mutex
	lastExternalAddr string
	lastServices     []model.NodeServiceInfo
	lastHealth       map[string]*omnimeshv1.HealthReport
	labels           map[string]string
	onSnapshot       func(*omnimeshv1.ScopeSnapshot)
	onRefused        func()
	closeCh          chan struct{}
	closed           bool

	attempts    int       // connection attempts since the last stable connection
	connectedAt time.Time // when the control plane last accepted this node, or zero
	offline     bool      // there is no stream now

	// Announcing services with a proof, see announce.go. Lock order: announceMu,
	// updateMu, mu.
	prover             inbound.ServiceProver
	pending            map[string]string // service key -> why it is not proven yet
	proofRetryInterval time.Duration
	announceNow        chan struct{}
	announceMu         sync.Mutex // one announcement round or reconnection at a time
	updateMu           sync.Mutex // orders announcements and removals on the stream
}

// NewControlPlaneAgent constructs a new ControlPlaneAgent instance.
func NewControlPlaneAgent(client outbound.ControlPlaneClient) *ControlPlaneAgent {
	nodeID := os.Getenv("NODE_ID")
	if nodeID == "" {
		nodeID = "node-1"
	}

	target := os.Getenv("NETWORK_TARGET")
	if target == "" {
		target = "default"
	}

	retryInterval := 5 * time.Second
	if intervalStr := os.Getenv("CONTROL_PLANE_RETRY_INTERVAL"); intervalStr != "" {
		if d, err := time.ParseDuration(intervalStr); err == nil && d > 0 {
			retryInterval = d
		}
	}

	return &ControlPlaneAgent{
		client:        client,
		nodeID:        nodeID,
		target:        target,
		retryInterval: retryInterval,

		registerTimeout: registerTimeout,

		labels:     make(map[string]string),
		lastHealth: make(map[string]*omnimeshv1.HealthReport),
		closeCh:    make(chan struct{}),

		pending:            make(map[string]string),
		proofRetryInterval: defaultProofRetryInterval,
		announceNow:        make(chan struct{}, 1),
	}
}

// NewControlPlaneAgentWithConfig constructs a ControlPlaneAgent using explicit nodeID and target.
func NewControlPlaneAgentWithConfig(client outbound.ControlPlaneClient, nodeID, target string) *ControlPlaneAgent {
	if nodeID == "" {
		nodeID = "node-1"
	}
	if target == "" {
		target = "default"
	}
	return &ControlPlaneAgent{
		client:        client,
		nodeID:        nodeID,
		target:        target,
		retryInterval: defaultRetryInterval,

		registerTimeout: registerTimeout,

		labels:     make(map[string]string),
		lastHealth: make(map[string]*omnimeshv1.HealthReport),
		closeCh:    make(chan struct{}),

		pending:            make(map[string]string),
		proofRetryInterval: defaultProofRetryInterval,
		announceNow:        make(chan struct{}, 1),
	}
}

// SetLabels sets the node labels reported during registration.
func (a *ControlPlaneAgent) SetLabels(labels map[string]string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.labels = make(map[string]string, len(labels))
	for k, v := range labels {
		a.labels[k] = v
	}
}

// SetSnapshotHandler registers a callback invoked whenever a new ScopeSnapshot is received upon reconnection.
func (a *ControlPlaneAgent) SetSnapshotHandler(handler func(*omnimeshv1.ScopeSnapshot)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onSnapshot = handler
	if setter, ok := a.client.(interface {
		SetSnapshotHandler(func(*omnimeshv1.ScopeSnapshot))
	}); ok {
		setter.SetSnapshotHandler(handler)
	}
}

// SetRefusedHandler registers a callback invoked when the control plane refuses this
// node during a reconnection.
func (a *ControlPlaneAgent) SetRefusedHandler(handler func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onRefused = handler
}

// StartOffline makes StreamUpdates connect first, because there is no stream yet. The
// agent then works with a saved configuration until the control plane answers.
func (a *ControlPlaneAgent) StartOffline() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.offline = true
}

// Connected reports whether the control plane keeps the configuration up to date.
func (a *ControlPlaneAgent) Connected() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.offline && !a.connectedAt.IsZero()
}

// SetRetryInterval sets the wait before the first reconnection attempt. Later attempts
// wait longer.
func (a *ControlPlaneAgent) SetRetryInterval(interval time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.retryInterval = interval
}

// Connect establishes the connection to the control plane (Step 4).
func (a *ControlPlaneAgent) Connect(ctx context.Context) error {
	return a.client.Connect(ctx)
}

// SetExternalAddr sets the address that every registration announces.
func (a *ControlPlaneAgent) SetExternalAddr(addr string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastExternalAddr = addr
}

// RegisterAndGetSnapshot registers this node and receives the initial ScopeSnapshot (Step 5).
func (a *ControlPlaneAgent) RegisterAndGetSnapshot(
	ctx context.Context,
	externalAddr string,
	services []model.NodeServiceInfo,
) (*omnimeshv1.ScopeSnapshot, error) {
	a.SetExternalAddr(externalAddr)
	a.mu.Lock()
	if len(services) > 0 {
		a.lastServices = services
	}
	needProof := a.prover != nil
	if needProof {
		a.markPendingLocked(services)
	}
	a.mu.Unlock()
	if needProof {
		services = nil // runAnnouncer announces them once they are proven
		a.wakeAnnouncer()
	}
	return a.register(ctx, externalAddr, services)
}

// register sends the registration with services, which carry their proofs if the
// control plane needs them.
func (a *ControlPlaneAgent) register(ctx context.Context, externalAddr string, services []model.NodeServiceInfo) (*omnimeshv1.ScopeSnapshot, error) {
	platform := runtime.GOOS
	if platform != "windows" && platform != "linux" && platform != "darwin" {
		platform = "linux"
	}

	if externalAddr == "" {
		externalAddr = "127.0.0.1:15008"
	}

	resolvedAddr := ResolveRegistrationAddr(externalAddr)
	if resolvedAddr != externalAddr {
		log.Printf("[ControlPlaneAgent] Resolved unspecified external address %q to %q for registration\n", externalAddr, resolvedAddr)
	}

	a.mu.Lock()
	labelsCopy := make(map[string]string, len(a.labels))
	for k, v := range a.labels {
		labelsCopy[k] = v
	}
	a.mu.Unlock()

	reg := &model.NodeRegistration{
		NodeID:   a.nodeID,
		Platform: platform,
		Addr:     resolvedAddr,
		Labels:   labelsCopy,
		Services: services,
		Target:   a.target,
	}

	// A control plane that accepts the connection but never answers must not stop the
	// attempts.
	var timedOut atomic.Bool
	timer := time.AfterFunc(a.registerTimeout, func() {
		timedOut.Store(true)
		_ = a.client.Close()
	})
	snapshot, err := a.client.RegisterAndGetSnapshot(ctx, reg)
	timer.Stop()
	if timedOut.Load() {
		return nil, fmt.Errorf("the control plane did not answer the registration within %v", a.registerTimeout)
	}
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.connectedAt = time.Now()
	a.offline = false
	a.mu.Unlock()
	return snapshot, nil
}

// ResolveRegistrationAddr ensures that an unspecified listen address (such as 0.0.0.0:15008,
// [::]:15008, or :15008) is resolved to the node's reachable local outbound IP address while
// preserving explicit IP addresses or hostnames unchanged.
func ResolveRegistrationAddr(externalAddr string) string {
	if externalAddr == "" {
		return net.JoinHostPort(resolveOutboundIP(), "15008")
	}

	host, port, err := net.SplitHostPort(externalAddr)
	if err != nil {
		if ip := net.ParseIP(externalAddr); ip != nil && ip.IsUnspecified() {
			return net.JoinHostPort(resolveOutboundIP(), "15008")
		}
		return externalAddr
	}

	if host == "" {
		return net.JoinHostPort(resolveOutboundIP(), port)
	}

	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return net.JoinHostPort(resolveOutboundIP(), port)
	}

	return externalAddr
}

func resolveOutboundIP() string {
	// Query OS routing table for preferred outbound IPv4 address (no packets are sent).
	if conn, err := net.Dial("udp4", "8.8.8.8:80"); err == nil {
		defer conn.Close()
		if udpAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok && udpAddr.IP != nil {
			if ip4 := udpAddr.IP.To4(); ip4 != nil && !ip4.IsUnspecified() && !ip4.IsLoopback() {
				return ip4.String()
			}
		}
	}

	// Fallback: inspect active non-loopback network interfaces.
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() && !ip4.IsUnspecified() {
					return ip4.String()
				}
			}
		}
	}

	return "127.0.0.1"
}

// SendDeployedServices sends service updates to the Control Plane (Step 9).
func (a *ControlPlaneAgent) SendDeployedServices(ctx context.Context, services []model.NodeServiceInfo) error {
	a.mu.Lock()
	a.lastServices = services
	needProof := a.prover != nil
	if needProof {
		a.markPendingLocked(services)
	}
	a.mu.Unlock()
	if needProof {
		a.wakeAnnouncer()
		return nil
	}
	return a.client.SendUpdateServices(ctx, services)
}

// SendServiceUpdates sends added and removed services to the Control Plane and updates
// tracked services. When services need a proof, removals are sent now and additions
// once they are proven.
func (a *ControlPlaneAgent) SendServiceUpdates(ctx context.Context, added, removed []model.NodeServiceInfo) error {
	a.updateMu.Lock()
	defer a.updateMu.Unlock()

	a.mu.Lock()
	svcMap := make(map[string]model.NodeServiceInfo)
	for _, s := range a.lastServices {
		svcMap[s.Key()] = s
	}
	for _, s := range removed {
		delete(svcMap, s.Key())
		delete(a.pending, s.Key())
		// Health reports name the route, which is the instance id or else the service name.
		routeName := s.ID
		if routeName == "" {
			routeName = s.Name
		}
		delete(a.lastHealth, healthKey(s.Namespace, s.Name, routeName))
	}
	for _, s := range added {
		svcMap[s.Key()] = s
	}
	newList := make([]model.NodeServiceInfo, 0, len(svcMap))
	for _, s := range svcMap {
		newList = append(newList, s)
	}
	a.lastServices = newList
	needProof := a.prover != nil
	if needProof {
		a.markPendingLocked(added)
	}
	a.mu.Unlock()

	if needProof {
		a.wakeAnnouncer()
		if len(removed) == 0 {
			return nil
		}
		added = nil
	}
	return a.client.SendServiceUpdates(ctx, added, removed)
}

// healthKey identifies the last health report of one service instance.
func healthKey(namespace, service, route string) string {
	return namespace + "/" + service + "/" + route
}

// SendHealthReport sends an endpoint health status report to the Control Plane and tracks it.
func (a *ControlPlaneAgent) SendHealthReport(ctx context.Context, report *omnimeshv1.HealthReport) error {
	a.mu.Lock()
	if a.lastHealth == nil {
		a.lastHealth = make(map[string]*omnimeshv1.HealthReport)
	}
	a.lastHealth[healthKey(report.Namespace, report.ServiceName, report.RouteName)] = report
	a.mu.Unlock()

	return a.client.SendHealthReport(ctx, report)
}

// ConfirmConfig tells the control plane that the configuration received so far is
// applied, and why it is not fully in effect, if applyErr is set. A confirmation that
// cannot be sent is only logged: the stream is then lost, and the snapshot of the next
// one is confirmed again.
func (a *ControlPlaneAgent) ConfirmConfig(ctx context.Context, applyErr error) {
	if err := a.client.ConfirmConfig(ctx, applyErr); err != nil {
		log.Printf("[ControlPlaneAgent] Warning: %v\n", err)
	}
}

// StreamUpdates streams updates from the Control Plane (Step 9).
// If the connection to the Control Plane is lost, the data plane continues
// operating uninterrupted with its current routing status, and this agent
// continuously attempts to reconnect in the background. It returns
// domain.ErrControlPlaneRefused when the control plane has never accepted the node since
// the agent started, and refuses it now: a saved configuration is not used any longer.
func (a *ControlPlaneAgent) StreamUpdates(ctx context.Context, onUpdate func(*omnimeshv1.ScopeUpdate)) error {
	a.mu.Lock()
	needProof := a.prover != nil
	a.mu.Unlock()
	if needProof {
		announceCtx, stop := context.WithCancel(ctx)
		var wg sync.WaitGroup
		wg.Go(func() { a.runAnnouncer(announceCtx) })
		defer wg.Wait()
		defer stop()
	}

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		a.mu.Lock()
		closed := a.closed
		a.mu.Unlock()
		if closed {
			return nil
		}

		a.mu.Lock()
		offline := a.offline
		a.mu.Unlock()
		if !offline {
			err := a.client.StreamUpdates(ctx, onUpdate)
			a.mu.Lock()
			closed = a.closed
			a.offline = true
			if time.Since(a.connectedAt) >= stableAfter {
				a.attempts = 0
			}
			a.mu.Unlock()
			if ctx.Err() != nil {
				log.Println("[ControlPlaneAgent] Context cancelled, stopping stream updates.")
				return nil
			}
			if closed {
				return nil
			}

			// Stream ended unexpectedly (connection lost)
			log.Printf("[ControlPlaneAgent] Connection to Control Plane lost: %v. Data plane continues operating with current routing status.\n", err)
		}

		// Reconnect loop: keeps attempting until successful or context cancellation
		if err := a.reconnect(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

// reconnect executes the retry loop to re-establish connection and registration with the Control Plane.
func (a *ControlPlaneAgent) reconnect(ctx context.Context) error {
	for a.WaitRetry(ctx) {
		err := a.reconnectOnce(ctx)
		if err == nil {
			return nil
		}
		log.Printf("[ControlPlaneAgent] Failed to connect: %v. Data plane remains active with its current configuration.\n", err)
		if !errors.Is(err, domain.ErrControlPlaneRefused) {
			continue
		}
		a.mu.Lock()
		accepted, onRefused := !a.connectedAt.IsZero(), a.onRefused
		a.mu.Unlock()
		if onRefused != nil {
			onRefused()
		}
		if !accepted {
			return err
		}
	}
	return ctx.Err()
}

// reconnectOnce makes one attempt to connect, register and send the current state.
func (a *ControlPlaneAgent) reconnectOnce(ctx context.Context) error {
	// runAnnouncer must not send on the new stream before the registration.
	a.announceMu.Lock()
	defer a.announceMu.Unlock()

	// Close any stale connection resources
	_ = a.client.Close()

	// Attempt to re-establish connection
	if err := a.client.Connect(ctx); err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	log.Println("[ControlPlaneAgent] Successfully re-established connection to Control Plane.")

	// Retrieve stored node registration parameters
	a.mu.Lock()
	extAddr := a.lastExternalAddr
	services := a.lastServices
	needProof := a.prover != nil
	if needProof {
		// The control plane drops every route this registration does not prove.
		a.markPendingLocked(services)
	}
	snapshotHandler := a.onSnapshot
	healthReports := make([]*omnimeshv1.HealthReport, 0, len(a.lastHealth))
	for _, hr := range a.lastHealth {
		healthReports = append(healthReports, hr)
	}
	a.mu.Unlock()

	if extAddr == "" {
		extAddr = "127.0.0.1:15008"
	}

	if needProof {
		services = a.proveServices(ctx, services)
	}

	// Re-register node and obtain updated ScopeSnapshot
	log.Println("[ControlPlaneAgent] Re-registering node with Control Plane...")
	snapshot, err := a.register(ctx, extAddr, services)
	if err != nil {
		return fmt.Errorf("register: %w", err)
	}

	log.Printf("[ControlPlaneAgent] Node successfully re-registered with Control Plane. Received ScopeSnapshot with %d services and %d routes.\n",
		len(snapshot.Services), len(snapshot.Routes))

	// Apply newly received snapshot to update data plane routing tables
	if snapshotHandler != nil && snapshot != nil {
		log.Println("[ControlPlaneAgent] Applying updated ScopeSnapshot to data plane router.")
		snapshotHandler(snapshot)
	}

	// Re-send deployed services if any were previously registered
	if len(services) > 0 {
		log.Printf("[ControlPlaneAgent] Re-sending %d deployed services to Control Plane...\n", len(services))
		if err := a.client.SendServiceUpdates(ctx, services, nil); err != nil {
			log.Printf("[ControlPlaneAgent] Warning: failed to re-send deployed services after reconnect: %v\n", err)
		} else {
			log.Println("[ControlPlaneAgent] Successfully re-sent deployed services to Control Plane.")
			if needProof {
				a.markAnnounced(a.stillWanted(services))
			}
		}
	}

	// Re-send health reports if any were tracked
	for _, hr := range healthReports {
		if err := a.client.SendHealthReport(ctx, hr); err != nil {
			log.Printf("[ControlPlaneAgent] Warning: failed to re-send health report for %s/%s after reconnect: %v\n",
				hr.Namespace, hr.ServiceName, err)
		}
	}

	log.Println("[ControlPlaneAgent] Control plane reconnection complete. Resuming update stream.")
	return nil
}

// Close terminates the agent's connection and cancels any pending reconnection attempts.
func (a *ControlPlaneAgent) Close() error {
	a.mu.Lock()
	if !a.closed {
		a.closed = true
		close(a.closeCh)
	}
	a.mu.Unlock()
	return a.client.Close()
}

// Start begins node registration and streaming with the control plane (legacy runner).
func (a *ControlPlaneAgent) Start(ctx context.Context) error {
	platform := runtime.GOOS
	if platform != "windows" && platform != "linux" && platform != "darwin" {
		platform = "linux"
	}

	reg := &model.NodeRegistration{
		NodeID:   a.nodeID,
		Platform: platform,
		Addr:     "127.0.0.1:15008",
		Labels:   make(map[string]string),
		Services: make([]model.NodeServiceInfo, 0),
		Target:   a.target,
	}

	for {
		err := a.client.Run(ctx, reg)
		if err == nil {
			break
		}
		log.Printf("Failed to run control plane agent: %v\n", err)
		log.Println("Retrying in 5 seconds")
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Second):
		}
	}

	return nil
}
