// SPDX-License-Identifier: GPL-3.0-or-later

package orchestrator

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	adaptergrpc "github.com/esachser/omnimeshdp/internal/adapter/outbound/grpc"
	"github.com/esachser/omnimeshdp/internal/adapter/outbound/oteltelemetry"
	"github.com/esachser/omnimeshdp/internal/adapter/outbound/procinfo"
	"github.com/esachser/omnimeshdp/internal/adapter/outbound/spiffe"
	"github.com/esachser/omnimeshdp/internal/application/agent"
	"github.com/esachser/omnimeshdp/internal/application/authz"
	"github.com/esachser/omnimeshdp/internal/application/httpproxy"
	"github.com/esachser/omnimeshdp/internal/application/nodegate"
	"github.com/esachser/omnimeshdp/internal/application/nodeidentity"
	"github.com/esachser/omnimeshdp/internal/application/proxy"
	"github.com/esachser/omnimeshdp/internal/application/savedconfig"
	"github.com/esachser/omnimeshdp/internal/application/service"
	"github.com/esachser/omnimeshdp/internal/application/serviceidentity"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/inbound"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
)

// PacketProcessorFactory creates a packet processor configured with the given subnets.
type PacketProcessorFactory func(interceptionType string, subnets []string, internalPort uint16) (outbound.PacketProcessor, error)

// TLSProviderFactory creates a SPIFFE TLS config provider.
type TLSProviderFactory func(ctx context.Context, socketPath, serverSVID string) (outbound.TLSConfigProvider, io.Closer, error)

// WorkloadSVIDProviderFactory creates a WorkloadSVIDProvider for fetching SVIDs by calling process PID.
type WorkloadSVIDProviderFactory func(ctx context.Context, socketPath string, bundleSource x509bundle.Source, trustDomain string) (outbound.WorkloadSVIDProvider, io.Closer, error)

// ControlPlaneClientFactory creates a ControlPlaneClient for connecting to omnimeshcontrol.
type ControlPlaneClientFactory func(addr string, tlsProvider outbound.TLSConfigProvider) outbound.ControlPlaneClient

// ListenerOpener binds a network address to open a listener.
type ListenerOpener func(network, address string) (net.Listener, error)

// Option configures an Orchestrator.
type Option func(*Orchestrator)

// Orchestrator coordinates the startup and execution of OmnimeshDP according to spec/run-start.md.
type Orchestrator struct {
	configPath            string
	config                *model.AppConfig
	processorFactory      PacketProcessorFactory
	tlsFactory            TLSProviderFactory
	svidFactory           WorkloadSVIDProviderFactory
	cpClientFactory       ControlPlaneClientFactory
	listenerOpener        ListenerOpener
	retryInterval         time.Duration
	httpInterceptors      []outbound.HeaderInterceptor
	authzObserver         inbound.AuthzDecisionObserver
	telemetry             outbound.TelemetryProvider
	telemetryOwned        bool
	metricsListenerOpener ListenerOpener
	// listeningProcesses finds the process behind a local service's port, whose
	// SVID the agent presents to callers of that service.
	listeningProcesses outbound.ListeningProcessFinder
	// interceptionStartTimeout bounds how long startup waits for traffic capture.
	interceptionStartTimeout time.Duration
	// configStore keeps the configuration across restarts. Without it, the agent
	// cannot start while the control plane is down.
	configStore outbound.ConfigStore

	// Internal state across steps
	runCtx             context.Context
	internalPort       uint16
	tlsProvider        outbound.TLSConfigProvider
	tlsCloser          io.Closer
	svidProvider       outbound.WorkloadSVIDProvider
	svidCloser         io.Closer
	svidMonitor        *oteltelemetry.SVIDMonitor
	internalListener   net.Listener
	externalListener   net.Listener
	clientSideService  *proxy.ClientSideService
	serverSideService  *proxy.ServerSideService
	controlPlaneClient outbound.ControlPlaneClient
	controlPlaneAgent  *agent.ControlPlaneAgent
	router             *proxy.Router
	nodeGate           *nodegate.Gate
	authzEngine        *authz.Engine
	packetProcessor    outbound.PacketProcessor
	processorCancel    context.CancelFunc
	processorDone      chan struct{}
	currentSubnets     []string
	// interceptionErr says why traffic capture is not active, or is nil when it is
	// (or when there is nothing to capture). Protected by mu.
	interceptionErr error
	// waitingErr says why the agent has no configuration yet, or is nil. Protected by mu.
	waitingErr error
	// running is true once startup finished. Protected by mu.
	running          bool
	servicesToDeploy []model.NodeServiceInfo
	serviceManager   *service.Manager

	processorMu sync.Mutex
	wg          sync.WaitGroup
	stopped     bool
	mu          sync.Mutex
}

// DefaultInterceptionStartTimeout is how long startup waits for traffic capture to
// become active before it gives up.
const DefaultInterceptionStartTimeout = 10 * time.Second

// errInterceptionNotStarted is the readiness state before traffic capture starts.
var errInterceptionNotStarted = errors.New("traffic capture has not started")

// WithInterceptionStartTimeout sets how long startup waits for traffic capture to
// become active. The default is DefaultInterceptionStartTimeout.
func WithInterceptionStartTimeout(timeout time.Duration) Option {
	return func(o *Orchestrator) {
		o.interceptionStartTimeout = timeout
	}
}

// Ready returns nil when the agent has finished starting and its traffic capture is
// active, and otherwise an error that says why it is not ready. Losing the control
// plane later does not change it, because the data plane keeps working without it.
func (o *Orchestrator) Ready() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.waitingErr != nil {
		return fmt.Errorf("not ready: no configuration yet: %w", o.waitingErr)
	}
	if o.interceptionErr != nil {
		return fmt.Errorf("not ready: %w", o.interceptionErr)
	}
	if !o.running {
		return errors.New("not ready: the agent is starting")
	}
	return nil
}

// setInterceptionErr records why traffic capture is not active, or nil when it is.
func (o *Orchestrator) setInterceptionErr(err error) {
	o.mu.Lock()
	o.interceptionErr = err
	o.mu.Unlock()
}

// WithConfigPath sets the path to the configuration file.
func WithConfigPath(path string) Option {
	return func(o *Orchestrator) {
		o.configPath = path
	}
}

// WithConfig sets the pre-loaded configuration.
func WithConfig(cfg *model.AppConfig) Option {
	return func(o *Orchestrator) {
		o.config = cfg
	}
}

// WithProcessorFactory configures custom packet processor creation.
func WithProcessorFactory(fn PacketProcessorFactory) Option {
	return func(o *Orchestrator) {
		o.processorFactory = fn
	}
}

// WithTLSFactory configures custom SPIFFE/TLS provider creation.
func WithTLSFactory(fn TLSProviderFactory) Option {
	return func(o *Orchestrator) {
		o.tlsFactory = fn
	}
}

// WithWorkloadSVIDProviderFactory configures custom WorkloadSVIDProvider creation.
func WithWorkloadSVIDProviderFactory(fn WorkloadSVIDProviderFactory) Option {
	return func(o *Orchestrator) {
		o.svidFactory = fn
	}
}

// WithWorkloadSVIDProvider configures a pre-instantiated WorkloadSVIDProvider.
func WithWorkloadSVIDProvider(provider outbound.WorkloadSVIDProvider) Option {
	return func(o *Orchestrator) {
		o.svidProvider = provider
	}
}

// WithControlPlaneClientFactory configures custom ControlPlaneClient creation.
func WithControlPlaneClientFactory(fn ControlPlaneClientFactory) Option {
	return func(o *Orchestrator) {
		o.cpClientFactory = fn
	}
}

// WithListeningProcessFinder replaces how the agent finds the process listening
// on a local service's port.
func WithListeningProcessFinder(finder outbound.ListeningProcessFinder) Option {
	return func(o *Orchestrator) {
		o.listeningProcesses = finder
	}
}

// WithListenerOpener configures custom listener opening.
func WithListenerOpener(fn ListenerOpener) Option {
	return func(o *Orchestrator) {
		o.listenerOpener = fn
	}
}

// WithRetryInterval sets the backoff duration for control plane reconnection.
func WithRetryInterval(interval time.Duration) Option {
	return func(o *Orchestrator) {
		o.retryInterval = interval
	}
}

// WithConfigStore sets where the configuration is kept across restarts.
func WithConfigStore(store outbound.ConfigStore) Option {
	return func(o *Orchestrator) {
		o.configStore = store
	}
}

// WithHTTPInterceptors attaches custom Go HeaderInterceptors to both outbound and inbound HTTP L7 proxies.
func WithHTTPInterceptors(interceptors ...outbound.HeaderInterceptor) Option {
	return func(o *Orchestrator) {
		o.httpInterceptors = append(o.httpInterceptors, interceptors...)
	}
}

// WithAuthzObserver attaches an AuthzDecisionObserver to the data plane authorization engine.
func WithAuthzObserver(observer inbound.AuthzDecisionObserver) Option {
	return func(o *Orchestrator) {
		o.authzObserver = observer
	}
}

// WithTelemetryProvider injects a pre-built TelemetryProvider (e.g., for testing).
func WithTelemetryProvider(provider outbound.TelemetryProvider) Option {
	return func(o *Orchestrator) {
		o.telemetry = provider
	}
}

// WithMetricsListenerOpener overrides how the Prometheus HTTP metrics listener is bound.
func WithMetricsListenerOpener(fn ListenerOpener) Option {
	return func(o *Orchestrator) {
		o.metricsListenerOpener = fn
	}
}

// NewOrchestrator creates a new Orchestrator with default factories and options.
func NewOrchestrator(opts ...Option) *Orchestrator {
	o := &Orchestrator{
		tlsFactory: func(ctx context.Context, socketPath, serverSVID string) (outbound.TLSConfigProvider, io.Closer, error) {
			provider, err := spiffe.NewSpiffeTLSProvider(ctx, socketPath, serverSVID)
			if err != nil {
				return nil, nil, err
			}
			return provider, provider, nil
		},
		svidFactory: func(ctx context.Context, socketPath string, bundleSource x509bundle.Source, trustDomain string) (outbound.WorkloadSVIDProvider, io.Closer, error) {
			provider, err := spiffe.NewDelegatedWorkloadProvider(ctx, socketPath, bundleSource, trustDomain)
			if err != nil {
				return nil, nil, err
			}
			return provider, provider, nil
		},
		cpClientFactory: func(addr string, tlsProvider outbound.TLSConfigProvider) outbound.ControlPlaneClient {
			return adaptergrpc.NewClient(addr, tlsProvider)
		},
		listenerOpener: func(network, address string) (net.Listener, error) {
			return net.Listen(network, address)
		},
		interceptionStartTimeout: DefaultInterceptionStartTimeout,
		interceptionErr:          errInterceptionNotStarted,
	}

	for _, opt := range opts {
		opt(o)
	}

	return o
}

// nodeTrustDomain returns the trust domain of the nodes.
func (o *Orchestrator) nodeTrustDomain() string {
	if o.config.Spire.TrustDomain != "" {
		return o.config.Spire.TrustDomain
	}
	id, _ := model.ParseSPIFFEIdentity(o.config.Spire.ServerSVID)
	return id.TrustDomain
}

// nodeSPIFFEID returns the SPIFFE ID the control plane expects of this node.
func (o *Orchestrator) nodeSPIFFEID() (string, error) {
	return model.ExpectedNodeSPIFFEID(o.config.ControlPlane.NodeIdentityTemplate, o.nodeTrustDomain(), o.config.ControlPlane.NodeID)
}

// nodeIdentities returns how this node proves itself to other agents and checks them.
func (o *Orchestrator) nodeIdentities() (*nodeidentity.Service, error) {
	proofs, ok := o.tlsProvider.(outbound.NodeProofProvider)
	if !ok {
		return nil, fmt.Errorf("%w: the TLS provider cannot prove the node to other agents", domain.ErrSpireConnectionFailed)
	}
	nodes, err := nodeidentity.New(proofs, o.config.ControlPlane.NodeIdentityTemplate, o.nodeTrustDomain(), o.config.ControlPlane.NodeID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrNodeIdentityMismatch, err)
	}
	return nodes, nil
}

// serviceProver returns how this node proves its services to the control plane, or nil
// without SPIRE, where the control plane asks for no proof.
func (o *Orchestrator) serviceProver() (inbound.ServiceProver, error) {
	if o.config.Spire.Disabled {
		return nil, nil
	}
	tokens, ok := o.svidProvider.(outbound.WorkloadTokenProvider)
	if !ok {
		return nil, fmt.Errorf("%w: the SVID provider cannot give service tokens", domain.ErrSpireConnectionFailed)
	}
	nodeID, err := o.nodeSPIFFEID()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrNodeIdentityMismatch, err)
	}
	return serviceidentity.NewProver(o.processFinder(), tokens, model.ServiceProofAudience(nodeID)), nil
}

// processFinder returns how local service processes are found.
func (o *Orchestrator) processFinder() outbound.ListeningProcessFinder {
	if o.listeningProcesses != nil {
		return o.listeningProcesses
	}
	return procinfo.ListenerFinder{}
}

// checkNodeIdentity stops the agent when its own SVID is not the identity of its
// configured node id. The control plane would refuse it on every connection
// attempt, so this says why at once (RFC-0007 in omnimeshcontrol). Providers that
// cannot report their identity are not checked.
func (o *Orchestrator) checkNodeIdentity(provider outbound.TLSConfigProvider) error {
	local, ok := provider.(outbound.LocalIdentityProvider)
	if !ok {
		return nil
	}
	want, err := o.nodeSPIFFEID()
	if err != nil {
		return fmt.Errorf("%w: %w", domain.ErrNodeIdentityMismatch, err)
	}
	got, err := local.LocalSPIFFEID()
	if err != nil {
		return fmt.Errorf("%w: %v", domain.ErrSpireConnectionFailed, err)
	}
	if got != want {
		return fmt.Errorf("%w: node %q must hold %q but SPIRE gave %q; register the agent of this node with that SPIFFE ID",
			domain.ErrNodeIdentityMismatch, o.config.ControlPlane.NodeID, want, got)
	}
	log.Printf("[Step 2/10] Node identity verified: %s\n", got)
	return nil
}

// Run executes the 10-step sequence specified in spec/run-start.md.
// It fails fast and returns an error if any step fails.
func (o *Orchestrator) Run(ctx context.Context) error {
	defer o.Cleanup()

	o.mu.Lock()
	o.runCtx = ctx
	o.mu.Unlock()

	// Step 1: Read configuration from file or env.
	log.Println("[Step 1/10] Reading configuration from file or env...")
	if o.config == nil {
		cfg, err := model.LoadConfig(o.configPath)
		if err != nil {
			return fmt.Errorf("%w: %v", domain.ErrConfigLoadFailed, err)
		}
		o.config = cfg
	}
	log.Printf("[Step 1/10] Configuration loaded successfully. Node ID: %s, Interception: %s\n",
		o.config.ControlPlane.NodeID, o.config.Interception.Type)

	// Initialize OpenTelemetry metrics & tracing pipeline if enabled.
	if o.telemetry == nil && (o.config.Observability.Metrics.Enabled || o.config.Observability.Traces.Enabled) {
		var otelOpts []oteltelemetry.Option
		if o.metricsListenerOpener != nil {
			otelOpts = append(otelOpts, oteltelemetry.WithMetricsListenerOpener(o.metricsListenerOpener))
		}
		otelOpts = append(otelOpts, oteltelemetry.WithReadinessCheck(o.Ready))
		tp, err := oteltelemetry.NewProvider(ctx, o.config.Observability, o.config.ControlPlane.NodeID, otelOpts...)
		if err != nil {
			return fmt.Errorf("%w: %w", domain.ErrObservabilityInitFailed, err)
		}
		o.mu.Lock()
		o.telemetry = tp
		o.telemetryOwned = true
		o.mu.Unlock()
	}

	// Step 2: Connect to the Spire Agent to get a mTLS configuration.
	log.Println("[Step 2/10] Connecting to Spire Agent to get mTLS configuration...")
	// With SPIRE enabled, every step below must give working mTLS, or the agent stops:
	// carrying on would send or accept mesh traffic in plain text. Setting
	// spire.disabled is the one way to run without it, for development.
	var serverTLS *tls.Config
	if o.config.Spire.Disabled {
		log.Println("[Step 2/10] WARNING: Spire mTLS disabled by configuration. Mesh traffic and the control plane connection are not encrypted, and callers are not authenticated.")
	} else {
		if !strings.HasPrefix(o.config.ControlPlane.Address, "https://") {
			return fmt.Errorf("%w: control plane address %q must start with https:// while SPIRE is enabled", domain.ErrSpireConnectionFailed, o.config.ControlPlane.Address)
		}
		if o.tlsFactory == nil {
			return fmt.Errorf("%w: TLS factory not configured", domain.ErrSpireConnectionFailed)
		}
		provider, closer, err := o.tlsFactory(ctx, o.config.Spire.SocketPath, o.config.Spire.ServerSVID)
		if err != nil {
			return fmt.Errorf("%w: %v", domain.ErrSpireConnectionFailed, err)
		}
		o.tlsProvider = provider
		o.tlsCloser = closer

		if err := o.checkNodeIdentity(provider); err != nil {
			return err
		}

		// Initialize Delegated Workload SVID Provider for impersonating calling services
		if o.svidProvider == nil && o.svidFactory != nil {
			adminSocket := o.config.Spire.AdminSocketPath
			if adminSocket == "" {
				adminSocket = o.config.Spire.SocketPath
			}
			trustDomain := o.config.Spire.TrustDomain
			var bundleSource x509bundle.Source
			if sp, ok := provider.(*spiffe.SpiffeTLSProvider); ok {
				bundleSource = sp.Source()
				if trustDomain == "" {
					trustDomain = sp.ServerSVID().TrustDomain().String()
				}
			}
			svidProv, svidCloser, err := o.svidFactory(ctx, adminSocket, bundleSource, trustDomain)
			if err != nil {
				return fmt.Errorf("%w: SPIRE Delegated Identity API: %w", domain.ErrSpireConnectionFailed, err)
			}
			o.svidProvider = svidProv
			o.svidCloser = svidCloser
			log.Println("[Step 2/10] Successfully initialized Delegated Workload SVID Provider.")
		}
		if o.svidProvider == nil {
			return fmt.Errorf("%w: no SPIRE Delegated Identity API is configured, so outgoing tunnels would have no identity", domain.ErrSpireConnectionFailed)
		}

		sp, ok := provider.(outbound.ServerTLSConfigProvider)
		if !ok {
			return fmt.Errorf("%w: the TLS provider cannot give a server configuration", domain.ErrSpireConnectionFailed)
		}
		serverTLS, err = sp.GetServerTLSConfig()
		if err == nil && serverTLS == nil {
			err = errors.New("empty configuration")
		}
		if err != nil {
			return fmt.Errorf("%w: server TLS configuration: %w", domain.ErrSpireConnectionFailed, err)
		}
		log.Println("[Step 2/10] Successfully obtained mTLS configuration from Spire Agent.")
	}

	if o.telemetry != nil {
		if sp, ok := o.tlsProvider.(*spiffe.SpiffeTLSProvider); ok {
			o.svidMonitor = oteltelemetry.NewSVIDMonitor(ctx, sp.Source(), o.telemetry.Metrics())
		}
		if dp, ok := o.svidProvider.(*spiffe.DelegatedWorkloadProvider); ok {
			dp.SetMetrics(o.telemetry.Metrics())
		}
	}

	// Step 3: Open the internal and external ports to listen for incoming connections.
	// - The next step must only run after this one succeeds.
	log.Println("[Step 3/10] Opening internal and external ports...")
	intLn, err := o.listenerOpener("tcp", o.config.Listeners.InternalAddr)
	if err != nil {
		return fmt.Errorf("%w: failed to open internal port %s: %v", domain.ErrPortBindFailed, o.config.Listeners.InternalAddr, err)
	}
	o.internalListener = intLn

	extLn, err := o.listenerOpener("tcp", o.config.Listeners.ExternalAddr)
	if err != nil {
		_ = intLn.Close()
		return fmt.Errorf("%w: failed to open external port %s: %v", domain.ErrPortBindFailed, o.config.Listeners.ExternalAddr, err)
	}
	o.externalListener = extLn

	log.Printf("[Step 3/10] Ports successfully opened: internal=%s, external=%s\n",
		intLn.Addr().String(), extLn.Addr().String())

	// Hand off listeners to proxy services
	o.router = proxy.NewRouterWithNode(o.config.ControlPlane.NodeID, o.config.ControlPlane.Target)
	if o.telemetry != nil {
		o.router.SetMetrics(o.telemetry.Metrics())
	}
	if err := o.router.SetRoutingConfig(o.config.Routing); err != nil {
		log.Printf("[Step 3/10] Warning: invalid routing configuration, using defaults: %v\n", err)
	}
	o.clientSideService = proxy.NewClientSideService(o.config.Listeners.InternalAddr, "", nil)
	o.clientSideService.SetRouter(o.router)
	o.clientSideService.SetNodeID(o.config.ControlPlane.NodeID)
	if o.telemetry != nil {
		o.clientSideService.SetTelemetry(o.telemetry)
	}
	if err := o.clientSideService.SetRoutingConfig(o.config.Routing); err != nil {
		log.Printf("[Step 3/10] Warning: invalid client routing configuration, using defaults: %v\n", err)
	}
	if o.svidProvider != nil {
		o.clientSideService.SetWorkloadSVIDProvider(o.svidProvider)
	}

	o.serverSideService = proxy.NewServerSideService(o.config.Listeners.ExternalAddr, serverTLS)
	o.serverSideService.SetNodeID(o.config.ControlPlane.NodeID)
	o.nodeGate = nodegate.New()
	o.clientSideService.SetNodeGate(o.nodeGate)
	o.serverSideService.SetNodeGate(o.nodeGate)
	if serverTLS != nil {
		// Answer as the destination service, never as the node (RFC-0007, E04-3).
		certs, ok := o.svidProvider.(outbound.WorkloadCertificateProvider)
		if !ok {
			_ = intLn.Close()
			_ = extLn.Close()
			return fmt.Errorf("%w: the SVID provider cannot give service certificates", domain.ErrSpireConnectionFailed)
		}
		o.serverSideService.SetServiceCertificates(serviceidentity.NewResolver(o.processFinder(), certs))
		nodes, err := o.nodeIdentities()
		if err != nil {
			_ = intLn.Close()
			_ = extLn.Close()
			return err
		}
		o.clientSideService.SetNodeProver(nodes)
		o.serverSideService.SetNodeVerifier(nodes)
		o.clientSideService.SetDisconnectExpired(o.config.Spire.DisconnectExpiredCert)
		o.serverSideService.SetDisconnectExpired(o.config.Spire.DisconnectExpiredCert)
	}
	if o.telemetry != nil {
		o.serverSideService.SetTelemetry(o.telemetry)
	}

	authzEngine, err := o.buildAuthzEngine()
	if err != nil {
		_ = intLn.Close()
		_ = extLn.Close()
		return fmt.Errorf("%w: %w", domain.ErrConfigLoadFailed, err)
	}
	o.mu.Lock()
	o.authzEngine = authzEngine
	o.mu.Unlock()
	o.serverSideService.SetAuthorizer(authzEngine)

	if httpBridge, err := o.buildHTTPBridge(); err != nil {
		_ = intLn.Close()
		_ = extLn.Close()
		return fmt.Errorf("%w: %w", domain.ErrConfigLoadFailed, err)
	} else if httpBridge != nil {
		if o.telemetry != nil {
			httpBridge.SetTelemetry(o.telemetry)
		}
		if o.config.Authorization.EnforceL7 && o.config.Authorization.NormalizedMode() != model.AuthzModeDisabled {
			httpBridge.SetAuthorizer(authzEngine)
		}
		o.clientSideService.SetHTTPBridge(httpBridge)
		o.serverSideService.SetHTTPBridge(httpBridge)
	}

	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		_ = o.clientSideService.Serve(ctx, o.internalListener)
	}()

	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		_ = o.serverSideService.Serve(ctx, o.externalListener)
	}()

	// Step 4: Connect to the Control Plane using the mTLS configuration from step 2.
	log.Println("[Step 4/10] Connecting to Control Plane using mTLS configuration...")
	cpClient := o.cpClientFactory(o.config.ControlPlane.Address, o.tlsProvider)
	o.controlPlaneClient = cpClient
	o.controlPlaneAgent = agent.NewControlPlaneAgentWithConfig(
		cpClient,
		o.config.ControlPlane.NodeID,
		o.config.ControlPlane.Target,
	)
	if o.retryInterval > 0 {
		o.controlPlaneAgent.SetRetryInterval(o.retryInterval)
	} else if o.config.ControlPlane.RetryInterval != "" {
		if d, err := time.ParseDuration(o.config.ControlPlane.RetryInterval); err == nil && d > 0 {
			o.controlPlaneAgent.SetRetryInterval(d)
		}
	}
	if len(o.config.ControlPlane.Labels) > 0 {
		o.controlPlaneAgent.SetLabels(o.config.ControlPlane.Labels)
	}

	prover, err := o.serviceProver()
	if err != nil {
		return err
	}
	if prover != nil {
		o.controlPlaneAgent.SetServiceProver(prover)
	}

	saver, err := o.configSaver()
	if err != nil {
		return err
	}

	// Step 5: Receive the inicial ScopeSnapshot and prepare routing config.
	snapshot, fromFile, err := o.initialConfig(ctx, saver)
	if err != nil {
		if ctx.Err() != nil {
			log.Println("Shutdown signal received before the agent had a configuration.")
			return nil
		}
		return err
	}
	o.router.ApplySnapshot(snapshot)
	o.nodeGate.ApplySnapshot(snapshot)
	if o.authzEngine != nil {
		o.authzEngine.ApplySnapshot(snapshot)
	}
	log.Printf("[Step 5/10] ScopeSnapshot processed: %d services, %d routes, %d authz policies, %d namespaces.\n",
		len(snapshot.Services), len(snapshot.Routes), len(snapshot.AuthzPolicies), len(snapshot.Namespaces))
	applied := func(applyErr error) {
		o.controlPlaneAgent.ConfirmConfig(ctx, applyErr)
		if saver != nil {
			saver.Changed()
		}
	}

	// subnetsErr is why the packet filter does not follow the configuration, or nil. It
	// is tried again with every message until it works. Only the goroutine that receives
	// the messages uses it.
	var subnetsErr error
	syncSubnets := func(source string) {
		if subnetsErr = o.syncPacketProcessorSubnets(o.router.Subnets()); subnetsErr != nil {
			log.Printf("Failed to update packet processor subnets from %s: %v\n", source, subnetsErr)
			subnetsErr = fmt.Errorf("update packet filter subnets: %w", subnetsErr)
		}
	}

	o.controlPlaneAgent.SetSnapshotHandler(func(newSnapshot *omnimeshv1.ScopeSnapshot) {
		log.Printf("Router: applying updated ScopeSnapshot received upon reconnect (%d services, %d routes, %d authz policies, %d namespaces)\n",
			len(newSnapshot.Services), len(newSnapshot.Routes), len(newSnapshot.AuthzPolicies), len(newSnapshot.Namespaces))
		o.router.ApplySnapshot(newSnapshot)
		o.nodeGate.ApplySnapshot(newSnapshot)
		if o.authzEngine != nil {
			o.authzEngine.ApplySnapshot(newSnapshot)
			o.serverSideService.PoliciesChanged()
		}
		syncSubnets("ScopeSnapshot")
		applied(subnetsErr)
	})

	// Step 6: Extract namespace subnets from the initial ScopeSnapshot.
	log.Println("[Step 6/10] Extracting namespace subnets from ScopeSnapshot...")
	subnets := o.router.Subnets()
	if err := validateSubnets(subnets); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrSubnetsConfigFailed, err)
	}
	log.Printf("[Step 6/10] Loaded %d namespace subnets from Control Plane: %v\n", len(subnets), subnets)

	// Step 7: Use packet processsor to configure packet filtering.
	log.Println("[Step 7/10] Using packet processor to configure packet filtering...")
	_, portStr, err := net.SplitHostPort(o.config.Listeners.InternalAddr)
	var internalPort uint16 = 15001
	if err == nil {
		if p, err := strconv.ParseUint(portStr, 10, 16); err == nil {
			internalPort = uint16(p)
		}
	}
	o.mu.Lock()
	o.internalPort = internalPort
	o.mu.Unlock()

	if o.processorFactory == nil {
		return fmt.Errorf("%w: processor factory not configured", domain.ErrPacketProcessorInitFailed)
	}
	if err := o.syncPacketProcessorSubnets(subnets); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrPacketProcessorInitFailed, err)
	}
	log.Println("[Step 7/10] Packet filtering configured and traffic capture active.")
	if saver != nil {
		saveCtx, stopSaving := context.WithCancel(ctx)
		defer stopSaving() // before Cleanup, which waits for the last save
		o.wg.Go(func() {
			saver.Run(saveCtx, savedconfig.Source{Config: o.currentConfig, Connected: o.controlPlaneAgent.Connected})
		})
	}
	if fromFile {
		o.controlPlaneAgent.StartOffline()
	} else {
		applied(nil)
	}

	// Step 8: Read from config and files what services to deploy.
	log.Println("[Step 8/10] Reading from config and files what services to deploy...")
	o.servicesToDeploy = append([]model.NodeServiceInfo(nil), o.config.Services...)
	if o.config.ServicesDir != "" {
		dirServices, err := model.ReadServicesFromDir(o.config.ServicesDir)
		if err != nil {
			log.Printf("[Step 8/10] Warning: failed to read services directory %q: %v\n", o.config.ServicesDir, err)
		} else {
			o.servicesToDeploy = model.MergeServices(o.servicesToDeploy, dirServices)
		}
	}
	log.Printf("[Step 8/10] Loaded %d services to deploy from config/files/directory.\n", len(o.servicesToDeploy))
	if o.serverSideService != nil {
		o.serverSideService.SetServices(o.servicesToDeploy)
	}

	// Step 9: Send and receive updates to/from Control Plane and update routing config and packet filtering.
	// - This should run until the application is stopped.
	log.Println("[Step 9/10] Sending and receiving updates to/from Control Plane...")
	if len(o.servicesToDeploy) > 0 {
		if err := o.controlPlaneAgent.SendDeployedServices(ctx, o.servicesToDeploy); err != nil {
			log.Printf("Warning: failed to send deployed services to Control Plane: %v\n", err)
		}
	}

	// Start dynamic service manager (directory watcher and health probers)
	var healthMetrics outbound.MetricRecorder
	if o.telemetry != nil {
		healthMetrics = o.telemetry.Metrics()
	}
	svcMgr := service.NewManager(service.ManagerConfig{
		ServicesDir:       o.config.ServicesDir,
		InitialServices:   o.servicesToDeploy,
		ControlPlaneAgent: o.controlPlaneAgent,
		Metrics:           healthMetrics,
		OnServicesChange: func(added, removed []model.NodeServiceInfo) {
			if o.serverSideService != nil {
				o.serverSideService.UpdateServices(added, removed)
			}
		},
	})
	o.mu.Lock()
	o.serviceManager = svcMgr
	o.mu.Unlock()

	if err := svcMgr.Start(ctx); err != nil {
		log.Printf("[Step 9/10] Warning: failed to start dynamic service manager: %v\n", err)
	}

	streamErrCh := make(chan error, 1)
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		err := o.controlPlaneAgent.StreamUpdates(ctx, func(update *omnimeshv1.ScopeUpdate) {
			o.router.ApplyUpdate(update)
			o.nodeGate.ApplyUpdate(update)
			if o.authzEngine != nil {
				o.authzEngine.ApplyUpdate(update)
				if affectsAuthorization(update) {
					o.serverSideService.PoliciesChanged()
				}
			}
			if len(update.Namespaces) > 0 || subnetsErr != nil {
				syncSubnets("ScopeUpdate")
			}
			applied(subnetsErr)
		})
		if err != nil && ctx.Err() == nil {
			streamErrCh <- err
		}
	}()

	o.mu.Lock()
	o.running = true
	o.mu.Unlock()
	log.Println("[Step 9/10] OmnimeshDP running and listening for updates. Ready to process traffic.")

	select {
	case <-ctx.Done():
		log.Println("Shutdown signal received.")
	case err := <-streamErrCh:
		log.Printf("Control Plane stream terminated with error: %v\n", err)
		if errors.Is(err, domain.ErrControlPlaneRefused) {
			return err
		}
	}

	// Step 10: Clean up and exit.
	log.Println("[Step 10/10] Cleaning up and exiting...")
	return nil
}

// affectsAuthorization reports whether update can change what the policies allow. Routes
// carry the labels of the calling services.
func affectsAuthorization(update *omnimeshv1.ScopeUpdate) bool {
	return len(update.AuthzPolicies)+len(update.Namespaces)+len(update.Services)+len(update.Routes) > 0
}

// configSaver returns what saves the configuration for the next start, or nil when that
// is turned off.
func (o *Orchestrator) configSaver() (*savedconfig.Saver, error) {
	if o.configStore == nil {
		return nil, nil
	}
	maxAge, err := o.config.ControlPlane.SavedConfigLimit()
	if err != nil {
		return nil, fmt.Errorf("%w: control_plane.saved_config_max_age: %w", domain.ErrConfigLoadFailed, err)
	}
	if maxAge == 0 {
		return nil, nil
	}
	saver := savedconfig.NewSaver(o.configStore, o.config.ControlPlane.NodeID, o.config.ControlPlane.Address, maxAge)
	o.controlPlaneAgent.SetRefusedHandler(saver.Forget)
	return saver, nil
}

// currentConfig returns the configuration in use, to be saved.
func (o *Orchestrator) currentConfig() *omnimeshv1.ScopeSnapshot {
	config := o.router.Config()
	if o.authzEngine != nil {
		config.AuthzPolicies = o.authzEngine.Policies()
	}
	return config
}

// initialConfig returns the first configuration of the agent. When the control plane
// cannot be reached, that is the saved one, and fromFile is true. Without a usable saved
// one it keeps trying to connect until ctx ends. It gives up when the control plane
// refuses the node.
func (o *Orchestrator) initialConfig(ctx context.Context, saver *savedconfig.Saver) (snapshot *omnimeshv1.ScopeSnapshot, fromFile bool, err error) {
	o.controlPlaneAgent.SetExternalAddr(o.config.Listeners.ExternalAddr)
	for first := true; ; first = false {
		snapshot, err = o.connectAndRegister(ctx)
		if err == nil {
			o.setWaitingErr(nil)
			return snapshot, false, nil
		}
		if ctx.Err() != nil {
			return nil, false, err
		}
		if errors.Is(err, domain.ErrControlPlaneRefused) {
			if saver != nil {
				saver.Forget()
			}
			return nil, false, err
		}
		if first && saver != nil {
			saved, age, loadErr := saver.Load()
			if loadErr == nil {
				log.Printf("[Step 5/10] WARNING: the control plane cannot be reached (%v). Starting with the saved configuration, which was current %v ago. The agent keeps trying to connect.\n",
					err, age.Round(time.Second))
				return saved, true, nil
			}
			log.Printf("[Step 5/10] Cannot start without the control plane: %v\n", loadErr)
		}
		o.setWaitingErr(err)
		log.Printf("[Step 5/10] WARNING: no configuration yet, the agent is not ready and keeps trying: %v\n", err)
		if !o.controlPlaneAgent.WaitRetry(ctx) {
			return nil, false, err
		}
	}
}

// connectAndRegister makes one attempt at steps 4 and 5.
func (o *Orchestrator) connectAndRegister(ctx context.Context) (*omnimeshv1.ScopeSnapshot, error) {
	if err := o.controlPlaneAgent.Connect(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrControlPlaneConnectionFailed, err)
	}
	log.Println("[Step 4/10] Successfully connected to Control Plane.")

	log.Println("[Step 5/10] Receiving initial ScopeSnapshot and preparing routing config...")
	snapshot, err := o.controlPlaneAgent.RegisterAndGetSnapshot(ctx, o.config.Listeners.ExternalAddr, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrInitialScopeSnapshotFailed, err)
	}
	return snapshot, nil
}

// setWaitingErr records why the agent has no configuration yet, or nil when it has.
func (o *Orchestrator) setWaitingErr(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.waitingErr = err
}

// Cleanup terminates all opened listeners, connections, and packet processors.
func (o *Orchestrator) Cleanup() {
	o.mu.Lock()
	if o.stopped {
		o.mu.Unlock()
		return
	}
	o.stopped = true
	o.running = false
	proc := o.packetProcessor
	procCancel := o.processorCancel
	svcMgr := o.serviceManager
	o.serviceManager = nil
	svidMon := o.svidMonitor
	o.svidMonitor = nil
	tp := o.telemetry
	tpOwned := o.telemetryOwned
	o.mu.Unlock()

	if svidMon != nil {
		svidMon.Stop()
	}
	if svcMgr != nil {
		_ = svcMgr.Close()
	}

	if procCancel != nil {
		procCancel()
	}
	if proc != nil {
		_ = proc.Close()
	}
	if o.internalListener != nil {
		_ = o.internalListener.Close()
	}
	if o.externalListener != nil {
		_ = o.externalListener.Close()
	}
	if o.controlPlaneAgent != nil {
		_ = o.controlPlaneAgent.Close()
	}
	if o.tlsCloser != nil {
		_ = o.tlsCloser.Close()
	}
	if o.svidCloser != nil {
		_ = o.svidCloser.Close()
	}

	done := make(chan struct{})
	go func() {
		o.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Println("Cleanup timeout exceeded while waiting for background goroutines.")
	}

	if tpOwned && tp != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := tp.Shutdown(shutCtx); err != nil {
			log.Printf("Observability shutdown error: %v\n", err)
		}
		cancel()
	}
}

// Telemetry returns the active TelemetryProvider used by the Orchestrator, or nil if disabled.
func (o *Orchestrator) Telemetry() outbound.TelemetryProvider {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.telemetry
}

// ServiceManager returns the dynamic ServiceManager used by the Orchestrator, or nil if not running.
func (o *Orchestrator) ServiceManager() *service.Manager {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.serviceManager
}

// WorkloadSVIDProvider returns the active WorkloadSVIDProvider used by the Orchestrator, or nil if none is running.
func (o *Orchestrator) WorkloadSVIDProvider() outbound.WorkloadSVIDProvider {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.svidProvider
}

// Router returns the mesh Router used by the Orchestrator.
func (o *Orchestrator) Router() *proxy.Router {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.router
}

// AuthzEngine returns the data plane authorization engine used by the Orchestrator.
func (o *Orchestrator) AuthzEngine() *authz.Engine {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.authzEngine
}

// Subnets returns a copy of the currently intercepted subnets.
func (o *Orchestrator) Subnets() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.currentSubnets...)
}

// PacketProcessor returns the currently active PacketProcessor, or nil if none is running.
func (o *Orchestrator) PacketProcessor() outbound.PacketProcessor {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.packetProcessor
}

// UpdateInterceptionSubnets replaces the intercepted subnets while running, without
// restarting the packet processor. It returns domain.ErrSubnetUpdateUnsupported if
// the active processor cannot be updated at runtime.
func (o *Orchestrator) UpdateInterceptionSubnets(subnets []string) error {
	o.processorMu.Lock()
	defer o.processorMu.Unlock()

	o.mu.Lock()
	processor := o.packetProcessor
	stopped := o.stopped
	o.mu.Unlock()

	if stopped || processor == nil {
		return fmt.Errorf("cannot update intercepted subnets: packet processor is not running")
	}
	updater, ok := processor.(outbound.SubnetUpdater)
	if !ok {
		return fmt.Errorf("%w: %T", domain.ErrSubnetUpdateUnsupported, processor)
	}
	if err := updater.UpdateSubnets(subnets); err != nil {
		return fmt.Errorf("failed to update intercepted subnets: %w", err)
	}

	o.mu.Lock()
	o.currentSubnets = normalizeSubnetList(subnets)
	o.mu.Unlock()
	log.Printf("Intercepted subnets updated: %v\n", subnets)
	return nil
}

// syncPacketProcessorSubnets updates the active packet processor to match the given
// namespace subnets. If the running processor implements outbound.SubnetUpdater, its
// subnets are updated in place; otherwise the processor is stopped and recreated via
// processorFactory with the new subnets (or stopped if subnets is empty).
func (o *Orchestrator) syncPacketProcessorSubnets(subnets []string) error {
	normalized := normalizeSubnetList(subnets)
	if err := validateSubnets(normalized); err != nil {
		return err
	}

	o.processorMu.Lock()
	defer o.processorMu.Unlock()

	o.mu.Lock()
	if o.stopped {
		o.mu.Unlock()
		return nil
	}
	currentProc := o.packetProcessor
	sameSubnets := slices.Equal(normalized, o.currentSubnets)
	o.mu.Unlock()

	if sameSubnets && (len(normalized) == 0 || currentProc != nil) {
		return nil
	}

	if len(normalized) == 0 {
		if currentProc != nil {
			if updater, ok := currentProc.(outbound.SubnetUpdater); ok {
				if err := updater.UpdateSubnets(nil); err != nil {
					err = fmt.Errorf("failed to clear intercepted subnets: %w", err)
					o.setInterceptionErr(err)
					return err
				}
				o.mu.Lock()
				o.currentSubnets = nil
				o.interceptionErr = nil
				o.mu.Unlock()
				log.Println("Intercepted subnets cleared (no active namespaces).")
				return nil
			}
			o.stopProcessorLocked()
		}
		o.mu.Lock()
		o.currentSubnets = nil
		o.interceptionErr = nil // nothing to capture
		o.mu.Unlock()
		log.Println("Packet processor idle (no active namespace subnets).")
		return nil
	}

	if currentProc != nil {
		if updater, ok := currentProc.(outbound.SubnetUpdater); ok {
			if err := updater.UpdateSubnets(normalized); err != nil {
				err = fmt.Errorf("failed to update intercepted subnets: %w", err)
				o.setInterceptionErr(err)
				return err
			}
			o.mu.Lock()
			o.currentSubnets = normalized
			o.interceptionErr = nil
			o.mu.Unlock()
			log.Printf("Intercepted subnets updated in-place: %v\n", normalized)
			return nil
		}
		o.stopProcessorLocked()
	}

	if err := o.startProcessorLocked(normalized); err != nil {
		return err
	}
	log.Printf("Packet processor configured with subnets: %v\n", normalized)
	return nil
}

// stopProcessorLocked stops and closes the currently running packet processor.
// Caller must hold o.processorMu.
func (o *Orchestrator) stopProcessorLocked() {
	o.mu.Lock()
	proc := o.packetProcessor
	cancel := o.processorCancel
	done := o.processorDone
	o.packetProcessor = nil
	o.processorCancel = nil
	o.processorDone = nil
	if proc != nil {
		o.interceptionErr = errors.New("traffic capture stopped")
	}
	svc := o.clientSideService
	o.mu.Unlock()

	if svc != nil {
		svc.SetPacketProcessor(nil)
	}
	if cancel != nil {
		cancel()
	}
	if proc != nil {
		_ = proc.Close()
	}
	if done != nil {
		<-done
	}
}

// startProcessorLocked creates and starts a new packet processor for the given subnets.
// Caller must hold o.processorMu.
func (o *Orchestrator) startProcessorLocked(subnets []string) error {
	o.mu.Lock()
	if o.stopped {
		o.mu.Unlock()
		return nil
	}
	factory := o.processorFactory
	interceptionType := o.config.Interception.Type
	internalPort := o.internalPort
	runCtx := o.runCtx
	svc := o.clientSideService
	o.mu.Unlock()

	if factory == nil {
		return fmt.Errorf("processor factory not configured")
	}

	processor, err := factory(interceptionType, subnets, internalPort)
	if err != nil {
		o.setInterceptionErr(err)
		return err
	}

	procCtx, procCancel := context.WithCancel(runCtx)
	procDone := make(chan struct{})

	o.mu.Lock()
	if o.stopped {
		o.mu.Unlock()
		procCancel()
		_ = processor.Close()
		return nil
	}
	o.packetProcessor = processor
	o.processorCancel = procCancel
	o.processorDone = procDone
	o.currentSubnets = append([]string(nil), subnets...)
	o.mu.Unlock()

	if svc != nil {
		svc.SetPacketProcessor(processor)
	}

	runErr := make(chan error, 1)
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		defer close(procDone)
		err := processor.Run(procCtx)
		if procCtx.Err() != nil {
			return
		}
		if err == nil {
			err = errors.New("packet processor stopped")
		}
		runErr <- err
		o.mu.Lock()
		if o.packetProcessor == processor && o.interceptionErr == nil {
			o.interceptionErr = fmt.Errorf("traffic capture stopped: %w", err)
			log.Printf("ERROR: traffic capture stopped, the agent is not ready: %v\n", err)
		}
		o.mu.Unlock()
	}()

	// Wait until traffic is really captured, so that the agent never reports success
	// while services are unprotected.
	ready := alreadyReady
	if reporter, ok := processor.(outbound.ReadinessReporter); ok {
		ready = reporter.Ready()
	}
	timer := time.NewTimer(o.interceptionStartTimeout)
	defer timer.Stop()
	select {
	case <-ready:
		o.setInterceptionErr(nil)
		return nil
	case err = <-runErr:
		err = fmt.Errorf("traffic capture failed to start: %w", err)
	case <-timer.C:
		err = fmt.Errorf("traffic capture did not start within %v", o.interceptionStartTimeout)
	case <-procCtx.Done():
		err = procCtx.Err()
	}
	o.stopProcessorLocked()
	o.setInterceptionErr(err)
	return err
}

// alreadyReady is the readiness of a processor that captures traffic once it exists.
var alreadyReady = func() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

func validateSubnets(subnets []string) error {
	for _, subnet := range subnets {
		if _, _, err := net.ParseCIDR(subnet); err != nil {
			return fmt.Errorf("invalid subnet CIDR %q: %w", subnet, err)
		}
	}
	return nil
}

func normalizeSubnetList(subnets []string) []string {
	if len(subnets) == 0 {
		return nil
	}
	cp := make([]string, 0, len(subnets))
	for _, s := range subnets {
		if s != "" {
			cp = append(cp, s)
		}
	}
	if len(cp) == 0 {
		return nil
	}
	slices.Sort(cp)
	return slices.Compact(cp)
}

func (o *Orchestrator) buildHTTPBridge() (*httpproxy.Bridge, error) {
	httpCfg := o.config.HTTP
	isZero := !httpCfg.Enabled &&
		httpCfg.SniffTimeout == "" &&
		httpCfg.MaxSniffBytes == 0 &&
		httpCfg.MaxHeaderBytes == 0 &&
		len(o.httpInterceptors) == 0
	if isZero {
		return nil, nil
	}
	return httpproxy.NewBridge(httpCfg, o.config.Spire.Disabled, o.httpInterceptors...)
}

func (o *Orchestrator) buildAuthzEngine() (*authz.Engine, error) {
	trustDomain := strings.TrimSpace(o.config.Authorization.TrustDomain)
	if trustDomain == "" {
		trustDomain = strings.TrimSpace(o.config.Spire.TrustDomain)
	}
	if trustDomain == "" {
		if sp, ok := o.tlsProvider.(*spiffe.SpiffeTLSProvider); ok {
			trustDomain = sp.ServerSVID().TrustDomain().String()
		} else if parsed, ok := model.ParseSPIFFEIdentity(o.config.Spire.ServerSVID); ok {
			trustDomain = parsed.TrustDomain
		}
	}

	opts := []authz.EngineOption{
		authz.WithAllowUnverifiedIdentity(o.config.Authorization.ShouldAllowUnverifiedIdentity(o.config.Spire.Disabled)),
	}
	if trustDomain != "" {
		opts = append(opts, authz.WithTrustDomain(trustDomain))
	}
	var combinedObs inbound.AuthzDecisionObserver
	if o.telemetry != nil {
		otelObs := oteltelemetry.NewAuthzObserver(o.telemetry.Metrics(), o.telemetry.Tracer())
		combinedObs = oteltelemetry.NewMultiAuthzObserver(otelObs, o.authzObserver)
		metrics := o.telemetry.Metrics()
		opts = append(opts, authz.WithPolicyCountObserver(func(count int) {
			metrics.RecordGauge(context.Background(), outbound.MetricAuthzPoliciesCached, float64(count))
		}))
	} else {
		combinedObs = o.authzObserver
	}
	if combinedObs != nil {
		opts = append(opts, authz.WithObserver(combinedObs))
	}

	return authz.NewEngine(o.config.Authorization, opts...)
}
