// SPDX-License-Identifier: GPL-3.0-or-later

package domain

import (
	"errors"
	"fmt"
	"net/http"
)

var (
	// ErrCallerNotFound indicates caller information could not be resolved.
	ErrCallerNotFound = errors.New("caller information not found")

	// ErrPacketNotFound indicates the intercepted packet was not found in the state table.
	ErrPacketNotFound = errors.New("packet not found in state table")

	// ErrDriverUnavailable indicates the kernel driver or library could not be opened.
	ErrDriverUnavailable = errors.New("packet interception driver unavailable")

	// ErrTunnelFailed indicates failure to establish an HBONE overlay tunnel.
	ErrTunnelFailed = errors.New("failed to establish HBONE tunnel")

	// ErrDestinationIdentityUnknown means an mTLS tunnel was requested without the
	// destination service's SPIFFE ID, so the receiving agent could not be verified.
	ErrDestinationIdentityUnknown = errors.New("destination service identity unknown")

	// ErrDestinationIdentityMismatch means the receiving agent did not present the
	// destination service's SPIFFE ID.
	ErrDestinationIdentityMismatch = errors.New("destination did not present the service's identity")

	// ErrNoServiceForSNI means the receiving agent has no local service whose
	// process holds the identity the caller asked for.
	ErrNoServiceForSNI = errors.New("no local service holds the requested identity")

	// ErrNoTrustBundle means mTLS was requested without a trust bundle to verify
	// the peer with.
	ErrNoTrustBundle = errors.New("no trust bundle to verify the peer")

	// ErrInvalidDestination indicates missing or malformed real destination header.
	ErrInvalidDestination = errors.New("invalid or missing destination header")

	// ErrSubnetUpdateUnsupported indicates the active packet processor cannot change intercepted subnets at runtime.
	ErrSubnetUpdateUnsupported = errors.New("packet processor does not support runtime subnet updates")

	// ErrSVIDNotFound indicates that no SVID could be resolved for the calling process.
	ErrSVIDNotFound = errors.New("no SVID found for process")

	// ErrAmbiguousIdentity means the calling process matches the SPIRE selectors of
	// more than one identity, so the agent cannot tell which service is calling.
	ErrAmbiguousIdentity = errors.New("process holds more than one identity")

	// ErrDelegatedIdentityFailed indicates failure to communicate with SPIRE delegated identity API.
	ErrDelegatedIdentityFailed = errors.New("failed to acquire delegated identity from spire")

	// Routing and tunnel failover errors per spec/routing.md
	ErrNoRoute              = errors.New("no route found for destination")
	ErrNoHealthyEndpoints   = errors.New("no healthy endpoints available")
	ErrNoMatchingEndpoints  = errors.New("no endpoints match traffic policy routes")
	ErrNoAvailableEndpoints = errors.New("no untried endpoints remaining")
	ErrBadGateway           = errors.New("peer agent failed to connect to target service (502 Bad Gateway)")
	ErrRetriesExhausted     = errors.New("routing retries exhausted")

	// Startup step errors per spec/run-start.md
	ErrConfigLoadFailed      = errors.New("step 1 failed: could not load configuration")
	ErrSpireConnectionFailed = errors.New("step 2 failed: could not connect to spire agent for mTLS")
	// ErrNodeIdentityMismatch means the agent's own SVID is not the identity of its
	// configured node id, so the control plane would refuse it (RFC-0007).
	ErrNodeIdentityMismatch = errors.New("step 2 failed: the agent's SVID does not name its node id")
	// ErrInvalidNodeID means the configured node id cannot be part of a SPIFFE ID.
	ErrInvalidNodeID = errors.New("invalid node id")
	// ErrInvalidNodeProof means that a caller did not prove on which node it runs.
	ErrInvalidNodeProof = errors.New("the proof of the calling node is not valid")
	// ErrInvalidNodeIdentityTemplate means control_plane.node_spiffe_id_template is unusable.
	ErrInvalidNodeIdentityTemplate  = errors.New("invalid node SPIFFE ID template")
	ErrPortBindFailed               = errors.New("step 3 failed: could not open internal/external ports")
	ErrControlPlaneConnectionFailed = errors.New("step 4 failed: could not connect to control plane")
	ErrInitialScopeSnapshotFailed   = errors.New("step 5 failed: could not receive initial scope snapshot")
	ErrSubnetsConfigFailed          = errors.New("step 6 failed: invalid or missing namespace subnets")
	ErrPacketProcessorInitFailed    = errors.New("step 7 failed: could not configure packet processor filtering")
	ErrDeployServicesFailed         = errors.New("step 8 failed: could not read services to deploy")
	ErrControlPlaneStreamingFailed  = errors.New("step 9 failed: control plane streaming interrupted")

	// ErrConfigMissed means that a message from the control plane never arrived, so the
	// configuration may be incomplete until a new snapshot is received.
	ErrConfigMissed = errors.New("a configuration message from the control plane is missing")
	// ErrControlPlaneRefused means that the control plane answered and does not accept
	// this node. Being unreachable, or having a problem of its own, is not a refusal.
	ErrControlPlaneRefused = errors.New("the control plane refuses this node")
	// ErrNodeBlocked means that an operator blocked the node on the other side.
	ErrNodeBlocked = errors.New("the node is blocked")
	// ErrNoSavedConfig means that no configuration was saved yet.
	ErrNoSavedConfig = errors.New("no saved configuration")
	// ErrSavedConfigUnusable means that there is a saved configuration that must not be
	// used, for example because it is too old or others could have changed it.
	ErrSavedConfigUnusable = errors.New("the saved configuration cannot be used")

	// HTTP L7 inspection/injection errors per spec/http-headers.md
	ErrInvalidHTTPConfig = errors.New("invalid HTTP L7 configuration")
	ErrInvalidHeader     = errors.New("invalid HTTP header")

	// Authorization errors per spec/authorization.md
	ErrForbidden          = errors.New("access denied by authorization policy (403 Forbidden)")
	ErrInvalidAuthzConfig = errors.New("invalid authorization configuration")
	ErrUnauthorized       = errors.New("caller identity is missing or unverified")

	// Observability errors per spec/observability.md
	ErrInvalidObservabilityConfig = errors.New("invalid observability configuration")
	ErrObservabilityInitFailed    = errors.New("failed to initialize observability pipeline")
)

// HTTPRejectError may be returned by an HTTP request interceptor to reject a request
// immediately with an HTTP status code, message, and optional response headers.
type HTTPRejectError struct {
	StatusCode int
	Message    string
	Headers    http.Header
	Trailers   http.Header
	OmitBody   bool
}

// Error implements the error interface.
func (e *HTTPRejectError) Error() string {
	status := e.StatusCode
	if status <= 0 {
		status = http.StatusForbidden
	}
	if e.Message != "" {
		return fmt.Sprintf("request rejected with status %d: %s", status, e.Message)
	}
	return fmt.Sprintf("request rejected with status %d", status)
}

// TunnelStatusError represents a non-200 HTTP status returned by a peer agent
// during HBONE CONNECT handshake.
type TunnelStatusError struct {
	StatusCode int
}

// Error implements the error interface.
func (e *TunnelStatusError) Error() string {
	return fmt.Sprintf("%s: status %d", ErrTunnelFailed.Error(), e.StatusCode)
}

// Is allows matching against ErrTunnelFailed, ErrBadGateway (HTTP 502), and ErrForbidden (HTTP 403).
func (e *TunnelStatusError) Is(target error) bool {
	if target == ErrTunnelFailed {
		return true
	}
	if e.StatusCode == http.StatusBadGateway && target == ErrBadGateway {
		return true
	}
	if e.StatusCode == http.StatusForbidden && target == ErrForbidden {
		return true
	}
	return false
}
