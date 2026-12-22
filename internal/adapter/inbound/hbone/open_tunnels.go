// SPDX-License-Identifier: GPL-3.0-or-later

package hbone

import (
	"context"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/inbound"
)

// A tunnel is authorized when it opens, but it can stay open for days. So the server checks
// its open tunnels again when the policies change, and closes those that are no longer
// allowed. Istio's ztunnel and Linkerd do the same.

const (
	// recheckDelay collects the changes that belong together, so that a half-applied one
	// does not close tunnels.
	recheckDelay = time.Second
	// recheckInterval is how often tunnels are checked without a change, because policies
	// can have a start and an end time.
	recheckInterval = time.Minute
)

// openTunnel is one tunnel that the server is serving.
type openTunnel struct {
	cancel context.CancelFunc
	w      http.ResponseWriter

	mu         sync.Mutex
	req        model.AuthzRequest
	decision   model.AuthzDecision
	authorized bool // req and decision are set
	missed     bool // a check happened before authorized was set
	rawTCP     bool // its bytes are copied without looking at HTTP requests
	closed     bool // by the server, because it is no longer allowed
	ended      bool // the handler is about to return, so w must not be used
}

// authorize stores the first decision. It reports whether the policies may have changed
// since that was made.
func (t *openTunnel) authorize(req model.AuthzRequest, decision model.AuthzDecision) (checkAgain bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.req, t.decision, t.authorized = req, decision, true
	return t.missed
}

// allowRawTCP is called before the bytes of the tunnel are copied without looking at HTTP
// requests. It reports whether the policies allow that.
func (t *openTunnel) allowRawTCP() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rawTCP = true
	return !t.decision.RequiresL7 && !t.closed
}

// recheck asks authorizer again and closes the tunnel if it is no longer allowed.
func (t *openTunnel) recheck(ctx context.Context, authorizer inbound.Authorizer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.authorized {
		t.missed = true
		return
	}
	if t.closed || t.ended {
		return
	}
	t.decision = authorizer.RecheckConnection(ctx, t.req, t.decision)
	t.req.LastSourceLabels = t.decision.SourceLabels
	reason := string(t.decision.Reason)
	if t.decision.Allowed {
		if !t.decision.RequiresL7 || !t.rawTCP {
			return
		}
		// The policy now looks at HTTP requests, which is not possible in this tunnel.
		reason = string(model.AuthzReasonL7Required)
	}
	log.Printf("Closing the open tunnel from %s (%s) to %s/%s: the policies no longer allow it (reason=%s, policy=%q)\n",
		t.req.CallerIdentity, t.req.SourceAddr, t.req.DestNamespace, t.req.DestServiceName, reason, t.decision.MatchedPolicy)
	t.closeLocked()
}

// close closes the tunnel, unless it already ends.
func (t *openTunnel) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.closed && !t.ended {
		t.closeLocked()
	}
}

// closeLocked resets the HTTP/2 stream (RFC 9113 section 8.5), so the caller does not take the end for a complete
// transfer. It also stops writes that wait for the caller to read.
func (t *openTunnel) closeLocked() {
	t.closed = true
	t.cancel()
	if err := http.NewResponseController(t.w).SetWriteDeadline(time.Unix(1, 0)); err != nil {
		log.Printf("Could not reset the tunnel from %s: %v\n", t.req.SourceAddr, err)
	}
}

func (t *openTunnel) wasClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// openTunnels are all tunnels that the server is serving.
type openTunnels struct {
	mu      sync.Mutex
	tunnels map[*openTunnel]struct{}
}

// add registers the tunnel of w. Its context ends when the tunnel is closed. The handler
// must call end before it returns.
func (o *openTunnels) add(ctx context.Context, w http.ResponseWriter) (_ context.Context, t *openTunnel, end func()) {
	ctx, cancel := context.WithCancel(ctx)
	t = &openTunnel{cancel: cancel, w: w}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.tunnels == nil {
		o.tunnels = make(map[*openTunnel]struct{})
	}
	o.tunnels[t] = struct{}{}
	return ctx, t, func() {
		o.mu.Lock()
		delete(o.tunnels, t)
		o.mu.Unlock()
		t.mu.Lock()
		t.ended = true
		t.mu.Unlock()
		cancel()
	}
}

func (o *openTunnels) all() []*openTunnel {
	o.mu.Lock()
	defer o.mu.Unlock()
	all := make([]*openTunnel, 0, len(o.tunnels))
	for t := range o.tunnels {
		all = append(all, t)
	}
	return all
}

// PoliciesChanged makes the server check its open tunnels again a moment later. It does not
// block.
func (s *Server) PoliciesChanged() {
	select {
	case s.policiesChanged <- struct{}{}:
	default: // a check is already due
	}
}

// recheckTunnels checks all open tunnels.
func (s *Server) recheckTunnels(ctx context.Context) {
	s.cfgMu.RLock()
	authorizer := s.authorizer
	s.cfgMu.RUnlock()
	if authorizer == nil {
		return
	}
	for _, t := range s.tunnels.all() {
		t.recheck(ctx, authorizer)
	}
}

// recheckLoop calls recheck after each change and regularly, until ctx ends.
func recheckLoop(ctx context.Context, changed <-chan struct{}, recheck func()) {
	ticker := time.NewTicker(recheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-changed:
			select {
			case <-ctx.Done():
				return
			case <-time.After(recheckDelay):
			}
			// Changes until now are part of this check.
			select {
			case <-changed:
			default:
			}
		}
		recheck()
	}
}
