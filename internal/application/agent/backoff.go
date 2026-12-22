// SPDX-License-Identifier: GPL-3.0-or-later

package agent

import (
	"context"
	"log"
	"math/rand/v2"
	"time"
)

const (
	defaultRetryInterval = 5 * time.Second
	// maxRetryInterval is the longest wait between two connection attempts, unless the
	// configured first wait is longer.
	maxRetryInterval = 60 * time.Second
	// stableAfter is how long a connection must last before the next loss starts with
	// the first wait again. Shorter ones count as failed attempts, so that a control
	// plane that drops agents right away is not flooded by them.
	stableAfter = 60 * time.Second
	// registerTimeout is how long the control plane may take to answer a registration.
	registerTimeout = 30 * time.Second
)

// retryWait returns how long to wait before connection attempt n, counted from 1. The
// upper bound starts at first and doubles up to maxRetryInterval. A random part of up
// to half of it spreads agents that lost the control plane at the same moment.
func retryWait(first time.Duration, n int) time.Duration {
	bound := max(first, 1)
	limit := max(first, maxRetryInterval)
	for ; n > 1 && bound < limit; n-- {
		bound *= 2
	}
	bound = min(bound, limit)
	return bound - rand.N(bound/2+1)
}

// WaitRetry waits before the next connection attempt, longer after each failure. It
// returns false when the agent was closed or ctx ended, and no attempt should follow.
func (a *ControlPlaneAgent) WaitRetry(ctx context.Context) bool {
	a.mu.Lock()
	a.attempts++
	attempt := a.attempts
	first := a.retryInterval
	a.mu.Unlock()
	if first <= 0 {
		first = defaultRetryInterval
	}

	wait := retryWait(first, attempt)
	log.Printf("[ControlPlaneAgent] Waiting %v before connection attempt %d...\n", wait.Round(time.Millisecond), attempt)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		log.Println("[ControlPlaneAgent] Context cancelled while waiting to connect.")
	case <-a.closeCh:
		log.Println("[ControlPlaneAgent] Agent closed while waiting to connect.")
	}
	return false
}
