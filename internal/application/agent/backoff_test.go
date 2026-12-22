// SPDX-License-Identifier: GPL-3.0-or-later

package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

func TestRetryWait(t *testing.T) {
	tests := []struct {
		first   time.Duration
		attempt int
		bound   time.Duration
	}{
		{5 * time.Second, 1, 5 * time.Second},
		{5 * time.Second, 2, 10 * time.Second},
		{5 * time.Second, 4, 40 * time.Second},
		{5 * time.Second, 5, time.Minute},
		{5 * time.Second, 1 << 30, time.Minute},
		{2 * time.Minute, 1, 2 * time.Minute},
		{2 * time.Minute, 9, 2 * time.Minute},
	}
	for _, tt := range tests {
		lowest, highest := tt.bound, time.Duration(0)
		for range 2000 {
			wait := retryWait(tt.first, tt.attempt)
			if wait < tt.bound/2-1 || wait > tt.bound {
				t.Fatalf("retryWait(%v, %d) = %v, want between %v and %v", tt.first, tt.attempt, wait, tt.bound/2, tt.bound)
			}
			lowest, highest = min(lowest, wait), max(highest, wait)
		}
		if spread := highest - lowest; spread < tt.bound*4/10 {
			t.Errorf("retryWait(%v, %d) spreads agents over only %v", tt.first, tt.attempt, spread)
		}
	}
}

// silentClient accepts connections, and answers a registration only when it is closed.
type silentClient struct {
	outbound.ControlPlaneClient
	closed chan struct{}
}

func (c *silentClient) RegisterAndGetSnapshot(context.Context, *model.NodeRegistration) (*omnimeshv1.ScopeSnapshot, error) {
	<-c.closed
	return nil, errors.New("closed")
}

func (c *silentClient) Close() error {
	close(c.closed)
	return nil
}

// A control plane that accepts connections but never answers counts as unreachable.
func TestRegister_GivesUpWithoutAnAnswer(t *testing.T) {
	a := NewControlPlaneAgentWithConfig(&silentClient{closed: make(chan struct{})}, "node-a", "")
	a.registerTimeout = 10 * time.Millisecond
	_, err := a.RegisterAndGetSnapshot(context.Background(), "10.0.0.1:15008", nil)
	if err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Errorf("RegisterAndGetSnapshot() error = %v, want that it did not answer", err)
	}
	if a.Connected() {
		t.Error("the agent says that it is connected")
	}
}

// droppingClient accepts every registration and then ends the stream.
type droppingClient struct {
	recordingClient
	streams int
}

func (c *droppingClient) StreamUpdates(ctx context.Context, _ func(*omnimeshv1.ScopeUpdate)) error {
	c.streams++
	if c.streams == 4 {
		<-ctx.Done()
	}
	return errors.New("dropped")
}

// Only a connection that lasted starts the waits again.
func TestStreamUpdates_ShortConnectionsKeepWaitsGrowing(t *testing.T) {
	a := NewControlPlaneAgentWithConfig(&droppingClient{}, "node-a", "")
	a.SetRetryInterval(time.Millisecond)
	if _, err := a.RegisterAndGetSnapshot(context.Background(), "10.0.0.1:15008", nil); err != nil {
		t.Fatal(err)
	}
	a.attempts = 7
	a.connectedAt = time.Now().Add(-stableAfter)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = a.StreamUpdates(ctx, nil)
	if a.attempts != 3 {
		t.Errorf("attempts = %d, want 3: reset after the long connection and not after the short ones", a.attempts)
	}
}
