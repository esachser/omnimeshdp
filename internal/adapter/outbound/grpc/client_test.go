// SPDX-License-Identifier: GPL-3.0-or-later

package grpc

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeControlPlane sends the messages with the given versions to every agent that
// registers, and passes on what agents send.
type fakeControlPlane struct {
	omnimeshv1.UnimplementedAgentServiceServer
	versions []uint64 // the first one is the snapshot
	refusal  error    // answers a registration, if set
	received chan *omnimeshv1.AgentStreamRequest
}

func (f *fakeControlPlane) AgentStream(stream omnimeshv1.AgentService_AgentStreamServer) error {
	reg, err := stream.Recv()
	if err != nil {
		return err
	}
	f.received <- reg
	if f.refusal != nil {
		return f.refusal
	}
	for i, version := range f.versions {
		msg := &omnimeshv1.AgentStreamResponse{Version: version}
		if i == 0 {
			msg.Payload = &omnimeshv1.AgentStreamResponse_ScopeSnapshot{ScopeSnapshot: &omnimeshv1.ScopeSnapshot{}}
		} else {
			msg.Payload = &omnimeshv1.AgentStreamResponse_ScopeUpdate{ScopeUpdate: &omnimeshv1.ScopeUpdate{}}
		}
		if err := stream.Send(msg); err != nil {
			return err
		}
	}
	for {
		msg, err := stream.Recv()
		if err != nil {
			return err
		}
		f.received <- msg
	}
}

func startFakeControlPlane(t *testing.T, versions ...uint64) (*fakeControlPlane, *Client) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cp := &fakeControlPlane{versions: versions, received: make(chan *omnimeshv1.AgentStreamRequest, 100)}
	server := grpc.NewServer()
	omnimeshv1.RegisterAgentServiceServer(server, cp)
	go func() { _ = server.Serve(listener) }()
	client := NewClient(listener.Addr().String(), nil)
	t.Cleanup(func() {
		_ = client.Close()
		server.Stop()
	})
	return cp, client
}

func (f *fakeControlPlane) next(t *testing.T) *omnimeshv1.AgentStreamRequest {
	t.Helper()
	select {
	case msg := <-f.received:
		return msg
	case <-time.After(5 * time.Second):
		t.Fatal("the control plane received nothing")
		return nil
	}
}

func register(t *testing.T, ctx context.Context, client *Client) {
	t.Helper()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	if _, err := client.RegisterAndGetSnapshot(ctx, &model.NodeRegistration{NodeID: "node-a"}); err != nil {
		t.Fatalf("RegisterAndGetSnapshot() error = %v", err)
	}
}

func TestClient_ConfirmsConfig(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cp, client := startFakeControlPlane(t, 1, 2, 3)

	// The versions start again with every connection.
	for range 2 {
		register(t, ctx, client)
		if !cp.next(t).GetRegisterNode().GetConfirmsConfig() {
			t.Error("the registration does not say that the agent confirms its configuration")
		}
		if err := client.ConfirmConfig(ctx, nil); err != nil {
			t.Fatalf("ConfirmConfig() error = %v", err)
		}
		streamCtx, stop := context.WithCancel(ctx)
		stopped := make(chan error, 1)
		go func() {
			stopped <- client.StreamUpdates(streamCtx, func(*omnimeshv1.ScopeUpdate) {
				_ = client.ConfirmConfig(ctx, errors.New("no driver"))
			})
		}()
		for want := uint64(1); want <= 3; want++ {
			got := cp.next(t).GetConfigConfirmation()
			if got.GetVersion() != want || (got.GetError() == "no driver") != (want > 1) {
				t.Errorf("confirmation = %v, want version %d", got, want)
			}
		}
		stop()
		_ = client.Close()
		<-stopped
	}
}

// An agent that misses a message must not go on, because its configuration would stay
// incomplete.
func TestClient_MissingMessage(t *testing.T) {
	tests := []struct {
		name     string
		versions []uint64
		applied  int
	}{
		{"one is missing", []uint64{1, 2, 4}, 1},
		{"one comes twice", []uint64{1, 2, 2}, 1},
		{"one has no number", []uint64{1, 2, 0, 4}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, client := startFakeControlPlane(t, tt.versions...)
			register(t, ctx, client)
			applied := 0
			err := client.StreamUpdates(ctx, func(*omnimeshv1.ScopeUpdate) { applied++ })
			if !errors.Is(err, domain.ErrConfigMissed) {
				t.Errorf("StreamUpdates() error = %v, want ErrConfigMissed", err)
			}
			if applied != tt.applied {
				t.Errorf("%d updates were applied, want %d", applied, tt.applied)
			}
		})
	}
}

// An older control plane numbers nothing and does not know confirmations.
func TestClient_OlderControlPlane(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cp, client := startFakeControlPlane(t, 0, 0, 0)
	register(t, ctx, client)
	cp.next(t)
	streamCtx, stop := context.WithCancel(ctx)
	defer stop()
	applied := make(chan error, 2)
	go func() {
		_ = client.StreamUpdates(streamCtx, func(*omnimeshv1.ScopeUpdate) { applied <- client.ConfirmConfig(ctx, nil) })
	}()
	for range 2 {
		if err := <-applied; err != nil {
			t.Errorf("ConfirmConfig() error = %v", err)
		}
	}
	// The health report must be the first thing that arrives after the registration.
	if err := client.SendHealthReport(ctx, &omnimeshv1.HealthReport{ServiceName: "svc"}); err != nil {
		t.Fatal(err)
	}
	if msg := cp.next(t); msg.GetHealthReport() == nil {
		t.Errorf("the older control plane received %v, want only the health report", msg)
	}
}

// Only an answer that says that the node is not accepted is a refusal. After other
// errors the agent may work with its saved configuration.
func TestClient_Refusal(t *testing.T) {
	tests := []struct {
		code codes.Code
		want bool
	}{
		{codes.PermissionDenied, true},
		{codes.Unauthenticated, true},
		{codes.InvalidArgument, true},
		{codes.Internal, false}, // its storage does not answer
		{codes.Unavailable, false},
		{codes.Aborted, false},
	}
	for _, tt := range tests {
		t.Run(tt.code.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cp, client := startFakeControlPlane(t)
			cp.refusal = status.Error(tt.code, "register node")
			if err := client.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			_, err := client.RegisterAndGetSnapshot(ctx, &model.NodeRegistration{NodeID: "node-a"})
			if err == nil || errors.Is(err, domain.ErrControlPlaneRefused) != tt.want {
				t.Errorf("RegisterAndGetSnapshot() error = %v, want a refusal: %v", err, tt.want)
			}
		})
	}

	// Nobody listens at all.
	_, client := startFakeControlPlane(t)
	client.addr = "127.0.0.1:1"
	if err := client.Connect(context.Background()); err == nil || errors.Is(err, domain.ErrControlPlaneRefused) {
		t.Errorf("Connect() error = %v, want one that is not a refusal", err)
	}
}
