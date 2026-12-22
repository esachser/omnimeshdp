// SPDX-License-Identifier: GPL-3.0-or-later

package grpc

import (
	"context"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

var _ outbound.ControlPlaneClient = (*Client)(nil)

// Client handles bidirectional gRPC communication with omnimeshcontrol.
type Client struct {
	addr              string
	tlsConfigProvider outbound.TLSConfigProvider
	conn              *grpc.ClientConn
	stream            omnimeshv1.AgentService_AgentStreamClient
	mu                sync.Mutex
	sendMu            sync.Mutex
	onSnapshot        func(*omnimeshv1.ScopeSnapshot)
	// received is the version of the last message of the current stream, or 0 when the
	// control plane does not number them.
	received uint64
}

// NewClient constructs a new control plane gRPC client.
func NewClient(addr string, tlsConfigProvider outbound.TLSConfigProvider) *Client {
	return &Client{
		addr:              addr,
		tlsConfigProvider: tlsConfigProvider,
	}
}

// SetSnapshotHandler registers a callback invoked when a ScopeSnapshot is received during streaming.
func (c *Client) SetSnapshotHandler(handler func(*omnimeshv1.ScopeSnapshot)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onSnapshot = handler
}

// Connect dials the control plane and establishes the bidirectional AgentStream.
func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.stream = nil
	}

	log.Printf("Connecting to Control Plane at %s...\n", c.addr)

	var dialOpt grpc.DialOption
	targetAddr := c.addr

	if strings.HasPrefix(targetAddr, "https://") {
		targetAddr = strings.TrimPrefix(targetAddr, "https://")
		if c.tlsConfigProvider == nil {
			return fmt.Errorf("tlsConfigProvider is required for https connection")
		}
		tlsConfig, err := c.tlsConfigProvider.GetTLSConfig()
		if err != nil {
			return fmt.Errorf("failed to get TLS config: %w", err)
		}
		dialOpt = grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig))
	} else if strings.HasPrefix(targetAddr, "http://") {
		targetAddr = strings.TrimPrefix(targetAddr, "http://")
		dialOpt = grpc.WithTransportCredentials(insecure.NewCredentials())
	} else {
		// Default to insecure for local development
		dialOpt = grpc.WithTransportCredentials(insecure.NewCredentials())
	}

	conn, err := grpc.NewClient(targetAddr, dialOpt)
	if err != nil {
		return fmt.Errorf("failed to dial Control Plane (%s): %w", c.addr, err)
	}

	grpcClient := omnimeshv1.NewAgentServiceClient(conn)
	stream, err := grpcClient.AgentStream(ctx)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("failed to establish AgentStream with Control Plane: %w", err)
	}

	c.conn = conn
	c.stream = stream
	c.received = 0
	log.Println("Bidirectional gRPC stream established with Control Plane.")
	return nil
}

// RegisterAndGetSnapshot sends node registration and waits for the initial ScopeSnapshot.
func (c *Client) RegisterAndGetSnapshot(ctx context.Context, reg *model.NodeRegistration) (*omnimeshv1.ScopeSnapshot, error) {
	c.mu.Lock()
	stream := c.stream
	c.mu.Unlock()

	if stream == nil {
		return nil, fmt.Errorf("stream is not connected")
	}

	initReq := &omnimeshv1.AgentStreamRequest{
		Payload: &omnimeshv1.AgentStreamRequest_RegisterNode{
			RegisterNode: &omnimeshv1.RegisterNodeRequest{
				NodeId:   reg.NodeID,
				Platform: reg.Platform,
				Addr:     reg.Addr,
				Labels:   reg.Labels,
				Services: servicesToProto(reg.Services),
				Target:   reg.Target,

				ConfirmsConfig: true,
			},
		},
	}

	c.sendMu.Lock()
	err := stream.Send(initReq)
	c.sendMu.Unlock()
	// io.EOF means that the control plane ended the stream. Recv below says why.
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("failed to send RegisterNode request: %w", err)
	}
	log.Println("Sent initial RegisterNode request to Control Plane.")

	for {
		resp, err := stream.Recv()
		if err != nil {
			return nil, fmt.Errorf("failed to receive initial ScopeSnapshot: %w", asRefusal(err))
		}
		if err := c.countMessage(resp.Version); err != nil {
			return nil, err
		}

		switch payload := resp.Payload.(type) {
		case *omnimeshv1.AgentStreamResponse_ScopeSnapshot:
			log.Printf("Initial ScopeSnapshot received with %d services, %d routes\n",
				len(payload.ScopeSnapshot.Services), len(payload.ScopeSnapshot.Routes))
			return payload.ScopeSnapshot, nil
		case *omnimeshv1.AgentStreamResponse_ScopeUpdate:
			log.Println("Ignoring ScopeUpdate received before initial ScopeSnapshot.")
		default:
			return nil, fmt.Errorf("unexpected initial message from Control Plane: %T", resp.Payload)
		}
	}
}

// asRefusal marks the errors with which the control plane says that it does not accept
// this node. Others, such as Internal when its storage is down, can solve themselves.
func asRefusal(err error) error {
	switch status.Code(err) {
	case codes.PermissionDenied, codes.Unauthenticated, codes.InvalidArgument:
		return fmt.Errorf("%w: %w", domain.ErrControlPlaneRefused, err)
	default:
		return err
	}
}

func servicesToProto(services []model.NodeServiceInfo) []*omnimeshv1.NodeServiceInfo {
	out := make([]*omnimeshv1.NodeServiceInfo, len(services))
	for i, s := range services {
		out[i] = &omnimeshv1.NodeServiceInfo{
			Namespace:     s.Namespace,
			Name:          s.Name,
			Id:            s.ID,
			Labels:        s.Labels,
			IdentityToken: s.IdentityToken,
		}
	}
	return out
}

// SendServiceUpdates sends added and removed service definitions to the control plane.
func (c *Client) SendServiceUpdates(ctx context.Context, added, removed []model.NodeServiceInfo) error {
	c.mu.Lock()
	stream := c.stream
	c.mu.Unlock()

	if stream == nil {
		return fmt.Errorf("stream is not connected")
	}

	addedProto := servicesToProto(added)
	removedProto := servicesToProto(removed)

	req := &omnimeshv1.AgentStreamRequest{
		Payload: &omnimeshv1.AgentStreamRequest_UpdateNodeServices{
			UpdateNodeServices: &omnimeshv1.UpdateNodeServicesRequest{
				AddedServices:   addedProto,
				RemovedServices: removedProto,
			},
		},
	}

	c.sendMu.Lock()
	err := stream.Send(req)
	c.sendMu.Unlock()
	if err != nil {
		return fmt.Errorf("failed to send UpdateNodeServices request: %w", err)
	}
	log.Printf("Sent UpdateNodeServices (%d added, %d removed) to Control Plane.\n", len(addedProto), len(removedProto))
	return nil
}

// SendUpdateServices sends updated service definitions to the control plane (added only).
func (c *Client) SendUpdateServices(ctx context.Context, services []model.NodeServiceInfo) error {
	return c.SendServiceUpdates(ctx, services, nil)
}

// SendHealthReport sends a health status report to the control plane.
func (c *Client) SendHealthReport(ctx context.Context, report *omnimeshv1.HealthReport) error {
	c.mu.Lock()
	stream := c.stream
	c.mu.Unlock()

	if stream == nil {
		return fmt.Errorf("stream is not connected")
	}

	req := &omnimeshv1.AgentStreamRequest{
		Payload: &omnimeshv1.AgentStreamRequest_HealthReport{
			HealthReport: report,
		},
	}

	c.sendMu.Lock()
	err := stream.Send(req)
	c.sendMu.Unlock()
	if err != nil {
		return fmt.Errorf("failed to send HealthReport request: %w", err)
	}
	log.Printf("Sent HealthReport to Control Plane: %s/%s (%s) -> %v via %s\n",
		report.Namespace, report.ServiceName, report.RouteName, report.Status, report.ProbeType)
	return nil
}

// countMessage checks that no message is missing before the one with this version.
func (c *Client) countMessage(version uint64) error {
	if version == 0 {
		return nil // the control plane does not number its messages
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if version != c.received+1 {
		return fmt.Errorf("%w: received version %d after %d", domain.ErrConfigMissed, version, c.received)
	}
	c.received = version
	return nil
}

// ConfirmConfig tells the control plane that every message received so far is applied,
// and why the configuration is not fully in effect, if applyErr is set. Call it from
// the goroutine that applies the messages.
func (c *Client) ConfirmConfig(_ context.Context, applyErr error) error {
	c.mu.Lock()
	stream, version := c.stream, c.received
	c.mu.Unlock()

	if stream == nil {
		return fmt.Errorf("stream is not connected")
	}
	if version == 0 {
		return nil
	}
	confirmation := &omnimeshv1.ConfigConfirmation{Version: version}
	if applyErr != nil {
		confirmation.Error = applyErr.Error()
	}

	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if err := stream.Send(&omnimeshv1.AgentStreamRequest{
		Payload: &omnimeshv1.AgentStreamRequest_ConfigConfirmation{ConfigConfirmation: confirmation},
	}); err != nil {
		return fmt.Errorf("failed to confirm configuration version %d: %w", version, err)
	}
	return nil
}

// StreamUpdates continuously consumes incoming ScopeUpdate messages until context completion.
// It returns domain.ErrConfigMissed when a message is missing.
func (c *Client) StreamUpdates(ctx context.Context, onUpdate func(*omnimeshv1.ScopeUpdate)) error {
	c.mu.Lock()
	stream := c.stream
	c.mu.Unlock()

	if stream == nil {
		return fmt.Errorf("stream is not connected")
	}

	for {
		resp, err := stream.Recv()
		if ctx.Err() != nil {
			log.Println("Control Plane stream closed.")
			return nil
		}
		if err == io.EOF {
			log.Println("Control Plane stream closed by server.")
			return io.EOF
		}
		if err != nil {
			log.Printf("Control Plane stream error: %v\n", err)
			return err
		}
		if err := c.countMessage(resp.Version); err != nil {
			return err
		}

		switch payload := resp.Payload.(type) {
		case *omnimeshv1.AgentStreamResponse_ScopeUpdate:
			if onUpdate != nil {
				onUpdate(payload.ScopeUpdate)
			}
		case *omnimeshv1.AgentStreamResponse_ScopeSnapshot:
			log.Printf("Received additional ScopeSnapshot with %d services, %d routes\n",
				len(payload.ScopeSnapshot.Services), len(payload.ScopeSnapshot.Routes))
			c.mu.Lock()
			sh := c.onSnapshot
			c.mu.Unlock()
			if sh != nil {
				sh(payload.ScopeSnapshot)
			}
		default:
			log.Printf("Received message from Control Plane: %v\n", resp)
		}
	}
}

// Run executes registration and streaming as a single combined workflow.
func (c *Client) Run(ctx context.Context, reg *model.NodeRegistration) error {
	if err := c.Connect(ctx); err != nil {
		return err
	}
	defer c.Close()

	if _, err := c.RegisterAndGetSnapshot(ctx, reg); err != nil {
		return err
	}

	return c.StreamUpdates(ctx, nil)
}

// Close terminates the gRPC connection and stream.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn != nil {
		err := c.conn.Close()
		c.conn = nil
		c.stream = nil
		return err
	}
	return nil
}
