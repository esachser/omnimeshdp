// SPDX-License-Identifier: GPL-3.0-or-later

package orchestrator_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/esachser/omnimeshdp/internal/adapter/outbound/configfile"
	"github.com/esachser/omnimeshdp/internal/application/orchestrator"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

// redirectingProcessor says that every connection was meant for 10.10.10.1:80.
type redirectingProcessor struct{ mockUpdatableProcessor }

func (*redirectingProcessor) GetOriginalPacketInfo(net.Addr, uintptr) (*model.OriginalPacketInfo, error) {
	return &model.OriginalPacketInfo{PID: 1, IP: 10<<24 | 10<<16 | 10<<8 | 1, Port: 80}, nil
}

func localListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// A block closes the open connection of a local application with that node. It is saved, so
// it also counts after a restart while the control plane is down.
func TestOrchestrator_BlockedNode(t *testing.T) {
	backend := localListener(t)
	go func() {
		for {
			conn, err := backend.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(conn, conn)
				_ = conn.Close()
			}()
		}
	}()
	service := model.NodeServiceInfo{Namespace: "prod", Name: "payments", ID: "r1", Host: "127.0.0.1", Port: backend.Addr().(*net.TCPAddr).Port}

	other := localListener(t) // the agent of node-b
	otherAgent := hbone.NewServer(other.Addr().String())
	otherAgent.SetServices([]model.NodeServiceInfo{service})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = otherAgent.Serve(ctx, other) }()

	store := configfile.NewStore(filepath.Join(t.TempDir(), "saved-config.json"))
	run := func(cp *mockControlPlaneClient) (internal, external string, stop func() error) {
		intLn, extLn := localListener(t), localListener(t)
		cfg := validTestConfig()
		cfg.Spire.Disabled = true
		cfg.HTTP.Enabled = false
		cfg.ControlPlane.Address = "http://127.0.0.1:9091"
		cfg.Listeners.InternalAddr, cfg.Listeners.ExternalAddr = "internal", "external"
		cfg.Services = []model.NodeServiceInfo{service}
		cfg.Authorization.Mode = "disabled" // a block does not need it
		return intLn.Addr().String(), extLn.Addr().String(), start(orchestrator.NewOrchestrator(
			orchestrator.WithConfig(cfg),
			orchestrator.WithConfigStore(store),
			orchestrator.WithRetryInterval(5*time.Millisecond),
			orchestrator.WithProcessorFactory(func(string, []string, uint16) (outbound.PacketProcessor, error) {
				return &redirectingProcessor{}, nil
			}),
			orchestrator.WithControlPlaneClientFactory(func(string, outbound.TLSConfigProvider) outbound.ControlPlaneClient { return cp }),
			orchestrator.WithListenerOpener(func(_, address string) (net.Listener, error) {
				if address == "external" {
					return extLn, nil
				}
				return intLn, nil
			}),
		))
	}

	config := snapshotWith("payments", "10.10.10.0/24")
	config.EndpointHealth = nil
	config.Routes[0].TargetNodes[0].Addr = other.Addr().String()
	cp := &mockControlPlaneClient{snapshotToReturn: config, updatesCh: make(chan *omnimeshv1.ScopeUpdate), confirmCh: make(chan error, 10)}
	internal, _, stop := run(cp)
	<-cp.confirmCh
	conn, err := net.Dial("tcp", internal)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
		t.Fatalf("before the block: %v", err)
	}
	cp.updatesCh <- &omnimeshv1.ScopeUpdate{Type: omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_ADD, BlockedNodes: []string{"node-b"}}
	<-cp.confirmCh
	var timeout net.Error
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) || errors.As(err, &timeout) && timeout.Timeout() {
		t.Errorf("open connection with the blocked node: error = %v, want a reset", err)
	}
	if err := stop(); err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	want := proto.Clone(config).(*omnimeshv1.ScopeSnapshot)
	want.BlockedNodes = []string{"node-b"}
	if saved, err := store.Load(); err != nil || !proto.Equal(saved.Config, want) {
		t.Fatalf("saved configuration = %v, %v\nwant %v", saved.Config, err, want)
	}

	_, external, stop := run(&mockControlPlaneClient{connectErr: errUnreachable})
	defer func() { _ = stop() }()
	open := func(node string) error {
		tunnel, err := hbone.NewClient().OpenTunnelWithOptions(ctx, hbone.TunnelOptions{
			ConnectTimeout: 2 * time.Second, TargetHost: external, RealDest: "10.10.10.1:80", NodeServiceID: "r1", SourceNodeID: node,
		})
		if err == nil {
			_ = tunnel.Close()
		}
		return err
	}
	var status *domain.TunnelStatusError
	waitFor(t, "the restarted agent refuses the blocked node", func() bool {
		return errors.As(open("node-b"), &status) && status.StatusCode == http.StatusForbidden
	})
	if err := open("node-c"); err != nil {
		t.Errorf("tunnel of another node: %v", err)
	}
}
