// SPDX-License-Identifier: GPL-3.0-or-later

package hbone

import (
	"context"
	"io"
	"net"
	"net/http/httptest"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/esachser/omnimeshdp/internal/domain/model"
)

// Changes that come together lead to one check. Without changes there is one a minute.
func TestRecheckLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		s := NewServer("")
		start := time.Now()
		var checks []time.Duration
		go recheckLoop(ctx, s.policiesChanged, func() { checks = append(checks, time.Since(start)) })
		at := func(d time.Duration) {
			time.Sleep(time.Until(start.Add(d)))
			synctest.Wait()
		}
		at(10 * time.Second)
		s.PoliciesChanged()
		s.PoliciesChanged()
		at(10*time.Second + recheckDelay/2)
		s.PoliciesChanged()
		at(20 * time.Second)
		s.PoliciesChanged()
		at(2*time.Minute + time.Second)
		cancel()
		synctest.Wait()
		want := []time.Duration{11 * time.Second, 21 * time.Second, time.Minute, 2 * time.Minute}
		if !slices.Equal(checks, want) {
			t.Errorf("checks after %v, want %v", checks, want)
		}
	})
}

// denyLater allows connections when they open, and denies them when they are checked again.
type denyLater struct{}

func (denyLater) AuthorizeConnection(context.Context, model.AuthzRequest) model.AuthzDecision {
	return model.AuthzDecision{Allowed: true}
}

func (denyLater) AuthorizeHTTP(context.Context, model.AuthzRequest) model.AuthzDecision {
	return model.AuthzDecision{}
}

func (denyLater) RecheckConnection(context.Context, model.AuthzRequest, model.AuthzDecision) model.AuthzDecision {
	return model.AuthzDecision{}
}

// A service that keeps its side of the connection open, without sending anything, does not
// keep a closed tunnel in the server.
func TestServer_ClosesTunnelToSilentService(t *testing.T) {
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		return ln
	}
	backend, ln := listen(), listen()
	testEnds := make(chan struct{})
	defer close(testEnds)
	go func() {
		if conn, err := backend.Accept(); err == nil {
			defer conn.Close()
			_, _ = io.Copy(io.Discard, conn)
			<-testEnds
		}
	}()
	s := NewServer("")
	s.SetServices([]model.NodeServiceInfo{{Namespace: "prod", Name: "payments", ID: "payments-1", Host: "127.0.0.1", Port: backend.Addr().(*net.TCPAddr).Port}})
	s.SetAuthorizer(denyLater{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx, ln) }()
	tunnel, err := NewClient().OpenTunnelWithOptions(ctx, TunnelOptions{ConnectTimeout: 2 * time.Second, TargetHost: ln.Addr().String(), RealDest: "10.0.0.5:8080", NodeServiceID: "payments-1"})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	if n := len(s.tunnels.all()); n != 1 {
		t.Fatalf("%d open tunnels, want 1", n)
	}
	s.recheckTunnels(ctx)
	for deadline := time.Now().Add(2 * time.Second); len(s.tunnels.all()) > 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the server still holds the closed tunnel")
		}
	}
}

// A check while a tunnel is being authorized is made up for.
func TestOpenTunnel_CheckDuringAuthorization(t *testing.T) {
	var tunnels openTunnels
	_, tunnel, end := tunnels.add(context.Background(), httptest.NewRecorder())
	defer end()
	for _, open := range tunnels.all() {
		open.recheck(context.Background(), nil)
	}
	if !tunnel.authorize(model.AuthzRequest{}, model.AuthzDecision{Allowed: true}) {
		t.Error("the tunnel does not ask for another check")
	}
}
