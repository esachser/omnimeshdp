// SPDX-License-Identifier: GPL-3.0-or-later

package agent

import (
	"context"
	"slices"
	"testing"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"

	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

// acceptingClient accepts every report and update. Other calls are not expected.
type acceptingClient struct {
	outbound.ControlPlaneClient
}

func (acceptingClient) SendHealthReport(context.Context, *omnimeshv1.HealthReport) error { return nil }

func (acceptingClient) SendServiceUpdates(context.Context, []model.NodeServiceInfo, []model.NodeServiceInfo) error {
	return nil
}

// TestSendServiceUpdates_KeepsHealthOfOtherServices checks that removing a service
// forgets only its own health report. The cache is sent again after a reconnect.
func TestSendServiceUpdates_KeepsHealthOfOtherServices(t *testing.T) {
	const orders1, orders2, payments = "prod/orders/orders-1", "prod/orders/orders-2", "prod/payments/payments"
	tests := []struct {
		name    string
		removed model.NodeServiceInfo
		want    []string
	}{
		{"one instance of a service", model.NodeServiceInfo{Namespace: "prod", Name: "orders", ID: "orders-1"}, []string{orders2, payments}},
		{"service without an instance id", model.NodeServiceInfo{Namespace: "prod", Name: "payments"}, []string{orders1, orders2}},
		{"service without a report", model.NodeServiceInfo{Namespace: "prod", Name: "other", ID: "x"}, []string{orders1, orders2, payments}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			a := &ControlPlaneAgent{client: acceptingClient{}}
			for _, report := range []*omnimeshv1.HealthReport{
				{Namespace: "prod", ServiceName: "orders", RouteName: "orders-1"},
				{Namespace: "prod", ServiceName: "orders", RouteName: "orders-2"},
				{Namespace: "prod", ServiceName: "payments", RouteName: "payments"},
			} {
				if err := a.SendHealthReport(ctx, report); err != nil {
					t.Fatalf("SendHealthReport() error = %v", err)
				}
			}

			if err := a.SendServiceUpdates(ctx, nil, []model.NodeServiceInfo{tt.removed}); err != nil {
				t.Fatalf("SendServiceUpdates() error = %v", err)
			}

			var got []string
			for key := range a.lastHealth {
				got = append(got, key)
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("cached reports = %v, want %v", got, tt.want)
			}
		})
	}
}
