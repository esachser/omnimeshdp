// SPDX-License-Identifier: GPL-3.0-or-later

package authz_test

import (
	"context"
	"testing"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"

	"github.com/esachser/omnimeshdp/internal/application/authz"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

// The source node comes from a header the caller writes. Whatever node it names,
// the caller only ever gets the labels of its own service, never those of another.
func TestEngine_ForgedSourceNodeCannotBorrowAnotherServicesLabels(t *testing.T) {
	e := mustNewEngine(t, model.DefaultAuthorizationConfig(), authz.WithTrustDomain("omnimesh.local"))
	e.ApplySnapshot(&omnimeshv1.ScopeSnapshot{
		Routes: []*omnimeshv1.RouteInfo{
			{Namespace: "prod", ServiceName: "orders", TargetNodes: []*omnimeshv1.NodeEndpointInfo{
				{NodeId: "node-orders", Labels: map[string]string{"role": "shop"}},
			}},
			{Namespace: "prod", ServiceName: "admin", TargetNodes: []*omnimeshv1.NodeEndpointInfo{
				{NodeId: "node-admin", Labels: map[string]string{"role": "admin"}},
			}},
		},
		AuthzPolicies: []*omnimeshv1.AuthzPolicyInfo{{
			Name: "admins-only", Namespace: "prod", Action: "ALLOW",
			Source:      &omnimeshv1.SelectorInfo{Namespace: "prod", Labels: map[string]string{"role": "admin"}},
			Destination: &omnimeshv1.SelectorInfo{Namespace: "prod", Name: "payments"},
		}},
	})

	for _, node := range []string{"node-admin", "node-orders", "node-unknown", ""} {
		t.Run("source node "+node, func(t *testing.T) {
			d := e.AuthorizeConnection(context.Background(), model.AuthzRequest{
				CallerIdentity: "spiffe://omnimesh.local/ns/prod/sa/orders", CallerVerified: true,
				SourceNodeID: node, DestNamespace: "prod", DestServiceName: "payments",
			})
			if d.Allowed {
				t.Errorf("orders claiming node %q was allowed by %q, want denied", node, d.MatchedPolicy)
			}
		})
	}
}
