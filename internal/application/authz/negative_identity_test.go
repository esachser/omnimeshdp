// SPDX-License-Identifier: GPL-3.0-or-later

package authz_test

import (
	"context"
	"testing"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"

	"github.com/esachser/omnimeshdp/internal/application/authz"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

// Whatever node a caller comes from, it only ever gets the labels of its own service, never those of another.
func TestEngine_SourceNodeCannotBorrowAnotherServicesLabels(t *testing.T) {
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

// Labels of the calling instance count only if they are known. If they are not, an ALLOW
// policy does not match, and a DENY policy matches if any instance has the labels.
func TestEngine_SourceLabelsOfUnknownInstance(t *testing.T) {
	zone := func(z string) map[string]string { return map[string]string{"zone": z} }
	policy := func(name, action, z string) *omnimeshv1.AuthzPolicyInfo {
		return &omnimeshv1.AuthzPolicyInfo{
			Name: name, Namespace: "prod", Action: action,
			Source:      &omnimeshv1.SelectorInfo{Namespace: "prod", Name: "orders", Labels: zone(z)},
			Destination: &omnimeshv1.SelectorInfo{Namespace: "prod", Name: "payments"},
		}
	}
	all := &omnimeshv1.AuthzPolicyInfo{
		Name: "all-orders", Namespace: "prod", Action: "ALLOW",
		Source:      &omnimeshv1.SelectorInfo{Namespace: "prod", Name: "orders"},
		Destination: &omnimeshv1.SelectorInfo{Namespace: "prod", Name: "payments"},
	}
	tests := []struct {
		name     string
		node     string
		policies []*omnimeshv1.AuthzPolicyInfo
		want     bool
	}{
		{"allow, instance with the label", "node-a", []*omnimeshv1.AuthzPolicyInfo{policy("p", "ALLOW", "a")}, true},
		{"allow, instance without the label", "node-b", []*omnimeshv1.AuthzPolicyInfo{policy("p", "ALLOW", "a")}, false},
		{"allow, node without instances", "node-x", []*omnimeshv1.AuthzPolicyInfo{policy("p", "ALLOW", "a")}, false},
		{"allow, unknown node", "", []*omnimeshv1.AuthzPolicyInfo{policy("p", "ALLOW", "a")}, false},
		{"deny, instance with the label", "node-a", []*omnimeshv1.AuthzPolicyInfo{all, policy("p", "DENY", "a")}, false},
		{"deny, instance without the label", "node-b", []*omnimeshv1.AuthzPolicyInfo{all, policy("p", "DENY", "a")}, true},
		{"deny, node without instances", "node-x", []*omnimeshv1.AuthzPolicyInfo{all, policy("p", "DENY", "a")}, false},
		{"deny, unknown node", "", []*omnimeshv1.AuthzPolicyInfo{all, policy("p", "DENY", "a")}, false},
		{"deny, label that no instance has", "", []*omnimeshv1.AuthzPolicyInfo{all, policy("p", "DENY", "c")}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := mustNewEngine(t, model.DefaultAuthorizationConfig(), authz.WithTrustDomain("omnimesh.local"))
			e.ApplySnapshot(&omnimeshv1.ScopeSnapshot{
				Routes: []*omnimeshv1.RouteInfo{{Namespace: "prod", ServiceName: "orders", TargetNodes: []*omnimeshv1.NodeEndpointInfo{
					{NodeId: "node-a", Labels: zone("a")}, {NodeId: "node-b", Labels: zone("b")},
				}}},
				AuthzPolicies: tt.policies,
			})
			d := e.AuthorizeConnection(context.Background(), model.AuthzRequest{
				CallerIdentity: "spiffe://omnimesh.local/ns/prod/sa/orders", CallerVerified: true,
				SourceNodeID: tt.node, DestNamespace: "prod", DestServiceName: "payments",
			})
			if d.Allowed != tt.want {
				t.Errorf("allowed = %v by %q, want %v", d.Allowed, d.MatchedPolicy, tt.want)
			}
		})
	}
}
