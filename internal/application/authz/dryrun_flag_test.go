// SPDX-License-Identifier: GPL-3.0-or-later

package authz_test

import (
	"context"
	"testing"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"

	"github.com/esachser/omnimeshdp/internal/application/authz"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

func flaggedPolicy(name, action string, dryRun bool, rules ...model.AuthzRule) model.LocalAuthzPolicy {
	return model.LocalAuthzPolicy{
		Name: name, Namespace: "prod", Action: action, DryRun: dryRun,
		Source:      model.AuthzSelector{Namespace: "prod", Name: "orders"},
		Destination: model.AuthzSelector{Namespace: "prod", Name: "api"},
		Rules:       rules,
	}
}

// A dry_run flag on an ALLOW or DENY policy never changes the decision. The engine
// reports where enforcing the flagged policies would change it.
func TestEngine_DryRunFlag(t *testing.T) {
	adminRule := model.AuthzRule{HTTP: &model.HTTPAuthzRule{PathPrefixes: []string{"/admin"}}}
	tests := []struct {
		name           string
		mode           string
		policies       []model.LocalAuthzPolicy
		http           *model.HTTPAuthzAttributes
		wantAllowed    bool
		wantReason     model.AuthzReason
		wantWouldDeny  bool
		wantWouldAllow bool
		wantDryRun     string
	}{
		{
			name:        "a flagged deny reports allowed traffic it would deny",
			mode:        "strict",
			policies:    []model.LocalAuthzPolicy{allowOrdersToAPI(), flaggedPolicy("new-deny", "deny", true)},
			wantAllowed: true, wantReason: model.AuthzReasonExplicitAllow,
			wantWouldDeny: true, wantDryRun: "prod/new-deny",
		},
		{
			name:        "a flagged allow does not allow traffic, and reports it would",
			mode:        "strict",
			policies:    []model.LocalAuthzPolicy{flaggedPolicy("new-allow", "allow", true)},
			wantAllowed: false, wantReason: model.AuthzReasonNoPolicy,
			wantWouldAllow: true, wantDryRun: "prod/new-allow",
		},
		{
			name:        "a flagged allow under an enforced deny reports nothing",
			mode:        "strict",
			policies:    []model.LocalAuthzPolicy{flaggedPolicy("deny", "deny", false), flaggedPolicy("new-allow", "allow", true)},
			wantAllowed: false, wantReason: model.AuthzReasonExplicitDeny,
		},
		{
			name:        "a flagged allow covering allowed traffic reports nothing",
			mode:        "strict",
			policies:    []model.LocalAuthzPolicy{allowOrdersToAPI(), flaggedPolicy("new-allow", "allow", true)},
			wantAllowed: true, wantReason: model.AuthzReasonExplicitAllow,
		},
		{
			name:        "in dry_run mode, a flagged allow covers traffic that would be denied",
			mode:        "dry_run",
			policies:    []model.LocalAuthzPolicy{flaggedPolicy("new-allow", "allow", true)},
			wantAllowed: true, wantReason: model.AuthzReasonNoPolicy,
			wantWouldAllow: true, wantDryRun: "prod/new-allow",
		},
		{
			name:        "in dry_run mode, traffic with no allow is still reported as would deny",
			mode:        "dry_run",
			policies:    []model.LocalAuthzPolicy{flaggedPolicy("other", "allow", true, adminRule)},
			http:        &model.HTTPAuthzAttributes{Method: "GET", Path: "/orders"},
			wantAllowed: true, wantReason: model.AuthzReasonNoPolicy, wantWouldDeny: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := mustNewEngine(t, model.AuthorizationConfig{
				Mode: tt.mode, NamespaceDefaultIsolation: "strict", EnforceL7: true, LocalPolicies: tt.policies,
			}, authz.WithTrustDomain("omnimesh.local"))
			req := model.AuthzRequest{
				CallerIdentity: dryRunCaller, CallerVerified: true,
				DestNamespace: "prod", DestServiceName: "api", DestProtocol: "http", InboundL7Available: true,
				HTTP: tt.http,
			}
			var d model.AuthzDecision
			if tt.http != nil {
				d = e.AuthorizeHTTP(context.Background(), req)
			} else {
				d = e.AuthorizeConnection(context.Background(), req)
			}

			if d.Allowed != tt.wantAllowed || d.Reason != tt.wantReason {
				t.Errorf("decision = allowed %v, reason %q; want %v, %q", d.Allowed, d.Reason, tt.wantAllowed, tt.wantReason)
			}
			if d.RequiresL7 {
				t.Errorf("RequiresL7 = true, want false: a dry-run policy must not force inspection")
			}
			if d.WouldDeny != tt.wantWouldDeny || d.WouldAllow != tt.wantWouldAllow || d.DryRunPolicy != tt.wantDryRun {
				t.Errorf("dry run = would deny %v, would allow %v, policy %q; want %v, %v, %q",
					d.WouldDeny, d.WouldAllow, d.DryRunPolicy, tt.wantWouldDeny, tt.wantWouldAllow, tt.wantDryRun)
			}
			stats := e.Stats()
			if got, want := stats.DryRunWouldAllowTotal, boolCount(tt.wantWouldAllow); got != want {
				t.Errorf("DryRunWouldAllowTotal = %d, want %d", got, want)
			}
		})
	}
}

func boolCount(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// Policies from the control plane carry the flag in dry_run, and the legacy
// DRY_RUN action still means a dry-run DENY.
func TestEngine_DryRunFlagFromControlPlane(t *testing.T) {
	selector := func(name string) *omnimeshv1.SelectorInfo {
		return &omnimeshv1.SelectorInfo{Namespace: "prod", Name: name}
	}
	tests := []struct {
		name   string
		policy *omnimeshv1.AuthzPolicyInfo
	}{
		{"flagged deny", &omnimeshv1.AuthzPolicyInfo{Name: "test", Namespace: "prod", Action: "DENY", DryRun: true, Source: selector("orders"), Destination: selector("api")}},
		{"legacy DRY_RUN action", &omnimeshv1.AuthzPolicyInfo{Name: "test", Namespace: "prod", Action: "DRY_RUN", Source: selector("orders"), Destination: selector("api")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := mustNewEngine(t, model.AuthorizationConfig{Mode: "strict", NamespaceDefaultIsolation: "strict"},
				authz.WithTrustDomain("omnimesh.local"))
			e.ApplySnapshot(&omnimeshv1.ScopeSnapshot{AuthzPolicies: []*omnimeshv1.AuthzPolicyInfo{
				{Name: "allow", Namespace: "prod", Action: "ALLOW", Source: selector("orders"), Destination: selector("api")},
				tt.policy,
			}})
			d := e.AuthorizeConnection(context.Background(), model.AuthzRequest{
				CallerIdentity: dryRunCaller, CallerVerified: true, DestNamespace: "prod", DestServiceName: "api",
			})
			if !d.Allowed || !d.WouldDeny || d.DryRunPolicy != "prod/test" {
				t.Errorf("decision = allowed %v, would deny %v, policy %q; want true, true, %q", d.Allowed, d.WouldDeny, d.DryRunPolicy, "prod/test")
			}
		})
	}
}
