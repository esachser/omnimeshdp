// SPDX-License-Identifier: GPL-3.0-or-later

package authz_test

import (
	"context"
	"testing"

	"github.com/esachser/omnimeshdp/internal/application/authz"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

const (
	dryRunCaller = "spiffe://omnimesh.local/ns/prod/sa/orders"
	dryRunPolicy = "prod/test-deny"
)

func dryRunTestPolicy(rules ...model.AuthzRule) model.LocalAuthzPolicy {
	return model.LocalAuthzPolicy{
		Name: "test-deny", Namespace: "prod", Action: "dry_run",
		Source:      model.AuthzSelector{Namespace: "prod", Name: "orders"},
		Destination: model.AuthzSelector{Namespace: "prod", Name: "api"},
		Rules:       rules,
	}
}

func allowOrdersToAPI() model.LocalAuthzPolicy {
	return model.LocalAuthzPolicy{
		Name: "allow-orders", Namespace: "prod", Action: "allow",
		Source:      model.AuthzSelector{Namespace: "prod", Name: "orders"},
		Destination: model.AuthzSelector{Namespace: "prod", Name: "api"},
	}
}

// A legacy DRY_RUN policy is a dry-run DENY. It must only log: the decision is the
// one the other policies make, and it reports the traffic it would deny when that
// traffic is allowed. When the traffic is denied anyway there is nothing to report.
func TestEngine_DryRunPolicyOnlyLogs(t *testing.T) {
	httpRule := model.AuthzRule{HTTP: &model.HTTPAuthzRule{PathPrefixes: []string{"/admin"}}}
	tests := []struct {
		name          string
		cfg           model.AuthorizationConfig
		req           model.AuthzRequest
		l7            bool
		wantAllowed   bool
		wantReason    model.AuthzReason
		wantMatched   string
		wantWouldDeny bool
		wantDryRun    string
	}{
		{
			name:        "alone in strict mode, default deny still applies",
			cfg:         model.AuthorizationConfig{Mode: "strict", LocalPolicies: []model.LocalAuthzPolicy{dryRunTestPolicy()}},
			wantAllowed: false, wantReason: model.AuthzReasonNoPolicy,
		},
		{
			name:        "with an allow, it reports what it would deny",
			cfg:         model.AuthorizationConfig{Mode: "strict", LocalPolicies: []model.LocalAuthzPolicy{dryRunTestPolicy(), allowOrdersToAPI()}},
			wantAllowed: true, wantReason: model.AuthzReasonExplicitAllow, wantMatched: "prod/allow-orders",
			wantWouldDeny: true, wantDryRun: dryRunPolicy,
		},
		{
			name: "with a deny, the deny decides",
			cfg: model.AuthorizationConfig{Mode: "strict", LocalPolicies: []model.LocalAuthzPolicy{dryRunTestPolicy(), {
				Name: "deny-orders", Namespace: "prod", Action: "deny",
				Source:      model.AuthzSelector{Namespace: "prod", Name: "orders"},
				Destination: model.AuthzSelector{Namespace: "prod", Name: "*"},
			}}},
			wantAllowed: false, wantReason: model.AuthzReasonExplicitDeny, wantMatched: "prod/deny-orders",
		},
		{
			name: "with an open namespace, it reports what it would deny",
			cfg: model.AuthorizationConfig{Mode: "strict", NamespaceDefaultIsolation: "open",
				LocalPolicies: []model.LocalAuthzPolicy{dryRunTestPolicy()}},
			wantAllowed: true, wantReason: model.AuthzReasonNamespaceOpen, wantWouldDeny: true, wantDryRun: dryRunPolicy,
		},
		{
			name:        "in permissive mode, it reports what it would deny",
			cfg:         model.AuthorizationConfig{Mode: "permissive", LocalPolicies: []model.LocalAuthzPolicy{dryRunTestPolicy()}},
			wantAllowed: true, wantReason: model.AuthzReasonPermissiveDefault, wantWouldDeny: true, wantDryRun: dryRunPolicy,
		},
		{
			// Enforced, a deny with HTTP rules refuses what it cannot inspect, so the
			// connection is reported, but it is still not inspected.
			name: "with HTTP rules on a TCP service, it does not force inspection",
			cfg: model.AuthorizationConfig{Mode: "strict", EnforceL7: true,
				LocalPolicies: []model.LocalAuthzPolicy{dryRunTestPolicy(httpRule), allowOrdersToAPI()}},
			req:         model.AuthzRequest{DestProtocol: "tcp", InboundL7Available: true},
			wantAllowed: true, wantReason: model.AuthzReasonExplicitAllow, wantMatched: "prod/allow-orders",
			wantWouldDeny: true, wantDryRun: dryRunPolicy,
		},
		{
			name: "with HTTP rules on a TCP service in permissive mode, it does not force inspection",
			cfg: model.AuthorizationConfig{Mode: "permissive", EnforceL7: true,
				LocalPolicies: []model.LocalAuthzPolicy{dryRunTestPolicy(httpRule)}},
			req:         model.AuthzRequest{DestProtocol: "tcp", InboundL7Available: true},
			wantAllowed: true, wantReason: model.AuthzReasonPermissiveDefault,
		},
		{
			name: "with HTTP rules, an inspected request that matches is reported",
			cfg: model.AuthorizationConfig{Mode: "strict", EnforceL7: true,
				LocalPolicies: []model.LocalAuthzPolicy{dryRunTestPolicy(httpRule), allowOrdersToAPI()}},
			req: model.AuthzRequest{DestProtocol: "http", InboundL7Available: true,
				HTTP: &model.HTTPAuthzAttributes{Method: "GET", Path: "/admin/users"}},
			l7:          true,
			wantAllowed: true, wantReason: model.AuthzReasonExplicitAllow, wantMatched: "prod/allow-orders",
			wantWouldDeny: true, wantDryRun: dryRunPolicy,
		},
		{
			name: "with HTTP rules, an inspected request that does not match is not reported",
			cfg: model.AuthorizationConfig{Mode: "strict", EnforceL7: true,
				LocalPolicies: []model.LocalAuthzPolicy{dryRunTestPolicy(httpRule), allowOrdersToAPI()}},
			req: model.AuthzRequest{DestProtocol: "http", InboundL7Available: true,
				HTTP: &model.HTTPAuthzAttributes{Method: "GET", Path: "/orders"}},
			l7:          true,
			wantAllowed: true, wantReason: model.AuthzReasonExplicitAllow, wantMatched: "prod/allow-orders",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.cfg.NamespaceDefaultIsolation == "" {
				tt.cfg.NamespaceDefaultIsolation = "strict"
			}
			e := mustNewEngine(t, tt.cfg, authz.WithTrustDomain("omnimesh.local"))
			req := tt.req
			req.CallerIdentity, req.CallerVerified = dryRunCaller, true
			req.DestNamespace, req.DestServiceName = "prod", "api"

			var d model.AuthzDecision
			if tt.l7 {
				req.Layer = model.AuthzLayerL7
				d = e.AuthorizeHTTP(context.Background(), req)
			} else {
				req.Layer = model.AuthzLayerL4
				d = e.AuthorizeConnection(context.Background(), req)
			}

			if d.Allowed != tt.wantAllowed || d.Reason != tt.wantReason || d.MatchedPolicy != tt.wantMatched {
				t.Errorf("decision = allowed %v, reason %q, policy %q; want %v, %q, %q",
					d.Allowed, d.Reason, d.MatchedPolicy, tt.wantAllowed, tt.wantReason, tt.wantMatched)
			}
			if d.RequiresL7 {
				t.Errorf("RequiresL7 = true, want false: a dry-run policy must not force inspection")
			}
			if d.WouldDeny != tt.wantWouldDeny || d.DryRunPolicy != tt.wantDryRun {
				t.Errorf("dry run = would deny %v, policy %q; want %v, %q", d.WouldDeny, d.DryRunPolicy, tt.wantWouldDeny, tt.wantDryRun)
			}
			wantCount := uint64(0)
			if tt.wantWouldDeny {
				wantCount = 1
			}
			if got := e.Stats().DryRunWouldDenyTotal; got != wantCount {
				t.Errorf("DryRunWouldDenyTotal = %d, want %d", got, wantCount)
			}
		})
	}
}
