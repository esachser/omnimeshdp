// SPDX-License-Identifier: GPL-3.0-or-later

package authz_test

import (
	"context"
	"testing"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/application/authz"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

type countingObserver struct{ decisions []model.AuthzDecision }

func (o *countingObserver) OnAuthzDecision(_ context.Context, _ model.AuthzRequest, d model.AuthzDecision) {
	o.decisions = append(o.decisions, d)
}

// Checks of open connections follow the present policies and the time, and are recorded only
// when the outcome changes.
func TestEngine_RecheckConnection(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	observer := &countingObserver{}
	e := mustNewEngine(t, model.DefaultAuthorizationConfig(), authz.WithTrustDomain("omnimesh.local"),
		authz.WithObserver(observer), authz.WithClock(func() time.Time { return now }))
	policy := func(name, action string) *omnimeshv1.AuthzPolicyInfo {
		return &omnimeshv1.AuthzPolicyInfo{Name: name, Namespace: "prod", Action: action,
			Source:      &omnimeshv1.SelectorInfo{Namespace: "prod", Name: "orders"},
			Destination: &omnimeshv1.SelectorInfo{Namespace: "prod", Name: "payments"}}
	}
	allow := policy("allow", "ALLOW")
	allow.ValidUntil = "2026-12-22T13:00:00Z"
	dryRun := policy("deny", "DENY")
	dryRun.DryRun = true
	e.ApplySnapshot(&omnimeshv1.ScopeSnapshot{AuthzPolicies: []*omnimeshv1.AuthzPolicyInfo{allow}})
	req := model.AuthzRequest{CallerIdentity: "spiffe://omnimesh.local/ns/prod/sa/orders", CallerVerified: true, DestNamespace: "prod", DestServiceName: "payments"}

	decision := e.AuthorizeConnection(context.Background(), req)
	for _, step := range []struct {
		name                   string
		change                 func()
		wantAllowed, wantWould bool
		wantRecorded           int
	}{
		{"no change", func() {}, true, false, 1},
		{"dry-run DENY", func() {
			e.ApplyUpdate(&omnimeshv1.ScopeUpdate{AuthzPolicies: []*omnimeshv1.AuthzPolicyInfo{dryRun}})
		}, true, true, 2},
		{"no change in dry run", func() {}, true, true, 2},
		{"the policy ends", func() { now = now.Add(time.Hour) }, false, false, 3},
		{"still denied", func() {}, false, false, 3},
	} {
		step.change()
		decision = e.RecheckConnection(context.Background(), req, decision)
		if decision.Allowed != step.wantAllowed || decision.WouldDeny != step.wantWould {
			t.Errorf("%s: allowed = %v, would deny = %v, want %v, %v", step.name, decision.Allowed, decision.WouldDeny, step.wantAllowed, step.wantWould)
		}
		if got := len(observer.decisions); got != step.wantRecorded {
			t.Errorf("%s: %d decisions recorded, want %d", step.name, got, step.wantRecorded)
		}
	}
}
