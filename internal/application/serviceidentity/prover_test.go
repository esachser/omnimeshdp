// SPDX-License-Identifier: GPL-3.0-or-later

package serviceidentity

import (
	"context"
	"testing"

	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

type fakeTokens map[uint64][]string // pid -> SPIFFE IDs

func (f fakeTokens) GetJWTSVIDsByPID(_ context.Context, pid uint64, audience string) (map[string]string, error) {
	ids, ok := f[pid]
	if !ok {
		return nil, domain.ErrSVIDNotFound
	}
	tokens := make(map[string]string, len(ids))
	for _, id := range ids {
		tokens[id] = id + " for " + audience
	}
	return tokens, nil
}

func TestProver_ProveService(t *testing.T) {
	payments := model.NodeServiceInfo{Namespace: "prod", Name: "payments", ID: "payments-1", Port: 9000}
	tests := []struct {
		name    string
		svc     model.NodeServiceInfo
		tokens  fakeTokens
		want    string
		wantErr bool
	}{
		{"the service's own process", payments, fakeTokens{10: {paymentsID}}, paymentsID + " for node-a", false},
		{"a process with two identities", payments, fakeTokens{10: {billingID, paymentsID}}, paymentsID + " for node-a", false},
		{"another service's process on the port", payments, fakeTokens{10: {billingID}}, "", true},
		{"the same name in another namespace", payments, fakeTokens{10: {"spiffe://omnimesh.local/ns/dev/sa/payments"}}, "", true},
		{"SPIRE gives the process no token", payments, fakeTokens{}, "", true},
		{"the process is not running", model.NodeServiceInfo{Namespace: "prod", Name: "payments", Port: 9009}, fakeTokens{10: {paymentsID}}, "", true},
		{"no port", model.NodeServiceInfo{Namespace: "prod", Name: "payments"}, fakeTokens{10: {paymentsID}}, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prover := NewProver(&fakeFinder{pidByPort: map[uint16]uint64{9000: 10}}, tt.tokens, "node-a")
			got, err := prover.ProveService(context.Background(), tt.svc)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("ProveService() = %q, %v; want %q, an error: %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}
