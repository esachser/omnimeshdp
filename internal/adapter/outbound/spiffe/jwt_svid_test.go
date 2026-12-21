// SPDX-License-Identifier: GPL-3.0-or-later

package spiffe

import (
	"context"
	"errors"
	"testing"

	"github.com/esachser/omnimeshdp/internal/domain"
	delegatedidentityv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/agent/delegatedidentity/v1"
	spiretypes "github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// jwtSPIRE answers FetchJWTSVIDs with one token per path, named after the audience.
type jwtSPIRE struct {
	delegatedidentityv1.DelegatedIdentityClient
	paths  []string
	err    error
	onCall func()
}

func (f *jwtSPIRE) FetchJWTSVIDs(_ context.Context, req *delegatedidentityv1.FetchJWTSVIDsRequest, _ ...grpc.CallOption) (*delegatedidentityv1.FetchJWTSVIDsResponse, error) {
	if f.onCall != nil {
		f.onCall()
	}
	if f.err != nil {
		return nil, f.err
	}
	resp := &delegatedidentityv1.FetchJWTSVIDsResponse{}
	for _, path := range f.paths {
		resp.Svids = append(resp.Svids, &spiretypes.JWTSVID{
			Id:    &spiretypes.SPIFFEID{TrustDomain: "omnimesh.local", Path: path},
			Token: path + " for " + req.GetAudience()[0],
		})
	}
	return resp, nil
}

func TestGetJWTSVIDsByPID(t *testing.T) {
	tests := []struct {
		name     string
		pid      uint64
		spire    *jwtSPIRE
		replaced bool // another process gets the id during the lookup
		want     int
		wantErr  error
	}{
		{"one identity", 7, &jwtSPIRE{paths: []string{"/ns/prod/sa/orders"}}, false, 1, nil},
		{"two identities", 7, &jwtSPIRE{paths: []string{"/ns/prod/sa/orders", "/ns/prod/sa/billing"}}, false, 2, nil},
		{"process not registered", 7, &jwtSPIRE{err: status.Error(codes.PermissionDenied, "no identity issued")}, false, 0, domain.ErrSVIDNotFound},
		{"SPIRE unavailable", 7, &jwtSPIRE{err: status.Error(codes.Unavailable, "no socket")}, false, 0, domain.ErrDelegatedIdentityFailed},
		{"no tokens", 7, &jwtSPIRE{}, false, 0, domain.ErrSVIDNotFound},
		{"process replaced during the lookup", 7, &jwtSPIRE{paths: []string{"/ns/prod/sa/orders"}}, true, 0, domain.ErrSVIDNotFound},
		{"pid 0", 0, &jwtSPIRE{paths: []string{"/ns/prod/sa/orders"}}, false, 0, domain.ErrSVIDNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := uint64(100)
			if tt.replaced {
				tt.spire.onCall = func() { start = 200 }
			}
			provider := NewDelegatedWorkloadProviderWithClient(tt.spire, nil, "omnimesh.local",
				WithProcessStartTime(func(uint64) (uint64, error) { return start, nil }))
			got, err := provider.GetJWTSVIDsByPID(context.Background(), tt.pid, "aud")
			if !errors.Is(err, tt.wantErr) || len(got) != tt.want {
				t.Fatalf("GetJWTSVIDsByPID() = %v, %v; want %d tokens, error %v", got, err, tt.want, tt.wantErr)
			}
			if tt.want > 0 && got[ordersID] != "/ns/prod/sa/orders for aud" {
				t.Errorf("token of %s = %q", ordersID, got[ordersID])
			}
		})
	}
}
