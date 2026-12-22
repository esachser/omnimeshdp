// SPDX-License-Identifier: GPL-3.0-or-later

package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"

	"github.com/esachser/omnimeshdp/internal/domain"
)

type fixedIdentity struct {
	id  string
	err error
}

func (f fixedIdentity) GetClientTLSConfigByPID(context.Context, uint64) (*tls.Config, string, error) {
	return &tls.Config{ServerName: f.id}, f.id, f.err
}

// A recycled process id must not renew the connection of the earlier process.
func TestCurrentTLSConfig(t *testing.T) {
	const orders = "spiffe://omnimesh.local/ns/prod/sa/orders"
	refused := errors.New("no identity issued")
	tests := []struct {
		name     string
		provider fixedIdentity
		wantErr  error
	}{
		{"same identity", fixedIdentity{id: orders}, nil},
		{"another process has the id", fixedIdentity{id: "spiffe://omnimesh.local/ns/prod/sa/billing"}, domain.ErrSVIDNotFound},
		{"SPIRE refuses", fixedIdentity{err: refused}, refused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config, err := currentTLSConfig(tt.provider, 7, orders)(context.Background())
			if !errors.Is(err, tt.wantErr) || (config != nil) != (tt.wantErr == nil) {
				t.Errorf("got %v, %v, want error %v", config, err, tt.wantErr)
			}
		})
	}
}
