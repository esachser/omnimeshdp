// SPDX-License-Identifier: GPL-3.0-or-later

package serviceidentity

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"

	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

const (
	paymentsID = "spiffe://omnimesh.local/ns/prod/sa/payments"
	billingID  = "spiffe://omnimesh.local/ns/prod/sa/billing"
)

type fakeFinder struct {
	pidByPort map[uint16]uint64
	lookups   int
}

func (f *fakeFinder) ListeningPID(port uint16) (uint64, error) {
	f.lookups++
	pid, ok := f.pidByPort[port]
	if !ok {
		return 0, errors.New("no listener")
	}
	return pid, nil
}

type fakeCerts map[uint64]string // pid -> SPIFFE ID

func (f fakeCerts) GetCertificateByPID(_ context.Context, pid uint64) (*tls.Certificate, string, error) {
	id, ok := f[pid]
	if !ok {
		return nil, "", domain.ErrSVIDNotFound
	}
	return &tls.Certificate{Certificate: [][]byte{[]byte(id)}}, id, nil
}

var services = []model.NodeServiceInfo{
	{Namespace: "prod", Name: "billing", ID: "billing-1", Host: "127.0.0.1", Port: 9001},
	{Namespace: "prod", Name: "payments", ID: "payments-1", Host: "127.0.0.1", Port: 9000},
	{Namespace: "prod", Name: "stopped", ID: "stopped-1", Host: "127.0.0.1", Port: 9002},
}

func TestResolver_CertificateForSNI(t *testing.T) {
	tests := []struct {
		name    string
		sni     string
		certs   fakeCerts
		wantSvc string
		wantErr error
	}{
		{"payments by its server name", model.ServiceSNI(paymentsID), fakeCerts{10: paymentsID, 11: billingID}, "payments-1", nil},
		{"billing by its server name", model.ServiceSNI(billingID), fakeCerts{10: paymentsID, 11: billingID}, "billing-1", nil},
		{"the process on the payments port holds another identity", model.ServiceSNI(paymentsID), fakeCerts{10: billingID, 11: billingID}, "", domain.ErrNoServiceForSNI},
		{"SPIRE gives the process no SVID", model.ServiceSNI(paymentsID), fakeCerts{11: billingID}, "", domain.ErrNoServiceForSNI},
		{"no server name", "", fakeCerts{10: paymentsID}, "", domain.ErrNoServiceForSNI},
		{"a service this node does not run", model.ServiceSNI("spiffe://omnimesh.local/ns/prod/sa/admin"), fakeCerts{10: paymentsID, 11: billingID}, "", domain.ErrNoServiceForSNI},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			finder := &fakeFinder{pidByPort: map[uint16]uint64{9000: 10, 9001: 11}}
			r := NewResolver(finder, tt.certs)
			cert, svc, err := r.CertificateForSNI(context.Background(), tt.sni, services)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("CertificateForSNI() error = %v", err)
			}
			if svc.ID != tt.wantSvc || cert == nil {
				t.Errorf("service = %q (cert %v), want %q", svc.ID, cert != nil, tt.wantSvc)
			}
		})
	}
}

// After a match, the next handshake for the same name checks that service first.
func TestResolver_TriesLastMatchFirst(t *testing.T) {
	finder := &fakeFinder{pidByPort: map[uint16]uint64{9000: 10, 9001: 11}}
	r := NewResolver(finder, fakeCerts{10: paymentsID, 11: billingID})
	sni := model.ServiceSNI(paymentsID)
	if _, _, err := r.CertificateForSNI(context.Background(), sni, services); err != nil {
		t.Fatal(err)
	}
	finder.lookups = 0
	if _, _, err := r.CertificateForSNI(context.Background(), sni, services); err != nil {
		t.Fatal(err)
	}
	if finder.lookups != 1 {
		t.Errorf("second handshake looked up %d processes, want 1", finder.lookups)
	}
}
