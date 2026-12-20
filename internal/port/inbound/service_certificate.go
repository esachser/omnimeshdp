// SPDX-License-Identifier: GPL-3.0-or-later

package inbound

import (
	"context"
	"crypto/tls"

	"github.com/esachser/omnimeshdp/internal/domain/model"
)

// ServiceCertificateResolver answers a caller that asks, by TLS server name, for
// one of this node's services (RFC-0007).
type ServiceCertificateResolver interface {
	// CertificateForSNI returns the certificate of the local service whose
	// process holds the identity named by sni (model.ServiceSNI), and that
	// service. It fails when no local service's process holds that identity.
	CertificateForSNI(ctx context.Context, sni string, services []model.NodeServiceInfo) (*tls.Certificate, model.NodeServiceInfo, error)
}
