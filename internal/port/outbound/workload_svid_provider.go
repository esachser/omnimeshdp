// SPDX-License-Identifier: GPL-3.0-or-later

package outbound

import (
	"context"
	"crypto/tls"
)

// WorkloadSVIDProvider provides mTLS configurations for services based on their process ID (impersonating the service).
type WorkloadSVIDProvider interface {
	// GetClientTLSConfigByPID returns an mTLS *tls.Config and SPIFFE ID for the given calling process ID.
	GetClientTLSConfigByPID(ctx context.Context, pid uint64) (*tls.Config, string, error)
}

// WorkloadCertificateProvider returns the SVID of a local process as a TLS
// certificate, so the receiving agent can answer as the destination service.
type WorkloadCertificateProvider interface {
	// GetCertificateByPID returns the certificate and SPIFFE ID of the process pid.
	GetCertificateByPID(ctx context.Context, pid uint64) (*tls.Certificate, string, error)
}

// ListeningProcessFinder finds the local process that listens on a TCP port.
type ListeningProcessFinder interface {
	// ListeningPID returns the id of the one process listening on port.
	ListeningPID(port uint16) (uint64, error)
}
