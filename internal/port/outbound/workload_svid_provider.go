// SPDX-License-Identifier: GPL-3.0-or-later

package outbound

import (
	"context"
	"crypto/tls"
)

// WorkloadSVIDProvider provides mTLS configurations for services based on their process ID (impersonating the service).
type WorkloadSVIDProvider interface {
	// GetClientTLSConfigByPID returns an mTLS *tls.Config and SPIFFE ID for the given calling process ID.
	// It fails with domain.ErrAmbiguousIdentity when the process holds more than one identity.
	GetClientTLSConfigByPID(ctx context.Context, pid uint64) (*tls.Config, string, error)
}

// WorkloadCertificateProvider returns the SVIDs of a local process as TLS
// certificates, so the receiving agent can answer as the destination service.
type WorkloadCertificateProvider interface {
	// GetCertificatesByPID returns the certificates of the process pid by SPIFFE ID.
	// There is normally one; there are more when the process matches the SPIRE
	// selectors of several services.
	GetCertificatesByPID(ctx context.Context, pid uint64) (map[string]*tls.Certificate, error)
}

// WorkloadTokenProvider returns the JWT-SVIDs of a local process, which prove to the
// control plane that this node runs the service.
type WorkloadTokenProvider interface {
	// GetJWTSVIDsByPID returns new tokens of the process pid for audience, by SPIFFE ID.
	GetJWTSVIDsByPID(ctx context.Context, pid uint64, audience string) (map[string]string, error)
}

// ListeningProcessFinder finds the local process that listens on a TCP port.
type ListeningProcessFinder interface {
	// ListeningPID returns the id of the one process listening on port.
	ListeningPID(port uint16) (uint64, error)
}
