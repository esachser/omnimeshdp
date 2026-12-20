// SPDX-License-Identifier: GPL-3.0-or-later

package outbound

import (
	"crypto/tls"
)

// TLSConfigProvider provides client mTLS configuration (e.g. for control plane connection).
type TLSConfigProvider interface {
	GetTLSConfig() (*tls.Config, error)
}

// LocalIdentityProvider reports the SPIFFE ID the agent itself holds. A
// TLSConfigProvider may implement it.
type LocalIdentityProvider interface {
	LocalSPIFFEID() (string, error)
}

// ServerTLSConfigProvider provides server mTLS configuration for receiving inter-agent traffic.
type ServerTLSConfigProvider interface {
	GetServerTLSConfig() (*tls.Config, error)
}
