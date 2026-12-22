// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"crypto/sha256"
	"encoding/hex"
)

// serviceSNISuffix ends every HBONE server name. ".invalid" is reserved
// (RFC 6761), so these names never resolve and never clash with real hosts.
const serviceSNISuffix = ".hbone.omnimesh.invalid"

// ServiceSNI returns the TLS server name (RFC 6066 section 3) a caller sends to ask the receiving
// agent for the service whose SPIFFE ID is spiffeID (RFC-0007). It is a hash, so
// the name is a valid DNS label and does not show the service name on the wire.
func ServiceSNI(spiffeID string) string {
	sum := sha256.Sum256([]byte(spiffeID))
	return hex.EncodeToString(sum[:16]) + serviceSNISuffix
}
