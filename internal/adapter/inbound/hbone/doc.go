// SPDX-License-Identifier: GPL-3.0-or-later

// Package hbone opens and serves the tunnels between agents. A tunnel is an HTTP CONNECT
// request (RFC 9110 section 9.3.6) over HTTP/2 (RFC 9113 section 8.5) and mutual TLS (RFC
// 8446), which Istio calls HBONE. These standards say how the other parts work:
//
//   - Both sides show SPIFFE X.509-SVIDs, of the calling and of the destination service.
//   - The caller names the destination service with SNI (RFC 6066 section 3).
//   - The calling agent proves its node with Proxy-Authorization (RFC 9110 section 11.7.2).
//   - A connection ends when a certificate expires (RFC 5280 section 4.1.2.5).
//
// spec/standards.md lists all standards of the agent, and what is our own.
package hbone
