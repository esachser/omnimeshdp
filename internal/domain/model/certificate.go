// SPDX-License-Identifier: GPL-3.0-or-later

package model

import "time"

// RenewCertificateAt returns when a certificate should be replaced: after three quarters
// of its life. SPIRE has a new one after half of it, so there is time to try again.
func RenewCertificateAt(notBefore, notAfter time.Time) time.Time {
	return notAfter.Add(-notAfter.Sub(notBefore) / 4)
}
