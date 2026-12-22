// SPDX-License-Identifier: GPL-3.0-or-later

package model_test

import (
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/domain/model"
)

func TestRenewCertificateAt(t *testing.T) {
	start := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	for lifetime, want := range map[time.Duration]time.Duration{time.Hour: 45 * time.Minute, time.Minute: 45 * time.Second, 0: 0} {
		if got := model.RenewCertificateAt(start, start.Add(lifetime)); !got.Equal(start.Add(want)) {
			t.Errorf("lifetime %v: renew after %v, want %v", lifetime, got.Sub(start), want)
		}
	}
}
