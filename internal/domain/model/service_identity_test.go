// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"strings"
	"testing"
)

func TestServiceSNI(t *testing.T) {
	a := ServiceSNI("spiffe://omnimesh.local/ns/prod/sa/orders")
	b := ServiceSNI("spiffe://omnimesh.local/ns/prod/sa/payments")
	if a == b {
		t.Fatalf("different services share the server name %q", a)
	}
	if a != ServiceSNI("spiffe://omnimesh.local/ns/prod/sa/orders") {
		t.Fatal("ServiceSNI is not stable")
	}
	label, suffix, _ := strings.Cut(a, ".")
	if len(label) != 32 || "."+suffix != serviceSNISuffix {
		t.Errorf("ServiceSNI() = %q, want 32 hex characters and %q", a, serviceSNISuffix)
	}
	if strings.Contains(a, "orders") {
		t.Errorf("ServiceSNI() = %q shows the service name", a)
	}
}
