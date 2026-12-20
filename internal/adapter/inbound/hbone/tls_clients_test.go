// SPDX-License-Identifier: GPL-3.0-or-later

package hbone

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"testing"
	"time"
)

func testConfig(certificate string) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{[]byte(certificate)}}}}
}

func newTestCache() *tlsClientCache {
	return newTLSClientCache(func(string, *tls.Config) *http.Client {
		return &http.Client{Transport: &http.Transport{}}
	})
}

func TestTLSClientCache_Get(t *testing.T) {
	dynamic := func(certificate string) *tls.Config {
		return &tls.Config{GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &testConfig(certificate).Certificates[0], nil
		}}
	}
	unverified := testConfig("a")
	unverified.InsecureSkipVerify = true
	custom := testConfig("a")
	custom.InsecureSkipVerify = true
	custom.VerifyPeerCertificate = func([][]byte, [][]*x509.Certificate) error { return nil }

	tests := []struct {
		name     string
		host     string
		config   *tls.Config
		wantSame bool // as host-1 with certificate "a"
	}{
		{"same certificate in a new configuration", "host-1", testConfig("a"), true},
		{"same certificate from a callback", "host-1", dynamic("a"), true},
		{"own verification", "host-1", custom, true},
		{"other certificate", "host-1", testConfig("b"), false},
		{"other certificate from a callback", "host-1", dynamic("b"), false},
		{"other host", "host-2", testConfig("a"), false},
		{"no certificate", "host-1", &tls.Config{}, false},
		{"server not verified", "host-1", unverified, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := newTestCache()
			first, err := cache.get("host-1", "", testConfig("a"))
			if err != nil {
				t.Fatalf("get() error = %v", err)
			}
			second, err := cache.get(tt.host, "", tt.config)
			if err != nil {
				t.Fatalf("get() error = %v", err)
			}
			if (first == second) != tt.wantSame {
				t.Errorf("same client = %v, want %v", first == second, tt.wantSame)
			}
		})
	}
}

func TestTLSClientCache_CertificateError(t *testing.T) {
	want := errors.New("no certificate")
	config := &tls.Config{GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return nil, want
	}}
	if _, err := newTestCache().get("host-1", "", config); !errors.Is(err, want) {
		t.Errorf("get() error = %v, want %v", err, want)
	}
}

func TestTLSClientCache_ForgetsUnusedClients(t *testing.T) {
	cache := newTestCache()
	now := time.Now()
	cache.now = func() time.Time { return now }
	get := func(certificate string) *http.Client {
		t.Helper()
		client, err := cache.get("host-1", "", testConfig(certificate))
		if err != nil {
			t.Fatalf("get() error = %v", err)
		}
		return client
	}

	used := get("used")
	get("unused")
	for range 6 {
		now = now.Add(tlsClientSweepInterval)
		if get("used") != used {
			t.Fatal("a client in use was replaced")
		}
	}
	if got := len(cache.entries); got != 1 {
		t.Errorf("the cache has %d clients, want 1", got)
	}
}
