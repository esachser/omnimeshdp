// SPDX-License-Identifier: GPL-3.0-or-later

package spiffe

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

const (
	nodeASPIFFEID = "spiffe://omnimesh.local/omnimesh/node/node-a"
	toNodeB       = "omnimesh:tunnel:node-b"
)

// nodeCA issues node SVIDs.
type nodeCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func ecKey(t testing.TB, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newNodeCA(t testing.TB) *nodeCA {
	t.Helper()
	key := ecKey(t, elliptic.P256())
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &nodeCA{cert: cert, key: key}
}

func (ca *nodeCA) bundle() *x509bundle.Bundle {
	return x509bundle.FromX509Authorities(spiffeid.RequireTrustDomainFromString("omnimesh.local"), []*x509.Certificate{ca.cert})
}

// svid returns the SVID of node-a with key, valid until notAfter.
func (ca *nodeCA) svid(t testing.TB, key crypto.Signer, notAfter time.Time) *x509svid.SVID {
	t.Helper()
	uri, err := url.Parse(nodeASPIFFEID)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-12 * time.Hour), NotAfter: notAfter,
		URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &x509svid.SVID{ID: spiffeid.RequireFromString(nodeASPIFFEID), Certificates: []*x509.Certificate{cert}, PrivateKey: key}
}

func TestNodeProofs_AcceptsKeyTypes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca := newNodeCA(t)
	for name, key := range map[string]crypto.Signer{"P-256": ecKey(t, elliptic.P256()), "P-384": ecKey(t, elliptic.P384()), "RSA": rsaKey} {
		t.Run(name, func(t *testing.T) {
			proofs := NewNodeProofs(ca.svid(t, key, time.Now().Add(time.Hour)), ca.bundle())
			token, err := proofs.SignNodeProof("node-a", toNodeB)
			if err != nil {
				t.Fatal(err)
			}
			nodeID, spiffeID, err := proofs.VerifyNodeProof(token, toNodeB)
			if err != nil || nodeID != "node-a" || spiffeID != nodeASPIFFEID {
				t.Errorf("VerifyNodeProof() = %q, %q, %v; want node-a, %s", nodeID, spiffeID, err, nodeASPIFFEID)
			}
		})
	}
}

func TestNodeProofs_Refuses(t *testing.T) {
	ca, foreign := newNodeCA(t), newNodeCA(t)
	key := ecKey(t, elliptic.P256())
	svid := ca.svid(t, key, time.Now().Add(time.Hour))
	signAt := func(svid *x509svid.SVID, shift time.Duration) string {
		t.Helper()
		proofs := NewNodeProofs(svid, ca.bundle())
		proofs.now = func() time.Time { return time.Now().Add(shift) }
		token, err := proofs.SignNodeProof("node-a", toNodeB)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	// custom signs any claims with key and shows the certificate of svid.
	custom := func(key *ecdsa.PrivateKey, typ jose.ContentType, claims jwt.Claims, withChain bool) string {
		t.Helper()
		options := (&jose.SignerOptions{}).WithType(typ)
		if withChain {
			options.WithHeader("x5c", []string{base64.StdEncoding.EncodeToString(svid.Certificates[0].Raw)})
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, options)
		if err != nil {
			t.Fatal(err)
		}
		token, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	claims := func(change func(*jwt.Claims)) jwt.Claims {
		c := jwt.Claims{Subject: "node-a", Audience: jwt.Audience{toNodeB}, Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute))}
		if change != nil {
			change(&c)
		}
		return c
	}
	good := signAt(svid, 0)
	other := strings.Split(custom(key, nodeProofType, claims(func(c *jwt.Claims) { c.Subject = "node-c" }), true), ".")
	parts := strings.Split(good, ".")

	const lifetime, skew = model.NodeProofLifetime, model.NodeProofClockSkew
	tests := []struct {
		name     string
		token    string
		audience string
		ok       bool
	}{
		{"good", good, toNodeB, true},
		{"same claims as the custom ones", custom(key, nodeProofType, claims(nil), true), toNodeB, true},
		{"clock of the caller is late", signAt(svid, -lifetime-skew+5*time.Second), toNodeB, true},
		{"clock of the caller is early", signAt(svid, skew-5*time.Second), toNodeB, true},
		{"copied to another node", good, "omnimesh:tunnel:node-c", false},
		{"expired", signAt(svid, -lifetime-skew-5*time.Second), toNodeB, false},
		{"from the future", signAt(svid, skew+5*time.Second), toNodeB, false},
		{"expired node certificate", signAt(ca.svid(t, key, time.Now().Add(-time.Second)), 0), toNodeB, false},
		{"certificate of another CA", signAt(foreign.svid(t, key, time.Now().Add(time.Hour)), 0), toNodeB, false},
		{"signed with another key", custom(ecKey(t, elliptic.P256()), nodeProofType, claims(nil), true), toNodeB, false},
		{"changed claims", parts[0] + "." + other[1] + "." + parts[2], toNodeB, false},
		{"another type of token", custom(key, "JWT", claims(nil), true), toNodeB, false},
		{"no certificate", custom(key, nodeProofType, claims(nil), false), toNodeB, false},
		{"no expiry", custom(key, nodeProofType, claims(func(c *jwt.Claims) { c.Expiry = nil }), true), toNodeB, false},
		{"no node", custom(key, nodeProofType, claims(func(c *jwt.Claims) { c.Subject = "" }), true), toNodeB, false},
		{"no audience", custom(key, nodeProofType, claims(func(c *jwt.Claims) { c.Audience = nil }), true), toNodeB, false},
		{"not signed", base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".", toNodeB, false},
		{"not a token", "node-a", toNodeB, false},
		{"too long", good + strings.Repeat("A", maxNodeProofSize), toNodeB, false},
	}
	verifier := NewNodeProofs(nil, ca.bundle())
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nodeID, _, err := verifier.VerifyNodeProof(tt.token, tt.audience)
			if tt.ok {
				if err != nil || nodeID != "node-a" {
					t.Fatalf("VerifyNodeProof() = %q, %v; want node-a", nodeID, err)
				}
				return
			}
			if !errors.Is(err, domain.ErrInvalidNodeProof) || nodeID != "" {
				t.Errorf("VerifyNodeProof() = %q, %v; want ErrInvalidNodeProof", nodeID, err)
			}
		})
	}
}

func BenchmarkNodeProofs(b *testing.B) {
	ca := newNodeCA(b)
	proofs := NewNodeProofs(ca.svid(b, ecKey(b, elliptic.P256()), time.Now().Add(time.Hour)), ca.bundle())
	token, err := proofs.SignNodeProof("node-a", toNodeB)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("sign", func(b *testing.B) {
		for b.Loop() {
			_, _ = proofs.SignNodeProof("node-a", toNodeB)
		}
	})
	b.Run("verify", func(b *testing.B) {
		b.ReportMetric(float64(len(token)), "token-bytes")
		for b.Loop() {
			_, _, _ = proofs.VerifyNodeProof(token, toNodeB)
		}
	})
}
