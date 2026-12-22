// SPDX-License-Identifier: GPL-3.0-or-later

package spiffe

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

const (
	// nodeProofType is the "typ" of node proofs, so no other token is taken for one (RFC
	// 8725 section 3.11).
	nodeProofType = "omnimesh-node-proof+jwt"
	// maxNodeProofSize is far more than a token with a few certificates needs.
	maxNodeProofSize = 32 << 10
)

var (
	_ outbound.NodeProofProvider = (*NodeProofs)(nil)
	_ outbound.NodeProofProvider = (*SpiffeTLSProvider)(nil)

	// nodeProofAlgorithms are the only ones accepted (RFC 8725 section 3.1).
	nodeProofAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.RS256, jose.EdDSA}
)

// NodeProofs signs JWTs (RFC 7519) with the key of an X.509-SVID and puts its certificates
// into the "x5c" header (RFC 7515 section 4.1.6), so the receiver needs only the trust bundle to check them.
// They are not JWT-SVIDs, which only the SPIRE server can sign.
type NodeProofs struct {
	svids   x509svid.Source
	bundles x509bundle.Source
	now     func() time.Time
}

// NewNodeProofs returns NodeProofs that sign with the SVID of svids and trust bundles.
func NewNodeProofs(svids x509svid.Source, bundles x509bundle.Source) *NodeProofs {
	return &NodeProofs{svids: svids, bundles: bundles, now: time.Now}
}

// SignNodeProof returns a token that names nodeID, for audience only.
func (p *NodeProofs) SignNodeProof(nodeID, audience string) (string, error) {
	svid, err := p.svids.GetX509SVID()
	if err != nil {
		return "", fmt.Errorf("sign node proof: get own SVID: %w", err)
	}
	algorithm, err := signatureAlgorithm(svid.PrivateKey.Public())
	if err != nil {
		return "", fmt.Errorf("sign node proof: %w", err)
	}
	chain := make([]string, len(svid.Certificates))
	for i, certificate := range svid.Certificates {
		chain[i] = base64.StdEncoding.EncodeToString(certificate.Raw)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: svid.PrivateKey},
		(&jose.SignerOptions{}).WithType(nodeProofType).WithHeader("x5c", chain))
	if err != nil {
		return "", fmt.Errorf("sign node proof: %w", err)
	}
	now := p.now()
	token, err := jwt.Signed(signer).Claims(jwt.Claims{
		Subject:  nodeID,
		Audience: jwt.Audience{audience},
		IssuedAt: jwt.NewNumericDate(now),
		Expiry:   jwt.NewNumericDate(now.Add(model.NodeProofLifetime)),
	}).Serialize()
	if err != nil {
		return "", fmt.Errorf("sign node proof: %w", err)
	}
	return token, nil
}

// VerifyNodeProof checks the certificate in token against the trust bundle, the signature
// with that certificate, the audience and the time.
func (p *NodeProofs) VerifyNodeProof(token, audience string) (nodeID, spiffeID string, err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("%w: %w", domain.ErrInvalidNodeProof, err)
		}
	}()
	if len(token) > maxNodeProofSize {
		return "", "", errors.New("it is too long")
	}
	parsed, err := jwt.ParseSigned(token, nodeProofAlgorithms)
	if err != nil {
		return "", "", err
	}
	chain, err := nodeProofChain(token)
	if err != nil {
		return "", "", err
	}
	now := p.now()
	id, _, err := x509svid.ParseAndVerify(chain, p.bundles, x509svid.WithTime(now))
	if err != nil {
		return "", "", err
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return "", "", err
	}
	var claims jwt.Claims
	if err := parsed.Claims(leaf.PublicKey, &claims); err != nil {
		return "", "", err
	}
	if claims.Expiry == nil || claims.Subject == "" {
		return "", "", errors.New("it has no expiry or no node")
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{AnyAudience: jwt.Audience{audience}, Time: now}, model.NodeProofClockSkew); err != nil {
		return "", "", err
	}
	return claims.Subject, id.String(), nil
}

// nodeProofChain returns the certificates in the header of token, which is a valid JWT.
func nodeProofChain(token string) ([][]byte, error) {
	encoded, _, _ := strings.Cut(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	var header struct {
		Type  string   `json:"typ"`
		Chain [][]byte `json:"x5c"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, err
	}
	if header.Type != nodeProofType {
		return nil, fmt.Errorf("its type is %q", header.Type)
	}
	if len(header.Chain) == 0 {
		return nil, errors.New("it has no certificate")
	}
	return header.Chain, nil
}

func signatureAlgorithm(key crypto.PublicKey) (jose.SignatureAlgorithm, error) {
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		switch key.Curve {
		case elliptic.P256():
			return jose.ES256, nil
		case elliptic.P384():
			return jose.ES384, nil
		}
		return "", fmt.Errorf("the SVID has an unsupported curve %s", key.Curve.Params().Name)
	case *rsa.PublicKey:
		return jose.RS256, nil
	case ed25519.PublicKey:
		return jose.EdDSA, nil
	}
	return "", fmt.Errorf("the SVID has an unsupported key type %T", key)
}

// SignNodeProof signs with the agent's own SVID. See NodeProofs.
func (s *SpiffeTLSProvider) SignNodeProof(nodeID, audience string) (string, error) {
	return NewNodeProofs(s.source, s.source).SignNodeProof(nodeID, audience)
}

// VerifyNodeProof checks token with the trust bundles of the agent. See NodeProofs.
func (s *SpiffeTLSProvider) VerifyNodeProof(token, audience string) (nodeID, spiffeID string, err error) {
	return NewNodeProofs(s.source, s.source).VerifyNodeProof(token, audience)
}
