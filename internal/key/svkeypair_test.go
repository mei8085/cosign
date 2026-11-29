// Copyright 2025 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package key

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"

	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

// mockSignerVerifier is a mock implementation of signature.SignerVerifier for testing.
type mockSignerVerifier struct {
	pubKey     crypto.PublicKey
	pubKeyErr  error
	signErr    error
	signerOpts crypto.SignerOpts
}

func (m *mockSignerVerifier) PublicKey(_ ...signature.PublicKeyOption) (crypto.PublicKey, error) {
	if m.pubKeyErr != nil {
		return nil, m.pubKeyErr
	}
	return m.pubKey, nil
}

func (m *mockSignerVerifier) SignMessage(_ io.Reader, opts ...signature.SignOption) ([]byte, error) {
	if m.signErr != nil {
		return nil, m.signErr
	}
	var signerOpts crypto.SignerOpts
	for _, opt := range opts {
		opt.ApplyCryptoSignerOpts(&signerOpts)
	}
	m.signerOpts = signerOpts
	return []byte("mock-signature"), nil
}

func (m *mockSignerVerifier) VerifySignature(_, _ io.Reader, _ ...signature.VerifyOption) error {
	return errors.New("not implemented")
}

func TestNewKMSKeypair(t *testing.T) {
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ecdsa key: %v", err)
	}
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate rsa key: %v", err)
	}
	_, ed25519Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}

	testCases := []struct {
		name      string
		sv        signature.SignerVerifier
		expectErr bool
		errMsg    string
	}{
		{
			name: "ECDSA key",
			sv: &mockSignerVerifier{
				pubKey: &ecdsaPriv.PublicKey,
			},
			expectErr: false,
		},
		{
			name: "RSA key",
			sv: &mockSignerVerifier{
				pubKey: &rsaPriv.PublicKey,
			},
			expectErr: false,
		},
		{
			name: "ED25519 key",
			sv: &mockSignerVerifier{
				pubKey: ed25519Priv.Public(),
			},
			expectErr: false,
		},
		{
			name: "Unsupported key type",
			sv: &mockSignerVerifier{
				pubKey: "not a key",
			},
			expectErr: true,
			errMsg:    "unsupported public key type",
		},
		{
			name: "PublicKey returns error",
			sv: &mockSignerVerifier{
				pubKeyErr: errors.New("pubkey error"),
			},
			expectErr: true,
			errMsg:    "getting public key: pubkey error",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			kp, err := NewSignerVerifierKeypair(tc.sv, nil)
			if tc.expectErr {
				if err == nil {
					t.Errorf("expected an error, but got none")
				} else if !strings.Contains(err.Error(), tc.errMsg) {
					t.Errorf("expected error message '%s', got '%s'", tc.errMsg, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
				if kp == nil {
					t.Error("expected a keypair, but got nil")
				}
			}
		})
	}
}

func TestKMSKeypair_ECDSA_Methods(t *testing.T) {
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ecdsa key: %v", err)
	}
	sv := &mockSignerVerifier{pubKey: &ecdsaPriv.PublicKey}
	kp, err := NewSignerVerifierKeypair(sv, nil)
	if err != nil {
		t.Fatalf("failed to create KMSKeypair: %v", err)
	}

	t.Run("GetHashAlgorithm", func(t *testing.T) {
		if kp.GetHashAlgorithm() != protocommon.HashAlgorithm_SHA2_256 {
			t.Errorf("expected SHA2_256, got %v", kp.GetHashAlgorithm())
		}
	})

	t.Run("GetSigningAlgorithm", func(t *testing.T) {
		if kp.GetSigningAlgorithm() != protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256 {
			t.Errorf("expected ECDSA_P256_SHA256, got %v", kp.GetSigningAlgorithm())
		}
	})

	t.Run("GetHint", func(t *testing.T) {
		pubKeyBytes, err := x509.MarshalPKIXPublicKey(&ecdsaPriv.PublicKey)
		if err != nil {
			t.Fatalf("marshalling public key: %v", err)
		}
		hashedBytes := sha256.Sum256(pubKeyBytes)
		expectedHint := base64.StdEncoding.EncodeToString(hashedBytes[:])

		if string(kp.GetHint()) != expectedHint {
			t.Errorf("expected hint %s, got %s", expectedHint, string(kp.GetHint()))
		}
	})

	t.Run("GetKeyAlgorithm", func(t *testing.T) {
		if kp.GetKeyAlgorithm() != "ECDSA" {
			t.Errorf("expected ECDSA, got %s", kp.GetKeyAlgorithm())
		}
	})

	t.Run("GetPublicKey", func(t *testing.T) {
		pub := kp.GetPublicKey()
		if !pub.(*ecdsa.PublicKey).Equal(&ecdsaPriv.PublicKey) {
			t.Error("public keys do not match")
		}
	})

	t.Run("GetPublicKeyPem", func(t *testing.T) {
		pem, err := kp.GetPublicKeyPem()
		if err != nil {
			t.Fatalf("GetPublicKeyPem returned an error: %v", err)
		}
		pub, err := cryptoutils.UnmarshalPEMToPublicKey([]byte(pem))
		if err != nil {
			t.Fatalf("failed to unmarshal pem: %v", err)
		}
		if !pub.(*ecdsa.PublicKey).Equal(&ecdsaPriv.PublicKey) {
			t.Error("public keys do not match")
		}
	})

	t.Run("SignData", func(t *testing.T) {
		data := []byte("some data to sign")
		sig, digest, err := kp.SignData(context.Background(), data)
		if err != nil {
			t.Fatalf("SignData returned an error: %v", err)
		}
		if string(sig) != "mock-signature" {
			t.Errorf("expected signature 'mock-signature', got '%s'", string(sig))
		}

		h := sha256.New()
		h.Write(data)
		expectedDigest := h.Sum(nil)
		if !bytes.Equal(digest, expectedDigest) {
			t.Errorf("expected digest %x, got %x", expectedDigest, digest)
		}
		if sv.signerOpts == nil || sv.signerOpts.HashFunc() != crypto.SHA256 {
			t.Errorf("expected underlying signer to be given crypto.SHA256 opts, got %v", sv.signerOpts)
		}
	})

	t.Run("SignData with error", func(t *testing.T) {
		errSV := &mockSignerVerifier{
			pubKey:  &ecdsaPriv.PublicKey,
			signErr: errors.New("signing failed"),
		}
		errKP, err := NewSignerVerifierKeypair(errSV, nil)
		if err != nil {
			t.Fatalf("failed to create KMSKeypair: %v", err)
		}

		_, _, err = errKP.SignData(context.Background(), []byte("data"))
		if err == nil {
			t.Error("expected an error, but got none")
		} else if err.Error() != "signing failed" {
			t.Errorf("expected error 'signing failed', got '%s'", err.Error())
		}
	})
}

// TestKMSKeypair_ECDSA_P521_SignData exercises the P-521 case reported in
// https://github.com/sigstore/cosign/issues/5018, where a SHA-512 digest was
// signed against a signer configured for SHA-256, producing a digest/hash
// length mismatch for KMS providers (e.g. HashiCorp Vault) that validate the
// crypto.SignerOpts passed alongside the digest.
func TestKMSKeypair_ECDSA_P521_SignData(t *testing.T) {
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ecdsa key: %v", err)
	}
	sv := &mockSignerVerifier{pubKey: &ecdsaPriv.PublicKey}
	kp, err := NewSignerVerifierKeypair(sv, nil)
	if err != nil {
		t.Fatalf("failed to create KMSKeypair: %v", err)
	}

	data := []byte("some data to sign")
	_, digest, err := kp.SignData(context.Background(), data)
	if err != nil {
		t.Fatalf("SignData returned an error: %v", err)
	}
	if len(digest) != crypto.SHA512.Size() {
		t.Errorf("expected a SHA-512 digest of length %d, got %d", crypto.SHA512.Size(), len(digest))
	}
	if sv.signerOpts == nil || sv.signerOpts.HashFunc() != crypto.SHA512 {
		t.Errorf("expected underlying signer to be given crypto.SHA512 opts matching the digest, got %v", sv.signerOpts)
	}
}

func TestKMSKeypair_ED25519_Methods(t *testing.T) {
	_, ed25519Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}
	sv := &mockSignerVerifier{pubKey: ed25519Priv.Public()}
	kp, err := NewSignerVerifierKeypair(sv, &[]signature.LoadOption{})
	if err != nil {
		t.Fatalf("failed to create KMSKeypair: %v", err)
	}

	t.Run("GetHashAlgorithm", func(t *testing.T) {
		if kp.GetHashAlgorithm() != protocommon.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED {
			t.Errorf("expected HASH_ALGORITHM_UNSPECIFIED, got %v", kp.GetHashAlgorithm())
		}
	})

	t.Run("GetSigningAlgorithm", func(t *testing.T) {
		if kp.GetSigningAlgorithm() != protocommon.PublicKeyDetails_PKIX_ED25519 {
			t.Errorf("expected PKIX_ED25519, got %v", kp.GetSigningAlgorithm())
		}
	})

	t.Run("GetHint", func(t *testing.T) {
		pubKeyBytes, err := x509.MarshalPKIXPublicKey(ed25519Priv.Public())
		if err != nil {
			t.Fatalf("marshalling public key: %v", err)
		}
		hashedBytes := sha256.Sum256(pubKeyBytes)
		expectedHint := base64.StdEncoding.EncodeToString(hashedBytes[:])

		if string(kp.GetHint()) != expectedHint {
			t.Errorf("expected hint %s, got %s", expectedHint, string(kp.GetHint()))
		}
	})

	t.Run("GetKeyAlgorithm", func(t *testing.T) {
		if kp.GetKeyAlgorithm() != "ED25519" {
			t.Errorf("expected ED25519, got %s", kp.GetKeyAlgorithm())
		}
	})

	t.Run("GetPublicKey", func(t *testing.T) {
		pub := kp.GetPublicKey()
		if !pub.(ed25519.PublicKey).Equal(ed25519Priv.Public()) {
			t.Error("public keys do not match")
		}
	})

	t.Run("GetPublicKeyPem", func(t *testing.T) {
		pem, err := kp.GetPublicKeyPem()
		if err != nil {
			t.Fatalf("GetPublicKeyPem returned an error: %v", err)
		}
		pub, err := cryptoutils.UnmarshalPEMToPublicKey([]byte(pem))
		if err != nil {
			t.Fatalf("failed to unmarshal pem: %v", err)
		}
		if !pub.(ed25519.PublicKey).Equal(ed25519Priv.Public()) {
			t.Error("public keys do not match")
		}
	})

	t.Run("SignData", func(t *testing.T) {
		data := []byte("some data to sign")
		sig, digest, err := kp.SignData(context.Background(), data)
		if err != nil {
			t.Fatalf("SignData returned an error: %v", err)
		}
		if string(sig) != "mock-signature" {
			t.Errorf("expected signature 'mock-signature', got '%s'", string(sig))
		}
		if len(digest) != 0 {
			t.Errorf("expected empty digest, got %x", digest)
		}
	})
}

func mustAlgorithmDetails(t *testing.T, details protocommon.PublicKeyDetails) signature.AlgorithmDetails {
	t.Helper()
	algo, err := signature.GetAlgorithmDetails(details)
	if err != nil {
		t.Fatalf("failed to get algorithm details for %v: %v", details, err)
	}
	return algo
}

func TestNewSignerVerifierKeypairWithAlgorithm(t *testing.T) {
	ecdsaP256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ecdsa P-256 key: %v", err)
	}
	ecdsaP384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ecdsa P-384 key: %v", err)
	}
	rsa2048Priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate rsa 2048 key: %v", err)
	}
	_, ed25519Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}

	testCases := []struct {
		name      string
		pubKey    crypto.PublicKey
		algo      signature.AlgorithmDetails
		expectErr bool
		errMsg    string
	}{
		{
			name:   "ECDSA P-256 key with matching algorithm",
			pubKey: &ecdsaP256Priv.PublicKey,
			algo:   mustAlgorithmDetails(t, protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256),
		},
		{
			name:   "ECDSA P-384 key with matching algorithm",
			pubKey: &ecdsaP384Priv.PublicKey,
			algo:   mustAlgorithmDetails(t, protocommon.PublicKeyDetails_PKIX_ECDSA_P384_SHA_384),
		},
		{
			name:      "ECDSA P-256 key with P-384 algorithm",
			pubKey:    &ecdsaP256Priv.PublicKey,
			algo:      mustAlgorithmDetails(t, protocommon.PublicKeyDetails_PKIX_ECDSA_P384_SHA_384),
			expectErr: true,
			errMsg:    "not compatible with the provided ECDSA key",
		},
		{
			name:      "ECDSA key with RSA algorithm",
			pubKey:    &ecdsaP256Priv.PublicKey,
			algo:      mustAlgorithmDetails(t, protocommon.PublicKeyDetails_PKIX_RSA_PKCS1V15_2048_SHA256),
			expectErr: true,
			errMsg:    "requires an RSA key",
		},
		{
			name:   "RSA 2048 key with matching algorithm",
			pubKey: &rsa2048Priv.PublicKey,
			algo:   mustAlgorithmDetails(t, protocommon.PublicKeyDetails_PKIX_RSA_PKCS1V15_2048_SHA256),
		},
		{
			name:      "RSA 2048 key with 4096 algorithm",
			pubKey:    &rsa2048Priv.PublicKey,
			algo:      mustAlgorithmDetails(t, protocommon.PublicKeyDetails_PKIX_RSA_PKCS1V15_4096_SHA256),
			expectErr: true,
			errMsg:    "requires a 4096-bit RSA key",
		},
		{
			name:      "RSA key with ECDSA algorithm",
			pubKey:    &rsa2048Priv.PublicKey,
			algo:      mustAlgorithmDetails(t, protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256),
			expectErr: true,
			errMsg:    "requires an ECDSA key",
		},
		{
			name:   "Ed25519 key with matching algorithm",
			pubKey: ed25519Priv.Public(),
			algo:   mustAlgorithmDetails(t, protocommon.PublicKeyDetails_PKIX_ED25519),
		},
		{
			name:      "Ed25519 key with ECDSA algorithm",
			pubKey:    ed25519Priv.Public(),
			algo:      mustAlgorithmDetails(t, protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256),
			expectErr: true,
			errMsg:    "requires an ECDSA key",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sv := &mockSignerVerifier{pubKey: tc.pubKey}
			kp, err := NewSignerVerifierKeypairWithAlgorithm(sv, tc.algo)
			if tc.expectErr {
				if err == nil {
					t.Fatalf("expected an error, but got none")
				}
				if !strings.Contains(err.Error(), tc.errMsg) {
					t.Errorf("expected error message to contain %q, got %q", tc.errMsg, err.Error())
				}
				if kp != nil {
					t.Error("expected no keypair on failure, but got one")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if kp.GetSigningAlgorithm() != tc.algo.GetSignatureAlgorithm() {
				t.Errorf("expected signing algorithm %v, got %v", tc.algo.GetSignatureAlgorithm(), kp.GetSigningAlgorithm())
			}
			if kp.GetHashAlgorithm() != tc.algo.GetProtoHashType() {
				t.Errorf("expected hash algorithm %v, got %v", tc.algo.GetProtoHashType(), kp.GetHashAlgorithm())
			}
		})
	}
}

func TestNewSignerVerifierKeypairWithAlgorithm_PublicKeyError(t *testing.T) {
	sv := &mockSignerVerifier{pubKeyErr: errors.New("pubkey error")}
	_, err := NewSignerVerifierKeypairWithAlgorithm(sv, mustAlgorithmDetails(t, protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256))
	if err == nil || !strings.Contains(err.Error(), "getting public key") {
		t.Errorf("expected public key error, got %v", err)
	}
}

// TestSignerVerifierKeypairWithAlgorithm_SignData verifies that the digest and
// signer options used for signing follow the explicitly selected algorithm.
func TestSignerVerifierKeypairWithAlgorithm_SignData(t *testing.T) {
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ecdsa key: %v", err)
	}
	sv := &mockSignerVerifier{pubKey: &ecdsaPriv.PublicKey}
	kp, err := NewSignerVerifierKeypairWithAlgorithm(sv, mustAlgorithmDetails(t, protocommon.PublicKeyDetails_PKIX_ECDSA_P384_SHA_384))
	if err != nil {
		t.Fatalf("failed to create keypair: %v", err)
	}

	data := []byte("some data to sign")
	_, digest, err := kp.SignData(context.Background(), data)
	if err != nil {
		t.Fatalf("SignData returned an error: %v", err)
	}
	if len(digest) != crypto.SHA384.Size() {
		t.Errorf("expected a SHA-384 digest of length %d, got %d", crypto.SHA384.Size(), len(digest))
	}
	if sv.signerOpts == nil || sv.signerOpts.HashFunc() != crypto.SHA384 {
		t.Errorf("expected underlying signer to be given crypto.SHA384 opts, got %v", sv.signerOpts)
	}
}
