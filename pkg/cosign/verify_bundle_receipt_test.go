// Copyright 2026 The Sigstore Authors.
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

package cosign

// The tests in this file pin the binding between an artifact signature and the
// Rekor receipt (a legacy cosign RekorBundle) attached to it.
//
// A receipt proves that some log entry was signed by the log; it does not, by
// itself, prove that the entry describes the artifact signature being verified.
// The entry carries three independent references back to the verified object:
//
//   - the artifact signature, recorded in the log entry body,
//   - the signer, recorded as the certificate (or public key) that produced it,
//   - the signed content, recorded as a digest of the payload (hashedrekord) or
//     of the DSSE envelope (dsse).
//
// VerifyBundle must reject the receipt unless those references resolve to the
// signature being verified, even when the receipt is a valid log-signed
// receipt. Every receipt built here is signed by a real ECDSA log key, so
// "valid log signature, wrong object" is distinguishable from "invalid log
// signature". The positive cases keep a legitimate offline receipt usable as
// audit evidence under both trust models VerifyBundle supports.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/cosign/v3/internal/test"
	cbundle "github.com/sigstore/cosign/v3/pkg/cosign/bundle"
	"github.com/sigstore/cosign/v3/pkg/oci"
	"github.com/sigstore/cosign/v3/pkg/oci/static"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/tuf"
	"github.com/stretchr/testify/require"
)

// receiptIntegratedTime is the (arbitrary but stable) log integrated time used
// by every receipt in this file.
const receiptIntegratedTime int64 = 1717000000

// signRekorSET produces the Signed Entry Timestamp for payload exactly as
// VerifySET verifies it: the JCS-canonicalized RekorPayload is hashed with
// SHA-256 and the digest is signed by the log key.
func signRekorSET(t *testing.T, logKey *ecdsa.PrivateKey, payload cbundle.RekorPayload) []byte {
	t.Helper()
	contents, err := json.Marshal(payload)
	require.NoError(t, err)
	canonicalized, err := jsoncanonicalizer.Transform(contents)
	require.NoError(t, err)
	digest := sha256.Sum256(canonicalized)
	set, err := ecdsa.SignASN1(rand.Reader, logKey, digest[:])
	require.NoError(t, err)
	return set
}

// newReceiptLogKey returns a fresh ECDSA key standing in for the Rekor log key.
func newReceiptLogKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// receipt builds a RekorBundle whose SET is valid for body under logKey.
func receipt(t *testing.T, logKey *ecdsa.PrivateKey, body string) *cbundle.RekorBundle {
	t.Helper()
	payload := cbundle.RekorPayload{
		Body:           body,
		IntegratedTime: receiptIntegratedTime,
		LogIndex:       424242,
		LogID:          calculateLogID(t, logKey.Public()),
	}
	return &cbundle.RekorBundle{
		SignedEntryTimestamp: signRekorSET(t, logKey, payload),
		Payload:              payload,
	}
}

// receiptCheckOpts trusts exactly logKey via the legacy RekorPubKeys trust
// model.
func receiptCheckOpts(t *testing.T, logKey *ecdsa.PrivateKey) *CheckOpts {
	t.Helper()
	keys := NewTrustedTransparencyLogPubKeys()
	keys.Keys[calculateLogID(t, logKey.Public())] = TransparencyLogPubKey{
		PubKey: logKey.Public(),
		Status: tuf.Active,
	}
	return &CheckOpts{RekorPubKeys: &keys}
}

// receiptTrustedMaterial is a TrustedMaterial exposing a single Rekor log.
type receiptTrustedMaterial struct {
	root.BaseTrustedMaterial
	logs map[string]*root.TransparencyLog
}

func (m receiptTrustedMaterial) RekorLogs() map[string]*root.TransparencyLog {
	return m.logs
}

// receiptTrustedRoot trusts exactly logKey at receiptIntegratedTime through the
// modern trusted-root model.
func receiptTrustedRoot(t *testing.T, logKey *ecdsa.PrivateKey) root.TrustedMaterial {
	t.Helper()
	logID := calculateLogID(t, logKey.Public())
	rawID, err := hex.DecodeString(logID)
	require.NoError(t, err)
	integrated := time.Unix(receiptIntegratedTime, 0)
	return &receiptTrustedMaterial{logs: map[string]*root.TransparencyLog{
		logID: {
			BaseURL:             "https://rekor.example.com",
			ID:                  rawID,
			ValidityPeriodStart: integrated.Add(-time.Hour),
			ValidityPeriodEnd:   integrated.Add(time.Hour),
			HashFunc:            crypto.SHA256,
			PublicKey:           logKey.Public(),
			SignatureHashFunc:   crypto.SHA256,
		},
	}}
}

// signatureFixture is a self-consistent artifact signature: payload, the
// signature over its digest, and the signer certificate.
type signatureFixture struct {
	payload []byte
	b64sig  string
	certPEM []byte
}

func newSignatureFixture(t *testing.T, rootCert *x509.Certificate, rootKey crypto.Signer, subject string, payload []byte) *signatureFixture {
	t.Helper()
	cert, key, err := test.GenerateLeafCert(subject, "https://issuer.example.com", rootCert, rootKey)
	require.NoError(t, err)
	certPEM, err := cryptoutils.MarshalCertificateToPEM(cert)
	require.NoError(t, err)
	digest := sha256.Sum256(payload)
	rawSig, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	return &signatureFixture{
		payload: payload,
		b64sig:  base64.StdEncoding.EncodeToString(rawSig),
		certPEM: certPEM,
	}
}

// hashedRekordBody renders the Rekor entry body a log records for this
// signature.
func (f *signatureFixture) hashedRekordBody(t *testing.T) string {
	t.Helper()
	hash := sha256.Sum256(f.payload)
	body := fmt.Sprintf(
		`{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{"data":{"hash":{"algorithm":"sha256","value":%q}},"signature":{"content":%q,"publicKey":{"content":%q}}}}`,
		hex.EncodeToString(hash[:]), f.b64sig, base64.StdEncoding.EncodeToString(f.certPEM))
	return base64.StdEncoding.EncodeToString([]byte(body))
}

// receiptSignatureLayer builds the OCI signature layer being verified, with the
// receipt attached exactly as cosign attaches it in an OCI annotation.
func receiptSignatureLayer(t *testing.T, payload []byte, b64sig string, certPEM []byte, b *cbundle.RekorBundle) oci.Signature {
	t.Helper()
	sig, err := static.NewSignature(payload, b64sig, static.WithCertChain(certPEM, nil), static.WithBundle(b))
	require.NoError(t, err)
	return sig
}

// attestationFixture is a self-consistent DSSE attestation: the statement, the
// signed envelope, and the signer certificate.
type attestationFixture struct {
	statement []byte
	envelope  []byte
	b64sig    string
	certPEM   []byte
}

func newAttestationFixture(t *testing.T, rootCert *x509.Certificate, rootKey crypto.Signer, subject string, statement []byte) *attestationFixture {
	t.Helper()
	cert, key, err := test.GenerateLeafCert(subject, "https://issuer.example.com", rootCert, rootKey)
	require.NoError(t, err)
	return attestationFor(t, cert, key, statement)
}

// newAttestationFixtures returns two attestations over different statements
// that share one signer, so that a receipt for one can be replayed against the
// other without the signer also changing.
func newAttestationFixtures(t *testing.T, rootCert *x509.Certificate, rootKey crypto.Signer, subject string, statements ...[]byte) []*attestationFixture {
	t.Helper()
	cert, key, err := test.GenerateLeafCert(subject, "https://issuer.example.com", rootCert, rootKey)
	require.NoError(t, err)
	fixtures := make([]*attestationFixture, 0, len(statements))
	for _, statement := range statements {
		fixtures = append(fixtures, attestationFor(t, cert, key, statement))
	}
	return fixtures
}

// attestationFor signs statement into a DSSE envelope with the given signer.
func attestationFor(t *testing.T, cert *x509.Certificate, key crypto.Signer, statement []byte) *attestationFixture {
	t.Helper()
	certPEM, err := cryptoutils.MarshalCertificateToPEM(cert)
	require.NoError(t, err)

	pae := dsse.PAE("application/vnd.in-toto+json", statement)
	digest := sha256.Sum256(pae)
	rawSig, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	b64sig := base64.StdEncoding.EncodeToString(rawSig)

	envelope, err := json.Marshal(dsse.Envelope{
		PayloadType: "application/vnd.in-toto+json",
		Payload:     base64.StdEncoding.EncodeToString(statement),
		Signatures:  []dsse.Signature{{Sig: b64sig}},
	})
	require.NoError(t, err)

	return &attestationFixture{
		statement: statement,
		envelope:  envelope,
		b64sig:    b64sig,
		certPEM:   certPEM,
	}
}

// dsseBody renders the Rekor entry body a log records for this attestation.
func (f *attestationFixture) dsseBody(t *testing.T) string {
	t.Helper()
	envelopeHash := sha256.Sum256(f.envelope)
	payloadHash := sha256.Sum256(f.statement)
	body := fmt.Sprintf(
		`{"apiVersion":"0.0.1","kind":"dsse","spec":{"envelopeHash":{"algorithm":"sha256","value":%q},"payloadHash":{"algorithm":"sha256","value":%q},"signatures":[{"signature":%q,"verifier":%q}]}}`,
		hex.EncodeToString(envelopeHash[:]), hex.EncodeToString(payloadHash[:]),
		f.b64sig, base64.StdEncoding.EncodeToString(f.certPEM))
	return base64.StdEncoding.EncodeToString([]byte(body))
}

// receiptAttestationLayer builds the OCI attestation layer being verified, with
// the receipt attached. An attestation layer carries the signature inside the
// envelope, so the layer signature is empty.
func receiptAttestationLayer(t *testing.T, envelope []byte, certPEM []byte, b *cbundle.RekorBundle) oci.Signature {
	t.Helper()
	sig, err := static.NewAttestation(envelope, static.WithCertChain(certPEM, nil), static.WithBundle(b))
	require.NoError(t, err)
	return sig
}

func TestVerifyBundleReceiptBindingForSignatures(t *testing.T) {
	rootCert, rootKey, err := test.GenerateRootCa()
	require.NoError(t, err)

	artifactA := []byte("artifact-A")
	artifactB := []byte("artifact-B")

	// The same artifact signed by two different identities produces two
	// genuine, independent signing events.
	signerA := newSignatureFixture(t, rootCert, rootKey, "signer-a@example.com", artifactA)
	signerB := newSignatureFixture(t, rootCert, rootKey, "signer-b@example.com", artifactA)

	// The signer's own receipt over artifact B.
	signerAOverB := newSignatureFixture(t, rootCert, rootKey, "signer-a@example.com", artifactB)

	logKey := newReceiptLogKey(t)
	untrustedLogKey := newReceiptLogKey(t)

	bodyA := signerA.hashedRekordBody(t)
	bodyAOverB := signerAOverB.hashedRekordBody(t)
	bodyB := signerB.hashedRekordBody(t)

	// A receipt that the log really signed, but whose metadata was altered
	// after signing.
	tampered := receipt(t, logKey, bodyA)
	tampered.Payload.LogIndex++

	for _, tc := range []struct {
		name      string
		sig       func(t *testing.T, b *cbundle.RekorBundle) oci.Signature
		bundle    *cbundle.RekorBundle
		opts      *CheckOpts
		wantErr   string
		wantValid bool
	}{
		{
			name:      "authentic receipt verifies under trusted log keys",
			sig:       func(t *testing.T, b *cbundle.RekorBundle) oci.Signature { return signerA.layer(t, artifactA, b) },
			bundle:    receipt(t, logKey, bodyA),
			opts:      receiptCheckOpts(t, logKey),
			wantValid: true,
		},
		{
			name:      "authentic receipt verifies under a trusted root",
			sig:       func(t *testing.T, b *cbundle.RekorBundle) oci.Signature { return signerA.layer(t, artifactA, b) },
			bundle:    receipt(t, logKey, bodyA),
			opts:      &CheckOpts{TrustedMaterial: receiptTrustedRoot(t, logKey)},
			wantValid: true,
		},
		{
			name:    "rejects authentic receipt belonging to another signing event",
			sig:     func(t *testing.T, b *cbundle.RekorBundle) oci.Signature { return signerA.layer(t, artifactA, b) },
			bundle:  receipt(t, logKey, bodyB),
			opts:    receiptCheckOpts(t, logKey),
			wantErr: "signature in bundle does not match",
		},
		{
			name: "rejects authentic receipt when the signed content is substituted",
			// Receipt is genuine for artifact A; the layer claims artifact B
			// while reusing A's signature and certificate.
			sig: func(t *testing.T, b *cbundle.RekorBundle) oci.Signature {
				return receiptSignatureLayer(t, artifactB, signerA.b64sig, signerA.certPEM, b)
			},
			bundle:  receipt(t, logKey, bodyA),
			opts:    receiptCheckOpts(t, logKey),
			wantErr: "matching bundle to payload",
		},
		{
			name: "rejects authentic receipt when the signer is substituted",
			// Receipt is genuine for signer A; the layer presents signer B's
			// certificate over A's payload and signature.
			sig: func(t *testing.T, b *cbundle.RekorBundle) oci.Signature {
				return receiptSignatureLayer(t, artifactA, signerA.b64sig, signerB.certPEM, b)
			},
			bundle:  receipt(t, logKey, bodyA),
			opts:    receiptCheckOpts(t, logKey),
			wantErr: "comparing public key PEMs",
		},
		{
			name:    "rejects log-signed receipt for another artifact under a trusted root",
			sig:     func(t *testing.T, b *cbundle.RekorBundle) oci.Signature { return signerA.layer(t, artifactA, b) },
			bundle:  receipt(t, logKey, bodyAOverB),
			opts:    &CheckOpts{TrustedMaterial: receiptTrustedRoot(t, logKey)},
			wantErr: "signature in bundle does not match",
		},
		{
			name:    "rejects receipt signed by a log key that is not trusted",
			sig:     func(t *testing.T, b *cbundle.RekorBundle) oci.Signature { return signerA.layer(t, artifactA, b) },
			bundle:  receipt(t, untrustedLogKey, bodyA),
			opts:    receiptCheckOpts(t, logKey),
			wantErr: "rekor log public key not found for payload",
		},
		{
			name:    "rejects receipt whose trusted root does not contain the log",
			sig:     func(t *testing.T, b *cbundle.RekorBundle) oci.Signature { return signerA.layer(t, artifactA, b) },
			bundle:  receipt(t, logKey, bodyA),
			opts:    &CheckOpts{TrustedMaterial: receiptTrustedRoot(t, untrustedLogKey)},
			wantErr: "verifying bundle with trusted root",
		},
		{
			name:    "rejects receipt metadata altered after signing",
			sig:     func(t *testing.T, b *cbundle.RekorBundle) oci.Signature { return signerA.layer(t, artifactA, b) },
			bundle:  tampered,
			opts:    receiptCheckOpts(t, logKey),
			wantErr: "unable to verify SET",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verified, err := VerifyBundle(tc.sig(t, tc.bundle), tc.opts)
			if tc.wantValid {
				require.NoError(t, err)
				require.True(t, verified)
				return
			}
			require.Error(t, err)
			require.False(t, verified)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestVerifyBundleReceiptBindingForAttestations(t *testing.T) {
	rootCert, rootKey, err := test.GenerateRootCa()
	require.NoError(t, err)

	statementA := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"https://example.com/a","predicate":{}}`)
	statementB := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"https://example.com/b","predicate":{}}`)

	// One signer attests to two different statements. attestB is a genuine
	// attestation by that same signer, so replaying its receipt against
	// attestA isolates the signed-content binding.
	shared := newAttestationFixtures(t, rootCert, rootKey, "signer-a@example.com", statementA, statementB)
	attestA, attestB := shared[0], shared[1]

	// A distinct identity signing attestation A.
	otherSigner := newAttestationFixture(t, rootCert, rootKey, "signer-b@example.com", statementA)

	logKey := newReceiptLogKey(t)
	untrustedLogKey := newReceiptLogKey(t)

	bodyA := attestA.dsseBody(t)
	bodyB := attestB.dsseBody(t)

	tampered := receipt(t, logKey, bodyA)
	tampered.Payload.IntegratedTime++

	for _, tc := range []struct {
		name      string
		sig       func(t *testing.T, b *cbundle.RekorBundle) oci.Signature
		bundle    *cbundle.RekorBundle
		opts      *CheckOpts
		wantErr   string
		wantValid bool
	}{
		{
			name: "authentic attestation receipt verifies under trusted log keys",
			sig: func(t *testing.T, b *cbundle.RekorBundle) oci.Signature {
				return receiptAttestationLayer(t, attestA.envelope, attestA.certPEM, b)
			},
			bundle:    receipt(t, logKey, bodyA),
			opts:      receiptCheckOpts(t, logKey),
			wantValid: true,
		},
		{
			name: "authentic attestation receipt verifies under a trusted root",
			sig: func(t *testing.T, b *cbundle.RekorBundle) oci.Signature {
				return receiptAttestationLayer(t, attestA.envelope, attestA.certPEM, b)
			},
			bundle:    receipt(t, logKey, bodyA),
			opts:      &CheckOpts{TrustedMaterial: receiptTrustedRoot(t, logKey)},
			wantValid: true,
		},
		{
			name: "rejects authentic receipt belonging to another attestation",
			// Receipt is genuine for the signer's attestation B; the layer
			// carries the same signer's attestation A.
			sig: func(t *testing.T, b *cbundle.RekorBundle) oci.Signature {
				return receiptAttestationLayer(t, attestA.envelope, attestA.certPEM, b)
			},
			bundle:  receipt(t, logKey, bodyB),
			opts:    receiptCheckOpts(t, logKey),
			wantErr: "matching bundle to payload",
		},
		{
			name: "rejects authentic receipt when the signed content is substituted",
			// Receipt is genuine for attestation A and the signer matches, but
			// the layer carries the signer's other attestation.
			sig: func(t *testing.T, b *cbundle.RekorBundle) oci.Signature {
				return receiptAttestationLayer(t, attestB.envelope, attestA.certPEM, b)
			},
			bundle:  receipt(t, logKey, bodyA),
			opts:    receiptCheckOpts(t, logKey),
			wantErr: "matching bundle to payload",
		},
		{
			name: "rejects authentic receipt when the signer is substituted",
			// Receipt is genuine for attestation A; the layer claims a
			// different signer's certificate over the same envelope.
			sig: func(t *testing.T, b *cbundle.RekorBundle) oci.Signature {
				return receiptAttestationLayer(t, attestA.envelope, otherSigner.certPEM, b)
			},
			bundle:  receipt(t, logKey, bodyA),
			opts:    receiptCheckOpts(t, logKey),
			wantErr: "comparing public key PEMs",
		},
		{
			name: "rejects receipt signed by a log key that is not trusted",
			sig: func(t *testing.T, b *cbundle.RekorBundle) oci.Signature {
				return receiptAttestationLayer(t, attestA.envelope, attestA.certPEM, b)
			},
			bundle:  receipt(t, untrustedLogKey, bodyA),
			opts:    receiptCheckOpts(t, logKey),
			wantErr: "rekor log public key not found for payload",
		},
		{
			name: "rejects receipt metadata altered after signing",
			sig: func(t *testing.T, b *cbundle.RekorBundle) oci.Signature {
				return receiptAttestationLayer(t, attestA.envelope, attestA.certPEM, b)
			},
			bundle:  tampered,
			opts:    receiptCheckOpts(t, logKey),
			wantErr: "unable to verify SET",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verified, err := VerifyBundle(tc.sig(t, tc.bundle), tc.opts)
			if tc.wantValid {
				require.NoError(t, err)
				require.True(t, verified)
				return
			}
			require.Error(t, err)
			require.False(t, verified)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

// layer builds the OCI signature layer for this fixture with the given receipt.
func (f *signatureFixture) layer(t *testing.T, payload []byte, b *cbundle.RekorBundle) oci.Signature {
	t.Helper()
	return receiptSignatureLayer(t, payload, f.b64sig, f.certPEM, b)
}
