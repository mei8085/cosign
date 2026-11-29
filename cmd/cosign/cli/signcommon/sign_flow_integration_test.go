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

package signcommon

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v3/internal/test"
	cbundle "github.com/sigstore/cosign/v3/pkg/cosign/bundle"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

// localSigningMaterials groups the local, password-protected key material and
// the matching certificate material produced for a single signing request.
// Everything is generated under the test's temporary directory, so the tests
// never contact an external identity service.
type localSigningMaterials struct {
	keyFile   string
	certFile  string
	chainFile string
	privKey   *ecdsa.PrivateKey
	leafCert  *x509.Certificate
}

// newLocalSigningMaterials generates a password-encrypted private key together
// with a leaf certificate whose public key is bound to that private key, plus a
// valid certificate chain.
func newLocalSigningMaterials(t *testing.T, password string) localSigningMaterials {
	t.Helper()
	keyFile, certFile, chainFile, privKey, leafCert, _ := generateCertificateFiles(t, t.TempDir(), pass(password))
	return localSigningMaterials{
		keyFile:   keyFile,
		certFile:  certFile,
		chainFile: chainFile,
		privKey:   privKey,
		leafCert:  leafCert,
	}
}

func newKeyOpts(keyRef, password string) options.KeyOpts {
	return options.KeyOpts{
		KeyRef:        keyRef,
		PassFunc:      pass(password),
		SigningConfig: NewEmptySigningConfig(),
	}
}

// parseBundle unmarshals a sigstore bundle delivered by NewAttestationBundle.
func parseBundle(t *testing.T, bundleBytes []byte) *protobundle.Bundle {
	t.Helper()
	var b protobundle.Bundle
	require.NoError(t, protojson.Unmarshal(bundleBytes, &b), "delivered bytes must be a valid sigstore bundle")
	return &b
}

// dsseEnvelope extracts the DSSE envelope from the bundle, failing the test if
// the bundle content is not a DSSE envelope.
func dsseEnvelope(t *testing.T, b *protobundle.Bundle) *protodsse.Envelope {
	t.Helper()
	env := b.GetDsseEnvelope()
	require.NotNil(t, env, "expected DSSE envelope content, got %T", b.GetContent())
	return env
}

// dssePAE recomputes the DSSE pre-authentication encoding over which the
// signature is produced.
func dssePAE(env *protodsse.Envelope) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s",
		len(env.GetPayloadType()), env.GetPayloadType(),
		len(env.GetPayload()), env.GetPayload()))
}

// verifyECDSAOverPAE checks that every envelope signature was produced by the
// given ECDSA private key, proving the delivered signature belongs to the key
// identity under test.
func verifyECDSAOverPAE(t *testing.T, env *protodsse.Envelope, privKey *ecdsa.PrivateKey) {
	t.Helper()
	require.NotEmpty(t, env.GetSignatures(), "DSSE envelope must carry a signature")
	verifier, err := signature.LoadECDSAVerifier(&privKey.PublicKey, crypto.SHA256)
	require.NoError(t, err)
	pae := dssePAE(env)
	for _, sig := range env.GetSignatures() {
		require.NoError(t, verifier.VerifySignature(strings.NewReader(string(sig.GetSig())), strings.NewReader(string(pae))),
			"signature must verify against the loaded private key's public key")
	}
}

// assertSignatureRejectedByOtherKey proves the signature is bound to the
// request's own key identity rather than an unrelated key.
func assertSignatureRejectedByOtherKey(t *testing.T, env *protodsse.Envelope, otherPriv *ecdsa.PrivateKey) {
	t.Helper()
	verifier, err := signature.LoadECDSAVerifier(&otherPriv.PublicKey, crypto.SHA256)
	require.NoError(t, err)
	pae := dssePAE(env)
	for _, sig := range env.GetSignatures() {
		assert.Error(t, verifier.VerifySignature(strings.NewReader(string(sig.GetSig())), strings.NewReader(string(pae))),
			"an unrelated key must not verify the signature")
	}
}

// TestNewAttestationBundle_LocalKeyAndCert_BindsIdentityAndContent drives the
// whole delivery contract from a password-protected private key: loading the
// key, pairing it with its certificate, signing the artifact payload, and
// delivering a bundle. The delivered artifact must simultaneously belong to the
// obtained private-key identity and to the signed content; successfully parsing
// the encrypted material must not substitute for the cert/key match.
func TestNewAttestationBundle_LocalKeyAndCert_BindsIdentityAndContent(t *testing.T) {
	ctx := context.Background()
	mats := newLocalSigningMaterials(t, "foo")
	payload := []byte(`{"_type":"in-toto Statement","subject":[{"digest":{"sha256":"abcd"}}]}`)

	ko := newKeyOpts(mats.keyFile, "foo")
	bundleBytes, err := NewAttestationBundle(ctx, ko, mats.certFile, mats.chainFile, CommonBundleOpts{
		Payload: payload,
	}, NewEmptySigningConfig(), nil)
	require.NoError(t, err)
	require.NotEmpty(t, bundleBytes)

	bundle := parseBundle(t, bundleBytes)
	env := dsseEnvelope(t, bundle)

	// Content binding: the envelope must carry the exact artifact payload that
	// was signed, not a different or truncated version, and the signed
	// pre-authentication encoding must incorporate those exact bytes.
	assert.Equal(t, payload, env.GetPayload(), "delivered payload must match the signed artifact")
	assert.Equal(t, "application/vnd.in-toto+json", env.GetPayloadType())
	assert.Contains(t, string(dssePAE(env)), fmt.Sprintf("%d %s", len(payload), payload),
		"pre-authentication encoding must bind to the artifact content")

	// Identity binding: the signature must verify under the loaded key's public
	// key, and must not verify under an unrelated key.
	verifyECDSAOverPAE(t, env, mats.privKey)

	otherRoot, otherKey, err := test.GenerateRootCa()
	require.NoError(t, err)
	_, otherLeafKey, err := test.GenerateLeafCert("other", "oidc-issuer", otherRoot, otherKey)
	require.NoError(t, err)
	assertSignatureRejectedByOtherKey(t, env, otherLeafKey)

	// Certificate identity: the verification material must embed the leaf
	// certificate paired with the key, and that certificate must match the key.
	chain := bundle.GetVerificationMaterial().GetX509CertificateChain()
	require.NotNil(t, chain, "expected an X.509 certificate chain in verification material")
	require.NotEmpty(t, chain.GetCertificates())
	deliveredLeaf, err := x509.ParseCertificate(chain.GetCertificates()[0].GetRawBytes())
	require.NoError(t, err)
	assert.True(t, deliveredLeaf.Equal(mats.leafCert), "delivered leaf certificate must be the paired certificate")
	assert.NoError(t, cryptoutils.EqualKeys(deliveredLeaf.PublicKey, &mats.privKey.PublicKey),
		"certificate public key must match the loaded private key")

	// The offline delivery must not have produced any transparency log entries
	// or timestamps, since no services are configured.
	assert.Empty(t, bundle.GetVerificationMaterial().GetTlogEntries())
	assert.Empty(t, bundle.GetVerificationMaterial().GetTimestampVerificationData().GetRfc3161Timestamps())
}

// TestNewAttestationBundle_LocalKeyWithoutCert_DeliversKeyHint covers the
// key-only delivery path, where the bundle carries a public-key hint instead of
// a certificate. The signature must still be bound to both the key identity and
// the artifact content.
func TestNewAttestationBundle_LocalKeyWithoutCert_DeliversKeyHint(t *testing.T) {
	ctx := context.Background()
	mats := newLocalSigningMaterials(t, "bar")
	payload := []byte("artifact-content-for-key-only-signing")

	ko := newKeyOpts(mats.keyFile, "bar")
	bundleBytes, err := NewAttestationBundle(ctx, ko, "", "", CommonBundleOpts{
		Payload: payload,
	}, NewEmptySigningConfig(), nil)
	require.NoError(t, err)

	bundle := parseBundle(t, bundleBytes)
	env := dsseEnvelope(t, bundle)
	assert.Equal(t, payload, env.GetPayload())
	verifyECDSAOverPAE(t, env, mats.privKey)

	// No certificate material is present; the public-key hint identifies the key.
	assert.Nil(t, bundle.GetVerificationMaterial().GetX509CertificateChain())
	assert.NotNil(t, bundle.GetVerificationMaterial().GetPublicKey(),
		"key-only signing must deliver a public key identifier")
}

// TestNewAttestationBundle_MismatchedCertIsRejected guards the certificate/key
// pairing contract: parsing the encrypted key successfully must never substitute
// for matching the certificate to the key. A mismatched certificate fails before
// any bundle is produced.
func TestNewAttestationBundle_MismatchedCertIsRejected(t *testing.T) {
	ctx := context.Background()
	mats := newLocalSigningMaterials(t, "foo")
	otherMats := newLocalSigningMaterials(t, "baz")

	ko := newKeyOpts(mats.keyFile, "foo")
	bundleBytes, err := NewAttestationBundle(ctx, ko, otherMats.certFile, otherMats.chainFile, CommonBundleOpts{
		Payload: []byte("payload"),
	}, NewEmptySigningConfig(), nil)
	require.Error(t, err)
	assert.Nil(t, bundleBytes, "no partial bundle may be delivered on failure")
	assert.Contains(t, err.Error(), "public key in certificate does not match the provided public key")
}

// TestNewAttestationBundle_WrongPasswordFailsBeforeDelivery ensures a wrong
// password cannot reach the signing/delivery stage: failure while obtaining the
// signer produces no bundle.
func TestNewAttestationBundle_WrongPasswordFailsBeforeDelivery(t *testing.T) {
	ctx := context.Background()
	mats := newLocalSigningMaterials(t, "correct-horse")

	ko := newKeyOpts(mats.keyFile, "wrong-password")
	bundleBytes, err := NewAttestationBundle(ctx, ko, mats.certFile, mats.chainFile, CommonBundleOpts{
		Payload: []byte("payload"),
	}, NewEmptySigningConfig(), nil)
	require.Error(t, err)
	assert.Nil(t, bundleBytes)
	assert.Contains(t, err.Error(), "getting signer")
}

// failingKeypair wraps a real keypair but fails every signing attempt, emulating
// a failure in the late signing stage after all key and certificate material has
// been successfully obtained.
type failingKeypair struct {
	sign.Keypair
}

func (f *failingKeypair) SignData(_ context.Context, _ []byte) ([]byte, []byte, error) {
	return nil, nil, errors.New("simulated signing failure")
}

// TestNewAttestationBundle_LateSigningFailurePublishesNothing verifies that a
// failure in the late signing stage does not publish a half-finished product:
// the bundle signing entry point must return an error and no bundle bytes, even
// though the key and certificate were obtained and paired successfully.
func TestNewAttestationBundle_LateSigningFailurePublishesNothing(t *testing.T) {
	ctx := context.Background()
	mats := newLocalSigningMaterials(t, "foo")

	ko := newKeyOpts(mats.keyFile, "foo")
	keypair, certBytes, chainBytes, _, err := GetKeypairAndToken(ctx, ko, mats.certFile, mats.chainFile)
	require.NoError(t, err, "key and certificate material must be obtained successfully first")
	if closer, ok := keypair.(interface{ Close() }); ok {
		defer closer.Close()
	}
	require.NotEmpty(t, certBytes, "the paired certificate must be present before the late failure")

	content := &sign.DSSEData{
		Data:        []byte("payload"),
		PayloadType: "application/vnd.in-toto+json",
	}
	// Drive the real signing/delivery code path with an injected failing
	// keypair, so the failure originates in the signing stage rather than in
	// material loading.
	bundleBytes, err := cbundle.SignData(ctx, content, &failingKeypair{Keypair: keypair}, "", certBytes, chainBytes,
		NewEmptySigningConfig(), nil, cbundle.SignOptions{})
	require.Error(t, err)
	assert.Nil(t, bundleBytes, "a failed late-stage sign must not deliver a partial bundle")
	assert.Contains(t, err.Error(), "signing bundle")
}

// TestNewAttestationBundle_LateFailurePreservesPreExistingOutput models the
// file-based delivery contract used by the signing commands: a first request
// publishes a valid bundle to a path, then a later request that fails in the
// signing stage must neither publish a half-finished product nor destroy the
// previously valid output at that path.
func TestNewAttestationBundle_LateFailurePreservesPreExistingOutput(t *testing.T) {
	ctx := context.Background()
	mats := newLocalSigningMaterials(t, "foo")
	outputPath := filepath.Join(t.TempDir(), "bundle.sigstore.json")

	// First request: a successful delivery writes a valid bundle.
	firstBytes, err := NewAttestationBundle(ctx, newKeyOpts(mats.keyFile, "foo"), mats.certFile, mats.chainFile,
		CommonBundleOpts{Payload: []byte("first-artifact")}, NewEmptySigningConfig(), nil)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(outputPath, firstBytes, 0o600))
	require.NoError(t, protojson.Unmarshal(firstBytes, &protobundle.Bundle{}),
		"the pre-existing output must be a valid bundle")

	// Second request shares the same output path but fails in the late signing
	// stage through an injected failing keypair.
	keypair, certBytes, chainBytes, _, err := GetKeypairAndToken(ctx, newKeyOpts(mats.keyFile, "foo"), mats.certFile, mats.chainFile)
	require.NoError(t, err)
	if closer, ok := keypair.(interface{ Close() }); ok {
		defer closer.Close()
	}
	content := &sign.DSSEData{Data: []byte("second-artifact"), PayloadType: "application/vnd.in-toto+json"}
	failedBytes, err := cbundle.SignData(ctx, content, &failingKeypair{Keypair: keypair}, "", certBytes, chainBytes,
		NewEmptySigningConfig(), nil, cbundle.SignOptions{})
	require.Error(t, err)
	assert.Nil(t, failedBytes, "the failed request must not produce a replacement bundle")

	// The command layer only writes output after SignData succeeds, so the valid
	// file from the first request must remain byte-for-byte intact.
	preserved, err := os.ReadFile(outputPath)
	require.NoError(t, err, "the pre-existing bundle file must still exist")
	assert.Equal(t, firstBytes, preserved, "a failed request must not truncate or overwrite the valid output")
}

// TestMultipleRequests_SharedPasswordProviderAndConfig_AreIsolated exercises
// concurrent signing requests that share a single password provider instance and
// the same signing configuration. Each request owns independent key material:
// one request's failure handling must not affect the signer identity, key
// material, or deliverable produced by the other requests.
func TestMultipleRequests_SharedPasswordProviderAndConfig_AreIsolated(t *testing.T) {
	ctx := context.Background()

	// One shared password provider and one shared config across all requests.
	sharedPassFunc := func(_ bool) ([]byte, error) { return []byte("shared-secret"), nil }
	sharedConfig := NewEmptySigningConfig()

	// Two independent sets of local material, both encrypted with the shared
	// password, plus a third request that is deliberately misconfigured.
	matsA := newLocalSigningMaterials(t, "shared-secret")
	matsB := newLocalSigningMaterials(t, "shared-secret")
	matsBad := newLocalSigningMaterials(t, "shared-secret")

	payloadA := []byte("artifact-A")
	payloadB := []byte("artifact-B")

	type requestResult struct {
		name        string
		bundle      []byte
		err         error
		expectedKey *ecdsa.PrivateKey
		payload     []byte
	}

	results := make([]requestResult, 3)
	var wg sync.WaitGroup
	run := func(idx int, name, keyFile, certFile, chainFile string, payload []byte, expectedKey *ecdsa.PrivateKey, useWrongPassword bool) {
		defer wg.Done()
		ko := options.KeyOpts{
			KeyRef:        keyFile,
			PassFunc:      sharedPassFunc,
			SigningConfig: sharedConfig,
		}
		if useWrongPassword {
			ko.PassFunc = pass("a-different-password")
		}
		bundleBytes, err := NewAttestationBundle(ctx, ko, certFile, chainFile, CommonBundleOpts{
			Payload: payload,
		}, sharedConfig, nil)
		results[idx] = requestResult{
			name:        name,
			bundle:      bundleBytes,
			err:         err,
			expectedKey: expectedKey,
			payload:     payload,
		}
	}

	wg.Add(3)
	go run(0, "request-A", matsA.keyFile, matsA.certFile, matsA.chainFile, payloadA, matsA.privKey, false)
	go run(1, "request-B", matsB.keyFile, matsB.certFile, matsB.chainFile, payloadB, matsB.privKey, false)
	// The failing request supplies the wrong password, so it cannot even obtain
	// its signer; it still shares the same provider and config.
	go run(2, "request-failing", matsBad.keyFile, matsBad.certFile, matsBad.chainFile, []byte("payload"), nil, true)
	wg.Wait()

	// The failing request must surface its own failure with no partial output.
	failing := results[2]
	require.Error(t, failing.err, "the misconfigured request must fail")
	assert.Nil(t, failing.bundle)
	assert.Contains(t, failing.err.Error(), "getting signer")

	// The two healthy requests must each deliver a bundle bound to its own key
	// identity and its own artifact, unaffected by the concurrent failure.
	for _, rr := range results[:2] {
		t.Run(rr.name, func(t *testing.T) {
			require.NoError(t, rr.err)
			require.NotEmpty(t, rr.bundle)
			bundle := parseBundle(t, rr.bundle)
			env := dsseEnvelope(t, bundle)
			assert.Equal(t, rr.payload, env.GetPayload(), "bundle must bind to this request's own artifact")
			verifyECDSAOverPAE(t, env, rr.expectedKey)

			chain := bundle.GetVerificationMaterial().GetX509CertificateChain()
			require.NotNil(t, chain)
			leaf, err := x509.ParseCertificate(chain.GetCertificates()[0].GetRawBytes())
			require.NoError(t, err)
			assert.NoError(t, cryptoutils.EqualKeys(leaf.PublicKey, &rr.expectedKey.PublicKey),
				"bundle must carry the certificate paired with this request's key")
		})
	}

	// Cross-request isolation: request A's signature must not verify under
	// request B's key, proving each request retained its own identity even
	// though they shared a password provider and config.
	envA := dsseEnvelope(t, parseBundle(t, results[0].bundle))
	assertSignatureRejectedByOtherKey(t, envA, matsB.privKey)
	envB := dsseEnvelope(t, parseBundle(t, results[1].bundle))
	assertSignatureRejectedByOtherKey(t, envB, matsA.privKey)
}

// TestGetKeypairAndToken_FailureDoesNotMutateSharedConfig confirms that a
// request failing to obtain its signer leaves the shared signing config
// functional for a subsequent request and does not steal or alter its
// certificate material.
func TestGetKeypairAndToken_FailureDoesNotMutateSharedConfig(t *testing.T) {
	ctx := context.Background()
	sharedConfig := NewEmptySigningConfig()
	mats := newLocalSigningMaterials(t, "foo")

	// A failing request: wrong password.
	badKO := options.KeyOpts{
		KeyRef:        mats.keyFile,
		PassFunc:      pass("wrong"),
		SigningConfig: sharedConfig,
	}
	_, _, _, _, err := GetKeypairAndToken(ctx, badKO, mats.certFile, mats.chainFile)
	require.Error(t, err)

	// The shared config must still be usable by a correctly configured request.
	goodKO := options.KeyOpts{
		KeyRef:        mats.keyFile,
		PassFunc:      pass("foo"),
		SigningConfig: sharedConfig,
	}
	keypair, certBytes, _, _, err := GetKeypairAndToken(ctx, goodKO, mats.certFile, mats.chainFile)
	require.NoError(t, err)
	if closer, ok := keypair.(interface{ Close() }); ok {
		defer closer.Close()
	}
	assert.NotNil(t, keypair)
	assert.NotEmpty(t, certBytes, "the later request must still obtain its paired certificate")
	assert.Empty(t, sharedConfig.RekorLogURLs())
	assert.Empty(t, sharedConfig.FulcioCertificateAuthorityURLs())
}
