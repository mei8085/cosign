//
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

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/sigstore/cosign/v3/internal/test"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	sgbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// partialTrustedMaterial exposes only a chosen subset of a backing
// TrustedMaterial, letting tests model insufficient explicit trust material.
type partialTrustedMaterial struct {
	root.TrustedMaterial
	keepFulcio bool
	keepRekor  bool
	keepTSA    bool
	keepCT     bool
}

func (p *partialTrustedMaterial) FulcioCertificateAuthorities() []root.CertificateAuthority {
	if !p.keepFulcio {
		return nil
	}
	return p.TrustedMaterial.FulcioCertificateAuthorities()
}

func (p *partialTrustedMaterial) RekorLogs() map[string]*root.TransparencyLog {
	if !p.keepRekor {
		return map[string]*root.TransparencyLog{}
	}
	return p.TrustedMaterial.RekorLogs()
}

func (p *partialTrustedMaterial) TimestampingAuthorities() []root.TimestampingAuthority {
	if !p.keepTSA {
		return nil
	}
	return p.TrustedMaterial.TimestampingAuthorities()
}

func (p *partialTrustedMaterial) CTLogs() map[string]*root.TransparencyLog {
	if !p.keepCT {
		return map[string]*root.TransparencyLog{}
	}
	return p.TrustedMaterial.CTLogs()
}

// mutableTrustedMaterial lets a test swap the material a verifier sees after a
// snapshot was taken, proving the snapshot is independent of later changes (the
// in-process analogue of a background TUF refresh).
type mutableTrustedMaterial struct {
	root.TrustedMaterial
	current root.TrustedMaterial
}

func (m *mutableTrustedMaterial) TimestampingAuthorities() []root.TimestampingAuthority {
	return m.current.TimestampingAuthorities()
}

func (m *mutableTrustedMaterial) FulcioCertificateAuthorities() []root.CertificateAuthority {
	return m.current.FulcioCertificateAuthorities()
}

func (m *mutableTrustedMaterial) RekorLogs() map[string]*root.TransparencyLog {
	return m.current.RekorLogs()
}

func (m *mutableTrustedMaterial) CTLogs() map[string]*root.TransparencyLog {
	return m.current.CTLogs()
}

func (m *mutableTrustedMaterial) PublicKeyVerifier(hint string) (root.TimeConstrainedVerifier, error) {
	return m.current.PublicKeyVerifier(hint)
}

func newAttestationEntity(t *testing.T, virtualSigstore *ca.VirtualSigstore, artifact []byte) verify.SignedEntity {
	t.Helper()
	digest := sha256.Sum256(artifact)
	digestHex := hex.EncodeToString(digest[:])
	statement := []byte(fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://example.com/predicateType","subject":[{"name":"subject","digest":{"sha256":"%s"}}],"predicate":{}}`, digestHex))
	entity, err := virtualSigstore.Attest("foo@example.com", "example issuer", statement)
	require.NoError(t, err)
	return entity
}

// TestVerifyNewBundleMissingTrustMaterialFailsClearly ensures certificate-based
// offline verification fails up front, with an explicit message, when no trust
// material is supplied rather than surfacing a low-level verifier error.
func TestVerifyNewBundleMissingTrustMaterialFailsClearly(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	require.NoError(t, err)

	artifact := []byte("artifact")
	entity := newAttestationEntity(t, virtualSigstore, artifact)

	co := &CheckOpts{
		Identities:          []Identity{{Issuer: "example issuer", Subject: "foo@example.com"}},
		IgnoreSCT:           true,
		UseSignedTimestamps: true,
		// TrustedMaterial intentionally left nil
	}
	_, err = VerifyNewBundle(context.Background(), co, verify.WithArtifact(bytes.NewReader(artifact)), entity)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "explicit trust material")
}

// TestVerifyNewBundleInsufficientTrustMaterialFailsClearly covers each policy
// component that can be under-provisioned by the explicit trusted root.
func TestVerifyNewBundleInsufficientTrustMaterialFailsClearly(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	require.NoError(t, err)

	artifact := []byte("artifact")
	entity := newAttestationEntity(t, virtualSigstore, artifact)
	artifactPolicy := verify.WithArtifact(bytes.NewReader(artifact))
	identity := []Identity{{Issuer: "example issuer", Subject: "foo@example.com"}}

	for _, tc := range []struct {
		name     string
		co       *CheckOpts
		material *partialTrustedMaterial
		wantMsg  string
	}{
		{
			name: "missing Fulcio authority for certificate chain",
			co: &CheckOpts{
				Identities:          identity,
				IgnoreSCT:           true,
				IgnoreTlog:          true,
				UseSignedTimestamps: true,
			},
			material: &partialTrustedMaterial{TrustedMaterial: virtualSigstore, keepTSA: true},
			wantMsg:  "Fulcio certificate authority",
		},
		{
			name: "missing Rekor key when transparency log is required",
			co: &CheckOpts{
				Identities: identity,
				IgnoreSCT:  true,
			},
			material: &partialTrustedMaterial{TrustedMaterial: virtualSigstore, keepFulcio: true, keepTSA: true},
			wantMsg:  "Rekor transparency log key",
		},
		{
			name: "missing timestamping authority when signed timestamps are required",
			co: &CheckOpts{
				Identities:          identity,
				IgnoreSCT:           true,
				IgnoreTlog:          true,
				UseSignedTimestamps: true,
			},
			material: &partialTrustedMaterial{TrustedMaterial: virtualSigstore, keepFulcio: true},
			wantMsg:  "timestamping authority",
		},
		{
			name: "missing CT log key when SCT verification is required",
			co: &CheckOpts{
				Identities: identity,
				IgnoreSCT:  false,
				IgnoreTlog: true,
			},
			material: &partialTrustedMaterial{TrustedMaterial: virtualSigstore, keepFulcio: true},
			wantMsg:  "certificate transparency log key",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.co.TrustedMaterial = tc.material
			_, err := VerifyNewBundle(context.Background(), tc.co, artifactPolicy, entity)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "explicit trust material is insufficient")
			assert.Contains(t, err.Error(), tc.wantMsg)
		})
	}
}

// TestVerifyNewBundleKeyOnlyWithoutTrustMaterial confirms an explicit public
// key remains a sufficient standalone anchor when tlog and timestamp checks are
// disabled, so the preflight does not demand a trusted root that is not needed.
func TestVerifyNewBundleKeyOnlyWithoutTrustMaterial(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	require.NoError(t, err)

	artifact := []byte("artifact")
	digest := sha256.Sum256(artifact)

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	sv, err := signature.LoadECDSASignerVerifier(privKey, crypto.SHA256)
	require.NoError(t, err)

	sig, err := sv.SignMessage(bytes.NewReader(artifact))
	require.NoError(t, err)
	ts, err := virtualSigstore.TimestampResponse(sig)
	require.NoError(t, err)

	b, err := sgbundle.NewBundle(&protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.3",
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_PublicKey{
				PublicKey: &protocommon.PublicKeyIdentifier{Hint: ""},
			},
			TimestampVerificationData: &protobundle.TimestampVerificationData{
				Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{{SignedTimestamp: ts}},
			},
		},
		Content: &protobundle.Bundle_MessageSignature{
			MessageSignature: &protocommon.MessageSignature{
				MessageDigest: &protocommon.HashOutput{
					Algorithm: protocommon.HashAlgorithm_SHA2_256,
					Digest:    digest[:],
				},
				Signature: sig,
			},
		},
	})
	require.NoError(t, err)

	// Key-only, no tlog, no signed timestamp requirement: no trusted root needed.
	co := &CheckOpts{
		SigVerifier: sv,
		IgnoreTlog:  true,
	}
	_, err = VerifyNewBundle(context.Background(), co, verify.WithArtifact(bytes.NewReader(artifact)), b)
	require.NoError(t, err)
}

// TestVerifyNewBundleKeyWithObserverChecksNeedsMaterial ensures a key anchor
// does not paper over a missing trusted root when an observer (tlog or TSA) is
// explicitly required. It must fail clearly rather than panic on nil material.
func TestVerifyNewBundleKeyWithObserverChecksNeedsMaterial(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	require.NoError(t, err)

	artifact := []byte("artifact")
	digest := sha256.Sum256(artifact)

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	sv, err := signature.LoadECDSASignerVerifier(privKey, crypto.SHA256)
	require.NoError(t, err)

	sig, err := sv.SignMessage(bytes.NewReader(artifact))
	require.NoError(t, err)
	ts, err := virtualSigstore.TimestampResponse(sig)
	require.NoError(t, err)

	b, err := sgbundle.NewBundle(&protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.3",
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_PublicKey{
				PublicKey: &protocommon.PublicKeyIdentifier{Hint: ""},
			},
			TimestampVerificationData: &protobundle.TimestampVerificationData{
				Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{{SignedTimestamp: ts}},
			},
		},
		Content: &protobundle.Bundle_MessageSignature{
			MessageSignature: &protocommon.MessageSignature{
				MessageDigest: &protocommon.HashOutput{
					Algorithm: protocommon.HashAlgorithm_SHA2_256,
					Digest:    digest[:],
				},
				Signature: sig,
			},
		},
	})
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		co      *CheckOpts
		wantMsg string
	}{
		{
			name:    "key plus tlog requires Rekor material",
			co:      &CheckOpts{SigVerifier: sv}, // IgnoreTlog defaults to false
			wantMsg: "Rekor transparency log key",
		},
		{
			name: "key plus signed timestamps requires TSA material",
			co: &CheckOpts{
				SigVerifier:         sv,
				IgnoreTlog:          true,
				UseSignedTimestamps: true,
			},
			wantMsg: "timestamping authority",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// No TrustedMaterial set on either CheckOpts.
			require.Nil(t, tc.co.TrustedMaterial)
			_, err := VerifyNewBundle(context.Background(), tc.co, verify.WithArtifact(bytes.NewReader(artifact)), b)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "explicit trust material")
			assert.Contains(t, err.Error(), tc.wantMsg)
		})
	}
}

// TestSnapshotTrustedMaterialIsImmutable proves a verification snapshot keeps
// trusting the original material even when the shared source material is
// replaced afterwards, so one verification's trust basis cannot be moved by
// another caller (the in-process analogue of a background TUF refresh).
func TestSnapshotTrustedMaterialIsImmutable(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	require.NoError(t, err)
	other, err := ca.NewVirtualSigstore()
	require.NoError(t, err)

	source := &mutableTrustedMaterial{current: virtualSigstore}
	snapshot := snapshotTrustedMaterial(source)

	// The snapshot must initially match the source components.
	require.Len(t, snapshot.FulcioCertificateAuthorities(), len(virtualSigstore.FulcioCertificateAuthorities()))

	// Swap the underlying material after the snapshot was taken.
	source.current = other
	assert.Len(t, snapshot.FulcioCertificateAuthorities(), len(virtualSigstore.FulcioCertificateAuthorities()),
		"snapshot must not reflect later changes to shared material")
	assert.NotEqual(t, len(other.FulcioCertificateAuthorities()), 0)

	// Mutating returned slices/maps must not corrupt the snapshot.
	cas := snapshot.FulcioCertificateAuthorities()
	cas[0] = nil
	assert.NotNil(t, snapshot.FulcioCertificateAuthorities()[0], "returned slice must be a copy")

	logs := snapshot.RekorLogs()
	for k := range logs {
		delete(logs, k)
	}
	assert.NotEmpty(t, snapshot.RekorLogs(), "returned map must be a copy")
}

// TestVerifyNewBundleSnapshotIsolatesSharedMaterial verifies end to end that
// replacing shared material between two verifications changes the trust basis
// for the next call without inheriting the previous call's snapshot: a bundle
// valid against the original deployment fails once the shared material points
// at a different deployment.
func TestVerifyNewBundleSnapshotIsolatesSharedMaterial(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	require.NoError(t, err)
	other, err := ca.NewVirtualSigstore()
	require.NoError(t, err)

	artifact := []byte("artifact")
	entity := newAttestationEntity(t, virtualSigstore, artifact)

	source := &mutableTrustedMaterial{current: virtualSigstore}
	co := &CheckOpts{
		Identities:          []Identity{{Issuer: "example issuer", Subject: "foo@example.com"}},
		IgnoreSCT:           true,
		UseSignedTimestamps: true,
		TrustedMaterial:     source,
	}

	// First verification snapshots the good material and succeeds.
	_, err = VerifyNewBundle(context.Background(), co, verify.WithArtifact(bytes.NewReader(artifact)), entity)
	require.NoError(t, err)

	// The shared source now points at a different deployment. Each verification
	// snapshots independently, so the second call must fail against the new
	// material rather than silently reuse the first call's trust basis.
	source.current = other
	_, err = VerifyNewBundle(context.Background(), co, verify.WithArtifact(bytes.NewReader(artifact)), entity)
	require.Error(t, err)
}

// TestVerifyNewBundleDoesNotMutateSharedCheckOpts ensures per-call chain/time
// decisions (here the Rekor v2 auto-enable of signed timestamps) never leak
// back into the shared *CheckOpts used by sibling bundle verifications.
func TestVerifyNewBundleDoesNotMutateSharedCheckOpts(t *testing.T) {
	virtualSigstore, err := ca.NewVirtualSigstore()
	require.NoError(t, err)

	artifact := []byte("artifact")
	digest := sha256.Sum256(artifact)
	statement := []byte(fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://example.com/predicateType","subject":[{"name":"subject","digest":{"sha256":"%s"}}],"predicate":{}}`, hex.EncodeToString(digest[:])))
	attestation, err := virtualSigstore.Attest("foo@example.com", "example issuer", statement)
	require.NoError(t, err)

	co := &CheckOpts{
		Identities:      []Identity{{Issuer: "example issuer", Subject: "foo@example.com"}},
		IgnoreSCT:       true,
		TrustedMaterial: virtualSigstore,
	}
	require.False(t, co.UseSignedTimestamps)

	// A Rekor v2 entry (zero integrated time) makes rekorV2Bundle enable signed
	// timestamps for this call only. Verification itself is expected to fail on
	// the synthetic entry; the assertion is that co stays untouched.
	bundle := &rekorV2Entity{SignedEntity: attestation, entries: []*tlog.Entry{makeTlogEntry(t, 0)}}
	_, _ = VerifyNewBundle(context.Background(), co, verify.WithArtifact(bytes.NewReader(artifact)), bundle)

	assert.False(t, co.UseSignedTimestamps, "per-call time policy must not leak into shared CheckOpts")
}

// TestVerifyNewBundleBundleChainIsEvidenceNotAnchor proves the certificate
// chain embedded in a bundle is treated as untrusted evidence, not a trust
// anchor. A bundle carrying leaf + intermediate still fails when the explicit
// trust material lacks the issuing root, and succeeds once that root is
// supplied. The intermediate in the bundle can never bootstrap trust on its
// own.
func TestVerifyNewBundleBundleChainIsEvidenceNotAnchor(t *testing.T) {
	const (
		subject    = "foo@example.com"
		oidcIssuer = "example issuer"
	)

	// Trusted deployment: root -> subordinate CA -> leaf.
	rootCert, rootKey, err := test.GenerateRootCa()
	require.NoError(t, err)
	subCert, subKey, err := test.GenerateSubordinateCa(rootCert, rootKey)
	require.NoError(t, err)
	leafCert, leafKey, err := test.GenerateLeafCert(subject, oidcIssuer, subCert, subKey)
	require.NoError(t, err)

	// A second, unrelated root that must not be able to validate the bundle.
	otherRoot, _, err := test.GenerateRootCa()
	require.NoError(t, err)

	artifact := []byte("artifact")
	digest := sha256.Sum256(artifact)
	sig, err := ecdsa.SignASN1(rand.Reader, leafKey, digest[:])
	require.NoError(t, err)

	// The bundle carries the full chain (leaf first, then the intermediate).
	// The root is deliberately NOT embedded.
	chainBundle, err := sgbundle.NewBundle(
		&protobundle.Bundle{
			MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.3",
			VerificationMaterial: &protobundle.VerificationMaterial{
				Content: &protobundle.VerificationMaterial_X509CertificateChain{
					X509CertificateChain: &protocommon.X509CertificateChain{
						Certificates: []*protocommon.X509Certificate{
							{RawBytes: leafCert.Raw},
							{RawBytes: subCert.Raw},
						},
					},
				},
			},
			Content: &protobundle.Bundle_MessageSignature{
				MessageSignature: &protocommon.MessageSignature{
					MessageDigest: &protocommon.HashOutput{
						Algorithm: protocommon.HashAlgorithm_SHA2_256,
						Digest:    digest[:],
					},
					Signature: sig,
				},
			},
		},
		sgbundle.AllowCertificateChain(),
	)
	require.NoError(t, err)

	identity := []Identity{{Issuer: oidcIssuer, Subject: subject}}
	artifactPolicy := verify.WithArtifact(bytes.NewReader(artifact))

	// Trust material containing only the correct root (no intermediates; the
	// intermediate must come from the bundle and remain untrusted).
	correctRoot := &fulcioOverrideTrustedMaterial{
		TrustedMaterial: &root.BaseTrustedMaterial{},
		cas:             []root.CertificateAuthority{&root.FulcioCertificateAuthority{Root: rootCert}},
	}
	// Trust material anchored at the unrelated root: must not validate.
	wrongRoot := &fulcioOverrideTrustedMaterial{
		TrustedMaterial: &root.BaseTrustedMaterial{},
		cas:             []root.CertificateAuthority{&root.FulcioCertificateAuthority{Root: otherRoot}},
	}

	t.Run("fails against an unrelated trusted root despite embedded chain", func(t *testing.T) {
		co := &CheckOpts{
			Identities:      identity,
			IgnoreSCT:       true,
			IgnoreTlog:      true,
			TrustedMaterial: wrongRoot,
		}
		_, err := VerifyNewBundle(context.Background(), co, artifactPolicy, chainBundle)
		require.Error(t, err)
	})

	t.Run("succeeds when explicit material supplies the issuing root", func(t *testing.T) {
		co := &CheckOpts{
			Identities:      identity,
			IgnoreSCT:       true,
			IgnoreTlog:      true,
			TrustedMaterial: correctRoot,
		}
		_, err := VerifyNewBundle(context.Background(), co, artifactPolicy, chainBundle)
		require.NoError(t, err)
	})
}
